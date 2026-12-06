<?php
declare(strict_types=1);

date_default_timezone_set('UTC');

/**
 * Send hardened HTTP security headers with strict CSP (zero unsafe-inline).
 */
function nelo_send_security_headers(bool $isJson = false): void
{
    if (headers_sent()) {
        return;
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: geolocation=(), camera=(), microphone=()');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

    if ($isJson) {
        header('Content-Type: application/json; charset=utf-8');
    } else {
        header(
            "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; " .
            "img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; " .
            "form-action 'self'; frame-ancestors 'none'"
        );
    }
}

/**
 * Initialize session with strict cookie parameters.
 */
function nelo_dir_actually_writable(string $dir): bool
{
    if ($dir === '' || !@is_dir($dir)) {
        return false;
    }
    $probe = rtrim($dir, '\\/') . DIRECTORY_SEPARATOR . '.nelo_probe_' . bin2hex(random_bytes(4));
    $fp = @fopen($probe, 'xb');
    if ($fp === false) {
        return false;
    }
    fclose($fp);
    @unlink($probe);
    return true;
}

/**
 * Initialize session with strict cookie parameters and resilient save_path.
 */
function nelo_start_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    if (PHP_SAPI === 'cli' || headers_sent()) {
        return;
    }

    $currentSavePath = session_save_path();
    $checkPath = str_contains($currentSavePath, ';')
        ? substr($currentSavePath, strrpos($currentSavePath, ';') + 1)
        : $currentSavePath;

    if (!nelo_dir_actually_writable($checkPath)) {
        $candidates = array_filter([
            getenv('NELO_SESSION_DIR') ?: null,
            rtrim(sys_get_temp_dir(), '\\/') . DIRECTORY_SEPARATOR . 'nelo_sessions',
            dirname(__DIR__) . DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR . 'sessions',
        ]);
        foreach ($candidates as $cand) {
            if (!@is_dir($cand)) {
                @mkdir($cand, 0700, true);
            }
            if (nelo_dir_actually_writable($cand)) {
                session_save_path($cand);
                break;
            }
        }
    }

    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? '') === '443');

    ini_set('session.use_strict_mode', '1');
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_name('NELO_SESSID');
    session_start();
}

/**
 * Primary HTML output sanitizer (XSS defense).
 */
function e(mixed $value): string
{
    return htmlspecialchars((string)($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Generate or return per-session CSRF token.
 */
function csrf_token(): string
{
    nelo_start_session();
    if (empty($_SESSION['nelo_csrf_token']) || !is_string($_SESSION['nelo_csrf_token'])) {
        $_SESSION['nelo_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['nelo_csrf_token'];
}

/**
 * Render hidden CSRF form input.
 */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

/**
 * Constant-time CSRF token validation against POST body or X-CSRF-Token header.
 */
function verify_csrf_token(?string $token = null): bool
{
    nelo_start_session();
    $sessionToken = $_SESSION['nelo_csrf_token'] ?? '';
    if (!is_string($sessionToken) || $sessionToken === '') {
        return false;
    }

    if ($token === null) {
        $token = $_POST['csrf_token'] ?? ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    }

    if (!is_string($token) || $token === '') {
        return false;
    }

    return hash_equals($sessionToken, $token);
}

/**
 * Enforce POST method and valid CSRF token for state-mutating endpoints.
 */
function nelo_require_post_csrf(bool $jsonResponse = false): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        if ($jsonResponse) {
            nelo_json_response(['ok' => false, 'error' => 'Method Not Allowed'], 405);
        }
        http_response_code(405);
        exit('405 Method Not Allowed');
    }

    if (!verify_csrf_token()) {
        if ($jsonResponse) {
            nelo_json_response(['ok' => false, 'error' => 'Invalid or expired CSRF token'], 403);
        }
        nelo_flash('error', 'Security verification failed (invalid CSRF token). Please retry.');
        nelo_redirect('index.php');
    }
}

/**
 * Check whether client expects JSON response.
 */
function nelo_is_json_request(): bool
{
    $accept = $_SERVER['HTTP_ACCEPT'] ?? '';
    $xhr    = $_SERVER['HTTP_X_REQUESTED_WITH'] ?? '';
    $ctype  = $_SERVER['CONTENT_TYPE'] ?? '';
    return str_contains($accept, 'application/json')
        || strtolower($xhr) === 'xmlhttprequest'
        || str_contains($ctype, 'application/json');
}

/**
 * Read JSON body cleanly if request Content-Type is application/json.
 */
function nelo_read_input(): array
{
    $ctype = $_SERVER['CONTENT_TYPE'] ?? '';
    if (str_contains($ctype, 'application/json')) {
        $raw = file_get_contents('php://input');
        if (is_string($raw) && trim($raw) !== '') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        return [];
    }
    return $_POST;
}

/**
 * Emit structured JSON response and terminate.
 */
function nelo_json_response(array $payload, int $statusCode = 200): never
{
    nelo_send_security_headers(true);
    http_response_code($statusCode);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/**
 * Safe relative redirect preventing open-redirect vulnerabilities.
 */
function nelo_redirect(string $relativePath): never
{
    $clean = ltrim($relativePath, '/');
    if (preg_match('#^(https?:)?//#i', $clean) || str_contains($clean, "\r") || str_contains($clean, "\n")) {
        $clean = 'index.php';
    }
    header('Location: ' . $clean, true, 303);
    exit;
}

/**
 * Queue a flash notification in session.
 */
function nelo_flash(string $type, string $message): void
{
    nelo_start_session();
    $_SESSION['nelo_flashes'][] = [
        'type'    => in_array($type, ['success', 'error', 'warning', 'info'], true) ? $type : 'info',
        'message' => $message,
    ];
}

/**
 * Drain queued flash notifications.
 */
function nelo_consume_flashes(): array
{
    nelo_start_session();
    $flashes = $_SESSION['nelo_flashes'] ?? [];
    unset($_SESSION['nelo_flashes']);
    return is_array($flashes) ? $flashes : [];
}

/**
 * Resolve normalized client IP address safely.
 */
function nelo_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

/**
 * Domain value allowlists.
 */
function nelo_allowed_risk_tiers(): array
{
    return ['Critical', 'High', 'Medium', 'Low'];
}

function nelo_allowed_severities(): array
{
    return ['Critical', 'High', 'Medium', 'Low', 'None'];
}

function nelo_allowed_vuln_statuses(): array
{
    return ['Open', 'In Progress', 'Mitigated', 'Closed'];
}

function nelo_allowed_playbook_statuses(): array
{
    return ['Assigned', 'Executing', 'Verified'];
}

/**
 * Validate IPv4, IPv6, CIDR, or FQDN/hostname target address.
 */
function nelo_valid_host_addr(string $host): bool
{
    $host = trim($host);
    if ($host === '' || strlen($host) > 255 || preg_match('/\s/', $host)) {
        return false;
    }
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        return true;
    }
    if (str_contains($host, '/')) {
        [$ip, $prefix] = array_pad(explode('/', $host, 2), 2, '');
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) && ctype_digit($prefix)) {
            $p = (int)$prefix;
            return $p >= 0 && $p <= 32;
        }
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) && ctype_digit($prefix)) {
            $p = (int)$prefix;
            return $p >= 0 && $p <= 128;
        }
        return false;
    }
    return (bool)preg_match('/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?::\d{1,5})?$/', $host);
}

/**
 * Map CVSS 3.1 numeric score (0.0-10.0) to qualitative severity rating.
 */
function nelo_severity_from_score(float $score): string
{
    if ($score <= 0.0) {
        return 'None';
    }
    if ($score <= 3.9) {
        return 'Low';
    }
    if ($score <= 6.9) {
        return 'Medium';
    }
    if ($score <= 8.9) {
        return 'High';
    }
    return 'Critical';
}

/**
 * Official FIRST.org CVSS v3.1 Base Score calculator and validator.
 * Returns null if vector syntax is invalid.
 */
function nelo_compute_cvss31(string $vector): ?array
{
    $vector = strtoupper(trim($vector));
    $pattern = '/^CVSS:3\.1\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([NLH])\/I:([NLH])\/A:([NLH])$/';
    if (!preg_match($pattern, $vector, $m)) {
        return null;
    }

    [, $avKey, $acKey, $prKey, $uiKey, $sKey, $cKey, $iKey, $aKey] = $m;

    $avMap = ['N' => 0.85, 'A' => 0.62, 'L' => 0.55, 'P' => 0.20];
    $acMap = ['L' => 0.77, 'H' => 0.44];
    $prMap = $sKey === 'C'
        ? ['N' => 0.85, 'L' => 0.68, 'H' => 0.50]
        : ['N' => 0.85, 'L' => 0.62, 'H' => 0.27];
    $uiMap  = ['N' => 0.85, 'R' => 0.62];
    $ciaMap = ['N' => 0.00, 'L' => 0.22, 'H' => 0.56];

    $iss = 1.0 - ((1.0 - $ciaMap[$cKey]) * (1.0 - $ciaMap[$iKey]) * (1.0 - $ciaMap[$aKey]));
    $impact = $sKey === 'U'
        ? 6.42 * $iss
        : 7.52 * ($iss - 0.029) - 3.25 * pow($iss - 0.02, 15);

    $exploitability = 8.22 * $avMap[$avKey] * $acMap[$acKey] * $prMap[$prKey] * $uiMap[$uiKey];

    if ($impact <= 0.0) {
        $score = 0.0;
    } else {
        $raw   = $sKey === 'U' ? min($impact + $exploitability, 10.0) : min(1.08 * ($impact + $exploitability), 10.0);
        // Official CVSS 3.1 Roundup avoiding binary float rounding drift
        $intVal = (int)round($raw * 100000);
        $score  = ($intVal % 10000 === 0)
            ? ($intVal / 100000.0)
            : ((floor($intVal / 10000) + 1) / 10.0);
    }

    $score = round($score, 1);

    return [
        'vector'         => $vector,
        'score'          => $score,
        'severity'       => nelo_severity_from_score($score),
        'impact'         => round(max(0.0, $impact), 1),
        'exploitability' => round($exploitability, 1),
    ];
}

/**
 * Evaluate SLA deadline & countdown metadata.
 * Critical < 48h, High < 7d (168h), Medium < 30d, Low < 90d.
 */
function nelo_sla_badge(string $severity, string $status, string $discoveredAt, ?string $slaDueAt = null): array
{
    if (in_array($status, ['Mitigated', 'Closed'], true)) {
        return [
            'state'           => 'RESOLVED',
            'label'           => 'SLA MET',
            'hours_remaining' => null,
            'due_at'          => $slaDueAt,
            'css_class'       => 'sla-resolved',
        ];
    }

    $windowSeconds = match ($severity) {
        'Critical' => 48 * 3600,
        'High'     => 7 * 86400,
        'Medium'   => 30 * 86400,
        'Low'      => 90 * 86400,
        default    => null,
    };

    if ($windowSeconds === null) {
        return [
            'state'           => 'NO_SLA',
            'label'           => 'N/A',
            'hours_remaining' => null,
            'due_at'          => null,
            'css_class'       => 'sla-neutral',
        ];
    }

    $discTs = strtotime($discoveredAt . ' UTC') ?: time();
    $dueTs  = $slaDueAt ? (strtotime($slaDueAt . ' UTC') ?: ($discTs + $windowSeconds)) : ($discTs + $windowSeconds);
    $diff   = $dueTs - time();
    $hours  = (int)floor($diff / 3600);

    if ($diff < 0) {
        $absH = abs($hours);
        $fmt  = $absH >= 48 ? sprintf('-%dd', (int)floor($absH / 24)) : sprintf('-%dh', max(1, $absH));
        return [
            'state'           => 'BREACHED',
            'label'           => 'BREACH ' . $fmt,
            'hours_remaining' => $hours,
            'due_at'          => gmdate('Y-m-d H:i:s', $dueTs),
            'css_class'       => 'sla-breached',
        ];
    }

    if ($diff <= 24 * 3600) {
        $mins = (int)max(1, floor(($diff % 3600) / 60));
        $fmt  = $hours > 0 ? sprintf('%dh %02dm', $hours, $mins) : sprintf('%dm', $mins);
        return [
            'state'           => 'AT_RISK',
            'label'           => 'DUE ' . $fmt,
            'hours_remaining' => $hours,
            'due_at'          => gmdate('Y-m-d H:i:s', $dueTs),
            'css_class'       => 'sla-at-risk',
        ];
    }

    $fmt = $hours >= 48 ? sprintf('%dd left', (int)floor($hours / 24)) : sprintf('%dh left', $hours);
    return [
        'state'           => 'ON_TRACK',
        'label'           => $fmt,
        'hours_remaining' => $hours,
        'due_at'          => gmdate('Y-m-d H:i:s', $dueTs),
        'css_class'       => 'sla-on-track',
    ];
}

/**
 * Append an immutable record to audit_logs using prepared statements.
 */
function nelo_log_audit(
    PDO $pdo,
    string $userAction,
    string $entityType,
    ?int $entityId,
    string $description,
    string $actorLabel = 'secops-operator'
): void {
    $stmt = $pdo->prepare(
        'INSERT INTO audit_logs (user_action, entity_type, entity_id, description, actor_label, ip_address)
         VALUES (:action, :etype, :eid, :descr, :actor, :ip)'
    );
    $stmt->execute([
        ':action' => substr(trim($userAction), 0, 64),
        ':etype'  => $entityType,
        ':eid'    => $entityId,
        ':descr'  => trim($description),
        ':actor'  => substr(trim($actorLabel), 0, 80),
        ':ip'     => nelo_client_ip(),
    ]);
}

/**
 * Protect CSV exports against Spreadsheet Formula Injection (=, +, -, @, tab, CR).
 */
function nelo_csv_cell(mixed $value): string
{
    $str = str_replace(["\r\n", "\r", "\n"], ' ', (string)($value ?? ''));
    if ($str !== '' && preg_match('/^[=+\-@\t]/', $str)) {
        $str = "'" . $str;
    }
    return $str;
}
