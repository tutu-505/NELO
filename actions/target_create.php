<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input    = nelo_read_input();
$name     = trim((string)($input['name'] ?? ''));
$hostAddr = trim((string)($input['host_addr'] ?? ''));
$riskTier = trim((string)($input['risk_tier'] ?? 'Medium'));

$errors = [];
if ($name === '' || mb_strlen($name) > 120) {
    $errors[] = 'Target name is required (1-120 characters).';
}
if (!nelo_valid_host_addr($hostAddr)) {
    $errors[] = 'Host address must be a valid IPv4, IPv6, CIDR, or FQDN hostname.';
}
if (!in_array($riskTier, nelo_allowed_risk_tiers(), true)) {
    $errors[] = 'Invalid risk tier selected.';
}

if (!empty($errors)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => implode(' ', $errors)], 422);
    }
    nelo_flash('error', implode(' ', $errors));
    nelo_redirect('target_new.php');
}

try {
    $pdo = nelo_db();

    $dupCheck = $pdo->prepare('SELECT id FROM targets WHERE host_addr = :host LIMIT 1');
    $dupCheck->execute([':host' => $hostAddr]);
    if ($dupCheck->fetch()) {
        $msg = 'A target with host address "' . $hostAddr . '" already exists.';
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => $msg], 409);
        }
        nelo_flash('error', $msg);
        nelo_redirect('target_new.php');
    }

    $pdo->beginTransaction();

    $stmt = $pdo->prepare(
        'INSERT INTO targets (name, host_addr, risk_tier) VALUES (:name, :host_addr, :risk_tier)'
    );
    $stmt->execute([
        ':name'      => $name,
        ':host_addr' => $hostAddr,
        ':risk_tier' => $riskTier,
    ]);
    $targetId = (int)$pdo->lastInsertId();

    nelo_log_audit(
        $pdo,
        'TARGET_CREATED',
        'target',
        $targetId,
        sprintf('Registered %s risk asset "%s" (%s).', $riskTier, $name, $hostAddr)
    );

    $pdo->commit();

    if ($isJson) {
        nelo_json_response([
            'ok'     => true,
            'target' => [
                'id'        => $targetId,
                'name'      => $name,
                'host_addr' => $hostAddr,
                'risk_tier' => $riskTier,
            ],
        ], 201);
    }

    nelo_flash('success', sprintf('Target "%s" (%s) registered under %s risk tier.', $name, $hostAddr, $riskTier));
    nelo_redirect('target_new.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO target_create] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to create target.'], 500);
    }
    nelo_flash('error', 'Failed to create target due to a database error.');
    nelo_redirect('target_new.php');
}
