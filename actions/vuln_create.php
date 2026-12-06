<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input       = nelo_read_input();
$targetId    = filter_var($input['target_id'] ?? null, FILTER_VALIDATE_INT);
$cveId       = strtoupper(trim((string)($input['cve_id'] ?? '')));
$title       = trim((string)($input['title'] ?? ''));
$description = trim((string)($input['description'] ?? ''));
$cvssVector  = strtoupper(trim((string)($input['cvss_vector'] ?? '')));
$rawScore    = $input['cvss_score'] ?? null;
$rawSeverity = trim((string)($input['severity'] ?? ''));
$status      = trim((string)($input['status'] ?? 'Open'));
$playbookIds = $input['playbook_ids'] ?? [];

$errors = [];

if (!$targetId || $targetId <= 0) {
    $errors[] = 'Please select a valid target asset.';
}
if ($cveId !== '' && !preg_match('/^CVE-\d{4}-\d{4,}$/', $cveId)) {
    $errors[] = 'CVE ID must follow CVE-YYYY-NNNN format (or leave blank).';
}
if ($title === '' || mb_strlen($title) > 200) {
    $errors[] = 'Vulnerability title is required (1-200 characters).';
}
if ($description === '') {
    $errors[] = 'Technical description is required.';
}
if (!in_array($status, nelo_allowed_vuln_statuses(), true)) {
    $errors[] = 'Invalid workflow status.';
}

$cvssScore = null;
$computedSeverity = null;

if ($cvssVector !== '') {
    $cvssCalc = nelo_compute_cvss31($cvssVector);
    if ($cvssCalc === null) {
        $errors[] = 'Invalid CVSS 3.1 vector format.';
    } else {
        $cvssScore = $cvssCalc['score'];
        $computedSeverity = $cvssCalc['severity'];
    }
} else {
    if ($rawScore === null || $rawScore === '' || !is_numeric($rawScore)) {
        $errors[] = 'CVSS score (0.0 - 10.0) or valid CVSS 3.1 vector is required.';
    } else {
        $scoreFloat = round((float)$rawScore, 1);
        if ($scoreFloat < 0.0 || $scoreFloat > 10.0) {
            $errors[] = 'CVSS score must be strictly between 0.0 and 10.0.';
        } else {
            $cvssScore = $scoreFloat;
            $computedSeverity = nelo_severity_from_score($cvssScore);
        }
    }
}

$severity = in_array($rawSeverity, nelo_allowed_severities(), true)
    ? $rawSeverity
    : ($computedSeverity ?? 'Medium');

if (!is_array($playbookIds)) {
    $playbookIds = [];
}
$cleanPlaybookIds = [];
foreach ($playbookIds as $pid) {
    $validPid = filter_var($pid, FILTER_VALIDATE_INT);
    if ($validPid && $validPid > 0) {
        $cleanPlaybookIds[$validPid] = $validPid;
    }
}
$cleanPlaybookIds = array_values($cleanPlaybookIds);

if (!empty($errors)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => implode(' ', $errors)], 422);
    }
    nelo_flash('error', implode(' ', $errors));
    nelo_redirect('vuln_new.php');
}

try {
    $pdo = nelo_db();
    $pdo->beginTransaction();

    $targetStmt = $pdo->prepare('SELECT id, name, host_addr FROM targets WHERE id = :id');
    $targetStmt->execute([':id' => $targetId]);
    $targetRow = $targetStmt->fetch();
    if (!$targetRow) {
        $pdo->rollBack();
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => 'Selected target asset does not exist.'], 404);
        }
        nelo_flash('error', 'Selected target asset does not exist.');
        nelo_redirect('vuln_new.php');
    }

    if (!empty($cleanPlaybookIds)) {
        $placeholders = implode(',', array_fill(0, count($cleanPlaybookIds), '?'));
        $pbCheck = $pdo->prepare("SELECT id, code_name FROM playbooks WHERE id IN ($placeholders)");
        $pbCheck->execute($cleanPlaybookIds);
        $validPlaybooks = $pbCheck->fetchAll();
        if (count($validPlaybooks) !== count($cleanPlaybookIds)) {
            $pdo->rollBack();
            if ($isJson) {
                nelo_json_response(['ok' => false, 'error' => 'One or more selected playbooks do not exist.'], 422);
            }
            nelo_flash('error', 'One or more selected playbooks do not exist.');
            nelo_redirect('vuln_new.php');
        }
    } else {
        $validPlaybooks = [];
    }

    $insVuln = $pdo->prepare(
        'INSERT INTO vulnerabilities (target_id, cve_id, title, description, cvss_score, cvss_vector, severity, status)
         VALUES (:target_id, :cve_id, :title, :description, :cvss_score, :cvss_vector, :severity, :status)'
    );
    $insVuln->execute([
        ':target_id'   => $targetId,
        ':cve_id'      => $cveId !== '' ? $cveId : null,
        ':title'       => $title,
        ':description' => $description,
        ':cvss_score'  => number_format((float)$cvssScore, 1, '.', ''),
        ':cvss_vector' => $cvssVector !== '' ? $cvssVector : null,
        ':severity'    => $severity,
        ':status'      => $status,
    ]);
    $vulnId = (int)$pdo->lastInsertId();

    if (!empty($cleanPlaybookIds)) {
        $insMap = $pdo->prepare(
            "INSERT INTO vulnerability_playbook (vulnerability_id, playbook_id, status)
             VALUES (:vid, :pid, 'Assigned')"
        );
        foreach ($cleanPlaybookIds as $pid) {
            $insMap->execute([':vid' => $vulnId, ':pid' => $pid]);
        }
    }

    $cveTag = $cveId !== '' ? ($cveId . ' ') : '';
    nelo_log_audit(
        $pdo,
        'VULN_CREATED',
        'vulnerability',
        $vulnId,
        sprintf(
            'Logged %s"%s" (CVSS %.1f %s) on %s (%s).',
            $cveTag,
            $title,
            (float)$cvssScore,
            $severity,
            $targetRow['name'],
            $targetRow['host_addr']
        )
    );

    if (!empty($validPlaybooks)) {
        $codes = implode(', ', array_column($validPlaybooks, 'code_name'));
        nelo_log_audit(
            $pdo,
            'PLAYBOOK_ASSIGNED',
            'patch_matrix',
            $vulnId,
            sprintf('Linked playbook(s) [%s] to vulnerability #%d.', $codes, $vulnId)
        );
    }

    $pdo->commit();

    if ($isJson) {
        nelo_json_response([
            'ok'               => true,
            'vulnerability_id' => $vulnId,
            'cvss_score'       => (float)$cvssScore,
            'severity'         => $severity,
            'playbook_count'   => count($cleanPlaybookIds),
        ], 201);
    }

    nelo_flash(
        'success',
        sprintf('Vulnerability #%d logged (%s %.1f) with %d linked playbook(s).', $vulnId, $severity, (float)$cvssScore, count($cleanPlaybookIds))
    );
    nelo_redirect('index.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO vuln_create] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to register vulnerability.'], 500);
    }
    nelo_flash('error', 'Failed to register vulnerability due to a database error.');
    nelo_redirect('vuln_new.php');
}
