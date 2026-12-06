<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input      = nelo_read_input();
$vulnId     = filter_var($input['id'] ?? ($input['vulnerability_id'] ?? null), FILTER_VALIDATE_INT);
$newStatus  = isset($input['status']) ? trim((string)$input['status']) : null;
$newSev     = isset($input['severity']) ? trim((string)$input['severity']) : null;
$rawCvss    = $input['cvss_score'] ?? null;
$newVector  = isset($input['cvss_vector']) ? strtoupper(trim((string)$input['cvss_vector'])) : null;

if (!$vulnId || $vulnId <= 0) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Valid vulnerability ID is required.'], 422);
    }
    nelo_flash('error', 'Valid vulnerability ID is required.');
    nelo_redirect('index.php');
}

if ($newStatus !== null && !in_array($newStatus, nelo_allowed_vuln_statuses(), true)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Invalid vulnerability status.'], 422);
    }
    nelo_flash('error', 'Invalid vulnerability status.');
    nelo_redirect('index.php');
}

if ($newSev !== null && !in_array($newSev, nelo_allowed_severities(), true)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Invalid severity level.'], 422);
    }
    nelo_flash('error', 'Invalid severity level.');
    nelo_redirect('index.php');
}

try {
    $pdo = nelo_db();
    $pdo->beginTransaction();

    $find = $pdo->prepare(
        'SELECT id, title, status, severity, cvss_score, cvss_vector, discovered_at
         FROM vulnerabilities WHERE id = :id FOR UPDATE'
    );
    $find->execute([':id' => $vulnId]);
    $existing = $find->fetch();

    if (!$existing) {
        $pdo->rollBack();
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => 'Vulnerability not found.'], 404);
        }
        nelo_flash('error', 'Vulnerability not found.');
        nelo_redirect('index.php');
    }

    $targetStatus = $newStatus ?? $existing['status'];
    $targetScore  = (float)$existing['cvss_score'];
    $targetVector = $existing['cvss_vector'];
    $targetSev    = $newSev ?? $existing['severity'];

    if ($newVector !== null && $newVector !== '') {
        $calc = nelo_compute_cvss31($newVector);
        if ($calc === null) {
            $pdo->rollBack();
            if ($isJson) {
                nelo_json_response(['ok' => false, 'error' => 'Invalid CVSS 3.1 vector string.'], 422);
            }
            nelo_flash('error', 'Invalid CVSS 3.1 vector string.');
            nelo_redirect('index.php');
        }
        $targetVector = $calc['vector'];
        $targetScore  = $calc['score'];
        if ($newSev === null) {
            $targetSev = $calc['severity'];
        }
    } elseif ($rawCvss !== null && $rawCvss !== '') {
        if (!is_numeric($rawCvss) || (float)$rawCvss < 0.0 || (float)$rawCvss > 10.0) {
            $pdo->rollBack();
            if ($isJson) {
                nelo_json_response(['ok' => false, 'error' => 'CVSS score must be between 0.0 and 10.0.'], 422);
            }
            nelo_flash('error', 'CVSS score must be between 0.0 and 10.0.');
            nelo_redirect('index.php');
        }
        $targetScore = round((float)$rawCvss, 1);
        if ($newSev === null) {
            $targetSev = nelo_severity_from_score($targetScore);
        }
    }

    $upd = $pdo->prepare(
        'UPDATE vulnerabilities
         SET status = :status, severity = :severity, cvss_score = :score, cvss_vector = :vector
         WHERE id = :id'
    );
    $upd->execute([
        ':status'   => $targetStatus,
        ':severity' => $targetSev,
        ':score'    => number_format($targetScore, 1, '.', ''),
        ':vector'   => $targetVector,
        ':id'       => $vulnId,
    ]);

    if ($existing['status'] !== $targetStatus) {
        nelo_log_audit(
            $pdo,
            'STATUS_UPDATED',
            'vulnerability',
            $vulnId,
            sprintf(
                'Transitioned vulnerability #%d ("%s") status from %s to %s.',
                $vulnId,
                $existing['title'],
                $existing['status'],
                $targetStatus
            )
        );
    }

    if ($existing['severity'] !== $targetSev || abs((float)$existing['cvss_score'] - $targetScore) >= 0.05) {
        nelo_log_audit(
            $pdo,
            'RISK_ADJUSTED',
            'vulnerability',
            $vulnId,
            sprintf(
                'Adjusted risk on vulnerability #%d ("%s"): %s (%.1f) -> %s (%.1f).',
                $vulnId,
                $existing['title'],
                $existing['severity'],
                (float)$existing['cvss_score'],
                $targetSev,
                $targetScore
            )
        );
    }

    $fresh = $pdo->prepare(
        'SELECT id, status, severity, cvss_score, discovered_at, sla_due_at, resolved_at, updated_at
         FROM vulnerabilities WHERE id = :id'
    );
    $fresh->execute([':id' => $vulnId]);
    $updatedRow = $fresh->fetch();

    $pdo->commit();

    $slaBadge = nelo_sla_badge(
        $updatedRow['severity'],
        $updatedRow['status'],
        $updatedRow['discovered_at'],
        $updatedRow['sla_due_at']
    );

    if ($isJson) {
        nelo_json_response([
            'ok'            => true,
            'vulnerability' => $updatedRow,
            'sla'           => $slaBadge,
        ]);
    }

    nelo_flash('success', sprintf('Vulnerability #%d updated to %s.', $vulnId, $targetStatus));
    nelo_redirect('index.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO vuln_update_status] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to update vulnerability state.'], 500);
    }
    nelo_flash('error', 'Failed to update vulnerability state.');
    nelo_redirect('index.php');
}
