<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input    = nelo_read_input();
$targetId = filter_var($input['id'] ?? null, FILTER_VALIDATE_INT);

if (!$targetId || $targetId <= 0) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Valid target ID is required.'], 422);
    }
    nelo_flash('error', 'Valid target ID is required.');
    nelo_redirect('target_new.php');
}

try {
    $pdo = nelo_db();
    $pdo->beginTransaction();

    $find = $pdo->prepare('SELECT id, name, host_addr, risk_tier FROM targets WHERE id = :id FOR UPDATE');
    $find->execute([':id' => $targetId]);
    $target = $find->fetch();

    if (!$target) {
        $pdo->rollBack();
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => 'Target not found.'], 404);
        }
        nelo_flash('error', 'Target not found.');
        nelo_redirect('target_new.php');
    }

    $cntStmt = $pdo->prepare('SELECT COUNT(*) FROM vulnerabilities WHERE target_id = :id');
    $cntStmt->execute([':id' => $targetId]);
    $childVulns = (int)$cntStmt->fetchColumn();

    $del = $pdo->prepare('DELETE FROM targets WHERE id = :id');
    $del->execute([':id' => $targetId]);

    nelo_log_audit(
        $pdo,
        'TARGET_DELETED',
        'target',
        $targetId,
        sprintf(
            'Decommissioned asset "%s" (%s, %s risk); cascaded %d linked vulnerability record(s).',
            $target['name'],
            $target['host_addr'],
            $target['risk_tier'],
            $childVulns
        )
    );

    $pdo->commit();

    if ($isJson) {
        nelo_json_response(['ok' => true, 'deleted_id' => $targetId, 'cascaded_vulns' => $childVulns]);
    }

    nelo_flash('success', sprintf('Deleted target "%s" (%d cascaded vulnerabilities).', $target['name'], $childVulns));
    nelo_redirect('target_new.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO target_delete] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to delete target.'], 500);
    }
    nelo_flash('error', 'Failed to delete target.');
    nelo_redirect('target_new.php');
}
