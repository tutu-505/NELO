<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input      = nelo_read_input();
$mode       = trim((string)($input['mode'] ?? 'update_status')); // assign | update_status | detach
$vulnId     = filter_var($input['vulnerability_id'] ?? null, FILTER_VALIDATE_INT);
$playbookId = filter_var($input['playbook_id'] ?? null, FILTER_VALIDATE_INT);
$status     = trim((string)($input['status'] ?? 'Assigned'));

if (!$vulnId || $vulnId <= 0 || !$playbookId || $playbookId <= 0) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Valid vulnerability_id and playbook_id are required.'], 422);
    }
    nelo_flash('error', 'Valid vulnerability and playbook IDs are required.');
    nelo_redirect('index.php');
}

if (!in_array($mode, ['assign', 'update_status', 'detach'], true)) {
    $mode = 'update_status';
}

if ($mode !== 'detach' && !in_array($status, nelo_allowed_playbook_statuses(), true)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Invalid playbook matrix status.'], 422);
    }
    nelo_flash('error', 'Invalid playbook status.');
    nelo_redirect('index.php');
}

try {
    $pdo = nelo_db();
    $pdo->beginTransaction();

    $vCheck = $pdo->prepare('SELECT id, title FROM vulnerabilities WHERE id = :vid');
    $vCheck->execute([':vid' => $vulnId]);
    $vuln = $vCheck->fetch();

    $pCheck = $pdo->prepare('SELECT id, code_name, action_title, owner_team FROM playbooks WHERE id = :pid');
    $pCheck->execute([':pid' => $playbookId]);
    $playbook = $pCheck->fetch();

    if (!$vuln || !$playbook) {
        $pdo->rollBack();
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => 'Vulnerability or playbook record not found.'], 404);
        }
        nelo_flash('error', 'Vulnerability or playbook not found.');
        nelo_redirect('index.php');
    }

    if ($mode === 'assign') {
        $stmt = $pdo->prepare(
            'INSERT INTO vulnerability_playbook (vulnerability_id, playbook_id, status)
             VALUES (:vid, :pid, :status)
             ON DUPLICATE KEY UPDATE status = VALUES(status)'
        );
        $stmt->execute([
            ':vid'    => $vulnId,
            ':pid'    => $playbookId,
            ':status' => $status,
        ]);

        nelo_log_audit(
            $pdo,
            'PLAYBOOK_ASSIGNED',
            'patch_matrix',
            $vulnId,
            sprintf('Assigned playbook %s (%s) to vulnerability #%d ("%s").', $playbook['code_name'], $status, $vulnId, $vuln['title'])
        );
    } elseif ($mode === 'detach') {
        $del = $pdo->prepare('DELETE FROM vulnerability_playbook WHERE vulnerability_id = :vid AND playbook_id = :pid');
        $del->execute([':vid' => $vulnId, ':pid' => $playbookId]);

        nelo_log_audit(
            $pdo,
            'PLAYBOOK_DETACHED',
            'patch_matrix',
            $vulnId,
            sprintf('Unlinked playbook %s from vulnerability #%d ("%s").', $playbook['code_name'], $vulnId, $vuln['title'])
        );
    } else {
        $upd = $pdo->prepare(
            'UPDATE vulnerability_playbook SET status = :status
             WHERE vulnerability_id = :vid AND playbook_id = :pid'
        );
        $upd->execute([
            ':status' => $status,
            ':vid'    => $vulnId,
            ':pid'    => $playbookId,
        ]);

        if ($upd->rowCount() === 0) {
            // Check if link exists with same status or does not exist
            $exists = $pdo->prepare('SELECT status FROM vulnerability_playbook WHERE vulnerability_id = :vid AND playbook_id = :pid');
            $exists->execute([':vid' => $vulnId, ':pid' => $playbookId]);
            if (!$exists->fetch()) {
                $pdo->rollBack();
                if ($isJson) {
                    nelo_json_response(['ok' => false, 'error' => 'Playbook is not mapped to this vulnerability.'], 404);
                }
                nelo_flash('error', 'Playbook is not mapped to this vulnerability.');
                nelo_redirect('playbooks.php');
            }
        }

        $actionCode = $status === 'Verified' ? 'PLAYBOOK_VERIFIED' : 'PLAYBOOK_STATUS_UPDATED';
        nelo_log_audit(
            $pdo,
            $actionCode,
            'patch_matrix',
            $vulnId,
            sprintf('Set playbook %s state to %s for vulnerability #%d.', $playbook['code_name'], $status, $vulnId)
        );
    }

    $linksStmt = $pdo->prepare(
        'SELECT vp.vulnerability_id, vp.playbook_id, vp.status, vp.assigned_at, vp.updated_at,
                p.code_name, p.action_title, p.steps, p.owner_team
         FROM vulnerability_playbook vp
         INNER JOIN playbooks p ON p.id = vp.playbook_id
         WHERE vp.vulnerability_id = :vid
         ORDER BY p.code_name ASC'
    );
    $linksStmt->execute([':vid' => $vulnId]);
    $links = $linksStmt->fetchAll();

    $pdo->commit();

    if ($isJson) {
        nelo_json_response([
            'ok'               => true,
            'vulnerability_id' => $vulnId,
            'playbooks'        => $links,
        ]);
    }

    nelo_flash('success', sprintf('Patch Matrix updated for vulnerability #%d.', $vulnId));
    nelo_redirect('playbooks.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO playbook_matrix_update] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to update Patch Matrix.'], 500);
    }
    nelo_flash('error', 'Failed to update Patch Matrix.');
    nelo_redirect('index.php');
}
