<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input       = nelo_read_input();
$codeName    = strtoupper(trim((string)($input['code_name'] ?? '')));
$actionTitle = trim((string)($input['action_title'] ?? ''));
$steps       = trim((string)($input['steps'] ?? ''));
$ownerTeam   = trim((string)($input['owner_team'] ?? ''));

$errors = [];
if (!preg_match('/^[A-Z0-9_-]{3,40}$/', $codeName)) {
    $errors[] = 'Code name must be 3-40 uppercase alphanumeric/hyphen/underscore characters (e.g. PB-K8S-007).';
}
if ($actionTitle === '' || mb_strlen($actionTitle) > 180) {
    $errors[] = 'Action title is required (1-180 characters).';
}
if ($steps === '') {
    $errors[] = 'Remediation steps are required.';
}
if ($ownerTeam === '' || mb_strlen($ownerTeam) > 80) {
    $errors[] = 'Owner team is required (1-80 characters).';
}

if (!empty($errors)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => implode(' ', $errors)], 422);
    }
    nelo_flash('error', implode(' ', $errors));
    nelo_redirect('playbooks.php');
}

try {
    $pdo = nelo_db();

    $dup = $pdo->prepare('SELECT id FROM playbooks WHERE code_name = :code LIMIT 1');
    $dup->execute([':code' => $codeName]);
    if ($dup->fetch()) {
        $msg = 'Playbook code "' . $codeName . '" already exists.';
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => $msg], 409);
        }
        nelo_flash('error', $msg);
        nelo_redirect('playbooks.php');
    }

    $pdo->beginTransaction();

    $ins = $pdo->prepare(
        'INSERT INTO playbooks (code_name, action_title, steps, owner_team)
         VALUES (:code, :title, :steps, :team)'
    );
    $ins->execute([
        ':code'  => $codeName,
        ':title' => $actionTitle,
        ':steps' => $steps,
        ':team'  => $ownerTeam,
    ]);
    $playbookId = (int)$pdo->lastInsertId();

    nelo_log_audit(
        $pdo,
        'PLAYBOOK_CREATED',
        'playbook',
        $playbookId,
        sprintf('Created remediation playbook %s ("%s", owner: %s).', $codeName, $actionTitle, $ownerTeam)
    );

    $pdo->commit();

    if ($isJson) {
        nelo_json_response([
            'ok'       => true,
            'playbook' => [
                'id'           => $playbookId,
                'code_name'    => $codeName,
                'action_title' => $actionTitle,
                'steps'        => $steps,
                'owner_team'   => $ownerTeam,
            ],
        ], 201);
    }

    nelo_flash('success', sprintf('Playbook %s ("%s") added to Patch Matrix.', $codeName, $actionTitle));
    nelo_redirect('playbooks.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO playbook_create] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to create playbook.'], 500);
    }
    nelo_flash('error', 'Failed to create playbook.');
    nelo_redirect('playbooks.php');
}
