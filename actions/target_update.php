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
$name     = isset($input['name']) ? trim((string)$input['name']) : null;
$hostAddr = isset($input['host_addr']) ? trim((string)$input['host_addr']) : null;
$riskTier = trim((string)($input['risk_tier'] ?? ''));

if (!$targetId || $targetId <= 0 || !in_array($riskTier, nelo_allowed_risk_tiers(), true)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Valid target ID and risk tier are required.'], 422);
    }
    nelo_flash('error', 'Valid target ID and risk tier are required.');
    nelo_redirect('target_new.php');
}

if ($name !== null && ($name === '' || mb_strlen($name) > 120)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Target name must be 1-120 characters.'], 422);
    }
    nelo_flash('error', 'Target name must be 1-120 characters.');
    nelo_redirect('target_new.php');
}

if ($hostAddr !== null && !nelo_valid_host_addr($hostAddr)) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Invalid host address format.'], 422);
    }
    nelo_flash('error', 'Invalid host address format.');
    nelo_redirect('target_new.php');
}

try {
    $pdo = nelo_db();
    $pdo->beginTransaction();

    $find = $pdo->prepare('SELECT id, name, host_addr, risk_tier FROM targets WHERE id = :id FOR UPDATE');
    $find->execute([':id' => $targetId]);
    $existing = $find->fetch();

    if (!$existing) {
        $pdo->rollBack();
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => 'Target not found.'], 404);
        }
        nelo_flash('error', 'Target not found.');
        nelo_redirect('target_new.php');
    }

    $newName = $name ?? $existing['name'];
    $newHost = $hostAddr ?? $existing['host_addr'];

    if ($newHost !== $existing['host_addr']) {
        $dup = $pdo->prepare('SELECT id FROM targets WHERE host_addr = :host AND id <> :id LIMIT 1');
        $dup->execute([':host' => $newHost, ':id' => $targetId]);
        if ($dup->fetch()) {
            $pdo->rollBack();
            $msg = 'Another target already uses host address "' . $newHost . '".';
            if ($isJson) {
                nelo_json_response(['ok' => false, 'error' => $msg], 409);
            }
            nelo_flash('error', $msg);
            nelo_redirect('target_new.php');
        }
    }

    $upd = $pdo->prepare(
        'UPDATE targets SET name = :name, host_addr = :host, risk_tier = :tier WHERE id = :id'
    );
    $upd->execute([
        ':name' => $newName,
        ':host' => $newHost,
        ':tier' => $riskTier,
        ':id'   => $targetId,
    ]);

    if ($existing['risk_tier'] !== $riskTier) {
        nelo_log_audit(
            $pdo,
            'RISK_ADJUSTED',
            'target',
            $targetId,
            sprintf(
                'Adjusted risk tier for asset "%s" (%s) from %s to %s.',
                $newName,
                $newHost,
                $existing['risk_tier'],
                $riskTier
            )
        );
    } elseif ($existing['name'] !== $newName || $existing['host_addr'] !== $newHost) {
        nelo_log_audit(
            $pdo,
            'TARGET_UPDATED',
            'target',
            $targetId,
            sprintf('Updated asset #%d metadata to "%s" (%s).', $targetId, $newName, $newHost)
        );
    }

    $pdo->commit();

    if ($isJson) {
        nelo_json_response([
            'ok'     => true,
            'target' => ['id' => $targetId, 'name' => $newName, 'host_addr' => $newHost, 'risk_tier' => $riskTier],
        ]);
    }

    nelo_flash('success', sprintf('Updated target "%s" (%s risk tier).', $newName, $riskTier));
    nelo_redirect('target_new.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO target_update] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to update target.'], 500);
    }
    nelo_flash('error', 'Failed to update target.');
    nelo_redirect('target_new.php');
}
