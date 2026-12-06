<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(true);
nelo_start_session();

$limit = filter_var($_GET['limit'] ?? 30, FILTER_VALIDATE_INT, [
    'options' => ['default' => 30, 'min_range' => 1, 'max_range' => 200],
]);
$entityType = trim((string)($_GET['entity_type'] ?? ''));
$allowedTypes = ['target', 'vulnerability', 'playbook', 'patch_matrix', 'system'];

try {
    $pdo = nelo_db();

    if ($entityType !== '' && in_array($entityType, $allowedTypes, true)) {
        $stmt = $pdo->prepare(
            'SELECT id, user_action, entity_type, entity_id, description, actor_label, ip_address, timestamp
             FROM audit_logs
             WHERE entity_type = :etype
             ORDER BY timestamp DESC, id DESC
             LIMIT :lim'
        );
        $stmt->bindValue(':etype', $entityType, PDO::PARAM_STR);
        $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
        $stmt->execute();
    } else {
        $stmt = $pdo->prepare(
            'SELECT id, user_action, entity_type, entity_id, description, actor_label, ip_address, timestamp
             FROM audit_logs
             ORDER BY timestamp DESC, id DESC
             LIMIT :lim'
        );
        $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
        $stmt->execute();
    }

    $logs = $stmt->fetchAll();

    nelo_json_response([
        'ok'   => true,
        'logs' => $logs,
    ]);
} catch (Throwable $ex) {
    error_log('[NELO get_audit_logs] ' . $ex->getMessage());
    nelo_json_response(['ok' => false, 'error' => 'Unable to load audit logs.'], 500);
}
