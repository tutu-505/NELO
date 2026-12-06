<?php
declare(strict_types=1);

/**
 * Web-root Action Dispatcher (public/action.php).
 * Safely routes requests to backend endpoints in ../actions/ via strict allowlist
 * so web servers rooted at public/ never expose or 404 on ../actions/*.php.
 */

$action = trim((string)($_GET['do'] ?? ''));

$targetFile = match ($action) {
    'target_create'          => __DIR__ . '/../actions/target_create.php',
    'target_update'          => __DIR__ . '/../actions/target_update.php',
    'target_delete'          => __DIR__ . '/../actions/target_delete.php',
    'vuln_create'            => __DIR__ . '/../actions/vuln_create.php',
    'vuln_update_status'     => __DIR__ . '/../actions/vuln_update_status.php',
    'vuln_delete'            => __DIR__ . '/../actions/vuln_delete.php',
    'get_audit_logs'         => __DIR__ . '/../actions/get_audit_logs.php',
    'playbook_create'        => __DIR__ . '/../actions/playbook_create.php',
    'playbook_matrix_update' => __DIR__ . '/../actions/playbook_matrix_update.php',
    'export_csv'             => __DIR__ . '/../actions/export_csv.php',
    default                  => null,
};

if ($targetFile === null || !is_file($targetFile)) {
    http_response_code(404);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['ok' => false, 'error' => 'Unknown action endpoint.']);
    exit;
}

define('NELO_VIA_ROUTER', true);
require $targetFile;
