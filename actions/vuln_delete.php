<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(nelo_is_json_request());
nelo_start_session();

$isJson = nelo_is_json_request();
nelo_require_post_csrf($isJson);

$input  = nelo_read_input();
$vulnId = filter_var($input['id'] ?? ($input['vulnerability_id'] ?? null), FILTER_VALIDATE_INT);

if (!$vulnId || $vulnId <= 0) {
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Valid vulnerability ID is required.'], 422);
    }
    nelo_flash('error', 'Valid vulnerability ID is required.');
    nelo_redirect('index.php');
}

try {
    $pdo = nelo_db();
    $pdo->beginTransaction();

    $find = $pdo->prepare(
        'SELECT v.id, v.cve_id, v.title, v.severity, v.cvss_score, t.name AS target_name
         FROM vulnerabilities v
         INNER JOIN targets t ON t.id = v.target_id
         WHERE v.id = :id FOR UPDATE'
    );
    $find->execute([':id' => $vulnId]);
    $vuln = $find->fetch();

    if (!$vuln) {
        $pdo->rollBack();
        if ($isJson) {
            nelo_json_response(['ok' => false, 'error' => 'Vulnerability not found.'], 404);
        }
        nelo_flash('error', 'Vulnerability not found.');
        nelo_redirect('index.php');
    }

    $del = $pdo->prepare('DELETE FROM vulnerabilities WHERE id = :id');
    $del->execute([':id' => $vulnId]);

    $cveTag = $vuln['cve_id'] ? ($vuln['cve_id'] . ' ') : '';
    nelo_log_audit(
        $pdo,
        'VULN_DELETED',
        'vulnerability',
        $vulnId,
        sprintf(
            'Removed vulnerability #%d %s"%s" (%s %.1f) on %s.',
            $vulnId,
            $cveTag,
            $vuln['title'],
            $vuln['severity'],
            (float)$vuln['cvss_score'],
            $vuln['target_name']
        )
    );

    $pdo->commit();

    if ($isJson) {
        nelo_json_response(['ok' => true, 'deleted_id' => $vulnId]);
    }

    nelo_flash('success', sprintf('Vulnerability #%d deleted and recorded in audit trail.', $vulnId));
    nelo_redirect('index.php');
} catch (Throwable $ex) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    error_log('[NELO vuln_delete] ' . $ex->getMessage());
    if ($isJson) {
        nelo_json_response(['ok' => false, 'error' => 'Failed to delete vulnerability.'], 500);
    }
    nelo_flash('error', 'Failed to delete vulnerability.');
    nelo_redirect('index.php');
}
