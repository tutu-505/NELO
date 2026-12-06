<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

nelo_send_security_headers(false);
nelo_start_session();

try {
    $pdo = nelo_db();

    $where  = [];
    $params = [];

    $sev = trim((string)($_GET['severity'] ?? ''));
    if ($sev !== '' && in_array($sev, nelo_allowed_severities(), true)) {
        $where[]             = 'm.severity = :severity';
        $params[':severity'] = $sev;
    }

    $status = trim((string)($_GET['status'] ?? ''));
    if ($status !== '' && in_array($status, nelo_allowed_vuln_statuses(), true)) {
        $where[]           = 'm.status = :status';
        $params[':status'] = $status;
    }

    $targetId = filter_var($_GET['target_id'] ?? null, FILTER_VALIDATE_INT);
    if ($targetId && $targetId > 0) {
        $where[]              = 'm.target_id = :target_id';
        $params[':target_id'] = $targetId;
    }

    $search = trim((string)($_GET['q'] ?? ''));
    if ($search !== '') {
        $where[]      = '(m.title LIKE :q1 OR m.target_name LIKE :q2 OR m.host_addr LIKE :q3 OR COALESCE(m.cve_id, "") LIKE :q4)';
        $like         = '%' . $search . '%';
        $params[':q1'] = $like;
        $params[':q2'] = $like;
        $params[':q3'] = $like;
        $params[':q4'] = $like;
    }

    $sql = 'SELECT m.*,
                (
                    SELECT GROUP_CONCAT(CONCAT(p.code_name, ":", vp.status) ORDER BY p.code_name SEPARATOR " | ")
                    FROM vulnerability_playbook vp
                    INNER JOIN playbooks p ON p.id = vp.playbook_id
                    WHERE vp.vulnerability_id = m.id
                ) AS playbooks_summary
            FROM v_vulnerability_matrix m';

    if (!empty($where)) {
        $sql .= ' WHERE ' . implode(' AND ', $where);
    }
    $sql .= ' ORDER BY FIELD(m.severity, "Critical", "High", "Medium", "Low", "None"), m.cvss_score DESC, m.id ASC';

    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $rows = $stmt->fetchAll();

    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="nelo-vuln-patch-matrix-' . gmdate('Ymd-His') . '.csv"');

    $out = fopen('php://output', 'w');
    fputcsv($out, [
        'ID',
        'Target',
        'Host Address',
        'Risk Tier',
        'CVE ID',
        'Title',
        'CVSS 3.1 Score',
        'CVSS Vector',
        'Severity',
        'Status',
        'SLA State',
        'SLA Hours Remaining',
        'Playbooks',
        'Discovered At (UTC)',
        'SLA Due At (UTC)',
        'Resolved At (UTC)',
    ]);

    foreach ($rows as $row) {
        fputcsv($out, [
            nelo_csv_cell($row['id']),
            nelo_csv_cell($row['target_name']),
            nelo_csv_cell($row['host_addr']),
            nelo_csv_cell($row['risk_tier']),
            nelo_csv_cell($row['cve_id'] ?? ''),
            nelo_csv_cell($row['title']),
            nelo_csv_cell($row['cvss_score']),
            nelo_csv_cell($row['cvss_vector'] ?? ''),
            nelo_csv_cell($row['severity']),
            nelo_csv_cell($row['status']),
            nelo_csv_cell($row['sla_state']),
            nelo_csv_cell($row['sla_hours_remaining'] ?? ''),
            nelo_csv_cell($row['playbooks_summary'] ?? ''),
            nelo_csv_cell($row['discovered_at']),
            nelo_csv_cell($row['sla_due_at'] ?? ''),
            nelo_csv_cell($row['resolved_at'] ?? ''),
        ]);
    }
    fclose($out);
    exit;
} catch (Throwable $ex) {
    error_log('[NELO export_csv] ' . $ex->getMessage());
    http_response_code(500);
    exit('CSV export failed.');
}
