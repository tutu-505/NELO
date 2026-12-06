<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

$pageTitle   = 'NELO // Vulnerability & Patch Matrix';
$activePage  = 'dashboard';
$pageScripts = ['assets/js/dashboard.js'];

$dbError   = null;
$vulns     = [];
$targets   = [];
$playbooks = [];
$auditLogs = [];

try {
    $pdo = nelo_db();

    $vulns = $pdo->query(
        'SELECT m.*, v.description
         FROM v_vulnerability_matrix m
         INNER JOIN vulnerabilities v ON v.id = m.id
         ORDER BY m.cvss_score DESC, m.id ASC'
    )->fetchAll();

    $pbMapRows = $pdo->query(
        'SELECT vp.vulnerability_id, vp.playbook_id, vp.status, vp.assigned_at, vp.updated_at,
                p.code_name, p.action_title, p.steps, p.owner_team
         FROM vulnerability_playbook vp
         INNER JOIN playbooks p ON p.id = vp.playbook_id
         ORDER BY p.code_name ASC'
    )->fetchAll();

    $pbByVuln = [];
    foreach ($pbMapRows as $row) {
        $vid = (int)$row['vulnerability_id'];
        $pbByVuln[$vid][] = $row;
    }

    foreach ($vulns as &$v) {
        $vid = (int)$v['id'];
        $v['id']                      = $vid;
        $v['target_id']               = (int)$v['target_id'];
        $v['cvss_score']              = (float)$v['cvss_score'];
        $v['playbook_count']          = (int)$v['playbook_count'];
        $v['verified_playbook_count'] = (int)$v['verified_playbook_count'];
        $v['playbooks']               = $pbByVuln[$vid] ?? [];

        $sla = nelo_sla_badge($v['severity'], $v['status'], $v['discovered_at'], $v['sla_due_at']);
        $v['sla_state']           = $sla['state'];
        $v['sla_label']           = $sla['label'];
        $v['sla_hours_remaining'] = $sla['hours_remaining'];
        $v['sla_css_class']       = $sla['css_class'];
    }
    unset($v);

    $targets = $pdo->query('SELECT id, name, host_addr, risk_tier FROM targets ORDER BY FIELD(risk_tier, "Critical", "High", "Medium", "Low"), name ASC')->fetchAll();
    $playbooks = $pdo->query('SELECT id, code_name, action_title, owner_team FROM playbooks ORDER BY code_name ASC')->fetchAll();
    $auditLogs = $pdo->query('SELECT id, user_action, entity_type, entity_id, description, actor_label, ip_address, timestamp FROM audit_logs ORDER BY timestamp DESC, id DESC LIMIT 25')->fetchAll();
} catch (Throwable $ex) {
    $dbError = $ex->getMessage();
}

$totalVulns     = count($vulns);
$critOpenCount  = count(array_filter($vulns, fn($v) => $v['severity'] === 'Critical' && !in_array($v['status'], ['Mitigated', 'Closed'], true)));
$activeCount    = count(array_filter($vulns, fn($v) => in_array($v['status'], ['Open', 'In Progress'], true)));
$breachedCount  = count(array_filter($vulns, fn($v) => $v['sla_state'] === 'BREACHED'));

$bootstrapJson = json_encode(
    [
        'vulns'     => $vulns,
        'playbooks' => $playbooks,
        'auditLogs' => $auditLogs,
    ],
    JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
);

require __DIR__ . '/../includes/header.php';
?>

<section class="page-head">
    <div class="page-title-wrap">
        <span class="page-kicker mono">CYBER EXPOSURE &amp; REMEDIATION CONTROL</span>
        <h1 class="page-title">Vulnerability &amp; Patch Matrix</h1>
    </div>
    <div class="page-actions">
        <a href="target_new.php" class="btn">+ Register Target</a>
        <a href="vuln_new.php" class="btn btn-primary">+ Log Vulnerability</a>
        <button type="button" id="btn-export-filtered-csv" class="btn">Export Filtered CSV</button>
        <a href="action.php?do=export_csv" class="btn">Full DB CSV</a>
        <button type="button" id="btn-print-report" class="btn">Print Report</button>
    </div>
</section>

<?php if ($dbError !== null): ?>
    <div class="flash-banner flash-error">
        <span class="flash-tag mono">DB OFFLINE</span>
        <span><?= e($dbError) ?> Import <code>database/schema.sql</code> into MySQL and verify <code>config/db.php</code>.</span>
    </div>
<?php endif; ?>

<!-- KPI Summary Strip -->
<section class="kpi-grid" aria-label="Security metrics overview">
    <div class="kpi-cell">
        <span class="kpi-label mono">Total Findings</span>
        <span id="kpi-total" class="kpi-value mono"><?= e((string)$totalVulns) ?></span>
        <span class="kpi-sub mono"><?= e((string)count($targets)) ?> managed assets</span>
    </div>
    <div class="kpi-cell kpi-crit">
        <span class="kpi-label mono">Active Critical</span>
        <span id="kpi-critical" class="kpi-value mono"><?= e((string)$critOpenCount) ?></span>
        <span class="kpi-sub mono">SLA threshold &lt; 48h</span>
    </div>
    <div class="kpi-cell">
        <span class="kpi-label mono">Open / In Progress</span>
        <span id="kpi-open" class="kpi-value mono"><?= e((string)$activeCount) ?></span>
        <span class="kpi-sub mono">Unresolved queue</span>
    </div>
    <div class="kpi-cell kpi-warn">
        <span class="kpi-label mono">SLA Breached</span>
        <span id="kpi-breached" class="kpi-value mono"><?= e((string)$breachedCount) ?></span>
        <span id="kpi-at-risk-sub" class="kpi-sub mono">Monitoring countdowns</span>
    </div>
    <div class="kpi-cell kpi-ok">
        <span class="kpi-label mono">Playbook Verification</span>
        <span id="kpi-verified" class="kpi-value mono">0/0</span>
        <span id="kpi-verified-pct" class="kpi-sub mono">0% patch verified</span>
    </div>
</section>

<!-- Analytics Strip -->
<section class="analytics-grid" aria-label="Exposure charts and SLA health">
    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">Severity Split</span>
            <span class="cell-sub mono">CVSS 3.1 MATRIX</span>
        </div>
        <div class="panel-body">
            <div id="sev-bar" class="sev-bar" aria-label="Severity distribution bar"></div>
            <div class="dist-list mono">
                <div class="dist-item"><span class="dist-label"><span class="swatch swatch-Critical"></span>Critical</span><span id="dist-count-Critical">0</span></div>
                <div class="dist-item"><span class="dist-label"><span class="swatch swatch-High"></span>High</span><span id="dist-count-High">0</span></div>
                <div class="dist-item"><span class="dist-label"><span class="swatch swatch-Medium"></span>Medium</span><span id="dist-count-Medium">0</span></div>
                <div class="dist-item"><span class="dist-label"><span class="swatch swatch-Low"></span>Low</span><span id="dist-count-Low">0</span></div>
            </div>
        </div>
    </div>

    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">14-Day Discovery vs Resolution Trend</span>
            <div class="chart-legend mono">
                <span><span class="swatch swatch-Discovered"></span> Discovered</span>
                <span><span class="swatch swatch-Resolved"></span> Resolved</span>
            </div>
        </div>
        <div class="panel-body">
            <svg id="trend-svg" class="chart-svg" viewBox="0 0 460 116" preserveAspectRatio="none" role="img" aria-label="14 day vulnerability trend"></svg>
        </div>
    </div>

    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">SLA &amp; Patch Readiness</span>
            <span class="cell-sub mono">LIVE</span>
        </div>
        <div class="panel-body">
            <div class="meter-list mono">
                <div class="meter-row">
                    <div class="meter-top"><span>SLA Breached</span><span id="meter-breach-lbl">0 (0%)</span></div>
                    <div class="meter-track"><div id="meter-breach" class="meter-fill meter-fill-crit"></div></div>
                </div>
                <div class="meter-row">
                    <div class="meter-top"><span>At Risk (&lt;24h)</span><span id="meter-risk-lbl">0 (0%)</span></div>
                    <div class="meter-track"><div id="meter-risk" class="meter-fill meter-fill-warn"></div></div>
                </div>
                <div class="meter-row">
                    <div class="meter-top"><span>On Track</span><span id="meter-ontrack-lbl">0 (0%)</span></div>
                    <div class="meter-track"><div id="meter-ontrack" class="meter-fill meter-fill-info"></div></div>
                </div>
                <div class="meter-row">
                    <div class="meter-top"><span>Playbooks Verified</span><span id="meter-patch-lbl">0 (0%)</span></div>
                    <div class="meter-track"><div id="meter-patch" class="meter-fill meter-fill-ok"></div></div>
                </div>
            </div>
        </div>
    </div>
</section>

<!-- Main Workspace: Filterable Matrix + Live Audit Log Stream -->
<section class="workspace-split">
    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">Vulnerability &amp; Remediation Matrix</span>
            <span id="matrix-visible-count" class="cell-sub mono">0 / 0 ROWS</span>
        </div>

        <div class="filter-bar">
            <div class="filter-group">
                <input type="search" id="filter-search" class="input input-sm filter-search mono" placeholder="Search CVE, title, host, playbook...">
                <div id="filter-severity-pills" class="pill-toggle-group" role="group" aria-label="Severity filter">
                    <button type="button" class="pill-btn is-active" data-sev="ALL">ALL</button>
                    <button type="button" class="pill-btn" data-sev="Critical">CRIT</button>
                    <button type="button" class="pill-btn" data-sev="High">HIGH</button>
                    <button type="button" class="pill-btn" data-sev="Medium">MED</button>
                    <button type="button" class="pill-btn" data-sev="Low">LOW</button>
                </div>
            </div>
            <div class="filter-group">
                <select id="filter-status" class="select select-sm mono" aria-label="Status filter">
                    <option value="ALL">Status: ALL</option>
                    <option value="Open">Open</option>
                    <option value="In Progress">In Progress</option>
                    <option value="Mitigated">Mitigated</option>
                    <option value="Closed">Closed</option>
                </select>
                <select id="filter-sla" class="select select-sm mono" aria-label="SLA filter">
                    <option value="ALL">SLA: ALL</option>
                    <option value="BREACHED">BREACHED</option>
                    <option value="AT_RISK">AT RISK (&lt;24h)</option>
                    <option value="ON_TRACK">ON TRACK</option>
                    <option value="RESOLVED">RESOLVED</option>
                </select>
                <select id="filter-target" class="select select-sm mono" aria-label="Target filter">
                    <option value="ALL">Target: ALL</option>
                    <?php foreach ($targets as $t): ?>
                        <option value="<?= e((string)$t['id']) ?>"><?= e($t['name']) ?></option>
                    <?php endforeach; ?>
                </select>
                <button type="button" id="filter-reset" class="btn btn-sm">Reset</button>
            </div>
        </div>

        <div class="table-wrap">
            <table class="matrix-table">
                <thead>
                <tr>
                    <th class="is-sortable" data-sort="id">ID / Disc</th>
                    <th>Asset Target</th>
                    <th>Vulnerability &amp; Vector</th>
                    <th class="is-sortable" data-sort="cvss_score">CVSS / Sev</th>
                    <th class="is-sortable" data-sort="sla">SLA</th>
                    <th>Workflow Status</th>
                    <th>Playbooks (M:N)</th>
                    <th>Actions</th>
                </tr>
                </thead>
                <tbody id="matrix-tbody">
                <tr>
                    <td colspan="8" class="empty-state">Initializing matrix telemetry...</td>
                </tr>
                </tbody>
            </table>
        </div>
    </div>

    <aside class="panel audit-column" aria-label="Operational audit log stream">
        <div class="panel-head">
            <span class="panel-title">Operational Audit Log</span>
            <button type="button" id="btn-refresh-audit" class="btn btn-sm">Refresh</button>
        </div>
        <div id="audit-feed" class="audit-feed">
            <div class="empty-state">Loading audit trail...</div>
        </div>
    </aside>
</section>

<!-- Patch Matrix & Risk Inspector Drawer -->
<div id="matrix-drawer-backdrop" class="drawer-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
    <div class="drawer-panel">
        <div class="drawer-head">
            <div>
                <div class="page-kicker mono" id="drawer-subtitle">ASSET // CVE</div>
                <h2 class="page-title" id="drawer-title">Vulnerability Inspector</h2>
            </div>
            <button type="button" id="drawer-close-btn" class="btn btn-sm">Close [ESC]</button>
        </div>
        <div class="drawer-body">
            <div>
                <h3 class="drawer-section-title">Technical Summary</h3>
                <p id="drawer-desc" class="audit-desc"></p>
            </div>

            <div class="detail-kv-grid mono">
                <div class="detail-kv"><span class="detail-kv-label">CVSS / SEVERITY</span><span id="drawer-cvss">-</span></div>
                <div class="detail-kv"><span class="detail-kv-label">SLA STATE</span><span id="drawer-sla">-</span></div>
                <div class="detail-kv"><span class="detail-kv-label">CVSS VECTOR</span><span id="drawer-vector">-</span></div>
                <div class="detail-kv"><span class="detail-kv-label">DISCOVERED (UTC)</span><span id="drawer-discovered">-</span></div>
            </div>

            <div>
                <h3 class="drawer-section-title">Risk Adjustment (Logged to Audit)</h3>
                <div class="filter-group">
                    <select id="drawer-risk-severity" class="select select-sm mono" aria-label="Adjust severity">
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                        <option value="None">None</option>
                    </select>
                    <input type="number" id="drawer-risk-score" class="input input-sm mono" min="0" max="10" step="0.1" aria-label="Adjust CVSS score">
                    <button type="button" id="drawer-risk-save-btn" class="btn btn-sm btn-primary">Apply Risk Update</button>
                </div>
            </div>

            <div>
                <h3 class="drawer-section-title">Assigned Playbooks (M:N Patch Matrix)</h3>
                <div id="drawer-playbook-list" class="meter-list"></div>
            </div>

            <div>
                <h3 class="drawer-section-title">Attach Additional Playbook</h3>
                <div class="filter-group">
                    <select id="drawer-assign-playbook" class="select select-sm mono" aria-label="Select playbook to attach"></select>
                    <button type="button" id="drawer-assign-btn" class="btn btn-sm btn-primary">Link Playbook</button>
                </div>
            </div>
        </div>
    </div>
</div>

<script type="application/json" id="nelo-bootstrap"><?= $bootstrapJson ?: '{}' ?></script>

<?php require __DIR__ . '/../includes/footer.php'; ?>
