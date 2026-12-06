<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

$pageTitle   = 'NELO // Log Vulnerability & CVSS 3.1';
$activePage  = 'vuln_new';
$pageScripts = ['assets/js/cvss_calc.js'];

$preselectedTarget = filter_var($_GET['target_id'] ?? null, FILTER_VALIDATE_INT) ?: 0;
$dbError   = null;
$targets   = [];
$playbooks = [];

try {
    $pdo = nelo_db();
    $targets   = $pdo->query('SELECT id, name, host_addr, risk_tier FROM targets ORDER BY FIELD(risk_tier, "Critical", "High", "Medium", "Low"), name ASC')->fetchAll();
    $playbooks = $pdo->query('SELECT id, code_name, action_title, owner_team FROM playbooks ORDER BY code_name ASC')->fetchAll();
} catch (Throwable $ex) {
    $dbError = $ex->getMessage();
}

require __DIR__ . '/../includes/header.php';
?>

<section class="page-head">
    <div class="page-title-wrap">
        <span class="page-kicker mono">TRANSACTION-SAFE REGISTRATION &amp; CVSS 3.1 SCORING</span>
        <h1 class="page-title">Log Vulnerability Finding</h1>
    </div>
    <div class="page-actions">
        <a href="index.php" class="btn">&larr; Back to Matrix</a>
        <a href="target_new.php" class="btn">+ New Target</a>
    </div>
</section>

<?php if ($dbError !== null): ?>
    <div class="flash-banner flash-error">
        <span class="flash-tag mono">DB ERROR</span>
        <span><?= e($dbError) ?></span>
    </div>
<?php endif; ?>

<section class="vuln-create-layout">
    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">Finding Details &amp; Playbook Mapping (M:N)</span>
            <span class="cell-sub mono">ACID TRANSACTION</span>
        </div>
        <div class="panel-body">
            <form action="action.php?do=vuln_create" method="POST" class="form-grid">
                <?= csrf_field() ?>

                <div class="field field-full">
                    <label for="vuln-target" class="field-label">Target Asset</label>
                    <select id="vuln-target" name="target_id" class="select mono" required>
                        <option value="">-- Select Target Asset --</option>
                        <?php foreach ($targets as $t): ?>
                            <option value="<?= e((string)$t['id']) ?>" <?= (int)$t['id'] === $preselectedTarget ? 'selected' : '' ?>>
                                [<?= e($t['risk_tier']) ?>] <?= e($t['name']) ?> (<?= e($t['host_addr']) ?>)
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="field">
                    <label for="vuln-cve" class="field-label">CVE Identifier (Optional)</label>
                    <input type="text" id="vuln-cve" name="cve_id" class="input mono" maxlength="32" placeholder="CVE-2026-12345">
                </div>

                <div class="field">
                    <label for="vuln-status" class="field-label">Initial Workflow Status</label>
                    <select id="vuln-status" name="status" class="select mono" required>
                        <option value="Open" selected>Open</option>
                        <option value="In Progress">In Progress</option>
                        <option value="Mitigated">Mitigated</option>
                        <option value="Closed">Closed</option>
                    </select>
                </div>

                <div class="field field-full">
                    <label for="vuln-title" class="field-label">Vulnerability Title</label>
                    <input type="text" id="vuln-title" name="title" class="input" required maxlength="200" placeholder="e.g. Unauthenticated SSRF in Webhook Dispatcher">
                </div>

                <div class="field field-full">
                    <label for="vuln-desc" class="field-label">Technical Description &amp; Reproduction</label>
                    <textarea id="vuln-desc" name="description" class="textarea" required placeholder="Detail affected endpoint, root cause, exploit path, and blast radius..."></textarea>
                </div>

                <div class="field">
                    <label for="cvss_score" class="field-label">CVSS 3.1 Score (0.0 - 10.0)</label>
                    <input type="number" id="cvss_score" name="cvss_score" class="input mono" min="0.0" max="10.0" step="0.1" value="9.1" required>
                </div>

                <div class="field">
                    <label for="severity" class="field-label">Severity Tier</label>
                    <select id="severity" name="severity" class="select mono" required>
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                        <option value="None">None</option>
                    </select>
                </div>

                <div class="field field-full">
                    <label for="cvss_vector" class="field-label">CVSS 3.1 Vector String</label>
                    <input type="text" id="cvss_vector" name="cvss_vector" class="input mono" maxlength="128" value="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N">
                    <span class="field-hint mono">Synced automatically with the interactive CVSS 3.1 Calculator. Server validates math on submit.</span>
                </div>

                <div class="field field-full">
                    <span class="field-label">Attach Remediation Playbooks (M:N Patch Matrix)</span>
                    <div class="playbook-check-grid">
                        <?php foreach ($playbooks as $pb): ?>
                            <label class="pb-check-card">
                                <input type="checkbox" name="playbook_ids[]" value="<?= e((string)$pb['id']) ?>">
                                <div>
                                    <div class="mono"><strong><?= e($pb['code_name']) ?></strong> <span class="badge"><?= e($pb['owner_team']) ?></span></div>
                                    <div class="cell-sub"><?= e($pb['action_title']) ?></div>
                                </div>
                            </label>
                        <?php endforeach; ?>
                    </div>
                </div>

                <div class="field field-full">
                    <button type="submit" class="btn btn-primary">Commit Vulnerability &amp; Link Playbooks</button>
                </div>
            </form>
        </div>
    </div>

    <div class="panel" id="cvss-calculator">
        <div class="panel-head">
            <span class="panel-title">Interactive CVSS 3.1 Base Score Calculator</span>
            <span id="cvss-sla-preview" class="badge sla-breached mono">SLA &lt; 48 HOURS</span>
        </div>
        <div class="panel-body">
            <div class="cvss-score-banner">
                <div>
                    <div class="kpi-label mono">CALCULATED BASE SCORE</div>
                    <div class="row-actions">
                        <span id="cvss-live-score" class="cvss-big-num">9.1</span>
                        <span id="cvss-live-severity" class="badge sev-Critical">CRITICAL</span>
                    </div>
                </div>
                <div class="mono cell-sub">
                    <div>IMPACT SUBSCORE: <strong id="cvss-sub-impact">5.2</strong></div>
                    <div>EXPLOITABILITY: <strong id="cvss-sub-exploit">3.9</strong></div>
                </div>
            </div>

            <div class="cvss-metrics-grid">
                <div class="metric-box">
                    <span class="metric-title">Attack Vector (AV)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="AV" data-val="N">Network (N)</button>
                        <button type="button" class="metric-btn" data-metric="AV" data-val="A">Adjacent (A)</button>
                        <button type="button" class="metric-btn" data-metric="AV" data-val="L">Local (L)</button>
                        <button type="button" class="metric-btn" data-metric="AV" data-val="P">Physical (P)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">Attack Complexity (AC)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="AC" data-val="L">Low (L)</button>
                        <button type="button" class="metric-btn" data-metric="AC" data-val="H">High (H)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">Privileges Required (PR)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="PR" data-val="N">None (N)</button>
                        <button type="button" class="metric-btn" data-metric="PR" data-val="L">Low (L)</button>
                        <button type="button" class="metric-btn" data-metric="PR" data-val="H">High (H)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">User Interaction (UI)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="UI" data-val="N">None (N)</button>
                        <button type="button" class="metric-btn" data-metric="UI" data-val="R">Required (R)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">Scope (S)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="S" data-val="U">Unchanged (U)</button>
                        <button type="button" class="metric-btn" data-metric="S" data-val="C">Changed (C)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">Confidentiality (C)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="C" data-val="N">None (N)</button>
                        <button type="button" class="metric-btn" data-metric="C" data-val="L">Low (L)</button>
                        <button type="button" class="metric-btn" data-metric="C" data-val="H">High (H)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">Integrity (I)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="I" data-val="N">None (N)</button>
                        <button type="button" class="metric-btn" data-metric="I" data-val="L">Low (L)</button>
                        <button type="button" class="metric-btn" data-metric="I" data-val="H">High (H)</button>
                    </div>
                </div>

                <div class="metric-box">
                    <span class="metric-title">Availability (A)</span>
                    <div class="metric-options">
                        <button type="button" class="metric-btn" data-metric="A" data-val="N">None (N)</button>
                        <button type="button" class="metric-btn" data-metric="A" data-val="L">Low (L)</button>
                        <button type="button" class="metric-btn" data-metric="A" data-val="H">High (H)</button>
                    </div>
                </div>
            </div>
        </div>
    </div>
</section>

<?php require __DIR__ . '/../includes/footer.php'; ?>
