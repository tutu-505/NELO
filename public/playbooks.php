<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

$pageTitle   = 'NELO // Playbooks & Patch Matrix';
$activePage  = 'playbooks';
$pageScripts = ['assets/js/dashboard.js'];

$dbError   = null;
$playbooks = [];
$linksByPb = [];

try {
    $pdo = nelo_db();
    $playbooks = $pdo->query('SELECT * FROM playbooks ORDER BY code_name ASC')->fetchAll();

    $links = $pdo->query(
        'SELECT vp.playbook_id, vp.vulnerability_id, vp.status AS patch_status, vp.assigned_at,
                v.title, v.cve_id, v.severity, v.cvss_score, v.status AS vuln_status,
                t.name AS target_name
         FROM vulnerability_playbook vp
         INNER JOIN vulnerabilities v ON v.id = vp.vulnerability_id
         INNER JOIN targets t ON t.id = v.target_id
         ORDER BY v.cvss_score DESC, v.id ASC'
    )->fetchAll();

    foreach ($links as $row) {
        $linksByPb[(int)$row['playbook_id']][] = $row;
    }
} catch (Throwable $ex) {
    $dbError = $ex->getMessage();
}

require __DIR__ . '/../includes/header.php';
?>

<section class="page-head">
    <div class="page-title-wrap">
        <span class="page-kicker mono">M:N REMEDIATION RUNBOOKS &amp; VERIFICATION STATE</span>
        <h1 class="page-title">Playbooks &amp; Patch Matrix</h1>
    </div>
    <div class="page-actions">
        <a href="index.php" class="btn">&larr; Back to Matrix</a>
        <a href="vuln_new.php" class="btn btn-primary">+ Log Vulnerability</a>
    </div>
</section>

<?php if ($dbError !== null): ?>
    <div class="flash-banner flash-error">
        <span class="flash-tag mono">DB ERROR</span>
        <span><?= e($dbError) ?></span>
    </div>
<?php endif; ?>

<section class="two-col-layout">
    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">Author Remediation Playbook</span>
            <span class="cell-sub mono">RUNBOOK</span>
        </div>
        <div class="panel-body">
            <form action="action.php?do=playbook_create" method="POST" class="form-grid">
                <?= csrf_field() ?>
                <div class="field">
                    <label for="pb-code" class="field-label">Code Name</label>
                    <input type="text" id="pb-code" name="code_name" class="input mono" required maxlength="40" placeholder="PB-K8S-007">
                </div>
                <div class="field">
                    <label for="pb-team" class="field-label">Owner Team</label>
                    <input type="text" id="pb-team" name="owner_team" class="input mono" required maxlength="80" placeholder="Platform-Eng">
                </div>
                <div class="field field-full">
                    <label for="pb-title" class="field-label">Action Title</label>
                    <input type="text" id="pb-title" name="action_title" class="input" required maxlength="180" placeholder="Patch Container Runtime & Enforce Pod Security Admission">
                </div>
                <div class="field field-full">
                    <label for="pb-steps" class="field-label">Execution Steps</label>
                    <textarea id="pb-steps" name="steps" class="textarea mono" required placeholder="1. Drain node cleanly&#10;2. Upgrade runtime package&#10;3. Verify baseline admission policy"></textarea>
                </div>
                <div class="field field-full">
                    <button type="submit" class="btn btn-primary">Register Playbook</button>
                </div>
            </form>
        </div>
    </div>

    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">Playbook Reverse M:N Matrix</span>
            <span class="cell-sub mono"><?= e((string)count($playbooks)) ?> PLAYBOOKS</span>
        </div>
        <div class="panel-body meter-list">
            <?php if (empty($playbooks)): ?>
                <div class="empty-state">No playbooks defined.</div>
            <?php else: ?>
                <?php foreach ($playbooks as $pb): ?>
                    <?php $mapped = $linksByPb[(int)$pb['id']] ?? []; ?>
                    <div class="pb-map-card">
                        <div class="pb-map-head">
                            <div>
                                <span class="mono"><strong><?= e($pb['code_name']) ?></strong></span>
                                <span class="badge"><?= e($pb['owner_team']) ?></span>
                                <div class="cell-title-main"><?= e($pb['action_title']) ?></div>
                            </div>
                            <span class="badge mono"><?= e((string)count($mapped)) ?> VULNS</span>
                        </div>
                        <pre class="pb-steps-pre"><?= e($pb['steps']) ?></pre>
                        <?php if (!empty($mapped)): ?>
                            <div class="table-wrap">
                                <table class="matrix-table">
                                    <thead>
                                    <tr>
                                        <th>Vuln</th>
                                        <th>Target</th>
                                        <th>Sev</th>
                                        <th>Patch State</th>
                                    </tr>
                                    </thead>
                                    <tbody>
                                    <?php foreach ($mapped as $m): ?>
                                        <tr>
                                            <td>
                                                <span class="mono">#<?= e((string)$m['vulnerability_id']) ?></span>
                                                <?php if (!empty($m['cve_id'])): ?>
                                                    <span class="cell-cve mono"><?= e($m['cve_id']) ?></span>
                                                <?php endif; ?>
                                                <span><?= e($m['title']) ?></span>
                                            </td>
                                            <td class="mono"><?= e($m['target_name']) ?></td>
                                            <td><span class="badge sev-<?= e($m['severity']) ?>"><?= e($m['severity']) ?> <?= e(number_format((float)$m['cvss_score'], 1)) ?></span></td>
                                            <td>
                                                <form action="action.php?do=playbook_matrix_update" method="POST" class="row-actions">
                                                    <?= csrf_field() ?>
                                                    <input type="hidden" name="mode" value="update_status">
                                                    <input type="hidden" name="vulnerability_id" value="<?= e((string)$m['vulnerability_id']) ?>">
                                                    <input type="hidden" name="playbook_id" value="<?= e((string)$pb['id']) ?>">
                                                    <select name="status" class="inline-status-select" aria-label="Patch status">
                                                        <?php foreach (nelo_allowed_playbook_statuses() as $pst): ?>
                                                            <option value="<?= e($pst) ?>" <?= $m['patch_status'] === $pst ? 'selected' : '' ?>><?= e($pst) ?></option>
                                                        <?php endforeach; ?>
                                                    </select>
                                                    <button type="submit" class="btn btn-sm">Save</button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>
    </div>
</section>

<?php require __DIR__ . '/../includes/footer.php'; ?>
