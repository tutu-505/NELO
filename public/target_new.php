<?php
declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../includes/helpers.php';

$pageTitle   = 'NELO // Targets & Risk Tiers';
$activePage  = 'targets';
$pageScripts = ['assets/js/dashboard.js'];

$dbError = null;
$targets = [];

try {
    $pdo = nelo_db();
    $targets = $pdo->query(
        'SELECT t.*,
                COUNT(v.id) AS total_vulns,
                SUM(CASE WHEN v.status IN ("Open", "In Progress") THEN 1 ELSE 0 END) AS active_vulns
         FROM targets t
         LEFT JOIN vulnerabilities v ON v.target_id = t.id
         GROUP BY t.id
         ORDER BY FIELD(t.risk_tier, "Critical", "High", "Medium", "Low"), t.name ASC'
    )->fetchAll();
} catch (Throwable $ex) {
    $dbError = $ex->getMessage();
}

require __DIR__ . '/../includes/header.php';
?>

<section class="page-head">
    <div class="page-title-wrap">
        <span class="page-kicker mono">ASSET INVENTORY &amp; RISK CLASSIFICATION</span>
        <h1 class="page-title">Managed Targets</h1>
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
            <span class="panel-title">Register New Asset Target</span>
            <span class="cell-sub mono">CSRF PROTECTED</span>
        </div>
        <div class="panel-body">
            <form action="action.php?do=target_create" method="POST" class="form-grid">
                <?= csrf_field() ?>
                <div class="field field-full">
                    <label for="target-name" class="field-label">Asset Name</label>
                    <input type="text" id="target-name" name="name" class="input mono" required maxlength="120" placeholder="e.g. edge-api-gw-02">
                </div>

                <div class="field field-full">
                    <label for="target-host" class="field-label">Host Address (IP / CIDR / FQDN)</label>
                    <input type="text" id="target-host" name="host_addr" class="input mono" required maxlength="255" placeholder="e.g. 10.20.0.48 or api.nelo.internal">
                </div>

                <div class="field field-full">
                    <label for="target-tier" class="field-label">Asset Risk Tier</label>
                    <select id="target-tier" name="risk_tier" class="select mono" required>
                        <option value="Critical">Critical (Crown Jewel / Public Edge)</option>
                        <option value="High" selected>High (Core Data / Internal Auth)</option>
                        <option value="Medium">Medium (Internal Services)</option>
                        <option value="Low">Low (Dev / Sandbox)</option>
                    </select>
                </div>

                <div class="field field-full">
                    <button type="submit" class="btn btn-primary">Register Asset Target</button>
                </div>
            </form>
        </div>
    </div>

    <div class="panel">
        <div class="panel-head">
            <span class="panel-title">Asset Registry &amp; Risk Tier Controls</span>
            <span class="cell-sub mono"><?= e((string)count($targets)) ?> ASSETS</span>
        </div>
        <div class="table-wrap">
            <table class="matrix-table">
                <thead>
                <tr>
                    <th>ID</th>
                    <th>Asset Name</th>
                    <th>Host Address</th>
                    <th>Findings</th>
                    <th>Risk Tier Adjustment</th>
                    <th>Actions</th>
                </tr>
                </thead>
                <tbody>
                <?php if (empty($targets)): ?>
                    <tr><td colspan="6" class="empty-state">No targets registered yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($targets as $t): ?>
                        <tr>
                            <td class="mono">#<?= e((string)$t['id']) ?></td>
                            <td>
                                <span class="cell-title-main"><?= e($t['name']) ?></span>
                                <span class="cell-sub mono">Added <?= e(substr((string)$t['created_at'], 0, 10)) ?></span>
                            </td>
                            <td class="mono"><?= e($t['host_addr']) ?></td>
                            <td class="mono">
                                <span class="badge"><?= e((string)(int)$t['active_vulns']) ?> active</span>
                                <span class="cell-sub">/ <?= e((string)(int)$t['total_vulns']) ?> total</span>
                            </td>
                            <td>
                                <form action="action.php?do=target_update" method="POST" class="row-actions">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="id" value="<?= e((string)$t['id']) ?>">
                                    <select name="risk_tier" class="inline-status-select" aria-label="Risk tier for <?= e($t['name']) ?>">
                                        <?php foreach (nelo_allowed_risk_tiers() as $tier): ?>
                                            <option value="<?= e($tier) ?>" <?= $t['risk_tier'] === $tier ? 'selected' : '' ?>><?= e($tier) ?></option>
                                        <?php endforeach; ?>
                                    </select>
                                    <button type="submit" class="btn btn-sm">Update</button>
                                </form>
                            </td>
                            <td>
                                <div class="row-actions">
                                    <a href="vuln_new.php?target_id=<?= e((string)$t['id']) ?>" class="btn btn-sm">+ Vuln</a>
                                    <form action="action.php?do=target_delete" method="POST" data-confirm-arm="true">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="id" value="<?= e((string)$t['id']) ?>">
                                        <button type="submit" class="btn btn-sm btn-danger">Del</button>
                                    </form>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
    </div>
</section>

<?php require __DIR__ . '/../includes/footer.php'; ?>
