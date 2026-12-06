<?php
declare(strict_types=1);

require_once __DIR__ . '/helpers.php';

nelo_send_security_headers(false);
nelo_start_session();

$pageTitle  = $pageTitle ?? 'NELO // Vulnerability & Patch Matrix';
$activePage = $activePage ?? 'dashboard';
$csrfToken  = csrf_token();
$flashes    = nelo_consume_flashes();
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="csrf-token" content="<?= e($csrfToken) ?>">
    <title><?= e($pageTitle) ?></title>
    <link rel="stylesheet" href="assets/css/style.css">
</head>
<body>
<div class="nelo-shell">
    <header class="nelo-topbar">
        <div class="topbar-left">
            <a href="index.php" class="brand-lockup">
                <span class="brand-mark" aria-hidden="true">N</span>
                <span class="brand-name">NELO</span>
                <span class="brand-sub mono">VULN &amp; PATCH MATRIX</span>
            </a>
            <nav class="topbar-nav" aria-label="Primary navigation">
                <a href="index.php" class="nav-link <?= $activePage === 'dashboard' ? 'is-active' : '' ?>">
                    <span class="nav-idx mono">01</span> MATRIX
                </a>
                <a href="target_new.php" class="nav-link <?= $activePage === 'targets' ? 'is-active' : '' ?>">
                    <span class="nav-idx mono">02</span> TARGETS
                </a>
                <a href="vuln_new.php" class="nav-link <?= $activePage === 'vuln_new' ? 'is-active' : '' ?>">
                    <span class="nav-idx mono">03</span> LOG VULN
                </a>
                <a href="playbooks.php" class="nav-link <?= $activePage === 'playbooks' ? 'is-active' : '' ?>">
                    <span class="nav-idx mono">04</span> PLAYBOOKS
                </a>
            </nav>
        </div>
        <div class="topbar-right mono">
            <span class="sys-pill"><span class="dot-live"></span>UTC <?= e(gmdate('Y-m-d H:i')) ?></span>
            <span class="sys-pill sys-pill-muted">SLA: CRIT&lt;48H / HIGH&lt;7D</span>
        </div>
    </header>

    <?php if (!empty($flashes)): ?>
        <div class="flash-stack" role="status" aria-live="polite">
            <?php foreach ($flashes as $flash): ?>
                <div class="flash-banner flash-<?= e($flash['type']) ?>">
                    <span class="flash-tag mono"><?= e(strtoupper($flash['type'])) ?></span>
                    <span><?= e($flash['message']) ?></span>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <main class="nelo-main">
