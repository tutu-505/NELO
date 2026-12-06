<?php
declare(strict_types=1);
$pageScripts = $pageScripts ?? [];
?>
    </main>

    <footer class="nelo-footer mono">
        <span>NELO // VULNERABILITY &amp; PATCH MATRIX v1.0</span>
        <span>ENGINE: PDO PREPARED &bull; CSRF HARDENED &bull; STRICT CSP &bull; UTC</span>
    </footer>
</div>

<?php foreach ($pageScripts as $scriptSrc): ?>
    <script src="<?= e($scriptSrc) ?>" defer></script>
<?php endforeach; ?>
</body>
</html>
