<?php
declare(strict_types=1);

/**
 * NELO Database Configuration & Hardened PDO Connection Factory.
 * Precedence: environment variables -> optional config/db.local.php -> defaults.
 */

if (!function_exists('nelo_db')) {
    function nelo_db(): PDO
    {
        static $pdo = null;
        if ($pdo instanceof PDO) {
            return $pdo;
        }

        $localConfig = [];
        $localFile = __DIR__ . '/db.local.php';
        if (is_file($localFile)) {
            $loaded = require $localFile;
            if (is_array($loaded)) {
                $localConfig = $loaded;
            }
        }

        $host = getenv('NELO_DB_HOST') ?: ($localConfig['host'] ?? '127.0.0.1');
        $port = getenv('NELO_DB_PORT') ?: ($localConfig['port'] ?? '3306');
        $name = getenv('NELO_DB_NAME') ?: ($localConfig['name'] ?? 'nelo_db');
        $user = getenv('NELO_DB_USER') ?: ($localConfig['user'] ?? 'root');
        $envPass = getenv('NELO_DB_PASS');
        $pass = $envPass !== false ? $envPass : ($localConfig['pass'] ?? '');

        $dsn = sprintf(
            'mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4',
            $host,
            $port,
            $name
        );

        $options = [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci, time_zone = '+00:00'",
        ];

        try {
            $pdo = new PDO($dsn, $user, (string)$pass, $options);
        } catch (PDOException $ex) {
            error_log('[NELO DB ERROR] ' . $ex->getMessage());
            throw new RuntimeException('Database connection failed. Verify MySQL service and schema setup.');
        }

        return $pdo;
    }
}
