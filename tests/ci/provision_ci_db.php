<?php

declare(strict_types=1);

/**
 * Provision the non-root least-privilege CI database account (`dvwa_patched_app`)
 * against the ephemeral MySQL 8.4 container after schema-patched.sql import.
 *
 * Uses CI_ROOT_PASS and CI_APP_PASS strictly from environment variables and never
 * logs credential values. Refuses empty or template placeholder passwords.
 */

$rootPass = getenv('CI_ROOT_PASS');
$appPass = getenv('CI_APP_PASS');

if (!is_string($rootPass) || $rootPass === '' || !is_string($appPass) || $appPass === '') {
    fwrite(STDERR, "ERROR: CI_ROOT_PASS and CI_APP_PASS environment variables are required.\n");
    exit(1);
}

if ($appPass === 'CHANGE_ME_LOCAL_ONLY') {
    fwrite(STDERR, "ERROR: Placeholder password CHANGE_ME_LOCAL_ONLY is forbidden.\n");
    exit(1);
}

$host = getenv('PATCHED_DB_HOST') ?: '127.0.0.1';
$port = (int) (getenv('PATCHED_DB_PORT') ?: '3306');
$dbName = getenv('PATCHED_DB_NAME') ?: 'dvwa_patched';

$dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $host, $port, $dbName);
$pdo = new PDO($dsn, 'root', $rootPass, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);

$quotedPass = $pdo->quote($appPass);

$pdo->exec("DROP USER IF EXISTS 'dvwa_patched_app'@'%'");
$pdo->exec("CREATE USER 'dvwa_patched_app'@'%' IDENTIFIED WITH caching_sha2_password BY {$quotedPass}");
$pdo->exec("GRANT SELECT ON `{$dbName}`.`users` TO 'dvwa_patched_app'@'%'");
$pdo->exec("GRANT SELECT, INSERT ON `{$dbName}`.`guestbook` TO 'dvwa_patched_app'@'%'");
$pdo->exec('FLUSH PRIVILEGES');

echo "Provisioned non-root CI account 'dvwa_patched_app'@'%' with scoped table grants.\n";
