<?php

declare(strict_types=1);

/**
 * Wait for an isolated CI MySQL 8.4 container to accept TCP connections on
 * 127.0.0.1:3306 using the temporary root password passed via CI_ROOT_PASS.
 *
 * Exits 0 once SELECT 1 succeeds over TCP; exits 1 on timeout or missing env.
 */

$rootPass = getenv('CI_ROOT_PASS');
if (!is_string($rootPass) || $rootPass === '') {
    fwrite(STDERR, "ERROR: CI_ROOT_PASS environment variable is required.\n");
    exit(1);
}

$host = getenv('PATCHED_DB_HOST') ?: '127.0.0.1';
$port = (int) (getenv('PATCHED_DB_PORT') ?: '3306');
$maxAttempts = 45;
$sleepSeconds = 2;

for ($attempt = 1; $attempt <= $maxAttempts; $attempt++) {
    try {
        $dsn = sprintf('mysql:host=%s;port=%d;charset=utf8mb4', $host, $port);
        $pdo = new PDO($dsn, 'root', $rootPass, [
            PDO::ATTR_TIMEOUT => 2,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ]);
        $pdo->query('SELECT 1');
        echo "MySQL TCP readiness confirmed on attempt {$attempt}/{$maxAttempts}.\n";
        exit(0);
    } catch (Throwable $e) {
        if ($attempt < $maxAttempts) {
            sleep($sleepSeconds);
        }
    }
}

fwrite(STDERR, "ERROR: Timed out waiting for isolated MySQL 8.4 TCP readiness on {$host}:{$port}.\n");
exit(1);
