<?php

declare(strict_types=1);

/**
 * Isolated PDO database connector for patched endpoints.
 *
 * Precedence:
 *   1. Environment variables (PATCHED_DB_HOST, PATCHED_DB_PORT, PATCHED_DB_NAME,
 *      PATCHED_DB_USER, PATCHED_DB_PASS)
 *   2. Gitignored local config file (`patched/config/database.php`)
 *
 * Refuses placeholder passwords or root accounts to enforce least-privilege hygiene.
 */

/**
 * Create a hardened PDO connection to the isolated `dvwa_patched` schema.
 *
 * @throws RuntimeException When local configuration is missing or unsafe.
 * @throws PDOException     When MySQL connection fails.
 */
function patched_get_pdo(): PDO
{
    $config = [
        'host'     => getenv('PATCHED_DB_HOST') ?: '',
        'port'     => getenv('PATCHED_DB_PORT') ?: '',
        'database' => getenv('PATCHED_DB_NAME') ?: '',
        'username' => getenv('PATCHED_DB_USER') ?: '',
        'password' => getenv('PATCHED_DB_PASS') ?: '',
        'charset'  => 'utf8mb4',
    ];

    $localConfigFile = __DIR__ . '/database.php';
    if ($config['username'] === '' && is_file($localConfigFile)) {
        /** @var mixed $loaded */
        $loaded = require $localConfigFile;
        if (is_array($loaded)) {
            foreach (['host', 'port', 'database', 'username', 'password', 'charset'] as $key) {
                if (($config[$key] === '' || $config[$key] === false) && isset($loaded[$key])) {
                    $config[$key] = (string) $loaded[$key];
                }
            }
        }
    }

    if ($config['host'] === '') {
        $config['host'] = '127.0.0.1';
    }
    if ($config['port'] === '') {
        $config['port'] = '3306';
    }
    if ($config['database'] === '') {
        $config['database'] = 'dvwa_patched';
    }

    if (
        $config['username'] === ''
        || strtolower($config['username']) === 'root'
        || $config['password'] === ''
        || $config['password'] === 'CHANGE_ME_LOCAL_ONLY'
    ) {
        throw new RuntimeException(
            'Database configuration missing or unsafe. Configure PATCHED_DB_* env vars '
            . 'or a gitignored patched/config/database.php with a non-root least-privilege user.'
        );
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=%s',
        $config['host'],
        (int) $config['port'],
        $config['database'],
        $config['charset']
    );

    return new PDO($dsn, $config['username'], $config['password'], [
        // Native server-side prepared statements prevent emulation-layer edge cases.
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
}
