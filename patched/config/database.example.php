<?php

declare(strict_types=1);

/**
 * Copy this template to `patched/config/database.php` (gitignored) for local
 * integration testing, or configure PATCHED_DB_* environment variables instead.
 *
 * NEVER commit real passwords to version control.
 */
return [
    'host'     => '127.0.0.1',
    'port'     => 3306,
    'database' => 'dvwa_patched',
    'username' => 'dvwa_patched_app',
    'password' => 'CHANGE_ME_LOCAL_ONLY',
    'charset'  => 'utf8mb4',
];
