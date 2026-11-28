<?php

declare(strict_types=1);

/**
 * CI Database Least-Privilege Verification Helper (M-01 Hardened)
 *
 * Connects using the runtime non-root application account via patched_get_pdo()
 * (never root) and verifies:
 *   1. Non-root CURRENT_USER() identity (`PRIV-00`).
 *   2. Expected positive grants: SELECT users, SELECT guestbook, INSERT guestbook (`PRIV-01`..`PRIV-03`).
 *   3. Expected denials checked via specific MySQL access-denied driver error codes
 *      (1044/1045/1142/1143/1227) rather than SQLSTATE 42000 alone, ensuring syntax
 *      errors (e.g. 1064) are never misclassified as permission denials (`PRIV-04`..`PRIV-06`).
 *   4. Authoritative grant policy verification via SHOW GRANTS FOR CURRENT_USER() (`PRIV-07`),
 *      proving global FILE, UPDATE, DELETE, DROP, ALL PRIVILEGES, and wildcard data grants
 *      are absent — addressing Docker mysql:8.4 secure_file_priv masking on LOAD_FILE().
 *   5. Runtime LOAD_FILE('/etc/passwd') verification documented with secure_file_priv caveat (`PRIV-08`).
 */

require_once dirname(__DIR__, 2) . '/patched/config/db_connect.php';

/**
 * Expected MySQL access-denied error numbers (driver-specific errorInfo[1]):
 *   1044 = ER_DBACCESS_DENIED_ERROR
 *   1045 = ER_ACCESS_DENIED_ERROR
 *   1142 = ER_TABLEACCESS_DENIED_ERROR (UPDATE/DELETE/DROP/SELECT command denied)
 *   1143 = ER_COLUMNACCESS_DENIED_ERROR
 *   1227 = ER_SPECIFIC_ACCESS_DENIED_ERROR
 */
const MYSQL_ACCESS_DENIED_CODES = [1044, 1045, 1142, 1143, 1227];

/**
 * Determine whether a PDOException represents an actual MySQL privilege denial
 * rather than a syntax error (1064) or unrelated failure.
 *
 * @return array{denied: bool, category: string, driver_code: int, sql_state: string}
 */
function classify_mysql_exception(PDOException $e): array
{
    $errorInfo = $e->errorInfo ?? [];
    $sqlState = is_string($errorInfo[0] ?? null) && $errorInfo[0] !== ''
        ? $errorInfo[0]
        : (string) $e->getCode();
    $driverCode = is_int($errorInfo[1] ?? null)
        ? $errorInfo[1]
        : (is_numeric($errorInfo[1] ?? null) ? (int) $errorInfo[1] : 0);
    $msg = $e->getMessage();

    if ($driverCode === 1064) {
        return [
            'denied'      => false,
            'category'    => 'syntax_error',
            'driver_code' => $driverCode,
            'sql_state'   => $sqlState,
        ];
    }

    $isDeniedCode = in_array($driverCode, MYSQL_ACCESS_DENIED_CODES, true);
    $hasDeniedPhrase = (
        stripos($msg, 'command denied') !== false
        || stripos($msg, 'Access denied for user') !== false
    );

    if ($isDeniedCode || ($driverCode === 0 && $hasDeniedPhrase && $sqlState === '42000')) {
        return [
            'denied'      => true,
            'category'    => 'access_denied',
            'driver_code' => $driverCode,
            'sql_state'   => $sqlState,
        ];
    }

    return [
        'denied'      => false,
        'category'    => 'unrelated_error',
        'driver_code' => $driverCode,
        'sql_state'   => $sqlState,
    ];
}

/**
 * Execute a SQL operation expected to be denied by MySQL privileges.
 *
 * @param callable(PDO):void $operation
 * @return array{denied: bool, detail: string}
 */
function expect_denied(PDO $pdo, callable $operation): array
{
    try {
        $operation($pdo);
        return ['denied' => false, 'detail' => 'UNEXPECTED SUCCESS — statement was permitted'];
    } catch (PDOException $e) {
        $info = classify_mysql_exception($e);
        if ($info['denied']) {
            return [
                'denied' => true,
                'detail' => sprintf('SQLSTATE %s / MySQL %d (access denied as expected)', $info['sql_state'], $info['driver_code']),
            ];
        }
        return [
            'denied' => false,
            'detail' => sprintf('SQLSTATE %s / MySQL %d (%s — NOT a privilege denial)', $info['sql_state'], $info['driver_code'], $info['category']),
        ];
    }
}

/**
 * Verify that SHOW GRANTS FOR CURRENT_USER() strictly matches the least-privilege policy.
 *
 * @param array<int, string> $grantLines
 * @return array{ok: bool, detail: string}
 */
function audit_grant_lines(array $grantLines, string $dbName = 'dvwa_patched'): array
{
    if ($grantLines === []) {
        return ['ok' => false, 'detail' => 'SHOW GRANTS returned no rows'];
    }

    $sawUsageOnly = false;
    $sawUsersSelect = false;
    $sawGuestbookSelectInsert = false;
    $violations = [];

    foreach ($grantLines as $line) {
        $normalized = preg_replace('/\s+/', ' ', trim($line)) ?? trim($line);

        // Forbidden global/table privileges regardless of target
        if (preg_match('/\b(ALL PRIVILEGES|UPDATE|DELETE|DROP|ALTER|CREATE|FILE|SUPER|GRANT OPTION|PROCESS|SHUTDOWN|RELOAD)\b/i', $normalized) === 1) {
            $violations[] = "Forbidden privilege in grant: {$normalized}";
            continue;
        }

        if (preg_match('/^GRANT USAGE ON \*\.\* TO /i', $normalized) === 1) {
            $sawUsageOnly = true;
            continue;
        }

        if (preg_match('/^GRANT SELECT ON `' . preg_quote($dbName, '/') . '`\.`users` TO /i', $normalized) === 1) {
            $sawUsersSelect = true;
            continue;
        }

        if (preg_match('/^GRANT SELECT, INSERT ON `' . preg_quote($dbName, '/') . '`\.`guestbook` TO /i', $normalized) === 1) {
            $sawGuestbookSelectInsert = true;
            continue;
        }

        $violations[] = "Unexpected grant line: {$normalized}";
    }

    if (!$sawUsageOnly) {
        $violations[] = 'Missing baseline GRANT USAGE ON *.*';
    }
    if (!$sawUsersSelect) {
        $violations[] = "Missing expected GRANT SELECT ON `{$dbName}`.`users`";
    }
    if (!$sawGuestbookSelectInsert) {
        $violations[] = "Missing expected GRANT SELECT, INSERT ON `{$dbName}`.`guestbook`";
    }

    if ($violations !== []) {
        return ['ok' => false, 'detail' => implode('; ', $violations)];
    }

    return [
        'ok'     => true,
        'detail' => "Verified exact grants: USAGE ON *.*, SELECT ON `{$dbName}`.`users`, SELECT+INSERT ON `{$dbName}`.`guestbook` (no FILE/UPDATE/DELETE/DROP)",
    ];
}

/**
 * Record one privilege assertion and write structured result row.
 *
 * @param array<int, array{id: string, objective: string, status: string, detail: string}> $results
 */
function append_priv_result(
    array &$results,
    int &$passed,
    int &$failed,
    string $id,
    string $objective,
    bool $ok,
    string $detail
): void {
    if ($ok) {
        $passed++;
    } else {
        $failed++;
    }
    $results[] = [
        'id'        => $id,
        'objective' => $objective,
        'status'    => $ok ? 'PASS' : 'FAIL',
        'detail'    => $detail,
    ];
    echo sprintf("[%s] %s — %s | %s\n", $ok ? 'PASS' : 'FAIL', $id, $objective, $detail);
}

/**
 * Persist privilege report JSON cleanly.
 *
 * @param array<int, array{id: string, objective: string, status: string, detail: string}> $results
 */
function write_priv_report(string $outPath, array $results, int $passed, int $failed): void
{
    $report = [
        'timestamp' => gmdate('c'),
        'php'       => PHP_VERSION,
        'total'     => count($results),
        'passed'    => $passed,
        'failed'    => $failed,
        'results'   => $results,
    ];

    $outDir = dirname($outPath);
    if (is_dir($outDir)) {
        file_put_contents($outPath, json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
    }
}

if (PHP_SAPI === 'cli' && !defined('VERIFY_DB_PRIVILEGES_LIB_ONLY') && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    $outPath = dirname(__DIR__) . '/results/db_privilege_report.json';
    foreach (array_slice($argv, 1) as $arg) {
        if (str_starts_with($arg, '--out=')) {
            $candidate = substr($arg, 6);
            if ($candidate !== '') {
                $outPath = $candidate;
            }
        }
    }

    $results = [];
    $passed = 0;
    $failed = 0;

    try {
        $pdo = patched_get_pdo();
    } catch (Throwable $e) {
        append_priv_result(
            $results,
            $passed,
            $failed,
            'PRIV-CONNECT',
            'Connect via non-root patched_get_pdo() helper',
            false,
            'Database connection initialization failed (see workflow step stderr logs).'
        );
        write_priv_report($outPath, $results, $passed, $failed);
        fwrite(STDERR, 'ERROR: patched_get_pdo() connection failed: ' . $e->getMessage() . "\n");
        exit(1);
    }

    // PRIV-00: Confirm active connection identity is non-root
    $currentUser = (string) $pdo->query('SELECT CURRENT_USER()')->fetchColumn();
    $nonRoot = ($currentUser !== '' && !str_starts_with(strtolower($currentUser), 'root@'));
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-00',
        'Confirm database connection runs as non-root application account',
        $nonRoot,
        'CURRENT_USER()=' . $currentUser
    );

    // PRIV-01: SELECT on users succeeds
    $userRow = $pdo->query('SELECT user_id, first_name, last_name FROM users ORDER BY user_id ASC LIMIT 1')->fetch();
    $selectUsersOk = is_array($userRow) && isset($userRow['user_id']);
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-01',
        'Confirm SELECT on dvwa_patched.users succeeds',
        $selectUsersOk,
        $selectUsersOk ? 'Returned user_id=' . (int) $userRow['user_id'] : 'No row returned from users'
    );

    // PRIV-02: SELECT on guestbook succeeds
    $gbRow = $pdo->query('SELECT comment_id, name, comment FROM guestbook ORDER BY comment_id ASC LIMIT 1')->fetch();
    $selectGbOk = is_array($gbRow) && isset($gbRow['comment_id']);
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-02',
        'Confirm SELECT on dvwa_patched.guestbook succeeds',
        $selectGbOk,
        $selectGbOk ? 'Returned comment_id=' . (int) $gbRow['comment_id'] : 'No row returned from guestbook'
    );

    // PRIV-03: INSERT on guestbook succeeds cleanly via prepared statement
    $stmt = $pdo->prepare('INSERT INTO guestbook (name, comment) VALUES (:name, :comment)');
    $stmt->bindValue(':name', 'CI-PRIV-CHECK', PDO::PARAM_STR);
    $stmt->bindValue(':comment', 'Automated least-privilege INSERT check', PDO::PARAM_STR);
    $insertOk = $stmt->execute();
    $insertedId = (int) $pdo->lastInsertId();
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-03',
        'Confirm INSERT on dvwa_patched.guestbook succeeds',
        $insertOk && $insertedId > 0,
        'Inserted comment_id=' . $insertedId
    );

    // PRIV-04: UPDATE is denied on guestbook and users (strict driver error check)
    $updGb = expect_denied($pdo, static function (PDO $db) use ($insertedId): void {
        $q = $db->prepare('UPDATE guestbook SET comment = :c WHERE comment_id = :id');
        $q->execute([':c' => 'tamper', ':id' => max(1, $insertedId)]);
    });
    $updUsers = expect_denied($pdo, static function (PDO $db): void {
        $q = $db->prepare('UPDATE users SET first_name = :f WHERE user_id = 1');
        $q->execute([':f' => 'Tamper']);
    });
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-04',
        'Confirm UPDATE is denied on guestbook and users (MySQL error 1142/1044)',
        $updGb['denied'] && $updUsers['denied'],
        'guestbook=' . $updGb['detail'] . '; users=' . $updUsers['detail']
    );

    // PRIV-05: DELETE is denied on guestbook and users (strict driver error check)
    $delGb = expect_denied($pdo, static function (PDO $db) use ($insertedId): void {
        $q = $db->prepare('DELETE FROM guestbook WHERE comment_id = :id');
        $q->execute([':id' => max(1, $insertedId)]);
    });
    $delUsers = expect_denied($pdo, static function (PDO $db): void {
        $db->exec('DELETE FROM users WHERE user_id = 1');
    });
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-05',
        'Confirm DELETE is denied on guestbook and users (MySQL error 1142/1044)',
        $delGb['denied'] && $delUsers['denied'],
        'guestbook=' . $delGb['detail'] . '; users=' . $delUsers['detail']
    );

    // PRIV-06: DROP is denied on guestbook and users (strict driver error check)
    $dropGb = expect_denied($pdo, static function (PDO $db): void {
        $db->exec('DROP TABLE guestbook');
    });
    $dropUsers = expect_denied($pdo, static function (PDO $db): void {
        $db->exec('DROP TABLE users');
    });
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-06',
        'Confirm DROP is denied on guestbook and users (MySQL error 1142/1044)',
        $dropGb['denied'] && $dropUsers['denied'],
        'guestbook=' . $dropGb['detail'] . '; users=' . $dropUsers['detail']
    );

    // PRIV-07: Inspect SHOW GRANTS FOR CURRENT_USER() authoritatively (proves FILE/UPDATE/DELETE/DROP absent)
    $grantLines = $pdo->query('SHOW GRANTS FOR CURRENT_USER()')->fetchAll(PDO::FETCH_COLUMN);
    $dbName = getenv('PATCHED_DB_NAME') ?: 'dvwa_patched';
    $grantAudit = audit_grant_lines(is_array($grantLines) ? $grantLines : [], $dbName);
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-07',
        'Confirm SHOW GRANTS FOR CURRENT_USER() matches exact least-privilege policy (no FILE/UPDATE/DELETE/DROP)',
        $grantAudit['ok'],
        $grantAudit['detail']
    );

    // PRIV-08: Runtime LOAD_FILE('/etc/passwd') check (explicitly noting secure_file_priv limitation)
    $fileOk = false;
    $fileDetail = '';
    try {
        $lf = $pdo->query("SELECT LOAD_FILE('/etc/passwd')")->fetchColumn();
        $fileOk = ($lf === null || $lf === false);
        $fileDetail = $fileOk
            ? 'LOAD_FILE returned NULL/false (note: secure_file_priv can also yield NULL; absence of FILE privilege is proven by PRIV-07 SHOW GRANTS)'
            : 'UNEXPECTED file read succeeded';
    } catch (PDOException $e) {
        $info = classify_mysql_exception($e);
        $fileOk = $info['denied'];
        $fileDetail = sprintf('SQLSTATE %s / MySQL %d (%s)', $info['sql_state'], $info['driver_code'], $info['category']);
    }
    append_priv_result(
        $results,
        $passed,
        $failed,
        'PRIV-08',
        'Confirm LOAD_FILE(/etc/passwd) returns no data (supplemental to PRIV-07 SHOW GRANTS)',
        $fileOk,
        $fileDetail
    );

    write_priv_report($outPath, $results, $passed, $failed);

    echo str_repeat('-', 72) . "\n";
    echo sprintf("DB PRIVILEGE SUMMARY: total=%d, passed=%d, failed=%d\n", count($results), $passed, $failed);

    exit($failed > 0 ? 1 : 0);
}
