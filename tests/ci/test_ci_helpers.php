<?php

declare(strict_types=1);

/**
 * Local & CI Automated Self-Test Suite for CI Helper Logic
 *
 * Tests failure-path, NOT-RUN, stale-report-rejection, and success-path
 * behaviors of render_step_summary.php (`H-01`), plus error-code denial
 * classification and SHOW GRANTS policy validation of verify_db_privileges.php
 * (`M-01`) cleanly in isolation without modifying project data or DB state.
 */

define('RENDER_STEP_SUMMARY_LIB_ONLY', true);
define('VERIFY_DB_PRIVILEGES_LIB_ONLY', true);

require_once __DIR__ . '/render_step_summary.php';
require_once __DIR__ . '/verify_db_privileges.php';

$passed = 0;
$failed = 0;

function assert_true(string $id, string $desc, bool $cond): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$id} — {$desc}\n";
    } else {
        $failed++;
        echo "[FAIL] {$id} — {$desc}\n";
    }
}

$tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'ci_helper_test_' . bin2hex(random_bytes(4));
if (!mkdir($tmpDir, 0777, true) && !is_dir($tmpDir)) {
    fwrite(STDERR, "ERROR: Unable to create temp directory {$tmpDir}\n");
    exit(1);
}

try {
    // 1. H-01 Failure-path test: skipped regression step + stale 39/39 file must report NOT RUN, never PASSED
    file_put_contents($tmpDir . '/regression_report.json', json_encode([
        'timestamp' => '2026-11-27T09:36:30+00:00',
        'php'       => '8.3.37',
        'total'     => 39,
        'passed'    => 39,
        'failed'    => 0,
        'skipped'   => 0,
        'results'   => [],
    ]));
    $sNotRun = build_ci_step_summary($tmpDir, 'skipped', 'skipped');
    assert_true(
        'CI-HELP-01',
        'Skipped regression step reports NOT RUN and ignores stale report file',
        str_contains($sNotRun, '**NOT RUN**')
            && !str_contains($sNotRun, '**PASSED**')
            && str_contains($sNotRun, 'Guardrail Warning')
    );

    // 2. H-01 Failure-path test: failed regression step with missing JSON must report FAILED
    @unlink($tmpDir . '/regression_report.json');
    $sMissingFail = build_ci_step_summary($tmpDir, 'failure', 'skipped');
    assert_true(
        'CI-HELP-02',
        'Failed regression step with missing JSON reports FAILED (not PASSED)',
        str_contains($sMissingFail, '- **Status:** **FAILED**')
            && !str_contains($sMissingFail, '**PASSED**')
    );

    // 3. H-01 Failure-path test: failed regression step with 38/39 (1 failure) reports FAILED and failed case ID
    file_put_contents($tmpDir . '/regression_report.json', json_encode([
        'timestamp' => '2026-11-28T10:00:00+00:00',
        'php'       => '8.3.14',
        'total'     => 39,
        'passed'    => 38,
        'failed'    => 1,
        'skipped'   => 0,
        'results'   => [
            ['id' => 'SQLI-08', 'category' => 'SQL Injection', 'objective' => 'Boolean test', 'actual' => 'HTTP 500', 'status' => 'FAIL'],
        ],
    ]));
    $sOneFail = build_ci_step_summary($tmpDir, 'failure', 'success');
    assert_true(
        'CI-HELP-03',
        'Regression JSON with 1 failing test reports FAILED and names failed test ID',
        str_contains($sOneFail, '- **Status:** **FAILED**')
            && !str_contains($sOneFail, '### 1. Automated Regression Suite (`tests/run_regression_suite.php`)\n\n- **Status:** **PASSED**')
            && str_contains($sOneFail, 'SQLI-08')
    );

    // 4. H-01 Guardrail test: 'success' outcome with incomplete total (38/38) must NOT report 39/39 PASSED
    file_put_contents($tmpDir . '/regression_report.json', json_encode([
        'timestamp' => '2026-11-28T10:00:00+00:00',
        'php'       => '8.3.14',
        'total'     => 38,
        'passed'    => 38,
        'failed'    => 0,
        'skipped'   => 0,
        'results'   => [],
    ]));
    $sIncomplete = build_ci_step_summary($tmpDir, 'success', 'skipped');
    assert_true(
        'CI-HELP-04',
        'Partial suite count (38/38) never reports PASSED for 39-test suite',
        str_contains($sIncomplete, '- **Status:** **FAILED**') && !str_contains($sIncomplete, '**PASSED**')
    );

    // 5. H-01 Success-path test: 39/39 passed + success outcome + 9/9 priv passed reports PASSED
    file_put_contents($tmpDir . '/regression_report.json', json_encode([
        'timestamp' => '2026-11-28T10:05:00+00:00',
        'php'       => '8.3.14',
        'total'     => 39,
        'passed'    => 39,
        'failed'    => 0,
        'skipped'   => 0,
        'results'   => [
            ['id' => 'HDR-01', 'category' => 'Security Headers & CSP', 'objective' => 'CSP', 'actual' => 'HTTP 200', 'status' => 'PASS'],
        ],
    ]));
    file_put_contents($tmpDir . '/db_privilege_report.json', json_encode([
        'timestamp' => '2026-11-28T10:05:05+00:00',
        'php'       => '8.3.14',
        'total'     => 9,
        'passed'    => 9,
        'failed'    => 0,
        'results'   => [
            ['id' => 'PRIV-00', 'objective' => 'Non-root', 'status' => 'PASS', 'detail' => 'dvwa_patched_app@172.17.0.1'],
        ],
    ]));
    $sPass = build_ci_step_summary($tmpDir, 'success', 'success');
    assert_true(
        'CI-HELP-05',
        'Complete 39/39 success + privilege success renders PASSED and artifact disclaimer',
        str_contains($sPass, '**PASSED**')
            && str_contains($sPass, '39 / 39')
            && str_contains($sPass, 'artifact presence does **not** imply passing tests')
            && !str_contains($sPass, '**FAILED**')
    );

    // 6. M-01 Denial classification test: SQL syntax error 1064 under SQLSTATE 42000 must NOT be treated as denial
    $syntaxEx = new PDOException('SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax');
    $syntaxEx->errorInfo = ['42000', 1064, 'You have an error in your SQL syntax'];
    $syntaxClass = classify_mysql_exception($syntaxEx);
    assert_true(
        'CI-HELP-06',
        'MySQL 1064 syntax error under SQLSTATE 42000 is rejected as non-denial',
        $syntaxClass['denied'] === false && $syntaxClass['category'] === 'syntax_error'
    );

    // 7. M-01 Denial classification test: MySQL 1142 table access denied is accepted as genuine denial
    $denyEx = new PDOException("SQLSTATE[42000]: Syntax error or access violation: 1142 UPDATE command denied to user 'dvwa_patched_app'@'172.17.0.1'");
    $denyEx->errorInfo = ['42000', 1142, "UPDATE command denied to user 'dvwa_patched_app'@'172.17.0.1'"];
    $denyClass = classify_mysql_exception($denyEx);
    assert_true(
        'CI-HELP-07',
        'MySQL 1142 command denied is classified accurately as privilege denial',
        $denyClass['denied'] === true && $denyClass['driver_code'] === 1142
    );

    // 8. M-01 SHOW GRANTS policy check: valid exact grants pass
    $goodGrants = [
        "GRANT USAGE ON *.* TO `dvwa_patched_app`@`%`",
        "GRANT SELECT ON `dvwa_patched`.`users` TO `dvwa_patched_app`@`%`",
        "GRANT SELECT, INSERT ON `dvwa_patched`.`guestbook` TO `dvwa_patched_app`@`%`",
    ];
    $auditGood = audit_grant_lines($goodGrants, 'dvwa_patched');
    assert_true(
        'CI-HELP-08',
        'Exact SHOW GRANTS least-privilege lines pass audit_grant_lines()',
        $auditGood['ok'] === true
    );

    // 9. M-01 SHOW GRANTS policy check: global FILE or extra UPDATE/DELETE/DROP fails audit
    $badFileGrants = [
        "GRANT FILE ON *.* TO `dvwa_patched_app`@`%`",
        "GRANT SELECT ON `dvwa_patched`.`users` TO `dvwa_patched_app`@`%`",
        "GRANT SELECT, INSERT, DELETE ON `dvwa_patched`.`guestbook` TO `dvwa_patched_app`@`%`",
    ];
    $auditBad = audit_grant_lines($badFileGrants, 'dvwa_patched');
    assert_true(
        'CI-HELP-09',
        'Excess FILE and DELETE grants fail audit_grant_lines()',
        $auditBad['ok'] === false
            && str_contains($auditBad['detail'], 'FILE')
            && str_contains($auditBad['detail'], 'DELETE')
    );

    // 10. M-01 expect_denied() end-to-end check with SQLite PDO mock: syntax error must return denied=false
    $memPdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
    $synRes = expect_denied($memPdo, static function (PDO $db): void {
        $ex = new PDOException('SQLSTATE[42000]: Syntax error: 1064 Near FROM');
        $ex->errorInfo = ['42000', 1064, 'Near FROM'];
        throw $ex;
    });
    $allowRes = expect_denied($memPdo, static function (PDO $db): void {
        $db->exec('CREATE TABLE t (id INT)');
    });
    $denyRes = expect_denied($memPdo, static function (PDO $db): void {
        $ex = new PDOException('SQLSTATE[42000]: Access violation: 1142 DROP command denied');
        $ex->errorInfo = ['42000', 1142, 'DROP command denied'];
        throw $ex;
    });
    assert_true(
        'CI-HELP-10',
        'expect_denied() rejects 1064 syntax error and permitted SQL while accepting 1142 denial',
        $synRes['denied'] === false
            && str_contains($synRes['detail'], 'syntax_error')
            && $allowRes['denied'] === false
            && str_contains($allowRes['detail'], 'UNEXPECTED SUCCESS')
            && $denyRes['denied'] === true
            && str_contains($denyRes['detail'], 'MySQL 1142')
    );
} finally {
    foreach (['regression_report.json', 'db_privilege_report.json'] as $fn) {
        if (is_file($tmpDir . '/' . $fn)) {
            @unlink($tmpDir . '/' . $fn);
        }
    }
    @rmdir($tmpDir);
}

echo str_repeat('-', 72) . "\n";
echo sprintf("CI HELPER SELF-TESTS: passed=%d, failed=%d\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
