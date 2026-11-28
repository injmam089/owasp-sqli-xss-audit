<?php

declare(strict_types=1);

/**
 * CI Step Summary Renderer (H-01 Hardened)
 *
 * Reads actual GitHub Actions step outcomes (REGRESSION_STEP_OUTCOME and
 * PRIVILEGE_STEP_OUTCOME) together with freshly generated CI outputs under
 * tests/results/. Strictly reports NOT RUN, FAILED, or PASSED — only reporting
 * 39/39 PASSED when the current execution succeeded and completed all 39 tests.
 */

const EXPECTED_REGRESSION_TOTAL = 39;

/**
 * Build the complete Markdown summary string for $GITHUB_STEP_SUMMARY.
 */
function build_ci_step_summary(
    string $resultsDir,
    string $regressionOutcome,
    string $privilegeOutcome
): string {
    $regOutcome = strtolower(trim($regressionOutcome));
    $privOutcome = strtolower(trim($privilegeOutcome));

    $regressionJson = $resultsDir . '/regression_report.json';
    $privilegeJson = $resultsDir . '/db_privilege_report.json';

    $out = "## Week 8 OWASP Security CI Results\n\n";
    $out .= "> **Verification Note:** Uploaded workflow artifacts (`if: always()`) are retained for auditing and troubleshooting; artifact presence does **not** imply passing tests.\n\n";

    // =========================================================================
    // 1. Automated Regression Suite Summary
    // =========================================================================
    $out .= "### 1. Automated Regression Suite (`tests/run_regression_suite.php`)\n\n";

    if ($regOutcome === 'skipped' || ($regOutcome === '' && !is_file($regressionJson))) {
        $out .= "- **Status:** **NOT RUN**\n";
        $out .= "- **Step Outcome:** `" . ($regOutcome !== '' ? $regOutcome : 'not_run') . "` (the regression suite did not execute because an earlier step failed or was skipped).\n\n";
        if (is_file($regressionJson)) {
            $out .= "> **Guardrail Warning:** Found an unexpected `regression_report.json` despite `{$regOutcome}` step outcome; ignoring file contents to prevent stale report false positives.\n\n";
        }
    } else {
        $raw = is_file($regressionJson) ? file_get_contents($regressionJson) : false;
        $data = is_string($raw) ? json_decode($raw, true) : null;

        if (!is_array($data)) {
            $effectiveStatus = ($regOutcome === 'skipped') ? 'NOT RUN' : 'FAILED';
            $out .= "- **Status:** **{$effectiveStatus}**\n";
            $out .= "- **Step Outcome:** `" . ($regOutcome !== '' ? $regOutcome : 'unknown') . "`\n";
            $out .= "- **Reason:** Fresh `regression_report.json` was missing or invalid JSON.\n\n";
        } else {
            $total = (int) ($data['total'] ?? 0);
            $passed = (int) ($data['passed'] ?? 0);
            $failed = (int) ($data['failed'] ?? 0);
            $skipped = (int) ($data['skipped'] ?? 0);
            $phpVer = (string) ($data['php'] ?? 'unknown');
            $ts = (string) ($data['timestamp'] ?? 'unknown');

            $all39Passed = (
                $regOutcome === 'success'
                && $total === EXPECTED_REGRESSION_TOTAL
                && $passed === EXPECTED_REGRESSION_TOTAL
                && $failed === 0
                && $skipped === 0
            );
            $statusLabel = $all39Passed ? 'PASSED' : 'FAILED';

            $out .= "- **Status:** **{$statusLabel}**\n";
            $out .= "- **Step Outcome:** `{$regOutcome}`\n";
            $out .= "- **Totals:** `{$passed} / {$total}` passed, `{$failed}` failed, `{$skipped}` skipped (expected `39`)\n";
            $out .= "- **Runtime:** PHP `{$phpVer}` (`{$ts}`)\n\n";

            if ($regOutcome === 'success' && !$all39Passed) {
                $out .= "> **Verification Warning:** Step exited normally, but exact `39/39` passing assertion invariant was not met.\n\n";
            }

            $byCategory = [];
            $failures = [];
            $items = is_array($data['results'] ?? null) ? $data['results'] : [];
            foreach ($items as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $cat = (string) ($item['category'] ?? 'Uncategorized');
                $st = strtoupper((string) ($item['status'] ?? 'UNKNOWN'));
                if (!isset($byCategory[$cat])) {
                    $byCategory[$cat] = ['total' => 0, 'passed' => 0, 'failed' => 0];
                }
                $byCategory[$cat]['total']++;
                if ($st === 'PASS') {
                    $byCategory[$cat]['passed']++;
                } else {
                    $byCategory[$cat]['failed']++;
                    $failures[] = $item;
                }
            }

            if ($byCategory !== []) {
                $out .= "| Category | Passed | Failed | Total |\n";
                $out .= "|---|---|---|---|\n";
                foreach ($byCategory as $cat => $counts) {
                    $safeCat = str_replace('|', '\|', $cat);
                    $out .= "| {$safeCat} | {$counts['passed']} | {$counts['failed']} | {$counts['total']} |\n";
                }
                $out .= "\n";
            }

            if ($failures !== []) {
                $out .= "#### Failed / Non-Passing Regression Cases\n\n";
                foreach ($failures as $fail) {
                    $id = (string) ($fail['id'] ?? 'UNKNOWN');
                    $obj = (string) ($fail['objective'] ?? '');
                    $act = (string) ($fail['actual'] ?? '');
                    $out .= "- **{$id}:** {$obj} — `{$act}`\n";
                }
                $out .= "\n";
            }
        }
    }

    // =========================================================================
    // 2. Least-Privilege Database Checks Summary
    // =========================================================================
    $out .= "### 2. Least-Privilege Database Checks (`tests/ci/verify_db_privileges.php`)\n\n";

    if ($privOutcome === 'skipped' || ($privOutcome === '' && !is_file($privilegeJson))) {
        $out .= "- **Status:** **NOT RUN**\n";
        $out .= "- **Step Outcome:** `" . ($privOutcome !== '' ? $privOutcome : 'not_run') . "`\n\n";
    } else {
        $rawPriv = is_file($privilegeJson) ? file_get_contents($privilegeJson) : false;
        $privData = is_string($rawPriv) ? json_decode($rawPriv, true) : null;

        if (!is_array($privData)) {
            $out .= "- **Status:** **FAILED**\n";
            $out .= "- **Step Outcome:** `" . ($privOutcome !== '' ? $privOutcome : 'unknown') . "` (fresh `db_privilege_report.json` missing or invalid).\n\n";
        } else {
            $pTotal = (int) ($privData['total'] ?? 0);
            $pPass = (int) ($privData['passed'] ?? 0);
            $pFail = (int) ($privData['failed'] ?? 0);
            $pLabel = ($privOutcome === 'success' && $pTotal > 0 && $pFail === 0 && $pPass === $pTotal)
                ? 'PASSED'
                : 'FAILED';

            $out .= "- **Status:** **{$pLabel}** (`{$pPass} / {$pTotal}` passed, `{$pFail}` failed; step outcome `{$privOutcome}`)\n\n";
            $out .= "| Check ID | Objective | Status | Detail |\n";
            $out .= "|---|---|---|---|\n";
            foreach (($privData['results'] ?? []) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $id = (string) ($row['id'] ?? '');
                $obj = str_replace('|', '\|', (string) ($row['objective'] ?? ''));
                $st = (string) ($row['status'] ?? '');
                $det = str_replace('|', '\|', (string) ($row['detail'] ?? ''));
                $out .= "| `{$id}` | {$obj} | **{$st}** | {$det} |\n";
            }
            $out .= "\n";
        }
    }

    return $out;
}

if (PHP_SAPI === 'cli' && !defined('RENDER_STEP_SUMMARY_LIB_ONLY') && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    $resultsDir = dirname(__DIR__) . '/results';
    $regOutcome = getenv('REGRESSION_STEP_OUTCOME') ?: '';
    $privOutcome = getenv('PRIVILEGE_STEP_OUTCOME') ?: '';

    foreach (array_slice($argv, 1) as $arg) {
        if (str_starts_with($arg, '--results-dir=')) {
            $candidate = substr($arg, 14);
            if ($candidate !== '') {
                $resultsDir = rtrim($candidate, '/\\');
            }
        } elseif (str_starts_with($arg, '--regression-outcome=')) {
            $regOutcome = substr($arg, 21);
        } elseif (str_starts_with($arg, '--privilege-outcome=')) {
            $privOutcome = substr($arg, 20);
        }
    }

    echo build_ci_step_summary($resultsDir, $regOutcome, $privOutcome);
}
