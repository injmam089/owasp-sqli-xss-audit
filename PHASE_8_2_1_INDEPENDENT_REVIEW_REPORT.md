# Phase 8.2.1 — Independent CI Security & Workflow Review Report

- **Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation
- **Workspace:** `D:\week-8-owasp-vulnerability-audit`
- **Branch Reviewed:** `feature/github-actions-ci` (`HEAD` `60048ca`, `main` unchanged at `60048ca`)
- **Review Date:** `2026-11-28`
- **Review Mode:** **Strict Read-Only Review** — No existing repository file was modified; no `git add`, `commit`, `push`, `merge`, or `reset` was run; and **no live GitHub Actions execution is claimed to have passed.**

---

## 1. Files Reviewed & Integrity Verification

1. `.github/workflows/ci.yml` (`197` lines, LF line endings)
2. `tests/ci/verify_db_privileges.php` (`196` lines, PHP `8.3.37` `php -l` clean)
3. `tests/ci/render_step_summary.php` (`122` lines, PHP `8.3.37` `php -l` clean)
4. `PHASE_8_2_IMPLEMENTATION_REPORT.md` (`82` lines)

All three third-party action commit SHAs were independently verified against GitHub's Commits API, and `tests/run_regression_suite.php` (`701` lines) was verified untouched.

---

## 2. Executive Finding Summary

| Severity | Count | Summary |
|---|---:|---|
| **CRITICAL** | `0` | None |
| **HIGH** | `1` | `H-01`: Stale checked-in `tests/results/regression_report.json` can cause `$GITHUB_STEP_SUMMARY` to report `PASS (39/39)` if an early CI step fails before report cleanup |
| **MEDIUM** | `3` | `M-01`: `PRIV-07` (`LOAD_FILE`) masked by `secure_file_priv` & broad `SQLSTATE 42000` check; `M-02`: `/tmp/patched-php-server.log` omitted from CI diagnostics/artifacts on later test failures; `M-03`: Branch trigger omits `feat/**` / `ci/**` & container host `'%'` scope note |
| **LOW** | `3` | `L-01`: `git ls-files` lint skips untracked local files & `verify_db_privileges.php:71` fatal abort skips report write; `L-02`: Nested heredocs in YAML `run: \|` + no local `actionlint`/`yamllint`; `L-03`: `node24` v7 action live runner verification pending push |
| **PASS** | `9` | SHA pinning & versions, least-privilege `GITHUB_TOKEN`, ephemeral masked DB credentials, MySQL `8.4` init & cleanup, env var safety, DB host isolation, failure propagation, untouched codebase/tests, and honest report scope |

---

## 3. Detailed Findings (By Severity)

### CRITICAL
- **None found.**

---

### HIGH

#### `H-01` — Stale Checked-In Regression Report Can Yield a Misleading `PASS (39/39)` Step Summary on Early Failure
- **Files & Lines:**
  - `.github/workflows/ci.yml`: lines `38-54`, `56-129`, `131-158`, `160-163`, `185-197`
  - `tests/ci/render_step_summary.php`: lines `23`, `28-91`
- **Technical Explanation:**
  The repository commits Phase 6's local output file `tests/results/regression_report.json` (`39/39 passed`, `2026-11-27`). In `.github/workflows/ci.yml`, `Clear stale checkout reports before executing CI regression suite` runs at **line `160`**, **after** `Verify PHP syntax and secret-file absence` (`L38`), `Launch isolated MySQL 8.4 container` (`L56`), and `Start patched PHP application` (`L131`). However, `Render GitHub Actions step summary` (`L185`) and `Upload CI test results artifact` (`L190`) both specify `if: always()`. If PHP syntax verification, MySQL provisioning, or HTTP server startup fails before line `160` runs, line `160` is skipped, the stale `2026-11-27` `regression_report.json` from checkout remains on disk, and `render_step_summary.php` writes `Status: PASS (39 / 39 passed)` to `$GITHUB_STEP_SUMMARY` even though the CI job failed.
- **Recommended Correction:**
  1. Delete stale generated files (`tests/results/regression_report.json`, `tests/results/regression_report.txt`, `tests/results/db_privilege_report.json`) **before** any fail-able validation step (e.g., right after `Checkout repository` or at the start of `L38`).
  2. Additionally guard `render_step_summary.php` (or pass `REGRESSION_OUTCOME=${{ steps.regression.outcome }}`) so the summary explicitly displays the workflow step outcome alongside file counts.

---

### MEDIUM

#### `M-01` — `expect_denied()` Accepts Arbitrary `SQLSTATE 42000` Errors and `LOAD_FILE('/etc/passwd')` Is Masked by Docker `secure_file_priv`
- **File & Lines:**
  - `tests/ci/verify_db_privileges.php`: lines `60-68` and `161-177`
- **Technical Explanation:**
  1. In `expect_denied()` (`L63`), `$isDenied = ($sqlState === '42000' || stripos($msg, 'denied') !== false)`. MySQL uses SQLSTATE `42000` for **both** privilege denials (`1142` / `1044`) **and** non-privilege errors such as SQL syntax errors (`1064`). A syntax typo in a future negative test would throw `42000` and falsely report `PASS (access denied as expected)`.
  2. In `PRIV-07` (`L165-166`), the official `mysql:8.4` Docker image configures `secure_file_priv=/var/lib/mysql-files/` by default. Consequently, `SELECT LOAD_FILE('/etc/passwd')` returns `NULL` **even if global `FILE` were mistakenly granted**, meaning `PRIV-07` does not conclusively verify absence of `FILE` in Docker MySQL `8.4`.
- **Recommended Correction:**
  1. Inspect MySQL's driver error code via `$e->errorInfo[1] ?? 0` in `expect_denied()` and require specific privilege-denial codes (`in_array((int) ($e->errorInfo[1] ?? 0), [1044, 1142, 1143, 1227], true)` and/or `'command denied'` message matching) rather than any generic `42000`.
  2. In `PRIV-07`, execute `SHOW GRANTS FOR CURRENT_USER()` and assert directly that `FILE`, `ALL PRIVILEGES`, `UPDATE`, `DELETE`, `DROP`, and global `*.*` data privileges are absent.

#### `M-02` — PHP Built-In Server Log (`/tmp/patched-php-server.log`) Is Lost When Downstream Tests Fail
- **File & Lines:**
  - `.github/workflows/ci.yml`: lines `135-158`, `165-175`, `190-197`
- **Technical Explanation:**
  Line `135` redirects server stdout/stderr to `/tmp/patched-php-server.log`, which is printed only if `start-app` itself crashes or times out (`L147`, `L155`). If `php tests/run_regression_suite.php` (`L169`) fails later due to an HTTP `500` or internal PHP exception inside `patched/` (where client responses intentionally mask internals), `/tmp/patched-php-server.log` is outside `tests/results/` (`L195`) and is neither printed on failure nor uploaded in `week8-security-ci-results`.
- **Recommended Correction:**
  Copy `/tmp/patched-php-server.log` into `tests/results/` only in an `if: failure()` step (after stopping the PHP server cleanly and verifying no secrets are logged — `db_connect.php` and endpoints do not log passwords), or print its tail on failure in workflow logs.

#### `M-03` — Branch Trigger Pattern Excludes Alternative Feature Prefixes (`feat/**`, `ci/**`)
- **File & Lines:**
  - `.github/workflows/ci.yml`: lines `4-7` (also note `'%'` host design at `L114-116`)
- **Technical Explanation:**
  `push.branches` (`L5-7`) includes `main` and `'feature/**'`. Branches matching `feat/...` (consistent with the repository's `feat:` commit style) or `ci/...` do not trigger on `push` unless a pull request to `main` is opened. Separately, lines `114-116` create `'dvwa_patched_app'@'%'` inside `ci-mysql84`; while safe because Docker binds `-p 127.0.0.1:3306:3306` exclusively to runner loopback (`L70`), tightening host scope to `'172.%'` + `'127.0.0.1'` (or documenting why `'%'` handles arbitrary Docker bridge subnets cleanly) keeps intent clear.
- **Recommended Correction:**
  Optionally extend `push.branches` with `'feat/**'` and `'ci/**'` if those branch prefixes are used.

---

### LOW

#### `L-01` — Local PHP Lint Scope & Connection-Abort Summary Handling
- **Files & Lines:**
  - `.github/workflows/ci.yml`: lines `45-54`
  - `tests/ci/verify_db_privileges.php`: lines `71`, `188-191`
- **Technical Explanation:**
  1. `git ls-files -z '*.php'` (`ci.yml:49`) checks tracked PHP files cleanly once committed in CI, but does not lint newly created untracked `.php` files if run manually before staging.
  2. In `verify_db_privileges.php:71`, an unhandled `PDOException`/`RuntimeException` in `patched_get_pdo()` aborts before line `190` (`db_privilege_report.json`), leaving `$GITHUB_STEP_SUMMARY` with only the generic notice `"db_privilege_report.json was not generated."`
- **Recommended Correction:**
  In `verify_db_privileges.php:71`, wrap `patched_get_pdo()` in `try/catch` to record a failed `PRIV-CONNECT` JSON entry and write `db_privilege_report.json` before exiting `1`.

#### `L-02` — Nested Column-0 PHP Heredocs Inside Indented YAML `run: |` Blocks & Missing Local `actionlint`
- **Files & Lines:**
  - `.github/workflows/ci.yml`: lines `74-95`, `105-118`
  - `PHASE_8_2_IMPLEMENTATION_REPORT.md`: lines `62-63`
- **Technical Explanation:**
  Inside `.github/workflows/ci.yml`, `if ... php <<'PHP'` (`L75`) and `CI_ROOT_PASS=... php <<'PHP'` (`L105`) embed `<?php ... PHP` flush-left inside a block scalar (`10`-space base indent) while surrounding control flow is indented `12` spaces. While valid in YAML and POSIX bash, automated YAML/shell formatters can accidentally indent `PHP` and break heredoc termination. Additionally, external `yamllint`/`actionlint` tools are absent locally (`PHASE_8_2_IMPLEMENTATION_REPORT.md:63`).
- **Recommended Correction:**
  Move the DB readiness/provisioning snippets into clean helper scripts under `tests/ci/` (invoked as single commands from `ci.yml`), or verify with `actionlint`.

#### `L-03` — Live Execution of Pinned `v7` / `node24` Actions Pending Push
- **Files & Lines:**
  - `.github/workflows/ci.yml`: lines `27`, `32`, `191`
  - `PHASE_8_2_IMPLEMENTATION_REPORT.md`: lines `30-32`, `70-76`
- **Technical Explanation:**
  All three pinned commits (`3d3c42e5aac5ba805825da76410c181273ba90b1` `v7.0.1`, `eb7c497e18156a6bbabfef1d3a82760b9eda3962` `2.40.0`, `cf430e030ddbb5b0abf93d22962f4752f3646cd9` `v7.0.2`) target `using: node24` and match GitHub's API Commits endpoint, yet none have executed on a live `ubuntu-latest` GitHub Actions runner yet.
- **Recommended Correction:**
  Verify clean action execution on the first authorized push of `feature/github-actions-ci`.

---

### PASS (Verified Across Review Criteria 1–12)

| Requirement Checked | File & Lines | Verification Explanation |
|---|---|---|
| **1–2. Workflow YAML & Immutable SHA Pinning** | `.github/workflows/ci.yml:13-36, 191` | Valid YAML syntax (`0` tabs, LF line endings), `ubuntu-latest`, `PHP 8.3`, explicit extensions matching `patched/` & `tests/`, `3/3` third-party actions pinned to 40-char commit SHAs verified via GitHub Commits API, and `permissions: contents: read` + `persist-credentials: false`. |
| **3. MySQL `8.4` Container Startup, Readiness & Cleanup** | `.github/workflows/ci.yml:56-100, 177-183` | Dynamically launches `mysql:8.4` bound strictly to `127.0.0.1:3306`, polls real TCP connections via `PDO` (`timeout=2`, `45` retries) avoiding internal init-socket race conditions, and removes `ci-mysql84` via `if: always()`. |
| **4. Schema Initialization & Least-Privilege Grants** | `.github/workflows/ci.yml:102-118` | Executes `lab-setup/schema-patched.sql` via stdin; avoids `lab-setup/db-least-privilege.sql` cleanly; creates non-root `dvwa_patched_app` granted strictly `SELECT` on `dvwa_patched.users` and `SELECT, INSERT` on `dvwa_patched.guestbook`. |
| **5–6. Ephemeral Secrets, Env Passing & Zero Disclosure** | `.github/workflows/ci.yml:41-44, 60-69, 120-127`; `tests/ci/*.php` | Generates 24-byte random hex passwords at runtime with immediate `::add-mask::`, passes `MYSQL_ROOT_PASSWORD` without CLI-arg exposure (`MYSQL_PWD` / `getenv`), exports non-root `PATCHED_DB_*` safely via `GITHUB_ENV`, checks `! -e patched/config/database.php`, and prints zero credentials. |
| **7. Positive & Negative DB Privilege Tests** | `tests/ci/verify_db_privileges.php:71-159` | Connects exclusively via `patched_get_pdo()` (refusing `root` and `'CHANGE_ME_LOCAL_ONLY'`), confirms `CURRENT_USER()` non-root (`PRIV-00`), `SELECT` on `users`/`guestbook` (`PRIV-01`–`02`), prepared `INSERT` on `guestbook` (`PRIV-03`), and denial of `UPDATE`, `DELETE`, `DROP` on both tables (`PRIV-04`–`06`) — subject to `M-01` refinement. |
| **8–10. Failure Propagation, No Auto-Commit & Server Wait** | `.github/workflows/ci.yml:131-175, 190-197`; `render_step_summary.php` | HTTP server starts strictly on `127.0.0.1:8088` with `curl` readiness polling (`30 x 0.5s`) and PID cleanup (`if: always()`); `php tests/run_regression_suite.php` (`39` cases untouched) and `verify_db_privileges.php` fail the job cleanly on errors without modifying or committing reports back to Git. |
| **12. Local & Production Database Isolation** | `.github/workflows/ci.yml:23, 41-44, 70, 121-126`; `db_connect.php` | Executes on isolated `ubuntu-latest` VM against container loopback `127.0.0.1:3306`; `patched/config/database.php` is absent; cannot reach the local Laragon MySQL instance or any external database. |
| **Report Honesty & Read-Only Scope** | `PHASE_8_2_IMPLEMENTATION_REPORT.md:9-82` | Accurately distinguishes implemented files, local offline checks (`php -l`, structural YAML check, read-only summary dry-run), and not-yet-executed CI runs; `main`, `patched/`, `tests/run_regression_suite.php`, and `C:\laragon\www\dvwa` remain unchanged. |

---

## 4. Recommended Actions Before Staging / Pushing `feature/github-actions-ci`

1. **Address `H-01` (Recommended Blocker Fix):** Clear `tests/results/regression_report.json`, `tests/results/regression_report.txt`, and `tests/results/db_privilege_report.json` at the start of the job (or before `L38`) and reflect `steps.regression.outcome` in `render_step_summary.php` so an early job failure never renders stale Phase 6 `PASS` results.
2. **Address `M-01`:** Tighten `expect_denied()` in `tests/ci/verify_db_privileges.php` to verify MySQL privilege-denial driver error codes (`1044`/`1142`/`1143`/`1227`) and check `SHOW GRANTS FOR CURRENT_USER()` for absence of `FILE`, `UPDATE`, `DELETE`, and `DROP`.
3. **Optionally address `M-02`, `M-03`, and `L-01`–`L-02`** before committing and pushing `feature/github-actions-ci` for live GitHub Actions verification.
