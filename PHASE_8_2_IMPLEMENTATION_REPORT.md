# Phase 8.2 — GitHub Actions CI Workflow Implementation Report

- **Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation
- **Workspace:** `D:\week-8-owasp-vulnerability-audit`
- **Repository:** `https://github.com/injmam089/week-8-owasp-vulnerability-audit`
- **Working Branch:** `feature/github-actions-ci` (branched cleanly from `main` @ `60048ca`)
- **Date:** `2026-11-28`

> **Git & Safety Boundaries Observed:** Branch `main` remains untouched at `60048ca`. **No Git commit, `git add`, `git push`, tag, or release occurred.** Original DVWA (`C:\laragon\www\dvwa`), `patched/` source code, `lab-setup/` SQL files, `tests/run_regression_suite.php`, `tests/results/*`, and local MySQL databases (`dvwa`, `dvwa_patched`) were not modified.

---

## 1. Deliverables Implemented

| File | Purpose | Status |
|---|---|---|
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | GitHub Actions workflow (`ubuntu-latest`, `PHP 8.3`, isolated `MySQL 8.4` container, `php -l`, loopback server startup/polling, 39-test suite, least-privilege DB verification, cleanup, summary, artifact upload) | Implemented & validated structurally offline |
| [tests/ci/verify_db_privileges.php](tests/ci/verify_db_privileges.php) | CI-only privilege checker (`PRIV-00`–`PRIV-07`): verifies non-root `dvwa_patched_app` identity, confirms `SELECT` on `users`/`guestbook` and `INSERT` on `guestbook` succeed, confirms `UPDATE`, `DELETE`, `DROP` (`SQLSTATE 42000`) and `LOAD_FILE()` fail | Implemented & `php -l` verified |
| [tests/ci/render_step_summary.php](tests/ci/render_step_summary.php) | CI-only Markdown summary generator reading `tests/results/regression_report.json` and `db_privilege_report.json` into `$GITHUB_STEP_SUMMARY` cleanly without mutating test outputs | Implemented, `php -l` verified & dry-run tested read-only |
| [PHASE_8_2_IMPLEMENTATION_REPORT.md](PHASE_8_2_IMPLEMENTATION_REPORT.md) | This Phase 8.2 implementation, security review, and validation boundary report | Created |

---

## 2. Third-Party Actions Pinned to Immutable Commit SHAs

All commit SHAs were resolved live from GitHub API release tags and verified via `git ls-remote --tags`:

| Action | Documented Version | Pinned Immutable Commit SHA | Security Note |
|---|---|---|---|
| `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `persist-credentials: false` set to avoid leaving `GITHUB_TOKEN` in `.git/config` |
| `shivammathur/setup-php` | `2.40.0` | `eb7c497e18156a6bbabfef1d3a82760b9eda3962` | Installs `PHP 8.3` with explicit extensions (`pdo`, `pdo_mysql`, `curl`, `dom`, `libxml`, `mbstring`, `json`, `filter`, `pcre`, `session`, `openssl`), `coverage: none` |
| `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | Uploads `tests/results/` (`retention-days: 14`, `if: always()`); never commits CI outputs back to Git |

---

## 3. Architecture, Security & Isolation Review

1. **Minimal Permissions & Triggers:**
   - Triggers: `push` to `main` and `feature/**`, `pull_request` targeting `main`, and manual `workflow_dispatch`.
   - Top-level `permissions: contents: read`; `concurrency` cancels superseded runs cleanly per ref.
2. **Ephemeral Credentials & Secret Masking:**
   - Zero static passwords or repository secrets appear in `.github/workflows/ci.yml`.
   - Runtime passwords `CI_ROOT_PASS` and `CI_APP_PASS` are generated per run with `openssl rand -hex 24`, immediately masked using `echo "::add-mask::..."`, and never echoed to stdout.
   - `MYSQL_ROOT_PASSWORD` is passed via container environment variable name (`-e MYSQL_ROOT_PASSWORD`, not `-e KEY=VAL` on argv), and `schema-patched.sql` is streamed into `docker exec -i -e MYSQL_PWD=... ci-mysql84 mysql -u root` cleanly via stdin.
3. **Database Isolation & Least-Privilege Provisioning:**
   - Uses an ephemeral `mysql:8.4` container published strictly to loopback (`-p 127.0.0.1:3306:3306`) and removed unconditionally via `docker rm -f ci-mysql84` (`if: always()`).
   - Initializes schema using `lab-setup/schema-patched.sql`.
   - Does **not** run `lab-setup/db-least-privilege.sql` unmodified (avoiding both `'CHANGE_ME_LOCAL_ONLY'`—rejected by `patched/config/db_connect.php:60`—and `'127.0.0.1'`-only host restrictions incompatible with Docker bridge client IPs). Instead grants `SELECT` on `dvwa_patched.users` and `SELECT, INSERT` on `dvwa_patched.guestbook` exclusively to `'dvwa_patched_app'@'%'` inside the loopback-bound container.
   - Exports only non-root `PATCHED_DB_*` environment variables (`PATCHED_DB_HOST=127.0.0.1`, `PATCHED_DB_PORT=3306`, `PATCHED_DB_NAME=dvwa_patched`, `PATCHED_DB_USER=dvwa_patched_app`, masked `PATCHED_DB_PASS`) plus `PATCHED_BASE_URL=http://127.0.0.1:8088`.
4. **Preventing Stale Report False Positives:**
   - Before running `php tests/run_regression_suite.php`, CI deletes the checkout's stale `regression_report.json` / `regression_report.txt` on the runner VM so `$GITHUB_STEP_SUMMARY` and uploaded artifacts reflect only actual CI results from that run (never committed back to Git).

---

## 4. Verification Status: Implemented vs. Locally Tested vs. Not Yet Executed

### 4.1 Implemented & Locally Verified
- **Git Branch & Local File Isolation:**
  - `git branch --show-current`: `feature/github-actions-ci`
  - `main` branch SHA: unchanged at `60048ca` (`0` commits, `0` staged files, `0` pushes).
  - Unchanged protected files: zero modifications to `patched/`, `lab-setup/`, `tests/run_regression_suite.php`, `tests/results/*`, `patched/config/database.php` (still gitignored), or `C:\laragon\www\dvwa` (`0` dirty files).
- **Workflow YAML & Static Syntax Validation:**
  - `.github/workflows/ci.yml`: verified structurally via Python parser check (zero tabs, valid YAML block-scalar indentation, terminated heredocs, `3/3` pinned 40-char commit SHAs, all required directives present, zero placeholder passwords). Note: standalone external `yamllint` / `actionlint` binaries are not installed locally on this Windows workstation.
  - PHP syntax (`php -l` via PHP `8.3.37`): `14 / 14` PHP files across `patched/` and `tests/` (`11` existing tracked files + gitignored `database.php` + `2` new `tests/ci/*.php` helpers) passed with `0` errors.
- **Read-Only Helper Verification:**
  - Executed `php tests/ci/render_step_summary.php` read-only against existing `tests/results/regression_report.json`: verified Markdown category table (`39 / 39`) and missing `db_privilege_report.json` notice printed cleanly to stdout with `0` file writes.
- **Secret Scan:**
  - Checked all new CI files and this report against local DB password values (read in-memory from local configs without printing) and token/private-key patterns: `0` matches.

### 4.2 Not Yet Executed (Requires GitHub Actions Runner After Approved Commit/Push)
The following end-to-end steps **have not run yet** and **must not** be reported as passing until triggered on GitHub Actions:
- Ubuntu runner `shivammathur/setup-php` PHP `8.3` extension installation.
- Dynamic `mysql:8.4` Docker container startup, TCP readiness polling, `schema-patched.sql` import, and `dvwa_patched_app` provisioning on GitHub-hosted `ubuntu-latest`.
- Background `php -S 127.0.0.1:8088 -t patched` startup and HTTP polling inside Linux CI.
- Live CI execution of `php tests/run_regression_suite.php` (`39` cases) and `php tests/ci/verify_db_privileges.php` (`PRIV-00`–`PRIV-07`).
- Live `$GITHUB_STEP_SUMMARY` population and `week8-security-ci-results` artifact upload.

---

## 5. Stop Notice

Phase 8.2 implementation and local validations are complete on branch `feature/github-actions-ci`. **No `git add`, `git commit`, or `git push` was performed.** Ready for your review before staging, committing, pushing `feature/github-actions-ci`, and observing the first live GitHub Actions workflow run.
