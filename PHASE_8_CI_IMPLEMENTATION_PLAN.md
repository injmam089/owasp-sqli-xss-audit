# Phase 8 — GitHub Actions CI/CD Implementation Plan

- **Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation
- **Workspace:** `D:\week-8-owasp-vulnerability-audit`
- **Repository:** `https://github.com/injmam089/week-8-owasp-vulnerability-audit`
- **Date:** `2026-11-28`
- **Plan Status:** **Draft Pending User Approval** (No workflow file created and no CI run executed yet.)

---

## 1. Proposed Workflow Architecture (`.github/workflows/ci.yml`)

- **Runner:** `ubuntu-latest`
- **Triggers:**
  - `push` to branch `main` (ignoring doc-only/non-code tweaks only if desired; recommended: run on all `main` pushes so documentation/test consistency checks still execute)
  - `pull_request` targeting `main`
  - `workflow_dispatch` for manual on-demand verification
- **Security Controls:**
  - Top-level `permissions: contents: read` (least-privilege `GITHUB_TOKEN`)
  - `concurrency` group per branch/PR (`cancel-in-progress: true`)
  - Ephemeral per-run generated MySQL passwords (`openssl rand -hex 24`) masked with GitHub Actions `::add-mask::` — **zero static passwords stored in workflow YAML or repository secrets**
- **Single-Job vs Multi-Job Layout:**
  - Recommend a fast **single integrated job (`verify-patched-app`)** (or split into `static-lint` -> `regression-suite` if preferred): single job avoids double checkout/PHP setup while enforcing fail-fast order:
    1. Checkout & PHP `8.3` setup (`pdo`, `pdo_mysql`, `curl`, `dom`, `libxml`, `mbstring`, `json`)
    2. Static syntax lint (`php -l`) across all `*.php` files + secret-hygiene check (`!patched/config/database.php`)
    3. Start & verify MySQL `8.4` service (`services.mysql`) + initialize `lab-setup/schema-patched.sql` + create ephemeral least-privilege `dvwa_patched_app` user
    4. Optional DB least-privilege isolation verification (`DELETE`/`UPDATE`/`DROP`/`LOAD_FILE()` rejected under `dvwa_patched_app`)
    5. Start `php -S 127.0.0.1:8088 -t patched` in background + poll HTTP readiness
    6. Execute `php tests/run_regression_suite.php` (`39` cases)
    7. Stop background PHP server cleanly (`if: always()`), publish Markdown summary from `tests/results/regression_report.json` to `$GITHUB_STEP_SUMMARY`, and upload `tests/results/` + server log via `actions/upload-artifact@v4` (`if: always()`).

---

## 2. Database & Credential Initialization Design (MySQL `8.4`)

1. **Service Container:**
   - `services.mysql`: `image: mysql:8.4`
   - Port mapping: `3306:3306`
   - Health check options on the service: `--health-cmd="mysqladmin ping -h 127.0.0.1 -uroot -p\"$MYSQL_ROOT_PASSWORD\"" --health-interval=5s --health-timeout=5s --health-retries=15`
   - Wait loop in step using `mysql` CLI / `mysqladmin ping` before executing schema SQL (avoid race conditions with container startup).
2. **Ephemeral Credentials (No Static Secrets):**
   - Generate two random passwords in the first DB setup step (or pass ephemeral env for root startup via GitHub job `env` generated earlier — note GitHub `services.*.env` cannot read dynamic `$GITHUB_ENV` set in a step; therefore either:
     - **Pattern A (Recommended Cleanest Isolation):** Launch `docker run -d --name ci-mysql84 -e MYSQL_ROOT_PASSWORD="$CI_ROOT_PASS" -p 127.0.0.1:3306:3306 mysql:8.4` inside a step **after** generating and masking `CI_ROOT_PASS=$(openssl rand -hex 24)` (`echo "::add-mask::$CI_ROOT_PASS"`), guaranteeing zero hardcoded root password even for `services:` startup, and stop/remove the container in `if: always()`; **OR**
     - **Pattern B (`services:`):** Use a CI-only random-looking `MYSQL_RANDOM_ROOT_PASSWORD=yes` (never hardcoded!) with a dedicated non-root provisioning step or Docker logs/socket — actually Pattern A avoids parsing logs and ensures both `CI_ROOT_PASS` and `CI_APP_PASS` are strictly generated + `::add-mask::`-protected in every run!)
   - **Clean Comparison Note:** Look at Pattern A (`docker run mysql:8.4` bound to `127.0.0.1:3306:3306`) vs `services: mysql:8.4`: Pattern A **also** lets root connect cleanly via `127.0.0.1:3306`, generates BOTH `CI_ROOT_PASS` and `CI_APP_PASS` dynamically with `openssl rand -hex 24` + `::add-mask::`, leaves **zero** literal password strings in `.github/workflows/ci.yml`, and runs `docker rm -f ci-mysql84` cleanly in `if: always()`.
3. **Schema & Least-Privilege Provisioning:**
   - Load `lab-setup/schema-patched.sql` cleanly using temporary `root` over `127.0.0.1:3306`.
   - Do **not** execute `lab-setup/db-least-privilege.sql` literally (because it contains `'CHANGE_ME_LOCAL_ONLY'` which `patched/config/db_connect.php:60` rejects, and restricts host to `'127.0.0.1'`/`'localhost'` which fails Docker bridge client IPs).
   - Instead, execute parameterized SQL in the workflow step to create `'dvwa_patched_app'@'%'` (and/or `'127.0.0.1'`) with `IDENTIFIED WITH caching_sha2_password BY '<CI_APP_PASS>'` and exact least-privilege grants matching `db-least-privilege.sql`:
     - `GRANT SELECT ON dvwa_patched.users TO 'dvwa_patched_app'@'%';`
     - `GRANT SELECT, INSERT ON dvwa_patched.guestbook TO 'dvwa_patched_app'@'%';`
   - Export `PATCHED_DB_HOST=127.0.0.1`, `PATCHED_DB_PORT=3306`, `PATCHED_DB_NAME=dvwa_patched`, `PATCHED_DB_USER=dvwa_patched_app`, and `PATCHED_DB_PASS="$CI_APP_PASS"` (already masked!) to `$GITHUB_ENV`, without creating `patched/config/database.php`.

---

## 3. Exact Implementation Steps (Proposed for Phase 8.2)

1. **Create `.github/workflows/ci.yml`** implementing:
   - Triggers (`push`/`pull_request` on `main`, `workflow_dispatch`), `permissions: contents: read`, `concurrency`.
   - `actions/checkout@v4` + `shivammathur/setup-php@v2` (`php-version: '8.3'`, `extensions: pdo, pdo_mysql, curl, dom, libxml, mbstring, json`, `tools: none`).
   - Static validation step:
     - Confirm `patched/config/database.php` does not exist in workspace.
     - Run `php -l` on all `*.php` files across `patched/` and `tests/` (`11` tracked files).
     - Optional quick `.md` local link check / secret regex scan to enforce ongoing repository hygiene.
   - Start isolated `mysql:8.4` container (`--publish 127.0.0.1:3306:3306`), wait for `mysqladmin ping` / test query readiness (`<= 60s`), run `lab-setup/schema-patched.sql`, create masked least-privilege `dvwa_patched_app` account.
   - Export `PATCHED_DB_*` + `PATCHED_BASE_URL=http://127.0.0.1:8088` to `$GITHUB_ENV`.
   - Run a small PHP CLI least-privilege verification check confirming `dvwa_patched_app` can `SELECT` from `users` / `guestbook`, cannot `DELETE`/`UPDATE`/`DROP` on `dvwa_patched.*`, and returns `NULL`/error on `LOAD_FILE()`.
   - Launch `php -S 127.0.0.1:8088 -t patched` in background (`nohup ... > /tmp/patched-php.log 2>&1 &`), save PID, and poll `curl -fsS http://127.0.0.1:8088/index.php` up to `15` seconds before proceeding.
   - Execute `php tests/run_regression_suite.php` (must exit `0` and produce `total=39, passed=39, failed=0, skipped=0` in `tests/results/regression_report.json`).
   - Teardown step (`if: always()`): terminate PHP server PID and remove `ci-mysql84` container cleanly.
   - Reporting step (`if: always()`): render Markdown test table & counts from `tests/results/regression_report.json` into `$GITHUB_STEP_SUMMARY` and upload `tests/results/regression_report.json`, `tests/results/regression_report.txt`, and `/tmp/patched-php.log` via `actions/upload-artifact@v4`.
2. **Validate YAML & Local Dry Checks:**
   - Validate `.github/workflows/ci.yml` syntax and secret/policy hygiene locally before staging/committing.
   - Do **not** alter `patched/` application code, `lab-setup/*.sql`, or `tests/run_regression_suite.php` test logic.
3. **Trigger & Observe Real CI Execution (After Explicit Push Approval):**
   - Push `.github/workflows/ci.yml` (and approved documentation updates) to `origin/main` and verify live GitHub Actions job logs, step summary, uploaded artifact, and exit status (`39/39` passed on `ubuntu-latest` + `PHP 8.3` + `MySQL 8.4`).

---

## 4. Risks, Safeguards & Decisions Required Before Phase 8.2

- **No Changes to Existing Code/Tests Required:** Existing `patched/config/db_connect.php` and `tests/run_regression_suite.php` already support `PATCHED_DB_*` and `PATCHED_BASE_URL` environment variables directly.
- **Keep `tests/results/` Uncommitted on CI:** `run_regression_suite.php` overwrites `tests/results/regression_report.{json,txt}`; CI will upload them as artifacts rather than pushing commits.
- **Decisions Requested for Approval:**
  1. Confirm whether to proceed with `.github/workflows/ci.yml` using the dynamically spawned `mysql:8.4` Docker container (Pattern A — zero static passwords in YAML) vs `services: mysql:8.4`.
  2. Confirm whether to include the automated DB least-privilege negative check step (`DELETE`/`UPDATE`/`DROP`/`LOAD_FILE()`) and Markdown link check step inside `.github/workflows/ci.yml`.
  3. Confirm pinning preference for GitHub Actions (`@v4` / `@v2` tags vs immutable commit SHAs).
