# Phase 8.1 — Read-Only Repository Inspection Report

- **Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation
- **Workspace:** `D:\week-8-owasp-vulnerability-audit`
- **Repository:** `https://github.com/injmam089/week-8-owasp-vulnerability-audit`
- **Date:** `2026-11-28`
- **Scope Status:** **Read-Only Inspection Only** — No CI/CD workflow has been implemented or executed yet, and no CI test pass is claimed.

---

## 1. Repository Inspection Findings

### 1.1 Git Branch, Working Tree & Latest Commit
- **Branch & Remote Parity:** Local branch `main` tracks `origin/main` cleanly (`## main...origin/main`).
- **Latest Commit:** `60048caff0926ef94dac4ace8f35ecd518dda246` (`60048ca feat: publish Week 8 OWASP security audit capstone`, `50 files changed, 3819 insertions(+)`). Both `git rev-parse HEAD`, `git rev-parse origin/main`, and `git ls-remote origin main` match `60048ca...` identically.
- **Working Tree State (Pre-Report):** Clean (`git status --short` returned `0` entries; `0` staged/modified/untracked files prior to generating the two Phase 8.1 deliverables).
- **Repository Configuration Files:**
  - `.gitignore` (`37` lines): Excludes `.env`, `.env.*`, `config.inc.php`, `config.inc.php.bak`, `patched/config/database.php` (line `7`), `*.local.php`, `*.secret`, DB dumps, logs, and IDE files. Verified via `git status --ignored --short`: `!! patched/config/database.php` (present locally, excluded from Git).
  - `.gitattributes` (`1` line): `*.md whitespace=-blank-at-eol`.
  - `.github/`: Absent (`Test-Path .github` = `False`). No GitHub Actions workflows currently exist.

### 1.2 Tracked PHP Codebase & Syntax Baseline (`11` Tracked Files)
Verified via `git ls-files '*.php'` and local `PHP 8.3.37` `php -l` (`0` syntax errors across all `11` tracked `.php` files):
- Entrypoints: `patched/index.php` (`22` lines), `patched/sqli_patched.php` (`122` lines), `patched/xss_reflected_patched.php` (`84` lines), `patched/xss_stored_patched.php` (`207` lines)
- Config & hardening: `patched/config/database.example.php` (`18` lines), `patched/config/db_connect.php` (`82` lines), `patched/config/security_headers.php` (`63` lines)
- Security libraries: `patched/lib/csrf.php` (`52` lines), `patched/lib/encoding.php` (`83` lines), `patched/lib/validation.php` (`89` lines)
- Regression suite: `tests/run_regression_suite.php` (`701` lines)

*(Local gitignored `patched/config/database.php` is the 12th local PHP file and will not exist on GitHub Actions runners.)*

### 1.3 Patched Application Database Connection Architecture (`patched/config/db_connect.php`)
- Function `patched_get_pdo(): PDO` (`lines 22-82`) resolves MySQL credentials in strict precedence:
  1. **Environment variables first (`lines 24-31`):** `PATCHED_DB_HOST`, `PATCHED_DB_PORT`, `PATCHED_DB_NAME`, `PATCHED_DB_USER`, `PATCHED_DB_PASS`.
  2. **Local file fallback (`lines 33-44`):** Loads `patched/config/database.php` **only** if `$config['username'] === '' && is_file(__DIR__ . '/database.php')`.
  3. **Defaults (`lines 46-54`):** Empty host -> `'127.0.0.1'`; empty port -> `'3306'`; empty database -> `'dvwa_patched'`; charset forced to `'utf8mb4'`.
- **Mandatory Credential Guards (`lines 56-66`):** Throws `RuntimeException` if:
  - `username === ''`
  - `strtolower(username) === 'root'` (rejects root explicitly)
  - `password === ''`
  - `password === 'CHANGE_ME_LOCAL_ONLY'` (rejects the template placeholder explicitly)
- **PDO Driver Security Options (`lines 76-81`):** Enforces `PDO::ATTR_EMULATE_PREPARES => false` (native server-side prepares), `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION`, and `PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC`.
- **Template (`patched/config/database.example.php`):** Returns array with `host => '127.0.0.1'`, `port => 3306`, `database => 'dvwa_patched'`, `username => 'dvwa_patched_app'`, `password => 'CHANGE_ME_LOCAL_ONLY'`, `charset => 'utf8mb4'`. In CI, `PATCHED_DB_*` env vars remove any need to copy `database.example.php` to `database.php`.

### 1.4 Database Schema & Least-Privilege SQL (`lab-setup/`)
- **`lab-setup/schema-patched.sql` (`42` lines):**
  - Creates database `dvwa_patched` (`utf8mb4` / `utf8mb4_unicode_ci`, `InnoDB`).
  - Creates table `users` (`user_id` PK, `first_name`, `last_name`, `username` unique) and seeds 5 demo rows (`id=1..5`, `1` = `Alice Admin`) idempotently using `ON DUPLICATE KEY UPDATE`.
  - Creates table `guestbook` (`comment_id` `AUTO_INCREMENT` PK, `name VARCHAR(100)`, `comment VARCHAR(300)`, `created_at TIMESTAMP`) and seeds row `comment_id = 1` (`'test'`, `'This is a seeded baseline entry.'`) idempotently.
  - Contains no credentials or Windows paths.
- **`lab-setup/db-least-privilege.sql` (`19` lines):**
  - Creates `'dvwa_patched_app'@'127.0.0.1'` and `'dvwa_patched_app'@'localhost'` with `IDENTIFIED WITH caching_sha2_password BY 'CHANGE_ME_LOCAL_ONLY'`.
  - Grants ONLY `SELECT` on `dvwa_patched.users` and `SELECT, INSERT` on `dvwa_patched.guestbook` (excludes `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `FILE`, `SUPER`, and cross-DB privileges).
  - **Two CI incompatibilities discovered (cannot execute unmodified in GitHub Actions):**
    1. Contains literal password `'CHANGE_ME_LOCAL_ONLY'`, which `patched_get_pdo()` explicitly rejects (`db_connect.php:60`).
    2. Restricts client hosts strictly to `'127.0.0.1'` and `'localhost'`. When GitHub Actions runs MySQL in a Docker `services:` container (`mysql:8.4` with `ports: 3306:3306`), connections from the runner VM hit the container via Docker's bridge gateway (`172.17.x.x`/`172.18.x.x`) rather than `127.0.0.1`, causing MySQL `Access denied` unless granted to `'%'` (or `'172.%'` + `'127.0.0.1'`) or executed directly on host loopback.

### 1.5 Automated Regression Suite (`tests/run_regression_suite.php`, `701` Lines)
- **Direct Code Dependencies (`lines 17-18`):** Requires `patched/config/db_connect.php` (for `SQLI-00` and `SXSS-05` direct PDO queries) and `patched/sqli_patched.php` (for `SQLI-16` unit check of `handle_sqli_lookup()` and `render_sqli_view()`).
- **Environment & Output Paths (`lines 20-22`):**
  - `$baseUrl = getenv('PATCHED_BASE_URL') ?: 'http://127.0.0.1:8088';`
  - Overwrites `tests/results/regression_report.json` (`line 695`) and `tests/results/regression_report.txt` (`line 696`). Does **not** overwrite `tests/results/http_headers.txt` or `screenshots/05-verification/*`.
- **Server Dependency:** Expects an HTTP server already listening on `$baseUrl` serving `patched/` as document root (does not spawn `php -S` itself).
- **Sequential Synchronous Execution:** Executes `http_request()` calls sequentially using `cURL` (`CURLOPT_TIMEOUT => 10`, `CURLOPT_FOLLOWLOCATION => false`), so a single-process `php -S 127.0.0.1:8088 -t patched` web server handles all `39` assertions cleanly without concurrency deadlock.
- **Test Inventory (`39` Assertions):**
  - `HDR-01`–`HDR-05` (`5` tests): HTTP headers (`CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, no `X-Powered-By`), DOM zero inline `<script>`/`<style>`/`on*` attributes, external `assets/style.css`.
  - `SQLI-00`–`SQLI-16` (`17` tests): Native PDO emulation disabled (`SQLI-00`), valid `id=1` (`SQLI-01`), nonexistent `id=999` (`SQLI-02`), 12 rejection cases returning HTTP `400` without leaks (`SQLI-03`–`14`), clean form (`SQLI-15`), simulated `PDOException` error masking (`SQLI-16`).
  - `RXSS-01`–`RXSS-11` (`11` tests): Plain/punctuation HTML entity encoding (`RXSS-01`–`03`), `<script>`, `<ScRiPt>`, `<img>`, `<svg>`, and attribute breakout DOM node checks (`RXSS-04`–`08`), array `?name[]=test` `TypeError` prevention (`RXSS-09`), invalid UTF-8 handling (`RXSS-10`), `>100` char bound (`RXSS-11`).
  - `SXSS-01`–`SXSS-06` (`6` tests): `HttpOnly` + `SameSite=Lax` cookie + 64-hex CSRF token (`SXSS-01`), missing/mismatched CSRF token HTTP `403` (`SXSS-02`–`03`), server-side field bounds (`SXSS-04`), canonical DB storage & no double-encoding (`SXSS-05`), persistent Stored XSS neutralization across fresh un-cookied `GET` (`SXSS-06`).
- **Exit Code (`line 701`):** Exits `0` if `$failed === 0`, otherwise `1`.

---

## 2. CI Dependencies & Compatibility Assessment

| Dependency / Requirement | Local Baseline Observed | GitHub Actions Compatibility (`ubuntu-latest`) |
|---|---|---|
| **PHP Version** | `8.3.37` (`declare(strict_types=1)`, `str_contains`, `mixed`, arrow functions) | `shivammathur/setup-php@v2` with `php-version: '8.3'` |
| **Required PHP Extensions** | `pdo`, `pdo_mysql`, `curl`, `dom`, `libxml`, `mbstring`, `json`, `filter`, `pcre`, `session`, `openssl` | Specify `extensions: pdo, pdo_mysql, curl, dom, libxml, mbstring, json` explicitly in `setup-php` |
| **MySQL Server** | `8.4.3` Community (`caching_sha2_password`, `utf8mb4`, `InnoDB`) | Standard Ubuntu `apt` installs MySQL `8.0`, not `8.4`; use Docker container `mysql:8.4` (`services:` or explicit container) to match exact `8.4` parity |
| **Web Server Runtime** | `php -S 127.0.0.1:8088 -t patched` | Compatible on Linux; requires background launch + HTTP readiness wait loop; must inherit `PATCHED_DB_*` env vars |
| **OS Path Portability** | Uses `__DIR__`, `sys_get_temp_dir()`, `realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__` | Fully cross-platform; `'C:\laragon'` and `'D:\week-8'` only appear in `has_no_internal_leaks()` checks and simulated `PDOException` strings |
| **HTTPS vs HTTP Cookies** | `security_headers.php:52` checks `$_SERVER['HTTPS']` | Local CI HTTP (`127.0.0.1:8088`) sets `HttpOnly` and `SameSite=Lax` (matching `SXSS-01`); `Secure` flag remains false over plain HTTP |

---

## 3. Database Initialization & Test Cleanup Findings

1. **Direct Test Runner Side Effects on `dvwa_patched.guestbook`:**
   - `SXSS-05` (`line 585`) and `SXSS-06` (`line 620`) insert synthetic rows into `dvwa_patched.guestbook` and intentionally do **not** delete them (lines `13-14`) because `dvwa_patched_app` lacks `DELETE`.
   - On a fresh ephemeral CI MySQL `8.4` instance, one run executes cleanly. If CI invokes the suite multiple times against the same container, a separate DB-admin cleanup step (`DELETE FROM dvwa_patched.guestbook WHERE comment_id > 1`) is needed between runs.
2. **Direct Test Runner Side Effects on Tracked Git Files:**
   - `run_regression_suite.php` (`lines 695-696`) overwrites `tests/results/regression_report.json` and `tests/results/regression_report.txt` on disk (`timestamp` + runner `PHP_VERSION`).
   - CI **must not commit** these runner-generated diffs back to `main`; instead, upload `tests/results/` via `actions/upload-artifact@v4` and write test totals to `$GITHUB_STEP_SUMMARY`.
3. **Database Least-Privilege Verification Gap:**
   - Phase 6's `6` DB isolation probes (`DB-01`–`DB-06`: verifying `DELETE`, `UPDATE`, `DROP`, and `LOAD_FILE()` fail with `SQLSTATE 42000` / `NULL`) exist in Phase 6 documentation (`docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md`), **not** inside `tests/run_regression_suite.php`. CI can add a lightweight PHP PDO/MySQL CLI isolation assertion step without changing `run_regression_suite.php`.

---

## 4. Security Risks & Mitigations for CI/CD

| Risk | Mitigation in Planned CI Workflow |
|---|---|
| **Static/hardcoded DB passwords in `.github/workflows/ci.yml`** | Generate random ephemeral passwords per job via `openssl rand -hex 24`, mask immediately with `echo "::add-mask::$VAR"`, and export only to `$GITHUB_ENV` (never echo plaintext values). |
| **Using MySQL `root` from patched PHP endpoints** | Use `root` strictly inside the MySQL initialization step (and optional post-test cleanup/grant check); run `php -S` and `run_regression_suite.php` solely as least-privilege `dvwa_patched_app` (`PATCHED_DB_USER` / `PATCHED_DB_PASS`). |
| **Accidental exposure of `php -S` on non-loopback interfaces** | Bind strictly to `127.0.0.1:8088` (`php -S 127.0.0.1:8088 -t patched`) inside the ephemeral runner. |
| **Over-broad `GITHUB_TOKEN` or supply-chain permissions** | Declare top-level `permissions: contents: read`; use minimal official/well-known pinned major tags (`actions/checkout@v4`, `shivammathur/setup-php@v2`, `actions/upload-artifact@v4` or exact commit SHAs). |
| **Accidental modification of tracked repo / DVWA** | Run strictly on isolated GitHub-hosted runner; never commit back generated `tests/results/*`; keep all local Laragon DVWA paths untouched. |

---

## 5. Potential Blockers & Unresolved Questions

1. **Host Binding Difference (`127.0.0.1` vs Docker Bridge IP `172.%`):** Using `lab-setup/db-least-privilege.sql` verbatim will fail on GitHub Actions Docker `services: mysql:8.4` (`Access denied for 'dvwa_patched_app'@'172.18.0.1'`) AND would violate `db_connect.php:60` (`CHANGE_ME_LOCAL_ONLY`). CI must create `'dvwa_patched_app'@'%'` (or `'172.%'` + `'127.0.0.1'`) dynamically with an ephemeral password in the MySQL setup step.
2. **Pull Requests from Forks & Secrets Handling:** Since CI uses generated per-run ephemeral passwords (no repository secrets required) and `permissions: contents: read`, both `push` and `pull_request` events can run safely without exposing repository secrets.
3. **Unresolved Design Decisions Before Phase 8.2 Implementation:**
   - Should CI include an automated DB isolation check step verifying `dvwa_patched_app` is denied `DELETE`/`UPDATE`/`DROP`/`LOAD_FILE()` (automating `DB-05`/`DB-06`)?
   - Should CI treat dirty `tests/results/regression_report.{json,txt}` strictly as uploaded artifacts (recommended) rather than committing report timestamp churn?
   - Should CI pin GitHub Actions to commit SHAs (maximum supply-chain hardening) or major tags (`@v4`, `@v2`)?
