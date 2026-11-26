# Phase 2 Pre-Configuration Inspection Report

**Project:** Week 8 Capstone — OWASP Top 10 Vulnerability Audit & Defensive Code Remediation  
**Target Workspace:** `d:\week-8-owasp-vulnerability-audit`  
**Inspected Environment:** Laragon + Apache `2.4.71` + PHP `8.3.37` + MySQL `8.4.3` + DVWA (`C:\laragon\www\dvwa`)  
**Inspection Scope:** Read-only pre-configuration audit (no source files, configs, databases, or git state modified)  

---

## 1. Executive Summary

The local Laragon stack and DVWA clone (`C:\laragon\www\dvwa`, upstream `https://github.com/digininja/DVWA.git`, commit `502ac15`) are cleanly provisioned and network-isolated on `127.0.0.1` (`80`, `443`, `3306`, with no MySQL X Protocol listener on `33060`). All PHP extensions required for DVWA and the planned patched PDO modules (`mysqli`, `pdo_mysql`, `mysqlnd`, `gd`, `mbstring`, `openssl`, `filter`, `session`) are installed and active.

**Key verified findings requiring attention before Phase 2 configuration:**
1. **DVWA config file missing (expected pre-setup state):** `C:\laragon\www\dvwa\config\config.inc.php` does not exist yet; only `config.inc.php.dist` is present.
2. **MySQL `8.4.3` authentication plugin change vs. DVWA README:** `mysql_native_password` is **`DISABLED`** in MySQL `8.4.3` (`caching_sha2_password` is active). The legacy `mysql_native_password` instructions in `C:\laragon\www\dvwa\README.md` must **not** be followed; direct PHP CLI testing confirmed PHP `8.3.37` (`mysqlnd 8.3.37`) connects natively via `caching_sha2_password` over `127.0.0.1:3306` using both `mysqli` and `PDO`.
3. **PHP `8.3.37` `MYSQLI_REPORT_STRICT` exception behavior:** PHP `8.3.37` defaults `mysqli_driver::$report_mode` to `3` (`MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT`), and DVWA does not disable it. Malformed SQL queries (e.g., error-based SQLi probes) and missing-database checks (`@mysqli_query(..., "USE dvwa")`) will throw uncaught `mysqli_sql_exception` fatal errors instead of triggering legacy `or die(...)` or redirect handlers.
4. **Database & Apache hardening observations:** MySQL `my.ini` has `secure-file-priv=""` and `root@localhost` has an empty password (`auth_str_len = 0`), making a dedicated non-privileged `dvwa` database user mandatory. Apache `httpd-ssl.conf` binds `127.0.0.1:443` without an SSL `<VirtualHost>` block, and `00-default.conf` uses `Require all granted` with `Options Indexes` inherited from `httpd.conf`.

---

## 2. DVWA Repository & Configuration Template Inspection

### 2.1 Repository Baseline (`C:\laragon\www\dvwa`)
- **Git Status:** Valid clone of `https://github.com/digininja/DVWA.git`, `HEAD` at `502ac15` (`Merge pull request #782...`).
- **Writable Directories Verified (`ReadOnly=0`):**
  - `C:\laragon\www\dvwa\config\` (required so `setup.php` can create `config/config.inc.php.bak`)
  - `C:\laragon\www\dvwa\hackable\uploads\` (checked by `setup.php` via `dvwaPage.inc.php:678`)
- **Configuration Files:**
  - Present: `C:\laragon\www\dvwa\config\config.inc.php.dist` (`2,492` bytes) and a secondary template at `C:\laragon\www\dvwa\dvwa\includes\config.inc.php.dist`.
  - Absent: `C:\laragon\www\dvwa\config\config.inc.php` (checked by `C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php:8-10`; application halts until created).
- **Special Files:**
  - `C:\laragon\www\dvwa\php.ini` (`magic_quotes_gpc = Off`, `allow_url_fopen = on`, `allow_url_include = on` — note: mod_php ignores per-directory `php.ini`).
  - `C:\laragon\www\dvwa\vulnerabilities\api\.htaccess` (only `.htaccess` inside DVWA; `vulnerabilities\api\vendor` is not installed).

### 2.2 Template Values (`C:\laragon\www\dvwa\config\config.inc.php.dist`)

| Setting Key | Env Override | Template Default | Notes |
|---|---|---|---|
| `$DBMS` | `DBMS` | `'MySQL'` | Active DBMS handler (`PGSQL` unsupported) |
| `$_DVWA['db_server']` | `DB_SERVER` | `'127.0.0.1'` | Avoids socket issues on Windows |
| `$_DVWA['db_database']` | `DB_DATABASE` | `'dvwa'` | **Dropped and recreated** by `setup.php` |
| `$_DVWA['db_user']` | `DB_USER` | `'dvwa'` | Dedicated local lab user recommended |
| `$_DVWA['db_password']` | `DB_PASSWORD` | `'p@ssw0rd'` | Local-only lab password |
| `$_DVWA['db_port']` | `DB_PORT` | `'3306'` | Matches verified MySQL listener |
| `$_DVWA['recaptcha_public_key']` / `private` | `RECAPTCHA_*` | `''` | Only required for Insecure CAPTCHA lab |
| `$_DVWA['default_security_level']` | `DEFAULT_SECURITY_LEVEL` | `'impossible'` | Can remain `'impossible'` and be toggled via `security.php` |
| `$_DVWA['default_locale']` | `DEFAULT_LOCALE` | `'en'` | Supported: `'en'`, `'zh'` |
| `$_DVWA['disable_authentication']` | `DISABLE_AUTHENTICATION` | `false` | Keep `false` to preserve realistic login/session behavior |
| `$_DVWA['SQLI_DB']` | `SQLI_DB` | `MYSQL` (`'mysql'`) | Matches MySQL backend |

---

## 3. Official README & Setup Requirements Analysis

Reviewed `C:\laragon\www\dvwa\README.md` (776 lines), `C:\laragon\www\dvwa\setup.php` (171 lines), `C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php` (691 lines), and `C:\laragon\www\dvwa\dvwa\includes\DBMS\MySQL.php` (142 lines).

### 3.1 Stated Requirements vs. Observed Environment

| Requirement | Source Reference | Observed State | Status |
|---|---|---|---|
| **PHP >= 7.3** (latest stable preferred) | `README.md:206-210`, `setup.php:91-95` | `PHP 8.3.37` (ZTS VC16 x64) | Met (see Section 4 caveats) |
| **MySQL / MariaDB** | `README.md:230`, `MySQL.php` | `MySQL 8.4.3` Community Server | Met (see Section 4 caveats) |
| **PHP `mysqli` & `pdo_mysql`** | `dvwaPage.inc.php:674-675` | Both enabled (`mysqlnd 8.3.37`) | Met |
| **PHP `gd`** (JPEG/PNG/FreeType) | `dvwaPage.inc.php:673` | Enabled with FreeType, JPEG, PNG | Met |
| **Apache `mod_rewrite`** | `setup.php:49-54`, `README.md:234` | `rewrite_module (shared)` loaded | Met (API lab only) |
| **Composer `vulnerabilities/api/vendor`** | `setup.php:82-87` | Not installed | Optional (API lab not in Week 8 scope) |
| **`allow_url_fopen` / `allow_url_include`** | `README.md:344-346`, `setup.php:153-156` | `allow_url_fopen = '1'`, `allow_url_include = ''` | Acceptable (RFI lab only; not needed for SQLi/XSS) |
| **`display_errors` / `display_startup_errors`** | `README.md:349-350`, `dvwaPage.inc.php:668-669` | Both `'1'` (`On`), `error_reporting = E_ALL (32767)` | Met |
| **Writable `config/` & `hackable/uploads/`** | `dvwaPage.inc.php:678-679` | Both writable (`ReadOnly=0`) | Met |

### 3.2 Database Operations Performed by DVWA Setup (`MySQL.php`)
- `MySQL.php:22-28` runs `DROP DATABASE IF EXISTS dvwa;` and `CREATE DATABASE dvwa;`.
- `MySQL.php:42-123` creates and seeds 4 InnoDB/standard tables:
  1. `users` (`user_id`, `first_name`, `last_name`, `user`, `password` MD5-hashed, `avatar`, `last_login`, `failed_login`, `role`, `account_enabled`) — seeds 5 demo accounts (`admin`/`password`, `gordonb`, `1337`, `pablo`, `smithy`).
  2. `access_log` (FKs to `users.user_id`).
  3. `security_log` (FKs to `users.user_id`).
  4. `guestbook` (`comment_id`, `comment varchar(300)`, `name varchar(100)`) — seeds 1 test comment.
- `MySQL.php:126-130` copies `config/config.inc.php` to `config/config.inc.php.bak`.

---

## 4. PHP 8.3.37 & MySQL 8.4.3 Compatibility Verification

### 4.1 PHP 8.3.37 Verification Results
- **Syntax Lint (`php -l`):** Passed with zero syntax errors across all 20 audited files (`setup.php`, `login.php`, `security.php`, `dvwaPage.inc.php`, `MySQL.php`, and all `low`/`medium`/`high`/`impossible` source files for `sqli`, `xss_r`, `xss_s`).
- **CRITICAL — Default `MYSQLI_REPORT_STRICT` Behavior (`report_mode = 3`):**
  - Verified directly via `ReflectionClass('mysqli_driver')`: PHP `8.3.37` enables `MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT` by default.
  - A recursive scan of `C:\laragon\www\dvwa\*.php` confirmed DVWA **never** calls `mysqli_report(MYSQLI_REPORT_OFF)`.
  - **Impact A (Pre-Setup Redirect):** `dvwaPage.inc.php:570` executes `@mysqli_query($GLOBALS["___mysqli_ston"], "USE " . $_DVWA['db_database'])`. In PHP 8+, `@` does not suppress thrown `mysqli_sql_exception` exceptions. Visiting `login.php` or `index.php` before the `dvwa` database exists will produce a fatal `Uncaught mysqli_sql_exception: Unknown database 'dvwa'` instead of redirecting to `setup.php`. **Mitigation:** Visit `setup.php` directly first (or pre-create the `dvwa` database/user before launching DVWA).
  - **Impact B (SQLi Error-Based Probing):** `vulnerabilities/sqli/source/low.php:11`, `medium.php:12`, `high.php:11`, and `login.php:47` use `mysqli_query(...) or die(...)`. On syntax-breaking inputs (such as `'`), `mysqli_query()` throws an uncaught `mysqli_sql_exception` before `or die(...)` executes, resulting in a PHP Fatal Error / HTTP 500 stack trace (`display_errors=On`) rather than the `<pre>mysqli_error()</pre>` block. Boolean tautologies (`1' OR '1'='1`) and syntactically valid `UNION SELECT` payloads continue to function normally without throwing. (We will document this PHP 8.3 behavior accurately in Phase 3/4 without altering DVWA's original source code.)
- **Session Cookie Domain Handling (`dvwaPage.inc.php:61, 72-79`):**
  - Verified `parse_url('127.0.0.1', PHP_URL_HOST)` returns `NULL`, and `session_set_cookie_params(['domain' => null, ...])` returns `true` with `domain => ""` and zero warnings in PHP `8.3.37`.

### 4.2 MySQL 8.4.3 Verification Results
- **Authentication Plugin Compatibility (`caching_sha2_password` vs. `mysql_native_password`):**
  - Verified via `SHOW PLUGINS;`: `mysql_native_password` is **`DISABLED`**, whereas `caching_sha2_password` is **`ACTIVE`**, and `@@authentication_policy` is `*,,`.
  - **Do NOT follow `README.md:609-645`:** Adding `default-authentication-plugin=mysql_native_password` or running `IDENTIFIED WITH mysql_native_password` is obsolete/unsupported under default MySQL `8.4.3`.
  - **Verified Working:** PHP `8.3.37` (`mysqlnd 8.3.37`) includes `auth_plugin_caching_sha2_password`. Direct PHP CLI connection tests against `127.0.0.1:3306` succeeded cleanly with both `mysqli_connect()` and `PDO` (`PDO::ATTR_EMULATE_PREPARES => false`).
- **Strict SQL Mode & Schema Compatibility:**
  - Verified `@@sql_mode = ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION`, `character_set_server = utf8mb4`, `collation_server = utf8mb4_0900_ai_ci`, `default_storage_engine = InnoDB`.
  - All `CREATE TABLE` and `INSERT` statements in `MySQL.php` supply explicit valid values (`NOW()`, integer strings, InnoDB foreign keys) compatible with strict mode. `xss_s/index.php:17` runs `TRUNCATE guestbook;`, which is permitted when the `dvwa` user holds `ALL PRIVILEGES ON dvwa.*`.
- **Current MySQL State (Verified Read-Only):**
  - Existing databases: `information_schema`, `mysql`, `performance_schema`, `sys` (no `dvwa` database yet).
  - Existing accounts: system accounts (`mysql.infoschema`, `mysql.session`, `mysql.sys` locked) plus `root@localhost` (`caching_sha2_password`, `auth_str_len = 0` — empty password). No `dvwa` user exists yet.

---

## 5. Laragon Apache, PHP & MySQL Configuration Review

### 5.1 Apache Configuration (`C:\laragon\bin\apache\httpd-2.4.71-261112-Win64-VS18\conf\httpd.conf` & `C:\laragon\etc\apache2\`)
- **Network Listeners (Confirmed via `Get-NetTCPConnection` & configs):**
  - `127.0.0.1:80` (`httpd.conf:54`)
  - `127.0.0.1:443` (`C:\laragon\etc\apache2\httpd-ssl.conf:1`)
- **DocumentRoot & VirtualHost (`httpd -S`):**
  - Main `DocumentRoot`: `"C:/laragon/www"` (`httpd.conf:258`), `ServerName Laragon` (`httpd.conf:234`).
  - Active vhost: `*:80 Laragon (C:/laragon/etc/apache2/sites-enabled/00-default.conf:29)` (`<VirtualHost _default_:80>`), setting `AllowOverride All` and `Require all granted` on `"C:/laragon/www"`.
  - Although `C:\laragon\usr\laragon.ini` has `AutoVirtualHosts=-1`, no site-specific `.conf` files exist in `sites-enabled\` and `C:\Windows\System32\drivers\etc\hosts` has no custom domain mappings. Therefore, DVWA resolves under `http://127.0.0.1/dvwa/`.
- **Loaded Modules (`httpd -M`):** `rewrite_module`, `headers_module`, `ssl_module`, `php_module` (`php8apache2_4.dll` via `mod_php.conf`), `autoindex_module`.
- **Utility Aliases (`C:\laragon\etc\apache2\alias\*.conf`):** `/adminer`, `/memcached`, `/phpmyadmin`, `/phpmyadmin6`, `/redis` — all enforce `Require local`.

### 5.2 PHP Configuration (`C:\laragon\bin\php\php-8.3.37-Win32-vs16-x64\php.ini`)
- `error_reporting=E_ALL` (`32767`), `display_errors=On`, `display_startup_errors=On`, `log_errors=On` (`C:/laragon/tmp/php_errors.log`)
- `expose_php=On`
- `allow_url_fopen=On`, `allow_url_include=Off`
- `session.use_strict_mode=0`, `session.cookie_httponly=''`, `session.cookie_samesite=''`
- `upload_max_filesize=2G`, `post_max_size=2G`, `max_execution_time=0`

### 5.3 MySQL Configuration (`C:\laragon\bin\mysql\mysql-8.4.3-winx64\my.ini`)
- `bind-address=127.0.0.1`, `port=3306`, `mysqlx=0` (confirmed no listener on `33060`)
- `datadir="C:/laragon/data/mysql-8.4"`
- `secure-file-priv=""` (`my.ini:21`)
- `explicit_defaults_for_timestamp=1`
- `local_infile=OFF`, `require_secure_transport=OFF`, `skip_name_resolve=OFF`

---

## 6. Identified Security Concerns & Compatibility Risks

| ID | Category | Finding & Exact Location | Risk / Impact | Mitigation / Action Plan |
|---|---|---|---|---|
| **SEC-01** | MySQL Config | `secure-file-priv=""` in `C:\laragon\bin\mysql\mysql-8.4.3-winx64\my.ini:21` | Disables path restrictions for `LOAD_FILE()` / `INTO OUTFILE` if a DB user holds global `FILE` privilege (e.g., `root`). | Never connect DVWA or patched modules as `root`. Create a dedicated `dvwa` user restricted to `dvwa.*` (no `FILE` privilege); optionally restrict or disable `secure-file-priv` (`NULL` or dedicated dir). |
| **SEC-02** | MySQL Auth | `root@localhost` has empty password (`auth_str_len = 0`) | Any local process/script on `127.0.0.1` can authenticate as DB superuser without a password. | Keep `bind-address=127.0.0.1`; create dedicated `dvwa` user (`@127.0.0.1` and `@localhost`) with its own password and dedicated `dvwa_patched` least-privilege user later (`SELECT`, `INSERT` only). Consider setting a `root` password if acceptable for your Laragon workflow. |
| **SEC-03** | Apache Config | `httpd.conf:272` sets `Options Indexes FollowSymLinks Includes ExecCGI`; `00-default.conf:31-32` sets `AllowOverride All` and `Require all granted` | Directory listing (`Indexes`) allows browsing directories lacking `index.php` (notably `config/` once `setup.php` creates `config.inc.php.bak`). `Require all granted` relies solely on `Listen 127.0.0.1` rather than explicit `Require local`. | Socket binding (`127.0.0.1`) blocks remote hosts, and `Indexes` on `dvwa/config` is part of DVWA's lab design; however, when hosting our **separate `patched/` app** later, explicitly enforce `Require local`, `Options -Indexes`, and security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`). |
| **SEC-04** | Apache TLS | `C:\laragon\etc\apache2\httpd-ssl.conf:1` has `Listen 127.0.0.1:443` with no `<VirtualHost *:443>` / `SSLEngine on` / certificate directives (`httpd -S` lists only `*:80`) | Port `443` accepts TCP connections without valid TLS vhost configuration; `https://127.0.0.1` requests will fail or misroute. | Use `http://127.0.0.1/dvwa/` for the local lab (and avoid testing HTTPS until/unless SSL vhost is configured or `443` listener is removed). |
| **SEC-05** | PHP Globals | `php.ini` sets `expose_php=On`, `display_errors=On`, `session.cookie_httponly=''`, `session.cookie_samesite=''`, `session.use_strict_mode=0` | `display_errors=On` exposes stack traces (helpful for DVWA, unsafe for production/patched apps); weak default session cookie flags and `X-Powered-By` header leak info. | Leave global `php.ini` intact for DVWA compatibility, and enforce secure runtime settings programmatically inside `patched/` (`ini_set('display_errors', '0')`, `session_set_cookie_params` with `HttpOnly` + `SameSite=Lax`, `use_strict_mode=1`, `header_remove('X-Powered-By')`). |
| **SEC-06** | File Exposure | `C:\laragon\www\index.php:14-19` exposes `phpinfo()` via `/?q=info` on `127.0.0.1`/`::1`; DVWA `setup.php` creates `config/config.inc.php.bak` | Local metadata exposure (acceptable inside isolated `127.0.0.1` lab, must never be committed or exposed on LAN). | Never bind Apache to `0.0.0.0`; exclude all DVWA runtime configs from `d:\week-8-owasp-vulnerability-audit` via `.gitignore`. |
| **CMP-01** | PHP 8.3 | `MYSQLI_REPORT_STRICT` (`report_mode = 3`) uncaught exceptions on invalid SQL / missing DB | Pre-setup visits to `login.php` crash with Fatal Error; SQLi error probes throw `mysqli_sql_exception` instead of `or die()`. | Create `dvwa` DB user/schema or open `setup.php` directly first; document PHP 8.3 `mysqli_sql_exception` behavior cleanly without modifying original DVWA files. |
| **CMP-02** | MySQL 8.4 | `mysql_native_password` is `DISABLED` | Following DVWA `README.md` `mysql_native_password` guidance fails on MySQL `8.4.3`. | Create the `dvwa` DB user with MySQL `8.4.3` default `caching_sha2_password` (verified compatible with PHP `8.3.37`). |
| **CMP-03** | Scope Fit | `allow_url_include=Off`, `vulnerabilities/api/vendor` absent | Only affects RFI and API labs (outside Week 8 SQLi + Reflected/Stored XSS scope). | Keep `allow_url_include=Off` for better host hygiene; do not install extra API Composer vendors unless needed. |

---

## 7. Recommended Next Steps (Awaiting Approval for Phase 2 Execution)

Upon your approval, Phase 2 implementation should proceed in this exact order:

1. **Provision Dedicated DVWA Database & User (Least-Scoped to `dvwa.*`):**
   - Create database `dvwa` and dedicated user `'dvwa'@'127.0.0.1'` (plus `'dvwa'@'localhost'` if needed) using MySQL `8.4.3` default `caching_sha2_password` (`GRANT ALL PRIVILEGES ON dvwa.*` — **no** `root`, **no** global `FILE` privilege).
2. **Create DVWA Runtime Configuration:**
   - Copy `C:\laragon\www\dvwa\config\config.inc.php.dist` to `C:\laragon\www\dvwa\config\config.inc.php` (without editing any tracked DVWA source files), pointing to `127.0.0.1:3306`, `dvwa`, and the local lab user credentials.
3. **Initialize DVWA Database & Capture Setup Baseline:**
   - Open `http://127.0.0.1/dvwa/setup.php` in the browser, run **Create / Reset Database**, verify login (`admin` / `password`) and security-level controls (`low` / `medium` / `high` / `impossible`), and capture genuine `screenshots/01-lab-setup/` evidence.
4. **Optional Host Hardening (If Approved):**
   - Set a password on MySQL `root@localhost`, restrict `secure-file-priv` in `my.ini` (or set to `NULL`), and either configure or comment out the unused `Listen 127.0.0.1:443` in `httpd-ssl.conf`.
5. **Scaffold Capstone Repository (`d:\week-8-owasp-vulnerability-audit`):**
   - Create the planned directory structure (`docs/`, `vulnerable-audit/`, `patched/`, `lab-setup/`, `tests/`, `screenshots/`), `.gitignore`, `SECURITY.md`, and `lab-setup/` provisioning templates (still keeping Git uninitialized until approved).
