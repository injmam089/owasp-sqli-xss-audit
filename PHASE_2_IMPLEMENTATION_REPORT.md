# Phase 2 Implementation Report — Isolated DVWA Lab Provisioning & Repository Scaffold

**Project:** Week 8 Capstone — OWASP Top 10 Vulnerability Audit & Defensive Code Remediation  
**Workspace:** `d:\week-8-owasp-vulnerability-audit`  
**Local Target:** `http://127.0.0.1/dvwa/` (`C:\laragon\www\dvwa`)  
**Phase Status:** Phase 2 Complete (Stopped prior to Phase 3 awaiting approval)  

---

## 1. Exact Actions Executed (In Order)

1. **MySQL Database & Scoped User Creation (`127.0.0.1:3306`):**
   - Verified connection host resolution (`root@localhost`) on MySQL `8.4.3`.
   - Created dedicated database `dvwa` (`utf8mb4` / `utf8mb4_unicode_ci`).
   - Created dedicated accounts `'dvwa'@'127.0.0.1'` and `'dvwa'@'localhost'` authenticated with MySQL `8.4.3` default **`caching_sha2_password`** using a freshly generated random local password.
2. **Database Privilege Scoping:**
   - Granted strictly database-level privileges on `` `dvwa`.* `` only; excluded all global privileges (`FILE`, `SUPER`, `PROCESS`, `SHUTDOWN`, `GRANT OPTION`, `*.*`).
   - Verified via PHP `8.3.37` CLI (`mysqli_connect` and `PDO`) that `dvwa@127.0.0.1` authenticates cleanly over TCP `127.0.0.1:3306` to `dvwa`.
3. **DVWA Runtime Configuration (`C:\laragon\www\dvwa\config\config.inc.php`):**
   - Created `C:\laragon\www\dvwa\config\config.inc.php` directly from `C:\laragon\www\dvwa\config\config.inc.php.dist` with the generated local password in `$_DVWA['db_password']` (credentials kept out of Git and redacted from tracked docs).
   - Preserved `db_server = '127.0.0.1'`, `db_database = 'dvwa'`, `db_user = 'dvwa'`, `db_port = '3306'`, `default_security_level = 'impossible'`, and `disable_authentication = false`.
   - Confirmed `git -C C:\laragon\www\dvwa status --short` reports zero modified tracked files (`config/config.inc.php` and `config/config.inc.php.bak` are ignored by DVWA's `.gitignore`).
4. **DVWA Database Initialization (`http://127.0.0.1/dvwa/setup.php`):**
   - Inspected the pre-initialization Setup Check page first and confirmed `Backend database: MySQL/MariaDB`, `Database username: dvwa`, `Database host: 127.0.0.1`, `Database port: 3306`, `Database database: dvwa`.
   - Executed **Create / Reset Database** via `http://127.0.0.1/dvwa/setup.php` and confirmed creation of `users`, `access_log`, `security_log`, `guestbook`, seed rows, and `/config/config.inc.php.bak`.
5. **Login & Security Level Verification:**
   - Authenticated at `http://127.0.0.1/dvwa/login.php` using `admin` / `password` and confirmed redirect to `http://127.0.0.1/dvwa/index.php` (`Username: admin`, `Security Level: impossible`, `Locale: en`, `SQLi DB: mysql`).
   - Verified switching across all four security levels (`low`, `medium`, `high`, `impossible`) at `http://127.0.0.1/dvwa/security.php`.
6. **Genuine Screenshot Capture:**
   - Captured 4 unedited `1280x900` screenshots in `screenshots/01-lab-setup/` covering Setup Check, DB initialization messages, logged-in Home page, and Security Level switching.
7. **Capstone Repository Scaffolding:**
   - Created directory skeleton (`docs/`, `vulnerable-audit/`, `patched/{config,lib}/`, `lab-setup/`, `tests/results/`, `screenshots/{01-lab-setup,02-sqli,03-xss-reflected,04-xss-stored,05-verification}/`) with `.gitkeep` placeholders.
   - Authored `.gitignore`, `SECURITY.md`, and `lab-setup/LARAGON_DVWA_PROVISIONING.md`.
   - Left Git uninitialized (`d:\week-8-owasp-vulnerability-audit\.git` not created).

---

## 2. Database Grants & Schema Verification

### Verified User Accounts (`mysql.user`)

| User | Host | Authentication Plugin | Account Locked |
|---|---|---|---|
| `dvwa` | `127.0.0.1` | `caching_sha2_password` | `N` |
| `dvwa` | `localhost` | `caching_sha2_password` | `N` |

### Verified `SHOW GRANTS` Output

```sql
-- dvwa@127.0.0.1
GRANT USAGE ON *.* TO `dvwa`@`127.0.0.1`
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES ON `dvwa`.* TO `dvwa`@`127.0.0.1`

-- dvwa@localhost
GRANT USAGE ON *.* TO `dvwa`@`localhost`
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER, CREATE TEMPORARY TABLES, LOCK TABLES ON `dvwa`.* TO `dvwa`@`localhost`
```

- Confirmed `GRANT USAGE ON *.*` carries zero global privileges (no `FILE`, `SUPER`, `GRANT OPTION`, or cross-database access).

### Verified Initialized `dvwa` Tables

- `access_log`
- `guestbook` (1 seeded comment: `comment_id=1`, `name='test'`, `comment='This is a test comment.'`)
- `security_log`
- `users` (5 seeded users: `admin` (`role='admin'`), `gordonb`, `1337`, `pablo`, `smithy`)

---

## 3. Configuration & Files Created / Modified

### Untracked Runtime Files in `C:\laragon\www\dvwa` (Ignored by Upstream `.gitignore`)
- `C:\laragon\www\dvwa\config\config.inc.php` — created from `config.inc.php.dist` with local `dvwa` DB credentials.
- `C:\laragon\www\dvwa\config\config.inc.php.bak` — automatically created by DVWA `setup.php`.
- **Tracked upstream files modified:** None (`git -C C:\laragon\www\dvwa status --short` and `git diff --stat` are empty).
- **Global Laragon configs (`httpd.conf`, `php.ini`, `my.ini`, MySQL `root@localhost`, `secure-file-priv`):** Unchanged.

### Capstone Workspace Artifacts (`d:\week-8-owasp-vulnerability-audit`)
- `.gitignore` — excludes `.env*`, `config.inc.php`, `config.inc.php.bak`, `patched/config/database.php`, local dumps, logs, and Python/OS/IDE artifacts.
- `SECURITY.md` — documents strictly local `127.0.0.1`-only scope, sandbox isolation rules, non-destructive PoC policy, and secret hygiene.
- `lab-setup/LARAGON_DVWA_PROVISIONING.md` — documents the Laragon stack, network isolation, MySQL `8.4.3` `caching_sha2_password` setup SQL template, DVWA config choices, and PHP `8.3.37` compatibility notes.
- `PHASE_2_IMPLEMENTATION_REPORT.md` — this report.
- Placeholder structure (`.gitkeep`): `docs/`, `vulnerable-audit/`, `patched/config/`, `patched/lib/`, `tests/results/`, `screenshots/02-sqli/`, `screenshots/03-xss-reflected/`, `screenshots/04-xss-stored/`, `screenshots/05-verification/`.

---

## 4. Verification Results

| Check | Outcome | Evidence |
|---|---|---|
| **Network Loopback Isolation** | **PASS** | `Get-NetTCPConnection`: listeners strictly on `127.0.0.1:80`, `127.0.0.1:443`, `127.0.0.1:3306`; no `33060` listener |
| **PHP `mysqli` & `PDO` Auth (`caching_sha2_password`)** | **PASS** | Connected to `127.0.0.1` via TCP/IP as `dvwa@127.0.0.1` using PHP `8.3.37` |
| **DVWA Setup Check (`setup.php`)** | **PASS** | PHP `8.3.37`, `gd`/`mysql`/`pdo_mysql` Installed, `mod_rewrite` Enabled, `config/` & `hackable/uploads/` Writable, DB user `dvwa` -> `127.0.0.1:3306` |
| **Database Initialization (`setup.php`)** | **PASS** | All 4 tables + seed data + `config.inc.php.bak` created; `Setup successful!` displayed |
| **Authentication (`login.php` -> `index.php`)** | **PASS** | Logged in as `admin` / `password`; verified `Username: admin`, `Security Level: impossible` |
| **All Four Security Levels (`security.php`)** | **PASS** | Switched sequentially and verified confirmation + System Info for `low`, `medium`, `high`, and `impossible` |
| **Upstream DVWA Source Integrity** | **PASS** | `git status --short` and `git diff --stat` in `C:\laragon\www\dvwa` both empty |
| **Git State in Capstone Workspace** | **PASS** | Git not initialized (`d:\week-8-owasp-vulnerability-audit\.git` absent) |

---

## 5. Screenshot Paths (`screenshots/01-lab-setup/`)

All screenshots are genuine, unedited browser captures verified visually and via host origin tracking (`http://127.0.0.1`):

- `d:\week-8-owasp-vulnerability-audit\screenshots\01-lab-setup\01-dvwa-setup-check.png` (`182,824` bytes) — Pre-initialization `setup.php` Setup Check verifying PHP `8.3.37`, required extensions, writable paths, and `dvwa` database target.
- `d:\week-8-owasp-vulnerability-audit\screenshots\01-lab-setup\02-dvwa-db-initialized.png` (`96,083` bytes) — Post-initialization `setup.php` confirmation showing table creation, data seeding, `config.inc.php.bak` creation, and `Setup successful!`.
- `d:\week-8-owasp-vulnerability-audit\screenshots\01-lab-setup\03-dvwa-login-home.png` (`289,423` bytes) — Authenticated DVWA Home page (`Welcome to Damn Vulnerable Web Application!`) after login as `admin`.
- `d:\week-8-owasp-vulnerability-audit\screenshots\01-lab-setup\04-dvwa-security-levels.png` (`178,921` bytes) — `security.php` confirmation showing `Security level set to impossible` after verifying `low`, `medium`, `high`, and `impossible`.

---

## 6. Failures, Warnings & Limitations Observed

1. **Initial Setup Screenshot Clipping (Resolved):** The first post-setup capture initially snapped to a narrow viewport (`406x748`) upon redirect/reload; this was resolved by recapturing at desktop `1280x900` (`02-dvwa-db-initialized.png`), which cleanly reset and verified the `dvwa` database idempotently.
2. **Browser Chrome Limitation:** The automated webview browser captures full page contents (`1280x900` / `1280x1200`) without outer OS URL bar chrome; the active origin (`http://127.0.0.1`) was verified by host inspection (`BROWSER_HOST_FACTS`).
3. **Expected Optional Lab Warnings on `setup.php`:** `reCAPTCHA key: Missing`, `allow_url_include: Disabled`, and `API Vendor files installed: Not Installed` appear in red on `setup.php`. None of these affect Week 8's SQL Injection, Reflected XSS, or Stored XSS scope, and leaving `allow_url_include = Off` preserves better PHP hygiene.
4. **Deferred PHP `8.3.37` & Global Config Items:** Unmodified DVWA remains subject to PHP `8.3.37` `MYSQLI_REPORT_STRICT` exceptions on malformed SQL (to be documented during Phase 3/4 audit rather than patched in DVWA itself), and global Laragon settings (`secure-file-priv=""`, passwordless `root@localhost`, unused `443` listener) remain unchanged per Phase 2 safeguards.

---

**Ready for Review:** Phase 2 is complete. Awaiting your explicit approval to begin **Phase 3 (Source Code Audit & Vulnerability Identification)**.
