# Final Security Audit Report — Week 8 OWASP Capstone

**Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation  
**Repository:** `https://github.com/injmam089/week-8-owasp-vulnerability-audit` (`main` @ `93d9eef` + pending Phases 4–7)  
**Target Lab:** DVWA `C:\laragon\www\dvwa` (upstream commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`)  
**Remediated Stack:** `patched/` (`PHP 8.3.37` + `MySQL 8.4.3` `dvwa_patched`)  
**Audit Date:** `2026-11-27`  

---

## 1. Project Scope

This capstone audited OWASP Top 10 (2021) **A03:2021 — Injection** (SQL Injection, Reflected XSS, Stored XSS) and supporting security controls (`CWE-209`, `CWE-352`, `CWE-602`, `CWE-693`, `CWE-1004`) within an isolated local loopback (`127.0.0.1`) environment on Windows 11. All original DVWA files were preserved unmodified as a read-only audit baseline, while all defensive remediations were implemented separately under `patched/` against a dedicated `dvwa_patched` schema.

---

## 2. Phase-by-Phase Completion Summary

| Phase | Scope & Outcome | Key Artifacts |
|---|---|---|
| **Phase 1 — Master Planning** | Inspected host environment, evaluated deployment strategy, designed 7-phase plan & test strategy | `WEEK8_MASTER_PLAN.md` |
| **Phase 2 — Local Lab Provisioning** | Provisioned `dvwa` DB with scoped `dvwa@127.0.0.1` (`caching_sha2_password`), initialized DVWA via `setup.php`, verified all 4 security levels, scaffolded repository | `PHASE_2_INSPECTION_REPORT.md`, `PHASE_2_IMPLEMENTATION_REPORT.md`, `SECURITY.md`, `.gitignore`, `lab-setup/LARAGON_DVWA_PROVISIONING.md`, `screenshots/01-lab-setup/` |
| **Phase 3 — Source Code Audit** | Audited exact PHP/JS/SQL flows across `sqli`, `xss_r`, `xss_s` (`low`/`medium`/`high`/`impossible`) and shared helpers | `docs/PHASE_3_SOURCE_CODE_AUDIT_REPORT.md`, `vulnerable-audit/{sqli,reflected-xss,stored-xss}/`, `PHASE_3_IMPLEMENTATION_REPORT.md` |
| **Phase 4 — Controlled Verification** | Verified fresh loopback baseline, confirmed `sqli/low` exploitation (`01-sqli-low.png`) & `impossible` rejection (`04-sqli-impossible.png`); documented safety-filter-blocked XSS/bypass tests honestly as **Inconclusive** | `docs/PHASE_4_CONTROLLED_VERIFICATION_REPORT.md`, `PHASE_4_IMPLEMENTATION_REPORT.md`, `screenshots/02-controlled-verification/` |
| **Phase 5 — Defensive Remediation** | Built standalone `patched/` PHP `8.3` implementation, SQL schema/least-privilege templates, secure coding guidelines, and traceability mapping | `patched/*`, `lab-setup/{schema-patched.sql, db-least-privilege.sql}`, `docs/SECURE_CODING_GUIDELINES.md`, `docs/PHASE_5_REMEDIATION_REPORT.md`, `PHASE_5_IMPLEMENTATION_REPORT.md` |
| **Phase 6 — Security Regression Testing** | Provisioned isolated `dvwa_patched` DB & `dvwa_patched_app@127.0.0.1`; verified `6/6` DB isolation tests, `39/39` automated HTTP/DOM tests, and `4/4` browser UI checks | `tests/run_regression_suite.php`, `tests/results/*`, `screenshots/05-verification/*`, `docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md`, `PHASE_6_IMPLEMENTATION_REPORT.md` |
| **Phase 7 — Final Audit & Readiness** | Audited full inventory, created `README.md`, `SCREENSHOT_INDEX.md`, `VULNERABILITY_REMEDIATION_MATRIX.md`, ran secret/syntax/integrity scans | `README.md`, `screenshots/SCREENSHOT_INDEX.md`, `docs/VULNERABILITY_REMEDIATION_MATRIX.md`, `docs/FINAL_SECURITY_AUDIT_REPORT.md`, `FINAL_IMPLEMENTATION_REPORT.md`, `PHASE_7_IMPLEMENTATION_REPORT.md` |

---

## 3. Vulnerability & Remediation Summary

1. **SQL Injection (`CWE-89`):** Remediated via strict base-10 positive integer allow-list (`validate_positive_int()`), native PDO prepared statements (`PDO::ATTR_EMULATE_PREPARES => false`, `PDO::PARAM_INT`), masked `PDOException` handling, and table-scoped `SELECT` privileges (`dvwa_patched_app`).
2. **Reflected XSS (`CWE-79`):** Remediated via UTF-8/control-byte/length validation (`validate_text_input()`), explicit context-aware `htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` encoding at HTML body and attribute sinks, and strict `Content-Security-Policy` (`script-src 'self'`, `style-src 'self'`) + `X-Content-Type-Options: nosniff`.
3. **Stored XSS (`CWE-79`):** Remediated via server-side column-matched bounds (`1..100`, `1..300`), parameterized PDO `INSERT`/`SELECT`, canonical storage without double-encoding or backslash corruption, single-pass render-time HTML encoding, CSPRNG `random_bytes(32)` + `hash_equals()` Anti-CSRF protection, and `HttpOnly`/`SameSite=Lax` session cookies.

---

## 4. Findings vs. Verification Breakdown (Static, Dynamic, Implemented & Tested)

### 4.1 Static Source Audit Findings (Phase 3)
- **SQLi (`sqli`):** Confirmed `CWE-89` SQL string interpolation in `low.php:10`, unquoted numeric SQL with ineffective `mysqli_real_escape_string()` in `medium.php:7,11`, and unvalidated `$_SESSION['id']` from `session-input.php` in `high.php:5,10`. `impossible.php` uses PDO `prepare()`, though with permissive `is_numeric()` and unencoded DB outputs.
- **Reflected XSS (`xss_r`):** Confirmed `CWE-79` raw HTML body reflection in `low.php:8` and bypassable `<script>` denylists in `medium.php:8` (`str_replace`) and `high.php:8` (`preg_replace`). `impossible.php:9` uses `htmlspecialchars()`, but omits array type guards (`?name[]=x` `TypeError`) and places CSRF `user_token` in `GET` URLs.
- **Stored XSS (`xss_s`):** Confirmed `CWE-79` unencoded output in `dvwaGuestbook()` (`dvwaPage.inc.php:621-625`) at `low`, `medium`, and `high`; asymmetrical sanitization in `medium.php:14` and `high.php:14` leaving `txtName` vulnerable past client `maxlength="10"`; and double-encoding plus missing `btnClear` CSRF in `impossible.php`.

### 4.2 Dynamically Confirmed Findings (Phase 4)
- **SQLi `low`:** Confirmed `1' OR '1'='1` returned all 5 rows, `1' UNION SELECT 'SQLI-VERIFIED', @@version #` returned `SQLI-VERIFIED` and `8.4.3`, and `'` triggered PHP `8.3.37` `Uncaught mysqli_sql_exception` on `low.php:11`.
- **Functional & Defensive Baselines:** Confirmed `id=1` lookups across `low`, `medium`, `high` (`session-input.php` popup flow), and `impossible`; `impossible` non-numeric `id=abc` rejection (`0` rows/errors); `xss_r` `low` (`Alice`) and `impossible` (`Alice & Bob` -> `Hello Alice &amp; Bob`); and `xss_s` seeded guestbook read-only rendering (`test`).

### 4.3 Inconclusive Tests (Phase 4)
- Automated browser verification of SQLi exploit probes on `medium`, `high`, and `impossible` (plus post-restart `low` retry) and all active **Reflected XSS** and **Stored XSS** script/event-handler probes were blocked by automated browser/model safety filters (`REFUSED / POLICY_REFUSAL_UNSAFE_CONTENT` and Gemini content filters) and are recorded as **Inconclusive**.

### 4.4 Phase 5 Implemented Remediation
- Implemented standalone PHP `8.3` modules (`patched/sqli_patched.php`, `patched/xss_reflected_patched.php`, `patched/xss_stored_patched.php`), shared libraries (`patched/lib/{validation,encoding,csrf}.php`), runtime/header hardening (`patched/config/security_headers.php`), DB connector (`patched/config/db_connect.php`), and least-privilege SQL templates (`lab-setup/{schema-patched,db-least-privilege}.sql`).

### 4.5 Phase 6 Automated and Manual Security Verification
- **PHP Syntax (`php -l`):** `12 / 12` PHP files across `patched/` and `tests/` (`11` tracked/template files plus gitignored `patched/config/database.php`) passed with zero syntax errors.
- **Database Least-Privilege Isolation:** `6 / 6` passed (`dvwa_patched_app@127.0.0.1` denied cross-DB reads on `dvwa.*`, denied `DELETE`/`UPDATE`/`DROP` on `dvwa_patched.*`, and blocked from `LOAD_FILE()`).
- **Automated Regression Suite (`tests/run_regression_suite.php`):** `39 / 39` passed (`0` failed, `0` skipped) against live HTTP `127.0.0.1:8088` and live MySQL `8.4.3` (`HDR-01`–`05`, `SQLI-00`–`16`, `RXSS-01`–`11`, `SXSS-01`–`06`).
- **Browser UI & DOM Checks (`1280x900`):** `4 / 4` passed (`0` console errors); `BRW-05` browser DOM hidden-field `csrf_token` mutation was **Inconclusive** due to browser safety filtering, while HTTP CSRF `403` rejection passed in automated tests `SXSS-02` and `SXSS-03`.
- **Verification Scope Caveat:** Passing `39/39` regression tests demonstrates expected defensive behavior for the tested inputs and scenarios against the local test suite; it does **not** constitute proof that the entire application is universally secure against all possible threats.

---

## 5. Evidence Inventory, Secret Scan & Repository Integrity

- **Evidence Inventory:** `11` genuine `1280x900` PNG screenshots across `01-lab-setup/` (`4`), `02-controlled-verification/` (`3`), and `05-verification/` (`4`), plus `3` raw test logs (`tests/results/`) and `2` mirrored verification logs (`screenshots/05-verification/`). Cataloged in [SCREENSHOT_INDEX.md](../screenshots/SCREENSHOT_INDEX.md).
- **Secret Scan Results:** No matches were detected by the documented credential and token-pattern scans across the scanned workspace text files and Git history (checked against both local DB passwords in `C:\laragon\www\dvwa\config\config.inc.php` and `patched/config/database.php`, plus token/private-key regexes `ghp_`, `github_pat_`, `AIza`, `PRIVATE KEY`, `AKIA`, `sk-`).
- **Database & Source Integrity:** Original DVWA (`C:\laragon\www\dvwa`, `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`) unmodified (`git status --short` empty); `dvwa.users=5`, `dvwa.guestbook=1`; `dvwa_patched.users=5`, `dvwa_patched.guestbook=1` (synthetic rows cleaned); `patched/config/database.php` verified gitignored.

---

## 6. Outstanding Risks & Limitations

1. **HTTP Test Environment & Cookie `Secure` Attribute:** The local `127.0.0.1:8088` verification environment runs over plain HTTP, so `patched_start_secure_session()` does **not** activate the `Secure` cookie attribute locally (`$isHttps` is false). Any HTTPS deployment should verify that HTTPS is terminated cleanly and `Secure` cookies are enforced.
2. **Global Laragon Defaults Outside Scope:** Global Laragon `my.ini` (`secure-file-priv=""`, passwordless `root@localhost`) and `php.ini` (`display_errors=On` needed by DVWA) remain unmodified per Phase 2 boundaries; `patched/` overrides `display_errors=0` at runtime and uses a dedicated non-root `dvwa_patched_app` account.
3. **Obsolete Empty `.gitkeep` Folders:** `screenshots/02-sqli/.gitkeep`, `03-xss-reflected/.gitkeep`, and `04-xss-stored/.gitkeep` from Phase 2 are superseded by `02-controlled-verification/` and `05-verification/` and are recommended for `git rm` prior to the final commit.

---

## 7. Submission Readiness Assessment

**Assessment: SUBMISSION-READY (Pending Final User Commit/Push Approval).**  
All technical objectives, defensive code requirements, automated regression verification (`39/39`), DB least-privilege verification (`6/6`), genuine screenshot documentation (`11` PNGs), secret-pattern scans (no matches detected), and transparent reporting of Phase 4 safety-filter limitations are complete. No commit, tag, release, or push has been executed without explicit approval.
