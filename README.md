# OWASP Top 10 Vulnerability Audit & Defensive Code Remediation

![PHP 8.3](https://img.shields.io/badge/PHP-8.3.37-777BB4?style=flat-square&logo=php&logoColor=white)
![MySQL 8.4](https://img.shields.io/badge/MySQL-8.4.3-4479A1?style=flat-square&logo=mysql&logoColor=white)
![OWASP Top 10:2021](https://img.shields.io/badge/OWASP%20Top%2010-2021%20A03-000000?style=flat-square&logo=owasp&logoColor=white)
![CWE-89](https://img.shields.io/badge/CWE--89-SQL%20Injection-critical?style=flat-square)
![CWE-79](https://img.shields.io/badge/CWE--79-XSS-orange?style=flat-square)
![Regression Tests: 39/39](https://img.shields.io/badge/Regression%20Tests-39%2F39%20Passing-brightgreen?style=flat-square)
![Project Status: Completed](https://img.shields.io/badge/Project%20Status-Completed-blue?style=flat-square)

**GetIntern 8-Week Cybersecurity Internship — Week 8 Capstone**  
**Focus:** OWASP Top 10 (`A03:2021 — Injection`) Source Audit, Controlled Local Verification, Defensive PHP/PDO Remediation & Regression Testing  
**Environment:** Windows 11 · Laragon (`Apache 2.4.71`, `PHP 8.3.37`, `MySQL 8.4.3`) · DVWA (`master` @ `502ac15`)

---

## 1. Executive Summary

This capstone delivers a structured seven-phase Application Security (AppSec) audit and defensive software remediation project centered on **Damn Vulnerable Web Application (DVWA)** inside an isolated local loopback (`127.0.0.1`) laboratory:

- **Three Audited Vulnerability Classes:** Line-by-line PHP/SQL/HTML source inspection across **SQL Injection (`CWE-89`)**, **Reflected Cross-Site Scripting (`CWE-79`)**, and **Stored Cross-Site Scripting (`CWE-79`)**, along with supporting error-disclosure, Anti-CSRF, cookie-flag, and HTTP security header findings.
- **Seven Completed Phases:** Environment inspection and master planning (Phase 1), isolated local lab provisioning (Phase 2), source-code audit (Phase 3), controlled local verification (Phase 4), standalone PHP defensive remediation (Phase 5), automated HTTP/DOM/MySQL regression and browser verification (Phase 6), and final documentation and repository readiness review (Phase 7).
- **Separate Hardened PHP Modules (`patched/`):** Upstream DVWA (`C:\laragon\www\dvwa`) remains unmodified as the audit baseline, while remediated modules run separately against an isolated `dvwa_patched` database schema using a least-privilege MySQL account (`dvwa_patched_app`).
- **Verification Outcomes:** `39/39` automated HTTP/DOM/PDO regression tests and `6/6` database least-privilege isolation checks passed against the patched implementation, alongside `4/4` browser UI/DOM checks (`0` console errors).
- **Transparent Limitation Disclosure:** During Phase 4 dynamic browser verification, active XSS and `medium`/`high` SQLi exploit attempts—as well as Phase 6 browser DOM hidden-input `csrf_token` mutation (`BRW-05`)—were blocked by automated browser/model safety filters (`REFUSED / POLICY_REFUSAL_UNSAFE_CONTENT`). Those blocked tests are reported transparently as **Inconclusive** rather than bypassed or fabricated.

---

## 2. Project Objectives

1. Provision DVWA strictly on `127.0.0.1` with scoped database privileges (`dvwa.*` only, excluding `root` and global `FILE` privileges).
2. Perform a line-by-line source code audit of DVWA's **SQL Injection (`sqli`)**, **Reflected XSS (`xss_r`)**, and **Stored XSS (`xss_s`)** modules across `low`, `medium`, `high`, and `impossible` levels.
3. Validate findings locally under strict non-destructive safety rules without modifying upstream DVWA or touching external systems.
4. Build standalone defensive PHP `8.3` remediation examples under `patched/` using **PDO prepared statements**, **strict server-side allow-list validation**, **context-aware output encoding**, **CSPRNG Anti-CSRF protection**, **least-privilege DB grants**, and **defense-in-depth HTTP headers**.
5. Verify both functional correctness and security resistance for the tested vectors via automated HTTP/DOM/PDO regression tests and genuine browser captures.

---

## 3. Scope & Local Lab Architecture

```text
+----------------------------------------------------------------------------+
|                    LOCAL WORKSTATION (127.0.0.1 ONLY)                      |
|                                                                            |
|  [A] Unmodified Audit Target (Apache 127.0.0.1:80)                         |
|      http://127.0.0.1/dvwa/  -->  C:\laragon\www\dvwa\ (commit 502ac15)    |
|      DB: `dvwa` schema via scoped user `dvwa`@`127.0.0.1`                  |
|                                                                            |
|  [B] Separated Patched Application (PHP 8.3.37 Built-In 127.0.0.1:8088)    |
|      http://127.0.0.1:8088/  -->  D:\week-8-owasp-vulnerability-audit\patched\
|        - sqli_patched.php                                                  |
|        - xss_reflected_patched.php                                         |
|        - xss_stored_patched.php                                            |
|      DB: `dvwa_patched` schema via least-privilege `dvwa_patched_app`      |
|          (SELECT on users; SELECT, INSERT on guestbook ONLY)               |
+----------------------------------------------------------------------------+
                                    |
                          TCP 127.0.0.1:3306
                     (MySQL 8.4.3, mysqlx=0, no 33060)
```

- **Strict Separation:** Original DVWA files at `C:\laragon\www\dvwa` remain unmodified; remediated modules run separately against their own isolated `dvwa_patched` schema with cross-database access to `dvwa.*` explicitly denied.

---

## 4. Technology Stack

| Component | Version / Details |
|---|---|
| **Audit Sandbox** | DVWA (`https://github.com/digininja/DVWA.git`, commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`) |
| **Web / Runtime** | Apache `2.4.71` (Laragon), PHP `8.3.37` (ZTS VC16 x64, `PDO`, `pdo_mysql`, `curl`, `dom`, `mbstring`) |
| **Database** | MySQL `8.4.3` Community Server (`caching_sha2_password`, `utf8mb4`, `InnoDB`, `bind-address=127.0.0.1`) |
| **Security Controls** | Native PDO Prepared Statements (`ATTR_EMULATE_PREPARES => false`), `htmlspecialchars(..., ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`, `random_bytes(32)` + `hash_equals()`, strict `CSP` / `X-Content-Type-Options` / `X-Frame-Options`, `HttpOnly` + `SameSite=Lax` |
| **Verification** | Custom zero-dependency PHP `8.3` HTTP/DOM regression suite ([run_regression_suite.php](tests/run_regression_suite.php)) & Chromium browser verification |

---

## 5. OWASP Vulnerability Coverage & Preliminary Severity Assessment

### 5.1 Preliminary Vulnerability Severity Matrix

> **Severity Rating Disclaimer:** The classifications below are preliminary qualitative assessments derived from static source review and deployment context—**not** formally validated CVSS scores. Actual severity in any production environment depends on exploitability, authentication boundaries, privilege context, and compensating controls.

| Vulnerability | CWE | Preliminary Severity | Rationale & Deployment Context |
|---|---|---|---|
| **SQL Injection** | `CWE-89` | **High** | Direct SQL query manipulation can read or alter database data across the application's schema; mitigated locally in DVWA by `127.0.0.1` binding and absence of global `FILE` privileges on the `dvwa` DB user. |
| **Reflected Cross-Site Scripting** | `CWE-79` | **Context-dependent** | Impact varies with victim interaction, authentication scope, `HttpOnly` cookie posture (`false` on DVWA `low`/`medium`/`high`), and presence of `Content-Security-Policy`. |
| **Stored Cross-Site Scripting** | `CWE-79` | **Context-dependent** | Persistent script injection affects every authenticated visitor viewing the guestbook; severity depends on user privilege levels, session cookie protection, and output encoding posture. |
| **Verbose SQL & Exception Errors** | `CWE-209` | **Context-dependent** | Exposes SQL syntax fragments, PHP file paths, and stack traces when `display_errors=On` (amplified under PHP `8.3` `MYSQLI_REPORT_STRICT`); severity depends on whether sensitive environment details are leaked to untrusted users. |
| **CSRF & Session Cookie Weaknesses** | `CWE-352` / `CWE-1004` | **Context-dependent** | State-changing actions without Anti-CSRF tokens (`btnClear` across DVWA levels, `session-input.php`, lower-level guestbook submissions) and cookies lacking `HttpOnly`/`SameSite` depend on victim session state and browser context. |

### 5.2 Static Source Audit Findings (Phase 3) vs. Dynamic Status (Phase 4)

| Module | CWE | Phase 3 Static Audit Findings | Phase 4 Dynamic Verification Status |
|---|---|---|---|
| **SQL Injection (`sqli`)** | `CWE-89`, `CWE-209` | **`low.php:10`** interpolates `$_REQUEST['id']` inside `'...'`; **`medium.php:7,11`** runs `mysqli_real_escape_string()` on unquoted numeric `= $id` (`<select>` bypassable); **`high.php:5,10`** trusts unvalidated `$_SESSION['id']` from `session-input.php`; **`impossible.php`** uses PDO `prepare()` + `is_numeric()`. PHP `8.3` `MYSQLI_REPORT_STRICT` exposes `mysqli_sql_exception` stack traces on syntax errors. | **`low` Confirmed:** `1' OR '1'='1` returned 5 rows; `UNION SELECT` returned `8.4.3`; `'` triggered `Uncaught mysqli_sql_exception` at `low.php:11`. **`medium` / `high` baselines** (`id=1`, `session-input.php`) & **`impossible` checks** (`id=1`, `id=abc`) confirmed. Exploit probes on `medium`/`high`/`impossible` **Inconclusive** (blocked by browser/model safety controls). |
| **Reflected XSS (`xss_r`)** | `CWE-79`, `CWE-693`, `CWE-598` | **`low.php:8`** echoes raw `$_GET['name']` in `<pre>`; **`medium.php:8`** uses case-sensitive `str_replace('<script>')`; **`high.php:8`** uses `script`-only `preg_replace`; **`impossible.php:9`** uses `htmlspecialchars()`, but omits array guard (`?name[]=x` `TypeError`) and places CSRF token in `GET` URL. | **Baselines Confirmed:** `name=Alice` (`low`) and `name=Alice & Bob` (`impossible` -> `Hello Alice &amp; Bob`). Active script/event-handler exploit tests **Inconclusive** (blocked by safety controls). |
| **Stored XSS (`xss_s`)** | `CWE-79`, `CWE-602`, `CWE-352` | **`dvwaGuestbook()`** (`dvwaPage.inc.php:621-625`) renders stored rows unencoded at `low`, `medium`, `high`. **`low.php`** uses SQL escaping only; **`medium.php:14`** & **`high.php:14`** sanitize `$message` yet leave `$name` (`txtName`) protected only by `<script>` denylists and client `maxlength="10"` (vs. DB `varchar(100)`). **`impossible.php`** prevents XSS but double-encodes `&`/`'` and lacks CSRF on `btnClear`. | **Baseline Confirmed:** Read-only verification confirmed original seeded entry (`Name: test`). Active synthetic Stored XSS exploit tests **Inconclusive** (blocked by safety controls; zero synthetic rows added to `dvwa.guestbook`). |

---

## 6. Before-and-After Remediation Examples (Illustrative)

> **Note:** The before-and-after code pairs below are **illustrative summaries** aligned with the audited DVWA root causes and the actual helper implementations in [sqli_patched.php](patched/sqli_patched.php), [xss_reflected_patched.php](patched/xss_reflected_patched.php), and [encoding.php](patched/lib/encoding.php).

### 6.1 SQL Injection (`CWE-89`)

**Illustrative Vulnerable Pattern** *(string interpolation into SQL, analogous to DVWA `sqli/source/low.php:10`)*:
```php
$id = $_GET['id'];
$query = "SELECT * FROM users WHERE user_id = '$id'";
$result = mysqli_query($conn, $query);
```

**Defensive Pattern Implemented** *(aligned with `handle_sqli_lookup()` / `lookup_user_by_id()` in `patched/sqli_patched.php` & `patched/lib/validation.php`)*:
```php
$check = validate_positive_int($_GET['id'] ?? null);
if (!$check['ok']) {
    http_response_code(400);
    // Render clean generic validation message without reaching the database
}

// $pdo uses PDO::ATTR_EMULATE_PREPARES => false (patched/config/db_connect.php)
$stmt = $pdo->prepare('SELECT user_id, first_name, last_name FROM users WHERE user_id = :id LIMIT 1');
$stmt->bindValue(':id', (int) $check['value'], PDO::PARAM_INT);
$stmt->execute();
```

### 6.2 Cross-Site Scripting (`CWE-79`)

**Illustrative Vulnerable Pattern** *(unencoded reflection into HTML body, analogous to DVWA `xss_r/source/low.php:8`)*:
```php
echo $_GET['name'];
```

**Defensive Pattern Implemented** *(aligned with `patched/xss_reflected_patched.php` & `patched/lib/encoding.php:13-16`)*:
```php
// 1. Strict string/UTF-8/length validation (blocks array TypeError & control bytes)
$check = validate_text_input($_GET['name'] ?? null, 'Name', 1, 100, false);

// 2. Context-aware HTML encoding at the output sink (patched/lib/encoding.php)
function encode_html(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

echo '<pre class="result-box">Hello ' . encode_html($check['value']) . '</pre>';
```

### 6.3 Stored XSS & Supporting Controls (`patched/xss_stored_patched.php`)
- **Canonical Storage + Render-Time Encoding:** Validates `txtName` (`1..100`) and `mtxMessage` (`1..300`) server-side, stores raw validated text via PDO `INSERT` (preventing backslash corruption and input-time double-encoding), and applies `encode_html()` once at render time.
- **Anti-CSRF, Cookie & Header Hardening:** Uses `random_bytes(32)` + `hash_equals()` rotating CSRF tokens on `POST`, `HttpOnly` + `SameSite=Lax` + `session.use_strict_mode=1` cookies, `display_errors=0`, and strict `Content-Security-Policy` (`script-src 'self'`, `style-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`).

---

## 7. Verification Methodology & Actual Test Results

Phase 6 executed automated and manual verification against `patched/` served on `http://127.0.0.1:8088` and backed by MySQL `8.4.3` (`dvwa_patched` schema, least-privilege `dvwa_patched_app@127.0.0.1`):

| Verification Suite | Scope | Passed | Failed | Skipped / Inconclusive | Evidence |
|---|---|---|---|---|---|
| **PHP `8.3.37` Syntax (`php -l`)** | All PHP files in `patched/` and `tests/` (`11` tracked/template + gitignored `database.php`) | `12` | `0` | `0` | [FINAL_SECURITY_AUDIT_REPORT.md](docs/FINAL_SECURITY_AUDIT_REPORT.md) |
| **DB Least-Privilege Isolation** | Cross-DB `dvwa.*` blocked (`42000`), `DELETE`/`UPDATE`/`DROP` blocked (`42000`), `LOAD_FILE()` blocked | `6` | `0` | `0` | [PHASE_6_SECURITY_VERIFICATION_REPORT.md](docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md) |
| **Automated HTTP/DOM Suite (`tests/run_regression_suite.php`)** | Headers/CSP (`5`), SQLi & Exception Masking (`17`), Reflected XSS (`11`), Stored XSS & CSRF (`6`) | `39` | `0` | `0` | [regression_report.txt](tests/results/regression_report.txt), [http_headers.txt](tests/results/http_headers.txt) |
| **Interactive Browser Verification (`1280x900`)** | Valid `id=1`, invalid `id=abc`, `<b>Alice</b> & "Bob"` reflected, persistent guestbook `GET` reload, `0` console errors | `4` | `0` | `1` (`BRW-05`: browser DOM hidden `csrf_token` mutation blocked by safety filter; HTTP CSRF `403` verified in `SXSS-02` & `SXSS-03`) | [SCREENSHOT_INDEX.md](screenshots/SCREENSHOT_INDEX.md) |

---

## 8. Key Screenshot Evidence

| Lab Setup (`01-lab-setup/`) | Controlled Verification (`02-controlled-verification/`) | Patched Verification (`05-verification/`) |
|---|---|---|
| ![DVWA Setup](screenshots/01-lab-setup/02-dvwa-db-initialized.png) | ![SQLi Low](screenshots/02-controlled-verification/01-sqli-low.png) | ![SQLi Patched](screenshots/05-verification/02-sqli-patched-rejected.png) |
| ![DVWA Security Levels](screenshots/01-lab-setup/04-dvwa-security-levels.png) | ![SQLi Impossible](screenshots/02-controlled-verification/04-sqli-impossible.png) | ![Stored XSS Patched](screenshots/05-verification/04-xss-stored-patched.png) |

See [screenshots/SCREENSHOT_INDEX.md](screenshots/SCREENSHOT_INDEX.md) for the complete catalog of all 11 genuine screenshots and 3 verification logs/reports (`2` mirrored plain-text captures + JSON audit log).

---

## 9. Documentation Index

| Document | Focus | Link |
|---|---|---|
| **Master Plan** | Environment evaluation, architecture & 7-phase plan | [WEEK8_MASTER_PLAN.md](WEEK8_MASTER_PLAN.md) |
| **Phase 3 Source Code Audit** | Root-cause analysis across DVWA `sqli`, `xss_r`, `xss_s` | [docs/PHASE_3_SOURCE_CODE_AUDIT_REPORT.md](docs/PHASE_3_SOURCE_CODE_AUDIT_REPORT.md) |
| **Phase 4 Controlled Verification** | Local dynamic checks, PHP 8.3 findings & inconclusive boundaries | [docs/PHASE_4_CONTROLLED_VERIFICATION_REPORT.md](docs/PHASE_4_CONTROLLED_VERIFICATION_REPORT.md) |
| **Phase 5 Remediation Report** | Defensive controls implemented under `patched/` | [docs/PHASE_5_REMEDIATION_REPORT.md](docs/PHASE_5_REMEDIATION_REPORT.md) |
| **Phase 6 Security Verification** | Automated (`39/39`), DB isolation (`6/6`), and browser (`4/4`) results | [docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md](docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md) |
| **Final Security Audit Report** | Consolidated findings, limitations, scan scope & readiness | [docs/FINAL_SECURITY_AUDIT_REPORT.md](docs/FINAL_SECURITY_AUDIT_REPORT.md) |
| **Vulnerability Remediation Matrix** | End-to-end CWE, source, patch & test ID traceability | [docs/VULNERABILITY_REMEDIATION_MATRIX.md](docs/VULNERABILITY_REMEDIATION_MATRIX.md) |
| **Secure Coding Guidelines** | PHP 8.3 + MySQL 8.4 defensive engineering standards | [docs/SECURE_CODING_GUIDELINES.md](docs/SECURE_CODING_GUIDELINES.md) |
| **Screenshot & Evidence Index** | Catalog of all 11 PNG captures and 3 verification logs/reports | [screenshots/SCREENSHOT_INDEX.md](screenshots/SCREENSHOT_INDEX.md) |

---

## 10. Repository Structure

```text
week-8-owasp-vulnerability-audit/
├── README.md                                  # Capstone overview, architecture & reproducibility guide
├── SECURITY.md                                # Local-only sandbox & responsible-use rules
├── WEEK8_MASTER_PLAN.md                       # 7-phase capstone blueprint
├── .gitignore                                 # Excludes DB credentials, local configs, dumps & logs
├── PHASE_2_INSPECTION_REPORT.md               # Pre-configuration stack & PHP 8.3/MySQL 8.4 check
├── PHASE_2_IMPLEMENTATION_REPORT.md           # DVWA local provisioning report
├── PHASE_3_IMPLEMENTATION_REPORT.md           # Source audit completion report
├── PHASE_4_IMPLEMENTATION_REPORT.md           # Controlled verification summary
├── PHASE_5_IMPLEMENTATION_REPORT.md           # Defensive remediation summary
├── PHASE_6_IMPLEMENTATION_REPORT.md           # Security regression testing summary
├── PHASE_7_IMPLEMENTATION_REPORT.md           # Final readiness & submission checklist
├── FINAL_IMPLEMENTATION_REPORT.md             # Capstone executive implementation summary
├── FINAL_DOCUMENTATION_POLISH_REPORT.md       # Documentation review & validation report
├── docs/
│   ├── PHASE_3_SOURCE_CODE_AUDIT_REPORT.md
│   ├── PHASE_4_CONTROLLED_VERIFICATION_REPORT.md
│   ├── PHASE_5_REMEDIATION_REPORT.md
│   ├── PHASE_6_SECURITY_VERIFICATION_REPORT.md
│   ├── FINAL_SECURITY_AUDIT_REPORT.md
│   ├── SECURE_CODING_GUIDELINES.md
│   └── VULNERABILITY_REMEDIATION_MATRIX.md
├── lab-setup/
│   ├── LARAGON_DVWA_PROVISIONING.md           # Loopback-only Laragon + DVWA setup notes
│   ├── schema-patched.sql                     # Isolated `dvwa_patched` schema
│   └── db-least-privilege.sql                 # Least-privilege MySQL 8.4 user template
├── vulnerable-audit/
│   ├── sqli/SQLI_SOURCE_AUDIT.md
│   ├── reflected-xss/REFLECTED_XSS_SOURCE_AUDIT.md
│   └── stored-xss/STORED_XSS_SOURCE_AUDIT.md
├── patched/                                   # Standalone secure PHP 8.3 reference implementation
│   ├── index.php
│   ├── sqli_patched.php
│   ├── xss_reflected_patched.php
│   ├── xss_stored_patched.php
│   ├── assets/style.css
│   ├── config/{database.example.php, db_connect.php, security_headers.php}
│   └── lib/{csrf.php, encoding.php, validation.php}
├── tests/
│   ├── run_regression_suite.php               # 39-case live HTTP/DOM/PDO regression runner
│   └── results/{regression_report.txt, regression_report.json, http_headers.txt}
└── screenshots/
    ├── SCREENSHOT_INDEX.md
    ├── 01-lab-setup/                          # Phase 2 genuine lab setup captures (4 PNGs)
    ├── 02-controlled-verification/            # Phase 4 genuine verification captures (3 PNGs)
    └── 05-verification/                       # Phase 6 genuine patched captures & logs (4 PNGs, 2 TXTs)
```

---

## 11. Reproducibility Checklist & Local Setup

> **Privilege Separation Notice:** Schema creation (`schema-patched.sql`), user creation (`db-least-privilege.sql`), and post-test row cleanup require a database **administrator** session (`root` on `127.0.0.1:3306`). The PHP web application itself runs strictly under the **least-privilege** `dvwa_patched_app` account (`SELECT` on `users`; `SELECT, INSERT` on `guestbook`—it cannot `UPDATE`, `DELETE`, or `DROP`).

1. **Check PHP and MySQL versions & extensions:**
   ```powershell
   php -v                  # Tested with PHP 8.3.37 (requires pdo_mysql, curl, dom, mbstring)
   mysql --version         # Tested with MySQL 8.4.3 bound strictly to 127.0.0.1:3306
   ```
2. **Provision the isolated `dvwa_patched` schema** *(DB administrator)*:
   ```powershell
   Get-Content -Raw lab-setup\schema-patched.sql | mysql -h 127.0.0.1 -P 3306 -u root
   ```
3. **Create the least-privilege application account** *(DB administrator)*:
   - Edit a local copy of `lab-setup\db-least-privilege.sql` to replace `CHANGE_ME_LOCAL_ONLY` with a unique strong local password, then run it as `root` against `127.0.0.1:3306`.
4. **Configure local credentials safely (never commit secrets):**
   - Set environment variables (`PATCHED_DB_HOST=127.0.0.1`, `PATCHED_DB_PORT=3306`, `PATCHED_DB_NAME=dvwa_patched`, `PATCHED_DB_USER=dvwa_patched_app`, `PATCHED_DB_PASS=<your-local-password>`), **or** copy `patched\config\database.example.php` to `patched\config\database.php` (excluded by `.gitignore`). `patched\config\db_connect.php` rejects placeholder passwords and `root`.
5. **Start the local PHP server strictly on loopback:**
   ```powershell
   php -S 127.0.0.1:8088 -t patched
   ```
6. **Run the automated regression suite:**
   ```powershell
   php tests\run_regression_suite.php
   ```
7. **Review generated reports and headers:**
   - Inspect `tests\results\regression_report.txt`, `tests\results\regression_report.json`, and `docs\PHASE_6_SECURITY_VERIFICATION_REPORT.md` (or check `http://127.0.0.1:8088/` in a local browser).
8. **Clean synthetic test records** *(DB administrator — `dvwa_patched_app` intentionally lacks `DELETE`)*:
   ```sql
   DELETE FROM dvwa_patched.guestbook WHERE comment_id > 1;
   ALTER TABLE dvwa_patched.guestbook AUTO_INCREMENT = 2;
   ```
   Stop local PHP, Apache, and MySQL servers when finished.

---

## 12. Limitations & Responsible-Use Statement

- **Educational Sandbox Only:** All analysis, verification, and testing target strictly local `127.0.0.1` instances (`C:\laragon\www\dvwa` and `patched/`). Never scan, probe, or exploit public websites or unauthorized systems. See [SECURITY.md](SECURITY.md).
- **Phase 4 Dynamic Coverage Limitation:** While `sqli/low.php` exploitation, `impossible` defensive rejections, and benign workflows across all levels were verified dynamically in the browser, active XSS and `medium`/`high` SQLi exploit executions in Phase 4 were blocked by automated browser/model safety filters (`Inconclusive`) and were neither bypassed nor fabricated.
- **Test Scope Boundary:** Passing the `39`-case automated regression suite verifies expected handling for the tested vectors against the local `127.0.0.1:8088` environment; it does not constitute formal certification or proof that the entire application is universally free of defects.
- **HTTP vs. HTTPS Cookies:** The local `127.0.0.1:8088` test environment runs over HTTP, so the `Secure` cookie attribute is not activated locally; HTTPS deployments automatically trigger `secure => true` in `patched_start_secure_session()`.
- **PHP `8.3.37` & MySQL `8.4.3` Runtime Notes:** Unmodified DVWA throws `Uncaught mysqli_sql_exception` on SQL syntax errors due to PHP `8.3`'s default `MYSQLI_REPORT_STRICT`, and MySQL `8.4` disables `mysql_native_password` (PHP `8.3` `mysqlnd` connects natively over `caching_sha2_password`).

---

## 13. References

- [OWASP Top 10:2021 — A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- [OWASP Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [CWE-89: Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html)
- [CWE-79: Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- [Damn Vulnerable Web Application (DVWA) Official Repository](https://github.com/digininja/DVWA)
