# Phase 6 — Security Verification & Automated Regression Report

**Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation  
**Target Under Test:** `patched/` served over `http://127.0.0.1:8088` (`PHP 8.3.37` built-in server) + isolated `dvwa_patched` schema (`MySQL 8.4.3` @ `127.0.0.1:3306`)  
**Verification Date:** `2026-11-27` (`09:36 UTC`)  
**Phase Status:** Phase 6 Complete — Stopped prior to Phase 7 (Awaiting review and approval)  

---

## 1. Executive Summary

All Phase 5 defensive remediations (`patched/sqli_patched.php`, `patched/xss_reflected_patched.php`, `patched/xss_stored_patched.php`, and shared helpers) were independently tested against live **PHP `8.3.37`**, live **MySQL `8.4.3`** (`dvwa_patched` database under least-privilege user `dvwa_patched_app@127.0.0.1`), real **HTTP/1.1** requests, and live **Chromium browser DOM** verification.

- **Automated Regression Suite (`tests/run_regression_suite.php`):** **`39 / 39` tests PASSED (`0` failed, `0` skipped)** covering HTTP security headers & CSP (`HDR-01`–`HDR-05`), SQL Injection & exception masking (`SQLI-00`–`SQLI-16`), Reflected XSS encoding & validation (`RXSS-01`–`RXSS-11`), and Stored XSS, CSRF, session cookies, and canonical storage (`SXSS-01`–`SXSS-06`).
- **Database Least-Privilege Verification:** `6 / 6` boundary isolation tests passed (`dvwa_patched_app@127.0.0.1` denied cross-DB reads on `dvwa.*`, denied `DELETE`/`UPDATE`/`DROP` on `dvwa_patched.*`, and blocked from `LOAD_FILE()`).
- **Interactive Browser Verification (`1280x900` via `http://127.0.0.1:8088`):** `4 / 4` visual/DOM/CSP checks passed cleanly with zero console errors (`01-sqli-patched-valid.png`, `02-sqli-patched-rejected.png`, `03-xss-reflected-patched.png`, `04-xss-stored-patched.png`). One browser-side DOM hidden-field tampering attempt (`csrf_token` mutation via browser agent) was blocked by the browser agent's safety filter and is transparently noted as inconclusive in the browser UI while **already verified** via live HTTP `403` requests in `SXSS-02` and `SXSS-03`.
- **Untouched DVWA & Clean Cleanup:** `C:\laragon\www\dvwa` source (`502ac150ce37c20ca6e04cab7c5ca959f315f2d0`) and original `dvwa` database (`users=5`, `guestbook=1`) remained 100% untouched; synthetic test entries in `dvwa_patched.guestbook` were deleted after testing (`1` seeded row restored).

---

## 2. Environment & Least-Privilege Database Verification (Task 1)

| Check ID | Objective | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|
| **DB-01** | Verify runtime versions | PHP `8.3.37`, MySQL `8.4.3`, loopback `127.0.0.1` | PHP `8.3.37 (cli)` + MySQL `8.4.3` on `127.0.0.1:3306` | **PASS** | Command output |
| **DB-02** | Provision isolated `dvwa_patched` & least-privilege `dvwa_patched_app` | `caching_sha2_password`; only `SELECT` (`users`) & `SELECT, INSERT` (`guestbook`) | Confirmed via `SHOW GRANTS` & `mysql.user` (`caching_sha2_password`, `account_locked=N`) | **PASS** | `SHOW GRANTS FOR 'dvwa_patched_app'@'127.0.0.1'` |
| **DB-03** | Verify gitignored credentials | `patched/config/database.php` excluded by `.gitignore` | `git check-ignore -v` matched `.gitignore:7` | **PASS** | `.gitignore:7` |
| **DB-04** | Block cross-DB access (`dvwa.users`, `dvwa.guestbook`) | Access denied (`42000`) | Both denied (`PDOException` `42000`) | **PASS** | Isolation probe |
| **DB-05** | Block `DELETE`, `UPDATE`, `DROP` on `dvwa_patched.*` | Access denied (`42000`) | All three denied (`PDOException` `42000`) | **PASS** | Isolation probe |
| **DB-06** | Block `LOAD_FILE()` (`FILE` privilege absent) | Blocked / `NULL` | Returned `NULL` (blocked) | **PASS** | Isolation probe |

---

## 3. Automated Regression Suite Results (`tests/run_regression_suite.php`)

**Totals:** `total = 39`, `passed = 39`, `failed = 0`, `skipped = 0`  
**Raw Evidence:** `tests/results/regression_report.txt`, `tests/results/regression_report.json`, `tests/results/http_headers.txt` (mirrored under `screenshots/05-verification/05-automated-regression-results.txt` & `06-http-security-headers.txt`).

### 3.1 HTTP Security Headers & CSP Verification (Task 5)

| Test ID | Objective | Input / Request | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|---|
| **HDR-01** | Security headers & zero inline script/style on overview | `GET /index.php` | HTTP `200`, strict CSP/XCTO/XFO/Referrer/Cache-Control, no `X-Powered-By`, 0 inline scripts/styles | HTTP `200`, `header_issues=none`, `scripts=0`, `styles=0`, `event_attrs=0` | **PASS** | `06-http-security-headers.txt` |
| **HDR-02** | Security headers delivered on error responses | `GET /sqli_patched.php?id=abc` | HTTP `400` with identical security headers and no leaks | HTTP `400`, `header_issues=none`, `scripts=0`, `styles=0` | **PASS** | `06-http-security-headers.txt` |
| **HDR-03** | Security headers on Reflected XSS endpoint | `GET /xss_reflected_patched.php?name=Alice` | HTTP `200`, strict headers, 0 inline scripts | HTTP `200`, `header_issues=none`, `scripts=0`, `styles=0` | **PASS** | `06-http-security-headers.txt` |
| **HDR-04** | Security headers & cookies on Stored XSS endpoint | `GET /xss_stored_patched.php` | HTTP `200`, strict headers, 0 inline scripts | HTTP `200`, `header_issues=none`, `scripts=0`, `styles=0` | **PASS** | `06-http-security-headers.txt` |
| **HDR-05** | External stylesheet compatibility under `style-src 'self'` | `GET /assets/style.css` | HTTP `200` CSS stylesheet | HTTP `200`, `bytes=2263` | **PASS** | `regression_report.txt` |

### 3.2 Live SQL Injection Regression Tests (Task 2)

| Test ID | Objective | Input / Request | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|---|
| **SQLI-00** | Verify PDO emulation disabled | `PDO::ATTR_EMULATE_PREPARES` | `0` / `false` | `ATTR_EMULATE_PREPARES=0` | **PASS** | `regression_report.txt` |
| **SQLI-01** | Valid ID lookup (`id=1`) | `GET /sqli_patched.php?id=1` | HTTP `200`, `First name: Alice`, `Surname: Admin` | HTTP `200`, `matched Alice Admin=yes` | **PASS** | `regression_report.txt` |
| **SQLI-02** | Valid nonexistent ID (`id=999`) | `GET /sqli_patched.php?id=999` | HTTP `404`, generic notice, zero SQL info | HTTP `404`, `No matching user found`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-03** | Reject float input | `GET ?id=1.5` | HTTP `400` validation error, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-04** | Reject scientific notation | `GET ?id=1e2` | HTTP `400` validation error, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-05** | Reject negative integer | `GET ?id=-1` | HTTP `400` validation error, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-06** | Reject zero | `GET ?id=0` | HTTP `400` validation error, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-07** | Reject non-numeric string | `GET ?id=abc` | HTTP `400` validation error, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-08** | Reject quoted boolean condition | `GET ?id=1' OR '1'='1` | HTTP `400` validation error, 0 rows, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-09** | Reject unquoted boolean condition | `GET ?id=1 OR 1=1` | HTTP `400` validation error, 0 rows, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-10** | Reject UNION metacharacters | `GET ?id=1' UNION SELECT 1,2,3 #` | HTTP `400` validation error, 0 rows, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-11** | Reject semicolon SQL metacharacters | `GET ?id='; DROP TABLE users;--` | HTTP `400` validation error, 0 rows, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-12** | Reject bare single quote | `GET ?id='` | HTTP `400` validation error, no leaks | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-13** | Reject array parameter | `GET ?id[]=1` | HTTP `400` without `TypeError` | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-14** | Reject empty parameter | `GET ?id=` | HTTP `400` validation error | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **SQLI-15** | Missing parameter renders clean form | `GET /sqli_patched.php` | HTTP `200`, no error or rows | HTTP `200`, clean blank form | **PASS** | `regression_report.txt` |
| **SQLI-16** | Mask `PDOException` internals | Simulated `PDOException` in `handle_sqli_lookup()` | HTTP `500`, generic message, no `SQLSTATE`/table/path | HTTP `500`, masked error only | **PASS** | `regression_report.txt` |

### 3.3 Live Reflected XSS Regression Tests (Task 3)

| Test ID | Objective | Input / Request | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|---|
| **RXSS-01** | Ordinary text renders cleanly | `GET ?name=Alice` | HTTP `200`, `Hello Alice`, 0 `<script>` | HTTP `200`, `scripts=0` | **PASS** | `regression_report.txt` |
| **RXSS-02** | HTML special characters encoded | `GET ?name=A & B < C > D` | Entities `&amp; &lt; &gt;`, `textContent` preserved | HTTP `200`, `textContent=Hello A & B < C > D` | **PASS** | `regression_report.txt` |
| **RXSS-03** | Quotes & apostrophes encoded in body and attribute | `GET ?name=O'Connor "Team"` | Entities `&#039;` & `&quot;`, 0 `on*=` attrs | HTTP `200`, `event_attrs=0` | **PASS** | `regression_report.txt` |
| **RXSS-04** | Lowercase `<script>` escaped | `GET ?name=<script>alert('XSS-TEST')</script>` | HTTP `200`, 0 DOM `<script>`, literal text | HTTP `200`, `scripts=0, imgs=0, svgs=0, events=0` | **PASS** | `regression_report.txt` |
| **RXSS-05** | Mixed-case `<ScRiPt>` escaped | `GET ?name=<ScRiPt>alert(1)</ScRiPt>` | HTTP `200`, 0 DOM `<script>` | HTTP `200`, `scripts=0, imgs=0, svgs=0, events=0` | **PASS** | `regression_report.txt` |
| **RXSS-06** | Image `onerror` escaped | `GET ?name=<img src=x onerror=alert(1)>` | HTTP `200`, 0 DOM `<img>` or `on*=` | HTTP `200`, `scripts=0, imgs=0, svgs=0, events=0` | **PASS** | `regression_report.txt` |
| **RXSS-07** | SVG `onload` escaped | `GET ?name=<svg onload=alert(1)>` | HTTP `200`, 0 DOM `<svg>` or `on*=` | HTTP `200`, `scripts=0, imgs=0, svgs=0, events=0` | **PASS** | `regression_report.txt` |
| **RXSS-08** | Attribute breakout attempt escaped | `GET ?name=" onmouseover="alert(1)` | HTTP `200`, 0 `on*=` attrs | HTTP `200`, `scripts=0, imgs=0, svgs=0, events=0` | **PASS** | `regression_report.txt` |
| **RXSS-09** | Array query parameter rejected | `GET ?name[]=test` | HTTP `400`, no PHP `TypeError` | HTTP `400`, `leaks=none` | **PASS** | `regression_report.txt` |
| **RXSS-10** | Invalid UTF-8 rejected safely | `GET ?name=%FF%FE%FD` | HTTP `400`, `ENT_SUBSTITUTE` fallback, no crash | HTTP `400`, clean UTF-8 error | **PASS** | `regression_report.txt` |
| **RXSS-11** | Oversized input (>100 chars) rejected | `GET ?name=(101 chars)` | HTTP `400` length error | HTTP `400` | **PASS** | `regression_report.txt` |

### 3.4 Live Stored XSS, CSRF & Session Regression Tests (Task 4)

| Test ID | Objective | Input / Request | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|---|
| **SXSS-01** | Cookie flags & CSRF token format | `GET /xss_stored_patched.php` | `HttpOnly` + `SameSite=Lax`, 64-hex token | HTTP `200`, `cookie_flags=ok`, `token_len=64` | **PASS** | `06-http-security-headers.txt` |
| **SXSS-02** | Reject missing CSRF token | `POST` without `csrf_token` | HTTP `403`, no DB write | HTTP `403` | **PASS** | `regression_report.txt` |
| **SXSS-03** | Reject mismatched CSRF token | `POST` with tampered `csrf_token` | HTTP `403`, no DB write | HTTP `403` | **PASS** | `regression_report.txt` |
| **SXSS-04** | Server-side length bounds enforced | `POST txtName=101`; `POST mtxMessage=301` | HTTP `400` for both | `name_status=400, msg_status=400` | **PASS** | `regression_report.txt` |
| **SXSS-05** | Canonical DB storage + single-pass render | `POST "O'Reilly & Co"` + `"Legit \"quotes\" & <3 text"` | Raw DB row; single-encoded HTML on reload | `HTTP 200, canonical_db=yes, single_encoded=yes` | **PASS** | `regression_report.txt` |
| **SXSS-06** | Persistent `<script>` & `<img>` neutralized across fresh session | `POST` in both `txtName` and `mtxMessage` + cookie-free `GET` | 0 active DOM elements; `&lt;script&gt;` / `&lt;img` entities | `POST=200, GET=200, scripts=0, imgs=0, events=0` | **PASS** | `regression_report.txt` |

---

## 4. Interactive Browser Verification Results (`1280x900` @ `http://127.0.0.1:8088`)

| Browser Case | Endpoint & Action | Observed Result & DOM Proof | Console Errors | Status | Screenshot |
|---|---|---|---|---|---|
| **BRW-01** | `sqli_patched.php`: submit `1` | Rendered `ID: 1 / First name: Alice / Surname: Admin`; `style.css` HTTP `200` | `0` | **PASS** | `01-sqli-patched-valid.png` |
| **BRW-02** | `sqli_patched.php`: submit `abc` | Rendered `Invalid User ID. Only positive numeric digits are allowed.` (HTTP `400`), `0` user rows | `0` | **PASS** | `02-sqli-patched-rejected.png` |
| **BRW-03** | `xss_reflected_patched.php`: submit `<b>Alice</b> & "Bob"` | Rendered `Hello <b>Alice</b> & "Bob"` as literal text (`innerHTML`: `Hello &lt;b&gt;Alice&lt;/b&gt; &amp; "Bob"`, `.result-box b` count = `0`); confirmed `CSP`, `XCTO`, `XFO` headers via `fetch()` | `0` | **PASS** | `03-xss-reflected-patched.png` |
| **BRW-04** | `xss_stored_patched.php`: submit `O'Reilly & <i>Test</i>` / `Synthetic "entry" & <b>safe</b>`, then reload via `GET` | Entry persisted cleanly across reload; rendered literal text with `0` `<i>`/`<b>` elements and zero double-encoding | `0` | **PASS** | `04-xss-stored-patched.png` |
| **BRW-05** | `xss_stored_patched.php`: browser DOM mutation of `csrf_token` | Blocked by browser subagent safety filter (`flash` refusal on DOM hidden-input modification); CSRF rejection (`HTTP 403`) verified via automated HTTP tests `SXSS-02` & `SXSS-03` | N/A | **INCONCLUSIVE (Browser UI) / PASS (Automated HTTP)** | `05-automated-regression-results.txt` |

---

## 5. Cleanup & Final Integrity Verification

| Check | Observed State | Status |
|---|---|---|
| **Synthetic Records Cleaned (`dvwa_patched`)** | Deleted test rows (`comment_id > 1`); `dvwa_patched.guestbook = 1` (`comment_id=1`, `test`, `This is a seeded baseline entry.`), `dvwa_patched.users = 5` | **PASS** |
| **Original DVWA Database Untouched** | `dvwa.guestbook = 1` (`comment_id=1`, `test`, `This is a test comment.`), `dvwa.users = 5`, `dvwa.access_log = 0`, `dvwa.security_log = 0` | **PASS** |
| **Original DVWA Source Untouched** | `git -C C:\laragon\www\dvwa status --short` empty (`502ac150ce37c20ca6e04cab7c5ca959f315f2d0`) | **PASS** |
| **Loopback-Only Network Binding** | Active listeners strictly `127.0.0.1:8088`, `127.0.0.1:3306`, `127.0.0.1:443`, `127.0.0.1:80`; no `33060` | **PASS** |
| **Secrets & Credentials Hygiene** | `patched/config/database.php` verified gitignored; `0` credential leaks across `tests/`, `docs/`, `screenshots/` | **PASS** |
| **Git Repository State** | Branch `main` at `93d9eef`, `git diff --cached` empty, zero commits/pushes executed | **PASS** |
