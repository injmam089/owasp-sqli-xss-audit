# Phase 5 — Remediation Mapping Report

**Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation  
**Audit Reference:** [PHASE_3_SOURCE_CODE_AUDIT_REPORT.md](./PHASE_3_SOURCE_CODE_AUDIT_REPORT.md)  
**Patched Implementations:** `patched/` (`sqli_patched.php`, `xss_reflected_patched.php`, `xss_stored_patched.php`)  
**Phase Status:** Remediation Implemented — Independent End-to-End Verification Queued for Phase 6  

> **Verification Boundary Notice:** This report documents **implemented** defensive controls and Phase 5 syntax/unit sanity checks. Full HTTP/MySQL integration and automated negative security regression verification are reserved for **Phase 6**; no vulnerability is claimed independently verified here beyond what has already been executed.

---

## 1. Vulnerability-to-Remediation Traceability Matrix

| Finding ID | CWE | Original DVWA Location | Root Cause | Implemented Remediation File(s) | Verification Status |
|---|---|---|---|---|---|
| **F-01: SQLi (Low/Med/High)** | `CWE-89` | `vulnerabilities/sqli/source/{low.php:5-20, medium.php:5-21, high.php:5-20}`, `session-input.php:12` | Dynamic SQL string interpolation (single-quoted or unquoted numeric); ineffective `mysqli_real_escape_string()` in numeric context; unvalidated `$_SESSION['id']` | `patched/sqli_patched.php`, `patched/lib/validation.php`, `patched/config/db_connect.php`, `lab-setup/db-least-privilege.sql` | Implemented & CLI unit-checked (SQLite PDO double); full MySQL HTTP regression pending **Phase 6** |
| **F-02: SQL Error Disclosure** | `CWE-209` | `sqli/source/{low.php:11, medium.php:12, high.php:11}`, `xss_s/source/{low,medium,high}.php` | `or die(mysqli_error(...))` + PHP 8.3 uncaught `mysqli_sql_exception` under `display_errors=On` | `patched/config/security_headers.php`, `patched/sqli_patched.php`, `patched/xss_stored_patched.php` | Implemented (`display_errors=0`, `try/catch` + `error_log()`); HTTP check pending **Phase 6** |
| **F-03: Reflected XSS (Low/Med/High)** | `CWE-79` | `vulnerabilities/xss_r/source/{low.php:8, medium.php:8-11, high.php:8-11}` | Raw echo of `$_GET['name']` into HTML `<pre>` body; bypassable `str_replace('<script>')` and `preg_replace` denylists | `patched/xss_reflected_patched.php`, `patched/lib/validation.php`, `patched/lib/encoding.php`, `patched/config/security_headers.php` | Implemented & CLI unit-checked; HTTP/DOM verification pending **Phase 6** |
| **F-04: Stored XSS (Low/Med/High)** | `CWE-79` | `vulnerabilities/xss_s/source/{low.php:5-17, medium.php:5-18, high.php:5-18}`, `dvwaPage.inc.php:609-628` (`dvwaGuestbook`) | Unencoded `dvwaGuestbook()` output sink at `low`/`medium`/`high`; `txtName` omitted from `strip_tags`/`htmlspecialchars` on `medium`/`high`; client-only `maxlength="10"` | `patched/xss_stored_patched.php`, `patched/lib/validation.php`, `patched/lib/encoding.php`, `lab-setup/schema-patched.sql` | Implemented & CLI unit-checked (SQLite PDO double); full MySQL HTTP regression pending **Phase 6** |
| **F-05: Stored Data Corruption & Double Encoding** | `CWE-20` / Design | `vulnerabilities/xss_s/source/impossible.php:12-19` + `dvwaPage.inc.php:617-618` | Redundant `mysqli_real_escape_string()` before PDO + `htmlspecialchars()` on both input and output | `patched/xss_stored_patched.php` (`add_guestbook_entry` + `render_stored_xss_view`) | Implemented & CLI unit-checked (`O'Reilly & "Quotes"` preserved accurately); HTTP check pending **Phase 6** |
| **F-06: Weak / Missing CSRF & Cookie Flags** | `CWE-352`, `CWE-1004`, `CWE-598` | `dvwaPage.inc.php:55,223,650`, `xss_s/index.php:16-19`, `xss_r/source/impossible.php:6` | Missing CSRF on `low`/`med`/`high` & `btnClear`; `md5(uniqid())` tokens; CSRF in `GET` URL (`xss_r`); `HttpOnly=false` | `patched/lib/csrf.php`, `patched/config/security_headers.php`, `patched/xss_stored_patched.php` | Implemented & CLI unit-checked; HTTP session/CSRF test pending **Phase 6** |
| **F-07: Missing Security Headers & Array `TypeError`** | `CWE-693`, `CWE-20` | `dvwaPage.inc.php:384-386`, `xss_r/source/*.php` | Missing `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`; `htmlspecialchars($_GET['name'])` crashes on `?name[]=x` | `patched/config/security_headers.php`, `patched/lib/validation.php` | Implemented & CLI unit-checked (`is_string` guard rejects arrays cleanly); HTTP header verification pending **Phase 6** |

---

## 2. Detailed Finding Analysis & Why Each Remediation Works

### 2.1 SQL Injection (`sqli_patched.php`)
- **Vulnerable Location:** `C:\laragon\www\dvwa\vulnerabilities\sqli\source\{low.php, medium.php, high.php}` and `session-input.php`.
- **Root Cause:** Concatenating untrusted user input directly into SQL command text (`WHERE user_id = '$id'` / `WHERE user_id = $id`), enabling query syntax alteration.
- **Remediation Applied:**
  1. `validate_positive_int()` rejects non-strings, floats, scientific notation, signs, whitespace, and SQL fragments with regex `\A[1-9][0-9]{0,9}\z` + `FILTER_VALIDATE_INT`, returning HTTP `400` before touching the DB.
  2. `patched_get_pdo()` configures native server-side prepared statements (`PDO::ATTR_EMULATE_PREPARES => false`).
  3. `lookup_user_by_id()` prepares `'SELECT user_id, first_name, last_name FROM users WHERE user_id = :id LIMIT 1'` and binds `:id` with `PDO::PARAM_INT`.
  4. `try/catch (Throwable)` logs privately via `error_log()` and emits generic HTTP `500` errors.
  5. `lab-setup/db-least-privilege.sql` scopes `dvwa_patched_app` solely to `SELECT` on `dvwa_patched.users` and `SELECT, INSERT` on `dvwa_patched.guestbook`.
- **Why It Works:** Strict allow-list validation blocks non-integer payloads at the boundary, while native prepared statements keep the SQL parse tree immutable and transmit bound values out-of-band from SQL syntax.
- **Remaining Limitations:** Requires local MySQL `dvwa_patched` schema + `dvwa_patched_app` credentials (via `PATCHED_DB_*` env vars or gitignored `patched/config/database.php`) for live MySQL execution; end-to-end HTTP + MySQL testing is pending Phase 6.

### 2.2 Reflected Cross-Site Scripting (`xss_reflected_patched.php`)
- **Vulnerable Location:** `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\{low.php, medium.php, high.php}` and `index.php`.
- **Root Cause:** Echoing `$_GET['name']` into `<pre>Hello ...</pre>` without HTML entity encoding, or attempting partial `<script>` removal (`str_replace`, `preg_replace`) while leaving event handlers and case/nested variants active.
- **Remediation Applied:**
  1. `validate_text_input()` validates string type (blocking `?name[]=x` `TypeError`), UTF-8 validity, control characters, and `1..100` character length.
  2. `encode_html()` explicitly applies `htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` at every HTML sink (input `value=""` attribute and `<pre>` body).
  3. `patched_apply_runtime_hardening()` emits `Content-Security-Policy` (`script-src 'self'`), `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`, with zero inline `<script>` blocks.
- **Why It Works:** Encoding `<`, `>`, `&`, `"`, and `'` into character entity references forces the browser's HTML parser to treat user input strictly as character data rather than markup or attributes, while CSP provides defense-in-depth script blocking.
- **Remaining Limitations:** Current endpoint targets HTML body and quoted-attribute contexts; if future features inject untrusted values into JS literals or URLs, `encode_js_value()` and `sanitize_http_url()` (implemented in `patched/lib/encoding.php`) must be used. Live browser/HTTP verification is pending Phase 6.

### 2.3 Stored Cross-Site Scripting (`xss_stored_patched.php`)
- **Vulnerable Location:** `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\{low.php, medium.php, high.php}`, `index.php`, and `dvwaPage.inc.php:609-628` (`dvwaGuestbook()`).
- **Root Cause:** Storing guestbook `txtName`/`mtxMessage` without output-time HTML encoding in `dvwaGuestbook()`, omitting `txtName` from `strip_tags`/`htmlspecialchars` on `medium`/`high`, trusting client `maxlength="10"` attributes, and double-encoding on `impossible`.
- **Remediation Applied:**
  1. `validate_text_input()` enforces server-side lengths matching DB schema (`txtName`: `1..100` single-line; `mtxMessage`: `1..300` multiline allowed) and UTF-8 / control-byte safety.
  2. `add_guestbook_entry()` stores raw canonical validated text using `PDO::prepare()` + `PDO::PARAM_STR` (eliminating SQL escaping corruption and input-time double-encoding).
  3. `render_stored_xss_view()` encodes both `name` and `comment` **at render time** using `encode_html()` (`nl2br(encode_html($comment), false)` preserves safe line breaks after entity escaping).
  4. `handle_stored_xss_request()` enforces CSPRNG `random_bytes(32)` + `hash_equals()` Anti-CSRF tokens on `POST` and `HttpOnly`/`SameSite=Lax` session cookies.
- **Why It Works:** Storing canonical data while encoding at the exact HTML output sink protects all visitors against persistent scripts regardless of how data entered the database, while preserving legitimate text (`O'Reilly & "Quotes"`).
- **Remaining Limitations:** Assumes local HTTPS if `Secure` cookie flag is required in production (automatically enables `secure => true` when `$_SERVER['HTTPS']` is active; local lab runs on `http://127.0.0.1`). Live MySQL + browser persistence verification is pending Phase 6.

---

## 3. How to Test Each Patched Example Locally (Prep for Phase 6)

1. **Provision Isolated Database & Least-Privilege User (Loopback Only):**
   - Load `lab-setup/schema-patched.sql` into local MySQL (`127.0.0.1:3306`) to create the separate `dvwa_patched` schema.
   - Replace `CHANGE_ME_LOCAL_ONLY` in `lab-setup/db-least-privilege.sql` with a strong local-only password and create `'dvwa_patched_app'@'127.0.0.1'` (`SELECT` on `users`; `SELECT, INSERT` on `guestbook`).
   - Either export `PATCHED_DB_USER` / `PATCHED_DB_PASS` environment variables or copy `patched/config/database.example.php` to `patched/config/database.php` (gitignored).
2. **Start Isolated Local PHP Server (`127.0.0.1` Only):**
   ```powershell
   C:\laragon\bin\php\php-8.3.37-Win32-vs16-x64\php.exe -S 127.0.0.1:8088 -t D:\week-8-owasp-vulnerability-audit\patched
   ```
3. **Exercise Each Endpoint:**
   - **SQLi (`http://127.0.0.1:8088/sqli_patched.php`):** Verify `?id=1` returns `Alice Admin` (`HTTP 200`), `?id=999` returns `HTTP 404` without SQL error details, and non-integer inputs (`?id=abc`, `?id=1.5`, `?id[]=1`, or boolean strings) return `HTTP 400` validation errors.
   - **Reflected XSS (`http://127.0.0.1:8088/xss_reflected_patched.php`):** Verify `?name=Alice+%26+Bob` renders visibly as `Hello Alice & Bob` (`&amp;` in HTML source), `?name[]=x` returns `HTTP 400`, and markup inputs render as escaped literal entities under strict `Content-Security-Policy` (`script-src 'self'`).
   - **Stored XSS (`http://127.0.0.1:8088/xss_stored_patched.php`):** Submit legitimate punctuation (`O'Reilly & "Quotes"`) and verify exact preservation without double-encoding, verify lengths > 100 (`txtName`) / > 300 (`mtxMessage`) return `HTTP 400`, and verify missing/tampered `csrf_token` returns `HTTP 403`.
