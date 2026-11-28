# Secure Coding Guidelines (PHP 8.3 + MySQL 8.4)

**Project:** Week 8 OWASP Vulnerability Audit & Defensive Code Remediation  
**Scope:** Application-level secure software standards derived from the DVWA audit (`CWE-89`, `CWE-79`, `CWE-209`, `CWE-352`, `CWE-693`, `CWE-1004`).

---

## 1. SQL Injection Prevention (`CWE-89`)

- **Always parameterize queries:** Use PDO prepared statements (`$pdo->prepare(...)` + `bindValue()` / `execute()`) or MySQLi prepared statements (`prepare()` + `bind_param()`).
- **Disable PDO prepare emulation:** Explicitly set `PDO::ATTR_EMULATE_PREPARES => false` so MySQL compiles the SQL AST server-side and keeps bound parameter values strictly out-of-band.
- **Never concatenate or interpolate untrusted variables:** Whether single-quoted (`'$id'`) or unquoted numeric (`= $id`), dynamic SQL string building is unsafe.
- **Do not rely on escaping functions as SQLi defense:** `mysqli_real_escape_string()` and `addslashes()` fail in unquoted numeric contexts (`medium.php`) and fail for SQL identifiers (`ORDER BY`, table/column names). If dynamic column/sort names are ever needed, map them against a strict server-side `in_array(..., [...], true)` allow-list.

---

## 2. Cross-Site Scripting (XSS) Prevention (`CWE-79`)

- **Treat all external and stored data as untrusted:** Data coming from `$_GET`, `$_POST`, `$_COOKIE`, headers, third-party APIs, and **your own database** must be encoded appropriately before rendering.
- **Reject denylists:** Filters like `str_replace('<script>', '', ...)` or `preg_replace('/<.*script/i', '', ...)` are trivially defeated by case variants, nested tags, and event-handler tags (`<img>`, `<svg>`).
- **Avoid HTML markup injection altogether for plain-text fields:** Encode plain text as entities rather than trying to strip tags piecemeal. If rich HTML is ever required in future applications, use an allow-list HTML sanitizer library rather than regexes.
- **Layer CSP as defense-in-depth:** Emit `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'` and `X-Content-Type-Options: nosniff` so injected inline scripts/handlers cannot execute even if an encoding bug is introduced later.

---

## 3. Input Validation

- **Validate on the server, never rely on HTML/JS:** Attributes like `maxlength="10"`, `<select>` options, and `onclick="validate()"` are usability hints only and are trivially modified in HTTP requests.
- **Check data types first (PHP 8.x safety):** Always check `is_string($input)` (or `is_int`) before passing request parameters to `trim()`, `preg_match()`, `htmlspecialchars()`, or `mb_strlen()`, preventing array-parameter `TypeError` crashes (`?param[]=x`).
- **Use strict allow-lists and range bounds:**
  - Positive integers: `preg_match('/\A[1-9][0-9]{0,9}\z/', $raw)` + `filter_var(..., FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, ...]])` rather than permissive `is_numeric()` (which allows `1e2`, `-1`, `1.5`).
  - Text strings: Validate `mb_check_encoding($raw, 'UTF-8')`, reject ASCII control characters, and enforce `mb_strlen()` bounds matching database column limits.

---

## 4. Context-Aware Output Encoding

Encode **at the output sink**, matching the exact browser parsing context:

| Output Context | Required Encoding / Defense | Notes |
|---|---|---|
| **HTML Body** (`<div>...</div>`, `<pre>...</pre>`) | `htmlspecialchars($v, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')` | Explicitly pass flags and UTF-8. |
| **Quoted HTML Attribute** (`value="..."`) | `htmlspecialchars($v, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')` | Always wrap attributes in quotes; unquoted attributes cannot be safely escaped with `htmlspecialchars()` alone. |
| **JavaScript Data Literal** | `json_encode($v, JSON_HEX_TAG \| JSON_HEX_AMP \| JSON_HEX_APOS \| JSON_HEX_QUOT \| JSON_THROW_ON_ERROR)` | Better yet, pass data via `data-*` attributes + `textContent` with zero inline scripts. |
| **URL (`href` / `src`)** | `parse_url()` scheme allow-list (`http` / `https` only) + HTML attribute encoding | Reject `javascript:`, `data:`, `vbscript:` URIs. |
| **CSS Context** | Avoid untrusted input inside `<style>` or `style=""` | Validate strict fixed enums (e.g. `'light'`/`'dark'`) if theming. |

**Critical Storage Rule:** Do **not** HTML-encode before storing into the database (`xss_s/source/impossible.php` anti-pattern). Store canonical validated text via PDO, then encode once at render time to avoid double-encoding (`&amp;amp;`) and support non-HTML consumers cleanly.

---

## 5. Secure Exception & Error Handling (`CWE-209`)

- **Override permissive server defaults:** Application entrypoints should set `ini_set('display_errors', '0')`, `ini_set('display_startup_errors', '0')`, and `ini_set('log_errors', '1')`.
- **Catch `PDOException` / `Throwable` safely:** Under PHP `8.1+`, `mysqli` (`MYSQLI_REPORT_STRICT`) and `PDO` (`ERRMODE_EXCEPTION`) throw exceptions on database/constraint errors. Log details privately via `error_log()`, and display only generic messages (`Unable to complete request.`) to clients.

---

## 6. Database Least Privilege

- **Dedicated app account per application/schema:** Never connect web apps as `root` or share credentials with vulnerable sandboxes.
- **Grant only required table/column operations:** Read-only lookup features need `SELECT` only; append-only guestbooks need `SELECT, INSERT` only.
- **Exclude dangerous privileges:** Never grant `FILE`, `SUPER`, `DROP`, `ALTER`, `CREATE`, `GRANT OPTION`, or `*.*` privileges to web application accounts.

---

## 7. CSRF & Session Considerations (`CWE-352`, `CWE-1004`)

- **Protect all state-changing actions:** Require `POST` (never `GET` for mutations, and never leak CSRF tokens in `GET` query strings) across every state-changing handler (including clear/delete/settings forms).
- **Use CSPRNG tokens & constant-time comparison:** Generate tokens with `bin2hex(random_bytes(32))` (not `md5(uniqid())`) and validate using `hash_equals()`.
- **Harden session cookies:** Enforce `session.use_strict_mode=1`, `httponly => true`, `samesite => 'Lax'` (or `'Strict'`), and `secure => true` over HTTPS.

---

## 8. Secure Configuration & Secret Management

- **Keep secrets out of Git:** Load DB passwords via environment variables (`PATCHED_DB_*`) or gitignored local config files (`patched/config/database.php`); commit only sanitized `*.example.php` templates.
- **Fail closed on unsafe defaults:** Reject placeholder passwords (`CHANGE_ME_LOCAL_ONLY`), empty passwords, or `root` database accounts in connector logic (`patched/config/db_connect.php`).
- **Maintain loopback isolation in local labs:** Keep development Apache (`127.0.0.1`) and MySQL (`bind-address=127.0.0.1`, `mysqlx=0`) inaccessible from LAN/WAN.
