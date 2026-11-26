# SQL Injection (SQLi) — Source Code Audit

**Target Application:** DVWA (`C:\laragon\www\dvwa`, upstream commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`)  
**OWASP Top 10 (2021):** A03:2021 — Injection  
**Primary CWE:** `CWE-89` (Improper Neutralization of Special Elements used in an SQL Command)  
**Secondary CWEs Observed:** `CWE-209` (Generation of Error Message Containing Sensitive Information), `CWE-79` (Secondary Unencoded Output of `$id` / DB Columns), `CWE-352` (Missing Anti-CSRF on `session-input.php` / `low` / `medium` / `high`)  
**Audit Method:** Read-only static source inspection (no payloads executed in Phase 3)  

---

## 1. Architecture & Shared Entrypoint Trace

### Entrypoint (`C:\laragon\www\dvwa\vulnerabilities\sqli\index.php`)
- **Authentication & DB Bootstrap:** Line `6` enforces `dvwaPageStartup( array( 'authenticated' ) )`; line `14` calls `dvwaDatabaseConnect()` (`C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php:561-597`).
- **Dual Database Connections (`dvwaPage.inc.php:569-579`):**
  - Lines `569-570`: Opens procedural MySQLi connection `$GLOBALS["___mysqli_ston"]` (`low`, `medium`, `high` use this).
  - Lines `577-579`: Opens PDO connection `$db` with `PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION` and `PDO::ATTR_EMULATE_PREPARES => false` (`impossible` uses this).
- **Security-Level Dispatch (`index.php:16-34`):**
  - `low`: Includes `source/low.php` (`$method = 'GET'`).
  - `medium`: Includes `source/medium.php` (`$method = 'POST'`; renders `<select name="id">` dropdown at lines `49-54` populated via `$number_of_rows`).
  - `high`: Includes `source/high.php` (renders popup link to `session-input.php` at line `42`).
  - `impossible`: Includes `source/impossible.php` (`$method = 'GET'` + `tokenField()` CSRF field at lines `61-62`).

---

## 2. Security-Level Source Audit

### 2.1 Low Level — `C:\laragon\www\dvwa\vulnerabilities\sqli\source\low.php` (Confirmed Vulnerable)

- **User-Controlled Input Source:** Line `5` reads `$id = $_REQUEST[ 'id' ];` whenever `$_REQUEST['Submit']` is set (line `3`), accepting `GET`, `POST`, or `COOKIE` parameters.
- **Validation / Sanitization:** None.
- **SQL Query Construction (Line `10`):**
  ```php
  $id = $_REQUEST[ 'id' ];
  ...
  $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
  $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : (($___mysqli_res = mysqli_connect_error()) ? $___mysqli_res : false)) . '</pre>' );
  ```
- **Execution & Output Sink (Lines `11-21`):**
  - `mysqli_query()` executes the concatenated SQL string.
  - `while( $row = mysqli_fetch_assoc( $result ) )` (line `14`) iterates **all** matching rows (no `LIMIT`), outputting `$id`, `$first`, and `$last` at line `20` (`$html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>";`) with no HTML encoding.
- **Root Cause:** Untrusted string `$id` is interpolated directly inside single quotes in a dynamic SQL statement without parameterization or type validation, enabling quote breakout (`'`), boolean tautologies, `UNION SELECT` column extraction, and error-based enumeration.
- **Secondary Findings:** Line `11` attempts to echo raw `mysqli_error()` (`CWE-209`), and line `20` reflects `$id`, `$first`, and `$last` unencoded into HTML `<pre>` (`CWE-79`).

---

### 2.2 Medium Level — `C:\laragon\www\dvwa\vulnerabilities\sqli\source\medium.php` (Confirmed Vulnerable)

- **User-Controlled Input Source:** Line `5` reads `$id = $_POST[ 'id' ];` (line `3` checks `$_POST['Submit']`). Although `index.php:49-54` displays a `<select name="id">` dropdown in the HTML UI, the server does not enforce allow-listed integers against the POST body.
- **Validation / Sanitization (Line `7`):**
  ```php
  $id = $_POST[ 'id' ];
  $id = mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $id);
  ```
- **SQL Query Construction (Line `11`):**
  ```php
  $query  = "SELECT first_name, last_name FROM users WHERE user_id = $id;";
  $result = mysqli_query($GLOBALS["___mysqli_ston"], $query) or die( '<pre>' . mysqli_error($GLOBALS["___mysqli_ston"]) . '</pre>' );
  ```
- **Why Existing Control Is Insufficient:**
  1. `$id` is interpolated into an **unquoted numeric SQL context** (`WHERE user_id = $id;`).
  2. `mysqli_real_escape_string()` escapes characters such as `'`, `"`, `\`, and NUL bytes—**not** spaces, numbers, or SQL keywords (`OR`, `UNION`, `SELECT`, `#`, `--`). Because no closing quote is needed to break out of a string literal, numeric injection (`1 OR 1=1`, `1 UNION SELECT ...`) remains valid SQL syntax.
  3. Client-side `<select>` controls provide zero server-side enforcement against direct HTTP POST tampering.
- **Output Sink (Lines `15-22`):** Unbounded `while` loop outputting unencoded `$id`, `$first`, `$last` (line `21`).

---

### 2.3 High Level — `C:\laragon\www\dvwa\vulnerabilities\sqli\source\high.php` & `session-input.php` (Confirmed Vulnerable)

- **Input Storage (`C:\laragon\www\dvwa\vulnerabilities\sqli\session-input.php:11-16`):**
  ```php
  if( isset( $_POST[ 'id' ] ) ) {
      $_SESSION[ 'id' ] =  $_POST[ 'id' ];
      $page[ 'body' ] .= "Session ID: {$_SESSION[ 'id' ]}<br /><br /><br />";
      $page[ 'body' ] .= "<script>window.opener.location.reload(true);</script>";
  }
  ```
  `session-input.php` stores arbitrary `$_POST['id']` directly into `$_SESSION['id']` without validation or Anti-CSRF token verification (`checkToken()` absent), and reflects `$_SESSION['id']` unencoded into `$page['body']` at line `14` (`CWE-79`).
- **SQL Query Construction (`high.php:5, 10-11`):**
  ```php
  $id = $_SESSION[ 'id' ];
  ...
  $query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id' LIMIT 1;";
  $result = mysqli_query($GLOBALS["___mysqli_ston"], $query ) or die( '<pre>Something went wrong.</pre>' );
  ```
- **Why Existing Controls Are Insufficient:**
  1. Storing untrusted input in `$_SESSION['id']` creates an implicit trust boundary illusion (decoupled / second-order flow) without sanitizing or parameterizing the query.
  2. Appending `LIMIT 1` limits each response to one row (`UNION` payloads or boolean conditions can still return crafted/arbitrary first rows).
  3. Generic `or die('<pre>Something went wrong.</pre>')` suppresses `mysqli_error()` text under legacy PHP error modes, but does not prevent SQL injection (`CWE-89`)—and see Section 4 for PHP 8.3 exception disclosure.

---

### 2.4 Impossible Level — `C:\laragon\www\dvwa\vulnerabilities\sqli\source\impossible.php` (SQLi Mitigated; Minor Hardening Notes)

- **Relevant Excerpt (Lines `5-29`):**
  ```php
  checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
  $id = $_GET[ 'id' ];
  if(is_numeric( $id )) {
      $id = intval ($id);
      switch ($_DVWA['SQLI_DB']) {
          case MYSQL:
              $data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = (:id) LIMIT 1;' );
              $data->bindParam( ':id', $id, PDO::PARAM_INT );
              $data->execute();
              $row = $data->fetch();
              if( $data->rowCount() == 1 ) {
                  $first = $row[ 'first_name' ];
                  $last  = $row[ 'last_name' ];
                  $html .= "<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>";
              }
              break;
  ```
- **Assessment:**
  - **SQL Injection (`CWE-89`):** **Mitigated.** Input is restricted by `is_numeric()` + `intval()`, and the MySQL query uses a native prepared statement (`$db->prepare()` with `PDO::ATTR_EMULATE_PREPARES => false` from `dvwaPage.inc.php:579`) and explicit `PDO::PARAM_INT` binding.
  - **Minor Engineering Notes (Non-SQLi):**
    1. `is_numeric()` accepts floats (`1.5`), scientific notation (`1e2`), and signed negatives (`-1`) before `intval()` truncates them; strict positive integer validation (`ctype_digit((string)$id)` + range check) is cleaner.
    2. Line `28` outputs `$first` and `$last` without `htmlspecialchars()` (safe here only because `users` rows are static seed values, though defense-in-depth recommends encoding all DB strings at output).
    3. `generateSessionToken()` (`dvwaPage.inc.php:650`) uses `md5(uniqid())` rather than `random_bytes()`.
    4. *(Unused SQLite branch lines `34-56`: calls `$result->finalize()` at line `37` prior to reading columns/rows at lines `44-46`—not executed in our `MYSQL` setup.)*

---

## 3. Comparison Matrix Across Security Levels

| Level | Input Vector | Validation / Sanitization | Query Mechanism | SQLi Status | Additional Findings |
|---|---|---|---|---|---|
| **Low** | `$_REQUEST['id']` (`GET`/any) | None | Interpolated string `'$id'` via `mysqli_query` | **Vulnerable (`CWE-89`)** | `mysqli_error()` disclosure; unencoded `$id`/`$first`/`$last` HTML output |
| **Medium** | `$_POST['id']` (client `<select>`) | `mysqli_real_escape_string()` only | Interpolated unquoted `$id` via `mysqli_query` | **Vulnerable (`CWE-89`)** | Escaping ineffective for unquoted numeric context; client `<select>` bypassable |
| **High** | `$_SESSION['id']` (via `session-input.php`) | None | Interpolated string `'$id' LIMIT 1` via `mysqli_query` | **Vulnerable (`CWE-89`)** | `session-input.php` lacks CSRF & reflects raw `$_SESSION['id']` (`CWE-79`) |
| **Impossible** | `$_GET['id']` + CSRF token | `checkToken()`, `is_numeric()`, `intval()` | Native PDO `prepare()` + `bindParam(..., PDO::PARAM_INT)` | **Mitigated** | `is_numeric` accepts floats/negatives; DB fields lack `htmlspecialchars()` |

---

## 4. PHP 8.3.37 Compatibility Observation (Separate from `CWE-89`)

Verified in Phase 2 (`php.ini`: `display_errors = On`, `error_reporting = E_ALL`):
- PHP `8.3.37` sets `mysqli_driver::$report_mode = 3` (`MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT`) by default, and DVWA never invokes `mysqli_report(MYSQLI_REPORT_OFF)`.
- Consequently, syntax-breaking inputs sent to `low.php:11`, `medium.php:12`, or `high.php:11` will throw an uncaught `mysqli_sql_exception` **before** the legacy `or die(...)` fallback executes—even leaking SQL syntax details in `high.php`, where `or die('<pre>Something went wrong.</pre>')` was intended to mask error strings.
- This is a PHP 8.3 runtime error-handling side effect (`CWE-209`), whereas the primary security flaw remains `CWE-89` SQL string interpolation.

---

## 5. Phase 4 Verification Targets (Non-Destructive)

In Phase 4, local verification against `http://127.0.0.1/dvwa/vulnerabilities/sqli/` will confirm:
1. **Low:** Quote syntax behavior under PHP 8.3 (`'`), boolean tautology multi-row extraction (`1' OR '1'='1`), and `UNION SELECT` version/metadata verification.
2. **Medium:** Numeric injection without single quotes (`1 OR 1=1`, `1 UNION SELECT ...`) via HTTP POST bypassing client `<select>`.
3. **High:** Two-step injection via `session-input.php` into `$_SESSION['id']` (`1' OR '1'='1` / `UNION SELECT`).
4. **Impossible:** Confirmation that tautologies and `UNION` strings fail `is_numeric()` / bound statement checks cleanly.
