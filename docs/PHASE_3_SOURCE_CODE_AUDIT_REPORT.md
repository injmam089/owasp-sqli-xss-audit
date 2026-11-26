# Phase 3 — Source Code Audit & Vulnerability Identification Report

**Project:** Week 8 Capstone — OWASP Top 10 Vulnerability Audit & Defensive Code Remediation  
**Audit Target:** Damn Vulnerable Web Application (DVWA) at `C:\laragon\www\dvwa` (Read-Only)  
**Upstream Repository:** `https://github.com/digininja/DVWA.git`  
**Upstream Branch & Exact Commit:** `master` @ `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` (`2026-11-17 09:29:18 +0000`)  
**Runtime Baseline:** Apache `2.4.71`, PHP `8.3.37`, MySQL `8.4.3` (`127.0.0.1` only)  
**Phase Status:** Phase 3 Complete — Source Audit Only (Zero payloads executed, zero files modified, zero patched code created)  

---

## 1. Executive Summary

This report documents the source-code-only security audit of DVWA's **SQL Injection (`sqli`)**, **Reflected Cross-Site Scripting (`xss_r`)**, and **Stored Cross-Site Scripting (`xss_s`)** modules, alongside their shared framework layer (`C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php` and `C:\laragon\www\dvwa\dvwa\js\dvwaPage.js`).

Across all three target modules, **`low`, `medium`, and `high` levels contain confirmed, critical/high-severity `CWE-89` and `CWE-79` vulnerabilities** caused by mixing untrusted user input directly into SQL command syntax or HTML document output without parameterization or context-aware output encoding:

1. **SQL Injection (`CWE-89`, OWASP A03:2021):** Confirmed in `sqli/source/low.php`, `medium.php`, and `high.php` due to direct SQL string interpolation via `mysqli_query()`. `medium.php` relies on `mysqli_real_escape_string()` in an **unquoted numeric SQL context** (ineffective), while `high.php` trusts an unvalidated `$_SESSION['id']` variable populated by `session-input.php`. `impossible.php` mitigates SQLi via `is_numeric()`/`intval()` and native PDO prepared statements.
2. **Reflected XSS (`CWE-79`, OWASP A03:2021):** Confirmed in `xss_r/source/low.php`, `medium.php`, and `high.php`. Input from `$_GET['name']` is echoed unencoded inside an HTML `<pre>` body sink. `medium.php` (`str_replace('<script>')`) and `high.php` (`preg_replace` targeting `script`) implement bypassable tag-specific denylists. `impossible.php` neutralizes HTML body XSS via `htmlspecialchars()`.
3. **Stored XSS (`CWE-79`, OWASP A03:2021):** Confirmed in `xss_s/source/low.php` (both `mtxMessage` and `txtName`) and in **`txtName` on both `medium.php` and `high.php`**, where developers sanitized `$message` with `strip_tags()`/`htmlspecialchars()` yet left `$name` protected only by naive `<script>` denylists and client-side `maxlength="10"` attributes, while `dvwaGuestbook()` (`dvwaPage.inc.php:621-625`) renders stored values raw. `impossible.php` prevents execution via dual encoding and PDO, though it introduces double-encoding corruption and omits CSRF protection on `btnClear`.

Detailed module-by-module source traces are archived in:
- [SQLI_SOURCE_AUDIT.md](../vulnerable-audit/sqli/SQLI_SOURCE_AUDIT.md)
- [REFLECTED_XSS_SOURCE_AUDIT.md](../vulnerable-audit/reflected-xss/REFLECTED_XSS_SOURCE_AUDIT.md)
- [STORED_XSS_SOURCE_AUDIT.md](../vulnerable-audit/stored-xss/STORED_XSS_SOURCE_AUDIT.md)

---

## 2. Audit Scope & Methodology

- **Methodology:** Manual static code review and data-flow tracing (`Source -> Validation/Sanitization -> SQL/Storage -> Output Sink`) across all 4 DVWA security levels (`low`, `medium`, `high`, `impossible`) plus shared helper libraries.
- **Strict Constraints Respected:**
  - Read-only inspection of `C:\laragon\www\dvwa`; zero modifications to upstream DVWA code.
  - Zero active payloads, HTTP exploitation, or database state changes performed during Phase 3.
  - Zero patched application files created (reserved for Phase 5).
  - PHP `8.3.37` runtime interactions documented separately from underlying security root causes.

### Upstream Commit Reference
- **Remote:** `https://github.com/digininja/DVWA.git`
- **Branch:** `master`
- **Commit Hash:** `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`
- **Commit Subject:** `Merge pull request #782 from digininja/dependabot/composer/vulnerabilities/api/symfony/yaml-8.1.11` (`2026-11-17 09:29:18 +0000`)

---

## 3. Finding 1 — SQL Injection (SQLi)

### 3.1 Affected Files & Line References
- `C:\laragon\www\dvwa\vulnerabilities\sqli\index.php:16-67` (routing, client `<select>` on `medium` lines `49-54`)
- `C:\laragon\www\dvwa\vulnerabilities\sqli\session-input.php:11-16` (unvalidated session store + unencoded echo on line `14`)
- `C:\laragon\www\dvwa\vulnerabilities\sqli\source\low.php:3-24`
- `C:\laragon\www\dvwa\vulnerabilities\sqli\source\medium.php:3-23`
- `C:\laragon\www\dvwa\vulnerabilities\sqli\source\high.php:3-24`
- `C:\laragon\www\dvwa\vulnerabilities\sqli\source\impossible.php:3-30` (reference control)

### 3.2 Data-Flow Trace & Vulnerable Excerpts

**Low (`low.php:5, 10-11, 20`):**
```php
$id = $_REQUEST[ 'id' ];
// ...
$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id';";
$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( '<pre>' . ((is_object($GLOBALS["___mysqli_ston"])) ? mysqli_error($GLOBALS["___mysqli_ston"]) : ... ) . '</pre>' );
```
- **Flow:** `$_REQUEST['id']` -> no validation -> single-quoted string interpolation -> `mysqli_query()` -> unbounded `while` loop -> unencoded `<pre>ID: {$id}<br />First name: {$first}<br />Surname: {$last}</pre>` (line `20`).

**Medium (`medium.php:5, 7, 11-12`):**
```php
$id = $_POST[ 'id' ];
$id = mysqli_real_escape_string($GLOBALS["___mysqli_ston"], $id);
// ...
$query  = "SELECT first_name, last_name FROM users WHERE user_id = $id;";
$result = mysqli_query($GLOBALS["___mysqli_ston"], $query) or die( '<pre>' . mysqli_error($GLOBALS["___mysqli_ston"]) . '</pre>' );
```
- **Why Control Fails:** `mysqli_real_escape_string()` does not block numeric/keyword SQL injection because `$id` is **not wrapped in quotes** in `WHERE user_id = $id;`. The `<select name="id">` dropdown (`index.php:50-53`) is a client-side UI control easily bypassed in HTTP POST requests.

**High (`session-input.php:12` -> `high.php:5, 10-11`):**
```php
// session-input.php:12
$_SESSION[ 'id' ] = $_POST[ 'id' ];

// high.php:5, 10-11
$id = $_SESSION[ 'id' ];
$query  = "SELECT first_name, last_name FROM users WHERE user_id = '$id' LIMIT 1;";
$result = mysqli_query($GLOBALS["___mysqli_ston"], $query ) or die( '<pre>Something went wrong.</pre>' );
```
- **Why Control Fails:** Decoupling input via `$_SESSION['id']` and adding `LIMIT 1` do not separate SQL code from data. `session-input.php` also lacks Anti-CSRF validation and outputs `$_SESSION['id']` raw at line `14` (`CWE-79`).

**Impossible (`impossible.php:5, 11-28`):**
```php
checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
$id = $_GET[ 'id' ];
if(is_numeric( $id )) {
	$id = intval ($id);
	$data = $db->prepare( 'SELECT first_name, last_name FROM users WHERE user_id = (:id) LIMIT 1;' );
	$data->bindParam( ':id', $id, PDO::PARAM_INT );
	$data->execute();
```
- Uses native MySQL PDO prepared statements (`ATTR_EMULATE_PREPARES => false` in `dvwaPage.inc.php:579`), mitigating `CWE-89`. Minor gaps: `is_numeric()` permits floats/scientific notation before `intval()`, and `$first`/`$last` at line `28` lack `htmlspecialchars()`.

### 3.3 Mapping & Root Cause
- **OWASP Top 10:** `A03:2021 — Injection`
- **CWE:** `CWE-89` (SQL Injection), secondary `CWE-209` (Error Disclosure), `CWE-79` (unencoded output on line `20`/`21`/`14`).
- **Root Cause:** Dynamic SQL string concatenation instead of parameterized queries with strict server-side positive integer validation.

---

## 4. Finding 2 — Reflected Cross-Site Scripting (XSS)

### 4.1 Affected Files & Line References
- `C:\laragon\www\dvwa\vulnerabilities\xss_r\index.php:39-51, 64`
- `C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php:45-57, 218-228, 384-386, 426` (`dvwaHtmlEcho`, session cookie flags)
- `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\low.php:3-9`
- `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\medium.php:3-12`
- `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\high.php:3-12`
- `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\impossible.php:4-16`

### 4.2 Data-Flow Trace & Vulnerable Excerpts
- **Input:** `$_GET['name']` submitted via `<form name="XSS" method="GET">` (`index.php:39-44`).
- **Output Context:** **HTML Body Context** inside `<pre>Hello ...</pre>` embedded into `<div id="main_body">` (`dvwaPage.inc.php:426`) with `Content-Type: text/html;charset=utf-8` (`line 385`) and no `Content-Security-Policy` header.

**Low (`low.php:3, 6-9`):**
```php
header ("X-XSS-Protection: 0");
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	$html .= '<pre>Hello ' . $_GET[ 'name' ] . '</pre>';
}
```

**Medium (`medium.php:8, 11`):**
```php
$name = str_replace( '<script>', '', $_GET[ 'name' ] );
$html .= "<pre>Hello {$name}</pre>";
```
- **Why Control Fails:** Case-sensitive (`<ScRiPt>`), non-recursive (`<scr<script>ipt>`), and misses attributes/event handlers (`<img src=x onerror=...>`, `<svg onload=...>`).

**High (`high.php:8, 11`):**
```php
$name = preg_replace( '/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $_GET[ 'name' ] );
$html .= "<pre>Hello {$name}</pre>";
```
- **Why Control Fails:** Incomplete denylist matching only the substring `script`; all non-`script` HTML tags with event handlers execute freely.

**Impossible (`impossible.php:6, 9, 12`):**
```php
checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );
$name = htmlspecialchars( $_GET[ 'name' ] );
$html .= "<pre>Hello {$name}</pre>";
```
- Neutralizes HTML body XSS in PHP 8.3 (defaults `ENT_QUOTES | ENT_SUBSTITUTE`, `UTF-8`), though explicit flags should always be specified, `?name[]=a` array input triggers a PHP 8.3 `TypeError`, and placing `user_token` in a `GET` query string exposes CSRF tokens in URLs (`CWE-598`).

### 4.3 Mapping & Root Cause
- **OWASP Top 10:** `A03:2021 — Injection`
- **CWE:** `CWE-79` (Cross-Site Scripting), `CWE-693` (missing CSP/`nosniff`), `CWE-1004` (`HttpOnly` omitted on `PHPSESSID` and `security` cookies at `low`/`medium`/`high`).
- **Root Cause:** Reflecting untrusted query parameters into HTML body output without context-aware HTML entity encoding, relying instead on incomplete denylist string/regex filtering.

---

## 5. Finding 3 — Stored Cross-Site Scripting (XSS)

### 5.1 Affected Files & Line References
- `C:\laragon\www\dvwa\vulnerabilities\xss_s\index.php:16-19, 44-72`
- `C:\laragon\www\dvwa\dvwa\js\dvwaPage.js:24-35` (`validateGuestbookForm()`)
- `C:\laragon\www\dvwa\dvwa\includes\DBMS\MySQL.php:110` (`guestbook` schema: `comment varchar(300)`, `name varchar(100)`)
- `C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php:609-628` (`dvwaGuestbook()` shared retrieval & render sink)
- `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\low.php:3-20`
- `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\medium.php:3-22`
- `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\high.php:3-22`
- `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\impossible.php:3-26`

### 5.2 Data-Flow Trace & Vulnerable Excerpts
- **Input:** `POST` fields `txtName` and `mtxMessage`. Client HTML `maxlength="10"` / `maxlength="50"` (`index.php:48, 52`) and empty-only JS checks (`dvwaPage.js:24-35`) are not enforced server-side.
- **Storage -> Retrieval -> Sink (`dvwaPage.inc.php:610-625`):**
  ```php
  $query  = "SELECT name, comment FROM guestbook";
  $result = mysqli_query($GLOBALS["___mysqli_ston"],  $query );
  while( $row = mysqli_fetch_row( $result ) ) {
      if( dvwaSecurityLevelGet() == 'impossible' ) {
          $name    = htmlspecialchars( $row[0] );
          $comment = htmlspecialchars( $row[1] );
      } else {
          $name    = $row[0];
          $comment = $row[1];
      }
      $guestbook .= "<div id=\"guestbook_comments\">Name: {$name}<br />" . "Message: {$comment}<br /></div>\n";
  }
  ```

- **Low (`low.php:9-17`):** Uses `mysqli_real_escape_string()` (SQL escaping only) and inserts raw HTML/JS into `guestbook`. `dvwaGuestbook()` emits both `name` and `comment` unencoded in HTML body `<div>` context.
- **Medium (`medium.php:9-18`):** `$message` applies `strip_tags(addslashes())` + `htmlspecialchars()`, **but `$name` applies only `str_replace('<script>', '', $name)`** (`line 14`) with no `strip_tags()` or `htmlspecialchars()`. Bypassing `maxlength="10"` in POST allows persistent Stored XSS in `txtName` (up to `varchar(100)`).
- **High (`high.php:9-18`):** `$message` is stripped/encoded, **but `$name` applies only `preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $name)`** (`line 14`), leaving `txtName` vulnerable to non-`script` HTML tags/event handlers (`<img src=x onerror=...>`, `<svg onload=...>`).
- **Impossible (`impossible.php:5-26`):** Enforces CSRF (`checkToken()`) and `PDO::prepare()` with `htmlspecialchars()` at input AND `dvwaGuestbook()` applies `htmlspecialchars()` again at output. This stops script execution, **but causes double-encoding corruption** (`&` -> `&amp;amp;`) and **inserts stray backslashes** via redundant `mysqli_real_escape_string()` before PDO binding. Additionally, `btnClear` (`index.php:16-19`) lacks Anti-CSRF protection at all levels.

### 5.3 Mapping & Root Cause
- **OWASP Top 10:** `A03:2021 — Injection`
- **CWE:** `CWE-79` (Stored XSS), `CWE-602` (Client-side `maxlength` reliance), `CWE-352` (CSRF missing on `low`/`medium`/`high` and `btnClear`).
- **Root Cause:** Asymmetrical input-time denylisting (omitting `txtName` on `medium`/`high`), absence of render-time HTML entity encoding in `dvwaGuestbook()`, and conflating SQL escaping (`mysqli_real_escape_string`) with HTML XSS defense.

---

## 6. Cross-Level Security Comparison Summary

| Module | Low | Medium | High | Impossible |
|---|---|---|---|---|
| **SQL Injection (`sqli`)** | Vulnerable (quoted string concat) | Vulnerable (unquoted numeric concat + `mysqli_real_escape_string`) | Vulnerable (unvalidated `$_SESSION['id']` concat) | Mitigated (PDO `prepare` + `intval`, minor type/HTML encoding notes) |
| **Reflected XSS (`xss_r`)** | Vulnerable (raw echo) | Vulnerable (case-sensitive `<script>` strip) | Vulnerable (`script`-only regex strip) | Mitigated (`htmlspecialchars`, lacks explicit flags/array check/CSP, CSRF in `GET`) |
| **Stored XSS (`xss_s`)** | Vulnerable (`txtName` + `mtxMessage`) | Vulnerable (`txtName` `str_replace` bypass) | Vulnerable (`txtName` `preg_replace` bypass) | Mitigated (`htmlspecialchars` + PDO; suffers double-encoding & `btnClear` CSRF gap) |

---

## 7. PHP 8.3.37 Compatibility Observations (Distinct from Vulnerabilities)

1. **`MYSQLI_REPORT_STRICT` Default (`report_mode = 3`):** In `sqli/{low,medium,high}.php` and `xss_s/{low,medium,high}.php`, invalid SQL or strict-mode length overflow (`guestbook.name > 100` / `comment > 300`) throws uncaught `mysqli_sql_exception` fatal errors before `or die(...)` executes, exposing stack traces under `display_errors = On`.
2. **`htmlspecialchars()` Type Enforcement:** Passing array parameters (`?name[]=x` or `txtName[]=x`) triggers uncaught `TypeError` in PHP 8.3 when `is_string()` is not verified first.
3. **`htmlspecialchars()` Default Flags:** PHP `8.1+` defaults to `ENT_QUOTES | ENT_SUBSTITUTE` and `UTF-8`, which silently makes single-arg `htmlspecialchars($x)` in `impossible.php` safer than it was on PHP 7.x (`ENT_COMPAT`), though explicit flags remain essential.

---

## 8. Recommended Remediation Approach (Reserved for Phase 5)

All defensive code will be implemented separately under `patched/` against an isolated `dvwa_patched` schema without modifying DVWA:

1. **SQLi Remediation:** Enforce strict positive integer allow-list (`is_string` + `ctype_digit` + range check) -> `PDO::prepare()` with `ATTR_EMULATE_PREPARES => false` and `PDO::ERRMODE_EXCEPTION` -> least-privilege DB user (`SELECT`, `INSERT` only) -> generic user-facing errors (`display_errors=0`, server-side log).
2. **Reflected XSS Remediation:** Enforce string type & bounded length validation -> encode at render time with `htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` -> emit `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'` and `X-Content-Type-Options: nosniff`.
3. **Stored XSS Remediation:** Validate string types & server-side lengths matching DB column limits -> verify `random_bytes()` CSRF token on all `POST` actions (including clear/reset) -> store **canonical raw input** via PDO prepared statement (no `addslashes`/`mysqli_real_escape_string`/input `htmlspecialchars`) -> apply single-pass `htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` **only at the HTML output sink** -> enforce `HttpOnly` + `SameSite=Lax` session cookies.

---

## 9. Limitations & Items Requiring Phase 4 Dynamic Verification

Static source inspection cannot directly measure runtime browser parsing or exact MySQL 8.4/PHP 8.3 responses without execution. Phase 4 controlled local testing (`127.0.0.1` only) will dynamically confirm:
1. Actual `mysqli_sql_exception` vs. `UNION SELECT` / tautology output behavior in `sqli/{low,medium,high}` on PHP `8.3.37`.
2. Client `maxlength="10"` bypass in HTTP POST on `xss_s/{medium,high}` (`txtName`) and exact browser DOM execution across `xss_r` and `xss_s`.
3. Observed double-encoding rendering and `btnClear` behavior on `xss_s/impossible`.
