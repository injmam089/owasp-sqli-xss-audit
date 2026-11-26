# Stored Cross-Site Scripting (XSS) — Source Code Audit

**Target Application:** DVWA (`C:\laragon\www\dvwa`, upstream commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`)  
**OWASP Top 10 (2021):** A03:2021 — Injection  
**Primary CWE:** `CWE-79` (Improper Neutralization of Input During Web Page Generation)  
**Secondary CWEs Observed:** `CWE-89` (Dynamic SQL Construction in `low`/`medium`/`high`), `CWE-352` (Missing Anti-CSRF on `low`/`medium`/`high` and `btnClear` across all levels), `CWE-602` (Client-Side Enforcement of Length Controls)  
**Audit Method:** Read-only static source inspection (no payloads executed in Phase 3)  

---

## 1. End-to-End Storage & Rendering Data Flow

### Step 1 — Input Acceptance (`C:\laragon\www\dvwa\vulnerabilities\xss_s\index.php`)
- **Authentication:** Line `6` calls `dvwaPageStartup( array( 'authenticated' ) )`.
- **Guestbook Form (Lines `44-68`):**
  - Line `48`: `<input name="txtName" type="text" size="30" maxlength="10">`
  - Line `52`: `<textarea name="mtxMessage" cols="50" rows="3" maxlength="50"></textarea>`
  - Line `57`: `<input name="btnSign" type="submit" ... onclick="return validateGuestbookForm(this.form);" />`
  - **Client-Side Only Checks (`CWE-602`):** `dvwaPage.js:24-35` (`validateGuestbookForm()`) checks only that `txtName` and `mtxMessage` are non-empty. HTML `maxlength="10"` / `maxlength="50"` attributes are not enforced on the PHP server, while the MySQL `guestbook` schema (`MySQL.php:110`) accepts `name varchar(100)` and `comment varchar(300)`.
- **Security-Level Dispatch (`index.php:22-37`):** Loads `source/{low,medium,high,impossible}.php`.
- **Unprotected Clear Operation (`index.php:16-19`):** `btnClear` executes `TRUNCATE guestbook;` across **all** security levels without checking a CSRF token.

### Step 2 — Database Storage (`vulnerabilities/xss_s/source/{low,medium,high,impossible}.php`)
- Inserts `comment` (`mtxMessage`) and `name` (`txtName`) into `guestbook`.

### Step 3 — Retrieval & Browser Rendering (`dvwa/includes/dvwaPage.inc.php:609-628` via `index.php:72`)
```php
function dvwaGuestbook() {
	$query  = "SELECT name, comment FROM guestbook";
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query );

	$guestbook = '';

	while( $row = mysqli_fetch_row( $result ) ) {
		if( dvwaSecurityLevelGet() == 'impossible' ) {
			$name    = htmlspecialchars( $row[0] );
			$comment = htmlspecialchars( $row[1] );
		}
		else {
			$name    = $row[0];
			$comment = $row[1];
		}

		$guestbook .= "<div id=\"guestbook_comments\">Name: {$name}<br />" . "Message: {$comment}<br /></div>\n";
	}
	return $guestbook;
}
```
- **Output Context:** **HTML Body Context** inside `<div>...</div>` rendered via `dvwaHtmlEcho($page)` (`index.php:85` -> `dvwaPage.inc.php:426`).
- **Critical Observation:** Output encoding in `dvwaGuestbook()` executes **only when `dvwaSecurityLevelGet() == 'impossible'`**. At `low`, `medium`, and `high`, stored database values are emitted directly into HTML without encoding!

---

## 2. Security-Level Source Audit

### 2.1 Low Level — `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\low.php` (Confirmed Vulnerable)

```php
if( isset( $_POST[ 'btnSign' ] ) ) {
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	$message = stripslashes( $message );
	$message = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $message ) : ...);
	$name = ((isset($GLOBALS["___mysqli_ston"]) && is_object($GLOBALS["___mysqli_ston"])) ? mysqli_real_escape_string($GLOBALS["___mysqli_ston"],  $name ) : ...);

	$query  = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );";
	$result = mysqli_query($GLOBALS["___mysqli_ston"],  $query ) or die( ... );
}
```
- **Root Cause (`CWE-79`):**
  1. `mysqli_real_escape_string()` escapes SQL delimiter characters before storage, which are decoded back to original HTML/JS payloads when MySQL stores the row.
  2. Neither `$message` nor `$name` undergoes HTML encoding on input or at `dvwaGuestbook()` output (`dvwaPage.inc.php:621-625`).
  3. **Both `txtName` and `mtxMessage` are persistently vulnerable to Stored XSS.**
- **Additional Issues:** String-interpolated `INSERT` query (relying on `mysqli_real_escape_string`), missing CSRF token validation, and missing server-side length validation (inputs > 100/300 chars trigger `Data too long` `mysqli_sql_exception` in MySQL 8.4 strict mode on PHP 8.3).

---

### 2.2 Medium Level — `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\medium.php` (Confirmed Vulnerable)

```php
if( isset( $_POST[ 'btnSign' ] ) ) {
	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	// Sanitize message input
	$message = strip_tags( addslashes( $message ) );
	$message = ((isset(...) ? mysqli_real_escape_string(..., $message ) : ...));
	$message = htmlspecialchars( $message );

	// Sanitize name input
	$name = str_replace( '<script>', '', $name );
	$name = ((isset(...) ? mysqli_real_escape_string(..., $name ) : ...));

	$query  = "INSERT INTO guestbook ( comment, name ) VALUES ( '$message', '$name' );";
	...
}
```
- **What Is Protected:** `$message` (`mtxMessage`, lines `9-11`) applies `strip_tags()` and `htmlspecialchars()` prior to storage, neutralizing HTML/JS in the comment field (though `addslashes()` + `mysqli_real_escape_string()` corrupts quotes with literal backslashes in stored text).
- **Confirmed Vulnerability (`txtName`, lines `14-15`):**
  - `$name` applies **only** case-sensitive, single-pass `str_replace( '<script>', '', $name )`—**neither `strip_tags()` nor `htmlspecialchars()` is applied to `$name`**.
  - Because `dvwaGuestbook()` outputs `$row[0]` (`name`) unencoded (`dvwaPage.inc.php:621, 625`), submitting a crafted `txtName` directly in the HTTP `POST` body (bypassing HTML `maxlength="10"`, up to `varchar(100)`) with `<ScRiPt>`, `<scr<script>ipt>`, or `<img src=x onerror=...>` persists and executes on every page visit.

---

### 2.3 High Level — `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\high.php` (Confirmed Vulnerable)

```php
	// Sanitize message input
	$message = strip_tags( addslashes( $message ) );
	$message = ((isset(...) ? mysqli_real_escape_string(..., $message ) : ...));
	$message = htmlspecialchars( $message );

	// Sanitize name input
	$name = preg_replace( '/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $name );
	$name = ((isset(...) ? mysqli_real_escape_string(..., $name ) : ...));
```
- **Confirmed Vulnerability (`txtName`, lines `14-15`):**
  - Identical asymmetrical flaw to Medium: `$message` is stripped and HTML-encoded, whereas `$name` receives only the regex `preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $name)` and **no `htmlspecialchars()` or `strip_tags()`**.
  - Bypassing client-side `maxlength="10"` in the HTTP POST allows storing non-`script` HTML/event-handler payloads (e.g., `<img src=x onerror=alert(1)>` or `<svg onload=alert(1)>`, length 27–29 chars <= `varchar(100)`) in `guestbook.name`, which `dvwaGuestbook()` renders raw (`dvwaPage.inc.php:621, 625`).

---

### 2.4 Impossible Level — `C:\laragon\www\dvwa\vulnerabilities\xss_s\source\impossible.php` (XSS Mitigated; Architectural Defects Identified)

```php
if( isset( $_POST[ 'btnSign' ] ) ) {
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	$message = trim( $_POST[ 'mtxMessage' ] );
	$name    = trim( $_POST[ 'txtName' ] );

	$message = stripslashes( $message );
	$message = ((isset(...) ? mysqli_real_escape_string(..., $message ) : ...));
	$message = htmlspecialchars( $message );

	$name = stripslashes( $name );
	$name = ((isset(...) ? mysqli_real_escape_string(..., $name ) : ...));
	$name = htmlspecialchars( $name );

	$data = $db->prepare( 'INSERT INTO guestbook ( comment, name ) VALUES ( :message, :name );' );
	$data->bindParam( ':message', $message, PDO::PARAM_STR );
	$data->bindParam( ':name', $name, PDO::PARAM_STR );
	$data->execute();
}
```
- **Assessment:**
  - **Stored XSS (`CWE-79`):** **Mitigated.** Both `impossible.php` (`lines 14, 19`) and `dvwaGuestbook()` (`dvwaPage.inc.php:617-618`) apply `htmlspecialchars()`, and `btnSign` validates Anti-CSRF (`line 5`).
  - **Key Architectural & Security Observations:**
    1. **Double-Encoding Defect:** Input-time `htmlspecialchars()` (`lines 14, 19`) combined with output-time `htmlspecialchars()` (`dvwaPage.inc.php:617-618`) double-encodes characters like `&`, `'`, `"` (e.g., `&` -> `&amp;` stored -> `&amp;amp;` rendered), corrupting legitimate user text visually.
    2. **Redundant `mysqli_real_escape_string()` before PDO (`lines 13, 18`):** Applying `mysqli_real_escape_string()` before `PDO::bindParam()` causes literal backslashes to be saved into the database for quotes (`'`), violating parameterization best practices.
    3. **Missing CSRF on `btnClear` (`index.php:16-19`):** An attacker can forge a POST to clear the entire guestbook even at `impossible` level.
    4. **Missing Server-Side Length Validation:** Inputs exceeding `varchar(100)` / `varchar(300)` trigger an uncaught `PDOException` (`SQLSTATE[22001]: Data too long for column`) under `ERRMODE_EXCEPTION` + `display_errors=On`.

---

## 3. Comparison Matrix Across Security Levels

| Level | `mtxMessage` Sanitization | `txtName` Sanitization | DB Insert Method | Output Sink (`dvwaGuestbook`) | Stored XSS Status |
|---|---|---|---|---|---|
| **Low** | `mysqli_real_escape_string` only | `mysqli_real_escape_string` only | Dynamic SQL `INSERT` | Unencoded raw `$row[0]`, `$row[1]` | **Vulnerable (`txtName` & `mtxMessage`)** |
| **Medium** | `strip_tags` + `addslashes` + `htmlspecialchars` | `str_replace('<script>', '')` only | Dynamic SQL `INSERT` | Unencoded raw `$row[0]`, `$row[1]` | **Vulnerable (`txtName`)** |
| **High** | `strip_tags` + `addslashes` + `htmlspecialchars` | `preg_replace('/<.*s.*c.*r.*i.*p.*t/i', '')` only | Dynamic SQL `INSERT` | Unencoded raw `$row[0]`, `$row[1]` | **Vulnerable (`txtName`)** |
| **Impossible** | `stripslashes` + `mysqli_real_escape_string` + `htmlspecialchars` | `stripslashes` + `mysqli_real_escape_string` + `htmlspecialchars` | PDO `prepare()` + `bindParam` | `htmlspecialchars()` at render | **Mitigated** (suffers double-encoding & `btnClear` CSRF gap) |

---

## 4. Phase 4 Verification Targets (Non-Destructive)

In Phase 4, local verification against `http://127.0.0.1/dvwa/vulnerabilities/xss_s/` (followed by DB guestbook cleanup) will confirm:
1. **Low:** Persistent execution via `mtxMessage` (`<script>alert(document.domain)</script>` / `<img src=x onerror=...>`).
2. **Medium / High:** Bypassing client-side `maxlength="10"` on `txtName` in HTTP POST (`<ScRiPt>...` on `medium`; `<img src=x onerror=alert(document.domain)>` on `high`) to confirm persistent execution on page reload.
3. **Impossible:** Confirmation that submitted XSS vectors render strictly as literal escaped text across reloads (and observing the double-encoding artifact on benign quotes/ampersands).
