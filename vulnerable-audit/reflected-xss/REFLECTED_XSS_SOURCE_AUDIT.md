# Reflected Cross-Site Scripting (XSS) — Source Code Audit

**Target Application:** DVWA (`C:\laragon\www\dvwa`, upstream commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`)  
**OWASP Top 10 (2021):** A03:2021 — Injection  
**Primary CWE:** `CWE-79` (Improper Neutralization of Input During Web Page Generation)  
**Secondary CWEs Observed:** `CWE-693` (Missing CSP / `X-Content-Type-Options` Defense-in-Depth), `CWE-1004` (`HttpOnly` Cookie Absent on Lower Levels), `CWE-598` (CSRF Token in `GET` Query String on `impossible`)  
**Audit Method:** Read-only static source inspection (no payloads executed in Phase 3)  

---

## 1. Request-to-Response Flow Trace

### Entrypoint (`C:\laragon\www\dvwa\vulnerabilities\xss_r\index.php`)
- **Authentication:** Line `6` requires session authentication (`dvwaPageStartup( array( 'authenticated' ) )`).
- **Form Definition (Lines `39-50`):**
  ```html
  <form name="XSS" action="#" method="GET">
      <p>
          What's your name?
          <input type="text" name="name">
          <input type="submit" value="Submit">
      </p>
  ```
- **Security-Level Dispatch (Lines `17-32`):** Loads `source/{low,medium,high,impossible}.php`.
- **HTML Sink Composition:** Each source file appends to `$html`; `index.php:51` embeds `{$html}` inside `<div class="vulnerable_code_area">`; `index.php:64` calls `dvwaHtmlEcho( $page )` (`C:\laragon\www\dvwa\dvwa\includes\dvwaPage.inc.php:281-451`), which injects `$pPage['body']` directly inside `<div id="main_body">` at line `426`.
- **Output Context:** **HTML Body Context** (specifically inside a `<pre>...</pre>` block element rendered with `Content-Type: text/html;charset=utf-8` at `dvwaPage.inc.php:385`). Note that `<pre>` preserves whitespace formatting but still parses HTML tags and script/event-handler elements normally.

---

## 2. Security-Level Source Audit

### 2.1 Low Level — `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\low.php` (Confirmed Vulnerable)

```php
header ("X-XSS-Protection: 0");

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Feedback for end user
	$html .= '<pre>Hello ' . $_GET[ 'name' ] . '</pre>';
}
```
- **Input Parameter:** `$_GET['name']` (line `6`).
- **Validation / Encoding:** None. `header("X-XSS-Protection: 0")` (line `3`) explicitly disables legacy XSS auditor heuristics.
- **Output Sink:** Line `8` directly concatenates raw `$_GET['name']` into `'<pre>Hello ' . $_GET['name'] . '</pre>'`.
- **Root Cause (`CWE-79`):** Untrusted HTTP query input is emitted into an HTML body context without HTML entity encoding, allowing arbitrary `<script>` tags, HTML markup, and inline event handlers to execute in the victim's browser origin.

---

### 2.2 Medium Level — `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\medium.php` (Confirmed Vulnerable)

```php
header ("X-XSS-Protection: 0");

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Get input
	$name = str_replace( '<script>', '', $_GET[ 'name' ] );

	// Feedback for end user
	$html .= "<pre>Hello {$name}</pre>";
}
```
- **Input Parameter:** `$_GET['name']` (line `6`).
- **Existing Control (Line `8`):** Naive denylist `str_replace( '<script>', '', $_GET[ 'name' ] )`.
- **Output Sink (Line `11`):** Raw interpolation `"<pre>Hello {$name}</pre>"` with zero HTML encoding.
- **Why Existing Control Is Insufficient:**
  1. **Case sensitivity:** `str_replace` matches only lowercase `<script>`, allowing `<ScRiPt>` or `<SCRIPT>`.
  2. **Non-recursive single pass:** Nested constructs such as `<scr<script>ipt>` collapse into `<script>` after one substitution.
  3. **Narrow tag scope:** Leaves `<script src=...>`, `<script\t>`, and all non-script HTML/event-handler vectors (`<img src=x onerror=...>`, `<svg onload=...>`) untouched.

---

### 2.3 High Level — `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\high.php` (Confirmed Vulnerable)

```php
header ("X-XSS-Protection: 0");

// Is there any input?
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Get input
	$name = preg_replace( '/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', '', $_GET[ 'name' ] );

	// Feedback for end user
	$html .= "<pre>Hello {$name}</pre>";
}
```
- **Input Parameter:** `$_GET['name']` (line `6`).
- **Existing Control (Line `8`):** Case-insensitive regular expression removing `<` followed by `s...c...r...i...p...t`.
- **Output Sink (Line `11`):** Raw interpolation `"<pre>Hello {$name}</pre>"` without HTML encoding.
- **Why Existing Control Is Insufficient:**
  - While this regex blocks variations of `<script>`, it remains a **tag-specific denylist** (`CWE-184` / `CWE-79`). Any valid HTML element carrying an event handler (`<img src=x onerror=...>`, `<svg onload=...>`, `<body onload=...>`, `<details open ontoggle=...>`) bypasses the regex completely because the letters `s-c-r-i-p-t` in sequence are not required for JavaScript execution in HTML.

---

### 2.4 Impossible Level — `C:\laragon\www\dvwa\vulnerabilities\xss_r\source\impossible.php` (XSS Mitigated; Hardening Notes)

```php
if( array_key_exists( "name", $_GET ) && $_GET[ 'name' ] != NULL ) {
	// Check Anti-CSRF token
	checkToken( $_REQUEST[ 'user_token' ], $_SESSION[ 'session_token' ], 'index.php' );

	// Get input
	$name = htmlspecialchars( $_GET[ 'name' ] );

	// Feedback for end user
	$html .= "<pre>Hello {$name}</pre>";
}
```
- **Assessment:**
  - **Reflected XSS (`CWE-79`):** **Mitigated** for HTML body `<pre>` context. Under PHP `8.3.37`, `htmlspecialchars()` defaults to `ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401` and `'UTF-8'`, encoding `&`, `<`, `>`, `"`, and `'` into safe HTML entities so injected markup renders as inert text.
  - **Engineering & Defense-in-Depth Notes:**
    1. **Implicit flags:** Relying on default parameters of `htmlspecialchars()` rather than explicit `htmlspecialchars($name, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` caused single-quote bypasses on PHP `< 8.1` (`ENT_COMPAT`) if ever used inside single-quoted attributes.
    2. **Missing type check (PHP 8.3 observation):** Passing an array query parameter (`?name[]=test`) passes `array_key_exists` and `!= NULL` (line `4`), then throws an uncaught `TypeError: htmlspecialchars(): Argument #1 ($string) must be of type string, array given` under PHP 8.3 (`display_errors=On` exposes file paths).
    3. **CSRF token in `GET` URL (`CWE-598`):** Because `index.php:39` uses `method="GET"` and `index.php:47` appends `tokenField()`, submitting the form puts `user_token` in the browser URL query string, risking leakage via browser history or `Referer` headers.
    4. **Missing Security Headers (`CWE-693`):** `dvwaHtmlEcho()` (`dvwaPage.inc.php:384-386`) sends neither `Content-Security-Policy` nor `X-Content-Type-Options: nosniff`.

---

## 3. Session Impact & Cookie Posture (`dvwaPage.inc.php`)

Examining `dvwa_start_session()` (`dvwaPage.inc.php:45-106`) and `dvwaSecurityLevelSet()` (`dvwaPage.inc.php:218-228`):
- At `low`, `medium`, and `high`, `$httponly = false` (`lines 55, 223`) and `$samesite = ""` (`line 56`), exposing `PHPSESSID` and `security` cookies to JavaScript `document.cookie` reads when XSS executes (`CWE-1004`).
- At `impossible`, `PHPSESSID` sets `httponly = true` and `samesite = "Strict"` (`lines 51-52`), and `security` sets `httponly = true` (`line 220`).

---

## 4. Comparison Matrix Across Security Levels

| Level | Input | Filter / Control | Output Sink | Reflected XSS Status | Cookie Flags (`PHPSESSID`) |
|---|---|---|---|---|---|
| **Low** | `$_GET['name']` | `X-XSS-Protection: 0` only | Raw concatenation into `<pre>` (`low.php:8`) | **Vulnerable (`CWE-79`)** | `HttpOnly=false`, no `SameSite` |
| **Medium** | `$_GET['name']` | `str_replace('<script>', '', ...)` | Raw interpolation into `<pre>` (`medium.php:11`) | **Vulnerable (`CWE-79`)** | `HttpOnly=false`, no `SameSite` |
| **High** | `$_GET['name']` | `preg_replace('/<(.*)s(.*)c(.*)r(.*)i(.*)p(.*)t/i', ...)` | Raw interpolation into `<pre>` (`high.php:11`) | **Vulnerable (`CWE-79`)** | `HttpOnly=false`, no `SameSite` |
| **Impossible** | `$_GET['name']` | `checkToken()` + `htmlspecialchars($_GET['name'])` | Encoded string in `<pre>` (`impossible.php:12`) | **Mitigated** | `HttpOnly=true`, `SameSite=Strict` |

---

## 5. Phase 4 Verification Targets (Non-Destructive)

In Phase 4, local verification against `http://127.0.0.1/dvwa/vulnerabilities/xss_r/` will confirm:
1. **Low:** Direct `<script>` tag execution (`alert(document.domain)`).
2. **Medium:** Case/nested `<ScRiPt>` / `<scr<script>ipt>` and event-handler bypass.
3. **High:** Non-`<script>` event-handler bypass (`<img src=x onerror=alert(document.domain)>` / `<svg onload=...>`).
4. **Impossible:** Confirmation that all vectors render strictly as literal escaped text (`&lt;...&gt;`).
