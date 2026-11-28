<div align="center">

# 🛡️ Week 8 — OWASP Top 10 Vulnerability Audit & Defensive Code Remediation

<p>
  <img src="https://img.shields.io/badge/PHP-8.3.37-777BB4?style=for-the-badge&logo=php&logoColor=white" alt="PHP 8.3.37" />
  <img src="https://img.shields.io/badge/MySQL-8.4.3-4479A1?style=for-the-badge&logo=mysql&logoColor=white" alt="MySQL 8.4.3" />
  <img src="https://img.shields.io/badge/OWASP-Top%2010%202021-1D4ED8?style=for-the-badge&logo=owasp&logoColor=white" alt="OWASP Top 10 2021" />
  <img src="https://img.shields.io/badge/CWE--89-SQL%20Injection-critical?style=for-the-badge" alt="CWE-89 SQL Injection" />
  <img src="https://img.shields.io/badge/CWE--79-Cross--Site%20Scripting-orange?style=for-the-badge" alt="CWE-79 Cross-Site Scripting" />
</p>

<p>
  <img src="https://img.shields.io/badge/Regression%20Tests-39%2F39%20Passing-brightgreen?style=for-the-badge" alt="39 of 39 regression tests passing" />
  <img src="https://img.shields.io/badge/CI%20DB%20Checks-9%2F9%20Passing-brightgreen?style=for-the-badge" alt="9 of 9 CI database privilege checks passing" />
  <img src="https://img.shields.io/badge/Project%20Phases-8%2F8%20Complete-blue?style=for-the-badge" alt="Eight project phases complete" />
  <a href="https://github.com/injmam089/week-8-owasp-vulnerability-audit/actions/workflows/ci.yml">
    <img src="https://github.com/injmam089/week-8-owasp-vulnerability-audit/actions/workflows/ci.yml/badge.svg?branch=main" alt="Security CI Verification" />
  </a>
</p>

**🔍 Application Security Source Audit · 🧪 Controlled Local Verification · 🔧 Secure PHP Remediation · ⚙️ Automated CI/CD**

*GetIntern — 8-Week Practical Cybersecurity Internship | Week 8 Capstone*

<p>
  <a href="#overview">🎯 Overview</a> &nbsp;·&nbsp;
  <a href="#architecture">🧱 Architecture</a> &nbsp;·&nbsp;
  <a href="#coverage">🔍 Findings</a> &nbsp;·&nbsp;
  <a href="#remediation">🔧 Fixes</a> &nbsp;·&nbsp;
  <a href="#phase-8">⚙️ CI/CD</a> &nbsp;·&nbsp;
  <a href="#evidence">📸 Evidence</a> &nbsp;·&nbsp;
  <a href="#setup">💻 Run it</a> &nbsp;·&nbsp;
  <a href="#limitations">🚧 Limitations</a>
</p>

</div>

---

<a id="overview"></a>
## 🎯 1. Project Overview

This capstone is an eight-phase Application Security (AppSec) audit and defensive software remediation project centered on **Damn Vulnerable Web Application (DVWA)** inside an isolated local loopback (`127.0.0.1`) laboratory.

The project examines three primary vulnerability classes—**SQL Injection (`CWE-89`)**, **Reflected Cross-Site Scripting (`CWE-79`)**, and **Stored Cross-Site Scripting (`CWE-79`)**—alongside supporting error-disclosure, Cross-Site Request Forgery (CSRF), session-cookie, and HTTP security-header weaknesses. The audited source is kept separate from a standalone defensive PHP implementation under `patched/`.

> [!IMPORTANT]
> **Project scope:** This is an educational, defensive security assessment and remediation project. It is not a claim of formal penetration-test certification or proof that an application is universally free of vulnerabilities.

### 📊 Results at a glance

| Verification | Environment | Result |
|---|---|---|
| Automated HTTP/DOM/PDO regression assertions | 🖥️ Local (Phase 6) | ✅ **39/39** passed |
| Database-isolation checks | 🖥️ Local (Phase 6) | ✅ **6/6** passed |
| Browser checks | 🖥️ Local (Phase 6) | ✅ **4** passed · 🟡 **1** inconclusive (`BRW-05`) |
| Regression assertions | ☁️ GitHub Actions (Phase 8) | ✅ **39/39** passed |
| Database privilege checks | ☁️ GitHub Actions (Phase 8) | ✅ **9/9** passed |
| Workflow run | ☁️ GitHub Actions (Phase 8) | ✅ Completed successfully in **33 seconds**, **1** artifact uploaded |

### 📦 Project delivery

- 🧭 **Phases 1–7 — Core capstone:** Environment inspection and planning, isolated DVWA lab provisioning, source-code auditing, controlled local verification, PHP defensive remediation, automated/browser security verification, and final documentation/repository readiness.
- ⚙️ **Phase 8 — CI/CD automation:** GitHub Actions workflow implementation, an isolated MySQL 8.4 test environment, PHP linting, automated regression execution, database least-privilege verification, run summaries, and artifact upload.
- 🧩 **Separate hardened PHP modules (`patched/`):** Upstream DVWA (`C:\laragon\www\dvwa`) remains unmodified as the audit baseline. Remediated examples run separately against the isolated `dvwa_patched` schema using the non-root `dvwa_patched_app` account.

> [!WARNING]
> **Transparent limitations:** Active exploit probes that were blocked by automated browser/model safety controls are documented as **Inconclusive**. No safety filter was bypassed and no result was fabricated.

---

<a id="objectives"></a>
## 📌 2. Project Objectives

1. Provision DVWA strictly on `127.0.0.1` with scoped database privileges, excluding the `root` application account and unnecessary global `FILE` privileges.
2. Perform a line-by-line source audit of DVWA's **SQL Injection (`sqli`)**, **Reflected XSS (`xss_r`)**, and **Stored XSS (`xss_s`)** modules across `low`, `medium`, `high`, and `impossible` security levels.
3. Verify findings locally under controlled, non-destructive safety boundaries without modifying upstream DVWA or testing external systems.
4. Build standalone PHP 8.3 defensive examples using PDO prepared statements, strict server-side validation, context-aware output encoding, CSPRNG-backed CSRF protection, least-privilege database grants, and defense-in-depth HTTP headers.
5. Verify the patched implementation with automated HTTP/DOM/PDO tests, database privilege checks, and browser observations.
6. Automate repeatable linting, database provisioning, regression testing, and least-privilege verification through GitHub Actions.
7. Preserve reproducible evidence, technical reports, test limitations, and repository documentation.

---

<a id="architecture"></a>
## 🧱 3. Scope & Local Lab Architecture

```mermaid
flowchart LR
    subgraph WS["💻 LOCAL WORKSTATION · 127.0.0.1 ONLY"]
        A["🎯 <b>A · Unmodified audit target</b><br/>Apache · 127.0.0.1:80<br/>/dvwa/ · upstream commit 502ac15"]
        B["🛡️ <b>B · Patched application</b><br/>PHP 8.3.37 · 127.0.0.1:8088<br/>sqli · xss_reflected · xss_stored"]
        DB[("🗄️ <b>Isolated MySQL 8.4.3</b><br/>127.0.0.1:3306")]
    end
    A -- "schema: dvwa<br/>scoped user dvwa@127.0.0.1" --> DB
    B -- "schema: dvwa_patched<br/>user dvwa_patched_app" --> DB

    classDef audit fill:#fde8e8,stroke:#c81e1e,stroke-width:2px,color:#111
    classDef patched fill:#def7ec,stroke:#057a55,stroke-width:2px,color:#111
    classDef database fill:#e1effe,stroke:#1c64f2,stroke-width:2px,color:#111
    class A audit
    class B patched
    class DB database
```

| | 🎯 **A · Audit target** | 🛡️ **B · Patched application** |
|---|---|---|
| **URL** | `http://127.0.0.1/dvwa/` | `http://127.0.0.1:8088/` |
| **Location** | `C:\laragon\www\dvwa\` (upstream commit `502ac15`) | `D:\week-8-owasp-vulnerability-audit\patched\` |
| **Files** | Unmodified upstream DVWA | `sqli_patched.php`, `xss_reflected_patched.php`, `xss_stored_patched.php` |
| **Database** | `dvwa` schema via scoped user `dvwa`@`127.0.0.1` | `dvwa_patched` schema via `dvwa_patched_app` |
| **Privileges** | Scoped privileges (no `root`, no unnecessary global `FILE`) | `SELECT` on `users`; `SELECT` and `INSERT` on `guestbook` only |

- 🧱 **Strict separation:** Original DVWA files at `C:\laragon\www\dvwa` remain unmodified. The patched implementation uses its own `dvwa_patched` schema.
- 👤 **Application account:** The patched PHP application connects as `dvwa_patched_app`, not `root`. Its grants are restricted to the operations needed by the application.
- 🔒 **Local-only boundary:** The local application endpoints and database listener are bound to loopback addresses for the documented lab workflow.
- ☁️ **CI separation:** Phase 8 uses a temporary GitHub-hosted runner environment and an ephemeral MySQL 8.4 container. It does not connect to the developer's local database.

---

<a id="stack"></a>
## 🧰 4. Technology Stack

| Component | Version / Details |
|---|---|
| 🎯 **Audit sandbox** | DVWA official repository, commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0` |
| 💻 **Operating system** | Windows 11 for the local lab |
| 🌐 **Web server** | Apache `2.4.71` through Laragon |
| 🐘 **PHP runtime** | PHP `8.3.37`; `PDO`, `pdo_mysql`, `curl`, `dom`, and `mbstring` extensions used in the local workflow |
| 🗄️ **Database** | MySQL Community Server `8.4.3`, `utf8mb4`, InnoDB, loopback binding |
| 🔐 **Secure database access** | Native PDO prepared statements with `ATTR_EMULATE_PREPARES => false` |
| 🧼 **Input and output controls** | Server-side validation and `htmlspecialchars(..., ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')` |
| 🍪 **Session and CSRF controls** | `random_bytes(32)`, `hash_equals()`, session cookie flags, and POST token validation |
| 🛡️ **HTTP hardening** | Content Security Policy, `X-Content-Type-Options`, `X-Frame-Options`, and related response headers |
| 🧪 **Local testing** | Custom PHP HTTP/DOM/PDO regression runner and browser verification |
| ⚙️ **CI/CD** | GitHub Actions, PHP 8.3, ephemeral MySQL 8.4 container, workflow summary, and artifact upload |

---

<a id="coverage"></a>
## 🔍 5. OWASP Vulnerability Coverage & Preliminary Severity Assessment

### 5.1 Preliminary Vulnerability Severity Matrix

> [!NOTE]
> **Severity disclaimer:** These are preliminary qualitative assessments based on static source review and the observed deployment context. They are **not formally validated CVSS scores**. Actual severity in a production deployment depends on exploitability, authentication boundaries, privilege context, exposure, and compensating controls.

| Vulnerability | CWE | Preliminary severity | Rationale and deployment context |
|---|---|---|---|
| **SQL Injection** | `CWE-89` | 🔴 **High** | Direct SQL query manipulation can expose or alter database data. The local DVWA lab is constrained by loopback binding and scoped database privileges. |
| **Reflected Cross-Site Scripting** | `CWE-79` | 🟠 **Context-dependent** | Impact depends on victim interaction, authentication scope, cookie posture, and browser security controls. |
| **Stored Cross-Site Scripting** | `CWE-79` | 🟠 **Context-dependent** | Persistent content can affect visitors viewing the guestbook. Impact depends on user privileges, session handling, and output encoding. |
| **Verbose SQL and exception errors** | `CWE-209` | 🟠 **Context-dependent** | SQL fragments, PHP paths, and exception details can disclose implementation information when errors are exposed. |
| **CSRF and session-cookie weaknesses** | `CWE-352` / `CWE-1004` | 🟠 **Context-dependent** | State-changing actions without CSRF protection and cookies lacking appropriate flags can expose authenticated user actions or sessions. |

### 5.2 Static Source Audit Findings (Phase 3) vs. Dynamic Status (Phase 4)

**Legend:** &nbsp; 🔴 weakness found in source &nbsp;·&nbsp; ✅ confirmed locally &nbsp;·&nbsp; 🟡 inconclusive

<details>
<summary><b>💉 SQL Injection (<code>sqli</code>)</b> — <code>CWE-89</code>, <code>CWE-209</code> &nbsp;·&nbsp; ✅ <code>low</code> confirmed &nbsp;·&nbsp; 🟡 active probes for <code>medium</code>/<code>high</code>/<code>impossible</code> inconclusive</summary>

<br>

**Phase 3 — static source findings**

- 🔴 **`low.php:10`** interpolates `$_REQUEST['id']` inside a quoted SQL string.
- 🔴 **`medium.php:7,11`** uses `mysqli_real_escape_string()` with an unquoted numeric value (`= $id`) and a selectable input.
- 🔴 **`high.php:5,10`** trusts an unvalidated `$_SESSION['id']` populated by `session-input.php`.
- 🟢 **`impossible.php`** uses PDO `prepare()` and `is_numeric()`.
- 🔴 PHP 8.3 strict MySQLi reporting can expose `mysqli_sql_exception` details on syntax errors.

**Phase 4 — dynamic verification status**

- ✅ **`low` confirmed:** the recorded local test showed `1' OR '1'='1` returning five rows, `UNION SELECT` returning the MySQL version, and a quote causing an exception at `low.php:11`.
- ✅ Benign `medium`/`high` baselines and `impossible` checks were confirmed.
- 🟡 Active exploit probes for `medium`/`high`/`impossible` are **Inconclusive** because of browser/model safety controls.

</details>

<details>
<summary><b>🪞 Reflected XSS (<code>xss_r</code>)</b> — <code>CWE-79</code>, <code>CWE-693</code>, <code>CWE-598</code> &nbsp;·&nbsp; ✅ baselines confirmed &nbsp;·&nbsp; 🟡 active exploit tests inconclusive</summary>

<br>

**Phase 3 — static source findings**

- 🔴 **`low.php:8`** echoes raw `$_GET['name']`.
- 🔴 **`medium.php:8`** uses case-sensitive `str_replace('<script>')`.
- 🔴 **`high.php:8`** uses a script-only `preg_replace`.
- 🟠 **`impossible.php:9`** uses `htmlspecialchars()` but lacks an array-input guard and places a CSRF token in a GET URL.

**Phase 4 — dynamic verification status**

- ✅ Benign baselines were confirmed (`name=Alice` at `low`, and an encoded `Alice & Bob` value at `impossible`).
- 🟡 Active script/event-handler exploit tests are **Inconclusive** because of safety controls.

</details>

<details>
<summary><b>📝 Stored XSS (<code>xss_s</code>)</b> — <code>CWE-79</code>, <code>CWE-602</code>, <code>CWE-352</code> &nbsp;·&nbsp; ✅ read-only check confirmed &nbsp;·&nbsp; 🟡 active tests inconclusive</summary>

<br>

**Phase 3 — static source findings**

- 🔴 **`dvwaGuestbook()`** (`dvwaPage.inc.php:621–625`) renders stored rows without output encoding at `low`, `medium`, and `high`.
- 🔴 `low.php` uses SQL escaping only.
- 🔴 `medium.php` and `high.php` sanitize the message but leave the name field protected only by denylists and client-side length restrictions.
- 🟠 `impossible.php` prevents XSS but has the noted double-encoding and CSRF limitations.

**Phase 4 — dynamic verification status**

- ✅ Read-only verification confirmed the original seeded guestbook entry.
- 🟡 Active synthetic Stored XSS tests are **Inconclusive** because safety controls blocked the inputs; no synthetic rows were added to `dvwa.guestbook`.

</details>

---

<a id="remediation"></a>
## 🔧 6. Before-and-After Defensive Remediation Examples

> [!NOTE]
> **Code note:** These examples are illustrative summaries aligned with the audited root causes and the implementation in [`patched/`](patched/). They are not a substitute for reviewing the complete source files.

### 6.1 💉 SQL Injection (`CWE-89`)

**❌ Illustrative vulnerable pattern** — string interpolation into SQL, analogous to DVWA `sqli/source/low.php`:

```diff
- $id = $_GET['id'];
- $query = "SELECT * FROM users WHERE user_id = '$id'";
- $result = mysqli_query($conn, $query);
```

**✅ Defensive pattern implemented** — strict input validation and a native PDO prepared statement:

```diff
+ $check = validate_positive_int($_GET['id'] ?? null);
+
+ if (!$check['ok']) {
+     http_response_code(400);
+     // Render a generic validation message without querying the database.
+ }
+
+ // $pdo uses PDO::ATTR_EMULATE_PREPARES => false.
+ $stmt = $pdo->prepare(
+     'SELECT user_id, first_name, last_name FROM users WHERE user_id = :id LIMIT 1'
+ );
+ $stmt->bindValue(':id', (int) $check['value'], PDO::PARAM_INT);
+ $stmt->execute();
```

### 6.2 🪞 Cross-Site Scripting (`CWE-79`)

**❌ Illustrative vulnerable pattern** — raw reflection into an HTML response:

```diff
- echo $_GET['name'];
```

**✅ Defensive pattern implemented** — validate the value and encode it at the HTML output sink:

```diff
+ $check = validate_text_input(
+     $_GET['name'] ?? null,
+     'Name',
+     1,
+     100,
+     false
+ );
+
+ function encode_html(string $value): string
+ {
+     return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
+ }
+
+ echo '<pre class="result-box">Hello ' . encode_html($check['value']) . '</pre>';
```

### 6.3 📝 Stored XSS and Supporting Controls

The patched guestbook implementation in [`patched/xss_stored_patched.php`](patched/xss_stored_patched.php) applies the following controls:

- 🧼 **Canonical storage and render-time encoding:** Validates the name (`1–100` characters) and message (`1–300` characters), stores validated text through PDO, and applies HTML encoding at render time.
- 🎫 **CSRF protection:** Uses CSPRNG-generated tokens and `hash_equals()` to validate state-changing POST requests.
- 🍪 **Session-cookie hardening:** Uses `HttpOnly`, `SameSite=Lax`, and strict session mode. The `Secure` cookie attribute is enabled for HTTPS deployments; the local HTTP test environment does not activate it.
- 🛡️ **HTTP response hardening:** Disables display of internal PHP errors and applies a Content Security Policy and other security headers.

---

<a id="phase-6"></a>
## 🧪 7. Phase 6 — Local Verification Methodology & Results

Phase 6 tested the patched implementation at `http://127.0.0.1:8088`, backed by MySQL 8.4.3 and the isolated `dvwa_patched` schema. These are **local Phase 6 results** and are reported separately from the later Phase 8 GitHub Actions run.

| Verification suite | Scope | ✅ Passed | ❌ Failed | 🟡 Skipped / inconclusive | Evidence |
|---|---|---:|---:|---:|---|
| **PHP 8.3.37 syntax checks (`php -l`)** | Patched application and test PHP files; local report records 12 files checked | 12 | 0 | 0 | [Final Security Audit Report](docs/FINAL_SECURITY_AUDIT_REPORT.md) |
| **Local DB least-privilege isolation** | Cross-schema access and `UPDATE`, `DELETE`, `DROP`, and `LOAD_FILE()` restrictions | 6 | 0 | 0 | [Phase 6 Security Verification Report](docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md) |
| **Automated HTTP/DOM/PDO regression suite** | Security headers/CSP, SQLi and exception masking, reflected XSS, stored XSS, and CSRF | 39 | 0 | 0 | [`regression_report.txt`](tests/results/regression_report.txt), [`http_headers.txt`](tests/results/http_headers.txt) |
| **Interactive browser verification** | Valid and invalid SQLi inputs, encoded reflected text, guestbook reload, and console inspection | 4 | 0 | 1 (`BRW-05`) | [Screenshot & Evidence Index](screenshots/SCREENSHOT_INDEX.md) |

> [!IMPORTANT]
> **Browser verification boundary:** Four browser checks passed with zero console errors. `BRW-05`, which involved browser-DOM mutation of the hidden `csrf_token` field, remains **Inconclusive** because automated browser/model safety controls blocked the interaction. The corresponding HTTP-level CSRF rejection was verified by regression checks `SXSS-02` and `SXSS-03`. This does not change the reported browser result into a 5/5 pass.

---

<a id="phase-8"></a>
## ⚙️ 8. Phase 8 — GitHub Actions CI/CD & Live Verification

Phase 8 adds a repeatable CI pipeline to validate the patched application in a clean GitHub-hosted runner environment.

### 8.1 Pipeline capabilities

- 🚦 **Automated triggers:** Runs on configured pushes, pull requests targeting `main`, and manual workflow dispatch.
- 🧹 **PHP linting:** Checks PHP source files in the repository while excluding the ignored local credential file.
- 🗄️ **Isolated MySQL 8.4:** Starts a temporary MySQL container bound to the runner's loopback interface and provisions the patched schema for CI.
- 🔑 **Ephemeral credentials:** Generates runtime database passwords for each run and masks them in workflow logs; no static database password is stored in the workflow.
- 🚀 **Application startup:** Starts the patched PHP application on `127.0.0.1:8088` and waits for it to become available.
- 🧪 **Regression execution:** Runs `tests/run_regression_suite.php` and evaluates the actual report and process outcome before marking the suite as passed.
- 🔐 **Database privilege verification:** Runs the CI-only checker for application identity, required reads/inserts, denied modifications, and grant accuracy.
- 📝 **Summary and artifacts:** Writes a GitHub Actions step summary and uploads the generated test results and diagnostics as a workflow artifact.
- 🧽 **Cleanup:** Stops the temporary PHP server and removes the temporary MySQL container, including on failure paths.
- 🪪 **Minimal permissions:** The workflow uses read-only repository contents permission and disables persisted checkout credentials.
- 📌 **Pinned actions:** Third-party actions are referenced by immutable commit SHAs in the workflow.

### 8.2 Recorded live run

<details>
  <summary><strong>✅ Successful GitHub Actions run — 28 November 2026</strong></summary>

  <br>

  | Field | Recorded result |
  |---|---|
  | Workflow | Security CI Verification |
  | Branch | `main` |
  | Commit | [`9df2153`](https://github.com/injmam089/week-8-owasp-vulnerability-audit/commit/9df2153df7391e829187a68c5c7f915cafd8d6ad) |
  | Run ID | `46148371336` |
  | Overall status | ✅ **Success** |
  | Duration | 33 seconds |
  | Uploaded artifacts | 1 |
  | Regression suite | ✅ **39/39 passed, 0 failed, 0 skipped** |
  | CI database privilege checks | ✅ **9/9 passed, 0 failed** |

  **Regression test categories recorded by the run:**

  | Category | Result |
  |---|---:|
  | Security Headers & CSP | 5/5 |
  | SQL Injection | 16/16 |
  | Error Handling | 1/1 |
  | Reflected XSS | 11/11 |
  | CSRF & Session | 1/1 |
  | CSRF | 2/2 |
  | Input Validation | 1/1 |
  | Stored XSS | 2/2 |
  | **Total** | **39/39** |

  **CI database privilege checks (9/9):**

  - ✅ The application connected as `dvwa_patched_app`, not as `root`.
  - ✅ Required `SELECT` privileges on the `users` and `guestbook` tables were usable.
  - ✅ Required `INSERT` privilege on `guestbook` was usable.
  - ✅ `UPDATE`, `DELETE`, and `DROP` operations were denied for the application account.
  - ✅ `SHOW GRANTS` matched the intended restricted permissions.
  - ✅ The `LOAD_FILE()` check returned no file content; the grants inspection independently confirmed the absence of the global `FILE` privilege.

  **Important:** The uploaded artifact is supporting evidence, not itself proof of success. The success status and the test outcomes above are taken from the recorded workflow summary.
</details>

<div align="center">

[![Run](https://img.shields.io/badge/View-Successful%20Actions%20Run-2ea44f?style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/injmam089/week-8-owasp-vulnerability-audit/actions/runs/46148371336)
[![Workflow](https://img.shields.io/badge/View-CI%20Workflow%20File-0969da?style=for-the-badge&logo=github&logoColor=white)](.github/workflows/ci.yml)
[![Plan](https://img.shields.io/badge/View-Phase%208%20Plan-8957e5?style=for-the-badge&logo=readthedocs&logoColor=white)](PHASE_8_CI_IMPLEMENTATION_PLAN.md)

</div>

> [!IMPORTANT]
> **Result separation:** Phase 6's local DB checks were `6/6`; Phase 8's separate CI database privilege checks were `9/9`. These counts describe different verification runs and must not be combined.

---

<a id="evidence"></a>
## 📸 9. Evidence & Screenshots

The repository contains 11 genuine PNG screenshots across the lab setup, controlled verification, and patched verification folders. The six key screenshots below are shown in a grid; click any image to open it at full size. The complete catalog, including evidence descriptions and the raw verification logs, is available in the [Screenshot & Evidence Index](screenshots/SCREENSHOT_INDEX.md).

<table>
  <tr>
    <td align="center" width="50%">
      <a href="screenshots/01-lab-setup/02-dvwa-db-initialized.png"><img src="screenshots/01-lab-setup/02-dvwa-db-initialized.png" alt="DVWA database initialization in the local lab" width="440" /></a>
      <br /><b>🧱 9.1 Lab Database Initialization</b>
      <br /><sub>Local DVWA database initialization evidence from the isolated lab setup.</sub>
    </td>
    <td align="center" width="50%">
      <a href="screenshots/01-lab-setup/04-dvwa-security-levels.png"><img src="screenshots/01-lab-setup/04-dvwa-security-levels.png" alt="DVWA security levels in the local lab" width="440" /></a>
      <br /><b>🎚️ 9.2 DVWA Security Levels</b>
      <br /><sub>The security-level interface used during the source audit and controlled verification.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="screenshots/02-controlled-verification/01-sqli-low.png"><img src="screenshots/02-controlled-verification/01-sqli-low.png" alt="Controlled local SQL Injection verification at DVWA low security level" width="440" /></a>
      <br /><b>🔴 9.3 Controlled SQL Injection Verification</b>
      <br /><sub>Recorded low-security DVWA SQL Injection check in the controlled local lab.</sub>
    </td>
    <td align="center" width="50%">
      <a href="screenshots/05-verification/02-sqli-patched-rejected.png"><img src="screenshots/05-verification/02-sqli-patched-rejected.png" alt="Patched SQL Injection endpoint rejecting invalid input" width="440" /></a>
      <br /><b>🟢 9.4 SQL Injection Defensive Rejection</b>
      <br /><sub>Patched endpoint rejects a non-numeric user ID through server-side validation instead of executing a database lookup.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <a href="screenshots/05-verification/03-xss-reflected-patched.png"><img src="screenshots/05-verification/03-xss-reflected-patched.png" alt="Patched reflected XSS endpoint rendering input as inert text" width="440" /></a>
      <br /><b>🟢 9.5 Reflected XSS Defensive Verification</b>
      <br /><sub>User-supplied markup rendered as encoded, inert text by the patched reflected-XSS endpoint.</sub>
    </td>
    <td align="center" width="50%">
      <a href="screenshots/05-verification/04-xss-stored-patched.png"><img src="screenshots/05-verification/04-xss-stored-patched.png" alt="Patched stored XSS guestbook rendering content as inert text" width="440" /></a>
      <br /><b>🟢 9.6 Stored XSS Defensive Verification</b>
      <br /><sub>Patched guestbook renders the stored sample text as literal text after reload, rather than interpreting the markup as HTML.</sub>
    </td>
  </tr>
</table>

> [!NOTE]
> The 🔴 SQL Injection capture (9.3) is lab evidence from the controlled local environment, not an instruction to test external systems.

### Additional evidence

- 📚 [Complete Screenshot & Evidence Index](screenshots/SCREENSHOT_INDEX.md) — all 11 PNG captures and the associated verification logs/reports.
- ✅ [Successful Phase 8 GitHub Actions run](https://github.com/injmam089/week-8-owasp-vulnerability-audit/actions/runs/46148371336) — live CI summary and uploaded artifact.

---

<a id="docs"></a>
## 📚 10. Documentation Index

**🧭 Core capstone**

| Document | Focus | Link |
|---|---|---|
| **Master Plan** | Original core capstone plan and project phases | [WEEK8_MASTER_PLAN.md](WEEK8_MASTER_PLAN.md) |
| **Phase 2 Implementation** | Local DVWA lab provisioning | [PHASE_2_IMPLEMENTATION_REPORT.md](PHASE_2_IMPLEMENTATION_REPORT.md) |
| **Phase 3 Source Code Audit** | Root-cause analysis across `sqli`, `xss_r`, and `xss_s` | [Source Code Audit Report](docs/PHASE_3_SOURCE_CODE_AUDIT_REPORT.md) |
| **Phase 4 Controlled Verification** | Local dynamic checks and documented inconclusive boundaries | [Controlled Verification Report](docs/PHASE_4_CONTROLLED_VERIFICATION_REPORT.md) |
| **Phase 5 Remediation** | Defensive controls implemented in the standalone PHP modules | [Remediation Report](docs/PHASE_5_REMEDIATION_REPORT.md) |
| **Phase 6 Security Verification** | Local regression, DB isolation, and browser results | [Security Verification Report](docs/PHASE_6_SECURITY_VERIFICATION_REPORT.md) |

**📋 Final deliverables & reference**

| Document | Focus | Link |
|---|---|---|
| **Final Security Audit** | Consolidated findings, limitations, and audit scope | [Final Security Audit Report](docs/FINAL_SECURITY_AUDIT_REPORT.md) |
| **Vulnerability Remediation Matrix** | CWE, source location, remediation, and test traceability | [Remediation Matrix](docs/VULNERABILITY_REMEDIATION_MATRIX.md) |
| **Secure Coding Guidelines** | PHP 8.3 and MySQL 8.4 defensive implementation guidance | [Secure Coding Guidelines](docs/SECURE_CODING_GUIDELINES.md) |
| **Screenshot & Evidence Index** | Catalog of screenshots and verification logs | [SCREENSHOT_INDEX.md](screenshots/SCREENSHOT_INDEX.md) |
| **Security Policy** | Local-only sandbox and responsible-use boundaries | [SECURITY.md](SECURITY.md) |

**⚙️ Phase 8 — CI/CD**

| Document | Focus | Link |
|---|---|---|
| **Phase 8 Inspection** | Read-only inspection before CI implementation | [Phase 8.1 Inspection Report](PHASE_8_1_READ_ONLY_INSPECTION_REPORT.md) |
| **Phase 8 CI Plan** | CI workflow implementation plan | [CI Implementation Plan](PHASE_8_CI_IMPLEMENTATION_PLAN.md) |
| **Phase 8 CI Implementation** | Workflow design, security controls, and implementation notes | [Phase 8.2 Implementation Report](PHASE_8_2_IMPLEMENTATION_REPORT.md) |
| **Phase 8 Independent Review** | Independent review of the CI deliverables | [Phase 8.2.1 Review Report](PHASE_8_2_1_INDEPENDENT_REVIEW_REPORT.md) |
| **Phase 8 Remediation** | Follow-up remediation after independent review | [Phase 8.2.2 Remediation Report](PHASE_8_2_2_REMEDIATION_REPORT.md) |
| **Phase 8 Final Review** | Final pre-push review record | [Phase 8.2.3 Final Review](PHASE_8_2_3_FINAL_PRE_PUSH_REVIEW.md) |

---

<a id="structure"></a>
## 🗂️ 11. Repository Structure

<details>
<summary><b>Click to expand the repository tree</b></summary>

```text
week-8-owasp-vulnerability-audit/
├── .github/
│   └── workflows/
│       └── ci.yml                         # GitHub Actions security regression pipeline
├── docs/
│   ├── PHASE_3_SOURCE_CODE_AUDIT_REPORT.md
│   ├── PHASE_4_CONTROLLED_VERIFICATION_REPORT.md
│   ├── PHASE_5_REMEDIATION_REPORT.md
│   ├── PHASE_6_SECURITY_VERIFICATION_REPORT.md
│   ├── FINAL_SECURITY_AUDIT_REPORT.md
│   ├── SECURE_CODING_GUIDELINES.md
│   └── VULNERABILITY_REMEDIATION_MATRIX.md
├── lab-setup/
│   ├── LARAGON_DVWA_PROVISIONING.md
│   ├── schema-patched.sql
│   └── db-least-privilege.sql
├── patched/
│   ├── index.php
│   ├── sqli_patched.php
│   ├── xss_reflected_patched.php
│   ├── xss_stored_patched.php
│   ├── assets/style.css
│   ├── config/
│   │   ├── database.example.php
│   │   ├── db_connect.php
│   │   └── security_headers.php
│   └── lib/
│       ├── csrf.php
│       ├── encoding.php
│       └── validation.php
├── screenshots/
│   ├── SCREENSHOT_INDEX.md
│   ├── 01-lab-setup/                       # Phase 2 lab captures
│   ├── 02-controlled-verification/         # Phase 4 controlled captures
│   └── 05-verification/                    # Phase 6 patched evidence and logs
├── tests/
│   ├── ci/
│   │   ├── provision_ci_db.php
│   │   ├── render_step_summary.php
│   │   ├── test_ci_helpers.php
│   │   ├── verify_db_privileges.php
│   │   └── wait_for_mysql.php
│   ├── results/
│   │   ├── http_headers.txt
│   │   ├── regression_report.json
│   │   └── regression_report.txt
│   └── run_regression_suite.php
├── vulnerable-audit/
│   ├── sqli/SQLI_SOURCE_AUDIT.md
│   ├── reflected-xss/REFLECTED_XSS_SOURCE_AUDIT.md
│   └── stored-xss/STORED_XSS_SOURCE_AUDIT.md
├── .gitattributes
├── .gitignore
├── FINAL_DOCUMENTATION_POLISH_REPORT.md
├── FINAL_IMPLEMENTATION_REPORT.md
├── FINAL_PRE_COMMIT_REVIEW_REPORT.md
├── FINAL_STAGING_REVIEW_REPORT.md
├── PHASE_2_IMPLEMENTATION_REPORT.md
├── PHASE_2_INSPECTION_REPORT.md
├── PHASE_3_IMPLEMENTATION_REPORT.md
├── PHASE_4_IMPLEMENTATION_REPORT.md
├── PHASE_5_IMPLEMENTATION_REPORT.md
├── PHASE_6_IMPLEMENTATION_REPORT.md
├── PHASE_7_IMPLEMENTATION_REPORT.md
├── PHASE_8_1_READ_ONLY_INSPECTION_REPORT.md
├── PHASE_8_CI_IMPLEMENTATION_PLAN.md
├── PHASE_8_2_IMPLEMENTATION_REPORT.md
├── PHASE_8_2_1_INDEPENDENT_REVIEW_REPORT.md
├── PHASE_8_2_2_REMEDIATION_REPORT.md
├── PHASE_8_2_3_FINAL_PRE_PUSH_REVIEW.md
├── README.md
├── SECURITY.md
└── WEEK8_MASTER_PLAN.md
```

</details>

> [!CAUTION]
> The tree is a documentation overview of the committed repository structure. Local credential files such as `patched/config/database.php` are intentionally excluded by `.gitignore` and must not be committed.

---

<a id="setup"></a>
## 💻 12. Reproducibility Checklist & Local Setup

> [!IMPORTANT]
> **Privilege separation:** Schema creation, database-account creation, and post-test row cleanup require a database administrator session on the local MySQL instance. The PHP web application itself must run as the least-privilege `dvwa_patched_app` account. That account has `SELECT` on `users` and `SELECT, INSERT` on `guestbook`; it does not have `UPDATE`, `DELETE`, or `DROP` privileges.

1. **Check PHP, MySQL, and required extensions.**

   ```powershell
   php -v
   php -m
   mysql --version
   ```

   The recorded local environment used PHP `8.3.37`, MySQL `8.4.3`, and the required PDO/MySQL and test-related extensions.

2. **Provision the isolated `dvwa_patched` schema** using a local database administrator account:

   ```powershell
   Get-Content -Raw lab-setup\schema-patched.sql | mysql -h 127.0.0.1 -P 3306 -u root
   ```

3. **Create the least-privilege application account.**

   - Make a local copy of `lab-setup\db-least-privilege.sql`.
   - Replace `CHANGE_ME_LOCAL_ONLY` with a unique strong local password in that local copy.
   - Run the edited SQL as the local database administrator against `127.0.0.1:3306`.
   - Do not commit the edited file or the local password.

4. **Configure local credentials safely.** Use environment variables:

   ```powershell
   $env:PATCHED_DB_HOST = "127.0.0.1"
   $env:PATCHED_DB_PORT = "3306"
   $env:PATCHED_DB_NAME = "dvwa_patched"
   $env:PATCHED_DB_USER = "dvwa_patched_app"
   $env:PATCHED_DB_PASS = "<your-local-password>"
   ```

   Alternatively, copy `patched\config\database.example.php` to `patched\config\database.php` and populate it locally. The actual credential file is excluded by `.gitignore`; never commit secrets or paste them into reports.

5. **Start the patched PHP application on loopback only.**

   ```powershell
   php -S 127.0.0.1:8088 -t patched
   ```

6. **Run the automated local regression suite** from another terminal in the project root:

   ```powershell
   php tests\run_regression_suite.php
   ```

7. **Review the generated reports and headers.**

   - `tests\results\regression_report.txt`
   - `tests\results\regression_report.json`
   - `tests\results\http_headers.txt`
   - `docs\PHASE_6_SECURITY_VERIFICATION_REPORT.md`

8. **Clean synthetic test records** using a database administrator session. The application account intentionally does not have `DELETE` permission:

   ```sql
   DELETE FROM dvwa_patched.guestbook WHERE comment_id > 1;
   ALTER TABLE dvwa_patched.guestbook AUTO_INCREMENT = 2;
   ```

9. **Stop local services** when verification is complete. Stop the PHP development server, and stop Apache/MySQL if they are no longer needed for the local lab.

### 🧪 Run the CI helper tests locally

The Phase 8 helper tests can be run with PHP from the project root:

```powershell
php tests\ci\test_ci_helpers.php
```

The complete GitHub Actions workflow is defined in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Its MySQL container and credentials are created for the CI run; the workflow is not a script for connecting to the developer's local database.

---

<a id="limitations"></a>
## 🚧 13. Limitations & Responsible-Use Statement

- 🎓 **Educational sandbox only:** Analysis and verification target the local DVWA instance and the separate local `patched/` implementation. Do not scan, probe, or exploit public websites or systems without explicit authorization. See [`SECURITY.md`](SECURITY.md).
- 🔬 **Phase 4 dynamic coverage:** The documented SQL Injection low-level behavior and benign baselines were observed locally. Active XSS and selected `medium`/`high` SQL Injection exploit attempts were blocked by automated browser/model safety controls and are recorded as **Inconclusive**.
- 🌐 **Browser check boundary:** Phase 6 browser checks include four passes and one inconclusive case (`BRW-05`). The HTTP-level CSRF rejection tests passed, but the blocked browser-DOM mutation must not be described as a browser pass.
- 🧪 **Test scope:** The 39-case regression suite demonstrates the behavior of the tested requests and assertions in the documented local environment. It is not formal certification or proof that the whole application is free from defects.
- 🍪 **Local HTTP cookie behavior:** The local `127.0.0.1:8088` workflow uses HTTP, so the `Secure` cookie attribute is not activated there. HTTPS deployments enable the secure-cookie behavior in `patched_start_secure_session()`.
- 🧩 **Runtime-specific behavior:** The documented lab uses PHP `8.3.37` and MySQL `8.4.3`. PHP 8.3's strict MySQLi reporting can surface `mysqli_sql_exception` errors in the unmodified DVWA. MySQL 8.4 disables `mysql_native_password`; the recorded PHP 8.3 `mysqlnd` environment connects using `caching_sha2_password`.
- ☁️ **CI scope:** The successful GitHub Actions run verifies the workflow's configured PHP lint, regression suite, and database privilege checks on that run. It does not establish that every operating system, PHP version, database configuration, or production deployment behaves identically.
- 🗝️ **Database `LOAD_FILE()` check:** A `NULL`/false result alone is not proof of a missing `FILE` grant because MySQL configuration can also affect file access. The CI privilege report separately inspects `SHOW GRANTS` to confirm that the application account does not have the global `FILE` privilege.

---

<a id="references"></a>
## 🔗 14. References

- 📘 [OWASP Top 10:2021 — A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)
- 📘 [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
- 📘 [OWASP Cross-Site Scripting Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- 📘 [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- 📗 [CWE-89: Improper Neutralization of Special Elements Used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html)
- 📗 [CWE-79: Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html)
- 🧪 [Damn Vulnerable Web Application (DVWA) Official Repository](https://github.com/digininja/DVWA)

---

<a id="author"></a>
## 👤 15. Author

**Injmam Ansari**  
BCA Student | Cybersecurity & Software Development

[![GitHub](https://img.shields.io/badge/GitHub-injmam089-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/injmam089)
[![Repository](https://img.shields.io/badge/Repository-Week%208%20OWASP%20Audit-0969da?style=for-the-badge&logo=github&logoColor=white)](https://github.com/injmam089/week-8-owasp-vulnerability-audit)
[![CI](https://img.shields.io/badge/CI%20Verification-Successful%20Run-2ea44f?style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/injmam089/week-8-owasp-vulnerability-audit/actions/runs/46148371336)

---

<div align="center">

**Built with PHP, MySQL & GitHub Actions | Focused on Defensive Application Security**

<sub>For educational and authorized defensive security purposes only.</sub>

</div>
