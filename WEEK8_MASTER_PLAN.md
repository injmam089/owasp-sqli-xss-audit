# Week 8 Capstone Master Plan — OWASP Top 10 Vulnerability Audit & Defensive Code Remediation

**Program:** GetIntern 8-Week Cybersecurity Internship (Week 8 Capstone)  
**Target Workspace:** `d:\week-8-owasp-vulnerability-audit`  
**Phase Status:** Phase 1 — Environment Inspection & Master Planning  
**Scope:** Strictly Local Isolated Sandbox (`127.0.0.1` Loopback Only)  

---

## 1. Project Overview

This capstone delivers an end-to-end Application Security (AppSec) audit and defensive software remediation project centered on **OWASP Top 10 (2021) — A03:2021 Injection** (including SQL Injection and Cross-Site Scripting). Using **Damn Vulnerable Web Application (DVWA)** as a controlled, local-only audit target, the project traces the complete secure software engineering lifecycle:

1. **Provision** a strictly isolated local DVWA environment (`127.0.0.1` only).
2. **Audit** actual vulnerable PHP/SQL/HTML source code to pinpoint exact root causes and CWE classifications.
3. **Demonstrate** controlled, non-destructive proof-of-concept (PoC) exploitation strictly within the local sandbox across:
   - **SQL Injection (SQLi)** (`CWE-89`)
   - **Reflected Cross-Site Scripting (XSS)** (`CWE-79`)
   - **Stored Cross-Site Scripting (XSS)** (`CWE-79`)
4. **Remediate** each vulnerability inside a **separate patched implementation** using PDO Prepared Statements, strict input validation, context-aware output encoding, and defense-in-depth HTTP/session controls.
5. **Verify** both positive functionality and negative security assertions via an automated Python regression harness and manual browser validation.
6. **Document** everything with side-by-side vulnerable-vs-patched code diffs, genuine unedited screenshots, a structured audit report, and a portfolio-ready `README.md`.

---

## 2. Objectives

- **Environment Isolation:** Deploy and operate DVWA strictly on localhost (`127.0.0.1`) with zero external network exposure and zero testing against public or unauthorized systems.
- **Root-Cause Code Analysis:** Identify the exact vulnerable files, lines, and control-flow defects in DVWA (`low`, `medium`, and `high` security levels) and compare them against secure patterns (`impossible` level and hardened PDO/XSS implementations).
- **Separated Remediation:** Maintain strict separation between the intentionally vulnerable DVWA baseline and the patched defensive code modules so vulnerable handlers are never left active in the remediated application.
- **Defense-in-Depth Implementation:**
  - Replace dynamic SQL string concatenation with **PDO Prepared Statements** (`ATTR_EMULATE_PREPARES => false`, `ERRMODE_EXCEPTION`) and reference **MySQLi** parameterized patterns.
  - Enforce **strict allow-list / type-bound input validation** prior to data processing.
  - Apply **context-aware output encoding** (`htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` for HTML body/attribute contexts, plus documented JS/URL context rules).
  - Add supporting controls: least-privilege DB credentials, generic error handling (no stack/SQL leakage), anti-CSRF tokens on state-changing forms, `HttpOnly`/`SameSite` cookies, and `Content-Security-Policy` headers.
- **Evidence-Based Verification:** Prove remediation effectiveness through repeatable positive and negative test cases, capturing authentic screenshots and unaltered command/test outputs.
- **Professional Reporting:** Produce clear, reproducible documentation suitable for security engineering review and GitHub portfolio presentation.

---

## 3. Environment Inspection Findings & DVWA Setup Evaluation

### 3.1 Observed Host Environment (`2026-11-27`)

Direct read-only inspection of the Windows workstation established the following baseline:

| Component | Observed State | Notes |
|---|---|---|
| **Operating System** | Microsoft Windows 11 Home Single Language (`10.0.26300`, 64-bit) | PowerShell `5.1.26100.10068` |
| **Processor** | 11th Gen Intel Core i3-1115G4 @ 3.00 GHz (2C / 4T) | `VirtualizationFirmwareEnabled = True`, `HypervisorPresent = False` |
| **Memory (RAM)** | ~7.70 GiB (`8,269,651,968` bytes) | Constrained budget for heavy hypervisors/VMs |
| **Free Storage** | `C:` 228.76 GB free; `D:` 166.19 GB free | Ample space on both drives |
| **Execution Context** | Standard user (`IsAdmin: False`) | Elevated prompt required for Windows features/system-wide installs |
| **Workspace State** | `d:\week-8-owasp-vulnerability-audit` is empty | No `.git` directory yet |
| **Docker / WSL2** | **Not installed** (`docker` & `docker-compose` missing) | `C:\Users\injma\AppData\Local\Docker\install-log.txt` shows a recent Docker Desktop `4.100.1` per-user install failed because the **`VirtualMachinePlatform`** Windows feature is disabled; `wsl --status` returns `REGDB_E_CLASSNOTREG`. |
| **PHP / Web / DB** | **None installed** | `php`, `mysql`, `mariadb`, `apache`, `nginx`, `xampp`, `laragon`, `wamp64` all absent |
| **Available Tooling** | `Git 2.56.1`, `GitHub Desktop 3.7.0`, `Python 3.15.2`, `Google Chrome 158`, `Microsoft Edge 158`, `curl`, `winget` | All target lab ports (`80`, `443`, `3306`, `8080`, `8081`, `8888`) are currently free |

Verified `winget` catalog availability (`--source winget`):
- `ApacheFriends.Xampp.8.1` (`8.1.25-0`) and `ApacheFriends.Xampp.8.2` (`8.2.12-0`)
- `LeNgocKhoa.Laragon` (`8.9.0`)
- `Docker.DockerDesktop` (`4.100.1`)
- `PHP.PHP.8.2`–`8.6`, `MariaDB.Server` (`13.1.2.0`)

### 3.2 DVWA Deployment Evaluation Matrix

| Criteria | Option A: Native XAMPP 8.1 (`127.0.0.1` Bound) | Option B: Docker Desktop + WSL2 (`vulnerables/web-dvwa`) | Option C: Standalone PHP + MariaDB |
|---|---|---|---|
| **Current Readiness** | High — installs directly without WSL2 or reboot | Blocked until Admin runs `wsl --install` + **Windows reboot** + All-Users Docker install | Moderate — requires manual PHP `php.ini`, Apache/built-in server, and MariaDB wiring |
| **Resource Overhead (8 GB RAM)** | Very Low (~150–300 MB for Apache + MariaDB) | High (~2.0–3.5 GB for WSL2 VM + Docker Desktop + container) | Very Low (~100–200 MB) |
| **Network Isolation** | Strong when Apache `Listen 127.0.0.1:80` (or `:8080`) and MariaDB `bind-address = 127.0.0.1` are enforced | Strongest (`127.0.0.1:8080:80` port mapping + container bridge isolation) | Moderate (PHP built-in server is single-threaded; fine for localhost testing) |
| **Source Audit & Patch Workflow** | Direct file inspection in `htdocs\dvwa`; easy side-by-side patched site in separate directory/vhost | Requires bind-mounting source or inspecting inside container (`docker exec`) | Direct file inspection, but lacks Apache `.htaccess`/header parity |
| **DVWA Compatibility** | Excellent on PHP 8.1 (`8.1.25-0`) with PDO & MySQLi bundled | Excellent (official pre-built DVWA image) | Good, but manual extension setup (`pdo_mysql`, `mysqli`, `gd`) |

### 3.3 Recommended DVWA Setup Decision

- **Primary Recommendation (Best Fit for This Host): Option A — XAMPP 8.1 (`ApacheFriends.Xampp.8.1`, PHP 8.1.25 + MariaDB + Apache) bound strictly to `127.0.0.1`.**
  - **Rationale:** On a dual-core i3 / 7.70 GiB RAM Windows 11 Home host where `VirtualMachinePlatform` is currently disabled, XAMPP 8.1 avoids kernel-feature changes and system reboots, leaves ample memory for browsers/DevTools/Python test runners, ships compatible PHP 8.1 + PDO + MySQLi + MariaDB in one controllable package, and provides immediate read-only source inspection of DVWA alongside a cleanly separated patched PHP application directory.
  - **Hardening Mandate for Local XAMPP:** Immediately configure Apache (`httpd.conf`) with `Listen 127.0.0.1:8080` (or `127.0.0.1:80`) and MariaDB (`my.ini`) with `bind-address = 127.0.0.1` so neither service ever listens on `0.0.0.0` or external interfaces, and stop both services whenever the lab is idle.
- **Alternative Path (User Choice Before Phase 2): Option B — Docker Desktop + WSL2.**
  - If container-level filesystem/process isolation is preferred over low resource usage, the user can run `wsl --install` in an elevated Administrator PowerShell, reboot Windows, complete an All-Users Docker Desktop `4.100.1` installation, and run a `127.0.0.1:8080:80` Compose setup.
  - Even if Option A is chosen locally, a sanitized `lab-setup/docker-compose.yml` reference template can be documented for cross-platform reproducibility.

---

## 4. Technology Stack

| Layer | Technology / Tool | Purpose in Capstone |
|---|---|---|
| **Vulnerable Lab Target** | DVWA (Damn Vulnerable Web Application) | Controlled local testbed for SQLi, Reflected XSS, and Stored XSS (`low`/`medium`/`high`/`impossible`) |
| **Server Runtime** | PHP 8.1+ (PDO + MySQLi extensions) | Inspect vulnerable handlers and author hardened PHP remediation modules |
| **Database Engine** | MariaDB / MySQL | Stores DVWA and patched lab tables; enforces least-privilege app DB user in patched implementation |
| **Web Server** | Apache HTTP Server (XAMPP 8.1) or Docker (`vulnerables/web-dvwa`) | Serves vulnerable DVWA and isolated patched endpoints on `127.0.0.1` only |
| **Frontend** | HTML5, JavaScript | Demonstrates DOM script execution on vulnerable views and neutral rendering on patched views |
| **SQLi Defenses** | PDO Prepared Statements (`ATTR_EMULATE_PREPARES => false`), `ctype_digit` / `filter_var` | Eliminates SQL syntax injection via strict query/data separation and type validation |
| **XSS Defenses** | `htmlspecialchars(..., ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`, `json_encode` flags, URL allow-listing, CSP | Context-aware output encoding and defense-in-depth script execution blocking |
| **Verification & Testing** | Python `3.15.2` (`urllib` / `http.client` / `html.parser`), Chrome/Edge DevTools | Automated negative/positive regression suite and DOM/HTTP header inspection |
| **Version Control** | Git `2.56.1`, GitHub | Clean phase-based history, diff review, and final portfolio publication (only upon approval) |

---

## 5. System & Security Architecture

### 5.1 Lab Isolation & Separation Architecture

```
+-----------------------------------------------------------------------------+
|                        WINDOWS 11 HOST (Offline / Local Only)               |
|                                                                             |
|  +-----------------------+          +------------------------------------+  |
|  | Browser / DevTools    |          | Automated Verification Harness     |  |
|  | (Chrome / Edge)       |          | tests/verify_security.py           |  |
|  +-----------+-----------+          +-----------------+------------------+  |
|              | HTTP (127.0.0.1 ONLY)                  | HTTP (127.0.0.1)    |
|              v                                        v                     |
|  +-----------------------------------------------------------------------+  |
|  | Local Web Server (Apache 127.0.0.1:8080 — NO 0.0.0.0 Binding)         |  |
|  |                                                                       |  |
|  |  [A] /dvwa/ (Unmodified Vulnerable Target)                            |  |
|  |      - vulnerabilities/sqli/                                          |  |
|  |      - vulnerabilities/xss_r/                                         |  |
|  |      - vulnerabilities/xss_s/                                         |  |
|  |      - Uses lab DB schema: `dvwa`                                     |  |
|  |                                                                       |  |
|  |  [B] /patched-lab/ (Strictly Separated Defensive Implementation)      |  |
|  |      - patched/sqli_lookup.php       (PDO + strict ID validation)     |  |
|  |      - patched/xss_reflected.php     (Context-aware HTML encoding)    |  |
|  |      - patched/xss_stored.php        (Output encoding + CSRF + CSP)   |  |
|  |      - Uses dedicated schema: `dvwa_patched` + least-privilege user   |  |
|  +-----------------------------------+-----------------------------------+  |
|                                      | TCP 127.0.0.1:3306                   |
|                                      v                                      |
|  +-----------------------------------------------------------------------+  |
|  | MariaDB / MySQL (bind-address = 127.0.0.1)                            |  |
|  |  - `dvwa` schema (vulnerable target sandbox)                          |  |
|  |  - `dvwa_patched` schema (isolated user: SELECT/INSERT only)          |  |
|  +-----------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------+
```

### 5.2 Vulnerable vs. Patched Control Flow

| Vulnerability | Vulnerable Data Flow (Root Cause) | Patched Defensive Control Flow |
|---|---|---|
| **SQL Injection (`CWE-89`)** | `$_GET['id']` -> string interpolation `"SELECT ... WHERE user_id = '$id';"` -> SQL parser interprets untrusted quotes/keywords as query logic | `$_GET['id']` -> strict allow-list (`ctype_digit` + positive int range) -> `PDO::prepare("SELECT ... WHERE user_id = :id")` with `ATTR_EMULATE_PREPARES => false` -> bound parameter sent out-of-band from SQL AST -> generic error handling |
| **Reflected XSS (`CWE-79`)** | `$_GET['name']` -> direct string concatenation `'Hello ' . $_GET['name']` into HTML response -> browser parses injected `<script>` / event handlers as executable DOM | `$_GET['name']` -> length/character validation -> HTML-body encoding `htmlspecialchars($name, ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')` at render time + `Content-Security-Policy` + `X-Content-Type-Options: nosniff` |
| **Stored XSS (`CWE-79`)** | `$_POST['mtxMessage']` -> weak/incomplete sanitization (`strip_tags` / `addslashes` / denylist) -> saved to DB -> raw `echo` on reload executes attacker JS in every visitor's browser | `$_POST` -> CSRF token verification + length/format validation -> PDO parameterized `INSERT` -> raw canonical data stored safely -> **render-time** context-aware `htmlspecialchars(..., ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')` + `HttpOnly`/`SameSite` session cookies + CSP |

### 5.3 Key Architectural & Security Decisions

1. **Strict Separation of Vulnerable vs. Patched Code:** Original DVWA files remain untouched in the local runtime sandbox purely as the audit baseline; all remediated code lives under `patched/` inside the repository and executes against its own isolated schema (`dvwa_patched`) with a least-privilege DB user (`SELECT`, `INSERT` only).
2. **Defense at the Sink (Context-Aware Encoding) Over Input Blacklists:** Blacklist filters (`str_replace('<script>', '', ...)`) are demonstrably bypassable (`<ScRiPt>`, `<img src=x onerror=...>`, nested tags). Patched endpoints use canonical validation *plus* sink-specific encoding at render time.
3. **Native Prepared Statements (`ATTR_EMULATE_PREPARES => false`):** Disabling PDO prepare emulation ensures MariaDB/MySQL natively compiles the SQL statement first and binds parameters separately, preventing edge-case multi-byte escaping flaws.
4. **Repository Hygiene:** Third-party DVWA core source files will **not** be committed wholesale into this repository; instead, the repo tracks setup instructions/configs, documented vulnerable source excerpts & diffs, the standalone patched implementation, automated verification tests, audit reports, and genuine screenshots.

---

## 6. Repository Structure

```text
week-8-owasp-vulnerability-audit/
├── README.md                              # Comprehensive portfolio-grade capstone README
├── WEEK8_MASTER_PLAN.md                   # This master planning blueprint (Phase 1)
├── SECURITY.md                            # Scope boundaries, safe handling & responsible disclosure rules
├── .gitignore                             # Excludes credentials, local DB dumps, temp logs, IDE noise
│
├── lab-setup/                             # Sanitized local provisioning configs & DB bootstrap
│   ├── xampp-hardening-checklist.md       # Localhost-only Apache & MariaDB config steps (127.0.0.1)
│   ├── docker-compose.yml                 # Reproducible localhost-bound DVWA Compose reference
│   ├── schema-patched.sql                 # Isolated `dvwa_patched` schema + seed data
│   └── db-least-privilege.sql             # Least-privilege local DB user setup (template credentials)
│
├── docs/                                  # Formal AppSec audit & remediation documentation
│   ├── AUDIT_REPORT.md                    # Executive summary, CWE/OWASP mapping, CVSS-style severity & findings
│   ├── REMEDIATION_COMPARISON.md          # Side-by-side vulnerable vs. patched code diffs & rationale
│   └── VERIFICATION_LOG.md                # Summarized manual + automated test runs & observed outcomes
│
├── vulnerable-audit/                      # Audit artifacts referencing local DVWA source (read-only analysis)
│   ├── dvwa-source-analysis.md            # Exact file paths, line numbers & root causes (low/medium/high/impossible)
│   └── poc-payloads-reference.md          # Non-destructive local PoC payloads & bypass explanations
│
├── patched/                               # Clean, standalone remediated PHP application (isolated from DVWA)
│   ├── config/
│   │   ├── database.example.php           # Sample DB config template (no real secrets)
│   │   └── security_headers.php           # Shared CSP, X-Content-Type-Options, X-Frame-Options, cookie hardening
│   ├── lib/
│   │   ├── csrf.php                       # Cryptographically random CSRF token generation & validation
│   │   ├── encoding.php                   # Context-aware encoding helpers (HTML body, attr, JS, safe URL)
│   │   └── validation.php                 # Strict positive allow-list & type validation helpers
│   ├── index.php                          # Clean local test harness navigation page
│   ├── sqli_lookup.php                    # Hardened user lookup (PDO prepared statements + strict ID validation)
│   ├── xss_reflected.php                  # Hardened greeting/echo endpoint (context-aware HTML encoding)
│   └── xss_stored.php                     # Hardened guestbook (CSRF + PDO insert + render-time HTML encoding)
│
├── tests/                                 # Automated verification & regression testing
│   ├── verify_security.py                 # Python security regression suite (vulnerable vs. patched differential checks)
│   ├── test_vectors.json                  # Structured SQLi, Reflected XSS, Stored XSS & positive functional cases
│   └── results/                           # Captured raw outputs from genuine test runs (Phase 6)
│       └── .gitkeep
│
└── screenshots/                           # Genuine, unedited screenshots captured from local lab & tests
    ├── 01-lab-setup/
    ├── 02-sqli/
    ├── 03-xss-reflected/
    ├── 04-xss-stored/
    └── 05-verification/
```

---

## 7. Phase-Wise Implementation Plan (7 Phases)

### Phase 1 — Environment Inspection & Master Planning *(Current Phase)*
- **Activities:** Inspect Windows host environment (OS, CPU/RAM, virtualization, Docker/WSL status, installed dev tools, free ports); evaluate best local DVWA deployment strategy; design repository architecture, 7-phase plan, verification strategy, screenshot plan, and evaluation criteria.
- **Deliverable:** `WEEK8_MASTER_PLAN.md` + Phase 1 completion report.
- **Gate:** Explicit user approval of `WEEK8_MASTER_PLAN.md` and chosen runtime path (XAMPP 8.1 vs. Docker after WSL2 setup) before starting Phase 2.

### Phase 2 — Isolated Local DVWA Lab Provisioning & Baseline Verification
- **Activities:**
  - Install and configure chosen local stack (recommended: XAMPP 8.1 bound strictly to `127.0.0.1:8080` and MariaDB `bind-address = 127.0.0.1`).
  - Deploy DVWA locally, initialize the `dvwa` database, confirm login and security-level controls (`low`, `medium`, `high`, `impossible`).
  - Create the repository directory skeleton, `.gitignore`, `SECURITY.md`, and `lab-setup/` scripts (`schema-patched.sql`, `db-least-privilege.sql`, hardened config guide).
- **Exit Criteria:** DVWA accessible exclusively via `http://127.0.0.1:8080/dvwa/` (unreachable from LAN), baseline setup screenshots captured.

### Phase 3 — Source Code Audit & Vulnerability Identification
- **Activities:**
  - Inspect actual DVWA source files for:
    - SQL Injection (`vulnerabilities/sqli/source/low.php`, `medium.php`, `high.php`, `impossible.php`)
    - Reflected XSS (`vulnerabilities/xss_r/source/low.php`, `medium.php`, `high.php`, `impossible.php`)
    - Stored XSS (`vulnerabilities/xss_s/source/low.php`, `medium.php`, `high.php`, `impossible.php`)
  - Trace untrusted source-to-sink data flows, document exact line-level root causes, explain why `medium` and `high` denylist/escaping mitigations remain flawed, and map each finding to OWASP Top 10 (A03:2021) and CWE (`CWE-89`, `CWE-79`).
- **Exit Criteria:** Complete `vulnerable-audit/dvwa-source-analysis.md` referencing verified local source files.

### Phase 4 — Controlled Local Exploitation & Evidence Collection
- **Activities:**
  - Execute strictly local, non-destructive PoC tests against `127.0.0.1` DVWA (`low` baseline + bypass tests on `medium`/`high`):
    - **SQLi:** Boolean tautology (`1' OR '1'='1`), error observation, read-only `UNION SELECT` DBMS version/user check.
    - **Reflected XSS:** Benign script execution (`<script>alert(document.domain)</script>`) and `medium` bypass (`<ScRiPt>` / `<img src=x onerror=...>`).
    - **Stored XSS:** Benign persistent guestbook payload (`<img src=x onerror=alert(document.domain)>`), verifying execution across page reloads and fresh navigation, then resetting DVWA DB cleanly.
  - Capture authentic screenshots and DevTools evidence for all three vulnerabilities.
- **Exit Criteria:** Documented local PoCs in `vulnerable-audit/poc-payloads-reference.md` and genuine Phase 4 screenshots saved in `screenshots/02-sqli/`, `03-xss-reflected/`, `04-xss-stored/`.

### Phase 5 — Defensive Code Remediation (Separate Patched Implementation)
- **Activities:**
  - Implement clean, modular, documented defensive PHP code under `patched/`:
    - `lib/validation.php`, `lib/encoding.php`, `lib/csrf.php`, `config/security_headers.php`.
    - `sqli_lookup.php`: Strict integer validation + PDO prepared statements (`ATTR_EMULATE_PREPARES => false`) + generic error messaging + least-privilege DB connection (`dvwa_patched`).
    - `xss_reflected.php`: Input length/character constraints + context-aware HTML output encoding + CSP & `nosniff` headers.
    - `xss_stored.php`: CSRF verification + input bounds + parameterized DB insert + render-time HTML encoding + `HttpOnly`/`SameSite` session hardening.
  - Author `docs/REMEDIATION_COMPARISON.md` showing side-by-side vulnerable vs. patched code diffs and explaining every security control.
- **Exit Criteria:** Patched application operational on separate local endpoint (`http://127.0.0.1:8080/patched-lab/`) using isolated `dvwa_patched` schema.

### Phase 6 — Security Verification & Automated Regression Testing
- **Activities:**
  - Build and execute `tests/verify_security.py` + `tests/test_vectors.json` covering positive functional tests and negative security tests for SQLi, Reflected XSS, and Stored XSS.
  - Run **differential verification**: verify the suite detects vulnerabilities against DVWA `low` and confirms 100% neutralization on `patched/` endpoints while normal inputs continue working accurately.
  - Perform manual browser & DevTools verification (HTML View Source entity inspection, DOM absence of injected tags, CSP/cookie headers).
  - Save authentic test output logs in `tests/results/` and verification screenshots in `screenshots/05-verification/`.
- **Exit Criteria:** All verification test cases executed post-final-edit with zero skipped/relaxed assertions and genuine recorded outputs.

### Phase 7 — Documentation, Final Audit Review & Submission Readiness
- **Activities:**
  - Complete `docs/AUDIT_REPORT.md`, `docs/VERIFICATION_LOG.md`, and the comprehensive portfolio-grade `README.md` with embedded screenshot links, architecture overview, setup instructions, and key takeaways.
  - Perform full audit against the Section 11 Final Evaluation Checklist (link validity, no secrets, no fabricated evidence, clean separation of vulnerable vs. patched code).
  - Initialize Git repository (`git init`) and prepare local commits **only after explicit user confirmation**, and hold any GitHub push until explicitly approved.
- **Exit Criteria:** Complete, verified capstone repository ready for user review and approved GitHub push.

---

## 8. Security Testing & Verification Strategy

Verification follows two core rules:
1. **Differential Proof:** Every test vector is verified to *trigger/detect* the flaw against the vulnerable target (proving the test is valid) and *fail safely / neutralize* against the patched target.
2. **Functionality Preservation:** Security fixes must not break legitimate application behavior (e.g., valid user ID lookups, names containing apostrophes like `O'Connor`, or guestbook messages with `&` / `"` must still function cleanly).

### 8.1 SQL Injection Verification Strategy

| Test Category | Sample Local Vectors | Expected Result (Vulnerable Target) | Expected Result (Patched `sqli_lookup.php`) |
|---|---|---|---|
| **Positive Functional** | `id=1`, `id=2` | Returns 1 matching user record (HTTP 200) | Returns exact 1 matching user record (HTTP 200) |
| **Boolean Tautology** | `1' OR '1'='1`, `1 OR 1=1` | Dumps multiple/all user rows | Rejected by `ctype_digit`/int validation (HTTP 400 validation error) AND zero SQL execution |
| **UNION Probing** | `1' UNION SELECT null, version() #` | Extracts MariaDB version/metadata | Rejected cleanly; even if validation bypassed, PDO treats payload as literal non-matching string |
| **Quote / Syntax Fuzzing** | `'`, `"`, `\`, `1'-- -`, `1; SELECT 1` | Triggers SQL syntax error or abnormal query | Generic validation message only; **zero** SQL error strings (`SQL syntax`, `PDOException`, `Warning: mysqli`) |
| **Boundary / Negative** | `""`, `0`, `-1`, `999999999999` | Undefined/error or unexpected behavior | Clean boundary validation or "User not found" without stack trace |
| **Code-Level Invariant** | Static inspection | String interpolation in SQL query | `PDO::ATTR_EMULATE_PREPARES => false`; zero dynamic SQL concatenation |

### 8.2 Reflected XSS Verification Strategy

| Test Category | Sample Local Vectors | Expected Result (Vulnerable Target) | Expected Result (Patched `xss_reflected.php`) |
|---|---|---|---|
| **Positive Functional** | `name=Alice`, `name=O'Connor & Team` | Renders greeting normally | Renders `Hello, O&#039;Connor &amp; Team` visibly as `O'Connor & Team` (no corruption) |
| **Basic Script Tag** | `<script>alert(1)</script>` | Executes alert / raw `<script>` in DOM | HTTP 200 renders literal harmless text `&lt;script&gt;alert(1)&lt;/script&gt;`; zero DOM `<script>` node |
| **Case & Nested Filter Bypass** | `<ScRiPt>alert(1)</ScRiPt>`, `<scr<script>ipt>alert(1)</scr<script>ipt>` | Bypasses naive `str_replace('<script>')` | Encoded via `htmlspecialchars(..., ENT_QUOTES \| ENT_SUBSTITUTE, 'UTF-8')`; harmless text only |
| **Event Handler / SVG** | `<img src=x onerror=alert(1)>`, `<svg onload=alert(1)>` | Bypasses script-tag-only filters and executes JS | Rendered strictly as escaped text; zero active `<img>`/`<svg>` DOM nodes |
| **Attribute Breakout** | `" onmouseover="alert(1)` | Breaks out of quoted attribute if used inside attr | Quotes encoded (`&quot;` / `&#039;`); cannot escape attribute context |
| **Defense-in-Depth Headers** | HTTP Response Header Check | Missing CSP / `nosniff` | `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'` + `X-Content-Type-Options: nosniff` |

### 8.3 Stored XSS Verification Strategy

| Test Category | Sample Local Vectors | Expected Result (Vulnerable Target) | Expected Result (Patched `xss_stored.php`) |
|---|---|---|---|
| **Positive Functional** | Name: `Tester`, Message: `Hello & welcome "2026"` | Stored and rendered (or stripped on medium/high) | Stored cleanly via PDO; rendered identically as readable text on reload without double-encoding |
| **Persistent Script & Event Payloads** | `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, `<svg/onload=alert(1)>` | Saved to DB; executes on every subsequent `GET` visit | Stored safely or bounded; rendered strictly as escaped entities (`&lt;img...&gt;`) across reloads |
| **CSRF Protection Check** | `POST` submission with missing/tampered CSRF token | Accepted without CSRF validation (low) | Rejected with HTTP 403 (`Invalid or missing CSRF token`); no DB write occurs |
| **Input Bounds & DB Integrity** | Oversized message (> length limit), empty required fields | Truncated silently or SQL error | Clean HTTP 400 validation error; DB row count unchanged |
| **Session & Cookie Security** | Response `Set-Cookie` inspection | Weak/default cookie flags | `HttpOnly`, `SameSite=Lax` enforced on session cookie |

### 8.4 Automated Regression Harness (`tests/verify_security.py`)

- Written in standard-library Python (`3.15.2`) so it runs deterministically with zero external package bloat.
- Parses actual HTML responses using Python's `html.parser` (verifying not just text matching, but confirming **zero unescaped `<script>`, `<img>`, `<svg>`, or `on*=` attributes** exist in the parsed DOM tree!).
- Outputs structured pass/fail summary per test case and saves timestamped raw results under `tests/results/`.

---

## 9. Expected Deliverables

1. **Master Plan:** `WEEK8_MASTER_PLAN.md` (Phase 1 blueprint).
2. **Lab Provisioning Assets (`lab-setup/`):** Hardening guide for `127.0.0.1`-only XAMPP, reference `docker-compose.yml`, `schema-patched.sql`, and `db-least-privilege.sql`.
3. **Audit & Payload Documentation (`vulnerable-audit/`):** Exact source analysis of DVWA SQLi, Reflected XSS, and Stored XSS handlers + non-destructive local PoC catalog.
4. **Patched PHP Application (`patched/`):** Standalone, cleanly structured secure implementation with PDO prepared statements, allow-list validation, context-aware HTML output encoding, CSRF protection, and HTTP security headers.
5. **Security Audit & Comparison Reports (`docs/`):** `AUDIT_REPORT.md`, `REMEDIATION_COMPARISON.md` (before/after code diffs), and `VERIFICATION_LOG.md`.
6. **Automated Test Suite (`tests/`):** `verify_security.py`, `test_vectors.json`, and real captured test output logs.
7. **Authentic Screenshot Evidence (`screenshots/`):** Unedited screenshots covering setup, exploitation, code/browser comparison, and verification.
8. **Capstone `README.md` & `SECURITY.md`:** Professional GitHub documentation linking all deliverables cleanly.

---

## 10. Screenshot Checklist

All screenshots must be **genuine, unedited captures** from the local lab (`127.0.0.1`), showing the browser URL bar or terminal prompt clearly, with zero sensitive host info exposed:

### Group 1 — Lab Setup (`screenshots/01-lab-setup/`)
- [ ] `01-local-stack-running.png`: Local server status (XAMPP Control Panel / Apache & MariaDB bound to `127.0.0.1` or Docker `ps` output).
- [ ] `02-dvwa-db-setup-and-login.png`: DVWA Setup/Reset DB confirmation and logged-in home screen on `http://127.0.0.1:...` showing Security Level configuration.

### Group 2 — SQL Injection (`screenshots/02-sqli/`)
- [ ] `01-sqli-low-tautology-exploit.png`: DVWA SQLi (`low`) showing `1' OR '1'='1` returning all database user rows.
- [ ] `02-sqli-low-union-version.png`: DVWA SQLi (`low`) showing `UNION SELECT` extracting local MariaDB version/user metadata.
- [ ] `03-sqli-patched-normal-lookup.png`: Patched `sqli_lookup.php` returning valid single user for `id=1`.
- [ ] `04-sqli-patched-blocked.png`: Patched `sqli_lookup.php` safely blocking `1' OR '1'='1` and `UNION SELECT` with clean validation feedback and zero SQL errors.

### Group 3 — Reflected XSS (`screenshots/03-xss-reflected/`)
- [ ] `01-xss-r-low-alert.png`: DVWA Reflected XSS (`low`) showing browser alert/DOM execution from `<script>alert(document.domain)</script>`.
- [ ] `02-xss-r-medium-bypass.png`: DVWA Reflected XSS (`medium`) demonstrating `<script>` filter bypass via `<ScRiPt>` or `<img src=x onerror=...>`.
- [ ] `03-xss-r-patched-browser.png`: Patched `xss_reflected.php` rendering payload strictly as inert literal text (no alert).
- [ ] `04-xss-r-patched-view-source.png`: Browser View Source / DevTools showing `&lt;script&gt;` HTML entity encoding and `Content-Security-Policy` response header.

### Group 4 — Stored XSS (`screenshots/04-xss-stored/`)
- [ ] `01-xss-s-low-persistent-exploit.png`: DVWA Stored XSS (`low`) executing persistent guestbook payload on fresh page reload.
- [ ] `02-xss-s-patched-neutralized.png`: Patched `xss_stored.php` displaying submitted XSS payload strictly as harmless escaped text across page reload alongside normal special-character entries (`&`, `'`, `"`).
- [ ] `03-xss-s-patched-csrf-and-source.png`: View Source / DevTools showing escaped entity output and CSRF token hidden field / rejection check.

### Group 5 — Automated Verification (`screenshots/05-verification/`)
- [ ] `01-automated-regression-suite.png`: Terminal output of `python tests/verify_security.py` displaying differential verification results (vulnerabilities confirmed on baseline; all positive & negative security tests passing on `patched/`).

---

## 11. Risk and Safety Considerations

1. **Zero Unauthorized Testing:** All probing, payloads, and automated scripts target strictly `127.0.0.1` local endpoints. Never point PoC scripts or browsers with payloads at external hosts or public networks.
2. **Loopback-Only Binding:** Configure Apache (`Listen 127.0.0.1:8080`) and MariaDB (`bind-address = 127.0.0.1`) so DVWA cannot be reached from other devices on the local Wi-Fi/LAN.
3. **Service Lifecycle Hygiene:** Keep local Apache/MariaDB (or Docker containers) stopped whenever not actively auditing or testing so an intentionally vulnerable application does not persist unnecessarily in memory.
4. **Non-Destructive Payloads Only:** Restrict SQLi PoCs to read-only metadata checks (`version()`, tautologies) and XSS PoCs to benign local indicators (`alert(document.domain)`). Never test destructive SQL (`DROP`, `DELETE`), OS file write (`INTO OUTFILE`), or command execution payloads on host services.
5. **Code & Credential Separation:** Never commit real personal passwords, API keys, or local system configs. Use clear placeholder lab credentials (`dvwa_patched_user` / `ChangeMe_LocalLabOnly`) in templates and exclude runtime secrets via `.gitignore`.
6. **Evidence Integrity:** Never fabricate, edit, or simulate test logs or screenshots. Every claim in reports must map directly to executed code and captured outputs.

---

## 12. Final Evaluation Checklist (Submission Acceptance Criteria)

- [ ] **Local Isolation Verified:** DVWA and patched lab confirmed bound strictly to `127.0.0.1` with zero external targets touched.
- [ ] **Exact Source Root Causes Documented:** Actual DVWA files for SQLi, Reflected XSS, and Stored XSS (`low`/`medium`/`high`/`impossible`) cited accurately with line-level root-cause explanations.
- [ ] **Vulnerable & Patched Separation:** Vulnerable DVWA target untouched; remediated implementations isolated cleanly under `patched/` with dedicated DB schema and least-privilege user.
- [ ] **SQLi Remediation Complete:** PDO prepared statements (`ATTR_EMULATE_PREPARES => false`), strict integer allow-list validation, and generic error handling implemented and verified.
- [ ] **XSS Remediation Complete (Reflected & Stored):** Strict validation, context-aware `htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` output encoding, CSRF token validation, CSP header, and `HttpOnly`/`SameSite` cookie flags implemented and verified.
- [ ] **Side-by-Side Code Comparisons:** Clear vulnerable vs. patched diffs and engineering explanations provided in `docs/REMEDIATION_COMPARISON.md`.
- [ ] **Verification & Regression Testing Passed:** `tests/verify_security.py` executed after final code edits, confirming vulnerable baseline fails security checks and patched implementation passes 100% of positive and negative assertions without skipped cases.
- [ ] **Authentic Screenshots Captured:** All checklist screenshots in `screenshots/` are genuine, clear, unedited, and properly referenced in `README.md`.
- [ ] **Comprehensive `README.md`:** Includes project overview, architecture, setup steps, vulnerability summaries, remediation highlights, verification results, and clean links to all docs and screenshots.
- [ ] **Git & GitHub Compliance:** Repository initialized cleanly with `.gitignore` excluding local secrets/binaries, and pushed to GitHub **only after explicit user approval**.
