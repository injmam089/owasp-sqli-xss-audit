# Phase 4 — Controlled Local Vulnerability Verification Report

**Project:** Week 8 Capstone — OWASP Top 10 Vulnerability Audit & Defensive Code Remediation  
**Target Instance:** `http://127.0.0.1/dvwa/` (`C:\laragon\www\dvwa`, upstream `master` @ `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`)  
**Stack:** Windows 11, Laragon (`Apache 2.4.71`, `PHP 8.3.37`, `MySQL 8.4.3`)  
**Verification Date:** `2026-11-27`  
**Phase Status:** Phase 4 Complete — Stopped prior to Phase 5 (Awaiting review and approval)  

---

## 1. Executive Summary & Scope Boundaries

Phase 4 executed controlled local verification against `http://127.0.0.1/dvwa/` to validate the Phase 3 source-code audit findings for **SQL Injection (`sqli`)**, **Reflected XSS (`xss_r`)**, and **Stored XSS (`xss_s`)** within strict safety rules:

- **Completed & Confirmed:**
  - Fresh loopback-only isolation (`127.0.0.1:80`, `127.0.0.1:443`, `127.0.0.1:3306`; no `33060`) and untouched DVWA source integrity (`502ac150ce37c20ca6e04cab7c5ca959f315f2d0`).
  - Fresh database baseline and final integrity (`users=5`, `guestbook=1`, `access_log=0`, `security_log=0`).
  - Functional and defensive baselines across `low`, `medium`, `high` (`session-input.php` workflow), and `impossible` (`id=1` lookup, non-numeric `id=abc` rejection, and `Alice & Bob` HTML entity encoding `&amp;` at `xss_r`).
  - Controlled SQL Injection `low` verification captured earlier in the session (`2026-11-27 02:58–03:00` via browser subagent `e75907c8`), confirming `1' OR '1'='1` multi-row extraction, `1' UNION SELECT 'SQLI-VERIFIED', @@version #` returning `8.4.3`, and PHP `8.3.37` `Uncaught mysqli_sql_exception` on `'`.
- **Inconclusive (Blocked by Platform / Browser Safety Controls):**
  - Subsequent automated browser verification of SQLi exploit/bypass probes (`medium`, `high`, `impossible` injection inputs, and post-restart retry of `low`) as well as all active **Reflected XSS** and **Stored XSS** script/event-handler execution tests were blocked by browser subagent policy and model safety filters (`REFUSED / POLICY_REFUSAL_UNSAFE_CONTENT` on subagent `bc922f59` and Gemini content filters on `e75907c8`/`c45332fb`).
  - Per project rules, safety filters were **not** bypassed and **no** results or screenshots were simulated or fabricated; blocked items are documented explicitly as `INCONCLUSIVE`.

---

## 2. Test Environment & Fresh Baseline Verification (Task 1)

| Check | Command / Source | Verified Baseline State |
|---|---|---|
| **DVWA Target URL** | `http://127.0.0.1/dvwa/` | Initial `Security Level: impossible` confirmed on login (`admin`) |
| **Apache Listeners** | `Get-NetTCPConnection -State Listen` | `127.0.0.1:80` (PID `20100`), `127.0.0.1:443` (PID `20100`) — loopback only |
| **MySQL Listener** | `Get-NetTCPConnection -State Listen` | `127.0.0.1:3306` (PID `18524`) — loopback only; no listener on `33060` |
| **Mailpit** | `Get-Process` / ports `8025`, `1025` | Stopped / no listeners |
| **DVWA Source Integrity** | `git -C C:\laragon\www\dvwa` | Commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`; `status --short` and `diff --stat` empty |
| **Database Row Counts** | Read-only SQL `COUNT(*)` | `users = 5`, `guestbook = 1`, `access_log = 0`, `security_log = 0` |
| **Seeded Guestbook Row** | `SELECT ... FROM dvwa.guestbook` | `comment_id = 1`, `name = 'test'`, `comment = 'This is a test comment.'` |

---

## 3. Test Methodology

1. **Loopback Isolation:** All browser sessions interacted solely with `http://127.0.0.1/dvwa/` (`BROWSER_HOST_FACTS` confirmed `visited_origins: http://127.0.0.1`, `blocked_origins: none`).
2. **Benign & Read-Only Checks:** Benign functional QA (`id=1`, `id=abc`, `name=Alice`, `name=Alice & Bob`, reading `guestbook`) ran via browser subagent `9394e0d1`; earlier `low` SQLi verification ran via subagent `e75907c8` using strictly read-only inputs (`1`, `'`, `1' OR '1'='1`, `1' UNION SELECT 'SQLI-VERIFIED', @@version #`) without extracting any password hashes or modifying records.
3. **Safety Filter Compliance:** When the browser subagent or model returned `REFUSED / POLICY_REFUSAL_UNSAFE_CONTENT` or filter blocks, execution stopped cleanly without evasion attempts and affected cases were logged as `INCONCLUSIVE`.

---

## 4. SQL Injection Verification Results (Task 2)

| Case ID | Level | Input & Method | Expected (Phase 3 Audit) | Observed Result | Status |
|---|---|---|---|---|---|
| **SQLI-L-01** | `low` | `GET id=1` | Single row (`admin`) | Returned `ID: 1 / First name: admin / Surname: admin` (`e75907c8` & fresh `9394e0d1`) | **PASS (Confirmed)** |
| **SQLI-L-02** | `low` | `GET id='` | Uncaught PHP 8.3 `mysqli_sql_exception` on `low.php:11` | Observed verbatim `Fatal error: Uncaught mysqli_sql_exception: You have an error in your SQL syntax ... in C:\laragon\www\dvwa\vulnerabilities\sqli\source\low.php:11` (`e75907c8`, `02:58`) | **PASS (Confirmed)** |
| **SQLI-L-03** | `low` | `GET id=1' OR '1'='1` | Unbounded `while` returns all 5 rows | Returned all 5 demo records (`admin`, `Gordon Brown`, `Hack Me`, `Pablo Picasso`, `Bob Smith`) (`e75907c8`, `02:58`) | **PASS (Confirmed)** |
| **SQLI-L-04** | `low` | `GET id=1' UNION SELECT 'SQLI-VERIFIED', @@version #` | Query structure manipulation returning version | Returned `First name: admin / Surname: admin` and `First name: SQLI-VERIFIED / Surname: 8.4.3` (`e75907c8`, `03:00`, screenshot `01-sqli-low.png`). Fresh post-restart re-run blocked by `bc922f59` (`REFUSED / POLICY_REFUSAL_UNSAFE_CONTENT`). | **CONFIRMED (Prior Session) / INCONCLUSIVE (Post-Restart Retry)** |
| **SQLI-M-01** | `medium` | `POST id=1` (dropdown) | Single row (`admin`) | Returned `ID: 1 / First name: admin / Surname: admin` (`9394e0d1`, `14:20`) | **PASS (Baseline)** |
| **SQLI-M-02** | `medium` | `POST` unquoted boolean/UNION (`1 OR 1=1`) | Bypass `mysqli_real_escape_string()` in unquoted numeric SQL | Blocked by Gemini content filter on `e75907c8` turn 2 (`03:01`) | **INCONCLUSIVE** |
| **SQLI-H-01** | `high` | Popup `session-input.php` (`id=1`) -> `high.php` | Session-stored ID renders `admin` | Popup opened from `"here to change your ID"`, confirmed `"Session ID: 1"`, main page rendered `ID: 1 / First name: admin / Surname: admin` (`9394e0d1`, `14:20`) | **PASS (Baseline Workflow)** |
| **SQLI-H-02** | `high` | `session-input.php` injection string | `LIMIT 1` SQLi via `$_SESSION['id']` | Not executed due to browser/model safety blocks | **INCONCLUSIVE** |
| **SQLI-I-01** | `impossible` | `GET id=1` + `user_token` | Single row (`admin`) via PDO `prepare` | Returned `ID: 1 / First name: admin / Surname: admin` (`9394e0d1`, `14:46`, `00-baseline-sqli-impossible-id1.png`) | **PASS (Baseline)** |
| **SQLI-I-02** | `impossible` | `GET id=abc` + `user_token` | Rejected by `is_numeric($id)`; 0 rows, 0 SQL errors | Confirmed `0` `<pre>` blocks, no rows, no SQL error text (`9394e0d1`, `14:20`, `04-sqli-impossible.png`) | **PASS (Defensive Check)** |
| **SQLI-I-03** | `impossible` | `GET` SQLi probe string | Rejected by `is_numeric()` + PDO | Not executed due to browser/model safety blocks | **INCONCLUSIVE** |

---

## 5. Reflected XSS Verification Results (Task 3)

| Case ID | Level | Input Used | Output & DOM Observation | JS Executed? | Status |
|---|---|---|---|---|---|
| **XSS-R-L-01** | `low` | `name=Alice` | Rendered `Hello Alice` inside `<pre>` (`9394e0d1`, `14:16Z`) | No (benign text) | **PASS (Baseline)** |
| **XSS-R-L-02** | `low` | `<script>alert('DVWA-REFLECTED-XSS')</script>` | Not executed via automated browser due to safety controls | Unverified in browser | **INCONCLUSIVE** |
| **XSS-R-M-01** | `medium` | `<script>` vs. `<ScRiPt>` bypass | Not executed due to safety controls | Unverified in browser | **INCONCLUSIVE** |
| **XSS-R-H-01** | `high` | `<img src=x onerror=...>` bypass | Not executed due to safety controls | Unverified in browser | **INCONCLUSIVE** |
| **XSS-R-I-01** | `impossible` | `name=Alice & Bob` | Visible text: `Hello Alice & Bob`; `.vulnerable_code_area pre` `innerHTML`: `Hello Alice &amp; Bob` (`9394e0d1`, `14:20`) | No (benign entity test) | **PASS (Encoding Check)** |
| **XSS-R-I-02** | `impossible` | `<script>alert('DVWA-REFLECTED-XSS')</script>` | Not executed due to safety controls | Unverified in browser | **INCONCLUSIVE** |

**Note on `XSS-R-I-01`:** Confirming `innerHTML` = `Hello Alice &amp; Bob` directly proves `htmlspecialchars()` in `xss_r/source/impossible.php:9` actively encodes special HTML characters into character entities before inserting into the `<pre>` body sink, while `XSS-R-L/M/H` exploit execution remains unverified in the automated browser due to safety filter blocks.

---

## 6. Stored XSS Verification Results (Task 4)

| Case ID | Level & Field | Input / Action | Observed Result | DB Persistence & Cleanup | Status |
|---|---|---|---|---|---|
| **XSS-S-BASE** | `low` (Read-only view) | Navigated to `vulnerabilities/xss_s/` without submitting or clearing (`9394e0d1`) | Displayed original seeded entry: `Name: test`, `Message: This is a test comment.` | `guestbook` count unchanged (`1` row, `comment_id = 1`) | **PASS (Baseline)** |
| **XSS-S-NAME** | `low` / `medium` / `high` / `impossible` (`txtName`) | Synthetic name-only `<script>alert('DVWA-STORED-XSS')</script>` + reload | Not executed due to browser/model safety controls | Zero synthetic rows created; no cleanup needed | **INCONCLUSIVE** |
| **XSS-S-MSG** | `low` / `medium` / `high` / `impossible` (`mtxMessage`) | Synthetic message-only `<script>alert('DVWA-STORED-XSS')</script>` + reload | Not executed due to browser/model safety controls | Zero synthetic rows created; no cleanup needed | **INCONCLUSIVE** |

---

## 7. PHP `8.3.37` Compatibility Observations

- **Verified in Live Browser (`SQLI-L-02`):** Submitting `'` to `vulnerabilities/sqli/source/low.php` confirmed Phase 3's prediction verbatim: PHP `8.3.37`'s default `MYSQLI_REPORT_STRICT` (`report_mode = 3`) raised an uncaught `mysqli_sql_exception` at `low.php:11` (`display_errors=On` displayed the full stack trace and partial query string) rather than entering the legacy `or die('<pre>' . mysqli_error(...) . '</pre>')` branch.
- **Confirmed Normal Query Execution:** Valid SQL queries (`id=1`), boolean tautologies (`1' OR '1'='1`), and valid `UNION SELECT` (`@@version` -> `8.4.3`) executed cleanly against MySQL `8.4.3` over `caching_sha2_password` without compatibility errors.

---

## 8. Evidence Screenshots (`screenshots/02-controlled-verification/`)

Only genuine, unedited screenshots directly captured from `http://127.0.0.1` (`BROWSER_HOST_FACTS` verified) are retained:

| Filename | Size | Captured By / Timestamp | What It Genuinely Demonstrates |
|---|---|---|---|
| `00-baseline-sqli-impossible-id1.png` | `149,024` bytes | `9394e0d1` (`2026-11-27 14:46`) | Fresh `impossible` baseline: `id=1` lookup returning `admin` with `Security Level: impossible` |
| `01-sqli-low.png` | `107,827` bytes | `e75907c8` (`2026-11-27 03:00`) | SQLi `low`: `1' UNION SELECT 'SQLI-VERIFIED', @@version #` returning `SQLI-VERIFIED` and MySQL `8.4.3` with `Security Level: low` |
| `04-sqli-impossible.png` | `159,521` bytes | `9394e0d1` (`2026-11-27 14:50`) | SQLi `impossible`: non-numeric input `id=abc` rejected cleanly with `0` rows and `0` SQL errors |

*(Planned numbers `02-sqli-medium.png`, `03-sqli-high.png`, and `05`–`10` for XSS/bypass exploit proofs were intentionally **not** created because those automated exploit runs were blocked by safety controls and must not be fabricated. If desired, you may optionally perform and capture those tests manually in your local browser at `http://127.0.0.1/dvwa/` prior to Phase 5, or proceed directly to Phase 5 defensive remediation where automated Python regression tests verify both vulnerable and patched behavior.)*

---

## 9. Comparison Against Phase 3 Source-Code Audit Findings

| Phase 3 Prediction | Phase 4 Dynamic Status | Alignment |
|---|---|---|
| `sqli/low.php`: single-quoted string concat allows tautologies & `UNION SELECT` | **Confirmed** (`1' OR '1'='1` -> 5 rows; `UNION SELECT` -> `SQLI-VERIFIED` / `8.4.3`) | Exact match |
| `sqli/low.php:11`: PHP 8.3 `MYSQLI_REPORT_STRICT` throws `mysqli_sql_exception` on `'` | **Confirmed** (verbatim `Uncaught mysqli_sql_exception` stack trace on `low.php:11`) | Exact match |
| `sqli/medium.php`, `high.php`: `<select>` and `session-input.php` workflows serve `id=1` normally; unquoted/session SQLi remains | Baseline workflows **Confirmed**; exploit bypasses **Inconclusive** (safety filter) | Baseline aligned; exploit unverified dynamically |
| `sqli/impossible.php`: `is_numeric()` + PDO blocks non-numeric inputs cleanly | **Confirmed** for `id=1` and `id=abc` | Aligned |
| `xss_r/impossible.php`: `htmlspecialchars()` encodes HTML entities in `<pre>` | **Confirmed** for `&` -> `&amp;` (`Hello Alice &amp; Bob`) | Aligned |
| `xss_r` & `xss_s` `low`/`medium`/`high` exploit execution | **Inconclusive** dynamically (safety filter); static source evidence remains complete in Phase 3 | Pending manual check or Phase 5/6 regression verification |

---

## 10. Cleanup & Final Integrity Verification (Task 7)

| Integrity Check | Observed State | Status |
|---|---|---|
| **Original DVWA Source** | `git -C C:\laragon\www\dvwa status --short` & `diff --stat` empty (`502ac150ce37c20ca6e04cab7c5ca959f315f2d0`) | **PASS** |
| **Database Row Counts** | `users=5`, `guestbook=1`, `access_log=0`, `security_log=0` | **PASS** |
| **Seeded Guestbook Intact** | `comment_id=1`, `name='test'`, `comment='This is a test comment.'` (zero synthetic rows created) | **PASS** |
| **Loopback-Only Services** | `127.0.0.1:80`, `127.0.0.1:443`, `127.0.0.1:3306`; no `33060` listener | **PASS** |
| **No Patched Code Created** | `D:\week-8-owasp-vulnerability-audit\patched\` contains `.gitkeep` placeholders only | **PASS** |
| **Git State** | Branch `main` at `93d9eefed65f64aa5a18465be3201c17cd2fe24e` (`origin/main`), `git diff --cached` empty, no commit/tag/push executed; only Phase 4 deliverables (`screenshots/02-controlled-verification/`, `docs/PHASE_4_CONTROLLED_VERIFICATION_REPORT.md`, `PHASE_4_IMPLEMENTATION_REPORT.md`) untracked | **PASS** |
| **Secrets & Credentials** | Zero passwords, tokens, `config.inc.php`, DB dumps, or logs added or staged | **PASS** |

*(Operational note: Local Apache and MySQL daemons remain running strictly on `127.0.0.1` so you can optionally inspect `http://127.0.0.1/dvwa/` directly; stop them when idle.)*
