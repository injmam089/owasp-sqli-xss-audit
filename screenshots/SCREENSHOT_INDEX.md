# Screenshot & Verification Evidence Index

All `11` PNG screenshots in this repository are genuine, unedited `1280x900` captures taken directly from the local `127.0.0.1` environment (`http://127.0.0.1/dvwa/` and `http://127.0.0.1:8088/`). Existing directories and filenames are preserved so all Phase 4 and Phase 6 report references remain valid. Raw plain-text verification logs are listed separately from image screenshots in Section 4.

---

## 1. Lab Setup & Provisioning Screenshots (`screenshots/01-lab-setup/`)

| Filename & Path | Phase | What It Visibly Demonstrates | Verification Claim Supported |
|---|---|---|---|
| `01-dvwa-setup-check.png` (`screenshots/01-lab-setup/01-dvwa-setup-check.png`) | Phase 2 | Pre-initialization DVWA `setup.php` screen showing PHP `8.3.37`, `gd`/`mysqli`/`pdo_mysql` installed, `mod_rewrite` enabled, writable `config/` & `uploads/`, and DB target `dvwa` on `127.0.0.1:3306` | Localhost-only DVWA stack readiness and dedicated `dvwa` DB user configuration |
| `02-dvwa-db-initialized.png` (`screenshots/01-lab-setup/02-dvwa-db-initialized.png`) | Phase 2 | Post-initialization `setup.php` confirmation showing `Database has been created.`, table creation (`users`, `access_log`, `security_log`, `guestbook`), `config.inc.php.bak` creation, and `Setup successful!` | Clean DVWA schema initialization via `caching_sha2_password` on MySQL `8.4.3` |
| `03-dvwa-login-home.png` (`screenshots/01-lab-setup/03-dvwa-login-home.png`) | Phase 2 | Authenticated DVWA Home page (`Welcome to Damn Vulnerable Web Application!`) rendered after signing in as `admin` | Verified DVWA login flow and authenticated session state |
| `04-dvwa-security-levels.png` (`screenshots/01-lab-setup/04-dvwa-security-levels.png`) | Phase 2 | DVWA `security.php` confirmation (`Security level set to impossible`) and `Security Level: impossible` in System Info (captured at the end of sequentially verifying `low`, `medium`, `high`, and `impossible`) | Verified security-level switching and `impossible` state active |

---

## 2. Controlled Local Verification Screenshots (`screenshots/02-controlled-verification/`)

| Filename & Path | Phase | What It Visibly Demonstrates | Verification Claim Supported |
|---|---|---|---|
| `00-baseline-sqli-impossible-id1.png` (`screenshots/02-controlled-verification/00-baseline-sqli-impossible-id1.png`) | Phase 4 | Fresh baseline lookup (`id=1`) on `vulnerabilities/sqli/` with `Security Level: impossible` returning `ID: 1 / First name: admin / Surname: admin` | Normal lookup functionality verified at `impossible` baseline |
| `01-sqli-low.png` (`screenshots/02-controlled-verification/01-sqli-low.png`) | Phase 4 | SQLi `low` (`Security Level: low`) showing `ID: 1' UNION SELECT 'SQLI-VERIFIED', @@version #` returning `First name: SQLI-VERIFIED / Surname: 8.4.3` alongside `admin` | Dynamic evidence of `CWE-89` query manipulation on DVWA `low` (captured earlier in session via `e75907c8`) |
| `04-sqli-impossible.png` (`screenshots/02-controlled-verification/04-sqli-impossible.png`) | Phase 4 | Top viewport of `vulnerabilities/sqli/` after submitting non-numeric `id=abc` at `impossible` level (confirmed via browser subagent `9394e0d1`: `0` `<pre>` result rows and `0` SQL error strings; `#system_info` sits below the `y=0` scroll fold) | Verified defensive rejection of non-numeric input at `impossible` level without SQL errors |

> **Honest Coverage Note:** Planned exploit screenshots (`02-sqli-medium.png`, `03-sqli-high.png`, and `05`–`10` for Reflected/Stored XSS) do **not** exist because automated browser/model safety controls (`REFUSED / POLICY_REFUSAL_UNSAFE_CONTENT` and Gemini content filters) blocked active exploit inputs. Those cases are documented honestly as **Inconclusive** in [PHASE_4_CONTROLLED_VERIFICATION_REPORT.md](../docs/PHASE_4_CONTROLLED_VERIFICATION_REPORT.md).

---

## 3. Final Remediation Verification Screenshots (`screenshots/05-verification/`)

| Filename & Path | Phase | What It Visibly Demonstrates | Verification Claim Supported |
|---|---|---|---|
| `01-sqli-patched-valid.png` (`screenshots/05-verification/01-sqli-patched-valid.png`) | Phase 6 | `http://127.0.0.1:8088/sqli_patched.php` with `1` in the input box and styled result box showing `ID: 1 / First name: Alice / Surname: Admin` | Legitimate user lookup works cleanly under PDO prepared statements and external CSS (`style-src 'self'`) |
| `02-sqli-patched-rejected.png` (`screenshots/05-verification/02-sqli-patched-rejected.png`) | Phase 6 | `http://127.0.0.1:8088/sqli_patched.php` after submitting `abc`, displaying the red validation alert `Invalid User ID. Only positive numeric digits are allowed.` with `0` rows | Server-side positive integer validation rejects malformed input cleanly without SQL errors |
| `03-xss-reflected-patched.png` (`screenshots/05-verification/03-xss-reflected-patched.png`) | Phase 6 | `http://127.0.0.1:8088/xss_reflected_patched.php` with `<b>Alice</b> & "Bob"` in the input box and `Hello <b>Alice</b> & "Bob"` rendered as inert literal text inside `<pre class="result-box">` (no bold rendering) | Context-aware UTF-8 HTML entity encoding prevents markup execution in HTML body and attribute contexts |
| `04-xss-stored-patched.png` (`screenshots/05-verification/04-xss-stored-patched.png`) | Phase 6 | `http://127.0.0.1:8088/xss_stored_patched.php` after `GET` reload displaying the seeded `test` row and synthetic `Name: O'Reilly & <i>Test</i>` / `Message: Synthetic "entry" & <b>safe</b>` as literal plain text without italic/bold rendering | Canonical DB storage + single-pass render-time HTML encoding preserves punctuation and blocks stored markup rendering across reloads |

---

## 4. Raw Plain-Text Verification Logs (`screenshots/05-verification/` & `tests/results/`)

> These files are raw plain-text command/test outputs (not image screenshots) retained alongside the Phase 6 evidence:

| Filename & Path | Phase | Contents | Verification Claim Supported |
|---|---|---|---|
| `05-automated-regression-results.txt` (`screenshots/05-verification/05-automated-regression-results.txt`, mirrored from `tests/results/regression_report.txt`) | Phase 6 | Complete output of `php tests/run_regression_suite.php` (`total=39, passed=39, failed=0, skipped=0`) | Automated HTTP, DOM, PDO, input-validation, CSRF, and exception-masking verification |
| `06-http-security-headers.txt` (`screenshots/05-verification/06-http-security-headers.txt`, mirrored from `tests/results/http_headers.txt`) | Phase 6 | Raw `curl -D -` HTTP/1.1 headers across all patched endpoints including `400` responses | Delivery of `CSP`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Cache-Control`, `HttpOnly`, and `SameSite=Lax` |
| `regression_report.json` (`tests/results/regression_report.json`) | Phase 6 | Structured JSON record of all 39 automated test assertions | Machine-readable audit record of Phase 6 automated tests |

---

## 5. Obsolete Phase 2 Placeholders (Recommended Cleanup)

The empty placeholder files `screenshots/02-sqli/.gitkeep`, `screenshots/03-xss-reflected/.gitkeep`, and `screenshots/04-xss-stored/.gitkeep` remain unused from Phase 2 because Phase 4 and Phase 6 organized captures into `02-controlled-verification/` and `05-verification/`. They remain untouched pending user approval for `git rm`.
