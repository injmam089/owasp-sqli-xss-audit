# Security Policy & Controlled Sandbox Rules

## 1. Authorized Scope

This repository documents an educational **OWASP Top 10 (2021) Vulnerability Audit & Defensive Code Remediation** capstone completed for the GetIntern 8-Week Cybersecurity Internship.

- **Permitted Target:** Strictly local, isolated lab instances running on loopback (`127.0.0.1`) inside the developer's own controlled workstation.
- **Strictly Prohibited:** Scanning, probing, exploiting, or running any proof-of-concept payloads from this repository against public websites, third-party networks, shared hosts, or unauthorized systems.

## 2. Sandbox Isolation Controls

All local lab testing adheres to the following mandatory isolation safeguards:

1. **Loopback-Only Binding:** Apache (`127.0.0.1:80`, `127.0.0.1:443`) and MySQL (`127.0.0.1:3306`, `bind-address=127.0.0.1`, `mysqlx=0`) bind strictly to loopback and are never exposed on `0.0.0.0`, LAN interfaces, tunnels, or public hosting.
2. **Scoped Database Privileges:** The intentionally vulnerable DVWA instance connects via a dedicated `dvwa` database account granted privileges only on `dvwa.*`—never the `root` superuser and never with global `FILE` or `SUPER` privileges.
3. **Separation of Vulnerable and Patched Code:** Intentionally vulnerable DVWA demonstrations remain isolated in the local DVWA sandbox; remediated defensive code lives separately in `patched/` and targets its own dedicated schema.
4. **Non-Destructive Proof-of-Concepts:** All SQLi and XSS test vectors used in this project are benign, read-only, or harmless DOM indicators (`alert(document.domain)` / metadata checks). Destructive DDL/DML, filesystem writes, and OS command payloads are excluded.
5. **Service Lifecycle Hygiene:** Local Apache and MySQL services should be stopped whenever lab audit or verification sessions are not actively running.

## 3. Credential & Secret Hygiene

- Live database passwords and runtime config files (`config/config.inc.php`, `config/config.inc.php.bak`, `patched/config/database.php`, `.env`) are excluded via `.gitignore` and must never be committed.
- Configuration examples and SQL provisioning templates use placeholders only.
- Do not include real personal data, production credentials, or sensitive host identifiers in logs, reports, or screenshots.
