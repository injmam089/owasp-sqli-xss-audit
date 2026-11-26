# Local Lab Provisioning Documentation (Laragon + DVWA)

This document records the verified local sandbox configuration and provisioning steps used for Phase 2 of the Week 8 OWASP Vulnerability Audit Capstone.

---

## 1. Verified Local Environment

| Component | Version / Detail | Binding / Location |
|---|---|---|
| **OS** | Windows 11 | Local workstation |
| **Stack Manager** | Laragon | `C:\laragon\` |
| **Web Server** | Apache `2.4.71` (`Win64-VS18`) | `127.0.0.1:80`, `127.0.0.1:443` |
| **PHP Runtime** | PHP `8.3.37` (ZTS VC16 x64, `mod_php`) | `C:\laragon\bin\php\php-8.3.37-Win32-vs16-x64\` |
| **Database** | MySQL `8.4.3` Community Server (GPL) | `127.0.0.1:3306` (`mysqlx=0`, no `33060` listener) |
| **DVWA Target** | `https://github.com/digininja/DVWA.git` (`502ac15`) | `C:\laragon\www\dvwa\` (`http://127.0.0.1/dvwa/`) |
| **Mailpit** | Stopped | No listener on `8025` / `1025` |

---

## 2. Network & Service Isolation Verification

Verified in `C:\laragon\bin\apache\httpd-2.4.71-261112-Win64-VS18\conf\httpd.conf`, `C:\laragon\etc\apache2\httpd-ssl.conf`, and `C:\laragon\bin\mysql\mysql-8.4.3-winx64\my.ini`:

- Apache HTTP listens exclusively on `127.0.0.1:80` (`DocumentRoot "C:/laragon/www"`).
- Apache HTTPS listens exclusively on `127.0.0.1:443` (note: no SSL `<VirtualHost>` is configured; local testing uses `http://127.0.0.1/dvwa/`).
- MySQL sets `bind-address=127.0.0.1`, `port=3306`, `mysqlx=0`, and `local_infile=OFF`.
- No LAN exposure, port forwarding, or tunneling is configured.

---

## 3. Dedicated MySQL Database & Scoped User Provisioning

Because MySQL `8.4.3` disables `mysql_native_password` (`caching_sha2_password` is active) and PHP `8.3.37` (`mysqlnd 8.3.37`) supports `caching_sha2_password` natively, DVWA is provisioned with a dedicated `dvwa` database and scoped `dvwa` account—never `root`.

**Template SQL executed locally (replace `<LOCAL_STRONG_PASSWORD>` with an unshared local password):**

```sql
CREATE DATABASE IF NOT EXISTS `dvwa`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'dvwa'@'127.0.0.1'
  IDENTIFIED WITH caching_sha2_password BY '<LOCAL_STRONG_PASSWORD>';

CREATE USER IF NOT EXISTS 'dvwa'@'localhost'
  IDENTIFIED WITH caching_sha2_password BY '<LOCAL_STRONG_PASSWORD>';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER,
      CREATE TEMPORARY TABLES, LOCK TABLES
  ON `dvwa`.* TO 'dvwa'@'127.0.0.1';

GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, REFERENCES, INDEX, ALTER,
      CREATE TEMPORARY TABLES, LOCK TABLES
  ON `dvwa`.* TO 'dvwa'@'localhost';

FLUSH PRIVILEGES;
```

**Security Notes:**
- Only database-scoped privileges on `dvwa.*` are granted (`GRANT USAGE ON *.*` confers zero global privileges).
- Global privileges such as `FILE`, `SUPER`, `SHUTDOWN`, `PROCESS`, and `GRANT OPTION` are explicitly excluded.
- Global Laragon `my.ini` (`secure-file-priv=""`, `root@localhost`) and `php.ini` settings were left unchanged in Phase 2 per project scope rules; compensating DB user scoping protects DVWA from `FILE` abuse.

---

## 4. DVWA Runtime Configuration (`config/config.inc.php`)

1. Copied `C:\laragon\www\dvwa\config\config.inc.php.dist` to `C:\laragon\www\dvwa\config\config.inc.php` (leaving all tracked upstream DVWA source files untouched).
2. Configured the dedicated local password in `$_DVWA['db_password']`, keeping:
   - `$DBMS = 'MySQL'`
   - `$_DVWA['db_server'] = '127.0.0.1'`
   - `$_DVWA['db_database'] = 'dvwa'`
   - `$_DVWA['db_user'] = 'dvwa'`
   - `$_DVWA['db_port'] = '3306'`
   - `$_DVWA['default_security_level'] = 'impossible'`
   - `$_DVWA['disable_authentication'] = false`
3. Confirmed `config/config.inc.php` and `config/config.inc.php.bak` are ignored by DVWA's `.gitignore` (`git -C C:\laragon\www\dvwa status` remains clean).

---

## 5. Known PHP 8.3.37 + MySQL 8.4.3 Compatibility Notes (Unmodified DVWA)

- **No `mysql_native_password` required:** Ignore legacy `README.md` advice to enable `mysql_native_password`; PHP `8.3.37` `mysqlnd` works out of the box with MySQL `8.4.3` `caching_sha2_password`.
- **PHP `8.3.37` `MYSQLI_REPORT_STRICT` (`report_mode = 3`):** Unhandled `mysqli_sql_exception` fatal errors occur if malformed SQL triggers an exception in legacy `mysqli_query(...) or die(...)` calls (observed in `vulnerabilities/sqli/source/{low,medium,high}.php` and `login.php`), or if `login.php` is visited before `dvwa` DB initialization. Original DVWA source files are intentionally preserved unmodified; this behavior is documented as part of the audit baseline.
- **Optional Labs Out of Scope:** `allow_url_include = Off` (deprecated in PHP 7.4+) and missing `vulnerabilities/api/vendor` Composer files only affect File Inclusion (RFI) and API labs, not SQLi, Reflected XSS, or Stored XSS.
