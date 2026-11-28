-- Least-privilege local MySQL 8.4 account template for `patched/` endpoints.
-- Replace `CHANGE_ME_LOCAL_ONLY` with a strong random local password before running.
-- Never commit real credentials into version control.

CREATE USER IF NOT EXISTS 'dvwa_patched_app'@'127.0.0.1'
  IDENTIFIED WITH caching_sha2_password BY 'CHANGE_ME_LOCAL_ONLY';

CREATE USER IF NOT EXISTS 'dvwa_patched_app'@'localhost'
  IDENTIFIED WITH caching_sha2_password BY 'CHANGE_ME_LOCAL_ONLY';

-- Principle of least privilege: table-level read/append only on `dvwa_patched`.
-- Excludes UPDATE, DELETE, DROP, ALTER, CREATE, FILE, SUPER, and access to `dvwa`.
GRANT SELECT ON `dvwa_patched`.`users` TO 'dvwa_patched_app'@'127.0.0.1';
GRANT SELECT, INSERT ON `dvwa_patched`.`guestbook` TO 'dvwa_patched_app'@'127.0.0.1';

GRANT SELECT ON `dvwa_patched`.`users` TO 'dvwa_patched_app'@'localhost';
GRANT SELECT, INSERT ON `dvwa_patched`.`guestbook` TO 'dvwa_patched_app'@'localhost';

FLUSH PRIVILEGES;
