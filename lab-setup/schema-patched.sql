-- Isolated schema for patched reference applications (`dvwa_patched`).
-- Completely separate from the unmodified `dvwa` lab database.
-- No sensitive password hashes or credentials are stored in this schema.

CREATE DATABASE IF NOT EXISTS `dvwa_patched`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `dvwa_patched`;

CREATE TABLE IF NOT EXISTS `users` (
  `user_id` INT UNSIGNED NOT NULL,
  `first_name` VARCHAR(50) NOT NULL,
  `last_name` VARCHAR(50) NOT NULL,
  `username` VARCHAR(30) NOT NULL,
  PRIMARY KEY (`user_id`),
  UNIQUE KEY `uq_users_username` (`username`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `users` (`user_id`, `first_name`, `last_name`, `username`) VALUES
  (1, 'Alice', 'Admin', 'alice_demo'),
  (2, 'Gordon', 'Brown', 'gordonb'),
  (3, 'Hack', 'Me', 'demo1337'),
  (4, 'Pablo', 'Picasso', 'pablo'),
  (5, 'Bob', 'Smith', 'smithy')
ON DUPLICATE KEY UPDATE
  `first_name` = VALUES(`first_name`),
  `last_name` = VALUES(`last_name`);

CREATE TABLE IF NOT EXISTS `guestbook` (
  `comment_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `name` VARCHAR(100) NOT NULL,
  `comment` VARCHAR(300) NOT NULL,
  `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`comment_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO `guestbook` (`comment_id`, `name`, `comment`) VALUES
  (1, 'test', 'This is a seeded baseline entry.')
ON DUPLICATE KEY UPDATE
  `name` = VALUES(`name`),
  `comment` = VALUES(`comment`);
