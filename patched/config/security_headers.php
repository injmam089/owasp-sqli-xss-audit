<?php

declare(strict_types=1);

/**
 * Runtime PHP hardening and defense-in-depth HTTP security headers.
 * Overrides permissive global php.ini settings (e.g., display_errors=On in lab)
 * so patched endpoints never leak internal paths, SQL text, or stack traces.
 */

/**
 * Apply hardened PHP runtime directives and emit security HTTP response headers.
 */
function patched_apply_runtime_hardening(): void
{
    // Suppress error output to clients while preserving server-side error logging.
    ini_set('display_errors', '0');
    ini_set('display_startup_errors', '0');
    ini_set('log_errors', '1');

    if (PHP_SAPI === 'cli' || headers_sent()) {
        return;
    }

    header_remove('X-Powered-By');
    header('Content-Type: text/html; charset=UTF-8');
    header(
        "Content-Security-Policy: default-src 'self'; script-src 'self'; "
        . "style-src 'self'; object-src 'none'; base-uri 'self'; "
        . "frame-ancestors 'none'; form-action 'self'"
    );
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cache-Control: no-store, no-cache, must-revalidate');
}

/**
 * Start a hardened PHP session with strict mode, HttpOnly, and SameSite=Lax cookies.
 */
function patched_start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    // Reject uninitialized session IDs to prevent session fixation.
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.cookie_httponly', '1');

    $isHttps = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => $isHttps,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
}
