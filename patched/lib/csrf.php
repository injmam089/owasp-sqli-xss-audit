<?php

declare(strict_types=1);

require_once __DIR__ . '/encoding.php';

/**
 * Cryptographic Anti-CSRF token generation and constant-time verification.
 */

/**
 * Return the active session CSRF token, generating a 256-bit random token if unset.
 */
function csrf_token(): string
{
    if (!isset($_SESSION['patched_csrf_token']) || !is_string($_SESSION['patched_csrf_token'])) {
        $_SESSION['patched_csrf_token'] = bin2hex(random_bytes(32));
    }

    return $_SESSION['patched_csrf_token'];
}

/**
 * Render an HTML-encoded hidden CSRF token form input.
 */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . encode_html(csrf_token()) . '">';
}

/**
 * Verify a submitted CSRF token against the session token in constant time
 * and rotate the token upon valid POST submission.
 */
function verify_csrf_token(mixed $submitted): bool
{
    if (!is_string($submitted) || $submitted === '') {
        return false;
    }

    $expected = $_SESSION['patched_csrf_token'] ?? '';
    if (!is_string($expected) || $expected === '') {
        return false;
    }

    $valid = hash_equals($expected, $submitted);
    if ($valid) {
        $_SESSION['patched_csrf_token'] = bin2hex(random_bytes(32));
    }

    return $valid;
}
