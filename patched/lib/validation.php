<?php

declare(strict_types=1);

/**
 * Strict server-side input validation helpers.
 * All functions reject arrays/objects safely (preventing PHP 8.x TypeErrors)
 * and enforce positive allow-list/range checks without altering valid characters.
 */

/**
 * Validate a strict positive base-10 integer identifier.
 * Rejects floats ("1.5"), scientific notation ("1e2"), signs ("+1", "-1"),
 * leading zeros, whitespace, and SQL fragments.
 *
 * @return array{ok: bool, value: ?int, error: ?string}
 */
function validate_positive_int(mixed $raw, int $min = 1, int $max = 2147483647): array
{
    if (is_int($raw)) {
        if ($raw < $min || $raw > $max) {
            return ['ok' => false, 'value' => null, 'error' => "User ID must be between {$min} and {$max}."];
        }
        return ['ok' => true, 'value' => $raw, 'error' => null];
    }

    if (!is_string($raw)) {
        return ['ok' => false, 'value' => null, 'error' => 'Invalid User ID format. Enter a positive whole number.'];
    }

    // Strict base-10 positive digits only; do not coerce floats or "1 OR 1=1".
    if (preg_match('/\A[1-9][0-9]{0,9}\z/', $raw) !== 1) {
        return ['ok' => false, 'value' => null, 'error' => 'Invalid User ID. Only positive numeric digits are allowed.'];
    }

    $parsed = filter_var($raw, FILTER_VALIDATE_INT, [
        'options' => ['min_range' => $min, 'max_range' => $max],
    ]);

    if ($parsed === false) {
        return ['ok' => false, 'value' => null, 'error' => "User ID must be between {$min} and {$max}."];
    }

    return ['ok' => true, 'value' => $parsed, 'error' => null];
}

/**
 * Validate a UTF-8 text string for length and control-character safety while
 * preserving legitimate punctuation (<, >, &, ', ") for render-time encoding.
 *
 * @return array{ok: bool, value: ?string, error: ?string}
 */
function validate_text_input(
    mixed $raw,
    string $fieldLabel,
    int $minLen = 1,
    int $maxLen = 100,
    bool $allowNewlines = false
): array {
    if (!is_string($raw)) {
        return ['ok' => false, 'value' => null, 'error' => "{$fieldLabel} must be a valid text string."];
    }

    if (!mb_check_encoding($raw, 'UTF-8')) {
        return ['ok' => false, 'value' => null, 'error' => "{$fieldLabel} contains invalid UTF-8 bytes."];
    }

    // Reject NUL and non-printable ASCII control characters.
    $controlPattern = $allowNewlines
        ? '/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/'
        : '/[\x00-\x1F\x7F]/';

    if (preg_match($controlPattern, $raw) === 1) {
        return ['ok' => false, 'value' => null, 'error' => "{$fieldLabel} contains unsupported control characters."];
    }

    $normalized = trim($raw);
    $length = mb_strlen($normalized, 'UTF-8');

    if ($length < $minLen) {
        return ['ok' => false, 'value' => null, 'error' => "{$fieldLabel} cannot be empty."];
    }

    if ($length > $maxLen) {
        return ['ok' => false, 'value' => null, 'error' => "{$fieldLabel} must not exceed {$maxLen} characters."];
    }

    return ['ok' => true, 'value' => $normalized, 'error' => null];
}
