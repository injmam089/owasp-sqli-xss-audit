<?php

declare(strict_types=1);

require_once __DIR__ . '/config/security_headers.php';
require_once __DIR__ . '/lib/validation.php';
require_once __DIR__ . '/lib/encoding.php';

/**
 * Reflected Cross-Site Scripting (CWE-79) Remediation Example
 *
 * Defenses applied:
 *   1. Strict server-side type, UTF-8, control-character, and length validation.
 *   2. Explicit context-aware output encoding: htmlspecialchars(..., ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').
 *   3. Untrusted data rendered solely in HTML body/attribute text (never inside JS/CSS/URL sinks).
 *   4. Strict Content-Security-Policy (script-src 'self') and X-Content-Type-Options: nosniff.
 */

/**
 * Validate and prepare the reflected greeting response.
 *
 * @param array<string, mixed> $queryParams
 * @return array{status: int, error: ?string, greeting_name: ?string, raw_display: string}
 */
function handle_reflected_xss(array $queryParams): array
{
    if (!array_key_exists('name', $queryParams)) {
        return ['status' => 200, 'error' => null, 'greeting_name' => null, 'raw_display' => ''];
    }

    $rawInput = $queryParams['name'];
    $rawDisplay = is_string($rawInput) ? $rawInput : '';

    $validation = validate_text_input($rawInput, 'Name', 1, 100, false);
    if (!$validation['ok']) {
        return [
            'status'        => 400,
            'error'         => $validation['error'],
            'greeting_name' => null,
            'raw_display'   => $rawDisplay,
        ];
    }

    return [
        'status'        => 200,
        'error'         => null,
        'greeting_name' => $validation['value'],
        'raw_display'   => (string) $validation['value'],
    ];
}

/**
 * Render the HTML response with context-aware encoding at every sink.
 *
 * @param array{status: int, error: ?string, greeting_name: ?string, raw_display: string} $result
 */
function render_reflected_xss_view(array $result): string
{
    $safeInput = encode_html($result['raw_display']);
    $body = <<<HTML
<p class="meta">Uses strict UTF-8 string validation, explicit ENT_QUOTES | ENT_SUBSTITUTE HTML encoding, and strict CSP headers.</p>
<form method="GET" action="xss_reflected_patched.php" autocomplete="off">
    <label for="name">Your Name (1–100 characters):</label>
    <input type="text" id="name" name="name" value="{$safeInput}" maxlength="100" required>
    <br>
    <button type="submit">Submit</button>
</form>
HTML;

    if ($result['error'] !== null) {
        $body .= '<div class="notice notice-error" role="alert">' . encode_html($result['error']) . '</div>';
    } elseif ($result['greeting_name'] !== null) {
        $body .= '<pre class="result-box">Hello ' . encode_html($result['greeting_name']) . '</pre>';
    }

    return render_patched_page('Reflected XSS Remediation', $body);
}

if (isset($_SERVER['REQUEST_METHOD']) && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    patched_apply_runtime_hardening();
    $result = handle_reflected_xss($_GET);
    http_response_code($result['status']);
    echo render_reflected_xss_view($result);
}
