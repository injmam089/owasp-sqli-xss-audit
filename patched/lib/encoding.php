<?php

declare(strict_types=1);

/**
 * Context-aware output encoding helpers and shared page shell renderer.
 */

/**
 * Encode text safely for HTML body and double/single-quoted HTML attribute contexts.
 * Explicitly enforces ENT_QUOTES | ENT_SUBSTITUTE and UTF-8 regardless of PHP defaults.
 */
function encode_html(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Encode data safely for embedding inside an inline JavaScript data literal.
 */
function encode_js_value(mixed $value): string
{
    return json_encode(
        $value,
        JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR
    );
}

/**
 * Validate and normalize an HTTP/HTTPS URL before placing it inside href/src.
 * Rejects dangerous schemes such as javascript:, data:, or vbscript:.
 */
function sanitize_http_url(string $url): ?string
{
    $trimmed = trim($url);
    if ($trimmed === '' || preg_match('/[\x00-\x20\x7F]/', $trimmed) === 1) {
        return null;
    }

    $parts = parse_url($trimmed);
    if ($parts === false || !isset($parts['scheme'], $parts['host'])) {
        return null;
    }

    $scheme = strtolower($parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }

    return $trimmed;
}

/**
 * Render the shared HTML page chrome for all patched examples.
 */
function render_patched_page(string $pageTitle, string $contentHtml): string
{
    $safeTitle = encode_html($pageTitle);

    return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{$safeTitle} — Week 8 Patched Reference</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
    <main class="container">
        <nav class="topbar" aria-label="Patched Lab Navigation">
            <a href="index.php">Overview</a>
            <a href="sqli_patched.php">SQLi Patched</a>
            <a href="xss_reflected_patched.php">Reflected XSS Patched</a>
            <a href="xss_stored_patched.php">Stored XSS Patched</a>
        </nav>
        <h1>{$safeTitle}</h1>
        {$contentHtml}
    </main>
</body>
</html>
HTML;
}
