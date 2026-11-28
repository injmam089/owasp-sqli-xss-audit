<?php

declare(strict_types=1);

require_once __DIR__ . '/config/security_headers.php';
require_once __DIR__ . '/config/db_connect.php';
require_once __DIR__ . '/lib/validation.php';
require_once __DIR__ . '/lib/encoding.php';

/**
 * SQL Injection (CWE-89) Remediation Example
 *
 * Defenses applied:
 *   1. Strict server-side positive integer validation (rejects strings, floats, SQL fragments, arrays).
 *   2. Native PDO prepared statements (ATTR_EMULATE_PREPARES => false) with typed PDO::PARAM_INT binding.
 *   3. Generic exception handling that logs privately without exposing SQL errors or stack traces.
 *   4. Context-aware HTML encoding on all rendered database columns.
 */

/**
 * Fetch a single non-sensitive user profile by validated integer ID.
 *
 * @return ?array{user_id: int, first_name: string, last_name: string}
 */
function lookup_user_by_id(PDO $pdo, int $userId): ?array
{
    $stmt = $pdo->prepare(
        'SELECT user_id, first_name, last_name FROM users WHERE user_id = :id LIMIT 1'
    );
    $stmt->bindValue(':id', $userId, PDO::PARAM_INT);
    $stmt->execute();

    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!is_array($row)) {
        return null;
    }

    return [
        'user_id'    => (int) $row['user_id'],
        'first_name' => (string) $row['first_name'],
        'last_name'  => (string) $row['last_name'],
    ];
}

/**
 * Process a user lookup request cleanly, separating validation from DB access.
 *
 * @param array<string, mixed> $queryParams
 * @return array{status: int, error: ?string, record: ?array{user_id: int, first_name: string, last_name: string}, raw_display: string}
 */
function handle_sqli_lookup(array $queryParams, callable $pdoFactory): array
{
    if (!array_key_exists('id', $queryParams)) {
        return ['status' => 200, 'error' => null, 'record' => null, 'raw_display' => ''];
    }

    $rawInput = $queryParams['id'];
    $rawDisplay = is_string($rawInput) ? $rawInput : '';

    $validation = validate_positive_int($rawInput);
    if (!$validation['ok']) {
        return ['status' => 400, 'error' => $validation['error'], 'record' => null, 'raw_display' => $rawDisplay];
    }

    try {
        /** @var PDO $pdo */
        $pdo = $pdoFactory();
        $record = lookup_user_by_id($pdo, (int) $validation['value']);
        if ($record === null) {
            return ['status' => 404, 'error' => 'No matching user found for that ID.', 'record' => null, 'raw_display' => (string) $validation['value']];
        }
        return ['status' => 200, 'error' => null, 'record' => $record, 'raw_display' => (string) $validation['value']];
    } catch (Throwable $e) {
        error_log('[patched/sqli_patched] Database lookup error: ' . $e->getMessage());
        return [
            'status'      => 500,
            'error'       => 'Unable to complete the lookup right now. Please check local database configuration.',
            'record'      => null,
            'raw_display' => (string) $validation['value'],
        ];
    }
}

/**
 * Render HTML output for the user lookup endpoint using context-aware encoding.
 *
 * @param array{status: int, error: ?string, record: ?array{user_id: int, first_name: string, last_name: string}, raw_display: string} $result
 */
function render_sqli_view(array $result): string
{
    $safeInput = encode_html($result['raw_display']);
    $body = <<<HTML
<p class="meta">Uses strict positive integer validation, PDO prepared statements (emulation disabled), and least-privilege DB access.</p>
<form method="GET" action="sqli_patched.php" autocomplete="off">
    <label for="id">User ID (positive integer):</label>
    <input type="text" id="id" name="id" value="{$safeInput}" maxlength="10" inputmode="numeric" required>
    <br>
    <button type="submit">Lookup User</button>
</form>
HTML;

    if ($result['error'] !== null) {
        $body .= '<div class="notice notice-error" role="alert">' . encode_html($result['error']) . '</div>';
    } elseif ($result['record'] !== null) {
        $rec = $result['record'];
        $body .= '<div class="result-box">'
            . 'ID: ' . encode_html((string) $rec['user_id']) . "\n"
            . 'First name: ' . encode_html($rec['first_name']) . "\n"
            . 'Surname: ' . encode_html($rec['last_name'])
            . '</div>';
    }

    return render_patched_page('SQL Injection Remediation (PDO)', $body);
}

// Execute HTTP controller only when invoked directly via web SAPI.
if (isset($_SERVER['REQUEST_METHOD']) && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    patched_apply_runtime_hardening();
    $result = handle_sqli_lookup($_GET, static fn(): PDO => patched_get_pdo());
    http_response_code($result['status']);
    echo render_sqli_view($result);
}
