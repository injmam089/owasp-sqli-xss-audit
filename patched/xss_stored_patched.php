<?php

declare(strict_types=1);

require_once __DIR__ . '/config/security_headers.php';
require_once __DIR__ . '/config/db_connect.php';
require_once __DIR__ . '/lib/validation.php';
require_once __DIR__ . '/lib/encoding.php';
require_once __DIR__ . '/lib/csrf.php';

/**
 * Stored Cross-Site Scripting (CWE-79) Remediation Example
 *
 * Defenses applied:
 *   1. Server-side length & UTF-8 validation matching DB column bounds (name <= 100, message <= 300).
 *   2. No input-time HTML escaping or denylist mangling — preserves legitimate punctuation cleanly.
 *   3. Parameterized PDO INSERT and SELECT queries (no string concatenation or mysqli_real_escape_string).
 *   4. Single-pass context-aware HTML encoding (ENT_QUOTES | ENT_SUBSTITUTE, UTF-8) at render time.
 *   5. CSPRNG Anti-CSRF token validation and hardened session cookies (HttpOnly, SameSite=Lax).
 */

/**
 * Persist a validated guestbook entry using a prepared statement.
 * Raw validated text is stored directly so legitimate quotes/ampersands are never double-encoded.
 */
function add_guestbook_entry(PDO $pdo, string $name, string $message): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO guestbook (name, comment) VALUES (:name, :comment)'
    );
    $stmt->bindValue(':name', $name, PDO::PARAM_STR);
    $stmt->bindValue(':comment', $message, PDO::PARAM_STR);
    $stmt->execute();
}

/**
 * Retrieve all stored guestbook rows (still treated as untrusted until encoded at output).
 *
 * @return array<int, array{comment_id: int, name: string, comment: string}>
 */
function get_guestbook_entries(PDO $pdo): array
{
    $stmt = $pdo->query(
        'SELECT comment_id, name, comment FROM guestbook ORDER BY comment_id ASC'
    );
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $entries = [];

    foreach ($rows as $row) {
        $entries[] = [
            'comment_id' => (int) $row['comment_id'],
            'name'       => (string) $row['name'],
            'comment'    => (string) $row['comment'],
        ];
    }

    return $entries;
}

/**
 * Handle guestbook POST submission and load entries for rendering.
 *
 * @param array<string, mixed> $postParams
 * @return array{
 *   status: int,
 *   error: ?string,
 *   success: ?string,
 *   form_name: string,
 *   form_message: string,
 *   entries: array<int, array{comment_id: int, name: string, comment: string}>
 * }
 */
function handle_stored_xss_request(
    string $method,
    array $postParams,
    callable $pdoFactory,
    bool $skipCsrfForCliUnitTest = false
): array {
    $status = 200;
    $error = null;
    $success = null;
    $formName = '';
    $formMessage = '';
    $entries = [];

    if ($method === 'POST' && array_key_exists('btnSign', $postParams)) {
        $formName = is_string($postParams['txtName'] ?? null) ? $postParams['txtName'] : '';
        $formMessage = is_string($postParams['mtxMessage'] ?? null) ? $postParams['mtxMessage'] : '';

        if (!$skipCsrfForCliUnitTest && !verify_csrf_token($postParams['csrf_token'] ?? null)) {
            $status = 403;
            $error = 'Invalid or missing CSRF token. Please reload the form and try again.';
        } else {
            $nameCheck = validate_text_input($postParams['txtName'] ?? null, 'Name', 1, 100, false);
            $msgCheck = validate_text_input($postParams['mtxMessage'] ?? null, 'Message', 1, 300, true);

            if (!$nameCheck['ok']) {
                $status = 400;
                $error = $nameCheck['error'];
            } elseif (!$msgCheck['ok']) {
                $status = 400;
                $error = $msgCheck['error'];
            } else {
                try {
                    /** @var PDO $pdo */
                    $pdo = $pdoFactory();
                    add_guestbook_entry($pdo, (string) $nameCheck['value'], (string) $msgCheck['value']);
                    $success = 'Guestbook entry saved safely.';
                    $formName = '';
                    $formMessage = '';
                } catch (Throwable $e) {
                    error_log('[patched/xss_stored_patched] Insert error: ' . $e->getMessage());
                    $status = 500;
                    $error = 'Unable to save entry right now. Please check local database configuration.';
                }
            }
        }
    }

    try {
        /** @var PDO $pdo */
        $pdo = $pdoFactory();
        $entries = get_guestbook_entries($pdo);
    } catch (Throwable $e) {
        error_log('[patched/xss_stored_patched] Read error: ' . $e->getMessage());
        if ($error === null) {
            $status = 500;
            $error = 'Unable to load guestbook entries right now. Please check local database configuration.';
        }
    }

    return [
        'status'       => $status,
        'error'        => $error,
        'success'      => $success,
        'form_name'    => $formName,
        'form_message' => $formMessage,
        'entries'      => $entries,
    ];
}

/**
 * Render guestbook form and stored entries using render-time context-aware HTML encoding.
 *
 * @param array{
 *   status: int,
 *   error: ?string,
 *   success: ?string,
 *   form_name: string,
 *   form_message: string,
 *   entries: array<int, array{comment_id: int, name: string, comment: string}>
 * } $result
 */
function render_stored_xss_view(array $result, string $csrfHtmlField): string
{
    $safeFormName = encode_html($result['form_name']);
    $safeFormMsg = encode_html($result['form_message']);

    $body = <<<HTML
<p class="meta">Enforces server-side length limits, CSPRNG Anti-CSRF protection, PDO prepared queries, and render-time HTML entity encoding.</p>
<form method="POST" action="xss_stored_patched.php" autocomplete="off">
    <label for="txtName">Name (1–100 characters):</label>
    <input type="text" id="txtName" name="txtName" value="{$safeFormName}" maxlength="100" required>

    <label for="mtxMessage">Message (1–300 characters):</label>
    <textarea id="mtxMessage" name="mtxMessage" rows="3" maxlength="300" required>{$safeFormMsg}</textarea>
    <br>
    {$csrfHtmlField}
    <button type="submit" name="btnSign" value="1">Sign Guestbook</button>
</form>
HTML;

    if ($result['error'] !== null) {
        $body .= '<div class="notice notice-error" role="alert">' . encode_html($result['error']) . '</div>';
    } elseif ($result['success'] !== null) {
        $body .= '<div class="notice notice-ok" role="status">' . encode_html($result['success']) . '</div>';
    }

    $body .= '<h2>Guestbook Entries</h2>';
    if ($result['entries'] === []) {
        $body .= '<p class="meta">No guestbook entries available.</p>';
    } else {
        foreach ($result['entries'] as $entry) {
            // Single-pass HTML encoding at output sink; newlines preserved safely after escaping.
            $safeName = encode_html($entry['name']);
            $safeComment = nl2br(encode_html($entry['comment']), false);
            $body .= '<div class="guestbook-entry">'
                . '<strong>Name:</strong> ' . $safeName . '<br>'
                . '<strong>Message:</strong> ' . $safeComment
                . '</div>';
        }
    }

    return render_patched_page('Stored XSS Remediation', $body);
}

if (isset($_SERVER['REQUEST_METHOD']) && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    patched_apply_runtime_hardening();
    patched_start_secure_session();
    $result = handle_stored_xss_request(
        strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')),
        $_POST,
        static fn(): PDO => patched_get_pdo()
    );
    http_response_code($result['status']);
    echo render_stored_xss_view($result, csrf_field());
}
