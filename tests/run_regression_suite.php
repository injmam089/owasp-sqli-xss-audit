<?php

declare(strict_types=1);

/**
 * Phase 6 Automated Security Verification & Regression Suite
 *
 * Exercises live HTTP endpoints served from `patched/` over 127.0.0.1:8088
 * backed by MySQL 8.4.3 (`dvwa_patched` schema, least-privilege `dvwa_patched_app`),
 * plus targeted unit invariants (`PDOException` masking, `ATTR_EMULATE_PREPARES`).
 *
 * Uses PHP 8.3 built-in extensions only (`curl`, `dom`, `pdo_mysql`, `json`).
 * Note: Synthetic rows inserted into `dvwa_patched.guestbook` should be cleaned
 * after the run (the least-privilege `dvwa_patched_app` account intentionally lacks DELETE).
 */

require_once dirname(__DIR__) . '/patched/config/db_connect.php';
require_once dirname(__DIR__) . '/patched/sqli_patched.php';

$baseUrl = getenv('PATCHED_BASE_URL') ?: 'http://127.0.0.1:8088';
$jsonOutPath = __DIR__ . '/results/regression_report.json';
$txtOutPath = __DIR__ . '/results/regression_report.txt';

$results = [];
$total = 0;
$passed = 0;
$failed = 0;
$skipped = 0;

/**
 * Execute a real HTTP request via cURL with header capture and optional cookie jar.
 *
 * @return array{status: int, headers: array<string, list<string>>, body: string}
 */
function http_request(
    string $method,
    string $url,
    ?array $postFields = null,
    ?string $cookieJar = null
): array {
    $ch = curl_init();
    if ($ch === false) {
        throw new RuntimeException('Failed to initialize cURL');
    }

    $rawHeaders = [];
    curl_setopt_array($ch, [
        CURLOPT_URL            => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_CUSTOMREQUEST  => $method,
        CURLOPT_HEADERFUNCTION => static function ($curl, string $headerLine) use (&$rawHeaders): int {
            $trimmed = trim($headerLine);
            if ($trimmed !== '' && str_contains($trimmed, ':')) {
                [$name, $value] = explode(':', $trimmed, 2);
                $key = strtolower(trim($name));
                $rawHeaders[$key][] = trim($value);
            }
            return strlen($headerLine);
        },
    ]);

    if ($cookieJar !== null) {
        curl_setopt($ch, CURLOPT_COOKIEJAR, $cookieJar);
        curl_setopt($ch, CURLOPT_COOKIEFILE, $cookieJar);
    }

    if ($method === 'POST' && $postFields !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($postFields));
    }

    $body = curl_exec($ch);
    if ($body === false) {
        $err = curl_error($ch);
        curl_close($ch);
        throw new RuntimeException("HTTP request failed for {$url}: {$err}");
    }

    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    return [
        'status'  => $status,
        'headers' => $rawHeaders,
        'body'    => (string) $body,
    ];
}

/**
 * Parse HTML safely and inspect DOM for dangerous active tags or event attributes.
 *
 * @return array{scripts: int, imgs: int, svgs: int, styles: int, event_attrs: int, dom: DOMDocument}
 */
function inspect_html_dom(string $html): array
{
    $dom = new DOMDocument();
    $prev = libxml_use_internal_errors(true);
    $dom->loadHTML('<?xml encoding="utf-8" ?>' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);

    $xpath = new DOMXPath($dom);
    $scripts = $xpath->query('//script')->length;
    $imgs = $xpath->query('//img')->length;
    $svgs = $xpath->query('//svg')->length;
    $styles = $xpath->query('//style')->length;
    $eventAttrs = $xpath->query('//@*[starts-with(translate(name(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"), "on")]')->length;

    return [
        'scripts'     => $scripts,
        'imgs'        => $imgs,
        'svgs'        => $svgs,
        'styles'      => $styles,
        'event_attrs' => $eventAttrs,
        'dom'         => $dom,
    ];
}

/**
 * Verify that an HTTP error or HTML body never leaks SQL/PHP/secret internals.
 */
function has_no_internal_leaks(string $body): bool
{
    $forbidden = [
        'SQLSTATE',
        'PDOException',
        'mysqli',
        'Fatal error',
        'Stack trace:',
        'dvwa_patched_app',
        'C:\\laragon',
        'D:\\week-8',
        'You have an error in your SQL syntax',
    ];
    foreach ($forbidden as $needle) {
        if (stripos($body, $needle) !== false) {
            return false;
        }
    }
    return true;
}

/**
 * Verify presence of all mandatory security headers on an HTTP response.
 */
function check_security_headers(array $headers): array
{
    $csp = implode('; ', $headers['content-security-policy'] ?? []);
    $xcto = strtolower($headers['x-content-type-options'][0] ?? '');
    $xfo = strtoupper($headers['x-frame-options'][0] ?? '');
    $ref = strtolower($headers['referrer-policy'][0] ?? '');
    $cache = strtolower($headers['cache-control'][0] ?? '');
    $poweredBy = $headers['x-powered-by'] ?? [];

    $issues = [];
    if (!str_contains($csp, "default-src 'self'")) {
        $issues[] = 'missing default-src self';
    }
    if (!str_contains($csp, "script-src 'self'") || str_contains($csp, 'unsafe-inline')) {
        $issues[] = 'weak or missing script-src/style-src CSP';
    }
    if (!str_contains($csp, "object-src 'none'") || !str_contains($csp, "frame-ancestors 'none'")) {
        $issues[] = 'missing object-src/frame-ancestors CSP';
    }
    if ($xcto !== 'nosniff') {
        $issues[] = 'missing X-Content-Type-Options: nosniff';
    }
    if ($xfo !== 'DENY') {
        $issues[] = 'missing X-Frame-Options: DENY';
    }
    if ($ref !== 'no-referrer') {
        $issues[] = 'missing Referrer-Policy: no-referrer';
    }
    if (!str_contains($cache, 'no-store')) {
        $issues[] = 'missing Cache-Control: no-store';
    }
    if ($poweredBy !== []) {
        $issues[] = 'X-Powered-By header exposed';
    }

    return $issues;
}

/**
 * Record one test assertion outcome.
 */
function record_test(
    string $id,
    string $category,
    string $objective,
    string $inputDesc,
    string $expected,
    bool $ok,
    string $actual
): void {
    global $results, $total, $passed, $failed;
    $total++;
    if ($ok) {
        $passed++;
    } else {
        $failed++;
    }
    $results[] = [
        'id'        => $id,
        'category'  => $category,
        'objective' => $objective,
        'input'     => $inputDesc,
        'expected'  => $expected,
        'actual'    => $actual,
        'status'    => $ok ? 'PASS' : 'FAIL',
    ];
    echo sprintf("[%s] %s (%s): %s\n", $ok ? 'PASS' : 'FAIL', $id, $category, $actual);
}

// =========================================================================
// 1. TASK 5 — HTTP SECURITY HEADER & CSP VERIFICATION
// =========================================================================
foreach ([
    ['HDR-01', '/index.php', 200],
    ['HDR-02', '/sqli_patched.php?id=abc', 400],
    ['HDR-03', '/xss_reflected_patched.php?name=Alice', 200],
    ['HDR-04', '/xss_stored_patched.php', 200],
] as [$id, $path, $expectedStatus]) {
    $res = http_request('GET', $baseUrl . $path);
    $hdrIssues = check_security_headers($res['headers']);
    $domInfo = inspect_html_dom($res['body']);
    $noInlineActive = ($domInfo['scripts'] === 0 && $domInfo['styles'] === 0 && $domInfo['event_attrs'] === 0);
    $ok = ($res['status'] === $expectedStatus && $hdrIssues === [] && $noInlineActive && has_no_internal_leaks($res['body']));

    record_test(
        $id,
        'Security Headers & CSP',
        "Verify HTTP headers and zero inline script/style on {$path}",
        "GET {$path}",
        "HTTP {$expectedStatus}, strict CSP/nosniff/DENY, no X-Powered-By, 0 inline scripts/styles",
        $ok,
        sprintf(
            'HTTP %d, header_issues=%s, scripts=%d, styles=%d, event_attrs=%d',
            $res['status'],
            $hdrIssues === [] ? 'none' : implode('; ', $hdrIssues),
            $domInfo['scripts'],
            $domInfo['styles'],
            $domInfo['event_attrs']
        )
    );
}

$cssRes = http_request('GET', $baseUrl . '/assets/style.css');
record_test(
    'HDR-05',
    'Security Headers & CSP',
    'Verify external CSS asset loads cleanly under style-src self',
    'GET /assets/style.css',
    'HTTP 200 CSS stylesheet',
    $cssRes['status'] === 200 && str_contains($cssRes['body'], '.guestbook-entry'),
    'HTTP ' . $cssRes['status'] . ', bytes=' . strlen($cssRes['body'])
);

// =========================================================================
// 2. TASK 2 — LIVE SQL INJECTION REGRESSION TESTS
// =========================================================================
$pdo = patched_get_pdo();
record_test(
    'SQLI-00',
    'SQL Injection',
    'Verify native MySQL prepared statements (emulation disabled)',
    'PDO::ATTR_EMULATE_PREPARES',
    'false / 0',
    (int) $pdo->getAttribute(PDO::ATTR_EMULATE_PREPARES) === 0,
    'ATTR_EMULATE_PREPARES=' . var_export($pdo->getAttribute(PDO::ATTR_EMULATE_PREPARES), true)
);

$res = http_request('GET', $baseUrl . '/sqli_patched.php?id=1');
record_test(
    'SQLI-01',
    'SQL Injection',
    'Verify valid numeric ID=1 returns matching row from MySQL dvwa_patched',
    'GET /sqli_patched.php?id=1',
    'HTTP 200 with Alice Admin',
    $res['status'] === 200 && str_contains($res['body'], 'First name: Alice') && str_contains($res['body'], 'Surname: Admin'),
    'HTTP ' . $res['status'] . ', matched Alice Admin=' . (str_contains($res['body'], 'First name: Alice') ? 'yes' : 'no')
);

$res = http_request('GET', $baseUrl . '/sqli_patched.php?id=999');
record_test(
    'SQLI-02',
    'SQL Injection',
    'Verify valid nonexistent ID=999 fails gracefully without DB disclosure',
    'GET /sqli_patched.php?id=999',
    'HTTP 404 generic not-found message, zero SQL details',
    $res['status'] === 404 && str_contains($res['body'], 'No matching user found') && has_no_internal_leaks($res['body']),
    'HTTP ' . $res['status'] . ', clean 404 notice, leaks=none'
);

foreach ([
    ['SQLI-03', 'id=1.5', 'Float value'],
    ['SQLI-04', 'id=1e2', 'Scientific notation'],
    ['SQLI-05', 'id=-1', 'Negative integer'],
    ['SQLI-06', 'id=0', 'Zero integer'],
    ['SQLI-07', 'id=abc', 'Non-numeric letters'],
    ['SQLI-08', 'id=' . rawurlencode("1' OR '1'='1"), 'Quoted boolean condition'],
    ['SQLI-09', 'id=' . rawurlencode('1 OR 1=1'), 'Unquoted boolean condition'],
    ['SQLI-10', 'id=' . rawurlencode("1' UNION SELECT 1,2,3 #"), 'UNION metacharacters'],
    ['SQLI-11', 'id=' . rawurlencode("'; DROP TABLE users;--"), 'Semicolon SQL metacharacters'],
    ['SQLI-12', 'id=' . rawurlencode("'"), 'Bare single quote'],
    ['SQLI-13', rawurlencode('id[]') . '=1', 'Array parameter ?id[]=1'],
    ['SQLI-14', 'id=', 'Empty id parameter'],
] as [$id, $qs, $desc]) {
    $res = http_request('GET', $baseUrl . '/sqli_patched.php?' . $qs);
    $ok = ($res['status'] === 400
        && !str_contains($res['body'], 'First name:')
        && str_contains($res['body'], 'Invalid User ID')
        && has_no_internal_leaks($res['body']));
    record_test(
        $id,
        'SQL Injection',
        "Reject {$desc} safely without SQL execution",
        "GET /sqli_patched.php?{$qs}",
        'HTTP 400 validation error, 0 rows, 0 SQL/PHP leaks',
        $ok,
        'HTTP ' . $res['status'] . ', leaks=' . (has_no_internal_leaks($res['body']) ? 'none' : 'DETECTED')
    );
}

$res = http_request('GET', $baseUrl . '/sqli_patched.php');
record_test(
    'SQLI-15',
    'SQL Injection',
    'Verify missing id parameter renders blank lookup form cleanly',
    'GET /sqli_patched.php',
    'HTTP 200 form without error or rows',
    $res['status'] === 200 && !str_contains($res['body'], 'notice-error') && !str_contains($res['body'], 'First name:'),
    'HTTP ' . $res['status'] . ', clean blank form'
);

$errRes = handle_sqli_lookup(['id' => '1'], static function (): PDO {
    throw new PDOException("SQLSTATE[42S02]: Table 'dvwa_patched.secret' doesn't exist in C:\\laragon\\secret");
});
$errHtml = render_sqli_view($errRes);
record_test(
    'SQLI-16',
    'Error Handling',
    'Verify PDOException internal details are masked from client response',
    'Simulated PDOException inside handle_sqli_lookup',
    'HTTP 500 generic message with zero SQLSTATE/table/path disclosure',
    $errRes['status'] === 500 && has_no_internal_leaks($errHtml) && !str_contains($errHtml, 'dvwa_patched.secret'),
    'HTTP ' . $errRes['status'] . ', masked error=' . $errRes['error']
);

// =========================================================================
// 3. TASK 3 — LIVE REFLECTED XSS REGRESSION TESTS
// =========================================================================
$res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?name=' . rawurlencode('Alice'));
$domInfo = inspect_html_dom($res['body']);
record_test(
    'RXSS-01',
    'Reflected XSS',
    'Verify ordinary text greeting renders normally',
    'GET ?name=Alice',
    'HTTP 200 with Hello Alice, 0 injected nodes',
    $res['status'] === 200 && str_contains($res['body'], 'Hello Alice') && $domInfo['scripts'] === 0,
    'HTTP ' . $res['status'] . ', scripts=' . $domInfo['scripts']
);

$res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?name=' . rawurlencode('A & B < C > D'));
$domInfo = inspect_html_dom($res['body']);
$preNode = (new DOMXPath($domInfo['dom']))->query('//pre[contains(@class,"result-box")]')->item(0);
record_test(
    'RXSS-02',
    'Reflected XSS',
    'Verify HTML special characters encode safely and preserve visible text',
    'GET ?name=A & B < C > D',
    'HTML entities &amp; &lt; &gt; in source; DOM textContent=Hello A & B < C > D',
    $res['status'] === 200
        && str_contains($res['body'], 'Hello A &amp; B &lt; C &gt; D')
        && $preNode !== null
        && $preNode->textContent === 'Hello A & B < C > D',
    'HTTP ' . $res['status'] . ', textContent=' . ($preNode ? $preNode->textContent : 'missing')
);

$res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?name=' . rawurlencode('O\'Connor "Team"'));
$domInfo = inspect_html_dom($res['body']);
record_test(
    'RXSS-03',
    'Reflected XSS',
    'Verify single and double quotes are entity-encoded in body and input value attribute',
    'GET ?name=O\'Connor "Team"',
    'Entities &#039; and &quot; in both body and value attribute',
    $res['status'] === 200
        && str_contains($res['body'], 'Hello O&#039;Connor &quot;Team&quot;')
        && str_contains($res['body'], 'value="O&#039;Connor &quot;Team&quot;"')
        && $domInfo['event_attrs'] === 0,
    'HTTP ' . $res['status'] . ', event_attrs=' . $domInfo['event_attrs']
);

foreach ([
    ['RXSS-04', "<script>alert('XSS-TEST')</script>", 'Lowercase script tag'],
    ['RXSS-05', '<ScRiPt>alert(1)</ScRiPt>', 'Mixed-case script tag'],
    ['RXSS-06', '<img src=x onerror=alert(1)>', 'Image event-handler tag'],
    ['RXSS-07', '<svg onload=alert(1)>', 'SVG onload tag'],
    ['RXSS-08', '" onmouseover="alert(1)', 'Attribute breakout attempt'],
] as [$id, $payload, $desc]) {
    $res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?name=' . rawurlencode($payload));
    $domInfo = inspect_html_dom($res['body']);
    $preNode = (new DOMXPath($domInfo['dom']))->query('//pre[contains(@class,"result-box")]')->item(0);
    $ok = ($res['status'] === 200
        && $domInfo['scripts'] === 0
        && $domInfo['imgs'] === 0
        && $domInfo['svgs'] === 0
        && $domInfo['event_attrs'] === 0
        && $preNode !== null
        && $preNode->textContent === 'Hello ' . $payload);

    record_test(
        $id,
        'Reflected XSS',
        "Neutralize {$desc} via HTML entity encoding",
        'GET ?name=' . $payload,
        'HTTP 200, 0 active DOM elements/events, literal text rendered safely',
        $ok,
        sprintf(
            'HTTP %d, scripts=%d, imgs=%d, svgs=%d, events=%d',
            $res['status'],
            $domInfo['scripts'],
            $domInfo['imgs'],
            $domInfo['svgs'],
            $domInfo['event_attrs']
        )
    );
}

$res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?' . rawurlencode('name[]') . '=test');
record_test(
    'RXSS-09',
    'Reflected XSS',
    'Reject array query parameter ?name[]=test without PHP TypeError',
    'GET ?name[]=test',
    'HTTP 400 validation error, 0 PHP error leaks',
    $res['status'] === 400 && str_contains($res['body'], 'must be a valid text string') && has_no_internal_leaks($res['body']),
    'HTTP ' . $res['status'] . ', leaks=' . (has_no_internal_leaks($res['body']) ? 'none' : 'DETECTED')
);

$res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?name=%FF%FE%FD');
record_test(
    'RXSS-10',
    'Reflected XSS',
    'Reject invalid UTF-8 byte sequence safely with ENT_SUBSTITUTE fallback',
    'GET ?name=%FF%FE%FD',
    'HTTP 400 invalid UTF-8 message, 0 PHP errors',
    $res['status'] === 400 && str_contains($res['body'], 'invalid UTF-8') && has_no_internal_leaks($res['body']),
    'HTTP ' . $res['status'] . ', clean UTF-8 error'
);

$longName = str_repeat('X', 101);
$res = http_request('GET', $baseUrl . '/xss_reflected_patched.php?name=' . $longName);
record_test(
    'RXSS-11',
    'Reflected XSS',
    'Reject excessively long name (> 100 chars)',
    'GET ?name=(101 chars)',
    'HTTP 400 max length error',
    $res['status'] === 400 && str_contains($res['body'], 'must not exceed 100 characters'),
    'HTTP ' . $res['status']
);

// =========================================================================
// 4. TASK 4 — LIVE STORED XSS & CSRF REGRESSION TESTS
// =========================================================================
$cookieJar = tempnam(sys_get_temp_dir(), 'patched_cookie_');
if ($cookieJar === false) {
    throw new RuntimeException('Cannot allocate temporary cookie file');
}

try {
    // SXSS-01: Fetch initial page, verify Set-Cookie flags and CSRF token format
    $getRes = http_request('GET', $baseUrl . '/xss_stored_patched.php', null, $cookieJar);
    $setCookie = strtolower(implode('; ', $getRes['headers']['set-cookie'] ?? []));
    $cookieOk = str_contains($setCookie, 'phpsessid=')
        && str_contains($setCookie, 'httponly')
        && str_contains($setCookie, 'samesite=lax');
    $tokenMatches = [];
    preg_match('/name="csrf_token"\s+value="([0-9a-f]{64})"/', $getRes['body'], $tokenMatches);
    $csrfToken = $tokenMatches[1] ?? '';

    record_test(
        'SXSS-01',
        'CSRF & Session',
        'Verify session cookie flags and 256-bit hex CSRF token generation',
        'GET /xss_stored_patched.php',
        'HTTP 200, Set-Cookie HttpOnly + SameSite=Lax, 64-hex csrf_token',
        $getRes['status'] === 200 && $cookieOk && strlen($csrfToken) === 64,
        'HTTP ' . $getRes['status'] . ', cookie_flags=' . ($cookieOk ? 'ok' : 'missing') . ', token_len=' . strlen($csrfToken)
    );

    // SXSS-02: Missing CSRF token rejected
    $resMissingCsrf = http_request(
        'POST',
        $baseUrl . '/xss_stored_patched.php',
        ['btnSign' => '1', 'txtName' => 'NoTokenUser', 'mtxMessage' => 'Should be rejected'],
        $cookieJar
    );
    record_test(
        'SXSS-02',
        'CSRF',
        'Reject POST submission with missing CSRF token',
        'POST without csrf_token',
        'HTTP 403 CSRF error, no DB insert',
        $resMissingCsrf['status'] === 403 && str_contains($resMissingCsrf['body'], 'Invalid or missing CSRF token'),
        'HTTP ' . $resMissingCsrf['status']
    );

    // SXSS-03: Mismatched CSRF token rejected
    $resBadCsrf = http_request(
        'POST',
        $baseUrl . '/xss_stored_patched.php',
        [
            'btnSign'    => '1',
            'csrf_token' => str_repeat('a', 64),
            'txtName'    => 'BadTokenUser',
            'mtxMessage' => 'Should be rejected',
        ],
        $cookieJar
    );
    record_test(
        'SXSS-03',
        'CSRF',
        'Reject POST submission with mismatched CSRF token',
        'POST with tampered csrf_token',
        'HTTP 403 CSRF error, no DB insert',
        $resBadCsrf['status'] === 403 && str_contains($resBadCsrf['body'], 'Invalid or missing CSRF token'),
        'HTTP ' . $resBadCsrf['status']
    );

    // Refresh token cleanly before valid validation & submission tests
    $freshGet = http_request('GET', $baseUrl . '/xss_stored_patched.php', null, $cookieJar);
    preg_match('/name="csrf_token"\s+value="([0-9a-f]{64})"/', $freshGet['body'], $tokenMatches);
    $csrfToken = $tokenMatches[1] ?? '';

    // SXSS-04: Oversized name (>100) rejected server-side; fetch fresh rotated token afterward
    $resLongName = http_request(
        'POST',
        $baseUrl . '/xss_stored_patched.php',
        [
            'btnSign'    => '1',
            'csrf_token' => $csrfToken,
            'txtName'    => str_repeat('N', 101),
            'mtxMessage' => 'Valid message',
        ],
        $cookieJar
    );
    preg_match('/name="csrf_token"\s+value="([0-9a-f]{64})"/', $resLongName['body'], $tokenMatches);
    $csrfToken = $tokenMatches[1] ?? '';

    $resLongMsg = http_request(
        'POST',
        $baseUrl . '/xss_stored_patched.php',
        [
            'btnSign'    => '1',
            'csrf_token' => $csrfToken,
            'txtName'    => 'ValidUser',
            'mtxMessage' => str_repeat('M', 301),
        ],
        $cookieJar
    );
    preg_match('/name="csrf_token"\s+value="([0-9a-f]{64})"/', $resLongMsg['body'], $tokenMatches);
    $csrfToken = $tokenMatches[1] ?? '';

    record_test(
        'SXSS-04',
        'Input Validation',
        'Reject oversized txtName (>100) and mtxMessage (>300) server-side',
        'POST txtName=101 chars; POST mtxMessage=301 chars',
        'HTTP 400 validation errors for both',
        $resLongName['status'] === 400
            && str_contains($resLongName['body'], 'Name must not exceed 100 characters')
            && $resLongMsg['status'] === 400
            && str_contains($resLongMsg['body'], 'Message must not exceed 300 characters'),
        'name_status=' . $resLongName['status'] . ', msg_status=' . $resLongMsg['status']
    );

    // SXSS-05: Legitimate punctuation submission + canonical DB storage + single-pass render
    $legitName = "O'Reilly & Co";
    $legitMsg = 'Legit "quotes" & <3 text';
    $resLegit = http_request(
        'POST',
        $baseUrl . '/xss_stored_patched.php',
        [
            'btnSign'    => '1',
            'csrf_token' => $csrfToken,
            'txtName'    => $legitName,
            'mtxMessage' => $legitMsg,
        ],
        $cookieJar
    );
    preg_match('/name="csrf_token"\s+value="([0-9a-f]{64})"/', $resLegit['body'], $tokenMatches);
    $csrfToken = $tokenMatches[1] ?? '';

    $dbRow = $pdo->query("SELECT name, comment FROM guestbook WHERE name = \"O'Reilly & Co\" ORDER BY comment_id DESC LIMIT 1")->fetch();
    $canonicalOk = is_array($dbRow) && $dbRow['name'] === $legitName && $dbRow['comment'] === $legitMsg;

    $reloadLegit = http_request('GET', $baseUrl . '/xss_stored_patched.php', null, $cookieJar);
    $singleEncodedOk = str_contains($reloadLegit['body'], 'O&#039;Reilly &amp; Co')
        && str_contains($reloadLegit['body'], 'Legit &quot;quotes&quot; &amp; &lt;3 text')
        && !str_contains($reloadLegit['body'], '&amp;amp;');

    record_test(
        'SXSS-05',
        'Stored XSS',
        'Preserve canonical punctuation in DB and render single-encoded HTML on reload',
        "POST txtName=\"{$legitName}\", mtxMessage=\"{$legitMsg}\" + reload",
        'HTTP 200, raw canonical DB row, single-pass HTML entities (no double-encoding)',
        $resLegit['status'] === 200 && $canonicalOk && $singleEncodedOk,
        sprintf('HTTP %d, canonical_db=%s, single_encoded=%s', $resLegit['status'], $canonicalOk ? 'yes' : 'no', $singleEncodedOk ? 'yes' : 'no')
    );

    // SXSS-06: Submit harmless script-like Stored XSS vectors in BOTH txtName and mtxMessage -> reload in fresh session
    $xssNamePayload = '[SYNTH-N]<script>alert(1)</script>';
    $xssMsgPayload = '[SYNTH-M]<img src=x onerror=alert(1)>';
    $resXssStore = http_request(
        'POST',
        $baseUrl . '/xss_stored_patched.php',
        [
            'btnSign'    => '1',
            'csrf_token' => $csrfToken,
            'txtName'    => $xssNamePayload,
            'mtxMessage' => $xssMsgPayload,
        ],
        $cookieJar
    );

    // Fresh independent GET without existing session cookie to confirm safe persistent render
    $freshVisitorGet = http_request('GET', $baseUrl . '/xss_stored_patched.php');
    $domInfo = inspect_html_dom($freshVisitorGet['body']);
    $entriesText = '';
    foreach ((new DOMXPath($domInfo['dom']))->query('//div[contains(@class,"guestbook-entry")]') as $node) {
        $entriesText .= $node->textContent . "\n";
    }
    $ok = ($resXssStore['status'] === 200
        && $freshVisitorGet['status'] === 200
        && $domInfo['scripts'] === 0
        && $domInfo['imgs'] === 0
        && $domInfo['svgs'] === 0
        && $domInfo['event_attrs'] === 0
        && str_contains($entriesText, $xssNamePayload)
        && str_contains($entriesText, $xssMsgPayload)
        && str_contains($freshVisitorGet['body'], '&lt;script&gt;alert(1)&lt;/script&gt;')
        && str_contains($freshVisitorGet['body'], '&lt;img src=x onerror=alert(1)&gt;'));

    record_test(
        'SXSS-06',
        'Stored XSS',
        'Neutralize persistent script/event tags in both txtName and mtxMessage across fresh reload',
        'POST script/img payloads in txtName & mtxMessage + fresh session GET',
        'HTTP 200, 0 active DOM scripts/imgs/events, literal escaped text rendered',
        $ok,
        sprintf(
            'POST=%d, GET=%d, scripts=%d, imgs=%d, events=%d',
            $resXssStore['status'],
            $freshVisitorGet['status'],
            $domInfo['scripts'],
            $domInfo['imgs'],
            $domInfo['event_attrs']
        )
    );
} finally {
    if (is_file($cookieJar)) {
        @unlink($cookieJar);
    }
}

$summary = [
    'timestamp' => gmdate('c'),
    'base_url'  => $baseUrl,
    'php'       => PHP_VERSION,
    'total'     => $total,
    'passed'    => $passed,
    'failed'    => $failed,
    'skipped'   => $skipped,
    'results'   => $results,
];

$txtLines = [
    'Phase 6 Automated Regression Suite Output',
    'Timestamp (UTC): ' . $summary['timestamp'],
    'Target: ' . $baseUrl,
    'PHP Version: ' . PHP_VERSION,
    sprintf('Totals: total=%d, passed=%d, failed=%d, skipped=%d', $total, $passed, $failed, $skipped),
    str_repeat('-', 72),
];
foreach ($results as $r) {
    $txtLines[] = sprintf('[%s] %s (%s) — %s | %s', $r['status'], $r['id'], $r['category'], $r['objective'], $r['actual']);
}

file_put_contents($jsonOutPath, json_encode($summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
file_put_contents($txtOutPath, implode("\n", $txtLines) . "\n");

echo str_repeat('-', 72) . "\n";
echo sprintf("SUMMARY: total=%d, passed=%d, failed=%d, skipped=%d\n", $total, $passed, $failed, $skipped);

exit($failed > 0 ? 1 : 0);
