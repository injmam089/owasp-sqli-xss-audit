<?php

declare(strict_types=1);

require_once __DIR__ . '/config/security_headers.php';
require_once __DIR__ . '/lib/encoding.php';

patched_apply_runtime_hardening();

$body = <<<'HTML'
<p class="meta">
    Standalone defensive reference implementations for Week 8 OWASP Top 10 Remediation.
    Strictly separated from the unmodified DVWA training sandbox.
</p>
<ul>
    <li><a href="sqli_patched.php">SQL Injection Remediation</a> — Strict integer allow-list validation + native PDO prepared statements + least-privilege DB handling.</li>
    <li><a href="xss_reflected_patched.php">Reflected XSS Remediation</a> — Type/length validation + explicit UTF-8 HTML entity encoding + strict CSP.</li>
    <li><a href="xss_stored_patched.php">Stored XSS Remediation</a> — Server-side bounds + CSRF protection + PDO insert + render-time HTML encoding.</li>
</ul>
HTML;

echo render_patched_page('Patched Reference Modules', $body);
