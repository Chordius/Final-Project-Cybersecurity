<?php
/**
 * HARDENED ENDPOINT: Remote File Inclusion / RFI (CWE-98) & Path Traversal (CWE-22) Remediation
 *
 * Security Controls Applied (Defense in Depth):
 *   1. PHP runtime hardening (docker/patched/php.ini):
 *      - allow_url_include = Off
 *      - allow_url_fopen   = Off
 *      - open_basedir      = /var/www/html/:/tmp/
 *   2. Strict hardcoded allowlist mapping short alphanumeric keys ('about', 'status')
 *      to fixed canonical local PHP files. Raw paths, URLs, and traversal sequences are rejected.
 *   3. Canonical path verification with realpath() ensuring the resolved target remains
 *      strictly inside /var/www/html/pages/.
 *   4. Safe HTTP 400 Bad Request handling + sanitized security event logging without leaking paths.
 */

$allowedPages = [
    'about'  => __DIR__ . '/pages/about.php',
    'status' => __DIR__ . '/pages/status.php',
];

$rawPage = $_GET['page'] ?? 'about';
$error = null;
$resolvedFile = null;

if (!is_string($rawPage) || !array_key_exists($rawPage, $allowedPages)) {
    http_response_code(400);
    $logValue = is_string($rawPage)
        ? preg_replace('/[\r\n\t]+/', ' ', substr($rawPage, 0, 120))
        : gettype($rawPage);
    error_log('[SECURITY][RFI-BLOCKED] Rejected invalid page parameter: ' . $logValue);
    $error = 'Invalid documentation module requested. Only allowlisted module keys (about, status) are permitted.';
} else {
    $pagesBase = realpath(__DIR__ . '/pages');
    $candidate = realpath($allowedPages[$rawPage]);

    if (
        $pagesBase === false
        || $candidate === false
        || strpos($candidate, $pagesBase . DIRECTORY_SEPARATOR) !== 0
        || !is_file($candidate)
    ) {
        http_response_code(404);
        error_log('[SECURITY][RFI-BLOCKED] Resolved documentation file failed canonical path verification.');
        $error = 'Requested documentation module is unavailable.';
    } else {
        $resolvedFile = $candidate;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Doc Viewer — DocLab Utility Portal (Hardened)</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <header>
        <div>
            <a class="brand" href="index.php">DocLab Utility Portal</a>
            <span class="badge-patched">HARDENED BUILD</span>
        </div>
        <nav>
            <a href="index.php">Dashboard</a>
            <a href="convert.php">PDF Converter</a>
            <a href="viewer.php?page=about">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card">
            <h1>Documentation Viewer</h1>
            <p class="muted">
                Select an allowlisted module key via <code>?page=</code>
                (only <code>about</code> and <code>status</code> are accepted):
            </p>
            <div class="pills">
                <a href="viewer.php?page=about">About Portal</a>
                <a href="viewer.php?page=status">Service Status</a>
            </div>
        </div>

        <div class="card">
            <?php if ($error !== null): ?>
                <div class="alert-error">
                    <strong>Request Blocked (HTTP <?php echo http_response_code(); ?>):</strong>
                    <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
                </div>
            <?php elseif ($resolvedFile !== null): ?>
                <?php require_once $resolvedFile; ?>
            <?php endif; ?>
        </div>
    </main>
</body>
</html>
