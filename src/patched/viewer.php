<?php
/**
 * HARDENED ENDPOINT: Remote File Inclusion / RFI (CWE-98) & Path Traversal (CWE-22) Remediation
 *
 * Security Controls Applied (Defense in Depth):
 *   1. PHP runtime hardening (docker/patched/php.ini):
 *      - allow_url_include = Off
 *      - allow_url_fopen   = Off
 *      - open_basedir      = /var/www/html/:/tmp/
 *      - disable_functions blocks shell & outbound socket functions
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
$activeKey = null;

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
        $activeKey = $rawPage;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Doc Viewer — DocLab Office 2003 (Hardened)</title>
    <link rel="stylesheet" href="style.css?v=2003">
</head>
<body>
    <header>
        <div>
            <div class="title-left">
                <svg class="win-icon" width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                    <rect x="3" y="2" width="14" height="20" rx="1.5" fill="#ffffff" stroke="#003c74" stroke-width="1.5"/>
                    <polygon points="13,2 19,8 13,8" fill="#c6defe" stroke="#003c74" stroke-width="1.2"/>
                    <rect x="6" y="10" width="9" height="2" fill="#1c63e2"/>
                    <rect x="6" y="14" width="7" height="2" fill="#7f9db9"/>
                    <rect x="6" y="18" width="8" height="1.5" fill="#7f9db9"/>
                </svg>
                <a class="brand" href="index.php">DocLab Office 2003 — Documentation Viewer</a>
            </div>
            <div class="title-right">
                <span class="badge-patched">HARDENED BUILD</span>
                <span class="win-controls" aria-hidden="true">
                    <span class="win-btn">_</span>
                    <span class="win-btn">□</span>
                    <span class="win-btn close">×</span>
                </span>
            </div>
        </div>
        <nav>
            <a href="index.php">Dashboard</a>
            <a href="convert.php">PDF Converter</a>
            <a class="active" href="viewer.php?page=about">Doc Viewer</a>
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

        <div class="card paper">
            <?php if ($error !== null): ?>
                <div class="alert-error">
                    <strong>Request Blocked (HTTP <?php echo http_response_code(); ?>):</strong>
                    <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
                </div>
            <?php elseif ($resolvedFile !== null): ?>
                <?php require_once $resolvedFile; ?>
            <?php endif; ?>
        </div>

        <div class="statusbar">
            <span class="status-pane"><?php echo $error !== null ? 'Blocked' : 'Ready'; ?></span>
            <span class="status-pane">Module: <?php echo $activeKey !== null ? htmlspecialchars($activeKey, ENT_QUOTES, 'UTF-8') : 'rejected'; ?></span>
            <span class="status-pane">Protection: Strict Allowlist</span>
        </div>
    </main>
</body>
</html>
