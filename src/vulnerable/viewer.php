<?php
/**
 * VULNERABLE ENDPOINT: Remote File Inclusion / RFI (CWE-98)
 *
 * Root Cause:
 *   1. User-supplied input ($_GET['page']) is passed directly to PHP's include()
 *      function without path restriction or allowlisting.
 *   2. php.ini enables allow_url_fopen = On and allow_url_include = On, allowing
 *      include() to fetch and execute PHP code from remote HTTP URLs (e.g.,
 *      http://rfi-server:8000/demo.txt inside the private lab network).
 *
 * Planned Code-Level Fix (in src/patched/viewer.php & docker/patched/php.ini):
 *   1. Disable allow_url_include = Off and allow_url_fopen = Off in php.ini.
 *   2. Replace dynamic file inclusion with a strict hardcoded allowlist mapping
 *      short page keys (e.g., 'about', 'status') to fixed local PHP file paths.
 */

$page = $_GET['page'] ?? 'pages/about.php';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Doc Viewer — DocLab Office 2003</title>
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
                <span class="badge-vuln">VULNERABLE BUILD</span>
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
            <a class="active" href="viewer.php?page=pages/about.php">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card">
            <h1>Documentation Viewer</h1>
            <div class="pills">
                <a href="viewer.php?page=pages/about.php">About Portal</a>
                <a href="viewer.php?page=pages/status.php">Service Status</a>
            </div>
        </div>

        <div class="card paper">
            <?php
            // INTENTIONALLY VULNERABLE: unvalidated dynamic include with allow_url_include=On
            include($page);
            ?>
        </div>

        <div class="statusbar">
            <span class="status-pane">Ready</span>
            <span class="status-pane">Module: <?php echo htmlspecialchars($page, ENT_QUOTES, 'UTF-8'); ?></span>
            <span class="status-pane">Mode: Local Intranet</span>
        </div>
    </main>
</body>
</html>
