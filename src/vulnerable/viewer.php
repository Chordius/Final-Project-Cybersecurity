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
    <title>Doc Viewer — NetLab Utility Portal</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <header>
        <div>
            <a class="brand" href="index.php">NetLab Utility Portal</a>
            <span class="badge-vuln">VULNERABLE BUILD</span>
        </div>
        <nav>
            <a href="index.php">Dashboard</a>
            <a href="ping.php">Network Ping</a>
            <a href="viewer.php?page=pages/about.php">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card">
            <h1>Documentation Viewer</h1>
            <p class="muted">Select a module to load via the <code>?page=</code> parameter:</p>
            <div class="pills">
                <a href="viewer.php?page=pages/about.php">About Portal</a>
                <a href="viewer.php?page=pages/status.php">Service Status</a>
            </div>
        </div>

        <div class="card">
            <?php
            // INTENTIONALLY VULNERABLE: unvalidated dynamic include with allow_url_include=On
            include($page);
            ?>
        </div>
    </main>
</body>
</html>
