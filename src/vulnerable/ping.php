<?php
/**
 * VULNERABLE ENDPOINT: OS Command Injection (CWE-78)
 *
 * Root Cause:
 *   User-supplied input ($_POST['host']) is concatenated directly into a shell
 *   command string passed to shell_exec() without validation or escaping.
 *   Shell metacharacters (e.g., ';', '&&', '|') break out of the intended ping
 *   command and execute arbitrary OS commands as the web server user (www-data).
 *
 * Planned Code-Level Fix (in src/patched/ping.php):
 *   1. Validate $host against a strict allowlist (filter_var with FILTER_VALIDATE_IP
 *      or a strict RFC-compliant hostname regex).
 *   2. Wrap the validated argument with escapeshellarg() (or avoid shell execution).
 */

$host = '';
$output = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['host'])) {
    $host = $_POST['host'];

    // INTENTIONALLY VULNERABLE: direct string concatenation into OS shell
    $cmd = "ping -c 2 " . $host . " 2>&1";
    $output = shell_exec($cmd);
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Network Ping — NetLab Utility Portal</title>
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
            <h1>Network Ping Tool</h1>
            <p class="muted">Enter an IP address or hostname to test connectivity (2 ICMP packets).</p>

            <form method="POST" action="ping.php">
                <input
                    type="text"
                    name="host"
                    placeholder="e.g. 127.0.0.1"
                    value="<?php echo htmlspecialchars($host, ENT_QUOTES, 'UTF-8'); ?>"
                    required
                >
                <button type="submit">Run Ping</button>
            </form>
        </div>

        <?php if ($output !== null): ?>
            <div class="card">
                <h2>Command Output</h2>
                <pre><?php echo htmlspecialchars($output, ENT_QUOTES, 'UTF-8'); ?></pre>
            </div>
        <?php endif; ?>
    </main>
</body>
</html>
