<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DocLab Utility Portal (Hardened)</title>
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
            <h1>Internal Document Utility Dashboard</h1>
            <p class="muted">
                Hardened and remediated build for Kemjar Final Project. Both OS Command Injection
                (CWE-78) and Remote File Inclusion (CWE-98) have been remediated using defense-in-depth controls.
            </p>
        </div>

        <div class="grid">
            <div class="card">
                <h2>PDF to Image Converter</h2>
                <p class="muted">
                    Upload validated PDF files and render pages into PNG or JPEG images using
                    strict input allowlisting and shell-free <code>proc_open()</code> execution.
                </p>
                <a class="btn" href="convert.php">Open PDF Converter</a>
            </div>

            <div class="card">
                <h2>Documentation Viewer</h2>
                <p class="muted">
                    Load internal portal documentation modules via a strict hardcoded allowlist
                    with remote URL inclusion disabled.
                </p>
                <a class="btn" href="viewer.php?page=about">Open Doc Viewer</a>
            </div>
        </div>
    </main>
</body>
</html>
