<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DocLab Utility Portal (Vulnerable)</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <header>
        <div>
            <a class="brand" href="index.php">DocLab Utility Portal</a>
            <span class="badge-vuln">VULNERABLE BUILD</span>
        </div>
        <nav>
            <a href="index.php">Dashboard</a>
            <a href="convert.php">PDF Converter</a>
            <a href="viewer.php?page=pages/about.php">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card">
            <h1>Internal Document Utility Dashboard</h1>
            <p class="muted">
                Custom educational lab target for Kemjar Final Project.
                This build intentionally demonstrates two server-side web vulnerabilities.
            </p>
        </div>

        <div class="grid">
            <div class="card">
                <h2>PDF to Image Converter</h2>
                <p class="muted">
                    Upload PDF files and render pages into PNG or JPEG images.
                </p>
                <a class="btn" href="convert.php">Open PDF Converter</a>
            </div>

            <div class="card">
                <h2>Documentation Viewer</h2>
                <p class="muted">
                    Load internal portal documentation modules dynamically.
                </p>
                <a class="btn" href="viewer.php?page=pages/about.php">Open Doc Viewer</a>
            </div>
        </div>
    </main>
</body>
</html>
