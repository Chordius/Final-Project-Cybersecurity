<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DocLab Office 2003 — Utility Portal (Hardened)</title>
    <link rel="stylesheet" href="style.css?v=2003">
</head>
<body>
    <header>
        <div>
            <div class="title-left">
                <svg class="win-icon" viewBox="0 0 24 24" aria-hidden="true">
                    <rect x="3" y="2" width="14" height="20" rx="1.5" fill="#ffffff" stroke="#003c74" stroke-width="1.5"/>
                    <polygon points="13,2 19,8 13,8" fill="#c6defe" stroke="#003c74" stroke-width="1.2"/>
                    <rect x="6" y="10" width="9" height="2" fill="#1c63e2"/>
                    <rect x="6" y="14" width="7" height="2" fill="#7f9db9"/>
                    <rect x="6" y="18" width="8" height="1.5" fill="#7f9db9"/>
                </svg>
                <a class="brand" href="index.php">DocLab Office 2003 — Document Utility Portal</a>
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
            <a class="active" href="index.php">Dashboard</a>
            <a href="convert.php">PDF Converter</a>
            <a href="viewer.php?page=about">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card paper">
            <h1>Welcome to DocLab Utility Portal</h1>
            <p>
                Internal document processing suite for the <strong>Kemjar Final Project</strong> local security lab.
                Select a desktop utility below to convert PDF documents or browse internal documentation modules.
            </p>
            <p class="muted">
                Security Notice: This hardened build remediates both OS Command Injection (CWE-78) and Remote File
                Inclusion (CWE-98) using defense-in-depth controls inside a read-only, non-root Docker container.
            </p>
        </div>

        <div class="grid">
            <div class="card">
                <div class="feature-head">
                    <svg class="feature-icon" viewBox="0 0 36 36" aria-hidden="true">
                        <rect x="4" y="3" width="20" height="28" rx="2" fill="#ffffff" stroke="#003c74" stroke-width="1.5"/>
                        <rect x="4" y="3" width="20" height="7" fill="#cc3333"/>
                        <text x="14" y="8.8" text-anchor="middle" font-size="6" font-weight="bold" fill="#ffffff" font-family="Tahoma, sans-serif">PDF</text>
                        <rect x="15" y="15" width="17" height="15" rx="1.5" fill="#e7f1ff" stroke="#003c74" stroke-width="1.5"/>
                        <polygon points="17,28 22,21 26,25 28,23 31,28" fill="#3a93ff"/>
                        <circle cx="28" cy="19" r="1.8" fill="#f7be45"/>
                    </svg>
                    <h2>PDF to Image Converter</h2>
                </div>
                <p class="muted">
                    Upload a validated <code>.pdf</code> document and render pages as PNG or JPEG using strict allowlists
                    and shell-free <code>proc_open()</code> execution.
                </p>
                <a class="btn primary" href="convert.php">Open PDF Converter...</a>
            </div>

            <div class="card">
                <div class="feature-head">
                    <svg class="feature-icon" viewBox="0 0 36 36" aria-hidden="true">
                        <path d="M4 9h10l3 3h15v18H4z" fill="#ffe28a" stroke="#9e7306" stroke-width="1.5"/>
                        <path d="M4 13h28v17H4z" fill="#ffd257" stroke="#9e7306" stroke-width="1.5"/>
                        <rect x="10" y="17" width="16" height="2" fill="#9e7306"/>
                        <rect x="10" y="22" width="11" height="2" fill="#9e7306"/>
                    </svg>
                    <h2>Documentation Viewer</h2>
                </div>
                <p class="muted">
                    Browse local portal documentation and security status pages via a strict hardcoded allowlist
                    with remote URL inclusion disabled.
                </p>
                <a class="btn" href="viewer.php?page=about">Open Doc Viewer...</a>
            </div>
        </div>

        <div class="statusbar">
            <span class="status-pane">Ready</span>
            <span class="status-pane">Environment: Hardened Docker Lab (Read-Only)</span>
            <span class="status-pane">Mode: Local Intranet (Protected)</span>
        </div>
    </main>
</body>
</html>
