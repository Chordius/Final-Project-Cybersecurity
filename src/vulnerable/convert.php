<?php
/**
 * VULNERABLE ENDPOINT: OS Command Injection (CWE-78)
 *
 * Root Cause:
 *   User-supplied inputs (uploaded filename $_FILES['pdf']['name'], $_POST['dpi'],
 *   and $_POST['prefix']) are concatenated directly into a shell command string
 *   passed to shell_exec() without validation or escaping. Shell metacharacters
 *   (e.g., ';', '&&', '|', '$()') break out of the intended pdftoppm command and
 *   execute arbitrary OS commands as the web server user (www-data).
 *
 * Planned Code-Level Fix (in src/patched/convert.php):
 *   1. Generate a safe server-side filename (or strictly sanitize the basename
 *      to /^[a-zA-Z0-9_-]+$/), validate $dpi against a strict integer allowlist
 *      (e.g., 72, 150, 300), and validate $prefix against /^[a-zA-Z0-9_-]{1,40}$/.
 *   2. Pass arguments safely using escapeshellarg() or proc_open() with an
 *      argument array (bypassing the OS shell entirely).
 */

$dpi = '150';
$format = 'png';
$prefix = 'page';
$output = null;
$error = null;
$images = [];

$uploadsDir = __DIR__ . '/uploads';
$outputBaseDir = __DIR__ . '/output';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $dpi = $_POST['dpi'] ?? '150';
    $format = ($_POST['format'] ?? 'png') === 'jpeg' ? 'jpeg' : 'png';
    $prefix = trim($_POST['prefix'] ?? '') !== '' ? $_POST['prefix'] : 'page';

    if (!isset($_FILES['pdf']) || $_FILES['pdf']['error'] !== UPLOAD_ERR_OK) {
        $error = 'Please upload a valid PDF file.';
    } else {
        $ext = strtolower(pathinfo($_FILES['pdf']['name'], PATHINFO_EXTENSION));
        if ($ext !== 'pdf') {
            $error = 'Only .pdf files are supported.';
        } else {
            if (!is_dir($uploadsDir)) {
                mkdir($uploadsDir, 0755, true);
            }
            if (!is_dir($outputBaseDir)) {
                mkdir($outputBaseDir, 0755, true);
            }

            $baseName = pathinfo($_FILES['pdf']['name'], PATHINFO_FILENAME);
            $jobId = $baseName . '_' . date('Ymd_His');
            $pdfPath = $uploadsDir . '/' . $jobId . '.pdf';
            $jobDir = $outputBaseDir . '/' . $jobId;
            if (!is_dir($jobDir)) {
                mkdir($jobDir, 0755, true);
            }

            if (!move_uploaded_file($_FILES['pdf']['tmp_name'], $pdfPath)) {
                $error = 'Failed to save uploaded PDF file.';
            } else {
                $flag = ($format === 'jpeg') ? '-jpeg' : '-png';

                // INTENTIONALLY VULNERABLE: direct string concatenation into OS shell
                $cmd = "pdftoppm " . $flag . " -r " . $dpi . " " . $pdfPath . " " . $jobDir . "/" . $prefix . " 2>&1";
                $output = shell_exec($cmd);

                $pattern = ($format === 'jpeg') ? $jobDir . '/*.jpg' : $jobDir . '/*.png';
                $matched = glob($pattern) ?: [];
                sort($matched, SORT_NATURAL);
                foreach ($matched as $file) {
                    $images[] = 'output/' . $jobId . '/' . basename($file);
                }
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PDF to Image Converter — DocLab Office 2003</title>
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
                <a class="brand" href="index.php">DocLab Office 2003 — PDF to Image Converter</a>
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
            <a class="active" href="convert.php">PDF Converter</a>
            <a href="viewer.php?page=pages/about.php">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card paper">
            <h1>PDF to Image Converter</h1>
            <p class="muted">Select a PDF document to export its pages as PNG or JPEG images using <code>pdftoppm</code>.</p>

            <?php if ($error !== null): ?>
                <div class="alert-error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
            <?php endif; ?>

            <form method="POST" action="convert.php" enctype="multipart/form-data" class="stack-form">
                <fieldset class="groupbox">
                    <legend>1. Source Document</legend>
                    <label class="dropzone" id="dropzone" for="pdf">
                        <svg class="feature-icon" viewBox="0 0 36 36" aria-hidden="true">
                            <rect x="6" y="3" width="22" height="30" rx="2" fill="#ffffff" stroke="#003c74" stroke-width="1.5"/>
                            <rect x="6" y="3" width="22" height="8" fill="#cc3333"/>
                            <text x="17" y="9.5" text-anchor="middle" font-size="6.5" font-weight="bold" fill="#ffffff" font-family="Tahoma, sans-serif">PDF</text>
                            <rect x="10" y="15" width="14" height="2" fill="#7f9db9"/>
                            <rect x="10" y="20" width="11" height="2" fill="#7f9db9"/>
                            <rect x="10" y="25" width="13" height="2" fill="#7f9db9"/>
                        </svg>
                        <div>
                            <div class="dropzone-title">Click to browse or drop a .PDF file here</div>
                            <div class="dropzone-sub">Maximum upload size: 10 MB &bull; Saved as <code>filename_Ymd_His.pdf</code></div>
                            <div class="file-picked" id="file-picked"></div>
                        </div>
                        <input type="file" id="pdf" name="pdf" accept=".pdf,application/pdf" required>
                    </label>
                </fieldset>

                <fieldset class="groupbox">
                    <legend>2. Export Settings</legend>
                    <div class="form-row">
                        <div class="form-group">
                            <label for="format">Output Format:</label>
                            <select id="format" name="format">
                                <option value="png" <?php echo $format === 'png' ? 'selected' : ''; ?>>PNG Image (*.png)</option>
                                <option value="jpeg" <?php echo $format === 'jpeg' ? 'selected' : ''; ?>>JPEG Image (*.jpg)</option>
                            </select>
                        </div>

                        <div class="form-group">
                            <label for="dpi">Resolution (DPI):</label>
                            <input
                                type="text"
                                id="dpi"
                                name="dpi"
                                placeholder="e.g. 150"
                                value="<?php echo htmlspecialchars($dpi, ENT_QUOTES, 'UTF-8'); ?>"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label for="prefix">Output Filename Prefix:</label>
                            <input
                                type="text"
                                id="prefix"
                                name="prefix"
                                placeholder="e.g. page"
                                value="<?php echo htmlspecialchars($prefix, ENT_QUOTES, 'UTF-8'); ?>"
                                required
                            >
                        </div>
                    </div>
                </fieldset>

                <div>
                    <button type="submit" class="primary">Convert PDF to Images</button>
                </div>
            </form>
        </div>

        <?php if (!empty($images)): ?>
            <div class="card">
                <h2>Print Preview — Converted Pages (<?php echo count($images); ?>)</h2>
                <div class="gallery">
                    <?php foreach ($images as $imgPath): ?>
                        <div class="gallery-item">
                            <a href="<?php echo htmlspecialchars($imgPath, ENT_QUOTES, 'UTF-8'); ?>" target="_blank" rel="noopener">
                                <img src="<?php echo htmlspecialchars($imgPath, ENT_QUOTES, 'UTF-8'); ?>" alt="Converted PDF page">
                            </a>
                            <div class="gallery-caption">
                                <span><?php echo htmlspecialchars(basename($imgPath), ENT_QUOTES, 'UTF-8'); ?></span>
                                <a class="download-link" href="<?php echo htmlspecialchars($imgPath, ENT_QUOTES, 'UTF-8'); ?>" download>Save As...</a>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <?php if ($output !== null): ?>
            <div class="cmd-window">
                <div class="cmd-titlebar">
                    <span>C:\DOCLAB\bin\pdftoppm.exe — Converter Console Output</span>
                    <span>[cmd]</span>
                </div>
                <pre><?php echo htmlspecialchars($output !== '' ? $output : '(Conversion completed with no console output.)', ENT_QUOTES, 'UTF-8'); ?></pre>
            </div>
        <?php endif; ?>

        <div class="statusbar">
            <span class="status-pane">Ready</span>
            <span class="status-pane">Engine: poppler-utils (pdftoppm)</span>
            <span class="status-pane">Format: <?php echo strtoupper(htmlspecialchars($format, ENT_QUOTES, 'UTF-8')); ?></span>
        </div>
    </main>

    <script>
        (function () {
            var input = document.getElementById('pdf');
            var dropzone = document.getElementById('dropzone');
            var picked = document.getElementById('file-picked');

            function showFile(file) {
                if (!file) {
                    picked.textContent = '';
                    return;
                }
                var kb = (file.size / 1024).toFixed(1);
                picked.textContent = 'Selected: ' + file.name + ' (' + kb + ' KB)';
            }

            input.addEventListener('change', function () {
                showFile(input.files[0]);
            });

            dropzone.addEventListener('dragover', function (e) {
                e.preventDefault();
                dropzone.classList.add('dragover');
            });

            dropzone.addEventListener('dragleave', function () {
                dropzone.classList.remove('dragover');
            });

            dropzone.addEventListener('drop', function (e) {
                e.preventDefault();
                dropzone.classList.remove('dragover');
                if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                    input.files = e.dataTransfer.files;
                    showFile(e.dataTransfer.files[0]);
                }
            });
        })();
    </script>
</body>
</html>
