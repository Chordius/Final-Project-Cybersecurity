<?php
/**
 * HARDENED ENDPOINT: OS Command Injection (CWE-78) & Upload Validation (CWE-434) Remediation
 *
 * Security Controls Applied (Defense in Depth):
 *   1. Strict allowlist validation for every user input:
 *      - format: strictly 'png' or 'jpeg'
 *      - dpi:    strictly integer allowlist (72, 150, 300)
 *      - prefix: strictly /^[A-Za-z0-9_-]{1,40}$/ (blocks all shell metacharacters & traversal)
 *   2. User-supplied uploaded filename is NEVER used on disk or in command arguments.
 *      Server generates a random hex job ID via random_bytes(16) and stores temporary
 *      PDF uploads outside the webroot (/tmp/doclab-uploads) with cleanup after conversion.
 *   3. Deep file verification: upload error check, 10 MB size cap, .pdf extension,
 *      MIME type check via finfo ('application/pdf'), and '%PDF-' magic header verification.
 *   4. Shell-free execution via proc_open() with an explicit argument array passed directly
 *      to /usr/bin/pdftoppm (never invokes /bin/sh), plus page limit (-l 20).
 *   5. PHP runtime disables shell_exec/exec/system/passthru/popen/fsockopen via disable_functions.
 *   6. External dropzone.js complies with strict Content-Security-Policy (no inline scripts).
 */

const ALLOWED_FORMATS = ['png', 'jpeg'];
const ALLOWED_DPIS = [72, 150, 300];
const MAX_PDF_BYTES = 10 * 1024 * 1024; // 10 MB
const MAX_RENDER_PAGES = 20;

$dpi = '150';
$format = 'png';
$prefix = 'page';
$output = null;
$error = null;
$images = [];

$tempUploadsDir = '/tmp/doclab-uploads';
$outputBaseDir = __DIR__ . '/output';

function sanitize_log(string $value): string
{
    return preg_replace('/[\r\n\t]+/', ' ', substr($value, 0, 120));
}

function is_valid_pdf_file(string $tmpPath): bool
{
    if (!is_uploaded_file($tmpPath)) {
        return false;
    }

    $size = filesize($tmpPath);
    if ($size === false || $size <= 5 || $size > MAX_PDF_BYTES) {
        return false;
    }

    $fh = fopen($tmpPath, 'rb');
    if ($fh === false) {
        return false;
    }
    $magic = fread($fh, 5);
    fclose($fh);
    if ($magic !== '%PDF-') {
        return false;
    }

    if (class_exists('finfo')) {
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime = $finfo->file($tmpPath);
        if ($mime !== 'application/pdf') {
            return false;
        }
    }

    return true;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $rawFormat = $_POST['format'] ?? 'png';
    $rawDpi = trim((string) ($_POST['dpi'] ?? '150'));
    $rawPrefix = trim((string) ($_POST['prefix'] ?? 'page'));

    $format = is_string($rawFormat) ? $rawFormat : '';
    $dpi = $rawDpi;
    $prefix = $rawPrefix !== '' ? $rawPrefix : 'page';

    // 1. Validate format against strict allowlist
    if (!in_array($format, ALLOWED_FORMATS, true)) {
        http_response_code(400);
        error_log('[SECURITY][CMDI-BLOCKED] Rejected invalid format: ' . sanitize_log($format));
        $error = 'Invalid output format. Allowed values are PNG or JPEG.';
    }
    // 2. Validate DPI against strict integer allowlist
    elseif (!ctype_digit($dpi) || !in_array((int) $dpi, ALLOWED_DPIS, true)) {
        http_response_code(400);
        error_log('[SECURITY][CMDI-BLOCKED] Rejected invalid DPI: ' . sanitize_log($dpi));
        $error = 'Invalid resolution (DPI). Allowed values are 72, 150, or 300.';
    }
    // 3. Validate filename prefix against strict regex allowlist
    elseif (!preg_match('/^[A-Za-z0-9_-]{1,40}$/', $prefix)) {
        http_response_code(400);
        error_log('[SECURITY][CMDI-BLOCKED] Rejected invalid prefix: ' . sanitize_log($prefix));
        $error = 'Invalid output filename prefix. Use only letters, numbers, hyphens, and underscores (1-40 characters).';
    }
    // 4. Validate uploaded file presence and upload status
    elseif (!isset($_FILES['pdf']) || !is_array($_FILES['pdf']) || $_FILES['pdf']['error'] !== UPLOAD_ERR_OK) {
        http_response_code(400);
        $error = 'Please upload a valid PDF file.';
    } else {
        $ext = strtolower(pathinfo((string) ($_FILES['pdf']['name'] ?? ''), PATHINFO_EXTENSION));
        $tmpPath = (string) ($_FILES['pdf']['tmp_name'] ?? '');

        if ($ext !== 'pdf' || !is_valid_pdf_file($tmpPath)) {
            http_response_code(400);
            error_log('[SECURITY][UPLOAD-BLOCKED] Rejected invalid PDF upload.');
            $error = 'Uploaded file must be a valid PDF document (max 10 MB).';
        } else {
            if (!is_dir($tempUploadsDir) && !mkdir($tempUploadsDir, 0700, true) && !is_dir($tempUploadsDir)) {
                http_response_code(500);
                $error = 'Server storage initialization failed.';
            } elseif (!is_dir($outputBaseDir) && !mkdir($outputBaseDir, 0750, true) && !is_dir($outputBaseDir)) {
                http_response_code(500);
                $error = 'Server output initialization failed.';
            } else {
                // Server-generated random job ID: user filename never touches filesystem or process args
                $jobId = bin2hex(random_bytes(16));
                $pdfPath = $tempUploadsDir . '/' . $jobId . '.pdf';
                $jobDir = $outputBaseDir . '/' . $jobId;

                if (!mkdir($jobDir, 0750, true) && !is_dir($jobDir)) {
                    http_response_code(500);
                    $error = 'Failed to create conversion workspace.';
                } elseif (!move_uploaded_file($tmpPath, $pdfPath)) {
                    http_response_code(500);
                    $error = 'Failed to stage uploaded PDF file.';
                } else {
                    try {
                        $flag = ($format === 'jpeg') ? '-jpeg' : '-png';
                        $dpiInt = (int) $dpi;

                        // Shell-free execution: explicit argument array directly to /usr/bin/pdftoppm
                        // Both path arguments are server-controlled absolute paths starting with '/'.
                        $cmd = [
                            '/usr/bin/pdftoppm',
                            $flag,
                            '-r',
                            (string) $dpiInt,
                            '-l',
                            (string) MAX_RENDER_PAGES,
                            $pdfPath,
                            $jobDir . '/' . $prefix,
                        ];

                        $descriptors = [
                            0 => ['pipe', 'r'],
                            1 => ['pipe', 'w'],
                            2 => ['pipe', 'w'],
                        ];

                        $process = proc_open($cmd, $descriptors, $pipes);
                        if (!is_resource($process)) {
                            http_response_code(500);
                            $error = 'Failed to start PDF converter process.';
                        } else {
                            fclose($pipes[0]);
                            $stdout = stream_get_contents($pipes[1]);
                            $stderr = stream_get_contents($pipes[2]);
                            fclose($pipes[1]);
                            fclose($pipes[2]);
                            $exitCode = proc_close($process);

                            if ($exitCode !== 0) {
                                http_response_code(422);
                                error_log('[CONVERTER] pdftoppm exited with code ' . $exitCode . ': ' . sanitize_log((string) $stderr));
                                $error = 'PDF conversion failed. Ensure the uploaded file is a valid, unencrypted PDF.';
                            } else {
                                $output = trim((string) $stdout . "\n" . (string) $stderr);
                                $pattern = ($format === 'jpeg') ? $jobDir . '/*.jpg' : $jobDir . '/*.png';
                                $matched = glob($pattern) ?: [];
                                sort($matched, SORT_NATURAL);
                                foreach ($matched as $file) {
                                    $images[] = 'output/' . $jobId . '/' . basename($file);
                                }
                            }
                        }
                    } finally {
                        // Clean up staged PDF outside webroot immediately after rendering
                        if (is_file($pdfPath)) {
                            unlink($pdfPath);
                        }
                    }
                }
            }
        }
    }
}

$safeFormatDisplay = in_array($format, ALLOWED_FORMATS, true) ? strtoupper($format) : 'INVALID';
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PDF to Image Converter — DocLab Office 2003 (Hardened)</title>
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
            <a class="active" href="convert.php">PDF Converter</a>
            <a href="viewer.php?page=about">Doc Viewer</a>
        </nav>
    </header>

    <main>
        <div class="card paper">
            <h1>PDF to Image Converter</h1>
            <p class="muted">
                Select a validated PDF document to export up to <?php echo MAX_RENDER_PAGES; ?> pages as PNG or JPEG images
                using shell-free <code>pdftoppm</code> execution.
            </p>

            <?php if ($error !== null): ?>
                <div class="alert-error">
                    <strong>Request Blocked (HTTP <?php echo http_response_code(); ?>):</strong>
                    <?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?>
                </div>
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
                            <div class="dropzone-sub">Maximum upload size: 10 MB &bull; Verified <code>%PDF-</code> header &bull; Random isolated job ID</div>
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
                            <label for="dpi">Resolution (DPI: 72, 150, or 300):</label>
                            <input
                                type="text"
                                id="dpi"
                                name="dpi"
                                placeholder="72, 150, or 300"
                                value="<?php echo htmlspecialchars($dpi, ENT_QUOTES, 'UTF-8'); ?>"
                                required
                            >
                        </div>

                        <div class="form-group">
                            <label for="prefix">Output Filename Prefix (A-Z, 0-9, _ or -):</label>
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
                    <span>C:\DOCLAB\bin\pdftoppm.exe — Converter Console Output (Shell-Free)</span>
                    <span>[safe]</span>
                </div>
                <pre><?php echo htmlspecialchars($output !== '' ? $output : '(Conversion completed cleanly with no console output.)', ENT_QUOTES, 'UTF-8'); ?></pre>
            </div>
        <?php endif; ?>

        <div class="statusbar">
            <span class="status-pane"><?php echo $error !== null ? 'Blocked' : 'Ready'; ?></span>
            <span class="status-pane">Engine: poppler-utils (proc_open array)</span>
            <span class="status-pane">Format: <?php echo htmlspecialchars($safeFormatDisplay, ENT_QUOTES, 'UTF-8'); ?></span>
        </div>
    </main>

    <script src="dropzone.js" defer></script>
</body>
</html>
