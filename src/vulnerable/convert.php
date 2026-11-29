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
    <title>PDF to Image Converter — DocLab Utility Portal</title>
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
            <h1>PDF to Image Converter</h1>
            <p class="muted">Upload a PDF document to render its pages as PNG or JPEG images using <code>pdftoppm</code>.</p>

            <?php if ($error !== null): ?>
                <div class="alert-error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></div>
            <?php endif; ?>

            <form method="POST" action="convert.php" enctype="multipart/form-data" class="stack-form">
                <div class="form-row">
                    <div class="form-group">
                        <label for="pdf">PDF File</label>
                        <input type="file" id="pdf" name="pdf" accept=".pdf,application/pdf" required>
                    </div>
                </div>

                <div class="form-row">
                    <div class="form-group">
                        <label for="format">Output Format</label>
                        <select id="format" name="format">
                            <option value="png" <?php echo $format === 'png' ? 'selected' : ''; ?>>PNG</option>
                            <option value="jpeg" <?php echo $format === 'jpeg' ? 'selected' : ''; ?>>JPEG</option>
                        </select>
                    </div>

                    <div class="form-group">
                        <label for="dpi">Resolution (DPI)</label>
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
                        <label for="prefix">Output Filename Prefix</label>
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

                <div>
                    <button type="submit">Convert PDF</button>
                </div>
            </form>
        </div>

        <?php if (!empty($images)): ?>
            <div class="card">
                <h2>Converted Pages (<?php echo count($images); ?>)</h2>
                <div class="gallery">
                    <?php foreach ($images as $imgPath): ?>
                        <div class="gallery-item">
                            <a href="<?php echo htmlspecialchars($imgPath, ENT_QUOTES, 'UTF-8'); ?>" target="_blank" rel="noopener">
                                <img src="<?php echo htmlspecialchars($imgPath, ENT_QUOTES, 'UTF-8'); ?>" alt="Converted PDF page">
                            </a>
                            <div class="gallery-caption">
                                <span><?php echo htmlspecialchars(basename($imgPath), ENT_QUOTES, 'UTF-8'); ?></span>
                                <a class="download-link" href="<?php echo htmlspecialchars($imgPath, ENT_QUOTES, 'UTF-8'); ?>" download>Download</a>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <?php if ($output !== null): ?>
            <div class="card">
                <h2>Converter Output</h2>
                <pre><?php echo htmlspecialchars($output !== '' ? $output : '(Conversion completed with no console output.)', ENT_QUOTES, 'UTF-8'); ?></pre>
            </div>
        <?php endif; ?>
    </main>
</body>
</html>
