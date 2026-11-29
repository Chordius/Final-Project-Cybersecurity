<h2>About DocLab Utility Portal (Hardened Build)</h2>
<p>
    This internal portal provides PDF-to-image conversion and system documentation
    for laboratory infrastructure testing with defense-in-depth security controls enabled.
</p>
<ul>
    <li><strong>Environment:</strong> Isolated Hardened Docker Lab (non-root, read-only rootfs)</li>
    <li><strong>RFI Protection:</strong> Strict allowlist + <code>allow_url_include = Off</code> + <code>allow_url_fopen = Off</code></li>
    <li><strong>Command Injection Protection:</strong> Strict input allowlist + shell-free <code>proc_open()</code> array execution</li>
</ul>
