<h2>Service &amp; Security Status</h2>
<p>All local portal services and runtime hardening controls are active.</p>
<ul>
    <li><strong>Web Server:</strong> Apache HTTP Server (unprivileged port 8080, non-root <code>www-data</code>)</li>
    <li><strong><code>allow_url_include</code>:</strong> <?php echo ini_get('allow_url_include') ? 'On' : 'Off'; ?></li>
    <li><strong><code>allow_url_fopen</code>:</strong> <?php echo ini_get('allow_url_fopen') ? 'On' : 'Off'; ?></li>
    <li><strong><code>expose_php</code>:</strong> <?php echo ini_get('expose_php') ? 'On' : 'Off'; ?></li>
    <li><strong><code>open_basedir</code>:</strong> <code><?php echo htmlspecialchars((string) ini_get('open_basedir'), ENT_QUOTES, 'UTF-8'); ?></code></li>
    <li><strong>Shell &amp; Socket Functions Disabled:</strong> <?php echo (!function_exists('shell_exec') && !function_exists('fsockopen')) ? 'Yes (<code>shell_exec</code>, <code>fsockopen</code>, etc.)' : 'Partial'; ?></li>
    <li><strong>Server Time (UTC):</strong> <?php echo htmlspecialchars(gmdate('Y-m-d H:i:s'), ENT_QUOTES, 'UTF-8'); ?></li>
</ul>
