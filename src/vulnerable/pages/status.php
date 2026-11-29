<h2>Service Status</h2>
<p>All local portal services are operational.</p>
<ul>
    <li><strong>Web Server:</strong> Apache HTTP Server (port 8080)</li>
    <li><strong>Container Hostname:</strong> <?php echo htmlspecialchars(gethostname() ?: 'unknown', ENT_QUOTES, 'UTF-8'); ?></li>
    <li><strong>Server Time (UTC):</strong> <?php echo htmlspecialchars(gmdate('Y-m-d H:i:s'), ENT_QUOTES, 'UTF-8'); ?></li>
</ul>
