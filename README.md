# Kemjar Final Project — OS Command Injection & RFI Lab

> **SECURITY WARNING:** This project contains **intentionally vulnerable** web application code created strictly for local academic demonstration, penetration testing practice, and defensive remediation analysis. **Never deploy this application to a public server, cloud host, or LAN.** Run it **only** locally inside Docker bound to `127.0.0.1`.

## Overview

A custom, sandboxed PHP web application (**DocLab Utility Portal**) demonstrating two critical web vulnerabilities and their secure remediations:

1. **OS Command Injection** (`convert.php`) — PDF-to-image converter where unsanitized user options (`dpi`, `prefix`) are concatenated into `shell_exec("pdftoppm ...")`.
2. **Remote File Inclusion (RFI)** (`viewer.php`) — Unsanitized `$_GET['page']` passed to `include()` with `allow_url_include = On`.

## Architecture

All services run inside isolated, non-root Docker containers on a private bridge network (`lab-net`):

| Service | Host Binding | Purpose |
| :--- | :--- | :--- |
| `target-vuln` | `http://127.0.0.1:8080` | Intentionally vulnerable PHP 8.2 + Apache target (runs as `www-data`) |
| `rfi-server` | Internal only (`http://rfi-server:8000`) | Lightweight Python HTTP server hosting benign RFI test files inside `lab-net` |

*(Phase 3 will add `target-patched` on `http://127.0.0.1:8081`.)*

## Quick Start

Start the lab:
```powershell
docker compose up --build -d
```

Open the vulnerable portal in your browser:
- `http://127.0.0.1:8080`

View RFI server access logs (useful for report evidence):
```powershell
docker compose logs -f rfi-server
```

Tear down and reset all ephemeral state cleanly:
```powershell
docker compose down -v
```

## Benign Verification Inputs

- **Command Injection (`convert.php`):**
  - Normal input: Upload any `.pdf` with DPI `150` and Output Prefix `page`
  - Benign injection test: Upload any `.pdf` with Output Prefix `page; id; whoami; hostname`
- **Remote File Inclusion (`viewer.php`):**
  - Normal input: `http://127.0.0.1:8080/viewer.php?page=pages/about.php`
  - Benign RFI test: `http://127.0.0.1:8080/viewer.php?page=http://rfi-server:8000/demo.txt`
"# Final-Project-Cybersecurity" 
