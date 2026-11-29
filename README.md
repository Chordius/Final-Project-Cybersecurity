# Kemjar Final Project — OS Command Injection & RFI Lab

> **SECURITY WARNING:** This project contains **intentionally vulnerable** web application code (`src/vulnerable/`) created strictly for local academic demonstration, penetration testing practice, and defensive remediation analysis. **Never deploy this application to a public server, cloud host, or LAN.** Run it **only** locally inside Docker bound to loopback / host-only lab interfaces.

## Overview

A custom, sandboxed PHP web application (**DocLab Utility Portal**) demonstrating two critical web vulnerabilities and their hardened remediations:

1. **OS Command Injection (CWE-78)** (`convert.php`) — PDF-to-image converter where unsanitized user options (`dpi`, `prefix`) and uploaded filename are concatenated into `shell_exec("pdftoppm ...")` in the vulnerable build, and remediated via strict allowlist validation, server-generated random job IDs, deep PDF validation, and shell-free `proc_open()` array execution in the hardened build.
2. **Remote File Inclusion / RFI (CWE-98)** (`viewer.php`) — Unsanitized `$_GET['page']` passed to `include()` with `allow_url_include = On` in the vulnerable build, and remediated via `allow_url_include = Off`, `allow_url_fopen = Off`, `open_basedir`, strict hardcoded key allowlist (`about`, `status`), and `realpath()` canonical verification in the hardened build.

## Architecture

All services run inside isolated, non-root Docker containers on a private bridge network (`lab-net`):

| Service | Host Binding | Purpose |
| :--- | :--- | :--- |
| `target-vuln` | `http://192.168.56.1:8080` | Intentionally vulnerable PHP 8.2 + Apache target (runs as `www-data`) |
| `target-patched` | `http://192.168.56.1:8081` & `http://127.0.0.1:8081` | Hardened PHP 8.2 + Apache target (read-only rootfs, `cap_drop: ALL`, `noexec` tmpfs, hardened `php.ini` & Apache security headers) |
| `rfi-server` | Internal only (`http://rfi-server:8000`) | Lightweight Python HTTP server hosting benign RFI test file (`demo.txt`) inside `lab-net` |

## Quick Start

Start the lab (both vulnerable and hardened targets + internal RFI test server):
```powershell
docker compose up --build -d
```

Access the portals:
- Vulnerable target: `http://192.168.56.1:8080`
- Hardened target: `http://127.0.0.1:8081` (or `http://192.168.56.1:8081` from Kali VM)

View RFI server access logs (to verify `rfi-server` receives requests from `target-vuln` and **zero** requests from `target-patched`):
```powershell
docker compose logs -f rfi-server
```

View security block logs from the hardened container:
```powershell
docker compose logs -f target-patched
```

Tear down and reset all ephemeral state cleanly:
```powershell
docker compose down -v
```

## Benign Verification & Proof of Remediation

### Stage (c) Exploitation on `target-vuln` (`:8080`)
- **Command Injection (`convert.php`):**
  - Normal input: Upload any `.pdf` with DPI `150` and Output Prefix `page`
  - Benign injection test: Upload any `.pdf` with Output Prefix `page; id; whoami; hostname`
- **Remote File Inclusion (`viewer.php`):**
  - Normal input: `http://192.168.56.1:8080/viewer.php?page=pages/about.php`
  - Benign RFI test: `http://192.168.56.1:8080/viewer.php?page=http://rfi-server:8000/demo.txt`

### Stage (e) Proof of Remediation on `target-patched` (`:8081`)
Run the automated verification suite (checks security headers, normal functionality, RFI/LFI blocking, and OS Command Injection blocking):
```powershell
python scripts/verify_hardening.py http://127.0.0.1:8081
```
Manual browser / `curl` re-tests:
- **RFI re-test:** `http://127.0.0.1:8081/viewer.php?page=http://rfi-server:8000/demo.txt` -> blocked with **HTTP 400 Bad Request**
- **LFI re-test:** `http://127.0.0.1:8081/viewer.php?page=../../../../etc/passwd` -> blocked with **HTTP 400 Bad Request**
- **Normal Doc Viewer:** `http://127.0.0.1:8081/viewer.php?page=about` and `?page=status` -> **HTTP 200 OK**
- **Command Injection re-test:** Upload a `.pdf` on `http://127.0.0.1:8081/convert.php` with Output Prefix `page; id; whoami; hostname` or DPI `150; id` -> blocked with **HTTP 400 Bad Request**
- **Normal PDF conversion:** Upload a `.pdf` with DPI `150` and Output Prefix `page` -> **HTTP 200 OK** (renders PNG/JPEG cleanly)
