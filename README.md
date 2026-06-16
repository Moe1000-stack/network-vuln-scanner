# Network Vulnerability Scanner

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python) ![License](https://img.shields.io/badge/License-MIT-green) ![Security](https://img.shields.io/badge/Focus-Red%20Team-red)

> **Legal Disclaimer:** Only use this tool against systems you own or have explicit written permission to test. Unauthorized scanning is illegal.

A Python-based network vulnerability scanner that integrates with **Nmap**, performs banner grabbing, detects operating systems, and looks up **CVEs** via the NIST NVD API.

## Features

- **Port Scanning** — Full Nmap integration with timing control; raw socket fallback
- **Banner Grabbing** — Grab service banners and parse service/version info
- **OS Fingerprinting** — TTL-based detection + Nmap OS detection
- **CVE Lookup** — Automatic CVE search via NIST NVD API 2.0 for discovered services
- **Multi-format Output** — Colored terminal, HTML report, JSON

## Installation

```bash
# Install system dependency
sudo apt install nmap   # Debian/Ubuntu
brew install nmap       # macOS

git clone https://github.com/Moe1000-stack/network-vuln-scanner
cd network-vuln-scanner
pip install -r requirements.txt
```

## Usage

```bash
# Basic scan (terminal output)
python scanner.py scan --target 192.168.1.1

# Full scan with HTML report
python scanner.py scan --target 192.168.1.1 --ports 1-65535 --output html --output-file report.html

# Fast scan, no CVE lookup
python scanner.py scan --target 10.0.0.1 --timing 4 --no-cve

# JSON output for automation
python scanner.py scan --target 192.168.1.1 --output json
```

## Sample Output

```
=================================================================
  NETWORK VULNERABILITY SCANNER
  Target: 192.168.1.1  |  Ports: 1-1024
=================================================================

  OS Detection: Linux/Unix (TTL ~64) (confidence: 50%, method: ttl)

  Open Ports (3):
  PORT         STATE    SERVICE         VERSION
  ------------------------------------------------------------
  22/tcp       open     ssh             OpenSSH 8.2p1
  80/tcp       open     http            Apache httpd 2.4.41
  443/tcp      open     https           Apache httpd 2.4.41

  CVE Findings:

  [ssh/OpenSSH 8.2p1]
    CVE-2023-38408 [CRITICAL / CVSS 9.8] — ssh-agent in OpenSSH...
    CVE-2021-41617 [HIGH / CVSS 7.0] — sshd in OpenSSH 6.2...
```

## Architecture

```
scanner.py (CLI entry)
├── modules/
│   ├── port_scanner.py   — nmap + socket scanning
│   ├── banner_grabber.py — service banner extraction
│   ├── cve_lookup.py     — NIST NVD API queries
│   └── os_detection.py   — TTL + nmap OS detection
└── reporters/
    ├── html_reporter.py  — dark-theme HTML report
    └── json_reporter.py  — structured JSON output
```

## License

MIT © Mohamed Salama
