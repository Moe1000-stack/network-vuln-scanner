#!/usr/bin/env python3
"""
Network Vulnerability Scanner — Scan targets for open ports, grab service banners,
detect OS, and look up CVEs for discovered services.

Usage:
    python scanner.py scan --target 192.168.1.1
    python scanner.py scan --target 10.0.0.0/24 --ports 1-1024 --output html
"""

import argparse
import json
import sys

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    class Fore:
        RED = YELLOW = GREEN = CYAN = WHITE = BLUE = ""
    class Style:
        BRIGHT = RESET_ALL = ""

from modules import port_scanner, banner_grabber, cve_lookup, os_detection
from reporters import json_reporter, html_reporter


def print_terminal(target, ports_arg, scan_results, cve_results, os_info):
    open_ports = [r for r in scan_results if r.get("state") == "open"]

    print(f"\n{Style.BRIGHT}{'='*65}")
    print(f"  NETWORK VULNERABILITY SCANNER")
    print(f"  Target: {target}  |  Ports: {ports_arg}")
    print(f"{'='*65}{Style.RESET_ALL}")

    if os_info.get("os_guess") and os_info["os_guess"] != "Unknown":
        print(f"\n  {Style.BRIGHT}OS Detection:{Style.RESET_ALL} {os_info['os_guess']} "
              f"(confidence: {os_info.get('confidence', 0)}%, method: {os_info.get('method', 'N/A')})")

    print(f"\n  {Style.BRIGHT}Open Ports ({len(open_ports)}):{Style.RESET_ALL}")
    if not open_ports:
        print(f"  {Fore.GREEN}No open ports found.{Style.RESET_ALL}")
    else:
        print(f"  {'PORT':<12} {'STATE':<8} {'SERVICE':<15} {'VERSION'}")
        print(f"  {'-'*60}")
        for r in open_ports:
            port_str = f"{r['port']}/{r.get('protocol','tcp')}"
            print(f"  {Fore.CYAN}{port_str:<12}{Style.RESET_ALL} "
                  f"{Fore.GREEN}{r.get('state',''):<8}{Style.RESET_ALL} "
                  f"{r.get('service',''):<15} {r.get('version','')}")

    print(f"\n  {Style.BRIGHT}CVE Findings:{Style.RESET_ALL}")
    found_cves = False
    for service_key, cves in cve_results.items():
        real_cves = [c for c in cves if "error" not in c]
        if real_cves:
            found_cves = True
            print(f"\n  [{Fore.YELLOW}{service_key}{Style.RESET_ALL}]")
            for cve in real_cves:
                sev = cve.get("severity", "UNKNOWN")
                sev_color = {
                    "CRITICAL": Fore.RED, "HIGH": Fore.YELLOW,
                    "MEDIUM": Fore.YELLOW, "LOW": Fore.CYAN
                }.get(sev.upper(), "")
                score = cve.get("cvss_score", "N/A")
                print(f"    {sev_color}{cve['cve_id']}{Style.RESET_ALL} "
                      f"[{sev} / CVSS {score}] — {cve['description'][:80]}...")

    if not found_cves:
        print(f"  {Fore.GREEN}No CVEs found for detected services.{Style.RESET_ALL}")
    print()


def run_scan(args):
    print(f"[*] Scanning {args.target} (ports {args.ports})...")

    # Port scan
    scan_results = port_scanner.scan(args.target, args.ports, timing=args.timing)
    open_ports = [r for r in scan_results if r.get("state") == "open"]
    print(f"[*] Found {len(open_ports)} open port(s)")

    # Banner grabbing for ports not identified by nmap
    for result in open_ports:
        if not result.get("banner") and not result.get("version"):
            banner_info = banner_grabber.grab(args.target, result["port"])
            result.update(banner_info)

    # OS detection
    os_info = {}
    if not args.no_os:
        print("[*] Detecting OS...")
        os_info = os_detection.detect(args.target)

    # CVE lookup
    cve_results = {}
    if not args.no_cve:
        services = [
            (r.get("service", ""), r.get("version", ""))
            for r in open_ports
            if r.get("service")
        ]
        if services:
            print(f"[*] Looking up CVEs for {len(services)} service(s)...")
            cve_results = cve_lookup.bulk_lookup(services)

    if args.output == "html":
        content = html_reporter.generate(args.target, args.ports, scan_results, cve_results)
        out_file = args.output_file or "scan_report.html"
        with open(out_file, "w") as f:
            f.write(content)
        print(f"[+] HTML report saved to: {out_file}")

    elif args.output == "json":
        content = json_reporter.generate(args.target, args.ports, scan_results, cve_results, os_info)
        if args.output_file:
            with open(args.output_file, "w") as f:
                f.write(content)
            print(f"[+] JSON report saved to: {args.output_file}")
        else:
            print(content)

    else:
        print_terminal(args.target, args.ports, scan_results, cve_results, os_info)


def main():
    parser = argparse.ArgumentParser(
        description="Network Vulnerability Scanner — port scan + CVE lookup"
    )
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a target host or network")
    scan.add_argument("--target", required=True, help="Target IP, hostname, or CIDR range")
    scan.add_argument("--ports", default="1-1024", help="Port range (default: 1-1024)")
    scan.add_argument("--timing", type=int, default=3, choices=range(0, 6),
                      help="Nmap timing template 0-5 (default: 3)")
    scan.add_argument("--output", choices=["terminal", "json", "html"], default="terminal")
    scan.add_argument("--output-file", dest="output_file", help="Output file path")
    scan.add_argument("--no-cve", dest="no_cve", action="store_true", help="Skip CVE lookup")
    scan.add_argument("--no-os", dest="no_os", action="store_true", help="Skip OS detection")

    args = parser.parse_args()
    if args.command == "scan":
        run_scan(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
