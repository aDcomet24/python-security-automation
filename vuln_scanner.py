#!/usr/bin/env python3
"""
Simple Vulnerability / Port Scanner
Part of SDD4005 Python Automation & Secure Coding Project
Author: Liu Tsz Yu Nathan (260062919)

Educational tool only — use only on systems you own or have permission to scan.
"""

import socket
import sys
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime


# Common ports and their typical services / potential risks
COMMON_PORTS = {
    21: ("FTP", "Often allows anonymous login or weak credentials"),
    22: ("SSH", "Brute-force target; ensure key-based auth"),
    23: ("Telnet", "Unencrypted — high risk if open"),
    25: ("SMTP", "Open relay risk"),
    53: ("DNS", "Potential amplification / zone transfer"),
    80: ("HTTP", "Check for outdated web servers / missing headers"),
    110: ("POP3", "Unencrypted email retrieval"),
    143: ("IMAP", "Unencrypted email"),
    443: ("HTTPS", "Verify TLS configuration"),
    445: ("SMB", "Critical — EternalBlue / ransomware vector"),
    3306: ("MySQL", "Database exposure risk"),
    3389: ("RDP", "Brute-force and exploit target"),
    5432: ("PostgreSQL", "Database exposure"),
    8080: ("HTTP-Alt", "Often management interfaces"),
    8443: ("HTTPS-Alt", "Alternative web admin"),
}


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple:
    """Attempt to connect to a single port. Returns (port, is_open, service)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            is_open = result == 0
            service, risk = COMMON_PORTS.get(port, ("Unknown", "Review manually"))
            return port, is_open, service, risk
    except socket.gaierror:
        return port, False, "DNS Error", "Host resolution failed"
    except Exception:
        return port, False, "Error", "Scan failed"


def scan_host(host: str, ports: list, max_workers: int = 50) -> list:
    """Scan a list of ports on the target host using threads."""
    open_ports = []
    print(f"[*] Scanning {host} on {len(ports)} ports...")
    print(f"[*] Started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, host, p): p for p in ports}
        for future in as_completed(futures):
            port, is_open, service, risk = future.result()
            if is_open:
                open_ports.append((port, service, risk))
                print(f"  [OPEN] Port {port:5d}  ({service}) — {risk}")

    return sorted(open_ports)


def print_summary(host: str, open_ports: list) -> None:
    """Print a summary report."""
    print("\n" + "=" * 70)
    print(f"SCAN SUMMARY for {host}")
    print("=" * 70)
    if not open_ports:
        print("No open ports found in the scanned range.")
    else:
        print(f"Found {len(open_ports)} open port(s):\n")
        for port, service, risk in open_ports:
            print(f"  • {port:5d}  {service:12s}  Risk note: {risk}")
    print("=" * 70)
    print("[!] This is an educational scanner. Always obtain authorization before scanning.")


def main():
    parser = argparse.ArgumentParser(
        description="Simple educational port / vulnerability surface scanner"
    )
    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument(
        "-p", "--ports",
        default="common",
        help="Comma-separated ports or 'common' (default) or '1-1024'"
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        help="Socket timeout in seconds (default: 1.0)"
    )
    args = parser.parse_args()

    # Resolve port list
    if args.ports.lower() == "common":
        ports = list(COMMON_PORTS.keys())
    elif "-" in args.ports:
        start, end = map(int, args.ports.split("-"))
        ports = list(range(start, end + 1))
    else:
        ports = [int(p.strip()) for p in args.ports.split(",")]

    try:
        open_ports = scan_host(args.host, ports)
        print_summary(args.host, open_ports)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user.")
        sys.exit(1)


if __name__ == "__main__":
    main()
