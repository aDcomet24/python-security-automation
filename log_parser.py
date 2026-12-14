#!/usr/bin/env python3
"""
Simple Log Parser for Failed Login Detection
Part of SDD4005 Python Automation & Secure Coding Project
Author: Liu Tsz Yu Nathan (260062919)
"""

import re
import sys
from collections import defaultdict
from datetime import datetime


def parse_failed_logins(log_file: str) -> dict:
    """
    Parse a log file and extract failed login attempts.
    Supports common formats like SSH auth.log or custom application logs.
    """
    # Common patterns for failed logins
    patterns = [
        # SSH style: Failed password for user from IP
        re.compile(
            r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*?'
            r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)'
        ),
        # Generic: FAILED LOGIN user=xxx ip=xxx
        re.compile(
            r'(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}).*?'
            r'(?:FAILED|failed|FAIL).*?(?:user|username)[=:\s]+(?P<user>\S+).*?'
            r'(?:ip|from|source)[=:\s]+(?P<ip>[\d.]+)',
            re.IGNORECASE
        ),
        # Simple: [timestamp] LOGIN FAIL user ip
        re.compile(
            r'\[?(?P<timestamp>[\d\-:\sT]+)\]?\s+LOGIN\s+FAIL\s+(?P<user>\S+)\s+(?P<ip>[\d.]+)'
        ),
    ]

    results = defaultdict(list)
    total_failures = 0

    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                for pattern in patterns:
                    match = pattern.search(line)
                    if match:
                        data = match.groupdict()
                        entry = {
                            'line': line_num,
                            'timestamp': data.get('timestamp', 'unknown'),
                            'user': data.get('user', 'unknown'),
                            'ip': data.get('ip', 'unknown'),
                            'raw': line.strip()
                        }
                        results[data.get('ip', 'unknown')].append(entry)
                        total_failures += 1
                        break
    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {log_file}", file=sys.stderr)
        return {}
    except Exception as e:
        print(f"[ERROR] Failed to parse log: {e}", file=sys.stderr)
        return {}

    return {
        'by_ip': dict(results),
        'total_failures': total_failures,
        'unique_ips': len(results)
    }


def print_report(parsed: dict) -> None:
    """Pretty-print the parsing results."""
    if not parsed or parsed.get('total_failures', 0) == 0:
        print("No failed login attempts found.")
        return

    print("=" * 60)
    print("FAILED LOGIN REPORT")
    print("=" * 60)
    print(f"Total Failures : {parsed['total_failures']}")
    print(f"Unique Source IPs: {parsed['unique_ips']}")
    print("-" * 60)

    # Sort by number of attempts (descending)
    sorted_ips = sorted(
        parsed['by_ip'].items(),
        key=lambda x: len(x[1]),
        reverse=True
    )

    for ip, attempts in sorted_ips:
        print(f"\n[IP] {ip}  —  {len(attempts)} attempt(s)")
        for att in attempts[:5]:  # show first 5
            print(f"    • {att['timestamp']} | user={att['user']}")
        if len(attempts) > 5:
            print(f"    ... and {len(attempts) - 5} more")

    print("\n" + "=" * 60)


def main():
    if len(sys.argv) < 2:
        print("Usage: python log_parser.py <logfile>")
        print("Example: python log_parser.py sample_auth.log")
        sys.exit(1)

    log_file = sys.argv[1]
    print(f"[*] Parsing log file: {log_file}")
    parsed = parse_failed_logins(log_file)
    print_report(parsed)


if __name__ == "__main__":
    main()
