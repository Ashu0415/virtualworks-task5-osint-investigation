#!/usr/bin/env python3
"""
Passive OSINT Helper Script for VirtualWorks Task 5.
Queries publicly available DNS records, RDAP registration metadata,
and Certificate Transparency (crt.sh) entries for a given domain.
"""

import argparse
import json
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request


def run_dig(domain: str, rtype: str) -> list[str]:
    """Query DNS records using dig if available."""
    if not shutil.which("dig"):
        return ["[dig not installed]"]
    try:
        proc = subprocess.run(
            ["dig", "+short", rtype, domain],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return lines if lines else ["[No records found]"]
    except Exception as exc:
        return [f"[Error querying {rtype}: {exc}]"]


def fetch_json(url: str, timeout: int = 10):
    """Fetch and decode JSON from a public OSINT endpoint."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "VirtualWorks-Task5-PassiveOSINT/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw)


def check_rdap(domain: str) -> None:
    """Query public RDAP data for domain registration details."""
    url = f"https://rdap.org/domain/{domain}"
    try:
        data = fetch_json(url)
        name = data.get("ldhName") or domain
        handle = data.get("handle", "N/A")
        statuses = data.get("status", [])
        nameservers = [
            ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")
        ]
        events = {
            ev.get("eventAction"): ev.get("eventDate")
            for ev in data.get("events", [])
            if ev.get("eventAction")
        }
        print(f"  Domain: {name} (Handle: {handle})")
        if statuses:
            print(f"  Status: {', '.join(statuses)}")
        if events:
            for action, date in events.items():
                print(f"  Event [{action}]: {date}")
        if nameservers:
            print(f"  Nameservers: {', '.join(nameservers)}")
    except urllib.error.HTTPError as exc:
        print(f"  RDAP lookup returned HTTP {exc.code}")
    except Exception as exc:
        print(f"  RDAP lookup unavailable ({exc})")


def check_crt_sh(domain: str) -> None:
    """Query Certificate Transparency logs via crt.sh for observed hostnames."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        entries = fetch_json(url, timeout=12)
        names: set[str] = set()
        if isinstance(entries, list):
            for item in entries:
                common_name = item.get("common_name", "")
                name_value = item.get("name_value", "")
                for candidate in [common_name, *str(name_value).splitlines()]:
                    cleaned = candidate.strip().lstrip("*.")
                    if cleaned and domain in cleaned:
                        names.add(cleaned)
        sorted_names = sorted(names)
        print(f"  Unique hostnames observed in CT logs: {len(sorted_names)}")
        for host in sorted_names[:25]:
            print(f"    - {host}")
        if len(sorted_names) > 25:
            print(f"    ... ({len(sorted_names) - 25} more)")
    except Exception as exc:
        print(f"  crt.sh lookup unavailable ({exc})")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Passive OSINT footprint collector for a domain (Task 5)"
    )
    parser.add_argument("domain", help="Target domain name (e.g., example.com)")
    args = parser.parse_args()

    domain = args.domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]

    print("=" * 56)
    print(f"Passive OSINT Report: {domain}")
    print("=" * 56)

    print("\n[1] Basic A / AAAA Resolution")
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = sorted({sockaddr[0] for _, _, _, _, sockaddr in infos})
        print("  Resolved IPs:", ", ".join(ips) if ips else "None")
    except socket.gaierror as exc:
        print(f"  Resolution failed: {exc}")

    print("\n[2] Public DNS Records (NS, MX, TXT)")
    for rtype in ("NS", "MX", "TXT"):
        print(f"  {rtype}:")
        for line in run_dig(domain, rtype):
            print(f"    {line}")

    print("\n[3] RDAP Domain Metadata")
    check_rdap(domain)

    print("\n[4] Certificate Transparency Hostnames (crt.sh)")
    check_crt_sh(domain)

    print("\n" + "=" * 56)
    return 0


if __name__ == "__main__":
    sys.exit(main())
