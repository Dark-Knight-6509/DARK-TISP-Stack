#!/usr/bin/env python3
"""
export_suricata_rules.py  –  TISP Suricata/IDS Rule Exporter

Fetches published, IDS-flagged MISP attributes filtered by TLP level,
generates Suricata 7 rules for network indicators (IP/domain/URL),
and optionally pushes the rules file to a remote sensor over SSH.

Usage:
    python export_suricata_rules.py [--tlp GREEN] [--days 7]
                                    [--output /etc/suricata/rules/tisp.rules]
                                    [--ssh user@sensor]

Environment variables:
    MISP_URL   – https://tisp.local
    MISP_KEY   – 40-hex automation key
    VERIFY_TLS – "false" to skip TLS (lab only)
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import logging
import os
import re
import sys
from datetime import datetime, timedelta
from typing import List, Optional, Tuple

try:
    from pymisp import PyMISP
except ImportError:
    print("ERROR: pip install pymisp", file=sys.stderr)
    sys.exit(1)

log = logging.getLogger("tisp.suricata")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)

# ---------------------------------------------------------------------------
# Suricata rule base SIDs — TISP reserved range 9900000–9999999
# ---------------------------------------------------------------------------
SID_IP_SRC   = 9900001
SID_IP_DST   = 9910001
SID_DOMAIN   = 9920001
SID_URL      = 9930001
SID_JA3      = 9940001

TLP_MAX_DISTRIBUTION = {
    "WHITE":        0,
    "GREEN":        1,
    "AMBER":        4,
    "AMBER+STRICT": 4,
    "RED":          0,
}

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------
_RESERVED_NETS = [
    ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16", "::1/128",
        "fc00::/7", "fe80::/10",
    )
]

def is_public_ip(addr_str: str) -> bool:
    """Return True if addr_str is a routable public IPv4 or IPv6 address."""
    try:
        addr = ipaddress.ip_address(addr_str.split("|")[0].strip())
        return not any(addr in net for net in _RESERVED_NETS)
    except ValueError:
        return False


def sanitise_domain(value: str) -> Optional[str]:
    """Strip leading dot, validate label structure, return None if invalid."""
    value = value.lstrip(".").lower().strip()
    if not value or value.endswith(".local") or value.endswith(".internal"):
        return None
    # Must have at least one dot and only valid chars
    if re.match(r"^([a-z0-9]([a-z0-9\-]*[a-z0-9])?\.)+[a-z]{2,}$", value):
        return value
    return None


def sanitise_url(value: str) -> Optional[str]:
    """Return URL if it starts with http and doesn't target RFC1918."""
    if not value.startswith("http"):
        return None
    # Quick check: extract host, skip if RFC1918
    m = re.match(r"https?://([^/:@\s]+)", value)
    if not m:
        return None
    host = m.group(1)
    try:
        if not is_public_ip(host):
            # it might be a domain — that's fine
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                return None
    except Exception:
        pass
    return value[:2000]


# ---------------------------------------------------------------------------
# Rule generators
# ---------------------------------------------------------------------------
def rule_ip_traffic(
    addr: str, direction: str, sid: int, tlp: str, event_id: int, comment: str
) -> str:
    src = addr if direction == "src" else "any"
    dst = addr if direction == "dst" else "any"
    sp  = "any"
    dp  = "any"
    return (
        f'alert ip {src} {sp} -> {dst} {dp} '
        f'(msg:"TISP-TLP:{tlp} Threat IP [{direction}] {addr}"; '
        f'threshold: type limit, track by_src, count 1, seconds 60; '
        f'reference:url,tisp.local/events/view/{event_id}; '
        f'classtype:trojan-activity; '
        f'sid:{sid}; rev:1; '
        f'metadata:tlp {tlp.lower()}, misp_event {event_id};)'
    )


def rule_dns_domain(domain: str, sid: int, tlp: str, event_id: int) -> str:
    return (
        f'alert dns $HOME_NET any -> any 53 '
        f'(msg:"TISP-TLP:{tlp} Malicious DNS Query [{domain}]"; '
        f'dns.query; content:"{domain}"; nocase; '
        f'threshold: type limit, track by_src, count 1, seconds 300; '
        f'reference:url,tisp.local/events/view/{event_id}; '
        f'classtype:dns-query; '
        f'sid:{sid}; rev:1; '
        f'metadata:tlp {tlp.lower()}, misp_event {event_id};)'
    )


def rule_http_url(url: str, sid: int, tlp: str, event_id: int) -> str:
    # Extract path for content match; truncate at 100 chars for rule safety
    m = re.match(r"https?://[^/]+(/.{0,100})", url)
    path = m.group(1) if m else "/"
    path_escaped = path.replace('"', '\\"').replace(";", "\\;")
    return (
        f'alert http $HOME_NET any -> $EXTERNAL_NET any '
        f'(msg:"TISP-TLP:{tlp} HTTP Request to Malicious URL"; '
        f'http.uri; content:"{path_escaped}"; nocase; '
        f'threshold: type limit, track by_src, count 1, seconds 300; '
        f'reference:url,tisp.local/events/view/{event_id}; '
        f'classtype:trojan-activity; '
        f'sid:{sid}; rev:1; '
        f'metadata:tlp {tlp.lower()}, misp_event {event_id};)'
    )


def rule_ja3(ja3: str, sid: int, tlp: str, event_id: int) -> str:
    return (
        f'alert tls $HOME_NET any -> $EXTERNAL_NET any '
        f'(msg:"TISP-TLP:{tlp} Malicious TLS JA3 Hash [{ja3[:8]}...]"; '
        f'ja3.hash; content:"{ja3}"; nocase; '
        f'reference:url,tisp.local/events/view/{event_id}; '
        f'classtype:trojan-activity; '
        f'sid:{sid}; rev:1; '
        f'metadata:tlp {tlp.lower()}, misp_event {event_id};)'
    )


# ---------------------------------------------------------------------------
# MISP → rules pipeline
# ---------------------------------------------------------------------------
def connect_misp() -> PyMISP:
    url        = os.environ.get("MISP_URL", "https://tisp.local")
    key        = os.environ.get("MISP_KEY", "")
    verify_tls = os.environ.get("VERIFY_TLS", "true").lower() != "false"
    if not key:
        log.error("MISP_KEY not set"); sys.exit(1)
    return PyMISP(url, key, ssl=verify_tls)


def build_rules(
    misp: PyMISP,
    tlp_max: str = "GREEN",
    days: int = 7,
) -> Tuple[List[str], dict]:
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")
    log.info("Fetching IDS attributes from last %d days (TLP≤%s) …", days, tlp_max)

    # Build allowed TLP tags list
    tlp_order  = ["WHITE", "GREEN", "AMBER", "AMBER+STRICT", "RED"]
    max_idx    = tlp_order.index(tlp_max.upper()) if tlp_max.upper() in tlp_order else 1
    allowed    = tlp_order[:max_idx + 1]
    tlp_tags   = [f"tlp:{t.lower()}" for t in allowed]

    attrs = misp.search(
        controller="attributes",
        date_from=since,
        to_ids=True,
        published=True,
        tags=tlp_tags,
        pythonify=True,
    )
    log.info("Found %d candidate IDS attributes.", len(attrs))

    rules: List[str]  = []
    stats = {"ip_src": 0, "ip_dst": 0, "domain": 0, "url": 0, "ja3": 0, "skipped": 0}
    sid_counters = {
        "ip_src": SID_IP_SRC, "ip_dst": SID_IP_DST,
        "domain": SID_DOMAIN, "url": SID_URL, "ja3": SID_JA3
    }
    seen_sids: set = set()

    for attr in attrs:
        atype    = attr.type
        val      = str(attr.value).strip()
        event_id = int(attr.event_id)

        # Determine TLP from attribute or event tags
        tlp = "GREEN"
        for tag in (attr.tags or []):
            if "tlp:" in tag.name.lower():
                tlp = tag.name.split(":")[-1].upper()
                break

        # Deduplicate by value hash
        val_hash = hashlib.sha256(f"{atype}:{val}".encode()).hexdigest()[:16]
        if val_hash in seen_sids:
            stats["skipped"] += 1
            continue
        seen_sids.add(val_hash)

        rule = None

        if atype in ("ip-src", "ip-src|port"):
            ip = val.split("|")[0]
            if is_public_ip(ip):
                rule = rule_ip_traffic(ip, "src", sid_counters["ip_src"], tlp, event_id, val)
                sid_counters["ip_src"] += 1
                stats["ip_src"] += 1

        elif atype in ("ip-dst", "ip-dst|port"):
            ip = val.split("|")[0]
            if is_public_ip(ip):
                rule = rule_ip_traffic(ip, "dst", sid_counters["ip_dst"], tlp, event_id, val)
                sid_counters["ip_dst"] += 1
                stats["ip_dst"] += 1

        elif atype in ("domain", "hostname"):
            domain = sanitise_domain(val)
            if domain:
                rule = rule_dns_domain(domain, sid_counters["domain"], tlp, event_id)
                sid_counters["domain"] += 1
                stats["domain"] += 1

        elif atype == "url":
            url = sanitise_url(val)
            if url:
                rule = rule_http_url(url, sid_counters["url"], tlp, event_id)
                sid_counters["url"] += 1
                stats["url"] += 1

        elif atype == "ja3-fingerprint-md5":
            if re.match(r"^[0-9a-f]{32}$", val.lower()):
                rule = rule_ja3(val.lower(), sid_counters["ja3"], tlp, event_id)
                sid_counters["ja3"] += 1
                stats["ja3"] += 1

        if rule:
            rules.append(rule)
        else:
            stats["skipped"] += 1

    return rules, stats


def write_rules(rules: List[str], output_path: str, stats: dict) -> None:
    header = (
        f"# TISP Suricata Rules – auto-generated {datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"# Total rules: {len(rules)}\n"
        f"# ip_src={stats['ip_src']}  ip_dst={stats['ip_dst']}  "
        f"domain={stats['domain']}  url={stats['url']}  ja3={stats['ja3']}  skipped={stats['skipped']}\n\n"
    )
    with open(output_path, "w") as f:
        f.write(header)
        for rule in rules:
            f.write(rule + "\n")
    log.info("Wrote %d rules to %s", len(rules), output_path)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="TISP Suricata Rule Exporter")
    parser.add_argument("--tlp",    default="GREEN", help="Max TLP level to export (WHITE/GREEN/AMBER)")
    parser.add_argument("--days",   type=int, default=7, help="Look-back window in days")
    parser.add_argument("--output", default="/tmp/tisp.rules", help="Output file path")
    parser.add_argument("--ssh",    default=None,
                        help="SSH target to push rules to, e.g. 'suricata@sensor.example.com'")
    args = parser.parse_args()

    misp  = connect_misp()
    rules, stats = build_rules(misp, tlp_max=args.tlp, days=args.days)

    if not rules:
        log.warning("No rules generated. Check MISP_KEY, published events, and to_ids flags.")
        sys.exit(0)

    write_rules(rules, args.output, stats)

    print(f"\n  Rules generated:   {len(rules)}")
    print(f"  Output:            {args.output}")
    print(f"  ip_src={stats['ip_src']}  ip_dst={stats['ip_dst']}  "
          f"domain={stats['domain']}  url={stats['url']}  ja3={stats['ja3']}")

    if args.ssh:
        import subprocess
        remote = args.ssh
        dest   = f"{remote}:/etc/suricata/rules/tisp.rules"
        log.info("Pushing rules to %s …", dest)
        result = subprocess.run(
            ["scp", "-o", "StrictHostKeyChecking=accept-new", args.output, dest],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            log.info("Push successful. Reloading Suricata …")
            subprocess.run(["ssh", remote, "suricatasc -c reload-rules"], check=False)
        else:
            log.error("SCP failed: %s", result.stderr.strip())


if __name__ == "__main__":
    main()
