#!/usr/bin/env python3
"""
pattern_detection.py  –  TISP Statistical Threat Pattern Detector

Analyses the MISP event stream for:
  1. Activity spikes  – z-score anomaly detection on daily event counts
  2. Infrastructure clusters  – CIDR-level IP grouping (same /24 seen across
     multiple events within a time window → likely same actor)
  3. Campaign attribution  – IOC co-occurrence graph → potential shared
     infrastructure / tooling

Usage:
    python pattern_detection.py [--days 60] [--z-threshold 2.5]

Environment variables:
    MISP_URL, MISP_KEY, VERIFY_TLS  (same as other TISP scripts)
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import math
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

try:
    from pymisp import PyMISP
except ImportError:
    print("ERROR: pip install pymisp", file=sys.stderr)
    sys.exit(1)

log = logging.getLogger("tisp.pattern_detect")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)

# ---------------------------------------------------------------------------
# Statistical helpers
# ---------------------------------------------------------------------------
def mean(values: List[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def std_dev(values: List[float]) -> float:
    if len(values) < 2:
        return 0.0
    m = mean(values)
    variance = sum((v - m) ** 2 for v in values) / (len(values) - 1)
    return math.sqrt(variance)


def z_scores(values: List[float]) -> List[float]:
    m  = mean(values)
    sd = std_dev(values)
    if sd == 0:
        return [0.0] * len(values)
    return [(v - m) / sd for v in values]


# ---------------------------------------------------------------------------
# Detection 1: Activity spike detection
# ---------------------------------------------------------------------------
def detect_activity_spikes(
    events: list,
    z_threshold: float = 2.5,
) -> List[Tuple[str, int, float]]:
    """
    Group events by date, compute z-scores on daily counts.
    Returns list of (date_str, count, z_score) for spike days.
    """
    daily_counts: Counter = Counter()
    for event in events:
        d = str(event.date)[:10]  # YYYY-MM-DD
        daily_counts[d] += 1

    if not daily_counts:
        return []

    dates  = sorted(daily_counts)
    counts = [float(daily_counts[d]) for d in dates]
    zs     = z_scores(counts)

    spikes = []
    for date, count, z in zip(dates, counts, zs):
        if z >= z_threshold:
            spikes.append((date, int(count), round(z, 3)))

    spikes.sort(key=lambda x: x[2], reverse=True)
    return spikes


# ---------------------------------------------------------------------------
# Detection 2: Infrastructure clustering (CIDR /24)
# ---------------------------------------------------------------------------
def cluster_infrastructure(
    events: list,
    min_events_per_cidr: int = 3,
) -> Dict[str, dict]:
    """
    Group IP-src/IP-dst attributes by their /24 CIDR block.
    Returns clusters with counts > min_events_per_cidr.
    """
    cidr_map: Dict[str, dict] = defaultdict(lambda: {
        "ips": set(), "event_ids": set(), "org_ids": set(), "types": Counter()
    })

    for event in events:
        if not hasattr(event, "attributes"):
            continue
        for attr in event.attributes:
            if attr.type not in ("ip-src", "ip-dst", "ip-src|port", "ip-dst|port"):
                continue
            ip_str = str(attr.value).split("|")[0].strip()
            try:
                addr = ipaddress.ip_address(ip_str)
                if isinstance(addr, ipaddress.IPv4Address):
                    cidr = str(ipaddress.ip_network(f"{ip_str}/24", strict=False))
                else:
                    cidr = str(ipaddress.ip_network(f"{ip_str}/48", strict=False))
            except ValueError:
                continue

            cidr_map[cidr]["ips"].add(ip_str)
            cidr_map[cidr]["event_ids"].add(int(event.id))
            cidr_map[cidr]["org_ids"].add(int(event.orgc_id))
            cidr_map[cidr]["types"][attr.type] += 1

    # Filter and serialise
    result = {}
    for cidr, data in cidr_map.items():
        if len(data["event_ids"]) >= min_events_per_cidr:
            result[cidr] = {
                "cidr":        cidr,
                "ip_count":    len(data["ips"]),
                "event_count": len(data["event_ids"]),
                "org_count":   len(data["org_ids"]),
                "event_ids":   sorted(data["event_ids"]),
                "org_ids":     sorted(data["org_ids"]),
                "types":       dict(data["types"]),
                "sample_ips":  sorted(data["ips"])[:10],
                "confidence":  min(0.5 + (len(data["event_ids"]) * 0.05), 0.98),
            }
    return dict(sorted(result.items(), key=lambda x: x[1]["event_count"], reverse=True))


# ---------------------------------------------------------------------------
# Detection 3: Campaign attribution by tag co-occurrence
# ---------------------------------------------------------------------------
def detect_campaign_patterns(
    events: list,
    min_shared_ttps: int = 2,
) -> List[dict]:
    """
    Find events that share ≥ min_shared_ttps MITRE ATT&CK technique tags.
    Groups them into potential campaign clusters.
    """
    # Build event → TTP map
    event_ttps: Dict[int, set] = {}
    for event in events:
        event_id  = int(event.id)
        tags_all  = set()
        for tag in (event.tags or []):
            if "mitre-attack" in tag.name.lower() or tag.name.startswith("T"):
                tags_all.add(tag.name)
        for attr in (event.attributes or []):
            for tag in (attr.tags or []):
                if "mitre-attack" in tag.name.lower() or tag.name.startswith("T"):
                    tags_all.add(tag.name)
        if tags_all:
            event_ttps[event_id] = tags_all

    if not event_ttps:
        return []

    # Find pairs sharing ≥ min_shared_ttps techniques
    event_ids = list(event_ttps)
    clusters_raw: Dict[frozenset, set] = defaultdict(set)
    for i in range(len(event_ids)):
        for j in range(i + 1, len(event_ids)):
            shared = event_ttps[event_ids[i]] & event_ttps[event_ids[j]]
            if len(shared) >= min_shared_ttps:
                key = frozenset(shared)
                clusters_raw[key].update([event_ids[i], event_ids[j]])

    campaigns = []
    for ttps, event_set in clusters_raw.items():
        campaigns.append({
            "shared_techniques": sorted(ttps),
            "event_count":       len(event_set),
            "event_ids":         sorted(event_set),
            "confidence":        min(0.4 + (len(ttps) * 0.1), 0.95),
        })
    campaigns.sort(key=lambda c: c["confidence"], reverse=True)
    return campaigns


# ---------------------------------------------------------------------------
# MISP connection
# ---------------------------------------------------------------------------
def connect_misp() -> PyMISP:
    url        = os.environ.get("MISP_URL", "https://tisp.local")
    key        = os.environ.get("MISP_KEY", "")
    verify_tls = os.environ.get("VERIFY_TLS", "true").lower() != "false"
    if not key:
        log.error("MISP_KEY not set"); sys.exit(1)
    return PyMISP(url, key, ssl=verify_tls)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="TISP Statistical Pattern Detector")
    parser.add_argument("--days",          type=int,   default=60,  help="Look-back window")
    parser.add_argument("--z-threshold",   type=float, default=2.5, help="Z-score spike threshold")
    parser.add_argument("--min-cidr-events", type=int, default=3,   help="Min events per CIDR cluster")
    parser.add_argument("--min-ttps",       type=int,  default=2,   help="Min shared techniques for campaign")
    args = parser.parse_args()

    misp  = connect_misp()
    since = (datetime.utcnow() - timedelta(days=args.days)).strftime("%Y-%m-%d")
    log.info("Fetching published events from %s …", since)
    events = misp.search(date_from=since, published=True, pythonify=True)
    log.info("Loaded %d events.", len(events))

    # ── Detection 1: Spike detection ───────────────────────────────────────
    spikes = detect_activity_spikes(events, z_threshold=args.z_threshold)

    # ── Detection 2: Infrastructure clustering ─────────────────────────────
    infra_clusters = cluster_infrastructure(events, min_events_per_cidr=args.min_cidr_events)

    # ── Detection 3: Campaign patterns ─────────────────────────────────────
    campaigns = detect_campaign_patterns(events, min_shared_ttps=args.min_ttps)

    # ── Print report ───────────────────────────────────────────────────────
    print(f"\n{'=' * 72}")
    print(f"  TISP Pattern Detection Report  |  {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"  Events analysed: {len(events)}  |  Look-back: {args.days} days")
    print(f"{'=' * 72}")

    print(f"\n  [1] ACTIVITY SPIKES  (z-score ≥ {args.z_threshold})")
    if spikes:
        for date, count, z in spikes:
            print(f"  ⚡  {date}  –  {count} events  (z={z})")
    else:
        print("  ✓  No anomalous spikes detected.")

    print(f"\n  [2] INFRASTRUCTURE CLUSTERS  (≥{args.min_cidr_events} events per /24)")
    if infra_clusters:
        for cidr, data in list(infra_clusters.items())[:10]:
            print(f"  🌐  {cidr:<20}  events={data['event_count']:>3}  "
                  f"orgs={data['org_count']}  ips={data['ip_count']:>3}  "
                  f"conf={data['confidence']:.2f}")
    else:
        print("  ✓  No significant infrastructure clusters detected.")

    print(f"\n  [3] CAMPAIGN PATTERNS  (≥{args.min_ttps} shared MITRE techniques)")
    if campaigns:
        for c in campaigns[:5]:
            ttps_str = ", ".join(c["shared_techniques"][:5])
            print(f"  🎯  events={c['event_count']:>3}  conf={c['confidence']:.2f}  "
                  f"TTPs=[{ttps_str}]")
    else:
        print("  ✓  No campaign clusters detected.")

    print()


if __name__ == "__main__":
    main()
