#!/usr/bin/env python3
"""
ioc_correlation.py  –  TISP Multi-Source IOC Correlation Engine

Fetches events from MISP, computes corroboration scores across contributing
organisations, applies time-based confidence decay, and clusters related
observables using simple graph-based co-occurrence analysis.

Usage:
    python ioc_correlation.py [--days 30] [--min-score 0.4] [--output-json]

Environment variables:
    MISP_URL   – https://tisp.local
    MISP_KEY   – 40-hex automation key
    VERIFY_TLS – "false" to skip TLS (lab only)
"""

from __future__ import annotations

import argparse
import json
import logging
import math
import os
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple

try:
    from pymisp import PyMISP
except ImportError:
    print("ERROR: pip install pymisp", file=sys.stderr)
    sys.exit(1)

log = logging.getLogger("tisp.correlation")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
DECAY_HALF_LIFE_DAYS = 14   # Confidence halves every 14 days
MIN_CORROBORATION    = 2    # Minimum distinct orgs for high confidence
TLP_RANK            = {"WHITE": 0, "GREEN": 1, "AMBER": 2, "RED": 3}

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class IOCRecord:
    value: str
    ioc_type: str
    event_ids: List[int]        = field(default_factory=list)
    org_ids:   Set[int]         = field(default_factory=set)
    first_seen: Optional[datetime] = None
    last_seen:  Optional[datetime] = None
    tlp:        str             = "GREEN"
    tags:       List[str]       = field(default_factory=list)
    raw_score:  float           = 0.0
    decay_score: float          = 0.0

    def to_dict(self) -> dict:
        d = asdict(self)
        d["org_ids"]    = list(self.org_ids)
        d["first_seen"] = self.first_seen.isoformat() if self.first_seen else None
        d["last_seen"]  = self.last_seen.isoformat()  if self.last_seen  else None
        return d


@dataclass
class CorrelationCluster:
    cluster_id: str
    iocs: List[str]           = field(default_factory=list)
    shared_events: List[int]  = field(default_factory=list)
    confidence: float         = 0.0
    tlp: str                  = "GREEN"
    tags: List[str]           = field(default_factory=list)


# ---------------------------------------------------------------------------
# Scoring functions
# ---------------------------------------------------------------------------
def admiralty_to_float(tag_list: List[str]) -> float:
    """Convert an Admiralty Scale tag to a 0–1 float."""
    for tag in tag_list:
        tag_lower = tag.lower()
        if "admiralty-scale:source-reliability=" in tag_lower:
            reliability = tag_lower.split("=")[-1].strip('"')
            reliability_map = {"a": 1.0, "b": 0.8, "c": 0.6, "d": 0.4, "e": 0.2, "f": 0.0}
            return reliability_map.get(reliability, 0.5)
        if "admiralty-scale:information-credibility=" in tag_lower:
            credibility = tag_lower.split("=")[-1].strip('"')
            credibility_map = {"1": 1.0, "2": 0.8, "3": 0.6, "4": 0.4, "5": 0.2, "6": 0.0}
            return credibility_map.get(credibility, 0.5)
    return 0.5  # Default: credibility unknown


def time_decay_factor(last_seen: datetime, half_life_days: int = DECAY_HALF_LIFE_DAYS) -> float:
    """
    Exponential decay: score × 0.5^(age_days / half_life_days)
    Returns 1.0 for brand-new IOCs, approaches 0 for very old ones.
    """
    now = datetime.now(timezone.utc)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    age_days = max((now - last_seen).total_seconds() / 86400, 0)
    return math.pow(0.5, age_days / half_life_days)


def corroboration_score(org_count: int, event_count: int) -> float:
    """
    Multi-source corroboration:
      1 org → 0.4  (single source, limited confidence)
      2 orgs → 0.7
      3+ orgs → 0.9+
    """
    if org_count == 1:
        return min(0.3 + (event_count * 0.02), 0.5)
    elif org_count == 2:
        return min(0.6 + (event_count * 0.02), 0.75)
    else:
        return min(0.75 + (org_count * 0.05), 0.98)


def compute_final_score(record: IOCRecord) -> float:
    """Combined score: corroboration × decay × admiralty."""
    base   = corroboration_score(len(record.org_ids), len(record.event_ids))
    decay  = time_decay_factor(record.last_seen) if record.last_seen else 0.5
    adm    = admiralty_to_float(record.tags)
    return round(base * decay * adm, 4)


# ---------------------------------------------------------------------------
# MISP interaction
# ---------------------------------------------------------------------------
def connect_misp() -> PyMISP:
    url        = os.environ.get("MISP_URL", "https://tisp.local")
    key        = os.environ.get("MISP_KEY", "")
    verify_tls = os.environ.get("VERIFY_TLS", "true").lower() != "false"
    if not key:
        log.error("MISP_KEY not set"); sys.exit(1)
    return PyMISP(url, key, ssl=verify_tls)


def fetch_ioc_records(
    misp: PyMISP,
    days: int = 30,
    org_id: Optional[int] = None,
) -> Dict[str, IOCRecord]:
    """
    Pull all published events from the past `days` days and build an
    IOCRecord index keyed by normalised attribute value.
    """
    log.info("Searching events from last %d days …", days)
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d")

    kwargs: dict = {"date_from": since, "published": True, "pythonify": True}
    if org_id:
        kwargs["org"] = org_id

    events = misp.search(**kwargs)
    log.info("Found %d events.", len(events))

    index: Dict[str, IOCRecord] = {}
    # value → set of event IDs (for clustering)
    cooccurrence: Dict[str, Set[str]] = defaultdict(set)

    for event in events:
        event_id = int(event.id)
        org_id_ev = int(event.orgc_id)
        event_date = event.date
        if hasattr(event_date, "year"):
            ts = datetime(event_date.year, event_date.month, event_date.day, tzinfo=timezone.utc)
        else:
            ts = datetime.now(timezone.utc)

        # Collect tags from event
        event_tags = [t.name for t in event.tags] if hasattr(event, "tags") else []
        tlp_tag = "GREEN"
        for t in event_tags:
            if "tlp:" in t.lower():
                tlp_tag = t.split(":")[-1].upper()

        for attr in (event.attributes or []):
            val = str(attr.value).strip().lower()
            if not val or val.startswith("scrubbed") or val.startswith("hashed"):
                continue

            attr_tags = ([t.name for t in attr.tags] if hasattr(attr, "tags") else []) + event_tags

            if val not in index:
                index[val] = IOCRecord(
                    value     = val,
                    ioc_type  = attr.type,
                    first_seen = ts,
                    last_seen  = ts,
                    tlp        = tlp_tag,
                    tags       = attr_tags,
                )

            rec = index[val]
            rec.event_ids.append(event_id)
            rec.org_ids.add(org_id_ev)
            rec.tags = list(set(rec.tags + attr_tags))
            if rec.first_seen is None or ts < rec.first_seen:
                rec.first_seen = ts
            if rec.last_seen is None  or ts > rec.last_seen:
                rec.last_seen  = ts

            # Track co-occurrence (for clustering)
            cooccurrence[val].add(str(event_id))

    # Compute scores
    for rec in index.values():
        rec.decay_score = compute_final_score(rec)

    return index, cooccurrence


# ---------------------------------------------------------------------------
# Clustering
# ---------------------------------------------------------------------------
def cluster_iocs(
    index: Dict[str, IOCRecord],
    cooccurrence: Dict[str, Set[str]],
    min_shared_events: int = 2,
) -> List[CorrelationCluster]:
    """
    Simple co-occurrence clustering: two IOCs are in the same cluster if
    they appear together in ≥ min_shared_events MISP events.
    Union-Find to merge transitively linked IOCs.
    """
    parent: Dict[str, str] = {v: v for v in index}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        pa, pb = find(a), find(b)
        if pa != pb:
            parent[pa] = pb

    vals = list(cooccurrence.keys())
    for i in range(len(vals)):
        for j in range(i + 1, len(vals)):
            shared = cooccurrence[vals[i]] & cooccurrence[vals[j]]
            if len(shared) >= min_shared_events:
                if vals[i] in parent and vals[j] in parent:
                    union(vals[i], vals[j])

    # Group by cluster root
    groups: Dict[str, List[str]] = defaultdict(list)
    for v in parent:
        groups[find(v)].append(v)

    clusters: List[CorrelationCluster] = []
    for root, members in groups.items():
        if len(members) < 2:
            continue
        all_events = set()
        for m in members:
            all_events.update(int(e) for e in cooccurrence.get(m, set()))
        avg_score = sum(index[m].decay_score for m in members if m in index) / len(members)
        clusters.append(CorrelationCluster(
            cluster_id    = f"CLU-{abs(hash(root)) % 100000:05d}",
            iocs          = members,
            shared_events = sorted(all_events),
            confidence    = round(avg_score, 4),
        ))

    clusters.sort(key=lambda c: c.confidence, reverse=True)
    return clusters


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="TISP IOC Correlation Engine")
    parser.add_argument("--days",        type=int,   default=30,  help="Look-back window in days")
    parser.add_argument("--min-score",   type=float, default=0.3, help="Minimum decay score threshold")
    parser.add_argument("--min-orgs",    type=int,   default=1,   help="Minimum org corroboration count")
    parser.add_argument("--output-json", action="store_true",     help="Output full JSON report")
    parser.add_argument("--org-id",      type=int,   default=None,help="Scope to org ID")
    args = parser.parse_args()

    misp = connect_misp()
    index, cooccurrence = fetch_ioc_records(misp, days=args.days, org_id=args.org_id)

    # Filter
    high_conf = {
        v: r for v, r in index.items()
        if r.decay_score >= args.min_score and len(r.org_ids) >= args.min_orgs
    }
    log.info(
        "Total IOCs: %d  |  After filtering (score≥%.2f, orgs≥%d): %d",
        len(index), args.min_score, args.min_orgs, len(high_conf)
    )

    clusters = cluster_iocs(index, cooccurrence)
    log.info("Found %d correlation clusters.", len(clusters))

    if args.output_json:
        report = {
            "generated": datetime.utcnow().isoformat() + "Z",
            "parameters": {"days": args.days, "min_score": args.min_score},
            "statistics": {
                "total_iocs": len(index),
                "filtered_iocs": len(high_conf),
                "clusters": len(clusters),
            },
            "high_confidence_iocs": [r.to_dict() for r in sorted(
                high_conf.values(), key=lambda x: x.decay_score, reverse=True
            )[:100]],
            "clusters": [asdict(c) for c in clusters[:20]],
        }
        print(json.dumps(report, indent=2, default=str))
    else:
        print(f"\n{'=' * 70}")
        print(f"  TISP IOC Correlation Report  |  {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}")
        print(f"{'=' * 70}")
        print(f"  Look-back:   {args.days} days")
        print(f"  Total IOCs:  {len(index)}")
        print(f"  High-conf:   {len(high_conf)}  (score≥{args.min_score})")
        print(f"  Clusters:    {len(clusters)}")
        print(f"\n  Top 20 High-Confidence IOCs:")
        print(f"  {'Score':>6}  {'Orgs':>4}  {'Events':>6}  {'Type':<18}  Value")
        print(f"  {'-'*6}  {'-'*4}  {'-'*6}  {'-'*18}  {'-'*30}")
        for rec in sorted(high_conf.values(), key=lambda x: x.decay_score, reverse=True)[:20]:
            print(f"  {rec.decay_score:>6.4f}  {len(rec.org_ids):>4}  "
                  f"{len(rec.event_ids):>6}  {rec.ioc_type:<18}  {rec.value[:50]}")

        if clusters:
            print(f"\n  Top 5 Correlation Clusters:")
            for c in clusters[:5]:
                print(f"  {c.cluster_id}  conf={c.confidence:.3f}  "
                      f"iocs={len(c.iocs)}  events={c.shared_events[:5]}")


if __name__ == "__main__":
    main()
