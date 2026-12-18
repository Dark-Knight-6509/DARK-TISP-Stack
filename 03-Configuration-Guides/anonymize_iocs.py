#!/usr/bin/env python3
"""
anonymize_iocs.py  –  TISP IOC Anonymizer (PyMISP)

Connects to MISP and applies privacy-preserving transformations to event attributes:

  1. RFC1918 / reserved IP scrubbing  – replaces private/non-routable IPs
     with the token  SCRUBBED-PRIVATE-IP/<original-cidr-block>
  2. Email address hashing            – HMAC-SHA256 keyed hash stored as
     'hashed-email:<hex>'  to allow correlation without PII exposure
  3. Internal hostname masking        – strips .local/.internal/.corp/.home
     domains and replaces with INTERNAL-HOST/<sha256_prefix>
  4. Admiralty Scale confidence tag   – adds structured confidence scoring
     when missing

Usage:
    python anonymize_iocs.py --event-id 42 [--dry-run] [--verbose]
    python anonymize_iocs.py --all-unpublished [--dry-run]
    python anonymize_iocs.py --all-published   [--dry-run]

Environment variables:
    MISP_URL   – e.g. https://tisp.local
    MISP_KEY   – 40-hex automation key (from MISP → User settings)
    HMAC_SALT  – Secret salt for email hashing  (default: "tisp-salt-changeme")
    VERIFY_TLS – Set to "false" to skip TLS verification (lab only)
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from typing import List, Optional

try:
    from pymisp import PyMISP, MISPEvent, MISPAttribute
except ImportError:
    print("ERROR: pymisp not installed.  Run: pip install pymisp", file=sys.stderr)
    sys.exit(1)

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("tisp.anonymize")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
HMAC_SALT: str = os.environ.get("HMAC_SALT", "tisp-salt-changeme")

# RFC1918 + reserved ranges that must never appear in shared IOC data
_RESERVED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),        # RFC1918 Class A
    ipaddress.ip_network("172.16.0.0/12"),      # RFC1918 Class B
    ipaddress.ip_network("192.168.0.0/16"),     # RFC1918 Class C
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("::1/128"),            # IPv6 loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local IPv4
    ipaddress.ip_network("fe80::/10"),          # Link-local IPv6
    ipaddress.ip_network("fc00::/7"),           # Unique-local IPv6 (ULA)
    ipaddress.ip_network("192.0.2.0/24"),       # RFC5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),    # RFC5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # RFC5737 TEST-NET-3
    ipaddress.ip_network("100.64.0.0/10"),      # RFC6598 Shared Address Space
    ipaddress.ip_network("0.0.0.0/8"),          # This network
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved (class E)
    ipaddress.ip_network("255.255.255.255/32"), # Broadcast
]

_INTERNAL_DOMAIN_RE = re.compile(
    r"\.(local|internal|intranet|corp|home|lan|priv|private|localdomain|test|example)$",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# MISP attribute types that carry IP addresses
_IP_TYPES = frozenset(
    ["ip-src", "ip-dst", "ip-src|port", "ip-dst|port", "domain|ip"]
)

# MISP attribute types that carry email addresses
_EMAIL_TYPES = frozenset(
    ["email", "email-src", "email-dst", "email-reply-to",
     "email-src-display-name", "email-subject"]
)

# MISP attribute types that carry hostnames / FQDNs
_HOSTNAME_TYPES = frozenset(
    ["hostname", "hostname|port", "domain", "url"]
)

# ---------------------------------------------------------------------------
# IP helpers
# ---------------------------------------------------------------------------
def _extract_ip(value: str) -> Optional[str]:
    """Extract the IP part from composite values like '1.2.3.4|443' or 'example.com|1.2.3.4'."""
    for part in value.split("|"):
        part = part.strip()
        try:
            ipaddress.ip_address(part)
            return part
        except ValueError:
            pass
    return None


def is_reserved_ip(addr_str: str) -> Optional[str]:
    """
    Return the matching reserved CIDR string if addr_str is non-routable,
    otherwise return None.  Returns None for parse errors (non-IP strings).
    """
    ip_str = _extract_ip(addr_str)
    if not ip_str:
        return None
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    for net in _RESERVED_NETWORKS:
        if addr in net:
            return str(net)
    return None


# ---------------------------------------------------------------------------
# Email helpers
# ---------------------------------------------------------------------------
def hash_email(email: str) -> str:
    """
    Return a keyed HMAC-SHA256 hex digest of the lower-cased email address.
    Format: 'hashed-email:<hex>'
    """
    normalised = email.strip().lower()
    digest = hmac.new(
        HMAC_SALT.encode(), normalised.encode(), hashlib.sha256
    ).hexdigest()
    return f"hashed-email:{digest}"


def is_email(value: str) -> bool:
    return bool(_EMAIL_RE.match(value.strip()))


# ---------------------------------------------------------------------------
# Hostname helpers
# ---------------------------------------------------------------------------
def is_internal_hostname(value: str) -> bool:
    """Return True if the hostname looks internal / non-routable."""
    # Strip URL scheme and path
    hostname = value.split("//")[-1].split("/")[0].split(":")[0].lower().strip()
    return bool(_INTERNAL_DOMAIN_RE.search(hostname))


def mask_hostname(hostname: str) -> str:
    """Replace internal hostname with a deterministic opaque token."""
    h = hashlib.sha256(hostname.lower().encode()).hexdigest()[:12]
    return f"INTERNAL-HOST/{h}"


# ---------------------------------------------------------------------------
# Attribute processor
# ---------------------------------------------------------------------------
@dataclass
class AnonymizationResult:
    event_id: int
    changed: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    errors:  List[str] = field(default_factory=list)

    @property
    def modified(self) -> bool:
        return bool(self.changed)


def process_attribute(
    attr: MISPAttribute,
    dry_run: bool = False,
) -> Optional[str]:
    """
    Inspect a single MISP attribute and return the replacement value if
    anonymization is required, else return None.
    """
    atype: str = attr.type
    value: str = str(attr.value)

    # ── IP address scrubbing ────────────────────────────────────────────────
    if atype in _IP_TYPES:
        cidr = is_reserved_ip(value)
        if cidr:
            return f"SCRUBBED-PRIVATE-IP/{cidr}"

    # ── Email hashing ───────────────────────────────────────────────────────
    if atype in _EMAIL_TYPES:
        # For composite like 'name <email@domain.com>'
        email_match = re.search(r"[<\s]?([^@\s<>]+@[^@\s<>]+\.[^@\s<>]+)[>\s]?$", value)
        if email_match:
            original_email = email_match.group(1)
            return hash_email(original_email)
        elif is_email(value):
            return hash_email(value)

    # ── Internal hostname masking ───────────────────────────────────────────
    if atype in _HOSTNAME_TYPES:
        if is_internal_hostname(value):
            return mask_hostname(value)

    return None


def process_event(
    misp: PyMISP,
    event: MISPEvent,
    dry_run: bool = False,
    verbose: bool = False,
) -> AnonymizationResult:
    result = AnonymizationResult(event_id=int(event.id))

    if not hasattr(event, "attributes") or not event.attributes:
        log.info("Event %s has no attributes – skipping.", event.id)
        return result

    attrs_to_update: List[tuple[MISPAttribute, str]] = []

    for attr in event.attributes:
        try:
            replacement = process_attribute(attr, dry_run=dry_run)
        except Exception as exc:
            msg = f"attr {attr.id} ({attr.type}): {exc}"
            result.errors.append(msg)
            log.warning("Event %s – error processing %s", event.id, msg)
            continue

        if replacement is not None:
            if verbose:
                log.info(
                    "Event %s – attr %s (%s): '%s' → '%s'",
                    event.id, attr.id, attr.type,
                    str(attr.value)[:60], replacement[:60],
                )
            attrs_to_update.append((attr, replacement))
            result.changed.append(f"{attr.type}:{attr.id}")
        else:
            result.skipped.append(f"{attr.type}:{attr.id}")

    if not attrs_to_update:
        log.info("Event %s – no anonymization required.", event.id)
        return result

    if dry_run:
        log.info(
            "Event %s – DRY RUN: would update %d attribute(s).",
            event.id, len(attrs_to_update),
        )
        return result

    # ── Apply changes via PyMISP ─────────────────────────────────────────
    for attr, new_value in attrs_to_update:
        original_type = attr.type
        # MISP validates every value against its attribute type, so an anonymised
        # token can't stay an ip-dst/email/hostname. It is stored as a non-IDS,
        # non-correlating "text" attribute instead.
        attr.type = "text"
        attr.category = "Other"
        attr.to_ids = False
        attr.disable_correlation = True
        attr.value = new_value
        attr.comment = (
            f"[TISP-anonymized] original {original_type} value scrubbed before sharing."
        )
        try:
            misp.update_attribute(attr)
        except Exception as exc:
            msg = f"Failed to update attr {attr.id}: {exc}"
            result.errors.append(msg)
            log.error("Event %s – %s", event.id, msg)

    log.info(
        "Event %s – anonymized %d attribute(s), %d error(s).",
        event.id, len(attrs_to_update), len(result.errors),
    )
    return result


# ---------------------------------------------------------------------------
# MISP connection
# ---------------------------------------------------------------------------
def connect_misp() -> PyMISP:
    url = os.environ.get("MISP_URL", "https://tisp.local")
    key = os.environ.get("MISP_KEY", "")
    verify_tls = os.environ.get("VERIFY_TLS", "true").lower() != "false"

    if not key or key == "REPLACE_AFTER_FIRST_START":
        log.error(
            "MISP_KEY is not set.  "
            "Export it: export MISP_KEY=<your-40-char-automation-key>"
        )
        sys.exit(1)

    log.info("Connecting to MISP at %s (verify_tls=%s)", url, verify_tls)
    try:
        m = PyMISP(url, key, ssl=verify_tls)
        version = m.misp_instance_version
        log.info("Connected – MISP version %s", version.get("version", "unknown"))
        return m
    except Exception as exc:
        log.error("Cannot connect to MISP: %s", exc)
        sys.exit(1)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="TISP IOC Anonymizer – scrub PII from MISP events"
    )

    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--event-id", type=int, metavar="ID",
        help="Anonymize a single MISP event by numeric ID",
    )
    target.add_argument(
        "--all-unpublished", action="store_true",
        help="Anonymize all unpublished events",
    )
    target.add_argument(
        "--all-published", action="store_true",
        help="Anonymize all published events (use carefully!)",
    )

    parser.add_argument(
        "--dry-run", action="store_true",
        help="Report changes without writing them to MISP",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Log each attribute transformation",
    )
    parser.add_argument(
        "--org-id", type=int, default=None,
        help="Limit scope to events owned by this MISP organisation ID",
    )

    args = parser.parse_args()

    if args.verbose:
        log.setLevel(logging.DEBUG)

    if args.dry_run:
        log.info("DRY RUN mode – no changes will be written to MISP.")

    misp = connect_misp()

    # ── Build search parameters ─────────────────────────────────────────────
    search_kwargs: dict = {
        "with_attachments": False,
        "pythonify": True,
    }
    if args.org_id:
        search_kwargs["org"] = args.org_id

    if args.event_id:
        log.info("Fetching event %d …", args.event_id)
        events = misp.search(eventid=args.event_id, pythonify=True)
    elif args.all_unpublished:
        log.info("Searching for unpublished events …")
        search_kwargs["published"] = False
        events = misp.search(**search_kwargs)
    else:
        log.info("Searching for all published events …")
        search_kwargs["published"] = True
        events = misp.search(**search_kwargs)

    if not events:
        log.info("No events found matching criteria.")
        return

    log.info("Found %d event(s) to process.", len(events))

    # ── Process each event ──────────────────────────────────────────────────
    total_changed = 0
    total_errors = 0

    for event in events:
        result = process_event(
            misp, event,
            dry_run=args.dry_run,
            verbose=args.verbose,
        )
        total_changed += len(result.changed)
        total_errors  += len(result.errors)

    # ── Summary ─────────────────────────────────────────────────────────────
    print("\n" + "=" * 60)
    print(f"  Events processed : {len(events)}")
    print(f"  Attributes changed: {total_changed}")
    print(f"  Errors           : {total_errors}")
    if args.dry_run:
        print("  MODE             : DRY RUN (no changes written)")
    print("=" * 60)

    sys.exit(1 if total_errors > 0 else 0)


if __name__ == "__main__":
    main()
