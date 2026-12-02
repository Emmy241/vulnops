"""Risk-based prioritisation: CVSS + EPSS + CISA KEV + asset context -> priority tier, score and SLA.

The model is deliberately simple and explainable: every finding carries the reasons for its tier.
Thresholds and SLAs live in config/policy.yaml.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path

import yaml

DEFAULT_POLICY = {
    "sla_days": {"P1": 7, "P2": 30, "P3": 90, "P4": 180},
    "epss_high": 0.10,   # roughly the top few percent of all CVEs
    "epss_medium": 0.05,
}


@dataclass
class Asset:
    name: str
    criticality: str = "medium"     # low | medium | high
    exposure: str = "internal"      # internal | internet
    owner: str = "unassigned"


@dataclass
class Assessment:
    priority: str
    score: float
    epss: float
    kev: bool
    ransomware: bool
    reasons: list[str] = field(default_factory=list)


def load_policy(path: Path | None) -> dict:
    policy = dict(DEFAULT_POLICY)
    if path and path.exists():
        policy.update(yaml.safe_load(path.read_text()) or {})
    return policy


def load_assets(path: Path | None) -> list[tuple[object, Asset]]:
    """assets.yaml maps IPs or CIDRs to asset context. More specific entries win."""
    if not path or not path.exists():
        return []
    entries = []
    for net, meta in (yaml.safe_load(path.read_text()) or {}).get("assets", {}).items():
        entries.append((ip_network(net, strict=False), Asset(**meta)))
    return sorted(entries, key=lambda e: e[0].prefixlen, reverse=True)


def asset_for(host: str, assets: list[tuple[object, Asset]]) -> Asset:
    try:
        addr = ip_address(host)
    except ValueError:
        return Asset(name=host)
    for net, asset in assets:
        if addr in net:
            return asset
    return Asset(name=host)


def assess(cvss: float, cves: list[str], asset: Asset, epss: dict, kev: dict, policy: dict) -> Assessment:
    e = max((epss.get(c, {}).get("epss", 0.0) for c in cves), default=0.0)
    kev_hits = [c for c in cves if c in kev]
    ransomware = any(kev[c]["ransomware"] for c in kev_hits)
    hi, med = policy["epss_high"], policy["epss_medium"]
    crit, internet = asset.criticality == "high", asset.exposure == "internet"
    reasons: list[str] = []

    if kev_hits:
        priority = "P1"
        reasons.append(f"in CISA KEV ({', '.join(kev_hits)})" + (" - used in ransomware" if ransomware else ""))
    elif cvss >= 9.0 and e >= hi:
        priority = "P1"
        reasons.append(f"CVSS {cvss} with EPSS {e:.2f} >= {hi}")
    elif cvss >= 7.0 and internet and e >= hi:
        priority = "P1"
        reasons.append(f"internet-facing, CVSS {cvss}, EPSS {e:.2f}")
    elif cvss >= 9.0:
        priority = "P2"
        reasons.append(f"CVSS {cvss} (critical)")
    elif cvss >= 7.0 and (e >= med or crit or internet):
        priority = "P2"
        why = [f"EPSS {e:.2f}" if e >= med else "", "high-criticality asset" if crit else "", "internet-facing" if internet else ""]
        reasons.append(f"CVSS {cvss} and " + ", ".join(w for w in why if w))
    elif cvss >= 4.0:
        priority = "P3"
        reasons.append(f"CVSS {cvss}")
    else:
        priority = "P4"
        reasons.append(f"CVSS {cvss} (low)")

    score = cvss * 6 + min(e, 1.0) * 30 + (25 if kev_hits else 0) + (5 if ransomware else 0)
    score += {"high": 10, "medium": 5}.get(asset.criticality, 0) + (5 if internet else 0)
    return Assessment(priority, round(min(score, 100.0), 1), e, bool(kev_hits), ransomware, reasons)


def due_date(first_seen: str, priority: str, policy: dict) -> str:
    start = datetime.strptime(first_seen[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
    return (start + timedelta(days=int(policy["sla_days"][priority]))).strftime("%Y-%m-%d")
