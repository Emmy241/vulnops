"""Threat-intel enrichment: FIRST EPSS scores and the CISA Known Exploited Vulnerabilities catalog.

Online by default. For air-gapped labs or tests, pass local copies of the feeds:
  KEV:  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  EPSS: https://api.first.org/data/v1/epss?cve=CVE-...,CVE-...   (JSON, same shape as the API)
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 50          # keeps the query string well under the API's URL length limit
TIMEOUT = 30


def _get_json(url: str, params: dict | None = None) -> dict:
    import requests  # imported lazily so offline use needs no network stack

    resp = requests.get(url, params=params, timeout=TIMEOUT, headers={"User-Agent": "vulnops/1.0"})
    resp.raise_for_status()
    return resp.json()


def load_kev(path: Path | None = None) -> dict[str, dict]:
    """Return {CVE: {date_added, due_date, ransomware, name}}."""
    data = json.loads(path.read_text()) if path else _get_json(KEV_URL)
    out = {}
    for v in data.get("vulnerabilities", []):
        out[v["cveID"].upper()] = {
            "date_added": v.get("dateAdded", ""),
            "due_date": v.get("dueDate", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "Unknown") == "Known",
            "name": v.get("vulnerabilityName", ""),
        }
    return out


def load_epss(cves: Iterable[str], path: Path | None = None) -> dict[str, dict]:
    """Return {CVE: {epss, percentile, date}} for the requested CVEs."""
    wanted = sorted({c.upper() for c in cves})
    rows: list[dict] = []
    if path:
        rows = json.loads(path.read_text()).get("data", [])
    else:
        for i in range(0, len(wanted), EPSS_BATCH):
            batch = wanted[i:i + EPSS_BATCH]
            rows += _get_json(EPSS_URL, {"cve": ",".join(batch)}).get("data", [])
    out = {}
    for r in rows:
        cve = r["cve"].upper()
        if cve in wanted:
            out[cve] = {"epss": float(r["epss"]), "percentile": float(r.get("percentile", 0)), "date": r.get("date", "")}
    return out
