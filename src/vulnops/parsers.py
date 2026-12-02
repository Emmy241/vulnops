"""Parsers for Nessus (.nessus v2), OpenVAS/Greenbone XML reports, and VulnOps CIS check JSON.

Scanner output is untrusted input, so XML is parsed with defusedxml (blocks entity-expansion and
external-entity attacks).
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from defusedxml import ElementTree as ET

from .models import Finding, ScanResult

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
# Nessus severity 1-4 when no CVSS score is present -> representative CVSS value
NESSUS_SEV_FALLBACK = {1: 3.0, 2: 5.0, 3: 7.5, 4: 9.5}
# CIS check severity -> CVSS-equivalent band, so configuration issues sort alongside vulnerabilities
CIS_SEV = {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 3.0}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _float(text: str | None) -> float:
    try:
        return float(text) if text not in (None, "") else 0.0
    except ValueError:
        return 0.0


def detect_format(path: Path) -> str:
    if path.suffix.lower() == ".json":
        return "cis"
    head = path.read_text(errors="ignore")[:4096]
    if "NessusClientData_v2" in head:
        return "nessus"
    if "<report" in head or "get_reports_response" in head:
        return "openvas"
    raise ValueError(f"Cannot tell which scanner produced {path}")


def parse(path: Path, fmt: str = "auto", include_info: bool = False) -> ScanResult:
    fmt = detect_format(path) if fmt == "auto" else fmt
    if fmt == "nessus":
        return parse_nessus(path, include_info)
    if fmt == "openvas":
        return parse_openvas(path, include_info)
    if fmt == "cis":
        return parse_cis(path)
    raise ValueError(f"Unknown format {fmt}")


# ---------------------------------------------------------------- Nessus
def parse_nessus(path: Path, include_info: bool = False) -> ScanResult:
    root = ET.parse(path).getroot()
    findings: list[Finding] = []
    hosts: set[str] = set()
    end_times: list[int] = []
    for rh in root.iter("ReportHost"):
        props = {t.get("name"): (t.text or "") for t in rh.iter("tag")}
        ip = props.get("host-ip") or rh.get("name", "")
        hostname = props.get("host-fqdn") or props.get("netbios-name") or ""
        hosts.add(ip)
        if props.get("HOST_END_TIMESTAMP", "").isdigit():
            end_times.append(int(props["HOST_END_TIMESTAMP"]))
        for item in rh.findall("ReportItem"):
            sev = int(item.get("severity", "0"))
            if sev == 0 and not include_info:
                continue
            cvss = _float(item.findtext("cvss3_base_score")) or _float(item.findtext("cvss_base_score"))
            if not cvss:
                cvss = NESSUS_SEV_FALLBACK.get(sev, 0.0)
            cves = sorted({c.text.strip().upper() for c in item.findall("cve") if c.text})
            findings.append(Finding(
                source="nessus",
                plugin_id=item.get("pluginID", ""),
                title=item.get("pluginName", ""),
                host=ip,
                hostname=hostname,
                port=int(item.get("port", "0") or 0),
                protocol=item.get("protocol", "tcp"),
                cvss=cvss,
                cves=cves,
                solution=(item.findtext("solution") or "").strip(),
                description=(item.findtext("synopsis") or "").strip(),
            ))
    scanned_at = (datetime.fromtimestamp(max(end_times), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                  if end_times else _now())
    name = root.find("Report")
    return ScanResult("nessus", scanned_at, hosts, findings, label=name.get("name", "") if name is not None else "")


# ---------------------------------------------------------------- OpenVAS / Greenbone
def parse_openvas(path: Path, include_info: bool = False) -> ScanResult:
    root = ET.parse(path).getroot()
    # Exports nest <report><report>...; GMP responses wrap them in <get_reports_response>.
    inner = None
    for rep in root.iter("report"):
        if rep.find("results") is not None:
            inner = rep
            break
    if inner is None:
        raise ValueError(f"{path}: no <results> found - is this a Greenbone XML report?")
    hosts = {h.findtext("ip", "").strip() for h in inner.findall("host") if h.findtext("ip")}
    findings: list[Finding] = []
    for res in inner.find("results").findall("result"):
        sev = _float(res.findtext("severity"))
        if sev <= 0 and not include_info:
            continue
        host_el = res.find("host")
        ip = (host_el.text or "").strip() if host_el is not None else ""
        hostname = (host_el.findtext("hostname") or "").strip() if host_el is not None else ""
        hosts.add(ip)
        port_txt = res.findtext("port", "")
        m = re.match(r"(\d+)/(\w+)", port_txt)
        port, proto = (int(m.group(1)), m.group(2)) if m else (0, port_txt.split("/")[-1] or "tcp")
        nvt = res.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        cves = set()
        if nvt is not None:
            for ref in nvt.iter("ref"):
                if ref.get("type", "").lower() == "cve":
                    cves.add(ref.get("id", "").upper())
            cves |= {c.upper() for c in CVE_RE.findall(nvt.findtext("cve") or "")}
        findings.append(Finding(
            source="openvas",
            plugin_id=oid,
            title=(res.findtext("name") or (nvt.findtext("name") if nvt is not None else "") or "").strip(),
            host=ip,
            hostname=hostname,
            port=port,
            protocol=proto,
            cvss=sev,
            cves=sorted(c for c in cves if c),
            solution=((nvt.findtext("solution") if nvt is not None else "") or "").strip(),
            description=(res.findtext("description") or "").strip()[:500],
        ))
    start = root.findtext(".//scan_start") or ""
    return ScanResult("openvas", start.strip() or _now(), hosts, findings)


# ---------------------------------------------------------------- CIS checks (checks/*.ps1, *.sh)
def parse_cis(path: Path) -> ScanResult:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    host = data["host"]
    findings = []
    for chk in data.get("checks", []):
        if chk.get("status") != "fail":
            continue
        findings.append(Finding(
            source="cis",
            plugin_id=str(chk["id"]),
            title=f"CIS {chk['id']}: {chk['title']}",
            host=host,
            hostname=data.get("hostname", ""),
            port=0,
            protocol="config",
            cvss=CIS_SEV.get(chk.get("severity", "medium").lower(), 5.0),
            solution=chk.get("remediation", ""),
            description=f"{data.get('benchmark', 'CIS Benchmark')} - expected {chk.get('expected', '')}, found {chk.get('actual', '')}",
            kind="configuration",
        ))
    return ScanResult("cis", data.get("scanned_at") or _now(), {host}, findings, label=data.get("benchmark", ""))
