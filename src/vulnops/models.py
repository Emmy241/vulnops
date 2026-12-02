"""Normalised data model shared by every parser."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Finding:
    """One vulnerability or misconfiguration on one host/port, as reported by one scan."""

    source: str              # nessus | openvas | cis
    plugin_id: str           # scanner plugin/NVT/check ID
    title: str
    host: str                # IP address
    hostname: str = ""
    port: int = 0
    protocol: str = "tcp"
    cvss: float = 0.0        # CVSS v3 base score where available, else v2
    cves: list[str] = field(default_factory=list)
    solution: str = ""
    description: str = ""
    kind: str = "vulnerability"   # vulnerability | configuration

    @property
    def key(self) -> str:
        """Stable identity across scans: the same issue on the same host/port."""
        return f"{self.source}|{self.host}|{self.port}/{self.protocol}|{self.plugin_id}"

    @property
    def severity(self) -> str:
        if self.cvss >= 9.0:
            return "critical"
        if self.cvss >= 7.0:
            return "high"
        if self.cvss >= 4.0:
            return "medium"
        if self.cvss > 0:
            return "low"
        return "info"


@dataclass
class ScanResult:
    source: str
    scanned_at: str                      # ISO 8601 UTC
    hosts: set[str]                      # every host the scan covered (for fix detection)
    findings: list[Finding]
    label: str = ""
