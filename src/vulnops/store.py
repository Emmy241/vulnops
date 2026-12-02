"""SQLite store: findings lifecycle across scans (new -> open -> fixed / reopened / risk-accepted)."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .models import ScanResult
from .scoring import Asset, asset_for, assess, due_date

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY, source TEXT, label TEXT, scanned_at TEXT, file TEXT,
  hosts TEXT, ingested_at TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  key TEXT PRIMARY KEY, source TEXT, plugin_id TEXT, title TEXT, host TEXT, hostname TEXT,
  port INTEGER, protocol TEXT, cvss REAL, cves TEXT, solution TEXT, description TEXT, kind TEXT,
  status TEXT, first_seen TEXT, last_seen TEXT, fixed_at TEXT, reopened INTEGER DEFAULT 0,
  priority TEXT, score REAL, epss REAL, kev INTEGER, ransomware INTEGER, reasons TEXT,
  asset TEXT, owner TEXT, due_date TEXT, accept_reason TEXT, accept_until TEXT
);
CREATE TABLE IF NOT EXISTS observations (scan_id INTEGER, key TEXT, cvss REAL, PRIMARY KEY (scan_id, key));
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, date_added TEXT, due_date TEXT, ransomware INTEGER, name TEXT);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, epss REAL, percentile REAL, date TEXT);
"""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, path: Path):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------ ingest
    def ingest(self, scan: ScanResult, file: str = "") -> dict:
        cur = self.db.cursor()
        latest = cur.execute("SELECT MAX(scanned_at) FROM scans WHERE source=?", (scan.source,)).fetchone()[0]
        if latest and scan.scanned_at < latest:
            raise ValueError(f"Scan time {scan.scanned_at} is older than the latest {scan.source} scan "
                             f"({latest}). Ingest scans in chronological order.")
        cur.execute("INSERT INTO scans(source,label,scanned_at,file,hosts,ingested_at) VALUES (?,?,?,?,?,?)",
                    (scan.source, scan.label, scan.scanned_at, file, json.dumps(sorted(scan.hosts)), _now()))
        scan_id = cur.lastrowid
        stats = {"new": 0, "still_open": 0, "reopened": 0, "fixed": 0}
        seen = set()
        for f in scan.findings:
            if f.key in seen:
                continue
            seen.add(f.key)
            cur.execute("INSERT OR IGNORE INTO observations VALUES (?,?,?)", (scan_id, f.key, f.cvss))
            row = cur.execute("SELECT status FROM findings WHERE key=?", (f.key,)).fetchone()
            common = (f.title, f.hostname, f.cvss, json.dumps(f.cves), f.solution, f.description, scan.scanned_at)
            if row is None:
                cur.execute(
                    "INSERT INTO findings(key,source,plugin_id,title,host,hostname,port,protocol,cvss,cves,solution,"
                    "description,kind,status,first_seen,last_seen) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?,?)",
                    (f.key, f.source, f.plugin_id, f.title, f.host, f.hostname, f.port, f.protocol, f.cvss,
                     json.dumps(f.cves), f.solution, f.description, f.kind, scan.scanned_at, scan.scanned_at))
                stats["new"] += 1
            else:
                cur.execute("UPDATE findings SET title=?,hostname=?,cvss=?,cves=?,solution=?,description=?,last_seen=? "
                            "WHERE key=?", (*common, f.key))
                if row["status"] == "fixed":
                    cur.execute("UPDATE findings SET status='open', fixed_at=NULL, reopened=reopened+1 WHERE key=?", (f.key,))
                    stats["reopened"] += 1
                else:
                    stats["still_open"] += 1
        # Anything previously open on a host this scan covered, but not seen now, is fixed.
        for host in scan.hosts:
            for r in cur.execute("SELECT key FROM findings WHERE source=? AND host=? AND status='open'",
                                 (scan.source, host)).fetchall():
                if r["key"] not in seen:
                    cur.execute("UPDATE findings SET status='fixed', fixed_at=? WHERE key=?", (scan.scanned_at, r["key"]))
                    stats["fixed"] += 1
        self.db.commit()
        return stats

    # ------------------------------------------------------------ intel
    def save_intel(self, kev: dict, epss: dict) -> None:
        if kev:
            self.db.execute("DELETE FROM kev")
            self.db.executemany("INSERT INTO kev VALUES (?,?,?,?,?)",
                                [(c, v["date_added"], v["due_date"], int(v["ransomware"]), v["name"]) for c, v in kev.items()])
        self.db.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?,?)",
                            [(c, v["epss"], v["percentile"], v["date"]) for c, v in epss.items()])
        self.db.commit()

    def all_cves(self) -> set[str]:
        cves: set[str] = set()
        for r in self.db.execute("SELECT cves FROM findings WHERE status!='fixed'"):
            cves |= set(json.loads(r["cves"]))
        return cves

    def rescore(self, assets: list, policy: dict) -> int:
        kev = {r["cve"]: {"ransomware": bool(r["ransomware"])} for r in self.db.execute("SELECT * FROM kev")}
        epss = {r["cve"]: {"epss": r["epss"]} for r in self.db.execute("SELECT * FROM epss")}
        rows = self.db.execute("SELECT key,host,cvss,cves,first_seen FROM findings").fetchall()
        for r in rows:
            asset: Asset = asset_for(r["host"], assets)
            a = assess(r["cvss"], json.loads(r["cves"]), asset, epss, kev, policy)
            self.db.execute(
                "UPDATE findings SET priority=?,score=?,epss=?,kev=?,ransomware=?,reasons=?,asset=?,owner=?,due_date=? WHERE key=?",
                (a.priority, a.score, a.epss, int(a.kev), int(a.ransomware), "; ".join(a.reasons),
                 asset.name, asset.owner, due_date(r["first_seen"], a.priority, policy), r["key"]))
        self.db.commit()
        return len(rows)

    # ------------------------------------------------------------ exceptions
    def accept_risk(self, key: str, reason: str, until: str) -> bool:
        cur = self.db.execute("UPDATE findings SET status='risk_accepted', accept_reason=?, accept_until=? "
                              "WHERE key=? AND status='open'", (reason, until, key))
        self.db.commit()
        return cur.rowcount == 1

    def expire_acceptances(self, today: str) -> int:
        cur = self.db.execute("UPDATE findings SET status='open' WHERE status='risk_accepted' AND accept_until < ?", (today,))
        self.db.commit()
        return cur.rowcount

    # ------------------------------------------------------------ queries
    def findings(self, where: str = "1=1", params: tuple = ()) -> list[sqlite3.Row]:
        return self.db.execute(f"SELECT * FROM findings WHERE {where} ORDER BY score DESC, cvss DESC", params).fetchall()

    def scans(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM scans ORDER BY scanned_at").fetchall()

    def trend(self) -> list[dict]:
        """Critical/high/medium findings observed in each scan (before/after view)."""
        out = []
        for s in self.scans():
            counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for o in self.db.execute("SELECT cvss FROM observations WHERE scan_id=?", (s["id"],)):
                c = o["cvss"]
                band = "critical" if c >= 9 else "high" if c >= 7 else "medium" if c >= 4 else "low"
                counts[band] += 1
            out.append({"scan": s["id"], "source": s["source"], "date": s["scanned_at"][:10], "label": s["label"], **counts})
        return out
