"""VulnOps command line.

  vulnops ingest scans/*.nessus scans/*.xml checks/*.json
  vulnops enrich                      # pull EPSS + CISA KEV, then re-prioritise
  vulnops report --out reports/
  vulnops tickets --out tickets/
  vulnops accept <finding-key> --reason "..." --until 2027-03-31
  vulnops status
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .enrich import load_epss, load_kev
from .parsers import parse
from .report import build_html, build_markdown, summary, write_tickets
from .scoring import load_assets, load_policy
from .store import Store


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vulnops", description="Risk-based vulnerability management pipeline")
    ap.add_argument("--db", type=Path, default=Path("vulnops.db"))
    ap.add_argument("--assets", type=Path, default=Path("config/assets.yaml"))
    ap.add_argument("--policy", type=Path, default=Path("config/policy.yaml"))
    ap.add_argument("--version", action="version", version=f"vulnops {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("ingest", help="import scan files (Nessus .nessus, Greenbone XML, CIS check JSON)")
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--format", default="auto", choices=["auto", "nessus", "openvas", "cis"])
    p.add_argument("--include-info", action="store_true", help="keep informational (severity 0) results")

    p = sub.add_parser("enrich", help="fetch EPSS + CISA KEV and re-prioritise")
    p.add_argument("--kev-file", type=Path, help="local KEV JSON (offline)")
    p.add_argument("--epss-file", type=Path, help="local EPSS API JSON (offline)")

    p = sub.add_parser("report", help="write report.md and report.html")
    p.add_argument("--out", type=Path, default=Path("reports"))
    p.add_argument("--today", help="override report date (YYYY-MM-DD)")

    p = sub.add_parser("tickets", help="write Jira-importable tickets.csv + Markdown tickets")
    p.add_argument("--out", type=Path, default=Path("tickets"))

    p = sub.add_parser("accept", help="record a time-boxed risk acceptance")
    p.add_argument("key")
    p.add_argument("--reason", required=True)
    p.add_argument("--until", required=True, help="review date YYYY-MM-DD")

    sub.add_parser("status", help="print a one-screen summary")

    args = ap.parse_args(argv)
    store = Store(args.db)
    assets, policy = load_assets(args.assets), load_policy(args.policy)

    if args.cmd == "ingest":
        parsed = [(f, parse(f, args.format, args.include_info)) for f in args.files]
        for f, scan in sorted(parsed, key=lambda x: x[1].scanned_at):
            stats = store.ingest(scan, str(f))
            print(f"{f.name}: {scan.source} @ {scan.scanned_at}, {len(scan.hosts)} hosts, "
                  f"{stats['new']} new, {stats['still_open']} still open, {stats['reopened']} reopened, {stats['fixed']} fixed")
        store.expire_acceptances(_today())
        store.rescore(assets, policy)
    elif args.cmd == "enrich":
        kev = load_kev(args.kev_file)
        epss = load_epss(store.all_cves(), args.epss_file)
        store.save_intel(kev, epss)
        n = store.rescore(assets, policy)
        print(f"KEV entries: {len(kev)} · EPSS scores for {len(epss)} CVEs · re-scored {n} findings")
    elif args.cmd == "report":
        args.out.mkdir(parents=True, exist_ok=True)
        md = build_markdown(store, args.today)
        (args.out / "report.md").write_text(md)
        (args.out / "report.html").write_text(build_html(md))
        print(f"Wrote {args.out / 'report.md'} and report.html")
    elif args.cmd == "tickets":
        print(f"Wrote {write_tickets(store, args.out)} tickets to {args.out}")
    elif args.cmd == "accept":
        if not store.accept_risk(args.key, args.reason, args.until):
            print("No open finding with that key.", file=sys.stderr)
            return 1
        print(f"Risk accepted until {args.until}")
    elif args.cmd == "status":
        s = summary(store, _today())
        print(f"Open: {s['open']} (P1 {s['by_priority']['P1']}, P2 {s['by_priority']['P2']}, "
              f"P3 {s['by_priority']['P3']}, P4 {s['by_priority']['P4']}) · KEV: {s['kev_open']} · "
              f"SLA breached: {len(s['breached'])} · Fixed: {s['fixed']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
