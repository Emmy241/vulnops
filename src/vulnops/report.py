"""Reports (Markdown + self-contained HTML) and remediation tickets (Jira-importable CSV + Markdown)."""
from __future__ import annotations

import csv
import html
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .store import Store

PRIORITIES = ["P1", "P2", "P3", "P4"]
JIRA_PRIORITY = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}


def sla_state(row, today: str) -> str:
    if row["status"] != "open":
        return row["status"]
    if not row["due_date"]:
        return "unscored"
    days = (datetime.strptime(row["due_date"], "%Y-%m-%d") - datetime.strptime(today, "%Y-%m-%d")).days
    return "BREACHED" if days < 0 else f"due in {days}d"


def summary(store: Store, today: str) -> dict:
    open_rows = store.findings("status='open'")
    fixed = store.findings("status='fixed'")
    by_p = {p: sum(1 for r in open_rows if r["priority"] == p) for p in PRIORITIES}
    breached = [r for r in open_rows if r["due_date"] and r["due_date"] < today]
    mttr: dict[str, float] = {}
    for p in PRIORITIES:
        days = [(datetime.fromisoformat(r["fixed_at"][:10]) - datetime.fromisoformat(r["first_seen"][:10])).days
                for r in fixed if r["priority"] == p and r["fixed_at"]]
        if days:
            mttr[p] = round(sum(days) / len(days), 1)
    trend = store.trend()
    return {
        "open": len(open_rows), "fixed": len(fixed), "by_priority": by_p, "breached": breached,
        "kev_open": sum(1 for r in open_rows if r["kev"]),
        "accepted": store.findings("status='risk_accepted'"), "mttr": mttr, "trend": trend,
        "crit_high_open": sum(1 for r in open_rows if r["cvss"] >= 7),
    }


def _md_table(headers: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |" for r in rows]
    return "\n".join(out)


def build_markdown(store: Store, today: str | None = None, top: int = 25) -> str:
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    s = summary(store, today)
    parts = [f"# Vulnerability management report\n\nGenerated {today} (UTC) by VulnOps.\n"]
    parts.append("## Summary\n")
    parts.append(_md_table(["Metric", "Value"], [
        ["Open findings", s["open"]],
        ["Open critical + high (CVSS >= 7)", s["crit_high_open"]],
        ["Open by priority", " · ".join(f"{p}: {n}" for p, n in s["by_priority"].items())],
        ["Open and in CISA KEV", s["kev_open"]],
        ["SLA breached", len(s["breached"])],
        ["Fixed (verified by rescan)", s["fixed"]],
        ["Mean time to remediate", " · ".join(f"{p}: {d} days" for p, d in s["mttr"].items()) or "n/a"],
        ["Risk-accepted", len(s["accepted"])],
    ]))
    if s["trend"]:
        parts.append("\n## Findings per scan (before and after remediation)\n")
        parts.append(_md_table(["Scan", "Date", "Source", "Critical", "High", "Medium", "Low"],
                               [[t["scan"], t["date"], t["source"], t["critical"], t["high"], t["medium"], t["low"]] for t in s["trend"]]))
    rows = store.findings("status='open'")[:top]
    parts.append(f"\n## Top {len(rows)} open findings by risk score\n")
    parts.append(_md_table(["Pri", "Score", "Host", "Finding", "CVSS", "EPSS", "KEV", "Due", "SLA", "Why"], [
        [r["priority"], r["score"], f"{r['host']} ({r['asset']})", r["title"][:70], r["cvss"], f"{r['epss']:.2f}",
         "yes" if r["kev"] else "", r["due_date"], sla_state(r, today), r["reasons"]] for r in rows]))
    if s["breached"]:
        parts.append("\n## SLA breaches\n")
        parts.append(_md_table(["Pri", "Host", "Finding", "Due", "Owner"],
                               [[r["priority"], r["host"], r["title"][:70], r["due_date"], r["owner"]] for r in s["breached"]]))
    if s["accepted"]:
        parts.append("\n## Risk acceptances\n")
        parts.append(_md_table(["Host", "Finding", "Reason", "Review by"],
                               [[r["host"], r["title"][:70], r["accept_reason"], r["accept_until"]] for r in s["accepted"]]))
    parts.append("\n## Method\n\nPriority combines CVSS, EPSS exploit probability, the CISA KEV catalog and asset "
                 "criticality/exposure (see `docs/scoring.md`). A finding is marked fixed only when a later scan "
                 "covering the same host no longer reports it.\n")
    return "\n".join(parts)


def build_html(markdown_text: str) -> str:
    """Minimal Markdown -> HTML for the report's own constructs (headings, tables, paragraphs)."""
    body, table = [], []

    def flush_table():
        if not table:
            return
        head, rows = table[0], table[2:]
        body.append("<table><thead><tr>" + "".join(f"<th>{html.escape(c)}</th>" for c in head) + "</tr></thead><tbody>")
        for r in rows:
            cls = ' class="p1"' if r and r[0] == "P1" else ' class="breach"' if "BREACHED" in r else ""
            body.append(f"<tr{cls}>" + "".join(f"<td>{html.escape(c)}</td>" for c in r) + "</tr>")
        body.append("</tbody></table>")
        table.clear()

    for line in markdown_text.splitlines():
        if line.startswith("|"):
            table.append([c.strip().replace("\\|", "|") for c in line.strip("|").split(" | ")])
            continue
        flush_table()
        if line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.strip():
            body.append(f"<p>{html.escape(line)}</p>")
    flush_table()
    css = ("body{font-family:system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#1b1f24}"
           "table{border-collapse:collapse;width:100%;font-size:13px;margin:.5rem 0 1.5rem}"
           "th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top}"
           "th{background:#f6f8fa}tr.p1 td:first-child{color:#b42318;font-weight:600}"
           "tr.breach td{background:#fff4f2}h2{border-bottom:1px solid #d0d7de;padding-bottom:4px}")
    return f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>VulnOps report</title><style>{css}</style></head><body>{''.join(body)}</body></html>"


def write_tickets(store: Store, out_dir: Path, today: str | None = None) -> int:
    """One ticket per vulnerability (grouped across hosts) - how remediation teams actually work."""
    today = today or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    groups: dict[tuple, list] = defaultdict(list)
    for r in store.findings("status='open'"):
        groups[(r["source"], r["plugin_id"])].append(r)
    out_dir.mkdir(parents=True, exist_ok=True)
    md_dir = out_dir / "markdown"
    md_dir.mkdir(exist_ok=True)
    tickets = []
    for (source, plugin), rows in groups.items():
        rows.sort(key=lambda r: (PRIORITIES.index(r["priority"]), r["due_date"]))
        top = rows[0]
        hosts = sorted({f"{r['host']}:{r['port']}/{r['protocol']} ({r['asset']})" for r in rows})
        cves = sorted({c for r in rows for c in json.loads(r["cves"])})
        ref = plugin.split(".")[-1] if source == "openvas" else plugin.replace(".", "-")
        tid = f"VULN-{source[:3].upper()}-{ref[-10:]}"
        desc = (f"{top['description']}\n\nAffected ({len(hosts)}):\n" + "\n".join(f"- {h}" for h in hosts) +
                f"\n\nCVEs: {', '.join(cves) or 'n/a'}\nWhy {top['priority']}: {top['reasons']}\n\nFix:\n{top['solution']}\n\n"
                f"Verification: rescan the affected hosts; VulnOps closes this when the finding no longer appears.")
        tickets.append({"Issue Key": tid, "Summary": f"[{top['priority']}] {top['title']}", "Description": desc,
                        "Priority": JIRA_PRIORITY[top["priority"]], "Due Date": top["due_date"],
                        "Labels": f"vulnops {source} {top['priority']}" + (" cisa-kev" if top["kev"] else ""),
                        "Assignee": top["owner"]})
        (md_dir / f"{tid}.md").write_text(f"# {tid}: [{top['priority']}] {top['title']}\n\n"
                                          f"**Due:** {top['due_date']} · **Owner:** {top['owner']} · **Score:** {top['score']}\n\n{desc}\n")
    tickets.sort(key=lambda t: (t["Due Date"], t["Summary"]))
    with (out_dir / "tickets.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(tickets[0].keys()) if tickets else ["Summary"])
        w.writeheader()
        w.writerows(tickets)
    return len(tickets)
