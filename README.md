# VulnOps: Risk-Based Vulnerability Management Pipeline

VulnOps turns raw scanner output into a prioritised remediation programme. It ingests **Nessus**,
**OpenVAS/Greenbone** and **CIS Benchmark** check results, enriches every CVE with **FIRST EPSS** and the
**CISA Known Exploited Vulnerabilities** catalog, weighs them against asset criticality, assigns
priority tiers with SLAs, tracks each finding across rescans, and produces reports and
Jira-importable tickets.

![tests](https://github.com/Emmy241/vulnops/actions/workflows/ci.yml/badge.svg)

> **Status:** pipeline complete and unit-tested. Results from the lab estate
> ([PerimeterWatch](https://github.com/Emmy241/perimeterwatch) plus a legacy server) are recorded in
> [`docs/results.md`](docs/results.md) as scan cycles run.

## Why

Scanners rank by CVSS, so teams drown in "criticals" and patch in the wrong order. Of the thousands of
CVEs published each year, only a small share are ever exploited. VulnOps puts the ones that are
**actually exploited (KEV)** or **likely to be (EPSS)**, on **assets that matter**, at the top of the queue,
and only counts a fix once a rescan proves it.

```mermaid
flowchart LR
  A[OpenVAS scan<br/>gvm-tools, weekly] --> I
  B[Nessus Essentials<br/>.nessus export] --> I
  C[CIS checks<br/>Windows + Linux] --> I
  I[Ingest<br/>normalise + dedupe] --> L[(SQLite<br/>finding lifecycle)]
  E[EPSS + CISA KEV] --> P
  X[assets.yaml<br/>criticality, exposure] --> P
  L --> P[Prioritise<br/>P1-P4 + SLA + reasons]
  P --> R[Report<br/>MD + HTML, trend, MTTR]
  P --> T[Tickets<br/>Jira CSV + Markdown]
```

## Features

- **Three input formats:** Nessus `.nessus` v2, Greenbone XML reports, and JSON from the bundled CIS check
  scripts (16 Windows controls, 14 Linux controls). XML is parsed with `defusedxml`, because scanner
  output is untrusted input.
- **Explainable prioritisation:** P1–P4 tiers from CVSS + EPSS + KEV (including ransomware use) +
  asset criticality and exposure, with the reason stored on every finding. See [docs/scoring.md](docs/scoring.md).
- **Verified fixes:** findings close only when a later scan *of the same host* no longer reports them.
  Regressions reopen and are counted.
- **SLA tracking** from first detection, breach reporting, and mean time to remediate per tier.
- **Risk acceptance** with a reason and a review date. It expires automatically back to open.
- **Tickets grouped by fix** (one per vulnerability across hosts) as a Jira CSV import plus Markdown.
- **Automation:** headless OpenVAS scan via GMP, a weekly systemd timer, and a cycle script.

## Quick start

```bash
pip install .
vulnops ingest scans/*.nessus scans/*.xml cis-*.json     # any order; sorted by scan time
vulnops enrich                                           # live EPSS + KEV (or --kev-file/--epss-file offline)
vulnops report --out reports/                            # report.md + report.html
vulnops tickets --out tickets/                           # tickets.csv + markdown/
vulnops status
```

Status output (from the test fixtures):

```
Open: 6 (P1 1, P2 1, P3 3, P4 1) · KEV: 1 · SLA breached: 3 · Fixed: 3
```

## Repo layout

| Path | Contents |
|---|---|
| `src/vulnops/` | Parsers, enrichment, scoring, lifecycle store, reports, CLI |
| `checks/` | CIS hardening checks: `cis_windows.ps1`, `cis_linux.sh` |
| `scanners/openvas/` | GMP script that runs a Greenbone scan and exports the XML report |
| `scripts/` | Weekly cycle script and systemd service/timer |
| `config/` | `policy.yaml` (SLAs, EPSS thresholds) and `assets.yaml` (asset context) |
| `docs/` | Lab setup, scoring model, remediation runbook, results |
| `tests/` | 18 pytest cases: parsers, XML attack blocking, tiers, lifecycle, outputs, CLI |

## Tests

```bash
pip install -e '.[dev]' && pytest -q
```

Test fixtures are synthetic. The EPSS and KEV sample files use the real feed formats with illustrative values.

## License

MIT
