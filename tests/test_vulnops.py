import csv
import json
from pathlib import Path

import pytest
from defusedxml import EntitiesForbidden

from vulnops.cli import main
from vulnops.enrich import load_epss, load_kev
from vulnops.parsers import detect_format, parse
from vulnops.report import build_html, build_markdown, write_tickets
from vulnops.scoring import Asset, assess, load_assets, load_policy
from vulnops.store import Store

FX = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).parent.parent
POLICY = load_policy(ROOT / "config/policy.yaml")
ASSETS = load_assets(ROOT / "config/assets.yaml")


# ------------------------------------------------------------------ parsers
def test_detect_format():
    assert detect_format(FX / "nessus_baseline.nessus") == "nessus"
    assert detect_format(FX / "openvas_report.xml") == "openvas"
    assert detect_format(FX / "cis_windows.json") == "cis"


def test_nessus_parse_skips_info_and_maps_scores():
    scan = parse(FX / "nessus_baseline.nessus")
    assert scan.hosts == {"10.10.10.20", "10.10.10.10"}
    assert len(scan.findings) == 5                      # info item dropped
    by_id = {f.plugin_id: f for f in scan.findings}
    assert by_id["55523"].cvss == 9.8 and by_id["55523"].cves == ["CVE-2011-2523"]
    assert by_id["25216"].cvss == 7.5                   # falls back to CVSS v2
    assert by_id["70658"].cvss == 5.0                   # no score -> severity band
    assert scan.scanned_at == "2025-11-30T12:01:40Z"    # latest HOST_END_TIMESTAMP
    assert len(parse(FX / "nessus_baseline.nessus", include_info=True).findings) == 6


def test_openvas_parse():
    scan = parse(FX / "openvas_report.xml")
    assert scan.scanned_at == "2026-12-01T10:00:00Z"
    assert scan.hosts == {"10.10.20.10", "10.10.10.10"}
    assert len(scan.findings) == 2                      # severity 0 log result dropped
    ssh = next(f for f in scan.findings if f.port == 22)
    assert ssh.cves == ["CVE-2024-6387"] and ssh.cvss == 8.1 and ssh.hostname == "pw-secops"
    assert next(f for f in scan.findings if f.port == 0).protocol == "tcp"


def test_cis_parse_only_failures():
    scan = parse(FX / "cis_windows.json")
    assert len(scan.findings) == 1
    f = scan.findings[0]
    assert f.kind == "configuration" and f.cvss == 7.5 and f.title.startswith("CIS 18.3.3")


def test_xml_entity_attacks_are_blocked(tmp_path):
    bomb = tmp_path / "evil.nessus"
    bomb.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
                    "<NessusClientData_v2><Report name='&b;'/></NessusClientData_v2>")
    with pytest.raises(EntitiesForbidden):
        parse(bomb)


# ------------------------------------------------------------------ scoring
@pytest.mark.parametrize("cvss,cves,asset,expected", [
    (5.0, ["CVE-2012-1823"], Asset("x"), "P1"),                         # KEV beats a low CVSS
    (9.8, ["CVE-2011-2523"], Asset("x"), "P1"),                         # critical + high EPSS
    (7.5, ["CVE-X"], Asset("x", exposure="internet"), "P2"),            # internet, but EPSS unknown
    (9.1, [], Asset("x"), "P2"),                                        # critical, no exploit signal
    (7.5, ["CVE-2007-2446"], Asset("x"), "P3"),                         # high CVSS, low EPSS, normal asset
    (7.5, ["CVE-2007-2446"], Asset("x", criticality="high"), "P2"),     # same, on a crown-jewel asset
    (2.6, [], Asset("x"), "P4"),
])
def test_priority_tiers(cvss, cves, asset, expected):
    kev = load_kev(FX / "kev_sample.json")
    epss = load_epss(["CVE-2012-1823", "CVE-2011-2523", "CVE-2007-2446"], FX / "epss_sample.json")
    a = assess(cvss, cves, asset, epss, kev, POLICY)
    assert a.priority == expected, a.reasons
    assert 0 <= a.score <= 100 and a.reasons


def test_ransomware_flag_and_asset_lookup():
    kev = load_kev(FX / "kev_sample.json")
    a = assess(8.1, ["CVE-2024-6387"], Asset("x"), {}, kev, POLICY)
    assert a.kev and a.ransomware and "ransomware" in a.reasons[0]
    from vulnops.scoring import asset_for
    assert asset_for("10.10.20.10", ASSETS).name == "pw-secops"
    assert asset_for("10.10.10.99", ASSETS).name == "lan-default"
    assert asset_for("192.168.1.5", ASSETS).name == "192.168.1.5"


# ------------------------------------------------------------------ lifecycle
def _store(tmp_path):
    s = Store(tmp_path / "t.db")
    s.save_intel(load_kev(FX / "kev_sample.json"), load_epss(
        ["CVE-2011-2523", "CVE-2012-1823", "CVE-2007-2446", "CVE-2024-6387"], FX / "epss_sample.json"))
    return s


def test_fix_detection_new_and_reopen(tmp_path):
    s = _store(tmp_path)
    first = s.ingest(parse(FX / "nessus_baseline.nessus"))
    assert first == {"new": 5, "still_open": 0, "reopened": 0, "fixed": 0}
    second = s.ingest(parse(FX / "nessus_rescan.nessus"))
    # rescan covered only 10.10.10.20: vsftpd, PHP, SSH CBC fixed; Samba still open; MySQL new.
    # 10.10.10.10 was not rescanned, so its SMB finding must stay open (not falsely "fixed").
    assert second == {"new": 1, "still_open": 1, "reopened": 0, "fixed": 3}
    assert len(s.findings("status='open' AND host='10.10.10.10'")) == 1
    # A later scan that sees the PHP issue again reopens it
    scan = parse(FX / "nessus_baseline.nessus")
    scan.scanned_at = "2026-12-20T00:00:00Z"
    third = s.ingest(scan)
    assert third["reopened"] == 3
    assert s.findings("plugin_id='59088'")[0]["reopened"] == 1


def test_out_of_order_ingest_rejected(tmp_path):
    s = _store(tmp_path)
    s.ingest(parse(FX / "nessus_rescan.nessus"))
    with pytest.raises(ValueError, match="chronological"):
        s.ingest(parse(FX / "nessus_baseline.nessus"))


def test_rescore_sla_and_risk_acceptance(tmp_path):
    s = _store(tmp_path)
    s.ingest(parse(FX / "nessus_baseline.nessus"))
    s.rescore(ASSETS, POLICY)
    php = s.findings("plugin_id='59088'")[0]
    assert php["priority"] == "P1" and php["kev"] == 1
    assert php["due_date"] == "2025-12-07"            # first seen 2025-11-30 + 7 days
    key = s.findings("plugin_id='70658'")[0]["key"]
    assert s.accept_risk(key, "legacy client needs CBC; host isolated", "2026-01-15")
    assert s.findings(f"key='{key}'")[0]["status"] == "risk_accepted"
    assert s.expire_acceptances("2026-02-01") == 1    # review date passed -> back to open


# ------------------------------------------------------------------ outputs
def test_report_and_tickets(tmp_path):
    s = _store(tmp_path)
    s.ingest(parse(FX / "nessus_baseline.nessus"))
    s.ingest(parse(FX / "openvas_report.xml"))
    s.ingest(parse(FX / "cis_windows.json"))
    s.ingest(parse(FX / "nessus_rescan.nessus"))
    s.rescore(ASSETS, POLICY)
    md = build_markdown(s, today="2026-12-10")
    assert "Findings per scan" in md and "BREACHED" in md and "CVE-2024-6387" in md
    page = build_html(md + "\n| <script>alert(1)</script> | x |\n|---|---|\n| a | b |")
    assert "<script>alert" not in page and "&lt;script&gt;" in page
    n = write_tickets(s, tmp_path / "tickets")
    rows = list(csv.DictReader((tmp_path / "tickets/tickets.csv").open()))
    assert n == len(rows) >= 4
    assert {"Summary", "Priority", "Due Date", "Labels"} <= set(rows[0])
    assert any("cisa-kev" in r["Labels"] for r in rows)


def test_cli_end_to_end(tmp_path):
    db = tmp_path / "cli.db"
    base = ["--db", str(db), "--assets", str(ROOT / "config/assets.yaml"), "--policy", str(ROOT / "config/policy.yaml")]
    assert main(base + ["ingest", str(FX / "nessus_rescan.nessus"), str(FX / "nessus_baseline.nessus")]) == 0  # sorted by time
    assert main(base + ["enrich", "--kev-file", str(FX / "kev_sample.json"), "--epss-file", str(FX / "epss_sample.json")]) == 0
    assert main(base + ["report", "--out", str(tmp_path / "r"), "--today", "2026-12-10"]) == 0
    assert main(base + ["tickets", "--out", str(tmp_path / "t")]) == 0
    assert (tmp_path / "r/report.html").read_text().startswith("<!DOCTYPE html>")
    assert main(base + ["status"]) == 0
    assert main(base + ["accept", "nope", "--reason", "x", "--until", "2027-01-01"]) == 1
