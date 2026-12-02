# How VulnOps prioritises

CVSS measures how bad a flaw *could* be. It says nothing about whether anyone is exploiting it, or
whether the affected machine matters. VulnOps combines four signals:

| Signal | Source | What it answers |
|---|---|---|
| CVSS v3 (v2 fallback) | Scanner | How severe is the flaw? |
| EPSS | FIRST.org, daily | How likely is exploitation in the next 30 days? |
| CISA KEV | CISA catalog | Is it being exploited right now? Is it used in ransomware? |
| Asset context | `config/assets.yaml` | How much does this host matter? Is it internet-facing? |

## Priority tiers (first rule that matches wins)

| Tier | Rule | SLA |
|---|---|---|
| **P1** | In CISA KEV · or CVSS ≥ 9 and EPSS ≥ 0.10 · or internet-facing, CVSS ≥ 7 and EPSS ≥ 0.10 | 7 days |
| **P2** | CVSS ≥ 9 · or CVSS ≥ 7 with EPSS ≥ 0.05, a high-criticality asset, or internet exposure | 30 days |
| **P3** | CVSS ≥ 4 | 90 days |
| **P4** | Everything else | 180 days |

SLAs run from the date a finding was **first** seen, so re-scanning never resets the clock.
Thresholds and SLAs are in [`config/policy.yaml`](../config/policy.yaml).

Each finding stores its *reasons* (for example, "in CISA KEV (CVE-2012-1823)"), so the priority
can be explained to the team that has to do the fix.

## Risk score (ordering within a tier)

```
score = CVSS × 6 + EPSS × 30 + 25 if KEV + 5 if ransomware-linked
        + 10 for high / 5 for medium criticality + 5 if internet-facing      (capped at 100)
```

## Lifecycle

| State | Meaning |
|---|---|
| open | Seen in the latest scan of its host |
| fixed | A later scan **that covered the same host** no longer reports it, so the fix is verified |
| reopened | Fixed earlier, now seen again (counted, and flagged as a regression) |
| risk_accepted | Formally accepted with a reason and a review date; reopens automatically when the review date passes |

A host missing from a scan never counts as "fixed". That's the most common way vulnerability
dashboards overstate progress.

## CIS configuration findings

CIS check failures use CVSS-equivalent bands (high = 7.5, medium = 5.0, low = 3.0) so they sit in the
same queue as patches. They have no CVEs, so EPSS and KEV never raise them.
