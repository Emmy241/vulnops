# Remediation runbook (the weekly cycle)

| Day | Step | Output |
|---|---|---|
| Mon 02:00 | Timer runs scan → ingest → enrich → report → tickets | `reports/report.html`, `tickets/tickets.csv` |
| Mon | Triage: review new P1/P2, check asset context, raise tickets | Tickets assigned to owners |
| Tue–Fri | Remediate: patch, reconfigure or remove services | Change notes |
| Fri | Verification rescan of the hosts you changed | Findings move to *fixed* |
| Monthly | Review risk acceptances, MTTR and SLA breaches | Metrics in the report |

## Triage checklist

1. **P1 first.** Is the vulnerable service actually reachable? (Check pfSense rules and the scan's port.)
2. **Validate a sample.** Confirm 1–2 findings by hand (version banner, config file) to catch false positives.
   For a false positive, add a Greenbone override or a Nessus *Recast*, and record it.
3. **Group by fix, not by finding.** One ticket per vulnerability across hosts. `vulnops tickets` does this.
4. **Can't fix in SLA?** Add a compensating control (a firewall rule, disabling the service) and
   record a time-boxed acceptance:
   ```bash
   vulnops accept "nessus|10.10.10.20|22/tcp|70658" --reason "Legacy client needs CBC; SSH limited to 10.10.20.10 by pfSense" --until 2027-03-31
   ```

## Remediation log (fill in as you go)

| Date | Host | Finding | Action | Verified by rescan |
|---|---|---|---|---|
| | | | | |

Typical pw-legacy (Metasploitable 2) fixes: disable or firewall backdoored services (vsftpd 2.3.4,
UnrealIRCd, the bind shell on 1524), set database passwords (MySQL, PostgreSQL), remove the default
Tomcat manager credentials, and stop distccd, rlogin/rsh and telnet. Where an OS this old can't be
patched, isolate it and accept the risk explicitly. That's a realistic outcome for legacy systems.
