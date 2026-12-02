# Lab setup

VulnOps scans the [PerimeterWatch](https://github.com/Emmy241/perimeterwatch) lab, plus one deliberately
vulnerable host so there is real risk to work down.

## Scan estate

| Asset | IP | Role | Criticality |
|---|---|---|---|
| pw-fw (pfSense) | 10.10.10.1 | Perimeter firewall | high |
| pw-win | 10.10.10.10 | Windows endpoint | medium |
| pw-legacy (Metasploitable 2) | 10.10.10.20 | Legacy app server, deliberately vulnerable | medium |
| pw-secops | 10.10.20.10 | Monitoring server (Wazuh, Greenbone) | high |

Asset context lives in [`config/assets.yaml`](../config/assets.yaml). Change criticality and
exposure there, and the next `vulnops enrich` re-prioritises everything.

**pw-legacy:** download Metasploitable 2 (a VMware image from Rapid7/SourceForge). Give it 512 MB of RAM
and attach it to **VMnet2 only** with a static IP of 10.10.10.20. It must never get a NAT or bridged adapter.

## Scanner placement and firewall

Greenbone runs in Docker on pw-secops. PerimeterWatch blocks SECOPS → LAN, so add one pfSense rule on
the **SECOPS** interface, above the RFC1918 block:

| Action | Source | Destination | Port | Description |
|---|---|---|---|---|
| Pass | 10.10.20.10 | LAN net | any | `SCANNER: authorised vulnerability scans`. Enable for scan windows |

Suricata custom rule PW-026 only matches the ATTACK segment, so scanner traffic doesn't raise a port-scan alert.
ET Open `emerging-scan` signatures will still fire. Suppress them **by source IP 10.10.20.10** during
scan windows rather than disabling the rules.

## RAM (16 GB host)

Greenbone needs about 4 GB. Run a dedicated *scan stage*: stop the Wazuh stack
(`docker compose down` in `/opt/wazuh-docker/single-node`), then run pw-fw, pw-secops (8 GB), pw-win and pw-legacy.

## Greenbone Community Edition (OpenVAS)

Follow Greenbone's *"Greenbone Community Containers"* guide on pw-secops. In short:

```bash
mkdir -p ~/greenbone && cd ~/greenbone
curl -f -O -L https://greenbone.github.io/docs/latest/_static/compose.yaml
docker compose -f compose.yaml -p greenbone-community-edition pull
docker compose -f compose.yaml -p greenbone-community-edition up -d
# set the admin password
docker compose -f compose.yaml -p greenbone-community-edition exec -u gvmd gvmd gvmd --user=admin --new-password='<strong password>'
```

The first feed sync takes 30–60 minutes. The web UI is at `http://127.0.0.1:9392` on pw-secops, so
reach it with an SSH tunnel over WireGuard: `ssh -L 9392:127.0.0.1:9392 user@10.10.20.10`.

`scripts/weekly-cycle.sh` starts the scan headlessly through `gvm-tools` and saves the XML report to `inbox/`.

## Nessus Essentials (second opinion)

Nessus Essentials is free for up to 16 IPs (register at tenable.com for an activation code). Install
the `.deb` on pw-secops and open `https://10.10.20.10:8834` over WireGuard.

1. Create a **Basic Network Scan** of `10.10.10.0/24, 10.10.20.10` and schedule it weekly.
2. Add credentials for pw-win (an SMB local admin) and pw-secops (SSH key) so you get authenticated
   patch checks, which find far more than unauthenticated scans.
3. After each run, **Export → Nessus** and drop the `.nessus` file into `inbox/`.

Nessus Essentials does not allow API-driven scanning, so the export step is manual. VulnOps
treats Nessus and OpenVAS findings as separate sources, so you can compare the scanners on the same host.

## CIS checks

- pw-secops: run automatically by the weekly cycle (`checks/cis_linux.sh`).
- pw-win: run `checks\cis_windows.ps1 -OutFile cis-pw-win.json` (elevated) and copy the JSON to `inbox/`.

## Install VulnOps

```bash
sudo useradd -r -m -d /opt/vulnops vulnops && sudo usermod -aG docker vulnops
sudo -u vulnops git clone https://github.com/Emmy241/vulnops.git /opt/vulnops
cd /opt/vulnops && sudo -u vulnops python3 -m venv .venv && sudo -u vulnops .venv/bin/pip install .
echo 'vulnops ALL=(root) NOPASSWD: /opt/vulnops/checks/cis_linux.sh' | sudo tee /etc/sudoers.d/vulnops
printf 'GVM_PASSWORD=...\nGREENBONE_COMPOSE=/home/<you>/greenbone/compose.yaml\nPATH=/opt/vulnops/.venv/bin:/usr/bin:/bin\n' | sudo tee /etc/vulnops.env
sudo chmod 600 /etc/vulnops.env
sudo cp scripts/vulnops-weekly.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now vulnops-weekly.timer
```
