#!/usr/bin/env bash
# VulnOps weekly cycle: scan -> ingest -> enrich -> report -> tickets.
# Runs on pw-secops from a systemd timer (scripts/vulnops-weekly.timer) or by hand.
#
# Env: GVM_PASSWORD (Greenbone admin password), GREENBONE_COMPOSE (path to Greenbone compose.yaml),
#      SCAN_TARGETS (default "10.10.10.0/24,10.10.20.10"), RUN_OPENVAS (1/0, default 1)
set -euo pipefail
cd "$(dirname "$0")/.."
INBOX=inbox; ARCHIVE=archive/$(date -u +%Y-%m-%d)
SCAN_TARGETS="${SCAN_TARGETS:-10.10.10.0/24,10.10.20.10}"
mkdir -p "$INBOX" "$ARCHIVE" reports tickets

if [[ "${RUN_OPENVAS:-1}" == "1" ]]; then
  : "${GVM_PASSWORD:?set GVM_PASSWORD}" "${GREENBONE_COMPOSE:?set GREENBONE_COMPOSE}"
  echo "== OpenVAS scan of $SCAN_TARGETS"
  docker compose -f "$GREENBONE_COMPOSE" -p greenbone-community-edition run --rm \
    -v "$PWD/scanners/openvas:/scripts:ro" -v "$PWD/$INBOX:/inbox" gvm-tools \
    gvm-script --gmp-username admin --gmp-password "$GVM_PASSWORD" socket \
    /scripts/scan_and_export.gmp.py lab-weekly "$SCAN_TARGETS" /inbox
fi

echo "== Local CIS checks (this host)"
sudo ./checks/cis_linux.sh "$INBOX/cis-$(hostname)-$(date -u +%Y%m%d).json"

shopt -s nullglob
files=("$INBOX"/*.nessus "$INBOX"/*.xml "$INBOX"/*.json)
if (( ${#files[@]} )); then
  echo "== Ingesting ${#files[@]} file(s)   (Nessus exports and pw-win CIS JSON can be dropped in $INBOX/)"
  vulnops ingest "${files[@]}"
  mv "${files[@]}" "$ARCHIVE/"
fi

echo "== Enrich, report, tickets"
vulnops enrich
vulnops report --out reports
vulnops tickets --out tickets
vulnops status
