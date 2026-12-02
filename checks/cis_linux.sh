#!/usr/bin/env bash
# VulnOps CIS hardening checks for Ubuntu 22.04/24.04 - a focused subset of the CIS Ubuntu Linux
# Benchmark (Level 1). Outputs JSON for `vulnops ingest`. Run as root:
#   sudo ./cis_linux.sh /tmp/cis-$(hostname).json
set -uo pipefail
OUT="${1:-cis-$(hostname).json}"
RESULTS=()

json_escape() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }

check() { # id title severity expected actual pass(0/1) remediation
  local status="fail"; [[ "$6" == "1" ]] && status="pass"
  RESULTS+=("{\"id\":$(json_escape "$1"),\"title\":$(json_escape "$2"),\"severity\":\"$3\",\"expected\":$(json_escape "$4"),\"actual\":$(json_escape "$5"),\"status\":\"$status\",\"remediation\":$(json_escape "$7")}")
}

sshd_val() { sshd -T 2>/dev/null | awk -v k="$1" '$1==k {print $2; exit}'; }

v=$(sshd_val permitrootlogin);        check "5.2.10" "SSH root login disabled" "high" "no" "$v" "$([[ $v == no ]] && echo 1 || echo 0)" "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd"
v=$(sshd_val passwordauthentication); check "VO-01" "SSH password authentication disabled (keys only, VulnOps extra)" "medium" "no" "$v" "$([[ $v == no ]] && echo 1 || echo 0)" "Set 'PasswordAuthentication no' after deploying SSH keys"
v=$(sshd_val maxauthtries);           check "5.2.7" "SSH MaxAuthTries 4 or fewer" "low" "<=4" "$v" "$([[ -n $v && $v -le 4 ]] && echo 1 || echo 0)" "Set 'MaxAuthTries 4'"
v=$(sshd_val x11forwarding);          check "5.2.12" "SSH X11 forwarding disabled" "low" "no" "$v" "$([[ $v == no ]] && echo 1 || echo 0)" "Set 'X11Forwarding no'"

v=$(ufw status 2>/dev/null | head -1 | awk '{print $2}'); check "3.5.1.3" "Host firewall (ufw) active" "high" "active" "${v:-not installed}" "$([[ $v == active ]] && echo 1 || echo 0)" "ufw default deny incoming && ufw allow <needed ports> && ufw enable"

v=$(systemctl is-active auditd 2>/dev/null); check "4.1.1.2" "auditd installed and running" "medium" "active" "${v:-missing}" "$([[ $v == active ]] && echo 1 || echo 0)" "apt install auditd && systemctl enable --now auditd"

v=$(dpkg -s unattended-upgrades 2>/dev/null | awk '/^Status/ {print $4}'); check "1.9" "Automatic security updates installed" "medium" "installed" "${v:-missing}" "$([[ $v == installed ]] && echo 1 || echo 0)" "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"

pending=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst .*security' || true)
check "VO-02" "No pending security updates (VulnOps extra)" "high" "0" "$pending" "$([[ $pending -eq 0 ]] && echo 1 || echo 0)" "apt update && apt upgrade"

v=$(sysctl -n net.ipv4.ip_forward 2>/dev/null); check "3.2.2" "IP forwarding disabled (not a router)" "medium" "0" "$v" "$([[ $v == 0 ]] && echo 1 || echo 0)" "sysctl -w net.ipv4.ip_forward=0 (note: Docker hosts need forwarding - record a risk acceptance instead)"
v=$(sysctl -n net.ipv4.conf.all.accept_redirects 2>/dev/null); check "3.3.2" "ICMP redirects not accepted" "low" "0" "$v" "$([[ $v == 0 ]] && echo 1 || echo 0)" "sysctl -w net.ipv4.conf.all.accept_redirects=0 and persist in /etc/sysctl.d"
v=$(sysctl -n kernel.randomize_va_space 2>/dev/null); check "1.5.3" "ASLR fully enabled" "medium" "2" "$v" "$([[ $v == 2 ]] && echo 1 || echo 0)" "sysctl -w kernel.randomize_va_space=2"

v=$(stat -c %a /etc/shadow 2>/dev/null); check "6.1.3" "/etc/shadow permissions 640 or stricter" "high" "<=640" "$v" "$([[ -n $v && $((8#$v & 8#137)) -eq 0 ]] && echo 1 || echo 0)" "chmod 640 /etc/shadow && chown root:shadow /etc/shadow"
v=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd | paste -sd, -); check "6.2.9" "root is the only UID 0 account" "high" "none" "${v:-none}" "$([[ -z $v ]] && echo 1 || echo 0)" "Remove or re-UID extra UID 0 accounts"
v=$(awk -F: '($2 == "") {print $1}' /etc/shadow | paste -sd, -); check "6.2.1" "No accounts with empty passwords" "high" "none" "${v:-none}" "$([[ -z $v ]] && echo 1 || echo 0)" "passwd -l <account>"

IP=$(hostname -I | awk '{print $1}')
{
  printf '{"host":"%s","hostname":"%s","benchmark":"CIS Ubuntu Linux L1 (VulnOps subset)","scanned_at":"%s","checks":[' \
    "$IP" "$(hostname)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  (IFS=,; printf '%s' "${RESULTS[*]}")
  printf ']}\n'
} > "$OUT"
fails=$(grep -o '"status":"fail"' "$OUT" | wc -l)
echo "CIS checks: ${#RESULTS[@]} run, $fails failed -> $OUT"
