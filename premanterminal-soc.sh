#!/usr/bin/env bash
# =============================================================================
#  premanterminal-soc.sh - Security assessment, detection & triage toolkit
#  for Kali Linux. Runs assessment (nmap, nikto, nuclei, ...), host detection
#  (integrity, logs, malware, baseline diff), IDS alert summary and threat-intel
#  modules; saves .txt + .html reports (k6 style), optional NDJSON events for
#  SIEM ingestion and webhook/Telegram alerts, with a colored terminal UI +
#  spinner so a long scan never looks "hung".
#
#  Repo   : https://github.com/premanterminal/premanterminal-soc
#  License: GPL-3.0-or-later
#
#  Copyright (C) 2026 premanterminal
#  This program is free software: you can redistribute it and/or modify
#  it under the terms of the GNU General Public License as published by
#  the Free Software Foundation, either version 3 of the License, or
#  (at your option) any later version.
#  This program is distributed in the hope that it will be useful,
#  but WITHOUT ANY WARRANTY; without even the implied warranty of
#  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
#  GNU General Public License for more details.
#
#  USE ONLY on systems you own or have written permission to test.
# =============================================================================
set -uo pipefail

VERSION="1.2.0"
SCRIPT_TITLE="premanterminal-soc"
SCRIPT_NAME="$(basename "$0")"
BASE_DIR="${SOC_OUTPUT_DIR:-}"   # empty = default <home>/result-soc (resolved in main)
TARGET=""
IFACE=""
DURATION=30
USE_COLOR=1
JSON_OUT=0
SELECTED=()
CHILD=""
HOURS=24
SCAN_PATHS=()
YARA_RULES=""
EVE_LOG="/var/log/suricata/eve.json"
UPDATE_BASELINE=0
WEBHOOK_URL="${SOC_WEBHOOK_URL:-}"
DISCORD_URL="${SOC_DISCORD_WEBHOOK_URL:-}"
TELEGRAM=0
NOTIFY_ON="warn"
BASELINE_DIR=""
OWNER=""        # set when run via sudo: created files/folders are chown'ed to this user
REAL_HOME=""
EXIT_CODE=0
INTERRUPTED=0

# exit codes
EX_OK=0 EX_WARN=1 EX_FAIL=2 EX_USAGE=64 EX_CANTCREAT=73 EX_INT=130

MONTHS=(January February March April May June July August September October November December)
MODULES=(portscan vuln web ssl dns nuclei audit local capture trivy integrity logs malware ids intel baseline)

declare -A DESC=(
  [portscan]="Port scan & service detection (nmap)"
  [vuln]="Vulnerability scan via NSE scripts (nmap --script vuln)"
  [web]="Web server scan (nikto)"
  [ssl]="SSL/TLS audit (sslscan)"
  [dns]="DNS & WHOIS lookup (dig, whois)"
  [audit]="Local system hardening audit (lynis)"
  [local]="Local host triage: ports, failed logins, processes, cron, SUID"
  [capture]="Network traffic capture (tshark)"
  [nuclei]="Template-based vulnerability scan (nuclei, medium+)"
  [trivy]="Host package CVE scan (trivy rootfs, HIGH/CRITICAL)"
  [integrity]="Integrity & persistence: rkhunter, chkrootkit, debsums, AIDE, auditd"
  [logs]="Auth log analysis: brute force, public logins, sudo, new users, fail2ban"
  [malware]="Malware scan (clamscan, optional YARA)"
  [ids]="Suricata eve.json alert summary (+ NDJSON ids_alert events)"
  [intel]="Threat intel on established peers (AbuseIPDB / VirusTotal)"
  [baseline]="Baseline & diff: ports, users, SUID, cron, SSH keys, units"
)
declare -A NEEDS=(
  [portscan]="nmap" [vuln]="nmap" [web]="nikto" [ssl]="sslscan"
  [dns]="dig" [audit]="lynis" [local]="ss" [capture]="tshark"
  [nuclei]="nuclei" [trivy]="trivy" [integrity]="find" [logs]="grep"
  [malware]="clamscan" [ids]="jq" [intel]="ss curl jq" [baseline]="ss diff"
)
declare -A PKG=([ss]=iproute2 [dig]=dnsutils [clamscan]=clamav [diff]=diffutils [trivy]="https://trivy.dev")
declare -A NEEDS_TARGET=([portscan]=1 [vuln]=1 [web]=1 [ssl]=1 [dns]=1 [nuclei]=1)

# per-module results
R_NAME=(); R_STATUS=(); R_DUR=(); R_METRIC=(); R_NOTE=()
METRIC=""; FINDINGS=0
PASS_N=0; WARN_N=0; FAIL_N=0; SKIP_N=0; RAN_N=0; PASS_PCT=0
TOTAL_DUR=0; RUN_START=0
OUTDIR=""; TS=""; SUMMARY_FILE=""; SUMMARY_TXT=""; JSON_FILE=""

# ------------------------------------------------------------------- colors ---
setup_colors() {
  if [[ -t 1 && -z "${NO_COLOR:-}" && $USE_COLOR -eq 1 ]]; then
    RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; BLU=$'\e[34m'
    MAG=$'\e[35m'; CYN=$'\e[36m'; WHT=$'\e[97m'; DIM=$'\e[2m'
    BLD=$'\e[1m'; RST=$'\e[0m'
  else
    RED=; GRN=; YEL=; BLU=; MAG=; CYN=; WHT=; DIM=; BLD=; RST=
  fi
}

info() { printf '%s[i]%s %s\n' "$CYN" "$RST" "$*"; }
ok()   { printf '%s[✔]%s %s\n' "$GRN" "$RST" "$*"; }
warn() { printf '%s[!]%s %s\n' "$YEL" "$RST" "$*"; }
err()  { printf '%s[✖]%s %s\n' "$RED" "$RST" "$*" >&2; }

fmt_dur() { printf '%02d:%02d' $(($1 / 60)) $(($1 % 60)); }

banner() {
  printf '%s' "$CYN"
  cat <<'EOF'
  ┌──────────────────────────────────────────────┐
  │   P R E M A N   T E R M I N A L   ·   S O C  │
  └──────────────────────────────────────────────┘
EOF
  printf '%s' "$RST"
  printf '  %sSecurity Assessment & Triage Toolkit v%s · GPL-3.0-or-later%s\n\n' "$DIM" "$VERSION" "$RST"
}

# --------------------------------------------------------------------- help ---
usage() {
  cat <<EOF
$SCRIPT_NAME v$VERSION - Premanterminal security assessment & triage toolkit
(scan, triage, TXT + HTML reports, optional NDJSON events for SIEM)

USAGE
  $SCRIPT_NAME [options] -m <module[,module...]>
  $SCRIPT_NAME [options] -a

OPTIONS
  -m, --module <list>     Modules to run, comma separated
  -a, --all               Run all modules
  -t, --target <host>     Target (IP / domain / URL) for modules that need one
  -i, --interface <if>    Interface for the capture module (default: auto)
  -d, --duration <sec>    Capture duration (default: $DURATION)
  -o, --output <dir>      Base report directory (default: ~/result-soc)
      --json              Also write NDJSON events (events_<ts>.ndjson) for SIEM
      --update-baseline   baseline module: accept the current state as the new baseline
      --scan-path <list>  malware / trivy paths, comma separated
                          (malware default: /tmp,/var/tmp,/dev/shm,~; trivy default: /)
      --yara-rules <file> malware module: also run YARA with this rules file
      --eve-log <file>    ids module: Suricata eve.json (default: $EVE_LOG)
      --hours <n>         ids / logs(journald) look-back window (default: $HOURS)
      --webhook <url>     POST a JSON {"text": ...} alert (Slack-compatible); or SOC_WEBHOOK_URL
      --discord <url>     Send the alert to a Discord webhook; or SOC_DISCORD_WEBHOOK_URL
      --telegram          Send the alert to Telegram (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)
      --notify-on <lvl>   warn (default) = alert on exit code >= 1, fail = only on exit code 2
      --list              List modules + installed tool status
      --no-color          Disable colors
  -V, --version           Show version and license
  -h, --help              Show this help

MODULES
EOF
  for m in "${MODULES[@]}"; do
    printf '  %-10s %s%s\n' "$m" "${DESC[$m]}" "${NEEDS_TARGET[$m]:+  [needs --target]}"
  done
  cat <<EOF

EXAMPLES
  $SCRIPT_NAME --list
  $SCRIPT_NAME -m local,audit
  $SCRIPT_NAME -m portscan,ssl -t 192.168.1.10
  $SCRIPT_NAME -m local,audit --json --no-color
  $SCRIPT_NAME -a -t example.com -i eth0 -d 60

  # detection & monitoring
  sudo $SCRIPT_NAME -m baseline                       # 1st run creates the baseline, next runs diff
  sudo $SCRIPT_NAME -m integrity,logs,baseline --json
  sudo $SCRIPT_NAME -m malware --scan-path /var/www,/tmp --yara-rules rules.yar
  sudo $SCRIPT_NAME -m ids --hours 6 --json
  ABUSEIPDB_API_KEY=... $SCRIPT_NAME -m intel
  $SCRIPT_NAME -m nuclei -t https://example.com
  sudo $SCRIPT_NAME -m local,logs,baseline --webhook https://hooks.example/xyz --notify-on fail

OUTPUT
  <output>/<YEAR>-<MM>-<MonthName>/    example: ~/result-soc/2026-12-December/
    <module>_<YYYYMMDD_HHMMSS>.txt     raw tool output
    <module>_<YYYYMMDD_HHMMSS>.html    per-module report
    summary_<YYYYMMDD_HHMMSS>.html     whole-run summary (k6 style)
    summary_<YYYYMMDD_HHMMSS>.txt      whole-run summary (plain text)
    events_<YYYYMMDD_HHMMSS>.ndjson    SIEM events (only with --json)
  <output>/baseline/snapshot.txt       baseline snapshot (baseline module, outside the month folder)
  The base and month folders are created automatically if they do not exist.

EXIT CODES
  0     all modules PASS or SKIP
  1     at least one module WARN
  2     at least one module FAIL (FAIL takes priority over WARN)
  64    usage error (bad option, unknown module, no module selected)
  73    cannot create the output directory
  130   interrupted (Ctrl+C / SIGTERM)

NOTES
  - audit (lynis) and capture (tshark) are most complete when run with sudo.
  - Missing tools are skipped (SKIP) instead of aborting the run.
  - Under sudo, the default base folder is the home of the invoking user
    (SUDO_USER) and the created files are chown'ed to that user.
  - Environment variable SOC_OUTPUT_DIR overrides the base directory.
  - Secrets are read from the environment only: ABUSEIPDB_API_KEY, VT_API_KEY,
    TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, SOC_WEBHOOK_URL, SOC_DISCORD_WEBHOOK_URL.
  - Run the baseline module with the same privileges every time (use sudo),
    otherwise unreadable files make the diff noisy.
EOF
}

install_hint() {
  case "${PKG[$1]:-$1}" in
    http*) printf 'see %s' "${PKG[$1]}";;
    *)     printf 'sudo apt install %s' "${PKG[$1]:-$1}";;
  esac
}

list_modules() {
  printf '%sAvailable modules:%s\n' "$BLD" "$RST"
  for m in "${MODULES[@]}"; do
    local tool st="${GRN}ready${RST}" miss=""
    for tool in ${NEEDS[$m]}; do
      command -v "$tool" >/dev/null 2>&1 || miss+="${miss:+; }$tool ($(install_hint "$tool"))"
    done
    [[ -n "$miss" ]] && st="${RED}missing${RST}: $miss"
    printf '  %-10s %-70s %s\n' "$m" "${DESC[$m]}" "$st"
  done
  printf '\n%sOptional tools used when present:%s rkhunter chkrootkit debsums aide auditd fail2ban yara whois\n' "$DIM" "$RST"
}

# ------------------------------------------------------------- scan modules ---
host_of() { local h="${TARGET#*://}"; h="${h%%/*}"; h="${h%%:*}"; printf '%s' "$h"; }

mod_portscan() { nmap -sV -T4 --top-ports 1000 --reason "$TARGET"; }
mod_vuln()     { nmap -sV --script vuln -T4 "$TARGET"; }
mod_web()      { nikto -h "$TARGET" -maxtime 600s -nointeractive; }
mod_ssl()      { sslscan --no-colour "$TARGET"; }
mod_dns() {
  local h; h="$(host_of)"
  local t
  for t in A AAAA MX NS TXT; do echo "== $t $h =="; dig +short "$t" "$h"; done
  if command -v whois >/dev/null 2>&1; then echo "== WHOIS $h =="; whois "$h" | head -n 60; fi
}
mod_audit()    { lynis audit system --quick --no-colors; }
mod_capture()  { tshark -i "$IFACE" -a duration:"$DURATION" -q -z io,phs -z conv,ip; }
mod_local() {
  local fails=0
  echo "== Time =="; date
  echo "== Listening ports =="; ss -tulpn
  echo "== Established connections =="; ss -tnp state established
  echo "== Last logins =="; last -n 15 2>/dev/null
  echo "== Active users =="; who
  echo "== Failed logins (SSH) =="
  if [[ -r /var/log/auth.log ]]; then
    fails=$(grep -ci "failed password" /var/log/auth.log || true)
    grep -i "failed password" /var/log/auth.log | tail -n 20
  elif command -v journalctl >/dev/null 2>&1; then
    fails=$(journalctl -q --no-pager 2>/dev/null | grep -ci "failed password" || true)
    journalctl -q --no-pager 2>/dev/null | grep -i "failed password" | tail -n 20
  else
    echo "(authentication log not readable)"
  fi
  echo "FAILED_LOGINS=${fails:-0}"
  echo "== Top 10 processes (CPU) =="; ps aux --sort=-%cpu | head -n 11
  echo "== Cron jobs =="; crontab -l 2>/dev/null; ls -la /etc/cron.d 2>/dev/null
  echo "== SUID files (max 50) =="; find / -xdev -perm -4000 -type f 2>/dev/null | head -n 50
}


# ---- v1.2 detection / monitoring modules -------------------------------------
mod_nuclei() { nuclei -u "$TARGET" -severity medium,high,critical -silent -nc 2>&1; }

mod_trivy() {
  local p="${SCAN_PATHS[0]:-/}"
  trivy rootfs --scanners vuln --severity HIGH,CRITICAL --no-progress \
    --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev "$p" 2>&1
}

is_private_ip() {
  [[ "$1" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|::1$|[fF][cCdD][0-9a-fA-F]{2}:|[fF][eE]80:) ]]
}

# authentication log source: /var/log/auth.log (whole file) or journald (last $HOURS h)
auth_lines() {
  if [[ -r /var/log/auth.log ]]; then cat /var/log/auth.log
  elif command -v journalctl >/dev/null 2>&1; then journalctl -q --no-pager --since "${HOURS} hours ago" 2>/dev/null
  fi
}

mod_logs() {
  local lines ipc acc bf pub=0 sudof newu ip
  lines="$(auth_lines)"
  if [[ -z "$lines" ]]; then
    echo "(authentication logs not readable; try sudo)"; echo "FINDING_NO_LOGS=0"; return 0
  fi
  ipc=$(grep -iE 'failed password|invalid user' <<<"$lines" | grep -oE 'from [0-9a-fA-F:.]+' | awk '{print $2}' | sort | uniq -c | sort -rn)
  echo "== Failed logins by source IP (top 10) =="; head -n 10 <<<"$ipc"
  bf=$(awk '$1>=10' <<<"$ipc" | wc -l)
  echo "== Invalid users tried (top 10) =="
  grep -ioE 'invalid user [^ ]+' <<<"$lines" | awk '{print $3}' | sort | uniq -c | sort -rn | head -n 10
  echo "== Accepted logins (last 20) =="
  acc=$(grep -E 'Accepted (password|publickey|keyboard-interactive)' <<<"$lines")
  tail -n 20 <<<"$acc"
  while read -r ip; do
    [[ -n "$ip" ]] && ! is_private_ip "$ip" && pub=$((pub + 1))
  done < <(grep -oE 'from [0-9a-fA-F:.]+' <<<"$acc" | awk '{print $2}' | sort -u)
  echo "== sudo activity (last 20) =="; grep -E 'sudo: .*COMMAND=' <<<"$lines" | tail -n 20
  sudof=$(grep -cE 'sudo: .*(authentication failure|incorrect password|NOT in sudoers)' <<<"$lines" || true)
  echo "== New accounts =="
  grep -E 'new user|useradd\[|adduser\[' <<<"$lines" | tail -n 20
  newu=$(grep -cE 'new user|useradd\[' <<<"$lines" || true)
  if command -v fail2ban-client >/dev/null 2>&1; then echo "== fail2ban =="; fail2ban-client status 2>&1; fi
  echo "FINDING_BRUTEFORCE_IPS=${bf:-0}"
  echo "FINDING_PUBLIC_LOGINS=$pub"
  echo "FINDING_SUDO_FAILURES=$(( ${sudof:-0} >= 3 ? ${sudof:-0} : 0 ))"
  echo "FINDING_NEW_ACCOUNTS=${newu:-0}"
}

mod_integrity() {
  local out n pf=0 f u
  echo "== rkhunter =="
  if command -v rkhunter >/dev/null 2>&1; then
    out=$(rkhunter --check --sk --nocolors --rwo 2>&1); echo "$out"
    n=$(grep -c 'Warning' <<<"$out" || true); echo "FINDING_RKHUNTER=${n:-0}"
  else echo "(rkhunter not installed: sudo apt install rkhunter)"; fi
  echo "== chkrootkit =="
  if command -v chkrootkit >/dev/null 2>&1; then
    out=$(chkrootkit -q 2>&1); echo "$out"
    n=$(grep -ci 'INFECTED' <<<"$out" || true); echo "FINDING_CHKROOTKIT=${n:-0}"
  else echo "(chkrootkit not installed: sudo apt install chkrootkit)"; fi
  echo "== debsums (changed package files) =="
  if command -v debsums >/dev/null 2>&1; then
    out=$(debsums -s 2>&1); echo "$out"
    n=$(grep -cE 'changed file|FAILED' <<<"$out" || true); echo "FINDING_DEBSUMS=${n:-0}"
  else echo "(debsums not installed: sudo apt install debsums)"; fi
  echo "== AIDE file integrity =="
  if command -v aide >/dev/null 2>&1; then
    out=$(aide --check 2>&1); echo "$out"
    n=$(grep -E '^(Added|Removed|Changed) entries:' <<<"$out" | awk '{s+=$NF} END{print s+0}')
    echo "FINDING_AIDE=${n:-0}"
  else echo "(aide not installed: sudo apt install aide && sudo aideinit)"; fi
  echo "== auditd =="
  if command -v auditctl >/dev/null 2>&1; then
    auditctl -s 2>&1 | head -n 6; aureport --summary 2>&1 | head -n 30
  else echo "(auditd not installed: sudo apt install auditd)"; fi
  echo "== Persistence checks (heuristic) =="
  if [[ -s /etc/ld.so.preload ]]; then echo "! /etc/ld.so.preload is non-empty:"; cat /etc/ld.so.preload; pf=$((pf + 1))
  else echo "ok: /etc/ld.so.preload empty or absent"; fi
  echo "-- authorized_keys files --"
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [[ -f "$f" ]] && echo "$f: $(grep -cvE '^[[:space:]]*(#|$)' "$f") key(s), modified $(stat -c %y "$f" | cut -d. -f1)"
  done
  echo "-- unit files in /etc/systemd/system modified in the last 7 days --"
  u=$(find /etc/systemd/system -type f -mtime -7 2>/dev/null)
  if [[ -n "$u" ]]; then echo "$u"; pf=$((pf + $(wc -l <<<"$u"))); else echo "(none)"; fi
  echo "-- cron files modified in the last 7 days --"
  u=$(find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron -type f -mtime -7 2>/dev/null)
  if [[ -n "$u" ]]; then echo "$u"; pf=$((pf + $(wc -l <<<"$u"))); else echo "(none)"; fi
  echo "FINDING_PERSISTENCE=$pf"
}

mod_malware() {
  local paths=(${SCAN_PATHS[@]+"${SCAN_PATHS[@]}"}) p ok=() out rc n yn=0
  (( ${#paths[@]} )) || paths=(/tmp /var/tmp /dev/shm "$REAL_HOME")
  for p in "${paths[@]}"; do [[ -e "$p" ]] && ok+=("$p"); done
  (( ${#ok[@]} )) || { echo "none of the scan paths exist: ${paths[*]}"; return 1; }
  echo "== ClamAV scan: ${ok[*]} =="
  out=$(clamscan -r --infected --no-summary "${ok[@]}" 2>&1); rc=$?
  echo "$out"
  n=$(grep -c ' FOUND$' <<<"$out" || true)
  echo "FINDING_CLAMAV=${n:-0}"
  if [[ -n "$YARA_RULES" ]]; then
    echo "== YARA ($YARA_RULES) =="
    if command -v yara >/dev/null 2>&1; then
      for p in "${ok[@]}"; do out=$(yara -r "$YARA_RULES" "$p" 2>&1); echo "$out"; [[ -n "$out" ]] && yn=$((yn + $(wc -l <<<"$out"))); done
      echo "FINDING_YARA=$yn"
    else echo "(yara not installed: sudo apt install yara)"; fi
  fi
  (( rc > 1 )) && return "$rc"   # clamscan: 0 clean, 1 infected found, >1 error
  return 0
}

mod_ids() {
  local cut alerts total high
  cut=$(date -d "${HOURS} hours ago" +%Y-%m-%dT%H:%M:%S)
  echo "== Suricata alerts since $cut (source: $EVE_LOG) =="
  alerts=$(jq -cR --arg c "$cut" 'fromjson? | select(.event_type=="alert" and ((.timestamp // "")[0:19] > $c))' "$EVE_LOG" 2>/dev/null)
  if [[ -z "$alerts" ]]; then echo "(no alerts in window)"; echo "IDS_TOTAL=0"; echo "FINDING_IDS_ALERTS=0"; return 0; fi
  total=$(wc -l <<<"$alerts")
  echo "== Alerts by severity (1=high) =="; jq -r '.alert.severity' <<<"$alerts" | sort | uniq -c | sort -k2n
  echo "== Top signatures =="; jq -r '.alert.signature' <<<"$alerts" | sort | uniq -c | sort -rn | head -n 10
  echo "== Top source IPs =="; jq -r '.src_ip' <<<"$alerts" | sort | uniq -c | sort -rn | head -n 10
  high=$(jq -r 'select(.alert.severity <= 2) | 1' <<<"$alerts" | wc -l)
  echo "== Latest alerts (max 50) =="
  jq -r '[.timestamp,(.alert.severity|tostring),.src_ip,.dest_ip,.alert.signature]|@tsv' <<<"$alerts" | tail -n 50 | sed 's/^/ALERT\t/'
  echo "IDS_TOTAL=$total"
  echo "FINDING_IDS_ALERTS=$high"
}

# one API call through `curl -K -` so API keys never show up in the process list
api_get() { # url header...
  local url="$1" h; shift
  { printf 'url = "%s"\n' "$url"; for h in "$@"; do printf 'header = "%s"\n' "$h"; done; } | curl -sS -m 10 -K - 2>/dev/null
}

mod_intel() {
  local ip line sc mal flag checked=0 vtn=0 ha=0 hv=0 fl=0
  echo "== Public peers of established connections (max 20) =="
  while read -r ip; do
    [[ -n "$ip" && "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || continue
    is_private_ip "$ip" && continue
    (( checked >= 20 )) && break
    checked=$((checked + 1)); line="$ip"; flag=0
    if [[ -n "${ABUSEIPDB_API_KEY:-}" ]]; then
      sc=$(api_get "https://api.abuseipdb.com/api/v2/check?ipAddress=${ip}&maxAgeInDays=90" "Key: $ABUSEIPDB_API_KEY" "Accept: application/json" | jq -r '.data.abuseConfidenceScore // empty' 2>/dev/null)
      if [[ "$sc" =~ ^[0-9]+$ ]]; then line+="  abuseipdb=$sc"; (( sc >= 50 )) && { ha=$((ha + 1)); flag=1; }; else line+="  abuseipdb=error"; fi
    fi
    if [[ -n "${VT_API_KEY:-}" ]] && (( vtn < 4 )); then   # free VirusTotal tier: 4 requests/min
      vtn=$((vtn + 1))
      mal=$(api_get "https://www.virustotal.com/api/v3/ip_addresses/${ip}" "x-apikey: $VT_API_KEY" | jq -r '.data.attributes.last_analysis_stats.malicious // empty' 2>/dev/null)
      if [[ "$mal" =~ ^[0-9]+$ ]]; then line+="  vt_malicious=$mal"; (( mal >= 1 )) && { hv=$((hv + 1)); flag=1; }; else line+="  vt=error"; fi
    fi
    (( flag )) && { fl=$((fl + 1)); line+="  <== flagged"; }
    echo "$line"
  done < <(ss -tnH state established 2>/dev/null | awk '{print $4}' | sed -E 's/^\[?([^]]+)\]?:[0-9]+$/\1/' | sort -u)
  (( checked == 0 )) && echo "(no public established connections)"
  echo "CHECKED_IPS=$checked"
  echo "ABUSEIPDB_HITS=$ha"
  echo "VIRUSTOTAL_HITS=$hv"
  echo "FINDING_FLAGGED_PEERS=$fl"
}

snapshot() {
  {
    ss -H -tuln 2>/dev/null | awk '{print "port " $1 " " $5}'
    awk -F: '{print "user " $1 ":" $3 ":" $7}' /etc/passwd 2>/dev/null
    find / -xdev -perm -4000 -type f 2>/dev/null | sed 's/^/suid /'
    local f l
    for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
      [[ -f "$f" ]] && echo "cron $f $(sha256sum <"$f" | cut -d' ' -f1)"
    done
    for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
      [[ -f "$f" ]] && grep -vE '^[[:space:]]*(#|$)' "$f" | while IFS= read -r l; do
        echo "authkey $f $(printf '%s' "$l" | sha256sum | cut -d' ' -f1)"
      done
    done
    [[ -f /etc/ld.so.preload ]] && echo "ldpreload $(sha256sum </etc/ld.so.preload | cut -d' ' -f1)"
    systemctl list-unit-files --state=enabled --no-legend 2>/dev/null | awk '{print "unit " $1}'
  } | LC_ALL=C sort -u
}

mod_baseline() {
  local base="$BASELINE_DIR/snapshot.txt" cur d a r count
  mkdir -p "$BASELINE_DIR" || return 1
  cur="$(mktemp)" || return 1
  snapshot >"$cur"; count=$(wc -l <"$cur")
  if [[ ! -f "$base" ]]; then
    cp "$cur" "$base"; rm -f "$cur"
    echo "== Baseline created =="; echo "File : $base"
    echo "BASELINE_STATE=created"; echo "BASELINE_ITEMS=$count"; echo "FINDING_BASELINE_CHANGES=0"
    return 0
  fi
  echo "== Changes since baseline ($(date -r "$base" '+%Y-%m-%d %H:%M')) =="
  d=$(diff "$base" "$cur")
  a=$(grep -c '^>' <<<"$d" || true); r=$(grep -c '^<' <<<"$d" || true)
  grep '^>' <<<"$d" | sed 's/^> /+ /'
  grep '^<' <<<"$d" | sed 's/^< /- /'
  [[ -z "$d" ]] && echo "(no changes)"
  echo "BASELINE_STATE=compared"; echo "BASELINE_ITEMS=$count"
  echo "BASELINE_ADDED=${a:-0}"; echo "BASELINE_REMOVED=${r:-0}"
  echo "FINDING_BASELINE_CHANGES=$(( ${a:-0} + ${r:-0} ))"
  if (( UPDATE_BASELINE )); then cp "$cur" "$base"; echo "Baseline updated to the current state."; fi
  rm -f "$cur"
}

# ----------------------------------------------------------------- analysis ---
# fills METRIC and FINDINGS from the output file
analyze() {
  local name="$1" f="$2" n
  FINDINGS=0; METRIC="completed"
  case "$name" in
    portscan)
      n=$(grep -cE '^[0-9]+/(tcp|udp)[[:space:]]+open' "$f" || true)
      METRIC="${n:-0} open ports" ;;
    vuln)
      n=$(grep -c 'VULNERABLE' "$f" || true); FINDINGS=${n:-0}
      METRIC="$FINDINGS VULNERABLE indications" ;;
    web)
      n=$(grep -cE '^\+ .*(OSVDB|CVE-|[Hh]eader|outdated|vulnerab|X-Frame|clickjacking)' "$f" || true)
      FINDINGS=${n:-0}; METRIC="$FINDINGS potential findings" ;;
    ssl)
      n=$(grep -ciE 'SSLv[23] +enabled|TLSv1\.[01] +enabled|self.signed|expired' "$f" || true)
      FINDINGS=${n:-0}; METRIC="$FINDINGS weak configurations" ;;
    dns)
      n=$(grep -cvE '^(==|$)' "$f" || true); METRIC="${n:-0} result lines" ;;
    audit)
      local w hi
      w=$(grep -oE 'Warnings \([0-9]+\)' "$f" | grep -oE '[0-9]+' | head -n1)
      hi=$(grep -oE 'Hardening index *: *\[?[0-9]+' "$f" | grep -oE '[0-9]+$' | head -n1)
      FINDINGS=${w:-0}; METRIC="${FINDINGS} warnings, hardening index ${hi:--}" ;;
    local)
      local fl ls
      fl=$(grep -oE 'FAILED_LOGINS=[0-9]+' "$f" | grep -oE '[0-9]+' | head -n1)
      ls=$(grep -c 'LISTEN' "$f" || true)
      fl=${fl:-0}; (( fl >= 10 )) && FINDINGS=1
      METRIC="$fl failed logins, ${ls:-0} listening ports" ;;
    capture)
      METRIC="capture ${DURATION}s on ${IFACE}" ;;
    nuclei)
      n=$(grep -cE '\[(medium|high|critical)\]' "$f" || true)
      FINDINGS=${n:-0}; METRIC="$FINDINGS nuclei findings (medium+)" ;;
    trivy)
      n=$(grep -oE 'Total: [0-9]+' "$f" | awk '{s+=$2} END{print s+0}')
      FINDINGS=${n:-0}; METRIC="$FINDINGS HIGH/CRITICAL package CVEs" ;;
    integrity)
      FINDINGS=$(sum_findings "$f")
      METRIC="$FINDINGS indicators (rkh $(kv "$f" FINDING_RKHUNTER), chkrk $(kv "$f" FINDING_CHKROOTKIT), debsums $(kv "$f" FINDING_DEBSUMS), aide $(kv "$f" FINDING_AIDE), persistence $(kv "$f" FINDING_PERSISTENCE))" ;;
    logs)
      FINDINGS=$(sum_findings "$f")
      if grep -q 'logs not readable' "$f"; then METRIC="auth logs not readable (try sudo)"; else
      METRIC="$(kv "$f" FINDING_BRUTEFORCE_IPS) brute-force IPs, $(kv "$f" FINDING_PUBLIC_LOGINS) public-IP logins, $(kv "$f" FINDING_SUDO_FAILURES) sudo failures, $(kv "$f" FINDING_NEW_ACCOUNTS) new accounts"; fi ;;
    malware)
      FINDINGS=$(sum_findings "$f")
      METRIC="$(kv "$f" FINDING_CLAMAV) ClamAV detections, $(kv "$f" FINDING_YARA) YARA matches" ;;
    ids)
      FINDINGS=$(sum_findings "$f")
      METRIC="$(kv "$f" IDS_TOTAL) alerts in ${HOURS}h, $FINDINGS high/medium severity" ;;
    intel)
      FINDINGS=$(sum_findings "$f")
      METRIC="$(kv "$f" CHECKED_IPS) peers checked, $FINDINGS flagged" ;;
    baseline)
      FINDINGS=$(sum_findings "$f")
      if grep -q '^BASELINE_STATE=created' "$f"; then METRIC="baseline created ($(kv "$f" BASELINE_ITEMS) items)"
      else METRIC="+$(kv "$f" BASELINE_ADDED) / -$(kv "$f" BASELINE_REMOVED) changes vs baseline"; fi ;;
  esac
}

# helpers for modules that print KEY=value markers
kv() { grep -oE "^$2=[0-9]+" "$1" | head -n1 | cut -d= -f2 | grep . || echo 0; }
sum_findings() { awk -F= '/^FINDING_[A-Z0-9_]+=[0-9]+$/ {s+=$2} END{print s+0}' "$1"; }

# ids_alert events for SIEM (parsed from the ALERT<TAB>... lines of the ids module)
emit_ids_events() { # txt
  (( JSON_OUT )) || return 0
  local ts sev src dst sig tag
  while IFS=$'\t' read -r tag ts sev src dst sig; do
    [[ "$tag" == ALERT ]] || continue
    printf '{"timestamp":"%s","event":"ids_alert","run_id":"%s","version":"%s","host":"%s","alert_time":"%s","severity":%s,"src_ip":"%s","dest_ip":"%s","signature":"%s"}\n' \
      "$(date -Iseconds)" "$TS" "$VERSION" "$(json_esc "$(hostname)")" "$(json_esc "$ts")" "${sev:-0}" \
      "$(json_esc "$src")" "$(json_esc "$dst")" "$(json_esc "$sig")" >>"$JSON_FILE"
  done <"$1"
}

# prints a skip reason when a module's prerequisites (besides tools) are missing
precheck() {
  case "$1" in
    ids)   [[ -r "$EVE_LOG" ]] || echo "eve.json not readable: $EVE_LOG (use --eve-log or sudo)";;
    logs)  [[ -r /var/log/auth.log ]] || command -v journalctl >/dev/null 2>&1 || echo "no auth log: /var/log/auth.log not readable and journalctl missing";;
    intel) [[ -n "${ABUSEIPDB_API_KEY:-}${VT_API_KEY:-}" ]] || echo "set ABUSEIPDB_API_KEY and/or VT_API_KEY";;
  esac
}

# ------------------------------------------------------------------- tally ---
tally() {
  local i
  PASS_N=0; WARN_N=0; FAIL_N=0; SKIP_N=0
  for i in "${!R_NAME[@]}"; do
    case "${R_STATUS[$i]}" in
      PASS) PASS_N=$((PASS_N + 1));; WARN) WARN_N=$((WARN_N + 1));;
      FAIL) FAIL_N=$((FAIL_N + 1));; *) SKIP_N=$((SKIP_N + 1));;
    esac
  done
  RAN_N=$((PASS_N + WARN_N + FAIL_N))
  PASS_PCT=0
  (( RAN_N > 0 )) && PASS_PCT=$(( PASS_N * 100 / RAN_N ))   # WARN and FAIL are never "passed"
  if   (( FAIL_N > 0 )); then EXIT_CODE=$EX_FAIL
  elif (( WARN_N > 0 )); then EXIT_CODE=$EX_WARN
  else EXIT_CODE=$EX_OK; fi
}

# --------------------------------------------------------------------- JSON ---
json_esc() {
  local s="$1"
  s=$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\n'/\\n}; s=${s//$'\r'/\\r}; s=${s//$'\t'/\\t}
  printf '%s' "$s"
}
json_str_or_null() { if [[ -z "$1" ]]; then printf 'null'; else printf '"%s"' "$(json_esc "$1")"; fi; }

# module result event: name status dur metric note rc findings report
emit_module_event() {
  (( JSON_OUT )) || return 0
  printf '{"timestamp":"%s","event":"module_result","run_id":"%s","version":"%s","host":"%s","module":"%s","target":%s,"status":"%s","exit_code":%s,"duration_s":%s,"findings":%s,"summary":"%s","note":%s,"report":%s}\n' \
    "$(date -Iseconds)" "$TS" "$VERSION" "$(json_esc "$(hostname)")" "$1" \
    "$(json_str_or_null "$TARGET")" "$2" "${6:-null}" "$3" "$7" "$(json_esc "$4")" \
    "$(json_str_or_null "$5")" "$(json_str_or_null "${8:-}")" >>"$JSON_FILE"
}

emit_run_event() {
  (( JSON_OUT )) || return 0
  printf '{"timestamp":"%s","event":"run_summary","run_id":"%s","version":"%s","host":"%s","target":%s,"modules":%s,"pass":%s,"warn":%s,"fail":%s,"skip":%s,"duration_s":%s,"interrupted":%s,"exit_code":%s}\n' \
    "$(date -Iseconds)" "$TS" "$VERSION" "$(json_esc "$(hostname)")" "$(json_str_or_null "$TARGET")" \
    "${#R_NAME[@]}" "$PASS_N" "$WARN_N" "$FAIL_N" "$SKIP_N" "$TOTAL_DUR" \
    "$( ((INTERRUPTED)) && echo true || echo false )" "$1" >>"$JSON_FILE"
}

# --------------------------------------------------------------------- HTML ---
esc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }
clean_file() { tr -d '\r' <"$1" | sed -e 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | esc; }

css() {
  cat <<'EOF'
:root{--bg:#0f1117;--panel:#181b24;--line:#2a2f3d;--fg:#e6e8ee;--mut:#8b93a7;--ok:#3ecf8e;--warn:#f5b74a;--bad:#ef5b5b;--skip:#6b7280;--acc:#7d6bff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
h1{margin:0 0 4px;font-size:24px}h2{margin:32px 0 12px;font-size:16px;color:var(--mut);text-transform:uppercase;letter-spacing:.08em}
.sub{color:var(--mut);margin-bottom:22px}.sub b{color:var(--fg);font-weight:600}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card h3{margin:0;font-size:12px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.06em}
.card b{font-size:28px;display:block;margin-top:4px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.skip{color:var(--skip)}
.checks{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 16px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}
.checks div{padding:5px 0;border-bottom:1px solid var(--line)}.checks div:last-child{border:0}
.checks span.m{color:var(--mut)}
.progress{display:flex;height:10px;background:var(--line);border-radius:6px;overflow:hidden;margin:10px 0}
.progress i{display:block;height:100%}.progress i.p{background:var(--ok)}.progress i.w{background:var(--warn)}.progress i.f{background:var(--bad)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:10px 14px;text-align:left;border-bottom:1px solid var(--line)}th{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
tr:last-child td{border:0}a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;font-weight:700}
.badge.PASS{background:#3ecf8e22;color:var(--ok)}.badge.WARN{background:#f5b74a22;color:var(--warn)}
.badge.FAIL{background:#ef5b5b22;color:var(--bad)}.badge.SKIP{background:#6b728022;color:var(--skip)}
.bar{background:var(--line);border-radius:4px;height:8px;min-width:120px}.bar i{display:block;height:100%;background:var(--acc);border-radius:4px}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:10px 0;padding:0 16px}
summary{cursor:pointer;padding:12px 0;font-weight:600}
pre{margin:0 0 14px;padding:14px;background:#0b0d12;border:1px solid var(--line);border-radius:8px;overflow:auto;max-height:560px;font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;word-break:break-word}
footer{margin-top:40px;color:var(--mut);font-size:12px}
@media (prefers-color-scheme:light){:root{--bg:#f6f7fb;--panel:#fff;--line:#dfe3ee;--fg:#1b1f2a;--mut:#667085}pre{background:#f1f3f9}}
EOF
}

html_head() {
  printf '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
  printf '<meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><style>' "$(esc <<<"$1")"
  css
  printf '</style></head><body><div class="wrap">\n'
}
html_foot() { printf '<footer>Generated by %s v%s &middot; GPL-3.0-or-later</footer></div></body></html>\n' "$SCRIPT_TITLE" "$VERSION"; }

status_class() { case "$1" in PASS) echo ok;; WARN) echo warn;; FAIL) echo bad;; *) echo skip;; esac; }
status_icon()  { case "$1" in PASS) echo "✓";; WARN) echo "⚠";; FAIL) echo "✗";; *) echo "○";; esac; }

write_module_html() { # name status dur txt html note
  local name="$1" st="$2" dur="$3" txt="$4" html="$5" note="$6"
  {
    html_head "$name - $TS"
    printf '<h1>%s <span class="badge %s">%s</span></h1>\n' "$name" "$st" "$st"
    printf '<div class="sub">%s</div>\n' "$(esc <<<"${DESC[$name]}")"
    printf '<div class="cards">'
    printf '<div class="card"><h3>Duration</h3><b>%s</b></div>' "$(fmt_dur "$dur")"
    printf '<div class="card"><h3>Findings</h3><b class="%s">%s</b></div>' "$(status_class "$st")" "$FINDINGS"
    printf '<div class="card"><h3>Target</h3><b style="font-size:16px">%s</b></div>' "$(esc <<<"${TARGET:-local}")"
    printf '</div>\n'
    printf '<h2>Summary</h2><div class="checks"><div><span class="%s">%s</span> %s <span class="m">— %s</span></div></div>\n' \
      "$(status_class "$st")" "$(status_icon "$st")" "$name" "$(esc <<<"$METRIC${note:+ ($note)}")"
    printf '<h2>Output</h2><pre>'
    clean_file "$txt"
    printf '</pre>\n'
    html_foot
  } >"$html"
}

write_summary_html() {
  local file="$OUTDIR/summary_${TS}.html"
  local total=${#R_NAME[@]} maxd=1 i pp=0 pw=0 pf=0
  for i in "${!R_NAME[@]}"; do (( R_DUR[i] > maxd )) && maxd=${R_DUR[$i]}; done
  if (( RAN_N > 0 )); then pp=$((PASS_N * 100 / RAN_N)); pw=$((WARN_N * 100 / RAN_N)); pf=$((FAIL_N * 100 / RAN_N)); fi
  {
    html_head "Premanterminal SOC Summary $TS"
    printf '<h1>Premanterminal SOC &mdash; Scan Summary</h1>\n'
    printf '<div class="sub">Target: <b>%s</b> &nbsp;·&nbsp; Host: <b>%s</b> &nbsp;·&nbsp; User: <b>%s</b> &nbsp;·&nbsp; Time: <b>%s</b></div>\n' \
      "$(esc <<<"${TARGET:--}")" "$(esc <<<"$(hostname)")" "$(esc <<<"$(whoami)")" "$(date '+%Y-%m-%d %H:%M:%S')"
    printf '<div class="cards">'
    printf '<div class="card"><h3>Modules</h3><b>%s</b></div>' "$total"
    printf '<div class="card"><h3>Pass</h3><b class="ok">%s</b></div>' "$PASS_N"
    printf '<div class="card"><h3>Warn</h3><b class="warn">%s</b></div>' "$WARN_N"
    printf '<div class="card"><h3>Fail</h3><b class="bad">%s</b></div>' "$FAIL_N"
    printf '<div class="card"><h3>Skip</h3><b class="skip">%s</b></div>' "$SKIP_N"
    printf '<div class="card"><h3>Total duration</h3><b>%s</b></div>' "$(fmt_dur "$TOTAL_DUR")"
    local ec_st=PASS; (( EXIT_CODE == EX_WARN )) && ec_st=WARN; (( EXIT_CODE >= EX_FAIL )) && ec_st=FAIL
    printf '<div class="card"><h3>Exit code</h3><b class="%s">%s</b></div>' "$(status_class "$ec_st")" "$EXIT_CODE"
    printf '</div>\n'
    printf '<h2>Checks</h2><div class="progress"><i class="p" style="width:%s%%"></i><i class="w" style="width:%s%%"></i><i class="f" style="width:%s%%"></i></div>\n' "$pp" "$pw" "$pf"
    printf '<div class="checks">'
    for i in "${!R_NAME[@]}"; do
      printf '<div><span class="%s">%s</span> %s <span class="m">%s — %s</span></div>' \
        "$(status_class "${R_STATUS[$i]}")" "$(status_icon "${R_STATUS[$i]}")" "${R_NAME[$i]}" \
        "$(fmt_dur "${R_DUR[$i]}")" "$(esc <<<"${R_METRIC[$i]}${R_NOTE[$i]:+ (${R_NOTE[$i]})}")"
    done
    printf '<div><span class="m">checks passed: %s%% (%s of %s executed modules) &middot; %s warn &middot; %s fail &middot; %s skipped</span></div></div>\n' \
      "$PASS_PCT" "$PASS_N" "$RAN_N" "$WARN_N" "$FAIL_N" "$SKIP_N"
    printf '<h2>Module details</h2><table><tr><th>Module</th><th>Status</th><th>Duration</th><th></th><th>Result</th><th>Report</th></tr>\n'
    for i in "${!R_NAME[@]}"; do
      local n="${R_NAME[$i]}" w=$(( R_DUR[i] * 100 / maxd ))
      printf '<tr><td><b>%s</b></td><td><span class="badge %s">%s</span></td><td>%s</td><td><div class="bar"><i style="width:%s%%"></i></div></td><td>%s</td>' \
        "$n" "${R_STATUS[$i]}" "${R_STATUS[$i]}" "$(fmt_dur "${R_DUR[$i]}")" "$w" "$(esc <<<"${R_METRIC[$i]}")"
      if [[ "${R_STATUS[$i]}" == "SKIP" ]]; then printf '<td>-</td></tr>\n'
      else printf '<td><a href="%s_%s.html">html</a> · <a href="%s_%s.txt">txt</a></td></tr>\n' "$n" "$TS" "$n" "$TS"; fi
    done
    printf '</table>\n<h2>Full output</h2>\n'
    for i in "${!R_NAME[@]}"; do
      local n="${R_NAME[$i]}"
      [[ "${R_STATUS[$i]}" == "SKIP" ]] && continue
      printf '<details><summary><span class="%s">%s</span> %s</summary><pre>' "$(status_class "${R_STATUS[$i]}")" "$(status_icon "${R_STATUS[$i]}")" "$n"
      clean_file "$OUTDIR/${n}_${TS}.txt"
      printf '</pre></details>\n'
    done
    html_foot
  } >"$file"
  SUMMARY_FILE="$file"
}

write_summary_txt() {
  local file="$OUTDIR/summary_${TS}.txt" i
  {
    printf 'Premanterminal SOC - Scan Summary (v%s)\n' "$VERSION"
    printf 'Target : %s\nHost   : %s\nUser   : %s\nTime   : %s\n\n' "${TARGET:--}" "$(hostname)" "$(whoami)" "$(date '+%Y-%m-%d %H:%M:%S')"
    for i in "${!R_NAME[@]}"; do
      printf '  [%-4s] %-10s %s  %s%s\n' "${R_STATUS[$i]}" "${R_NAME[$i]}" "$(fmt_dur "${R_DUR[$i]}")" "${R_METRIC[$i]}" "${R_NOTE[$i]:+ (${R_NOTE[$i]})}"
    done
    printf '\nModules        : %s\n' "${#R_NAME[@]}"
    printf 'PASS           : %s\nWARN           : %s\nFAIL           : %s\nSKIP           : %s\n' "$PASS_N" "$WARN_N" "$FAIL_N" "$SKIP_N"
    printf 'Checks passed  : %s%% (%s of %s executed modules; WARN and FAIL not counted)\n' "$PASS_PCT" "$PASS_N" "$RAN_N"
    printf 'Total duration : %s\n' "$(fmt_dur "$TOTAL_DUR")"
    printf 'Exit code      : %s\n' "$EXIT_CODE"
  } >"$file"
  SUMMARY_TXT="$file"
}

# ------------------------------------------------------------------- runner ---
spinner() { # pid file start
  local pid="$1" file="$2" start="$3"
  local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏') i=0 cols el last beat=0
  while kill -0 "$pid" 2>/dev/null; do
    el=$((SECONDS - start))
    if [[ -t 1 ]]; then
      cols=$(tput cols 2>/dev/null || echo 100)
      last=$(tail -n 1 "$file" 2>/dev/null | tr -d '\r' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | cut -c1-$((cols > 50 ? cols - 40 : 20)))
      printf '\r\033[K  %s%s%s %srunning%s %s%s%s %s│ %s%s' \
        "$MAG" "${frames[i % 10]}" "$RST" "$DIM" "$RST" "$YEL" "$(fmt_dur "$el")" "$RST" "$DIM" "${last:-waiting for output...}" "$RST"
      i=$((i + 1))
    elif (( el - beat >= 15 )); then
      printf '  ... still running (%s)\n' "$(fmt_dur "$el")"; beat=$el
    fi
    sleep 0.2
  done
  [[ -t 1 ]] && printf '\r\033[K'
}

# record name status dur metric note [rc] [findings] [report]
record() {
  R_NAME+=("$1"); R_STATUS+=("$2"); R_DUR+=("$3"); R_METRIC+=("$4"); R_NOTE+=("${5:-}")
  emit_module_event "$1" "$2" "$3" "$4" "${5:-}" "${6:-null}" "${7:-0}" "${8:-}"
}

run_module() { # name idx total
  local name="$1" idx="$2" total="$3"
  local txt="$OUTDIR/${name}_${TS}.txt" html="$OUTDIR/${name}_${TS}.html"
  printf '\n%s[%d/%d]%s %s%s%s %s— %s%s\n' "$BLU" "$idx" "$total" "$RST" "$BLD$WHT" "$name" "$RST" "$DIM" "${DESC[$name]}" "$RST"

  if [[ -n "${NEEDS_TARGET[$name]:-}" && -z "$TARGET" ]]; then
    printf '  %s○ SKIP%s  needs --target\n' "$DIM" "$RST"
    record "$name" SKIP 0 "skipped" "needs --target"; return
  fi
  local tool pre
  for tool in ${NEEDS[$name]}; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      printf '  %s○ SKIP%s  tool %s not installed (%s)\n' "$DIM" "$RST" "$tool" "$(install_hint "$tool")"
      record "$name" SKIP 0 "skipped" "$tool not installed"; return
    fi
  done
  pre="$(precheck "$name")"
  if [[ -n "$pre" ]]; then
    printf '  %s○ SKIP%s  %s\n' "$DIM" "$RST" "$pre"
    record "$name" SKIP 0 "skipped" "$pre"; return
  fi
  if [[ "$name" =~ ^(audit|capture|integrity|logs|malware|baseline|ids|trivy)$ && $EUID -ne 0 ]]; then
    warn "  $name is more complete when run with sudo"
  fi

  local start=$SECONDS rc
  "mod_$name" >"$txt" 2>&1 &
  CHILD=$!
  spinner "$CHILD" "$txt" "$start"
  wait "$CHILD"; rc=$?
  CHILD=""
  local dur=$((SECONDS - start)) st note=""
  analyze "$name" "$txt"
  [[ "$name" == baseline && -n "$OWNER" ]] && chown -R "$OWNER:" "$BASELINE_DIR" 2>/dev/null
  if (( rc != 0 )); then st=FAIL; note="exit code $rc"
  elif (( FINDINGS > 0 )); then st=WARN
  else st=PASS; fi
  write_module_html "$name" "$st" "$dur" "$txt" "$html" "$note"
  record "$name" "$st" "$dur" "$METRIC" "$note" "$rc" "$FINDINGS" "$txt"
  [[ "$name" == ids ]] && emit_ids_events "$txt"

  local col="$GRN" ic="✔"
  [[ $st == WARN ]] && { col="$YEL"; ic="⚠"; }
  [[ $st == FAIL ]] && { col="$RED"; ic="✖"; }
  printf '  %s%s %s%s  %s  %s%s%s\n' "$col" "$ic" "$st" "$RST" "$(fmt_dur "$dur")" "$DIM" "$METRIC${note:+ ($note)}" "$RST"
  printf '  %s↳ %s%s\n' "$DIM" "$txt" "$RST"
}

print_summary() {
  local i c ic
  printf '\n%s══════════════════ SUMMARY ══════════════════%s\n' "$CYN" "$RST"
  for i in "${!R_NAME[@]}"; do
    case "${R_STATUS[$i]}" in
      PASS) c=$GRN; ic="✓";; WARN) c=$YEL; ic="⚠";; FAIL) c=$RED; ic="✗";; *) c=$DIM; ic="○";;
    esac
    printf '  %s%s%s %-10s %s  %s%s%s\n' "$c" "$ic" "$RST" "${R_NAME[$i]}" "$(fmt_dur "${R_DUR[$i]}")" "$DIM" "${R_METRIC[$i]}${R_NOTE[$i]:+ (${R_NOTE[$i]})}" "$RST"
  done
  printf '\n  modules.....: %s   %s✓ pass %s%s  %s⚠ warn %s%s  %s✗ fail %s%s  %s○ skip %s%s\n' "${#R_NAME[@]}" \
    "$GRN" "$PASS_N" "$RST" "$YEL" "$WARN_N" "$RST" "$RED" "$FAIL_N" "$RST" "$DIM" "$SKIP_N" "$RST"
  printf '  checks passed: %s%% (%s of %s executed; WARN/FAIL not counted)\n' "$PASS_PCT" "$PASS_N" "$RAN_N"
  printf '  total duration: %s\n' "$(fmt_dur "$TOTAL_DUR")"
  printf '  exit code....: %s\n' "$EXIT_CODE"
  printf '  %sHTML report:%s %s\n' "$BLD" "$RST" "$SUMMARY_FILE"
  printf '  %sText report:%s %s\n' "$BLD" "$RST" "$SUMMARY_TXT"
  (( JSON_OUT )) && printf '  %sNDJSON     :%s %s\n' "$BLD" "$RST" "$JSON_FILE"
  printf '  %sOpen with  :%s xdg-open "%s"\n\n' "$BLD" "$RST" "$SUMMARY_FILE"
}

# send_http_json / telegram go through `curl -K -` so URLs and tokens stay out of the process list
notify() {
  [[ -n "$WEBHOOK_URL" || -n "$DISCORD_URL" || $TELEGRAM -eq 1 ]] || return 0
  (( INTERRUPTED )) && return 0
  local need=$EX_WARN; [[ "$NOTIFY_ON" == fail ]] && need=$EX_FAIL
  (( EXIT_CODE >= need )) || return 0
  command -v curl >/dev/null 2>&1 || { warn "curl not installed; alert not sent"; return 0; }
  local msg i tmp code label=WARN
  (( EXIT_CODE >= EX_FAIL )) && label=FAIL
  msg="premanterminal-soc ${label} on $(hostname)${TARGET:+ (target $TARGET)}: ${PASS_N} pass, ${WARN_N} warn, ${FAIL_N} fail, ${SKIP_N} skip"
  for i in "${!R_NAME[@]}"; do
    [[ "${R_STATUS[$i]}" == WARN || "${R_STATUS[$i]}" == FAIL ]] && msg+=$'\n'"- ${R_NAME[$i]} ${R_STATUS[$i]}: ${R_METRIC[$i]}${R_NOTE[$i]:+ (${R_NOTE[$i]})}"
  done
  msg+=$'\n'"Report: ${SUMMARY_FILE}"
  tmp="$(mktemp)" || return 0
  if [[ -n "$WEBHOOK_URL" ]]; then
    printf '{"text":"%s"}' "$(json_esc "$msg")" >"$tmp"
    code=$(printf 'url = "%s"\n' "$WEBHOOK_URL" | curl -sS -m 15 -K - -H 'Content-Type: application/json' --data-binary @"$tmp" -o /dev/null -w '%{http_code}' 2>/dev/null)
    if [[ "$code" =~ ^2 ]]; then ok "Alert sent to webhook"; else warn "Webhook alert failed (HTTP ${code:-error})"; fi
  fi
  if [[ -n "$DISCORD_URL" ]]; then
    # Discord: "content" field, hard limit 2000 chars; allowed_mentions empty so module output can never ping @everyone
    local dmsg="$msg"; (( ${#dmsg} > 1900 )) && dmsg="${dmsg:0:1900}..."
    printf '{"content":"%s","allowed_mentions":{"parse":[]}}' "$(json_esc "$dmsg")" >"$tmp"
    code=$(printf 'url = "%s"\n' "$DISCORD_URL" | curl -sS -m 15 -K - -H 'Content-Type: application/json' --data-binary @"$tmp" -o /dev/null -w '%{http_code}' 2>/dev/null)
    if [[ "$code" =~ ^2 ]]; then ok "Alert sent to Discord"; else warn "Discord alert failed (HTTP ${code:-error})"; fi
  fi
  if (( TELEGRAM )); then
    if [[ "${TELEGRAM_BOT_TOKEN:-}" =~ ^[0-9]+:[A-Za-z0-9_-]+$ && -n "${TELEGRAM_CHAT_ID:-}" ]]; then
      printf '%s' "$msg" >"$tmp"
      code=$(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$TELEGRAM_BOT_TOKEN" | curl -sS -m 15 -K - --data-urlencode "chat_id=$TELEGRAM_CHAT_ID" --data-urlencode "text@$tmp" -o /dev/null -w '%{http_code}' 2>/dev/null)
      if [[ "$code" =~ ^2 ]]; then ok "Alert sent to Telegram"; else warn "Telegram alert failed (HTTP ${code:-error})"; fi
    else
      warn "Telegram not configured: set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID"
    fi
  fi
  rm -f "$tmp"
}

fix_ownership() {
  [[ -n "$OWNER" && -n "$OUTDIR" ]] || return 0
  local f
  for f in "$OUTDIR"/*_"$TS".*; do [[ -e "$f" ]] && chown "$OWNER:" "$f" 2>/dev/null; done
  return 0
}

finish() {
  TOTAL_DUR=$((SECONDS - RUN_START))
  tally
  (( INTERRUPTED )) && EXIT_CODE=$EX_INT
  if (( ${#R_NAME[@]} > 0 )); then
    write_summary_html
    write_summary_txt
  fi
  emit_run_event "$EXIT_CODE"
  fix_ownership
  (( ${#R_NAME[@]} > 0 )) && print_summary
  notify
}

on_interrupt() {
  [[ -n "$CHILD" ]] && kill "$CHILD" 2>/dev/null
  INTERRUPTED=1
  printf '\n'; warn "Cancelled by user (Ctrl+C)"
  finish
  exit "$EX_INT"
}

# ------------------------------------------------------------ output folders ---
resolve_home() {
  REAL_HOME="${HOME:-}"
  if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
    local h; h="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
    if [[ -n "$h" && -d "$h" ]]; then REAL_HOME="$h"; OWNER="$SUDO_USER"; fi
  fi
}

# ensure_dir <path> <label>: check -> create if missing -> verify writable
ensure_dir() {
  local d="$1" label="$2"
  if [[ -d "$d" ]]; then
    info "$label already exists : $d"
  else
    if ! mkdir -p "$d" 2>/dev/null; then
      err "Cannot create $label: $d (check path and permissions)"; exit "$EX_CANTCREAT"
    fi
    [[ -n "$OWNER" ]] && chown "$OWNER:" "$d" 2>/dev/null
    ok "$label created        : $d"
  fi
  if [[ ! -w "$d" ]]; then
    err "$label is not writable: $d"; exit "$EX_CANTCREAT"
  fi
}

# --------------------------------------------------------------------- main ---
need_val() { [[ $2 -ge 2 ]] || { echo "Option $1 requires a value" >&2; exit "$EX_USAGE"; }; }

main() {
  local arg_list=()
  while (( $# )); do
    case "$1" in
      -h|--help) setup_colors; usage; exit 0;;
      -V|--version) printf "%s %s\nLicense GPL-3.0-or-later (https://www.gnu.org/licenses/gpl-3.0.html)\n" "$SCRIPT_TITLE" "$VERSION"; exit 0;;
      --list) setup_colors; list_modules; exit 0;;
      --no-color) USE_COLOR=0; shift; continue;;
      --json) JSON_OUT=1; shift; continue;;
      --update-baseline) UPDATE_BASELINE=1; shift; continue;;
      --telegram) TELEGRAM=1; shift; continue;;
      --scan-path) need_val "$1" $#; IFS=',' read -r -a arg_list <<<"$2"; SCAN_PATHS+=("${arg_list[@]}"); shift;;
      --yara-rules) need_val "$1" $#; YARA_RULES="$2"; shift;;
      --eve-log) need_val "$1" $#; EVE_LOG="$2"; shift;;
      --hours) need_val "$1" $#; HOURS="$2"; shift;;
      --webhook) need_val "$1" $#; WEBHOOK_URL="$2"; shift;;
      --discord) need_val "$1" $#; DISCORD_URL="$2"; shift;;
      --notify-on) need_val "$1" $#; NOTIFY_ON="$2"; shift;;
      -a|--all) SELECTED=("${MODULES[@]}");;
      -m|--module) need_val "$1" $#; IFS=',' read -r -a arg_list <<<"$2"; SELECTED+=("${arg_list[@]}"); shift;;
      -t|--target) need_val "$1" $#; TARGET="$2"; shift;;
      -i|--interface) need_val "$1" $#; IFACE="$2"; shift;;
      -d|--duration) need_val "$1" $#; DURATION="$2"; shift;;
      -o|--output) need_val "$1" $#; BASE_DIR="$2"; shift;;
      *) echo "Unknown option: $1 (use --help)" >&2; exit "$EX_USAGE";;
    esac
    shift
  done

  setup_colors
  if (( ${#SELECTED[@]} == 0 )); then usage; exit "$EX_USAGE"; fi

  # validate modules
  local m x valid uniq=() seen=" "
  for m in "${SELECTED[@]}"; do
    [[ "$m" == "all" ]] && { uniq=("${MODULES[@]}"); break; }
    valid=0; for x in "${MODULES[@]}"; do [[ "$x" == "$m" ]] && valid=1; done
    (( valid )) || { err "Unknown module: $m (see --list)"; exit "$EX_USAGE"; }
    [[ "$seen" == *" $m "* ]] || { uniq+=("$m"); seen+="$m "; }
  done
  SELECTED=("${uniq[@]}")

  [[ "$DURATION" =~ ^[0-9]+$ ]] || { err "--duration must be a number"; exit "$EX_USAGE"; }
  [[ "$HOURS" =~ ^[0-9]+$ && "$HOURS" -gt 0 ]] || { err "--hours must be a positive number"; exit "$EX_USAGE"; }
  [[ "$NOTIFY_ON" == warn || "$NOTIFY_ON" == fail ]] || { err "--notify-on must be 'warn' or 'fail'"; exit "$EX_USAGE"; }
  if [[ -n "$WEBHOOK_URL" && ! "$WEBHOOK_URL" =~ ^https?://[^\"[:space:]\\]+$ ]]; then
    err "--webhook must be a plain http(s) URL"; exit "$EX_USAGE"
  fi
  if [[ -n "$DISCORD_URL" && ! "$DISCORD_URL" =~ ^https://((ptb|canary)\.)?(discord|discordapp)\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+$ ]]; then
    err "--discord must be a Discord webhook URL (https://discord.com/api/webhooks/<id>/<token>)"; exit "$EX_USAGE"
  fi
  if [[ -n "$YARA_RULES" && ! -r "$YARA_RULES" ]]; then err "YARA rules file not readable: $YARA_RULES"; exit "$EX_USAGE"; fi
  [[ -n "$IFACE" ]] || IFACE="$(ip route 2>/dev/null | awk '/^default/ {print $5; exit}')"
  IFACE="${IFACE:-any}"

  # output layout: <base>/<YEAR>-<MM>-<MonthName>/   (base default: <home>/result-soc)
  resolve_home
  if [[ -z "$BASE_DIR" ]]; then
    [[ -n "$REAL_HOME" ]] || { err "Cannot determine home directory; use -o <dir>"; exit "$EX_CANTCREAT"; }
    BASE_DIR="$REAL_HOME/result-soc"
  fi
  BASELINE_DIR="$BASE_DIR/baseline"
  local y mo
  y=$(date +%Y); mo=$(date +%m)
  OUTDIR="$BASE_DIR/${y}-${mo}-${MONTHS[$((10#$mo - 1))]}"
  TS=$(date +%Y%m%d_%H%M%S)

  banner
  warn "Use only on systems you own or have written permission to test."
  ensure_dir "$BASE_DIR" "Base folder "
  ensure_dir "$OUTDIR" "Month folder"
  if (( JSON_OUT )); then
    JSON_FILE="$OUTDIR/events_${TS}.ndjson"
    : >>"$JSON_FILE" || { err "Cannot write $JSON_FILE"; exit "$EX_CANTCREAT"; }
  fi
  info "Target : ${TARGET:-(none, local modules only)}"
  info "Modules: ${SELECTED[*]}"
  info "Scans can take a long time. The spinner + timer show the script is still running."
  info "Press Ctrl+C to cancel (partial results are kept)."

  trap on_interrupt INT TERM
  RUN_START=$SECONDS
  local i=0 total=${#SELECTED[@]}
  for m in "${SELECTED[@]}"; do
    i=$((i + 1))
    run_module "$m" "$i" "$total"
  done
  finish
  exit "$EXIT_CODE"
}

main "$@"
