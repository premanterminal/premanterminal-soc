<div align="center">

# premanterminal-soc

**Single-file security assessment, detection & triage toolkit for Kali Linux.**
Run assessment and host-monitoring modules one by one or all at once, with a colored terminal UI, spinner, **TXT + HTML** k6-style reports, **baseline diffing**, optional **NDJSON** events for SIEM ingestion, and **webhook / Discord / Telegram** alerts.

English · [Bahasa Indonesia](README.id.md)

[![License: GPL v3+](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](https://github.com/premanterminal/premanterminal-soc/blob/main/LICENSE)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux%20%7C%20Debian-557C94?logo=kalilinux&logoColor=white)
![Version](https://img.shields.io/badge/version-1.2.0-7d6bff)

<img src="demo-terminal.svg" alt="Example run of premanterminal-soc.sh" width="900">

</div>

---

## Table of contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
  - [Target format (`-t`)](#target-format--t)
- [Modules](#modules)
- [Detection & monitoring modules](#detection--monitoring-modules)
  - [Baseline & diff](#baseline--diff)
  - [Threat intel & API keys](#threat-intel--api-keys)
- [Alerts (webhook / Discord / Telegram)](#alerts-webhook--discord--telegram)
- [Output layout](#output-layout)
- [HTML report](#html-report)
- [SIEM / JSON output](#siem--json-output)
- [Status logic](#status-logic)
- [Exit codes](#exit-codes)
- [Example scenarios](#example-scenarios)
- [Scheduling (cron)](#scheduling-cron)
- [Troubleshooting](#troubleshooting)
- [Is this a SOC? Scope and limits](#is-this-a-soc-scope-and-limits)
- [Disclaimer & ethics](#disclaimer--ethics)
- [Contributing](#contributing)
- [License](#license)

## Features

- **One script, 16 modules**, in two groups:
  - *Assessment*: port scan, vulnerability scan (nmap NSE, nuclei), web scan, SSL/TLS audit, DNS/WHOIS, package CVE scan (trivy), hardening audit (lynis).
  - *Detection & monitoring*: local triage, traffic capture, integrity & persistence checks, auth-log analysis, malware scan, Suricata alert summary, threat-intel lookups, and **baseline diffing** (what changed since last time).
- **Per module or all**: `-m portscan,ssl` or `-a`.
- **Automatic report folders**: `~/result-soc/` is created if missing, then a monthly folder such as `2026-12-December/` inside it.
- **Consistent file names**: `type_timestamp`, e.g. `portscan_20261211_143000.txt`.
- **Multiple outputs**: raw `.txt` + `.html` per module, `summary_*.html` / `summary_*.txt` for the whole run, and optional `events_*.ndjson` (`--json`).
- **Meaningful exit codes**: `0` clean, `1` warnings, `2` failures, so cron and CI can react.
- **Built-in alerting**: `--webhook` (Slack-compatible), `--discord`, and `--telegram` fire when a run ends with WARN/FAIL.
- **Informative terminal**: banner, `[1/3]` progress, spinner, running timer, and the last line of tool output, so long scans never look *not responding*.
- **Resilient**: missing tools are **SKIP**ped (with an `apt install` hint) instead of stopping the script.
- **Safe Ctrl+C**: scans are stopped, partial results are saved and summarized.
- **Built-in help**: `--help`, `--list`, `--version`.
- **No exotic dependencies**: plain Bash + standard Kali tools.

## Requirements

- Kali Linux (or Debian/Ubuntu), **Bash 4+** (required, uses associative arrays)
- Supporting tools (only for the modules you want to use):

| Module | Tool | apt package |
|---|---|---|
| `portscan`, `vuln` | `nmap` | `nmap` |
| `web` | `nikto` | `nikto` |
| `ssl` | `sslscan` | `sslscan` |
| `dns` | `dig` (+ optional `whois`) | `dnsutils`, `whois` |
| `audit` | `lynis` | `lynis` |
| `local` | `ss` | `iproute2` |
| `capture` | `tshark` | `tshark` |
| `nuclei` | `nuclei` | `nuclei` |
| `trivy` | `trivy` | see <https://trivy.dev> (not in every apt repo) |
| `integrity` | `find` (always present); optional: `rkhunter`, `chkrootkit`, `debsums`, `aide`, `auditd` | `rkhunter chkrootkit debsums aide auditd` |
| `logs` | `grep`, and `/var/log/auth.log` or `journalctl`; optional: `fail2ban-client` | `fail2ban` |
| `malware` | `clamscan` (+ optional `yara`) | `clamav yara` |
| `ids` | `jq` + a Suricata `eve.json` | `jq suricata` |
| `intel` | `ss`, `curl`, `jq` + an API key | `iproute2 curl jq` |
| `baseline` | `ss`, `diff` | `iproute2 diffutils` |

Install the core set at once:

```bash
sudo apt update
sudo apt install -y nmap nikto sslscan dnsutils whois lynis tshark iproute2 jq curl
```

Detection extras (install what you need):

```bash
sudo apt install -y rkhunter chkrootkit debsums aide auditd fail2ban clamav yara suricata nuclei
sudo freshclam            # ClamAV signatures (required before the malware module works)
sudo aideinit             # build the AIDE database once
```

## Installation

```bash
git clone https://github.com/premanterminal/premanterminal-soc.git
cd premanterminal-soc
chmod +x premanterminal-soc.sh
./premanterminal-soc.sh --help
```

Optionally install it into your PATH:

```bash
sudo install -m 755 premanterminal-soc.sh /usr/local/bin/premanterminal-soc
premanterminal-soc --list
```

Check which tools are installed:

```bash
./premanterminal-soc.sh --list
```

## Usage

```text
premanterminal-soc.sh [options] -m <module[,module...]>
premanterminal-soc.sh [options] -a
```

| Option | Description |
|---|---|
| `-m, --module <list>` | Modules to run, comma separated |
| `-a, --all` | Run all modules |
| `-t, --target <host>` | Target (IP / domain / URL) for modules that need one |
| `-i, --interface <if>` | Interface for `capture` (default: auto from default route) |
| `-d, --duration <sec>` | `capture` duration (default: `30`) |
| `-o, --output <dir>` | Base report directory (default: `~/result-soc`) |
| `--json` | Also write NDJSON events (`events_<ts>.ndjson`) for SIEM ingestion |
| `--update-baseline` | `baseline` module: accept the current state as the new baseline |
| `--scan-path <list>` | `malware` / `trivy` paths, comma separated (malware default: `/tmp,/var/tmp,/dev/shm,~`; trivy default: `/`) |
| `--yara-rules <file>` | `malware` module: also run YARA with this rules file |
| `--eve-log <file>` | `ids` module: Suricata `eve.json` (default: `/var/log/suricata/eve.json`) |
| `--hours <n>` | Look-back window for `ids` and for `logs` when it reads journald (default: `24`) |
| `--webhook <url>` | POST a JSON `{"text": ...}` alert (Slack-compatible). Prefer the `SOC_WEBHOOK_URL` variable |
| `--discord <url>` | Send the alert to a Discord webhook. Prefer the `SOC_DISCORD_WEBHOOK_URL` variable |
| `--telegram` | Send the alert to Telegram |
| `--notify-on <warn\|fail>` | `warn` (default): alert when exit code ≥ 1. `fail`: only on exit code 2 |
| `--list` | Show modules and installed tool status |
| `--no-color` | Disable colors (also honors the `NO_COLOR` variable) |
| `-V, --version` | Show version and license |
| `-h, --help` | Show help |

Environment variables:

| Variable | Purpose |
|---|---|
| `SOC_OUTPUT_DIR` | Overrides the base report directory without `-o` |
| `SOC_WEBHOOK_URL` | Slack-compatible webhook URL for alerts (keeps the secret URL out of shell history) |
| `SOC_DISCORD_WEBHOOK_URL` | Discord webhook URL for alerts |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Telegram alerting (`--telegram`) |
| `ABUSEIPDB_API_KEY`, `VT_API_KEY` | `intel` module (either one is enough) |

### Target format (`-t`)

A target can be an **IP** or a **domain**. Full URLs only suit certain modules, because the `-t` value is passed as-is to each tool.

| Module | IP | Domain | URL (`https://...`) | Notes |
|---|:---:|:---:|:---:|---|
| `portscan`, `vuln` (nmap) | ✔ | ✔ | ✖ | nmap does not understand the `http(s)://` scheme |
| `web` (nikto), `nuclei` | ✔ | ✔ | ✔ | URL may include port and path |
| `ssl` (sslscan) | ✔ | ✔ | ✖ | Other ports: `host:port`, e.g. `example.com:8443` |
| `dns` | ✔ | ✔ | ✔ | Scheme, port, and path are stripped to a hostname automatically |
| `trivy`, `audit`, `local`, `capture`, `integrity`, `logs`, `malware`, `ids`, `intel`, `baseline` | – | – | – | No `-t` needed |

> When using `-a` (all modules), pass an **IP or domain**, not a URL, so `portscan`, `vuln`, and `ssl` don't fail.

#### Command examples

```bash
# Using an IP
./premanterminal-soc.sh -m portscan,vuln -t 192.168.1.10

# Using a domain
./premanterminal-soc.sh -m portscan,ssl,dns -t example.com

# Web scan with a URL (may include port or path)
./premanterminal-soc.sh -m web -t https://example.com
./premanterminal-soc.sh -m web -t http://192.168.1.10:8080

# SSL on a non-443 port
./premanterminal-soc.sh -m ssl -t example.com:8443

# No target: check this host
sudo ./premanterminal-soc.sh -m local,audit

# All modules (IP/domain, not URL)
sudo ./premanterminal-soc.sh -a -t example.com

# Detection & monitoring (host-side, no target)
sudo ./premanterminal-soc.sh -m baseline                      # first run creates the baseline, later runs diff against it
sudo ./premanterminal-soc.sh -m integrity,logs,baseline --json
sudo ./premanterminal-soc.sh -m malware --scan-path /var/www,/tmp --yara-rules rules.yar
sudo ./premanterminal-soc.sh -m ids --hours 6 --json
ABUSEIPDB_API_KEY=xxxx ./premanterminal-soc.sh -m intel
./premanterminal-soc.sh -m nuclei -t https://example.com
```

> For practice, `scanme.nmap.org` is provided by the nmap project for light scanning. For any other target, make sure you have written permission (see [Disclaimer](#disclaimer--ethics)).

## Modules

**Assessment**

| Module | Purpose | Needs `--target` | Core command |
|---|---|:---:|---|
| `portscan` | Port scan & service version detection | ✔ | `nmap -sV -T4 --top-ports 1000 --reason` |
| `vuln` | Vulnerability scan via NSE | ✔ | `nmap -sV --script vuln -T4` |
| `web` | Web server scan | ✔ | `nikto -maxtime 600s` |
| `ssl` | SSL/TLS configuration audit | ✔ | `sslscan` |
| `dns` | A/AAAA/MX/NS/TXT records + WHOIS | ✔ | `dig`, `whois` |
| `nuclei` | Template-based vulnerability scan (medium/high/critical) | ✔ | `nuclei -severity medium,high,critical` |
| `trivy` | Known CVEs in installed packages (HIGH/CRITICAL) | | `trivy rootfs --scanners vuln` |
| `audit` | Local system hardening audit | | `lynis audit system --quick` |

**Detection & monitoring**

| Module | Purpose | Core command |
|---|---|---|
| `local` | Host triage: listening ports, connections, failed logins, processes, cron, SUID | `ss`, `last`, `ps`, `find` |
| `capture` | Traffic capture + protocol/conversation stats | `tshark -a duration:N` |
| `integrity` | Rootkit, package-file and file-integrity checks + persistence indicators | `rkhunter`, `chkrootkit`, `debsums`, `aide`, `auditctl` |
| `logs` | Auth-log analysis: brute force, public-IP logins, sudo failures, new accounts, fail2ban | `grep`/`journalctl`, `fail2ban-client` |
| `malware` | Malware scan of chosen paths, optional YARA | `clamscan`, `yara` |
| `ids` | Summarize Suricata alerts (and emit them as NDJSON events) | `jq` on `eve.json` |
| `intel` | Reputation of public peers of established connections | `curl` → AbuseIPDB / VirusTotal |
| `baseline` | Diff of ports, users, SUID files, cron, SSH keys, enabled units against a saved baseline | `ss`, `find`, `diff` |

> Modules that need a target are **SKIP**ped if `-t` is not given, so `-a` without a target is still safe and runs the local modules only.
> `audit`, `capture`, and most detection modules are most complete when run with `sudo`. `-a` runs everything; `trivy`, `malware`, and `nuclei` can take a long time.

## Detection & monitoring modules

Each module prints raw output plus `KEY=value` markers that the script turns into a status and a one-line result. The rules are deliberately simple and listed here so you know what a WARN means.

| Module | What it checks | WARN when |
|---|---|---|
| `integrity` | `rkhunter --check`, `chkrootkit -q`, `debsums -s`, `aide --check`, `auditd` summary (informational), plus **persistence heuristics**: non-empty `/etc/ld.so.preload`, `authorized_keys` inventory, unit files in `/etc/systemd/system` and cron files modified in the last 7 days | rkhunter warnings, chkrootkit `INFECTED`, changed package files, AIDE added/removed/changed entries, or any persistence heuristic hit (sum > 0) |
| `logs` | Failed logins per source IP, invalid users, accepted logins, sudo activity, new accounts, `fail2ban-client status` | an IP with ≥ 10 failures, a login accepted from a **public** IP, ≥ 3 sudo failures, or any new account |
| `malware` | `clamscan -r` over the scan paths; YARA if `--yara-rules` is given | any ClamAV detection or YARA match (scanner errors such as missing signatures are a FAIL) |
| `ids` | Suricata `alert` events in the last `--hours`: by severity, top signatures, top sources | any alert of severity 1 or 2. Needs read access to `eve.json` (usually `sudo`) |
| `nuclei` | Template findings | any finding of severity medium or higher |
| `trivy` | `trivy rootfs` of `/` (or `--scan-path`) | any HIGH/CRITICAL CVE (the first run downloads the vulnerability DB, so it needs internet) |

> `logs` reads `/var/log/auth.log` (whole file) when readable, otherwise journald for the last `--hours`. The persistence checks and the "public IP" test are **heuristics**: expect to tune them, and verify every WARN in the raw output.

### Baseline & diff

SOC work is mostly about *change*, so `baseline` compares the host with a snapshot saved earlier:

1. **First run** creates `<base>/baseline/snapshot.txt` and reports PASS (`baseline created`).
2. **Later runs** diff the current state against it and list added (`+`) and removed (`-`) items. Any difference is a WARN.
3. When a change is expected (a new service, a new user), run once with `--update-baseline` to accept it.

The snapshot covers listening TCP/UDP ports, `/etc/passwd` entries, SUID files, cron files (by hash), SSH `authorized_keys` entries (by hash), enabled systemd units, and `/etc/ld.so.preload`.

```bash
sudo ./premanterminal-soc.sh -m baseline                    # create
sudo ./premanterminal-soc.sh -m baseline                    # compare (exit 1 if something changed)
sudo ./premanterminal-soc.sh -m baseline --update-baseline  # accept current state
```

> Always run `baseline` with the **same privileges** (use `sudo`), otherwise files the user cannot read change the diff. Short-lived listening ports (for example random UDP ports) can cause noise.

### Threat intel & API keys

`intel` takes the public peer IPs of established connections (at most 20) and asks AbuseIPDB (confidence score ≥ 50 is flagged) and/or VirusTotal (≥ 1 malicious engine is flagged; capped at 4 IPs per run to respect the free tier). It is skipped when no key is set. Keys are read **only from the environment** and are passed to `curl` through stdin, so they never appear in the process list or in the reports.

```bash
export ABUSEIPDB_API_KEY=...      # https://www.abuseipdb.com/api
export VT_API_KEY=...             # https://www.virustotal.com
sudo -E ./premanterminal-soc.sh -m intel
```

## Alerts (webhook / Discord / Telegram)

When a run ends with WARN or FAIL, the script can push a short message (counts, the WARN/FAIL modules with their one-line results, and the report path).

```bash
# Slack-compatible incoming webhook (also Mattermost / Rocket.Chat)
export SOC_WEBHOOK_URL="https://hooks.slack.com/services/XXX/YYY/ZZZ"
sudo -E ./premanterminal-soc.sh -m local,logs,baseline --no-color

# Discord (Server Settings → Integrations → Webhooks → New Webhook → Copy Webhook URL)
export SOC_DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/<id>/<token>"
sudo -E ./premanterminal-soc.sh -m local,logs,baseline --no-color

# Telegram
export TELEGRAM_BOT_TOKEN="123456:ABC..." TELEGRAM_CHAT_ID="123456789"
sudo -E ./premanterminal-soc.sh -m local,logs,baseline --telegram --notify-on fail
```

- The three channels are independent and can be combined (`--telegram` plus the webhook variables).
- **Discord vs Telegram**: Discord needs only a webhook URL (no bot, no chat ID); Telegram needs a bot token and a chat ID. Discord messages are capped at 2000 characters, so long messages are truncated, and mentions are disabled (`allowed_mentions` is empty) so scan output can never ping `@everyone`.
- `--notify-on warn` (default) alerts on exit code ≥ 1; `--notify-on fail` only on exit code 2.
- Nothing is sent for clean runs or interrupted runs. A failed delivery prints a warning but **does not change the exit code**.
- URLs and tokens are passed to `curl` via stdin (not on the command line). Prefer the environment variables over `--webhook` / `--discord` so the URL stays out of your shell history.
- Anyone holding a webhook URL can post to your channel: treat it like a password and rotate it if it leaks.

## Output layout

Every run writes to `<base>/<YEAR>-<MM>-<MonthName>/`. The flow is: check the base folder (default `~/result-soc`) → create it if missing → check the month folder inside it → create it if missing → write all results there.

```text
~/result-soc/
└── 2026-12-December/
    ├── portscan_20261211_143000.txt
    ├── portscan_20261211_143000.html
    ├── ssl_20261211_143009.txt
    ├── ssl_20261211_143009.html
    ├── local_20261211_143013.txt
    ├── local_20261211_143013.html
    ├── events_20261211_143000.ndjson     ← only with --json
    ├── summary_20261211_143000.txt       ← plain-text run summary
    └── summary_20261211_143000.html      ← run summary
~/result-soc/baseline/
└── snapshot.txt                          ← saved by the baseline module (not per month)
```

The `baseline/` folder lives next to the month folders so it survives month changes. Format: `<YEAR>-<2-digit MONTH>-<MonthName>` (January … December) and `<type>_<YYYYMMDD_HHMMSS>.<ext>`.

**Running with `sudo`:** the default base folder is resolved from the home directory of the invoking user (`SUDO_USER`), not `/root`, and the created folders/files are `chown`ed back to that user. If a folder cannot be created or is not writable, the script prints a clear error and exits with code `73`.

## HTML report

`summary_*.html` shows summary cards (modules, pass, warn, fail, skip, duration, exit code), a stacked progress bar (green = pass, amber = warn, red = fail), a per-module duration table linking to each report, and collapsible full output. Dark/light theme follows the system setting, and the file is self-contained (no CDN), so it is safe to open offline.

<div align="center">
<img src="report-preview.svg" alt="HTML summary report preview" width="900">
</div>

Open with:

```bash
xdg-open ~/result-soc/2026-12-December/summary_*.html
```

## SIEM / JSON output

With `--json`, the script also writes `events_<ts>.ndjson` (one JSON object per line) into the month folder. Any collector that tails JSON lines (Filebeat, Wazuh, Splunk Universal Forwarder, Fluent Bit, ...) can ingest it.

Each module produces a `module_result` event, the `ids` module additionally emits one `ids_alert` event per Suricata alert (latest 50), and the run ends with one `run_summary` event:

```json
{"timestamp":"2026-12-11T14:30:09+07:00","event":"module_result","run_id":"20261211_143000","version":"1.2.0","host":"kali","module":"ssl","target":"example.com","status":"WARN","exit_code":0,"duration_s":9,"findings":2,"summary":"2 weak configurations","note":null,"report":"/home/user/result-soc/2026-12-December/ssl_20261211_143009.txt"}
{"timestamp":"2026-12-11T14:30:12+07:00","event":"ids_alert","run_id":"20261211_143000","version":"1.2.0","host":"kali","alert_time":"2026-12-11T14:12:03.512345+0700","severity":1,"src_ip":"203.0.113.9","dest_ip":"10.0.0.5","signature":"ET SCAN Nmap Scripting Engine User-Agent Detected"}
{"timestamp":"2026-12-11T14:30:14+07:00","event":"run_summary","run_id":"20261211_143000","version":"1.2.0","host":"kali","target":"example.com","modules":3,"pass":2,"warn":1,"fail":0,"skip":0,"duration_s":14,"interrupted":false,"exit_code":1}
```

| Field | Meaning |
|---|---|
| `timestamp` | ISO-8601 time of the event |
| `run_id` | Run timestamp (`YYYYMMDD_HHMMSS`), shared by all events of one run |
| `host` / `target` | Machine that ran the script / scan target (`null` for local modules) |
| `module`, `status` | Module name and `PASS` / `WARN` / `FAIL` / `SKIP` |
| `exit_code` | Exit code of the underlying tool (`null` when skipped) |
| `duration_s`, `findings`, `summary`, `note` | Duration, finding count, short result, extra note |
| `report` | Path to the raw `.txt` output (`null` when skipped) |

`ids_alert` events carry `alert_time`, `severity` (1 = high), `src_ip`, `dest_ip`, and `signature`, plus the same `run_id`, `host`, and `version`.

## Status logic

| Status | Meaning |
|---|---|
| ✔ **PASS** | Tool finished (exit code 0) and no findings by the simple rules |
| ⚠ **WARN** | Tool finished, but there are indications of findings |
| ✖ **FAIL** | Tool exited with a non-zero exit code |
| ○ **SKIP** | Tool not installed or target not provided |

The terminal, `summary_*.html`, and `summary_*.txt` count PASS, WARN, FAIL, and SKIP separately. **"Checks passed" counts PASS only**: WARN and FAIL are never counted as passed, and SKIP is excluded from the total.

WARN indicators per module:

| Module | WARN when |
|---|---|
| `vuln` | The word `VULNERABLE` appears in nmap output |
| `web` | Findings marked OSVDB/CVE, security headers, outdated versions, and similar |
| `ssl` | SSLv2/v3 or TLS 1.0/1.1 enabled, self-signed or expired certificate |
| `audit` | Lynis reports one or more warnings |
| `local` | SSH failed logins ≥ 10 |
| `nuclei`, `trivy`, `integrity`, `logs`, `malware`, `ids`, `intel`, `baseline` | See [Detection & monitoring modules](#detection--monitoring-modules) |

> ⚠️ The rules above are **initial, text-pattern-based indicators**, not a replacement for manual analysis. Always verify findings against the raw output.

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | All modules PASS or SKIP |
| `1` | At least one module WARN |
| `2` | At least one module FAIL (FAIL takes priority over WARN) |
| `64` | Usage error (bad option, unknown module, no module selected) |
| `73` | Cannot create or write the output directory |
| `130` | Interrupted by Ctrl+C / SIGTERM (partial results are still saved) |

Example of reacting to the result in a script:

```bash
premanterminal-soc -m local,audit --no-color --json
case $? in
  0) echo "clean" ;;
  1) echo "warnings found" ;;
  2) echo "failures found" ;;
esac
```

## Example scenarios

```bash
# Quick triage of this host (no target)
sudo ./premanterminal-soc.sh -m local,audit

# Check one server you own
./premanterminal-soc.sh -m portscan,ssl,dns -t 192.168.1.10

# All modules, 60 s capture on eth0
sudo ./premanterminal-soc.sh -a -t example.com -i eth0 -d 60

# Store reports elsewhere, no colors, with SIEM events (good for CI logs)
./premanterminal-soc.sh -m local -o /var/log/soc --no-color --json

# "Did anything change since yesterday?" (baseline diff + auth logs + persistence)
sudo ./premanterminal-soc.sh -m baseline,logs,integrity

# Check who is talking to this host and whether those IPs have a bad reputation
sudo -E ABUSEIPDB_API_KEY=xxxx ./premanterminal-soc.sh -m local,intel

# Review Suricata alerts from the last 6 hours and forward them to the SIEM
sudo ./premanterminal-soc.sh -m ids --hours 6 --json

# Suspected compromise: integrity + malware on web root + alert to Telegram on failure
sudo -E ./premanterminal-soc.sh -m integrity,malware,logs --scan-path /var/www --telegram --notify-on fail
```

## Scheduling (cron)

A daily detection run at 06:00 (host triage, logs, integrity, and a baseline diff) that logs an alert when the exit code is non-zero and can also push to a webhook/Telegram. Save this as `/usr/local/bin/soc-daily.sh`:

```bash
#!/usr/bin/env bash
export SOC_WEBHOOK_URL="https://hooks.example/your-secret-path"   # optional
/usr/local/bin/premanterminal-soc -m local,logs,integrity,baseline --no-color --json -o /var/log/soc >> /var/log/soc/cron.log 2>&1
rc=$?
case $rc in
  0) ;;
  1) logger -p auth.warning -t premanterminal-soc "WARN findings on $(hostname), see /var/log/soc" ;;
  *) logger -p auth.err     -t premanterminal-soc "run FAILED (exit $rc) on $(hostname)" ;;
esac
exit $rc
```

```cron
0 6 * * * /usr/local/bin/soc-daily.sh
```

Other useful schedules (cron runs as root here, so no `sudo` is needed):

```cron
# every 15 minutes: summarize the last hour of Suricata alerts into NDJSON for the SIEM
*/15 * * * * /usr/local/bin/premanterminal-soc -m ids --hours 1 --json --no-color -o /var/log/soc >/dev/null 2>&1
# Sundays 03:00: malware scan of web roots
0 3 * * 0 /usr/local/bin/premanterminal-soc -m malware --scan-path /var/www --no-color -o /var/log/soc >> /var/log/soc/cron.log 2>&1
```

Make sure `/var/log/soc` exists before the first cron run (`sudo mkdir -p /var/log/soc`), because the redirect happens before the script can create it. Since output is redirected (not a TTY), the spinner is automatically replaced by a *heartbeat* line every 15 seconds to keep logs clean. For a one-liner, `... || mail -s "SOC alert" you@example.com` works too, because any non-zero exit code triggers it.

## Troubleshooting

| Symptom | Solution |
|---|---|
| `SKIP tool ... not installed` | Install the package, see the [Requirements](#requirements) table |
| `lynis`/`tshark` limited or failing | Run with `sudo` |
| `bad interpreter` / script won't execute | `chmod +x premanterminal-soc.sh`, or run with `bash premanterminal-soc.sh` |
| Failed logins always `0` on Kali | Modern Kali uses journald; run with `sudo` so the log can be read |
| Spinner characters look odd | Use a Unicode-capable terminal font, or add `--no-color` for plain output |
| `malware` FAILs with `LibClamAV Error` | Signatures are missing: `sudo freshclam` |
| `ids` is skipped: `eve.json not readable` | Install/enable Suricata, pass `--eve-log <file>`, or run with `sudo` |
| `intel` is skipped | Export `ABUSEIPDB_API_KEY` and/or `VT_API_KEY` (use `sudo -E` to keep them) |
| `baseline` WARNs on every run | Run it always with the same privileges; check the `+`/`-` lines for noisy items such as random UDP ports |
| `integrity` shows "not installed" lines | Optional tools: `sudo apt install rkhunter chkrootkit debsums aide auditd` |
| `AIDE` reports an error about its database | Initialize it once: `sudo aideinit` |
| Alert not received | A failed delivery prints `Webhook/Discord/Telegram alert failed (HTTP ...)`; check the URL/token and that `curl` can reach the endpoint |
| Exit code `73` | Output directory cannot be created/written; check the path and permissions, or use `-o <dir>` |
| Exit code `1` or `2` in cron | Expected: WARN / FAIL found. Check `summary_*.txt` in the month folder |

## Is this a SOC? Scope and limits

**Short answer: no, not a SOC by itself.** A SOC is *people + process + technology*, and this script covers only a small part of the technology side. It is best described as a **host-based detection & triage toolkit** (a "SOC-lite" for a single host or a lab) that helps an analyst, and that feeds a real SOC stack.

| SOC aspect | Status in this toolkit |
|---|---|
| 24/7 monitoring | **No.** It checks only when it runs (cron at best every few minutes). An attack that starts and ends between two runs is invisible. |
| Real-time detection | **No.** Real-time comes from Suricata, auditd, or Wazuh running as services. This script only *summarizes* their output. |
| Central log collection (SIEM) | **No.** It produces NDJSON that a SIEM can ingest, but it is not a SIEM. |
| Correlation across sources | **No.** Each module stands alone; nothing is correlated across hosts or log types. |
| Incident triage & response | **No.** Alerts are one-way notifications: no ticketing, escalation, playbooks, or containment. |
| Tuning & false-positive handling | **Minimal.** WARN rules are simple heuristics, and there is no allow-list mechanism. |
| Coverage | One host per run. No agents for many endpoints. |
| People & shifts | None. |

What it *does* give you: assessment (nmap, nuclei, trivy), integrity and persistence checks, auth-log analysis, baseline diffing, IDS alert summaries, threat-intel lookups, meaningful exit codes, and alerts. Those are tasks a SOC analyst performs, packaged as one script.

**Other limits to keep in mind**

- **Zeek logs are not parsed** (only Suricata `eve.json`). Zeek JSON logs can be ingested by your SIEM directly.
- **No OpenVAS/Greenbone integration.** Use `nuclei`, `vuln`, and `trivy` here, or run a full scanner separately.
- **All WARN rules are simple heuristics**, and `intel` only reflects what the reputation services know. Always verify against the raw output.

### Naming and positioning

Avoid presenting the project as "a SOC" on its own; experienced readers will judge it against the definition above. More honest framings:

- **"SOC toolkit" / "SOC-lite"**: a toolkit for analysts or labs, not the SOC itself.
- **"Host-based detection & triage toolkit"**: the most technically accurate.
- **"Blue-team toolkit"**: broader, and promises less.

### Getting closer to a real SOC

Adding more modules will not get you there; the architecture has to change:

1. **Deploy a SIEM**: Wazuh (manager + agents) or Elastic, and feed this script's NDJSON into it as one more data source.
2. **Run Suricata as a service** for real-time network detection (the `ids` module then summarizes it).
3. **Write playbooks**: when alert X fires, who checks it, what are the steps, and when does it escalate.
4. **Add ticketing** (TheHive, or at least an issue tracker) so every alert has an owner and a status.

## Disclaimer & ethics

This toolkit wraps security tools that can send active traffic to a target. **Use it only on systems you own or with written permission from the owner.** Scanning without permission may be illegal in many jurisdictions. The author and contributors are not responsible for misuse or for the consequences of using this program.

## Contributing

Pull requests and issues are welcome.

1. Fork this repo and create a branch: `git checkout -b feature/feature-name`
2. Make sure the script passes the syntax check: `bash -n premanterminal-soc.sh` (running `shellcheck premanterminal-soc.sh` is also recommended)
3. For a new module, add: entries in `MODULES`, `DESC`, `NEEDS`, a `mod_<name>` function, and a rule in `analyze()`
4. Modules report findings through `FINDING_<NAME>=<number>` marker lines (summed by `sum_findings`) plus informational `KEY=value` markers read with `kv`; follow that convention, and add a `precheck` entry if the module needs more than a tool (a file, an API key)
5. Keep the exit code contract (0/1/2) and the NDJSON fields stable; document any change here and in `README.id.md`
6. Submit a pull request with a short description

## License

This project is released under the **[GNU General Public License v3.0 or later (GPL-3.0-or-later)](https://github.com/premanterminal/premanterminal-soc/blob/main/LICENSE)**.

```text
Copyright (C) 2026 premanterminal

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.
```

The full license text is in the [`LICENSE`](LICENSE) file.
