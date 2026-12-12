<div align="center">

# premanterminal-soc

**Toolkit security assessment, detection & triage satu-file untuk Kali Linux.**
Jalankan modul assessment dan monitoring host satu per satu atau sekaligus, dengan output terminal berwarna, spinner, laporan **TXT + HTML** bergaya k6, **baseline diff**, event **NDJSON** opsional untuk SIEM, serta alert **webhook / Discord / Telegram**.

[English](README.md) · Bahasa Indonesia

[![License: GPL v3+](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](https://github.com/premanterminal/premanterminal-soc/blob/main/LICENSE)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux%20%7C%20Debian-557C94?logo=kalilinux&logoColor=white)
![Version](https://img.shields.io/badge/version-1.2.0-7d6bff)

<img src="demo-terminal.svg" alt="Contoh menjalankan premanterminal-soc.sh" width="900">

</div>

---

## Daftar isi

- [Fitur](#fitur)
- [Persyaratan](#persyaratan)
- [Instalasi](#instalasi)
- [Penggunaan](#penggunaan)
  - [Format target (`-t`)](#format-target--t)
- [Modul](#modul)
- [Modul deteksi & monitoring](#modul-deteksi--monitoring)
  - [Baseline & diff](#baseline--diff)
  - [Threat intel & API key](#threat-intel--api-key)
- [Alert (webhook / Discord / Telegram)](#alert-webhook--discord--telegram)
- [Struktur output](#struktur-output)
- [Laporan HTML](#laporan-html)
- [SIEM / output JSON](#siem--output-json)
- [Logika status](#logika-status)
- [Exit code](#exit-code)
- [Contoh skenario](#contoh-skenario)
- [Penjadwalan (cron)](#penjadwalan-cron)
- [Troubleshooting](#troubleshooting)
- [Apakah ini SOC? Cakupan & batasan](#apakah-ini-soc-cakupan--batasan)
- [Disclaimer & etika penggunaan](#disclaimer--etika-penggunaan)
- [Kontribusi](#kontribusi)
- [Lisensi](#lisensi)

## Fitur

- **Satu script, 16 modul**, dalam dua kelompok:
  - *Assessment*: port scan, vulnerability scan (nmap NSE, nuclei), web scan, audit SSL/TLS, DNS/WHOIS, scan CVE paket (trivy), audit hardening (lynis).
  - *Deteksi & monitoring*: triage lokal, capture trafik, cek integritas & persistence, analisis log autentikasi, scan malware, ringkasan alert Suricata, lookup threat intel, dan **baseline diff** (apa yang berubah sejak terakhir).
- **Per modul atau semua**: `-m portscan,ssl` atau `-a`.
- **Folder laporan otomatis**: `~/result-soc/` dibuat bila belum ada, lalu folder bulanan seperti `2026-12-December/` di dalamnya.
- **Nama file konsisten**: `jenis_timestamp`, misalnya `portscan_20261211_143000.txt`.
- **Output ganda**: `.txt` mentah + `.html` per modul, `summary_*.html` / `summary_*.txt` untuk keseluruhan run, dan `events_*.ndjson` opsional (`--json`).
- **Exit code bermakna**: `0` bersih, `1` ada warning, `2` ada kegagalan, sehingga cron dan CI bisa bereaksi.
- **Alert bawaan**: `--webhook` (kompatibel Slack), `--discord`, dan `--telegram` terkirim saat run berakhir dengan WARN/FAIL.
- **Terminal informatif**: banner, progres `[1/3]`, spinner, timer berjalan, dan baris output terakhir dari tool, jadi tidak terlihat *not responding* saat scan lama.
- **Tahan banting**: tool yang belum terpasang di-**SKIP** (lengkap dengan hint `apt install`), bukan membuat script berhenti.
- **Ctrl+C aman**: scan dihentikan, hasil sementara tetap disimpan dan diringkas.
- **Bantuan bawaan**: `--help`, `--list`, `--version`.
- **Tanpa dependensi aneh**: murni Bash + tool standar Kali.

## Persyaratan

- Kali Linux (atau Debian/Ubuntu), **Bash 4+** (wajib, memakai associative array)
- Tool pendukung (hanya yang modulnya ingin dipakai):

| Modul | Tool | Paket apt |
|---|---|---|
| `portscan`, `vuln` | `nmap` | `nmap` |
| `web` | `nikto` | `nikto` |
| `ssl` | `sslscan` | `sslscan` |
| `dns` | `dig` (+ `whois` opsional) | `dnsutils`, `whois` |
| `audit` | `lynis` | `lynis` |
| `local` | `ss` | `iproute2` |
| `capture` | `tshark` | `tshark` |
| `nuclei` | `nuclei` | `nuclei` |
| `trivy` | `trivy` | lihat <https://trivy.dev> (tidak ada di semua repo apt) |
| `integrity` | `find` (selalu ada); opsional: `rkhunter`, `chkrootkit`, `debsums`, `aide`, `auditd` | `rkhunter chkrootkit debsums aide auditd` |
| `logs` | `grep`, dan `/var/log/auth.log` atau `journalctl`; opsional: `fail2ban-client` | `fail2ban` |
| `malware` | `clamscan` (+ `yara` opsional) | `clamav yara` |
| `ids` | `jq` + `eve.json` Suricata | `jq suricata` |
| `intel` | `ss`, `curl`, `jq` + API key | `iproute2 curl jq` |
| `baseline` | `ss`, `diff` | `iproute2 diffutils` |

Instal paket inti sekaligus:

```bash
sudo apt update
sudo apt install -y nmap nikto sslscan dnsutils whois lynis tshark iproute2 jq curl
```

Tambahan untuk deteksi (pasang sesuai kebutuhan):

```bash
sudo apt install -y rkhunter chkrootkit debsums aide auditd fail2ban clamav yara suricata nuclei
sudo freshclam            # signature ClamAV (wajib sebelum modul malware bisa jalan)
sudo aideinit             # bangun database AIDE sekali
```

## Instalasi

```bash
git clone https://github.com/premanterminal/premanterminal-soc.git
cd premanterminal-soc
chmod +x premanterminal-soc.sh
./premanterminal-soc.sh --help
```

Opsional, pasang ke PATH agar bisa dipanggil dari mana saja:

```bash
sudo install -m 755 premanterminal-soc.sh /usr/local/bin/premanterminal-soc
premanterminal-soc --list
```

Cek tool apa saja yang sudah terpasang:

```bash
./premanterminal-soc.sh --list
```

## Penggunaan

```text
premanterminal-soc.sh [opsi] -m <modul[,modul...]>
premanterminal-soc.sh [opsi] -a
```

| Opsi | Keterangan |
|---|---|
| `-m, --module <daftar>` | Modul yang dijalankan, pisahkan dengan koma |
| `-a, --all` | Jalankan semua modul |
| `-t, --target <host>` | Target (IP / domain / URL) untuk modul yang butuh target |
| `-i, --interface <if>` | Interface untuk `capture` (default: otomatis dari default route) |
| `-d, --duration <detik>` | Durasi `capture` (default: `30`) |
| `-o, --output <dir>` | Folder dasar laporan (default: `~/result-soc`) |
| `--json` | Tulis juga event NDJSON (`events_<ts>.ndjson`) untuk SIEM |
| `--update-baseline` | Modul `baseline`: terima kondisi saat ini sebagai baseline baru |
| `--scan-path <daftar>` | Path untuk `malware` / `trivy`, pisahkan dengan koma (default malware: `/tmp,/var/tmp,/dev/shm,~`; trivy: `/`) |
| `--yara-rules <file>` | Modul `malware`: jalankan juga YARA dengan file rules ini |
| `--eve-log <file>` | Modul `ids`: `eve.json` Suricata (default: `/var/log/suricata/eve.json`) |
| `--hours <n>` | Jendela waktu untuk `ids` dan untuk `logs` bila membaca journald (default: `24`) |
| `--webhook <url>` | POST alert JSON `{"text": ...}` (kompatibel Slack). Lebih baik pakai variabel `SOC_WEBHOOK_URL` |
| `--discord <url>` | Kirim alert ke webhook Discord. Lebih baik pakai variabel `SOC_DISCORD_WEBHOOK_URL` |
| `--telegram` | Kirim alert ke Telegram |
| `--notify-on <warn\|fail>` | `warn` (default): alert bila exit code ≥ 1. `fail`: hanya bila exit code 2 |
| `--list` | Tampilkan modul beserta status tool terpasang |
| `--no-color` | Matikan warna (juga menghormati variabel `NO_COLOR`) |
| `-V, --version` | Tampilkan versi dan lisensi |
| `-h, --help` | Tampilkan bantuan |

Variabel lingkungan:

| Variabel | Fungsi |
|---|---|
| `SOC_OUTPUT_DIR` | Mengganti folder dasar laporan tanpa `-o` |
| `SOC_WEBHOOK_URL` | URL webhook kompatibel Slack untuk alert (URL rahasia tidak masuk history shell) |
| `SOC_DISCORD_WEBHOOK_URL` | URL webhook Discord untuk alert |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Alert Telegram (`--telegram`) |
| `ABUSEIPDB_API_KEY`, `VT_API_KEY` | Modul `intel` (salah satu cukup) |

### Format target (`-t`)

Target bisa berupa **IP** atau **domain**. URL lengkap hanya cocok untuk modul tertentu, karena nilai `-t` diteruskan apa adanya ke tool masing-masing.

| Modul | IP | Domain | URL (`https://...`) | Catatan |
|---|:---:|:---:|:---:|---|
| `portscan`, `vuln` (nmap) | ✔ | ✔ | ✖ | nmap tidak mengenali skema `http(s)://` |
| `web` (nikto), `nuclei` | ✔ | ✔ | ✔ | URL boleh memuat port dan path |
| `ssl` (sslscan) | ✔ | ✔ | ✖ | Port lain: `host:port`, misalnya `example.com:8443` |
| `dns` | ✔ | ✔ | ✔ | Skema, port, dan path dipotong otomatis menjadi hostname |
| `trivy`, `audit`, `local`, `capture`, `integrity`, `logs`, `malware`, `ids`, `intel`, `baseline` | – | – | – | Tidak memerlukan `-t` |

> Saat memakai `-a` (semua modul), gunakan **IP atau domain**, bukan URL, supaya `portscan`, `vuln`, dan `ssl` tidak gagal.

#### Contoh baris perintah

```bash
# Pakai IP
./premanterminal-soc.sh -m portscan,vuln -t 192.168.1.10

# Pakai domain
./premanterminal-soc.sh -m portscan,ssl,dns -t example.com

# Web scan dengan URL (boleh memuat port atau path)
./premanterminal-soc.sh -m web -t https://example.com
./premanterminal-soc.sh -m web -t http://192.168.1.10:8080

# SSL pada port selain 443
./premanterminal-soc.sh -m ssl -t example.com:8443

# Tanpa target: cek host sendiri
sudo ./premanterminal-soc.sh -m local,audit

# Semua modul (IP/domain, bukan URL)
sudo ./premanterminal-soc.sh -a -t example.com

# Deteksi & monitoring (sisi host, tanpa target)
sudo ./premanterminal-soc.sh -m baseline                      # run pertama membuat baseline, berikutnya membandingkan
sudo ./premanterminal-soc.sh -m integrity,logs,baseline --json
sudo ./premanterminal-soc.sh -m malware --scan-path /var/www,/tmp --yara-rules rules.yar
sudo ./premanterminal-soc.sh -m ids --hours 6 --json
ABUSEIPDB_API_KEY=xxxx ./premanterminal-soc.sh -m intel
./premanterminal-soc.sh -m nuclei -t https://example.com
```

> Untuk latihan, `scanme.nmap.org` disediakan proyek nmap untuk pemindaian ringan. Untuk target lain, pastikan Anda memiliki izin tertulis (lihat [Disclaimer](#disclaimer--etika-penggunaan)).

## Modul

**Assessment**

| Modul | Fungsi | Butuh `--target` | Perintah inti |
|---|---|:---:|---|
| `portscan` | Port scan & deteksi versi service | ✔ | `nmap -sV -T4 --top-ports 1000 --reason` |
| `vuln` | Vulnerability scan via NSE | ✔ | `nmap -sV --script vuln -T4` |
| `web` | Scan web server | ✔ | `nikto -maxtime 600s` |
| `ssl` | Audit konfigurasi SSL/TLS | ✔ | `sslscan` |
| `dns` | Record A/AAAA/MX/NS/TXT + WHOIS | ✔ | `dig`, `whois` |
| `nuclei` | Vulnerability scan berbasis template (medium/high/critical) | ✔ | `nuclei -severity medium,high,critical` |
| `trivy` | CVE yang diketahui pada paket terpasang (HIGH/CRITICAL) | | `trivy rootfs --scanners vuln` |
| `audit` | Audit hardening sistem lokal | | `lynis audit system --quick` |

**Deteksi & monitoring**

| Modul | Fungsi | Perintah inti |
|---|---|---|
| `local` | Triage host: port listening, koneksi, login gagal, proses, cron, SUID | `ss`, `last`, `ps`, `find` |
| `capture` | Capture trafik + statistik protokol/percakapan | `tshark -a duration:N` |
| `integrity` | Cek rootkit, file paket, integritas file + indikator persistence | `rkhunter`, `chkrootkit`, `debsums`, `aide`, `auditctl` |
| `logs` | Analisis log autentikasi: brute force, login dari IP publik, gagal sudo, akun baru, fail2ban | `grep`/`journalctl`, `fail2ban-client` |
| `malware` | Scan malware pada path pilihan, YARA opsional | `clamscan`, `yara` |
| `ids` | Ringkas alert Suricata (dan keluarkan sebagai event NDJSON) | `jq` pada `eve.json` |
| `intel` | Reputasi IP publik dari koneksi established | `curl` → AbuseIPDB / VirusTotal |
| `baseline` | Diff port, user, file SUID, cron, SSH key, unit aktif terhadap baseline tersimpan | `ss`, `find`, `diff` |

> Modul yang butuh target akan **di-SKIP** jika `-t` tidak diberikan, sehingga `-a` tanpa target tetap aman dijalankan untuk modul lokal saja.
> `audit`, `capture`, dan sebagian besar modul deteksi paling lengkap bila dijalankan dengan `sudo`. `-a` menjalankan semuanya; `trivy`, `malware`, dan `nuclei` bisa memakan waktu lama.

## Modul deteksi & monitoring

Tiap modul mencetak output mentah plus penanda `KEY=value` yang diubah script menjadi status dan hasil satu baris. Aturannya sengaja sederhana dan dicantumkan di sini supaya jelas arti sebuah WARN.

| Modul | Yang diperiksa | WARN jika |
|---|---|---|
| `integrity` | `rkhunter --check`, `chkrootkit -q`, `debsums -s`, `aide --check`, ringkasan `auditd` (informasi saja), plus **heuristik persistence**: `/etc/ld.so.preload` tidak kosong, inventaris `authorized_keys`, unit di `/etc/systemd/system` dan file cron yang berubah dalam 7 hari terakhir | warning rkhunter, `INFECTED` chkrootkit, file paket berubah, entri AIDE added/removed/changed, atau ada heuristik persistence yang terpicu (jumlah > 0) |
| `logs` | Login gagal per IP sumber, user tidak valid, login diterima, aktivitas sudo, akun baru, `fail2ban-client status` | ada IP dengan ≥ 10 kegagalan, login diterima dari IP **publik**, ≥ 3 kegagalan sudo, atau ada akun baru |
| `malware` | `clamscan -r` pada path scan; YARA bila `--yara-rules` diberikan | ada deteksi ClamAV atau match YARA (error scanner seperti signature hilang = FAIL) |
| `ids` | Event `alert` Suricata dalam `--hours` terakhir: per severity, signature teratas, sumber teratas | ada alert severity 1 atau 2. Butuh akses baca `eve.json` (biasanya `sudo`) |
| `nuclei` | Temuan template | ada temuan severity medium ke atas |
| `trivy` | `trivy rootfs` pada `/` (atau `--scan-path`) | ada CVE HIGH/CRITICAL (run pertama mengunduh database kerentanan, jadi butuh internet) |

> `logs` membaca `/var/log/auth.log` (seluruh file) bila bisa dibaca, jika tidak memakai journald selama `--hours` terakhir. Cek persistence dan tes "IP publik" adalah **heuristik**: siap-siap menyesuaikannya, dan verifikasi setiap WARN pada output mentah.

### Baseline & diff

Kerja SOC sebagian besar soal *perubahan*, jadi `baseline` membandingkan host dengan snapshot yang disimpan sebelumnya:

1. **Run pertama** membuat `<base>/baseline/snapshot.txt` dan melapor PASS (`baseline created`).
2. **Run berikutnya** membandingkan kondisi saat ini dan menampilkan item yang bertambah (`+`) dan hilang (`-`). Setiap perbedaan = WARN.
3. Bila perubahan memang diharapkan (service baru, user baru), jalankan sekali dengan `--update-baseline` untuk menerimanya.

Snapshot mencakup port TCP/UDP listening, entri `/etc/passwd`, file SUID, file cron (hash), entri `authorized_keys` SSH (hash), unit systemd yang enabled, dan `/etc/ld.so.preload`.

```bash
sudo ./premanterminal-soc.sh -m baseline                    # buat
sudo ./premanterminal-soc.sh -m baseline                    # bandingkan (exit 1 bila ada perubahan)
sudo ./premanterminal-soc.sh -m baseline --update-baseline  # terima kondisi saat ini
```

> Selalu jalankan `baseline` dengan **hak akses yang sama** (pakai `sudo`), kalau tidak file yang tidak terbaca user akan mengubah diff. Port listening sementara (misalnya port UDP acak) bisa menimbulkan noise.

### Threat intel & API key

`intel` mengambil IP publik dari koneksi established (maksimal 20) lalu menanyakannya ke AbuseIPDB (confidence score ≥ 50 ditandai) dan/atau VirusTotal (≥ 1 engine malicious ditandai; dibatasi 4 IP per run demi tier gratis). Modul di-SKIP bila tidak ada key. Key dibaca **hanya dari environment** dan diteruskan ke `curl` lewat stdin, sehingga tidak muncul di daftar proses maupun laporan.

```bash
export ABUSEIPDB_API_KEY=...      # https://www.abuseipdb.com/api
export VT_API_KEY=...             # https://www.virustotal.com
sudo -E ./premanterminal-soc.sh -m intel
```

## Alert (webhook / Discord / Telegram)

Saat run berakhir dengan WARN atau FAIL, script bisa mengirim pesan singkat (jumlah, modul WARN/FAIL beserta hasil satu barisnya, dan path laporan).

```bash
# Incoming webhook kompatibel Slack (juga Mattermost / Rocket.Chat)
export SOC_WEBHOOK_URL="https://hooks.slack.com/services/XXX/YYY/ZZZ"
sudo -E ./premanterminal-soc.sh -m local,logs,baseline --no-color

# Discord (Server Settings → Integrations → Webhooks → New Webhook → Copy Webhook URL)
export SOC_DISCORD_WEBHOOK_URL="https://discord.com/api/webhooks/<id>/<token>"
sudo -E ./premanterminal-soc.sh -m local,logs,baseline --no-color

# Telegram
export TELEGRAM_BOT_TOKEN="123456:ABC..." TELEGRAM_CHAT_ID="123456789"
sudo -E ./premanterminal-soc.sh -m local,logs,baseline --telegram --notify-on fail
```

- Ketiga kanal berdiri sendiri dan bisa dikombinasikan (`--telegram` bersama variabel webhook).
- **Discord vs Telegram**: Discord hanya butuh URL webhook (tanpa bot, tanpa chat ID); Telegram butuh token bot dan chat ID. Pesan Discord dibatasi 2000 karakter sehingga pesan panjang dipotong, dan mention dimatikan (`allowed_mentions` kosong) supaya output scan tidak bisa mem-ping `@everyone`.
- `--notify-on warn` (default) mengirim alert pada exit code ≥ 1; `--notify-on fail` hanya pada exit code 2.
- Tidak ada yang dikirim untuk run bersih maupun run yang dihentikan. Pengiriman gagal hanya menampilkan peringatan dan **tidak mengubah exit code**.
- URL dan token diteruskan ke `curl` lewat stdin (bukan di command line). Pakai variabel lingkungan, bukan `--webhook` / `--discord`, supaya URL tidak tersimpan di history shell.
- Siapa pun yang memegang URL webhook bisa mengirim pesan ke kanal Anda: perlakukan seperti password dan ganti bila bocor.

## Struktur output

Setiap run menulis ke `<base>/<TAHUN>-<BULAN>-<NamaBulan>/`. Alurnya: cek folder dasar (default `~/result-soc`) → buat bila belum ada → cek folder bulan di dalamnya → buat bila belum ada → semua hasil ditulis di situ.

```text
~/result-soc/
└── 2026-12-December/
    ├── portscan_20261211_143000.txt
    ├── portscan_20261211_143000.html
    ├── ssl_20261211_143009.txt
    ├── ssl_20261211_143009.html
    ├── local_20261211_143013.txt
    ├── local_20261211_143013.html
    ├── events_20261211_143000.ndjson     ← hanya dengan --json
    ├── summary_20261211_143000.txt       ← ringkasan teks satu run
    └── summary_20261211_143000.html      ← ringkasan satu run
~/result-soc/baseline/
└── snapshot.txt                          ← disimpan modul baseline (tidak per bulan)
```

Folder `baseline/` berada di samping folder bulan sehingga tetap ada saat bulan berganti. Format: `<TAHUN>-<BULAN 2 digit>-<NamaBulan>` (nama bulan dalam bahasa Inggris: January … December) dan `<jenis>_<YYYYMMDD_HHMMSS>.<ext>`.

**Dijalankan dengan `sudo`:** folder dasar default diambil dari home user yang memanggil (`SUDO_USER`), bukan `/root`, dan folder/file yang dibuat di-`chown` kembali ke user tersebut. Jika folder tidak bisa dibuat atau tidak bisa ditulis, script menampilkan error yang jelas dan keluar dengan kode `73`.

## Laporan HTML

`summary_*.html` menampilkan kartu ringkasan (modul, pass, warn, fail, skip, durasi, exit code), progress bar bertumpuk (hijau = pass, kuning = warn, merah = fail), tabel durasi per modul dengan tautan ke laporan masing-masing, dan output lengkap yang bisa dilipat. Tema gelap/terang mengikuti pengaturan sistem, dan file bersifat mandiri (tanpa CDN), sehingga aman dibuka offline.

<div align="center">
<img src="report-preview.svg" alt="Pratinjau laporan HTML summary" width="900">
</div>

Buka dengan:

```bash
xdg-open ~/result-soc/2026-12-December/summary_*.html
```

## SIEM / output JSON

Dengan `--json`, script menulis juga `events_<ts>.ndjson` (satu objek JSON per baris) ke folder bulan. Collector apa pun yang membaca JSON lines (Filebeat, Wazuh, Splunk Universal Forwarder, Fluent Bit, dll.) bisa mengingest-nya.

Setiap modul menghasilkan satu event `module_result`, modul `ids` juga mengeluarkan satu event `ids_alert` per alert Suricata (50 terbaru), dan run ditutup dengan satu event `run_summary`:

```json
{"timestamp":"2026-12-11T14:30:09+07:00","event":"module_result","run_id":"20261211_143000","version":"1.2.0","host":"kali","module":"ssl","target":"example.com","status":"WARN","exit_code":0,"duration_s":9,"findings":2,"summary":"2 weak configurations","note":null,"report":"/home/user/result-soc/2026-12-December/ssl_20261211_143009.txt"}
{"timestamp":"2026-12-11T14:30:12+07:00","event":"ids_alert","run_id":"20261211_143000","version":"1.2.0","host":"kali","alert_time":"2026-12-11T14:12:03.512345+0700","severity":1,"src_ip":"203.0.113.9","dest_ip":"10.0.0.5","signature":"ET SCAN Nmap Scripting Engine User-Agent Detected"}
{"timestamp":"2026-12-11T14:30:14+07:00","event":"run_summary","run_id":"20261211_143000","version":"1.2.0","host":"kali","target":"example.com","modules":3,"pass":2,"warn":1,"fail":0,"skip":0,"duration_s":14,"interrupted":false,"exit_code":1}
```

| Field | Arti |
|---|---|
| `timestamp` | Waktu event (ISO-8601) |
| `run_id` | Timestamp run (`YYYYMMDD_HHMMSS`), sama untuk semua event dalam satu run |
| `host` / `target` | Mesin yang menjalankan script / target scan (`null` untuk modul lokal) |
| `module`, `status` | Nama modul dan `PASS` / `WARN` / `FAIL` / `SKIP` |
| `exit_code` | Exit code tool yang dijalankan (`null` bila di-skip) |
| `duration_s`, `findings`, `summary`, `note` | Durasi, jumlah temuan, hasil singkat, catatan tambahan |
| `report` | Path ke output mentah `.txt` (`null` bila di-skip) |

Event `ids_alert` membawa `alert_time`, `severity` (1 = tinggi), `src_ip`, `dest_ip`, dan `signature`, plus `run_id`, `host`, dan `version` yang sama.

## Logika status

| Status | Arti |
|---|---|
| ✔ **PASS** | Tool selesai (exit code 0) dan tidak ada temuan menurut aturan sederhana |
| ⚠ **WARN** | Tool selesai, tetapi ada indikasi temuan |
| ✖ **FAIL** | Tool keluar dengan exit code ≠ 0 |
| ○ **SKIP** | Tool belum terpasang atau target belum diberikan |

Terminal, `summary_*.html`, dan `summary_*.txt` menghitung PASS, WARN, FAIL, dan SKIP secara terpisah. **"Checks passed" hanya menghitung PASS**: WARN dan FAIL tidak pernah dihitung lulus, dan SKIP tidak ikut dalam total.

Indikator WARN per modul:

| Modul | WARN jika |
|---|---|
| `vuln` | Ada kata `VULNERABLE` di output nmap |
| `web` | Ada temuan bertanda OSVDB/CVE, header keamanan, versi usang, dan sejenisnya |
| `ssl` | Terdeteksi SSLv2/v3, TLS 1.0/1.1 aktif, sertifikat self-signed atau kedaluwarsa |
| `audit` | Lynis melaporkan satu atau lebih warning |
| `local` | Login gagal SSH ≥ 10 |
| `nuclei`, `trivy`, `integrity`, `logs`, `malware`, `ids`, `intel`, `baseline` | Lihat [Modul deteksi & monitoring](#modul-deteksi--monitoring) |

> ⚠️ Aturan di atas adalah **indikator awal berbasis pola teks**, bukan pengganti analisis manual. Selalu verifikasi temuan pada output mentah.

## Exit code

| Kode | Arti |
|---:|---|
| `0` | Semua modul PASS atau SKIP |
| `1` | Minimal satu modul WARN |
| `2` | Minimal satu modul FAIL (FAIL menang atas WARN) |
| `64` | Kesalahan penggunaan (opsi salah, modul tidak dikenal, tidak ada modul dipilih) |
| `73` | Folder output tidak bisa dibuat atau ditulis |
| `130` | Dihentikan dengan Ctrl+C / SIGTERM (hasil sementara tetap disimpan) |

Contoh bereaksi terhadap hasilnya di script:

```bash
premanterminal-soc -m local,audit --no-color --json
case $? in
  0) echo "bersih" ;;
  1) echo "ada warning" ;;
  2) echo "ada kegagalan" ;;
esac
```

## Contoh skenario

```bash
# Triage cepat host ini (tanpa target)
sudo ./premanterminal-soc.sh -m local,audit

# Pemeriksaan satu server milik sendiri
./premanterminal-soc.sh -m portscan,ssl,dns -t 192.168.1.10

# Semua modul, capture 60 detik di eth0
sudo ./premanterminal-soc.sh -a -t example.com -i eth0 -d 60

# Simpan laporan ke lokasi lain, tanpa warna, dengan event SIEM (cocok untuk log CI)
./premanterminal-soc.sh -m local -o /var/log/soc --no-color --json

# "Ada yang berubah sejak kemarin?" (baseline diff + log autentikasi + persistence)
sudo ./premanterminal-soc.sh -m baseline,logs,integrity

# Cek siapa yang berhubungan dengan host ini dan apakah IP-nya punya reputasi buruk
sudo -E ABUSEIPDB_API_KEY=xxxx ./premanterminal-soc.sh -m local,intel

# Tinjau alert Suricata 6 jam terakhir dan teruskan ke SIEM
sudo ./premanterminal-soc.sh -m ids --hours 6 --json

# Dugaan kompromi: integritas + malware di web root + alert Telegram bila gagal
sudo -E ./premanterminal-soc.sh -m integrity,malware,logs --scan-path /var/www --telegram --notify-on fail
```

## Penjadwalan (cron)

Run deteksi harian pukul 06:00 (triage host, log, integritas, dan baseline diff) yang mencatat alert bila exit code tidak nol dan juga bisa mendorong ke webhook/Telegram. Simpan sebagai `/usr/local/bin/soc-daily.sh`:

```bash
#!/usr/bin/env bash
export SOC_WEBHOOK_URL="https://hooks.example/path-rahasia-anda"   # opsional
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

Jadwal lain yang berguna (taruh di crontab root, jadi tidak perlu `sudo`):

```cron
# tiap 15 menit: ringkas alert Suricata 1 jam terakhir ke NDJSON untuk SIEM
*/15 * * * * /usr/local/bin/premanterminal-soc -m ids --hours 1 --json --no-color -o /var/log/soc >/dev/null 2>&1
# Minggu 03:00: scan malware pada web root
0 3 * * 0 /usr/local/bin/premanterminal-soc -m malware --scan-path /var/www --no-color -o /var/log/soc >> /var/log/soc/cron.log 2>&1
```

Pastikan `/var/log/soc` sudah ada sebelum cron pertama berjalan (`sudo mkdir -p /var/log/soc`), karena redirect terjadi sebelum script sempat membuatnya. Karena output di-redirect (bukan TTY), spinner otomatis diganti baris *heartbeat* setiap 15 detik agar log tetap bersih. Untuk versi satu baris, `... || mail -s "SOC alert" you@example.com` juga bisa, karena exit code non-nol apa pun akan memicunya.

## Troubleshooting

| Gejala | Solusi |
|---|---|
| `SKIP tool ... not installed` | Pasang paketnya, lihat tabel [Persyaratan](#persyaratan) |
| `lynis`/`tshark` hasilnya terbatas atau gagal | Jalankan dengan `sudo` |
| `bad interpreter` / script tidak bisa dieksekusi | `chmod +x premanterminal-soc.sh`, atau jalankan dengan `bash premanterminal-soc.sh` |
| Login gagal selalu `0` di Kali | Kali modern memakai journald; jalankan dengan `sudo` agar log bisa dibaca |
| Karakter spinner tampak aneh | Gunakan terminal berfont Unicode, atau tambahkan `--no-color` untuk output polos |
| `malware` FAIL dengan `LibClamAV Error` | Signature belum ada: `sudo freshclam` |
| `ids` di-skip: `eve.json not readable` | Pasang/aktifkan Suricata, beri `--eve-log <file>`, atau jalankan dengan `sudo` |
| `intel` di-skip | Export `ABUSEIPDB_API_KEY` dan/atau `VT_API_KEY` (pakai `sudo -E` agar tetap terbawa) |
| `baseline` WARN setiap run | Selalu jalankan dengan hak akses yang sama; cek baris `+`/`-` untuk item noise seperti port UDP acak |
| `integrity` menampilkan "not installed" | Tool opsional: `sudo apt install rkhunter chkrootkit debsums aide auditd` |
| `AIDE` error soal database | Inisialisasi sekali: `sudo aideinit` |
| Alert tidak diterima | Pengiriman gagal mencetak `Webhook/Discord/Telegram alert failed (HTTP ...)`; cek URL/token dan apakah `curl` bisa menjangkau endpoint |
| Exit code `73` | Folder output tidak bisa dibuat/ditulis; cek path dan permission, atau pakai `-o <dir>` |
| Exit code `1` atau `2` di cron | Wajar: ada WARN / FAIL. Cek `summary_*.txt` di folder bulan |

## Apakah ini SOC? Cakupan & batasan

**Jawaban singkat: bukan, tidak sebagai SOC berdiri sendiri.** SOC adalah *orang + proses + teknologi*, dan script ini hanya menyentuh sebagian kecil sisi teknologi. Deskripsi yang paling pas: **toolkit deteksi & triage berbasis host** ("SOC-lite" untuk satu host atau lab) yang membantu analis dan menyuplai data ke stack SOC yang sebenarnya.

| Aspek SOC | Kondisi di toolkit ini |
|---|---|
| Monitoring 24/7 | **Tidak ada.** Hanya memeriksa saat dijalankan (cron paling cepat tiap beberapa menit). Serangan yang mulai dan selesai di antara dua run tidak terlihat. |
| Deteksi real-time | **Tidak ada.** Yang real-time adalah Suricata, auditd, atau Wazuh sebagai service. Script ini hanya *merangkum* outputnya. |
| Kumpul log terpusat (SIEM) | **Tidak ada.** Menghasilkan NDJSON untuk di-ingest SIEM, tetapi bukan SIEM. |
| Korelasi lintas sumber | **Tidak ada.** Tiap modul berdiri sendiri; tidak ada korelasi antar host atau jenis log. |
| Triage & respons insiden | **Tidak ada.** Alert hanya notifikasi satu arah: tanpa ticketing, eskalasi, playbook, atau containment. |
| Tuning & false positive | **Minimal.** Aturan WARN berupa heuristik sederhana, dan tidak ada mekanisme allow-list. |
| Cakupan | Satu host per run. Tidak ada agent untuk banyak endpoint. |
| Orang & jam jaga | Tidak ada. |

Yang *memang* diberikan: assessment (nmap, nuclei, trivy), cek integritas dan persistence, analisis log autentikasi, baseline diff, ringkasan alert IDS, lookup threat intel, exit code bermakna, dan alert. Itu semua pekerjaan analis SOC, dikemas dalam satu script.

**Batasan lain**

- **Log Zeek tidak di-parse** (hanya `eve.json` Suricata). Log JSON Zeek bisa langsung diingest SIEM Anda.
- **Tidak ada integrasi OpenVAS/Greenbone.** Gunakan `nuclei`, `vuln`, dan `trivy` di sini, atau jalankan scanner penuh secara terpisah.
- **Semua aturan WARN adalah heuristik sederhana**, dan `intel` hanya mencerminkan apa yang diketahui layanan reputasi. Selalu verifikasi pada output mentah.

### Penamaan dan positioning

Hindari menampilkan proyek ini sebagai "sebuah SOC" begitu saja; pembaca yang berpengalaman akan menilainya dengan definisi di atas. Framing yang lebih jujur:

- **"SOC toolkit" / "SOC-lite"**: toolkit untuk analis atau lab, bukan SOC itu sendiri.
- **"Host-based detection & triage toolkit"**: paling akurat secara teknis.
- **"Blue-team toolkit"**: lebih umum dan menjanjikan lebih sedikit.

### Mendekati SOC sungguhan

Menambah modul saja tidak cukup; arsitekturnya yang harus berubah:

1. **Pasang SIEM**: Wazuh (manager + agent) atau Elastic, dan jadikan NDJSON script ini salah satu sumber datanya.
2. **Jalankan Suricata sebagai service** untuk deteksi jaringan real-time (modul `ids` lalu merangkumnya).
3. **Tulis playbook**: bila alert X muncul, siapa yang cek, apa langkahnya, dan kapan dieskalasi.
4. **Tambah ticketing** (TheHive, atau minimal issue tracker) supaya tiap alert punya pemilik dan status.

## Disclaimer & etika penggunaan

Toolkit ini membungkus tool keamanan yang dapat mengirim trafik aktif ke target. **Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis dari pemiliknya.** Pemindaian tanpa izin dapat melanggar hukum di banyak yurisdiksi. Penulis dan kontributor tidak bertanggung jawab atas penyalahgunaan maupun dampak dari penggunaan program ini.

## Kontribusi

Pull request dan issue sangat diterima.

1. Fork repo ini dan buat branch: `git checkout -b fitur/nama-fitur`
2. Pastikan script lolos pengecekan syntax: `bash -n premanterminal-soc.sh` (disarankan juga `shellcheck premanterminal-soc.sh`)
3. Untuk modul baru, tambahkan: entri di `MODULES`, `DESC`, `NEEDS`, fungsi `mod_<nama>`, dan aturan di `analyze()`
4. Modul melaporkan temuan lewat baris penanda `FINDING_<NAMA>=<angka>` (dijumlahkan `sum_findings`) plus penanda informasi `KEY=value` yang dibaca dengan `kv`; ikuti konvensi itu, dan tambahkan entri `precheck` bila modul butuh lebih dari sekadar tool (file, API key)
5. Jaga kontrak exit code (0/1/2) dan field NDJSON tetap stabil; dokumentasikan perubahan di sini dan di `README.md`
6. Kirim pull request dengan deskripsi singkat

## Lisensi

Proyek ini dirilis di bawah **[GNU General Public License v3.0 atau yang lebih baru (GPL-3.0-or-later)](https://github.com/premanterminal/premanterminal-soc/blob/main/LICENSE)**.

```text
Copyright (C) 2026 premanterminal

Program ini adalah perangkat lunak bebas: Anda dapat mendistribusikan ulang
dan/atau memodifikasinya di bawah ketentuan GNU General Public License
sebagaimana diterbitkan oleh Free Software Foundation, baik versi 3 dari
Lisensi, atau (sesuai pilihan Anda) versi yang lebih baru.

Program ini didistribusikan dengan harapan bermanfaat, tetapi TANPA JAMINAN
APA PUN; bahkan tanpa jaminan tersirat tentang KELAYAKAN JUAL atau
KESESUAIAN UNTUK TUJUAN TERTENTU. Lihat GNU General Public License untuk
detail lebih lanjut.
```

Teks lengkap lisensi ada di berkas [`LICENSE`](LICENSE).
