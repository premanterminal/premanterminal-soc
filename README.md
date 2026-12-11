<div align="center">

# premanterminal-soc

**Toolkit Security Operations Center (SOC) satu-file untuk Kali Linux.**
Jalankan scan & triage per modul atau sekaligus, dengan output terminal berwarna, spinner, dan laporan **TXT + HTML** bergaya k6.

[![License: GPL v3+](https://img.shields.io/badge/License-GPL--3.0--or--later-blue.svg)](https://github.com/premanterminal/premanterminal-scanner/blob/main/LICENSE)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Kali%20Linux%20%7C%20Debian-557C94?logo=kalilinux&logoColor=white)
![Version](https://img.shields.io/badge/version-1.0.0-7d6bff)

<img src="docs/demo-terminal.svg" alt="Contoh menjalankan premanterminal-soc.sh" width="900">

</div>

---

## Daftar isi

- [Fitur](#fitur)
- [Persyaratan](#persyaratan)
- [Instalasi](#instalasi)
- [Penggunaan](#penggunaan)
  - [Format target (`-t`)](#format-target--t)
- [Modul](#modul)
- [Struktur output](#struktur-output)
- [Laporan HTML](#laporan-html)
- [Logika status](#logika-status)
- [Contoh skenario](#contoh-skenario)
- [Penjadwalan (cron)](#penjadwalan-cron)
- [Troubleshooting](#troubleshooting)
- [Disclaimer & etika penggunaan](#disclaimer--etika-penggunaan)
- [Kontribusi](#kontribusi)
- [Lisensi](#lisensi)

## Fitur

- **Satu script, banyak modul**: port scan, vulnerability scan, web scan, audit SSL/TLS, DNS/WHOIS, audit hardening (lynis), triage host lokal, dan capture trafik.
- **Per modul atau semua**: `-m portscan,ssl` atau `-a`.
- **Folder laporan otomatis per bulan**: dibuat sekali bila belum ada, contoh `2026-12-Desember/`.
- **Nama file konsisten**: `jenis_timestamp`, misalnya `portscan_20261211_143000.txt`.
- **Output ganda**: `.txt` mentah + `.html` per modul + `summary_*.html` untuk keseluruhan run.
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

Instal semuanya sekaligus:

```bash
sudo apt update
sudo apt install -y nmap nikto sslscan dnsutils whois lynis tshark iproute2
```

## Instalasi

```bash
git clone https://github.com/premanterminal/premanterminal-scanner.git
cd premanterminal-scanner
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
| `-o, --output <dir>` | Folder dasar laporan (default: `~/soc-reports`) |
| `--list` | Tampilkan modul beserta status tool terpasang |
| `--no-color` | Matikan warna (juga menghormati variabel `NO_COLOR`) |
| `-V, --version` | Tampilkan versi dan lisensi |
| `-h, --help` | Tampilkan bantuan |

Variabel lingkungan: `SOC_OUTPUT_DIR` untuk mengganti folder dasar laporan tanpa flag `-o`.

### Format target (`-t`)

Target bisa berupa **IP** atau **domain**. URL lengkap hanya cocok untuk modul tertentu, karena nilai `-t` diteruskan apa adanya ke tool masing-masing.

| Modul | IP | Domain | URL (`https://...`) | Catatan |
|---|:---:|:---:|:---:|---|
| `portscan`, `vuln` (nmap) | ✔ | ✔ | ✖ | nmap tidak mengenali skema `http(s)://` |
| `web` (nikto) | ✔ | ✔ | ✔ | URL boleh memuat port dan path |
| `ssl` (sslscan) | ✔ | ✔ | ✖ | Port lain: `host:port`, misalnya `example.com:8443` |
| `dns` | ✔ | ✔ | ✔ | Skema, port, dan path dipotong otomatis menjadi hostname |
| `local`, `audit`, `capture` | – | – | – | Tidak memerlukan `-t` |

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
```

> Untuk latihan, `scanme.nmap.org` disediakan proyek nmap untuk pemindaian ringan. Untuk target lain, pastikan Anda memiliki izin tertulis (lihat [Disclaimer](#disclaimer--etika-penggunaan)).

## Modul

| Modul | Fungsi | Butuh `--target` | Perintah inti |
|---|---|:---:|---|
| `portscan` | Port scan & deteksi versi service | ✔ | `nmap -sV -T4 --top-ports 1000 --reason` |
| `vuln` | Vulnerability scan via NSE | ✔ | `nmap -sV --script vuln -T4` |
| `web` | Scan web server | ✔ | `nikto -maxtime 600s` |
| `ssl` | Audit konfigurasi SSL/TLS | ✔ | `sslscan` |
| `dns` | Record A/AAAA/MX/NS/TXT + WHOIS | ✔ | `dig`, `whois` |
| `audit` | Audit hardening sistem lokal | | `lynis audit system --quick` |
| `local` | Triage host: port listening, koneksi, login gagal, proses, cron, SUID | | `ss`, `last`, `ps`, `find` |
| `capture` | Capture trafik + statistik protokol/percakapan | | `tshark -a duration:N` |

> Modul yang butuh target akan **di-SKIP** jika `-t` tidak diberikan, sehingga `-a` tanpa target tetap aman dijalankan untuk modul lokal saja.
> `audit` dan `capture` paling lengkap bila dijalankan dengan `sudo`.

## Struktur output

Setiap run menulis ke folder bulan berjalan. Folder dibuat otomatis hanya jika belum ada.

```text
~/soc-reports/
└── 2026-12-Desember/
    ├── portscan_20261211_143000.txt
    ├── portscan_20261211_143000.html
    ├── ssl_20261211_143009.txt
    ├── ssl_20261211_143009.html
    ├── local_20261211_143013.txt
    ├── local_20261211_143013.html
    └── summary_20261211_143000.html     ← ringkasan satu run
```

Format: `<TAHUN>-<BULAN 2 digit>-<NamaBulan>` (Januari … Desember) dan `<jenis>_<YYYYMMDD_HHMMSS>.<ext>`.

## Laporan HTML

`summary_*.html` menampilkan kartu ringkasan, progress bar checks, tabel durasi per modul dengan tautan ke laporan masing-masing, dan output lengkap yang bisa dilipat. Tema gelap/terang mengikuti pengaturan sistem, dan file bersifat mandiri (tanpa CDN), sehingga aman dibuka offline.

<div align="center">
<img src="docs/report-preview.svg" alt="Pratinjau laporan HTML summary" width="900">
</div>

Buka dengan:

```bash
xdg-open ~/soc-reports/2026-12-Desember/summary_*.html
```

## Logika status

| Status | Arti |
|---|---|
| ✔ **PASS** | Tool selesai (exit code 0) dan tidak ada temuan menurut aturan sederhana |
| ⚠ **WARN** | Tool selesai, tetapi ada indikasi temuan |
| ✖ **FAIL** | Tool keluar dengan exit code ≠ 0 |
| ○ **SKIP** | Tool belum terpasang atau target belum diberikan |

Indikator WARN per modul:

| Modul | WARN jika |
|---|---|
| `vuln` | Ada kata `VULNERABLE` di output nmap |
| `web` | Ada temuan bertanda OSVDB/CVE, header keamanan, versi usang, dan sejenisnya |
| `ssl` | Terdeteksi SSLv2/v3, TLS 1.0/1.1 aktif, sertifikat self-signed atau kedaluwarsa |
| `audit` | Lynis melaporkan satu atau lebih warning |
| `local` | Login gagal SSH ≥ 10 |

> ⚠️ Aturan di atas adalah **indikator awal berbasis pola teks**, bukan pengganti analisis manual. Selalu verifikasi temuan pada output mentah.

## Contoh skenario

```bash
# Triage cepat host ini (tanpa target)
sudo ./premanterminal-soc.sh -m local,audit

# Pemeriksaan satu server milik sendiri
./premanterminal-soc.sh -m portscan,ssl,dns -t 192.168.1.10

# Semua modul, capture 60 detik di eth0
sudo ./premanterminal-soc.sh -a -t example.com -i eth0 -d 60

# Simpan laporan ke lokasi lain, tanpa warna (cocok untuk log CI)
./premanterminal-soc.sh -m local -o /var/log/soc --no-color
```

## Penjadwalan (cron)

Contoh triage host lokal setiap hari pukul 06:00:

```cron
0 6 * * * /usr/local/bin/premanterminal-soc -m local,audit --no-color -o /var/log/soc >> /var/log/soc/cron.log 2>&1
```

Karena output di-redirect (bukan TTY), spinner otomatis diganti baris *heartbeat* setiap 15 detik agar log tetap bersih.

## Troubleshooting

| Gejala | Solusi |
|---|---|
| `SKIP tool ... belum terpasang` | Pasang paketnya, lihat tabel [Persyaratan](#persyaratan) |
| `lynis`/`tshark` hasilnya terbatas atau gagal | Jalankan dengan `sudo` |
| `bad interpreter` / script tidak bisa dieksekusi | `chmod +x premanterminal-soc.sh`, atau jalankan dengan `bash premanterminal-soc.sh` |
| Login gagal selalu `0` di Kali | Kali modern memakai journald; jalankan dengan `sudo` agar log bisa dibaca |
| Karakter spinner tampak aneh | Gunakan terminal berfont Unicode, atau tambahkan `--no-color` untuk output polos |

## Disclaimer & etika penggunaan

Toolkit ini membungkus tool keamanan yang dapat mengirim trafik aktif ke target. **Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis dari pemiliknya.** Pemindaian tanpa izin dapat melanggar hukum di banyak yurisdiksi. Penulis dan kontributor tidak bertanggung jawab atas penyalahgunaan maupun dampak dari penggunaan program ini.

## Kontribusi

Pull request dan issue sangat diterima.

1. Fork repo ini dan buat branch: `git checkout -b fitur/nama-fitur`
2. Pastikan script lolos pengecekan syntax: `bash -n premanterminal-soc.sh` (disarankan juga `shellcheck premanterminal-soc.sh`)
3. Untuk modul baru, tambahkan: entri di `MODULES`, `DESC`, `NEEDS`, fungsi `mod_<nama>`, dan aturan di `analyze()`
4. Kirim pull request dengan deskripsi singkat

## Lisensi

Proyek ini dirilis di bawah **[GNU General Public License v3.0 atau yang lebih baru (GPL-3.0-or-later)](https://github.com/premanterminal/premanterminal-scanner/blob/main/LICENSE)**.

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
