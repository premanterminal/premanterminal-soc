#!/usr/bin/env bash
# =============================================================================
#  premanterminal-soc.sh - Security Operations Center toolkit untuk Kali Linux
#  Menjalankan modul scan/monitoring, menyimpan hasil .txt + .html (gaya k6),
#  dengan output terminal berwarna + spinner agar tidak terlihat "hang".
#
#  Repo   : https://github.com/premanterminal/premanterminal-scanner
#  Lisensi: GPL-3.0-or-later
#
#  Copyright (C) 2026 premanterminal
#  Program ini adalah perangkat lunak bebas: Anda dapat mendistribusikan ulang
#  dan/atau memodifikasinya di bawah ketentuan GNU General Public License
#  sebagaimana diterbitkan oleh Free Software Foundation, baik versi 3 dari
#  Lisensi, atau (sesuai pilihan Anda) versi yang lebih baru.
#  Program ini didistribusikan dengan harapan bermanfaat, tetapi TANPA JAMINAN
#  APA PUN; bahkan tanpa jaminan tersirat tentang KELAYAKAN JUAL atau
#  KESESUAIAN UNTUK TUJUAN TERTENTU. Lihat GNU General Public License untuk
#  detail lebih lanjut.
#
#  GUNAKAN HANYA pada sistem milik sendiri atau dengan izin tertulis.
# =============================================================================
set -uo pipefail

VERSION="1.0.0"
SCRIPT_TITLE="premanterminal-soc"
SCRIPT_NAME="$(basename "$0")"
BASE_DIR="${SOC_OUTPUT_DIR:-$HOME/soc-reports}"
TARGET=""
IFACE=""
DURATION=30
USE_COLOR=1
SELECTED=()
CHILD=""

MONTHS=(Januari Februari Maret April Mei Juni Juli Agustus September Oktober November Desember)
MODULES=(portscan vuln web ssl dns audit local capture)

declare -A DESC=(
  [portscan]="Port scan & deteksi service (nmap)"
  [vuln]="Vulnerability scan via NSE script (nmap --script vuln)"
  [web]="Web server scan (nikto)"
  [ssl]="Audit SSL/TLS (sslscan)"
  [dns]="DNS & WHOIS lookup (dig, whois)"
  [audit]="Audit hardening sistem lokal (lynis)"
  [local]="Triage host lokal: port, login gagal, proses, cron, SUID"
  [capture]="Capture trafik jaringan (tshark)"
)
declare -A NEEDS=(
  [portscan]="nmap" [vuln]="nmap" [web]="nikto" [ssl]="sslscan"
  [dns]="dig" [audit]="lynis" [local]="ss" [capture]="tshark"
)
declare -A PKG=([ss]=iproute2 [dig]=dnsutils)
declare -A NEEDS_TARGET=([portscan]=1 [vuln]=1 [web]=1 [ssl]=1 [dns]=1)

# hasil per modul
R_NAME=(); R_STATUS=(); R_DUR=(); R_METRIC=(); R_NOTE=()
METRIC=""; FINDINGS=0

# ------------------------------------------------------------------ warna ---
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
  printf '  %sSecurity Operations Center Toolkit v%s · GPL-3.0-or-later%s\n\n' "$DIM" "$VERSION" "$RST"
}

# ------------------------------------------------------------------- help ---
usage() {
  cat <<EOF
$SCRIPT_NAME v$VERSION - Premanterminal SOC toolkit (scan, triage, laporan TXT + HTML)

PENGGUNAAN
  $SCRIPT_NAME [opsi] -m <modul[,modul...]>
  $SCRIPT_NAME [opsi] -a

OPSI
  -m, --module <daftar>   Modul yang dijalankan, pisahkan dengan koma
  -a, --all               Jalankan semua modul
  -t, --target <host>     Target (IP / domain / URL) untuk modul yang butuh target
  -i, --interface <if>    Interface untuk modul capture (default: otomatis)
  -d, --duration <detik>  Durasi capture (default: $DURATION)
  -o, --output <dir>      Folder dasar laporan (default: $BASE_DIR)
      --list              Tampilkan daftar modul + status tool terpasang
      --no-color          Matikan warna
  -V, --version           Tampilkan versi dan lisensi
  -h, --help              Tampilkan bantuan ini

MODUL
EOF
  for m in "${MODULES[@]}"; do
    printf '  %-10s %s%s\n' "$m" "${DESC[$m]}" "${NEEDS_TARGET[$m]:+  [butuh --target]}"
  done
  cat <<EOF

CONTOH
  $SCRIPT_NAME --list
  $SCRIPT_NAME -m local,audit
  $SCRIPT_NAME -m portscan,ssl -t 192.168.1.10
  $SCRIPT_NAME -a -t example.com -i eth0 -d 60

HASIL
  <output>/<TAHUN>-<BULAN>-<NamaBulan>/   contoh: 2026-12-Desember/
    <modul>_<YYYYMMDD_HHMMSS>.txt         output mentah
    <modul>_<YYYYMMDD_HHMMSS>.html        laporan per modul
    summary_<YYYYMMDD_HHMMSS>.html        ringkasan seluruh run (gaya k6)

CATATAN
  - Modul audit (lynis) dan capture (tshark) paling lengkap bila dijalankan dengan sudo.
  - Tool yang belum terpasang akan dilewati (SKIP), bukan membuat script berhenti.
  - Variabel lingkungan SOC_OUTPUT_DIR bisa dipakai untuk mengganti folder dasar.
EOF
}

list_modules() {
  printf '%sModul tersedia:%s\n' "$BLD" "$RST"
  for m in "${MODULES[@]}"; do
    local tool="${NEEDS[$m]}" st
    if command -v "$tool" >/dev/null 2>&1; then st="${GRN}terpasang${RST}"; else st="${RED}belum ada${RST} (apt install ${PKG[$tool]:-$tool})"; fi
    printf '  %-10s %-55s %s: %s\n' "$m" "${DESC[$m]}" "$tool" "$st"
  done
}

# -------------------------------------------------------------- modul scan ---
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
  echo "== Waktu =="; date
  echo "== Port listening =="; ss -tulpn
  echo "== Koneksi established =="; ss -tnp state established
  echo "== Login terakhir =="; last -n 15 2>/dev/null
  echo "== User aktif =="; who
  echo "== Login gagal (SSH) =="
  if [[ -r /var/log/auth.log ]]; then
    fails=$(grep -ci "failed password" /var/log/auth.log || true)
    grep -i "failed password" /var/log/auth.log | tail -n 20
  elif command -v journalctl >/dev/null 2>&1; then
    fails=$(journalctl -q --no-pager 2>/dev/null | grep -ci "failed password" || true)
    journalctl -q --no-pager 2>/dev/null | grep -i "failed password" | tail -n 20
  else
    echo "(log autentikasi tidak dapat dibaca)"
  fi
  echo "FAILED_LOGINS=${fails:-0}"
  echo "== Top 10 proses (CPU) =="; ps aux --sort=-%cpu | head -n 11
  echo "== Cron job =="; crontab -l 2>/dev/null; ls -la /etc/cron.d 2>/dev/null
  echo "== File SUID (maks 50) =="; find / -xdev -perm -4000 -type f 2>/dev/null | head -n 50
}

# ------------------------------------------------------------------ analisa ---
# mengisi METRIC dan FINDINGS dari file output
analyze() {
  local name="$1" f="$2" n
  FINDINGS=0; METRIC="selesai"
  case "$name" in
    portscan)
      n=$(grep -cE '^[0-9]+/(tcp|udp)[[:space:]]+open' "$f" || true)
      METRIC="${n:-0} port terbuka" ;;
    vuln)
      n=$(grep -c 'VULNERABLE' "$f" || true); FINDINGS=${n:-0}
      METRIC="$FINDINGS indikasi VULNERABLE" ;;
    web)
      n=$(grep -cE '^\+ .*(OSVDB|CVE-|[Hh]eader|outdated|vulnerab|X-Frame|clickjacking)' "$f" || true)
      FINDINGS=${n:-0}; METRIC="$FINDINGS temuan potensial" ;;
    ssl)
      n=$(grep -ciE 'SSLv[23] +enabled|TLSv1\.[01] +enabled|self.signed|expired' "$f" || true)
      FINDINGS=${n:-0}; METRIC="$FINDINGS konfigurasi lemah" ;;
    dns)
      n=$(grep -cvE '^(==|$)' "$f" || true); METRIC="${n:-0} baris hasil" ;;
    audit)
      local w hi
      w=$(grep -oE 'Warnings \([0-9]+\)' "$f" | grep -oE '[0-9]+' | head -n1)
      hi=$(grep -oE 'Hardening index *: *\[?[0-9]+' "$f" | grep -oE '[0-9]+$' | head -n1)
      FINDINGS=${w:-0}; METRIC="${FINDINGS} warning, hardening index ${hi:--}" ;;
    local)
      local fl ls
      fl=$(grep -oE 'FAILED_LOGINS=[0-9]+' "$f" | grep -oE '[0-9]+' | head -n1)
      ls=$(grep -c 'LISTEN' "$f" || true)
      fl=${fl:-0}; (( fl >= 10 )) && FINDINGS=1
      METRIC="$fl login gagal, ${ls:-0} port listening" ;;
    capture)
      METRIC="capture ${DURATION}s pada ${IFACE}" ;;
  esac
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
.progress{height:10px;background:var(--line);border-radius:6px;overflow:hidden;margin:10px 0}
.progress i{display:block;height:100%;background:var(--ok)}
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
  printf '<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">'
  printf '<meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><style>' "$(esc <<<"$1")"
  css
  printf '</style></head><body><div class="wrap">\n'
}
html_foot() { printf '<footer>Dibuat oleh %s v%s &middot; GPL-3.0-or-later</footer></div></body></html>\n' "$SCRIPT_TITLE" "$VERSION"; }

status_class() { case "$1" in PASS) echo ok;; WARN) echo warn;; FAIL) echo bad;; *) echo skip;; esac; }
status_icon()  { case "$1" in PASS) echo "✓";; WARN) echo "⚠";; FAIL) echo "✗";; *) echo "○";; esac; }

write_module_html() { # name status dur txt html note
  local name="$1" st="$2" dur="$3" txt="$4" html="$5" note="$6"
  {
    html_head "$name - $TS"
    printf '<h1>%s <span class="badge %s">%s</span></h1>\n' "$name" "$st" "$st"
    printf '<div class="sub">%s</div>\n' "$(esc <<<"${DESC[$name]}")"
    printf '<div class="cards">'
    printf '<div class="card"><h3>Durasi</h3><b>%s</b></div>' "$(fmt_dur "$dur")"
    printf '<div class="card"><h3>Temuan</h3><b class="%s">%s</b></div>' "$(status_class "$st")" "$FINDINGS"
    printf '<div class="card"><h3>Target</h3><b style="font-size:16px">%s</b></div>' "$(esc <<<"${TARGET:-lokal}")"
    printf '</div>\n'
    printf '<h2>Ringkasan</h2><div class="checks"><div><span class="%s">%s</span> %s <span class="m">— %s</span></div></div>\n' \
      "$(status_class "$st")" "$(status_icon "$st")" "$name" "$(esc <<<"$METRIC${note:+ ($note)}")"
    printf '<h2>Output</h2><pre>'
    clean_file "$txt"
    printf '</pre>\n'
    html_foot
  } >"$html"
}

write_summary_html() {
  local file="$OUTDIR/summary_${TS}.html"
  local total=${#R_NAME[@]} pass=0 warnc=0 fail=0 skip=0 maxd=1 i
  for i in "${!R_NAME[@]}"; do
    case "${R_STATUS[$i]}" in PASS) ((pass++));; WARN) ((warnc++));; FAIL) ((fail++));; SKIP) ((skip++));; esac
    (( R_DUR[i] > maxd )) && maxd=${R_DUR[$i]}
  done
  local ran=$((total - skip)) pct=0
  (( ran > 0 )) && pct=$(( (pass + warnc) * 100 / ran ))
  {
    html_head "Premanterminal SOC Summary $TS"
    printf '<h1>Premanterminal SOC &mdash; Scan Summary</h1>\n'
    printf '<div class="sub">Target: <b>%s</b> &nbsp;·&nbsp; Host: <b>%s</b> &nbsp;·&nbsp; User: <b>%s</b> &nbsp;·&nbsp; Waktu: <b>%s</b></div>\n' \
      "$(esc <<<"${TARGET:--}")" "$(hostname)" "$(whoami)" "$(date '+%Y-%m-%d %H:%M:%S')"
    printf '<div class="cards">'
    printf '<div class="card"><h3>Modul</h3><b>%s</b></div>' "$total"
    printf '<div class="card"><h3>Pass</h3><b class="ok">%s</b></div>' "$pass"
    printf '<div class="card"><h3>Warn</h3><b class="warn">%s</b></div>' "$warnc"
    printf '<div class="card"><h3>Fail</h3><b class="bad">%s</b></div>' "$fail"
    printf '<div class="card"><h3>Skip</h3><b class="skip">%s</b></div>' "$skip"
    printf '<div class="card"><h3>Total durasi</h3><b>%s</b></div>' "$(fmt_dur "$TOTAL_DUR")"
    printf '</div>\n'
    printf '<h2>Checks</h2><div class="progress"><i style="width:%s%%"></i></div>\n' "$pct"
    printf '<div class="checks">'
    for i in "${!R_NAME[@]}"; do
      printf '<div><span class="%s">%s</span> %s <span class="m">%s — %s</span></div>' \
        "$(status_class "${R_STATUS[$i]}")" "$(status_icon "${R_STATUS[$i]}")" "${R_NAME[$i]}" \
        "$(fmt_dur "${R_DUR[$i]}")" "$(esc <<<"${R_METRIC[$i]}${R_NOTE[$i]:+ (${R_NOTE[$i]})}")"
    done
    printf '<div><span class="m">checks lulus: %s%% (%s dari %s modul yang dijalankan)</span></div></div>\n' "$pct" "$((pass + warnc))" "$ran"
    printf '<h2>Detail modul</h2><table><tr><th>Modul</th><th>Status</th><th>Durasi</th><th></th><th>Hasil</th><th>Laporan</th></tr>\n'
    for i in "${!R_NAME[@]}"; do
      local n="${R_NAME[$i]}" w=$(( R_DUR[i] * 100 / maxd ))
      printf '<tr><td><b>%s</b></td><td><span class="badge %s">%s</span></td><td>%s</td><td><div class="bar"><i style="width:%s%%"></i></div></td><td>%s</td>' \
        "$n" "${R_STATUS[$i]}" "${R_STATUS[$i]}" "$(fmt_dur "${R_DUR[$i]}")" "$w" "$(esc <<<"${R_METRIC[$i]}")"
      if [[ "${R_STATUS[$i]}" == "SKIP" ]]; then printf '<td>-</td></tr>\n'
      else printf '<td><a href="%s_%s.html">html</a> · <a href="%s_%s.txt">txt</a></td></tr>\n' "$n" "$TS" "$n" "$TS"; fi
    done
    printf '</table>\n<h2>Output lengkap</h2>\n'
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

# ------------------------------------------------------------------- runner ---
spinner() { # pid file start
  local pid="$1" file="$2" start="$3"
  local frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏') i=0 cols el last beat=0
  while kill -0 "$pid" 2>/dev/null; do
    el=$((SECONDS - start))
    if [[ -t 1 ]]; then
      cols=$(tput cols 2>/dev/null || echo 100)
      last=$(tail -n 1 "$file" 2>/dev/null | tr -d '\r' | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | cut -c1-$((cols > 50 ? cols - 40 : 20)))
      printf '\r\033[K  %s%s%s %sberjalan%s %s%s%s %s│ %s%s' \
        "$MAG" "${frames[i % 10]}" "$RST" "$DIM" "$RST" "$YEL" "$(fmt_dur "$el")" "$RST" "$DIM" "${last:-menunggu output...}" "$RST"
      i=$((i + 1))
    elif (( el - beat >= 15 )); then
      printf '  ... masih berjalan (%s)\n' "$(fmt_dur "$el")"; beat=$el
    fi
    sleep 0.2
  done
  [[ -t 1 ]] && printf '\r\033[K'
}

record() { R_NAME+=("$1"); R_STATUS+=("$2"); R_DUR+=("$3"); R_METRIC+=("$4"); R_NOTE+=("${5:-}"); }

run_module() { # name idx total
  local name="$1" idx="$2" total="$3"
  local txt="$OUTDIR/${name}_${TS}.txt" html="$OUTDIR/${name}_${TS}.html"
  printf '\n%s[%d/%d]%s %s%s%s %s— %s%s\n' "$BLU" "$idx" "$total" "$RST" "$BLD$WHT" "$name" "$RST" "$DIM" "${DESC[$name]}" "$RST"

  if [[ -n "${NEEDS_TARGET[$name]:-}" && -z "$TARGET" ]]; then
    printf '  %s○ SKIP%s  butuh --target\n' "$DIM" "$RST"
    record "$name" SKIP 0 "dilewati" "butuh --target"; return
  fi
  if ! command -v "${NEEDS[$name]}" >/dev/null 2>&1; then
    printf '  %s○ SKIP%s  tool %s belum terpasang (sudo apt install %s)\n' "$DIM" "$RST" "${NEEDS[$name]}" "${PKG[${NEEDS[$name]}]:-${NEEDS[$name]}}"
    record "$name" SKIP 0 "dilewati" "${NEEDS[$name]} belum terpasang"; return
  fi
  if [[ "$name" =~ ^(audit|capture)$ && $EUID -ne 0 ]]; then
    warn "  $name lebih lengkap bila dijalankan dengan sudo"
  fi

  local start=$SECONDS rc
  "mod_$name" >"$txt" 2>&1 &
  CHILD=$!
  spinner "$CHILD" "$txt" "$start"
  wait "$CHILD"; rc=$?
  CHILD=""
  local dur=$((SECONDS - start)) st note=""
  analyze "$name" "$txt"
  if (( rc != 0 )); then st=FAIL; note="exit code $rc"
  elif (( FINDINGS > 0 )); then st=WARN
  else st=PASS; fi
  write_module_html "$name" "$st" "$dur" "$txt" "$html" "$note"
  record "$name" "$st" "$dur" "$METRIC" "$note"

  local col="$GRN" ic="✔"
  [[ $st == WARN ]] && { col="$YEL"; ic="⚠"; }
  [[ $st == FAIL ]] && { col="$RED"; ic="✖"; }
  printf '  %s%s %s%s  %s  %s%s%s\n' "$col" "$ic" "$st" "$RST" "$(fmt_dur "$dur")" "$DIM" "$METRIC${note:+ ($note)}" "$RST"
  printf '  %s↳ %s%s\n' "$DIM" "$txt" "$RST"
}

print_summary() {
  local i total=${#R_NAME[@]} pass=0 warnc=0 fail=0 skip=0
  printf '\n%s══════════════════ RINGKASAN ══════════════════%s\n' "$CYN" "$RST"
  for i in "${!R_NAME[@]}"; do
    local c ic
    case "${R_STATUS[$i]}" in
      PASS) c=$GRN; ic="✓"; ((pass++));; WARN) c=$YEL; ic="⚠"; ((warnc++));;
      FAIL) c=$RED; ic="✗"; ((fail++));;   *) c=$DIM; ic="○"; ((skip++));;
    esac
    printf '  %s%s%s %-10s %s  %s%s%s\n' "$c" "$ic" "$RST" "${R_NAME[$i]}" "$(fmt_dur "${R_DUR[$i]}")" "$DIM" "${R_METRIC[$i]}${R_NOTE[$i]:+ (${R_NOTE[$i]})}" "$RST"
  done
  printf '\n  modul.......: %s   %s✓ %s%s  %s⚠ %s%s  %s✗ %s%s  %s○ %s%s\n' "$total" \
    "$GRN" "$pass" "$RST" "$YEL" "$warnc" "$RST" "$RED" "$fail" "$RST" "$DIM" "$skip" "$RST"
  printf '  total durasi: %s\n' "$(fmt_dur "$TOTAL_DUR")"
  printf '  %sLaporan HTML:%s %s\n' "$BLD" "$RST" "$SUMMARY_FILE"
  printf '  %sBuka dengan :%s xdg-open "%s"\n\n' "$BLD" "$RST" "$SUMMARY_FILE"
}

finish() {
  TOTAL_DUR=$((SECONDS - RUN_START))
  if (( ${#R_NAME[@]} > 0 )); then
    write_summary_html
    print_summary
  fi
}

on_interrupt() {
  [[ -n "$CHILD" ]] && kill "$CHILD" 2>/dev/null
  printf '\n'; warn "Dibatalkan oleh user (Ctrl+C)"
  finish
  exit 130
}

# -------------------------------------------------------------------- main ---
main() {
  local arg_list=()
  while (( $# )); do
    case "$1" in
      -h|--help) setup_colors; usage; exit 0;;
      -V|--version) printf "%s %s\nLisensi GPL-3.0-or-later (https://www.gnu.org/licenses/gpl-3.0.html)\n" "$SCRIPT_TITLE" "$VERSION"; exit 0;;
      --list) setup_colors; list_modules; exit 0;;
      --no-color) USE_COLOR=0; shift; continue;;
      -a|--all) SELECTED=("${MODULES[@]}");;
      -m|--module) [[ $# -ge 2 ]] || { echo "Opsi $1 butuh nilai" >&2; exit 2; }
                   IFS=',' read -r -a arg_list <<<"$2"; SELECTED+=("${arg_list[@]}"); shift;;
      -t|--target) [[ $# -ge 2 ]] || { echo "Opsi $1 butuh nilai" >&2; exit 2; }; TARGET="$2"; shift;;
      -i|--interface) [[ $# -ge 2 ]] || { echo "Opsi $1 butuh nilai" >&2; exit 2; }; IFACE="$2"; shift;;
      -d|--duration) [[ $# -ge 2 ]] || { echo "Opsi $1 butuh nilai" >&2; exit 2; }; DURATION="$2"; shift;;
      -o|--output) [[ $# -ge 2 ]] || { echo "Opsi $1 butuh nilai" >&2; exit 2; }; BASE_DIR="$2"; shift;;
      *) echo "Opsi tidak dikenal: $1 (gunakan --help)" >&2; exit 2;;
    esac
    shift
  done

  setup_colors
  if (( ${#SELECTED[@]} == 0 )); then usage; exit 1; fi

  # validasi modul
  local m valid uniq=() seen=" "
  for m in "${SELECTED[@]}"; do
    [[ "$m" == "all" ]] && { uniq=("${MODULES[@]}"); break; }
    valid=0; for x in "${MODULES[@]}"; do [[ "$x" == "$m" ]] && valid=1; done
    (( valid )) || { err "Modul tidak dikenal: $m (lihat --list)"; exit 2; }
    [[ "$seen" == *" $m "* ]] || { uniq+=("$m"); seen+="$m "; }
  done
  SELECTED=("${uniq[@]}")

  [[ "$DURATION" =~ ^[0-9]+$ ]] || { err "--duration harus angka"; exit 2; }
  [[ -n "$IFACE" ]] || IFACE="$(ip route 2>/dev/null | awk '/^default/ {print $5; exit}')"
  IFACE="${IFACE:-any}"

  # folder bulanan: TAHUN-BULAN-NamaBulan
  local y mo
  y=$(date +%Y); mo=$(date +%m)
  OUTDIR="$BASE_DIR/${y}-${mo}-${MONTHS[$((10#$mo - 1))]}"
  TS=$(date +%Y%m%d_%H%M%S)

  banner
  warn "Gunakan hanya pada sistem milik sendiri atau dengan izin tertulis."
  if [[ -d "$OUTDIR" ]]; then info "Folder bulan ini sudah ada : $OUTDIR"
  else mkdir -p "$OUTDIR" && ok "Folder bulan ini dibuat    : $OUTDIR"; fi
  info "Target : ${TARGET:-(tidak ada, modul lokal saja)}"
  info "Modul  : ${SELECTED[*]}"
  info "Proses scan bisa memakan waktu lama. Spinner + timer menandakan script masih berjalan."
  info "Tekan Ctrl+C untuk membatalkan (hasil sementara tetap disimpan)."

  trap on_interrupt INT TERM
  RUN_START=$SECONDS
  local i=0 total=${#SELECTED[@]}
  for m in "${SELECTED[@]}"; do
    i=$((i + 1))
    run_module "$m" "$i" "$total"
  done
  finish
}

main "$@"
