#!/usr/bin/env bash
# run_all.sh - build, install, confine, test and produce a PDF report.
# Run from the repo root (the folder with Makefile, confined_d.c, policy/, tests/, harness/):
#     chmod +x run_all.sh && ./run_all.sh
# Run it on your Ubuntu/AppArmor VM only. It needs sudo.
# Output: test_report.pdf (and logs in results/).

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT" || exit 2

OUT="$ROOT/results"
REPORT_TXT="$OUT/report.txt"
REPORT_PDF="$ROOT/test_report.pdf"
PROFILE="policy/usr.local.bin.confined_d"
EXTRA_PROFILE="policy/usr.bin.ping"
BIN_DIR="/usr/local/bin"
LIVE_PORT=9200
FAILS=0

mkdir -p "$OUT"
: > "$REPORT_TXT"

# ---------- helpers ----------
say()  { printf '\n==> %s\n' "$*"; }
need() { command -v "$1" >/dev/null 2>&1 || { echo "Missing tool: $1  (install: $2)"; exit 2; }; }

section() {            # section "Title"  -> heading in the report
    { printf '\n%s\n%s\n' "$1" "$(printf '%*s' "${#1}" '' | tr ' ' '=')"; } >> "$REPORT_TXT"
}

run_logged() {         # run_logged <logfile> <cmd...>  -> runs, logs, appends to report
    local log="$1"; shift
    "$@" > "$log" 2>&1
    local rc=$?
    cat "$log" >> "$REPORT_TXT"
    printf '[exit code: %d]\n' "$rc" >> "$REPORT_TXT"
    return $rc
}

make_pdf() {           # make_pdf <in.txt> <out.pdf>
    local in="$1" out="$2" ascii="$OUT/report_ascii.txt"
    iconv -c -f UTF-8 -t ASCII//TRANSLIT "$in" > "$ascii" 2>/dev/null || cp "$in" "$ascii"
    if command -v enscript >/dev/null 2>&1 && command -v ps2pdf >/dev/null 2>&1; then
        enscript -q -B --font=Courier8 --margins=36:36:36:36 -p - "$ascii" | ps2pdf - "$out" && return 0
    fi
    if command -v pandoc >/dev/null 2>&1; then
        { echo '```'; cat "$ascii"; echo '```'; } > "$OUT/report.md"
        pandoc "$OUT/report.md" -o "$out" -V geometry:margin=1.5cm -V fontsize=8pt && return 0
    fi
    if python3 -c 'import reportlab' >/dev/null 2>&1; then
        python3 - "$ascii" "$out" <<'PY' && return 0
import sys
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
src, dst = sys.argv[1:3]
c = canvas.Canvas(dst, pagesize=A4)
w, h = A4
y = h - 40
c.setFont("Courier", 8)
for line in open(src, encoding="ascii", errors="replace"):
    for i in range(0, max(len(line.rstrip("\n")), 1), 110):
        if y < 40:
            c.showPage(); c.setFont("Courier", 8); y = h - 40
        c.drawString(36, y, line.rstrip("\n")[i:i+110]); y -= 10
c.save()
PY
    fi
    return 1
}

# ---------- 0. preflight ----------
say "Preflight"
need gcc "sudo apt install build-essential"
need make "sudo apt install build-essential"
need sudo "run as a user with sudo"
need apparmor_parser "sudo apt install apparmor apparmor-utils"
pkg-config --exists libseccomp 2>/dev/null || [ -f /usr/include/seccomp.h ] || {
    echo "Missing libseccomp-dev  (sudo apt install libseccomp-dev)"; exit 2; }
for f in Makefile confined_d.c confine.c probes.c "$PROFILE" harness/run_tests.c tests/run_extra.c; do
    [ -f "$f" ] || { echo "Missing file: $f (run from the repo root)"; exit 2; }
done
sudo -v || exit 2

{
    echo "OS SECURITY PROJECT - AUTOMATED TEST REPORT"
    echo "Generated : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "Host      : $(uname -srm)"
    echo "Distro    : $(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")"
    echo "GCC       : $(gcc --version | head -1)"
    echo "Seccomp   : $(pkg-config --modversion libseccomp 2>/dev/null || echo unknown)"
    echo "AppArmor  : $(sudo aa-status --enabled 2>&1 && echo enabled)"
} >> "$REPORT_TXT"

# ---------- 1. confd user ----------
say "Ensuring unprivileged user 'confd' exists"
section "1. Unprivileged account"
if ! id confd >/dev/null 2>&1; then
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin confd
fi
id confd | tee -a "$REPORT_TXT"

# ---------- 2. build ----------
say "Building (make clean && make, -Wall -Wextra -Werror)"
section "2. Build"
make clean >/dev/null 2>&1
if run_logged "$OUT/build.log" make; then
    echo "Build: OK" | tee -a "$REPORT_TXT"
else
    echo "Build: FAILED (see $OUT/build.log)" | tee -a "$REPORT_TXT"
    make_pdf "$REPORT_TXT" "$REPORT_PDF"
    exit 1
fi

# ---------- 3. install + profile ----------
say "Installing binaries and loading AppArmor profile (enforce mode)"
section "3. Install and load AppArmor profile"
sudo install -m 755 confined_d "$BIN_DIR/confined_d"
# Second copy with NO profile: lets --no-mac really test seccomp + privdrop alone.
sudo install -m 755 confined_d "$BIN_DIR/confined_d_nomac"
sudo aa-remove-unknown >/dev/null 2>&1 || true   # drop stale profiles (e.g. a copy loaded from the repo path)
run_logged "$OUT/apparmor_load.log" sudo apparmor_parser -r -W "$PROFILE" \
    || { echo "Profile load FAILED"; FAILS=$((FAILS+1)); }
{ echo "--- aa-status (confined_d) ---"; sudo aa-status 2>&1 | grep -E 'confined_d|enforce mode|complain mode' ; } \
    | tee -a "$REPORT_TXT"

if [ -f "$EXTRA_PROFILE" ]; then
    echo "(Bonus) ping profile present: syntax check only" | tee -a "$REPORT_TXT"
    sudo apparmor_parser -Q -T "$EXTRA_PROFILE" >> "$REPORT_TXT" 2>&1 \
        && echo "ping profile syntax: OK" | tee -a "$REPORT_TXT" \
        || { echo "ping profile syntax: ERROR" | tee -a "$REPORT_TXT"; FAILS=$((FAILS+1)); }
fi

# ---------- 4. probe catalog + state + isolation ----------
say "Running main harness (probes, liveness, /proc state, layer isolation)"
section "4. Main harness (run_tests)"
( cd "$BIN_DIR" && run_logged "$OUT/run_tests.log" sudo "$ROOT/run_tests" ) \
    || FAILS=$((FAILS+1))

# ---------- 5. extra probes ----------
say "Running extra probes"
section "5. Extra probes (run_extra)"
( cd "$BIN_DIR" && run_logged "$OUT/run_extra.log" sudo "$ROOT/run_extra" ) \
    || FAILS=$((FAILS+1))

# ---------- 6. live evidence ----------
say "Collecting live process evidence"
section "6. Live process state (what the grader inspects in /proc)"
sudo "$BIN_DIR/confined_d" -p "$LIVE_PORT" 2>"$OUT/daemon_stderr.log" &
sleep 1
PID="$(pgrep -n -x confined_d || true)"
if [ -n "$PID" ]; then
    {
        echo "PID: $PID"
        echo "--- /proc/$PID/status (Uid|Gid|Groups|NoNewPrivs|Seccomp) ---"
        sudo grep -E '^(Uid|Gid|Groups|NoNewPrivs|Seccomp):' "/proc/$PID/status"
        echo "--- /proc/$PID/attr/current ---"
        sudo cat "/proc/$PID/attr/current"
        echo "--- echo round trip ---"
        exec 3<>"/dev/tcp/127.0.0.1/$LIVE_PORT" 2>/dev/null \
            && { printf 'hello\n' >&3; timeout 2 head -n1 <&3; exec 3>&-; } \
            || echo "could not connect"
        echo "--- oversize line (2000 bytes) must close the connection ---"
        exec 3<>"/dev/tcp/127.0.0.1/$LIVE_PORT" 2>/dev/null \
            && { head -c 2000 /dev/zero | tr '\0' 'a' >&3; printf '\n' >&3
                 timeout 2 head -c 50 <&3 | wc -c | sed 's/^/bytes echoed back: /'; exec 3>&-; }
        echo "--- daemon still alive after oversize line? ---"
        [ -d "/proc/$PID" ] && echo "yes (process exists)" || echo "NO (daemon died)"
        echo "--- new client served after oversize line? (expect AGAIN) ---"
        exec 3<>"/dev/tcp/127.0.0.1/$LIVE_PORT" 2>/dev/null \
            && { printf 'again\n' >&3; timeout 2 head -n1 <&3; exec 3>&-; } \
            || echo "could not connect (daemon dead)"
        echo "--- daemon stderr ---"
        cat "$OUT/daemon_stderr.log"
    } 2>&1 | tee -a "$REPORT_TXT"
    sudo kill "$PID" 2>/dev/null
    wait 2>/dev/null
else
    echo "Daemon did not start (see $OUT/daemon_stderr.log)" | tee -a "$REPORT_TXT"
    cat "$OUT/daemon_stderr.log" >> "$REPORT_TXT"
    FAILS=$((FAILS+1))
fi

# ---------- 7. AppArmor denials ----------
section "7. Recent AppArmor denials (kernel log)"
DEN="$( { sudo dmesg 2>/dev/null; sudo journalctl -k --no-pager 2>/dev/null; } \
        | grep 'apparmor="DENIED"' | grep 'confined_d' | sort -u | tail -n 25 )"
if [ -n "$DEN" ]; then
    printf '%s\n' "$DEN" >> "$REPORT_TXT"
else
    echo "(no confined_d denials readable in the kernel log)" >> "$REPORT_TXT"
fi
echo "Note: seccomp kills most probes with SIGSYS before AppArmor is consulted;" >> "$REPORT_TXT"
echo "denials above come mainly from the --no-seccomp isolation runs." >> "$REPORT_TXT"

# ---------- 8. summary ----------
say "Summary"
PASS_N=$(cat "$OUT/run_tests.log" "$OUT/run_extra.log" 2>/dev/null | grep -c ' PASS')
FAIL_N=$(cat "$OUT/run_tests.log" "$OUT/run_extra.log" 2>/dev/null | grep -c ' FAIL')
section "8. Summary"
{
    echo "Checks passed : ${PASS_N:-0}"
    echo "Checks failed : ${FAIL_N:-0}"
    echo "Script errors : $FAILS"
    if [ "${FAIL_N:-0}" -eq 0 ] && [ "${PASS_N:-0}" -gt 0 ] && [ "$FAILS" -eq 0 ]; then
        echo "RESULT        : ALL CHECKS PASSED"
    else
        echo "RESULT        : FAILURES PRESENT - see sections above"
    fi
} | tee -a "$REPORT_TXT"

# ---------- 9. PDF ----------
say "Creating PDF"
if make_pdf "$REPORT_TXT" "$REPORT_PDF"; then
    echo "PDF written: $REPORT_PDF"
else
    echo "Could not create PDF. Install one of:"
    echo "  sudo apt install enscript ghostscript     (recommended; Arch: sudo pacman -S enscript ghostscript)"
    echo "  sudo apt install pandoc texlive-latex-base"
    echo "  pip install reportlab"
    echo "Text report is at: $REPORT_TXT"
    exit 3
fi

[ "${FAIL_N:-0}" -eq 0 ] && [ "${PASS_N:-0}" -gt 0 ] && [ "$FAILS" -eq 0 ]
