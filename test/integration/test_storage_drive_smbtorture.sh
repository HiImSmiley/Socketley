#!/usr/bin/env bash
# Integration test: Samba's smbtorture smb2 suites of share_P76's P1 exit against the drive, each case's result held
# to smbtorture_expected.txt -- the cases that fail with the reason they do. A case red that is not on the list is a
# failure, and so is one on the list that passes now (take it off: the list says what is not yet so, nothing more).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * any change that makes a case of the selection fail that passed: an SMB2 answer, a status, a field, an order
#     against what Windows and Samba answer -- reads and writes, creates, folders, locks, leases and oplocks, change
#     notifications, compounds, credits, sessions (signing, sealing, re-authentication, binding), ioctls, streams,
#     renames, share modes, delete-on-close, info classes, times, previous versions, many handles, DOS attributes
#   * a case that waits for an answer the drive never gives: after a suite runs out of time (SMBTORTURE_SUITE_SECS,
#     default 900) its cases not reached run one by one, and one still waiting at SMBTORTURE_CASE_SECS (120) is the
#     red <case>.timeout
#   * the list going stale: a case listed as red that is green -- unless its reason begins "flaky:" (a case whose
#     outcome hangs on timing, as dir.many on dir.one's leftover file), which may go either way
# SMBTORTURE names the binary (default: Samba 4.24.6's, built under ~/socketley-perf/storage/tools/samba-4.24, else
# smbtorture on PATH); the list follows 4.24.6, and another version may differ by cases it has or does not have. SMBTORTURE_SUITES runs some of the selection only; SMBTORTURE_KEEP names a
# directory its subunit output is copied to, the reasons of the listed reds as they are now among it.
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, smbtorture's smb2 suites ==="
TORTURE_424=$HOME/socketley-perf/storage/tools/samba-4.24/bin/smbtorture
[ -x "$TORTURE_424" ] || TORTURE_424=$(command -v smbtorture)
TORTURE="${SMBTORTURE:-$TORTURE_424}"
[ -n "$TORTURE" ] && [ -x "$TORTURE" ] || { echo "  SKIP: smbtorture is not installed (set SMBTORTURE)"; exit 0; }
echo "  $("$TORTURE" --version 2>/dev/null | head -1)"
EXPECTED="$HERE/smbtorture_expected.txt"
[ -f "$EXPECTED" ] || { echo "  FAIL [list]: $EXPECTED is not there"; exit 1; }
SUITES="${SMBTORTURE_SUITES:-smb2.connect smb2.read smb2.rw smb2.create smb2.dir smb2.lock smb2.lease smb2.oplock
    smb2.notify smb2.compound smb2.compound_async smb2.credits smb2.session smb2.ioctl smb2.streams smb2.rename smb2.sharemode
    smb2.delete-on-close-perms smb2.getinfo smb2.setinfo smb2.timestamps smb2.twrp smb2.maxfid smb2.dosmode
    smb2.durable-open smb2.durable-v2-open smb2.dirlease}"
SECS="${SMBTORTURE_SUITE_SECS:-900}"
daemon_isolate smbtorture
trap daemon_stop EXIT
daemon_start "$BIN"
drive_start torture
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
# smb2.twrp's ground, as Samba's test environment lays it: a share whose bucket keeps versions, a file of it that was
# there at the snapshot named by twrp_snapshot (a time, @GMT-...), and still is. Its own share, so no other suite
# meets versions.
s3 "$ANN" -o /dev/null -X PUT "$U/snap"
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/snap?versioning"
s3 "$ANN" -o /dev/null -X PUT --data-binary 'then' "$U/snap/subdir/hardlink"
sleep 2
SNAP=$(date -u +@GMT-%Y.%m.%d-%H.%M.%S)
sleep 2

# The listed reds: name, then the reason, tab between.
declare -A listed
while IFS=$'\t' read -r name reason; do
    [ -z "$name" ] || [ "${name:0:1}" = "#" ] && continue
    listed[$name]="$reason"
done < "$EXPECTED"

CASE_SECS="${SMBTORTURE_CASE_SECS:-120}"
# torture SUITE_OR_CASE OUT SECS: one run of smbtorture against the share as the drive's ann (Samba's defaults).
torture() {
    local share=fotos extra=()
    case "$1" in smb2.twrp*) share=snap ;; esac
    # compound_async checks smbd's own going async for its last WRITE or READ unless told it faces another server, as
    # Windows answers those (its smbd=no branch).
    case "$1" in smb2.compound_async*) extra=(--option=torture:smbd=no) ;; esac
    [ -n "${SEALED:-}" ] && extra+=(--option=clientsmbencrypt=required)
    (cd "$T" && timeout "$3" "$TORTURE" "//127.0.0.1/$share" -p "$PS" -U "${KA}%${SA}" \
        --option=torture:sharedelay=1000 --option="torture:twrp_snapshot=$SNAP" "${extra[@]}" --format=subunit "$1" > "$2" \
        2>> "$T/$1.err" < /dev/null)
}
new_red=0; now_green=0
# tally SUITE LABEL OUT: the suite's counts, and each red not on the list (or listed and green) a failure; a sealed
# run's greens are not held against the list, which says what the plain run does.
tally() {
    local suite=$1 label=$2 out=$3 ok bad skip verdict name full
    ok=$(grep -c '^success:' "$out"); bad=$(grep -cE '^(failure|error):' "$out"); skip=$(grep -c '^skip:' "$out")
    printf '  %-28s %3d ok, %3d red, %3d skipped\n' "$label" "$ok" "$bad" "$skip"
    while read -r verdict name; do
        full="$suite.$name"
        case "$verdict" in
            failure:|error:)
                if [ -z "${listed[$full]+x}" ]; then
                    new_red=$((new_red + 1))
                    echo "  FAIL [$full${label#$suite}]: red, and not on the list"
                    awk -v n="$name" '$1 ~ /^(failure|error):$/ && $2 == n {getline; print "      " $0; exit}' "$out"
                fi ;;
            success:)
                if [ "$label" != "$suite" ]; then
                    PASS=$((PASS + 1))
                    continue
                fi
                # Listed as waiting for ever (<case>.timeout) and green now is as stale as listed red.
                [ -z "${listed[$full]+x}" ] && [ -n "${listed[$full.timeout]+x}" ] && full="$full.timeout"
                if [ -n "${listed[$full]+x}" ] && [ "${listed[$full]#flaky:}" != "${listed[$full]}" ]; then
                    PASS=$((PASS + 1))
                elif [ -n "${listed[$full]+x}" ]; then
                    now_green=$((now_green + 1))
                    echo "  FAIL [$full]: green now -- take it off the list (it said: ${listed[$full]})"
                else
                    PASS=$((PASS + 1))
                fi ;;
        esac
    done < <(grep -E '^(success|failure|error): ' "$out" | awk '{print $1, $2}')
}
for suite in $SUITES; do
    out="$T/$suite.subunit"
    torture "$suite" "$out" "$SECS"
    rc=$?
    # A case that waits for an answer that never comes holds up those behind it: each of those runs on its own, a
    # case still waiting at its time a red of its own (<case>.timeout).
    if [ "$rc" -eq 124 ]; then
        for c in $("$TORTURE" --list 2>/dev/null | grep -E "^$suite\.[^.]+\.[^.]+$" | awk -F. '{print $(NF-1)}' | sort -u); do
            grep -qE "^(success|failure|error|skip): $c( |\$)" "$out" && continue
            torture "$suite.$c" "$T/$suite.$c.subunit" "$CASE_SECS"
            if [ $? -eq 124 ]; then
                echo "error: $c.timeout" >> "$out"; echo "  waited $CASE_SECS s, no answer" >> "$out"
            fi
            grep -E "^(success|failure|error|skip): $c( |\$)" -A2 "$T/$suite.$c.subunit" >> "$out"
        done
    fi
    tally "$suite" "$suite" "$out"
done
# Where what a session that seals is sent differs, again with every message sealed: a lease break on the client's
# oldest connection (v2_complex1), and a compound's answers around an interim one.
SEALED=1
for suite in ${SMBTORTURE_SEALED_SUITES-smb2.lease.v2_complex1 smb2.compound smb2.compound_async}; do
    out="$T/sealed.$suite.subunit"
    torture "$suite" "$out" "$SECS"
    tally "${suite%.v2_complex1}" "$suite (sealed)" "$out"
done
SEALED=
FAIL=$((FAIL + new_red + now_green))
echo "  $new_red red not on the list, $now_green on the list and green"
# smbtorture's own words for every case, red and listed ones too, kept where SMBTORTURE_KEEP says.
[ -n "${SMBTORTURE_KEEP:-}" ] && mkdir -p "$SMBTORTURE_KEEP" && cp "$T"/*.subunit "$T"/*.err "$SMBTORTURE_KEEP"/ 2>/dev/null
drive_done
