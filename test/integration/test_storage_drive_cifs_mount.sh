#!/usr/bin/env bash
# Integration test: xfstests over a storage's SMB drive mounted by Linux's cifs (share_P76 13, cifs_mount): the end
# phase's choice of forty from the quick group, which Samba passes whole, mounted with seal as a Linux client should
# be (man LIMITATIONS: under signing alone cifs.ko drops READ answers after a copy_range, generic/075 and 112), and
# with CIFS_POSIX=1 also with -o posix (SMB3 POSIX). Needs root
# (sudo -n), cifs-utils and an xfstests build (XFSTESTS, default ~/socketley-perf/share/tools/xfstests-dev); SKIP
# without them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * any case of the choice failing: a file's bytes after a truncate, a hole, a write past the end (fsx), a
#     rename while written (generic/001), a folder's times (309), extended attributes (020, 337, 377), allocated
#     ranges after a punch (255, 316), 200 files made and unlinked in 3 s (417), and the choice's others
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, xfstests over a cifs mount ==="
X="${XFSTESTS:-$HOME/socketley-perf/share/tools/xfstests-dev}"
[ -x "$X/check" ] || { echo "  SKIP: no xfstests build (set XFSTESTS to one)"; exit 0; }
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
CASES="cifs/001 generic/001 generic/005 generic/020 generic/023 generic/024 generic/029 generic/030 generic/031 generic/033 generic/035 generic/069 generic/071 generic/075 generic/080 generic/086 generic/091 generic/095 generic/098 generic/112 generic/135 generic/141 generic/169 generic/198 generic/207 generic/210 generic/212 generic/214 generic/215 generic/221 generic/228 generic/236 generic/245 generic/255 generic/263 generic/309 generic/316 generic/337 generic/377 generic/417"
daemon_isolate cifsmnt
TD=/mnt/socketley-cifsmnt-test; SD=/mnt/socketley-cifsmnt-scratch
cleanup() { sudo -n umount -l "$TD" "$SD" 2>/dev/null; [ -n "${T:-}" ] && sudo -n rm -rf "$T/results"; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1941)); PS=$((SL_PORT_BASE + 1942)); U="http://127.0.0.1:$P1"
KA=AKIACIFSMOUNT0000000; SA=cifsmountsecretcifsmountsecretcifsmo00
printf '[xfs]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage cifsmnt -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" -s > "$T/create" 2>&1 ||
    { echo "  FAIL [create]: $(cat "$T/create")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for b in xtest xscratch; do curl -s --aws-sigv4 aws:amz:us-east-1:s3 -u "$KA:$SA" -o /dev/null -X PUT "$U/$b"; done
for _ in $(seq 1 100); do smbclient -L 127.0.0.1 -p "$PS" -U "$KA%$SA" -m SMB3 2>/dev/null | grep -q xscratch && break; sleep 0.2; done
sudo -n mkdir -p "$TD" "$SD"
OPTS="-o port=$PS,username=$KA,password=$SA,vers=3.1.1,noperm,seal${CIFS_POSIX:+,posix}"
cat > "$T/local.config" <<CFG
export FSTYP=cifs
export TEST_DEV=//127.0.0.1/xtest
export TEST_DIR=$TD
export SCRATCH_DEV=//127.0.0.1/xscratch
export SCRATCH_MNT=$SD
export TEST_FS_MOUNT_OPTS="$OPTS"
export MOUNT_OPTIONS="$OPTS"
export CIFS_MOUNT_OPTIONS="$OPTS"
export RESULT_BASE=$T/results
CFG
(cd "$X" && sudo -n env HOST_OPTIONS="$T/local.config" ./check $CASES) > "$T/check.out" 2>&1
grep -E "^(Failures|Passed|Not run)" "$T/check.out" | sed "s/^/    | /"
failed=$(sed -n 's/^Failures: //p' "$T/check.out")
check "every case of the choice passes" "${failed:-none}" none
check "and xfstests ran them" "$(grep -cE '^(generic|cifs)/[0-9]+ ' "$T/check.out")" "$(wc -w <<<"$CASES")"
"$BIN" stop cifsmnt >/dev/null 2>&1
drive_done
