#!/usr/bin/env bash
# Integration test: pynfs (the NFSv4.1 and 4.2 server conformance suite, linux-nfs.org) against a share offered over
# NFS. pynfs is GPL and never copied into this tree: PYNFS names a built checkout (`./setup.py build`), and its Python
# PYNFS_PYTHON (one with ply and xdrlib3); without one the test is skipped.
#
# Every test pynfs runs is to PASS, or be named in EXPECTED below with the reason it may not: a feature the server
# does not offer (pNFS layouts, named attributes, SSV, RPCSEC_GSS, ...) where it answers NFS4ERR_NOTSUPP or the
# like. A FAIL not in the list, and a listed one that now passes (the list is kept true), are red.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * any NFSv4.1 operation answered against RFC 8881 as pynfs checks it: EXCHANGE_ID, CREATE_SESSION, SEQUENCE
#     slots and replay, OPEN/CLOSE share and stateid rules, LOCK, RENAME, LOOKUP, SECINFO, COMPOUND limits, ...
#   * NFSv4.2's COPY, SEEK/ALLOCATE/DEALLOCATE and xattrs (RFC 7862, RFC 8276) the same way
#   * a test the server used to fail and now passes, left in the list
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: pynfs 4.1 and 4.2 against the NFS drive ==="
PYNFS="${PYNFS:-$HOME/socketley-perf/share/pynfs}"
PY="${PYNFS_PYTHON:-$HOME/socketley-perf/share/pynfs-venv/bin/python}"
[ -f "$PYNFS/nfs4.1/testserver.py" ] || { echo "  SKIP: no pynfs checkout at $PYNFS (PYNFS)"; exit 0; }
"$PY" -c 'import ply' 2>/dev/null || { echo "  SKIP: $PY has no ply (PYNFS_PYTHON)"; exit 0; }
daemon_isolate nfspynfs
trap daemon_stop EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1923))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfspynfs --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

# name<TAB>reason: the tests that may not pass, and why. Kept true: one that passes now is taken out.
EXPECTED=$(cat <<'LIST'
1.PUTFH1s	a share keeps files, folders and symbolic links: CREATE of a socket answers NFS4ERR_BADTYPE
1.RNM1s	a share keeps files, folders and symbolic links: CREATE of a socket answers NFS4ERR_BADTYPE
1.RNM2s	a share keeps files, folders and symbolic links: CREATE of a socket answers NFS4ERR_BADTYPE
1.RNM3s	a share keeps files, folders and symbolic links: CREATE of a socket answers NFS4ERR_BADTYPE
1.LKPP1s	a share keeps files, folders and symbolic links: CREATE of a socket answers NFS4ERR_BADTYPE
1.PUTFH1f	a share keeps files, folders and symbolic links: CREATE of a fifo answers NFS4ERR_BADTYPE
1.RNM1f	a share keeps files, folders and symbolic links: CREATE of a fifo answers NFS4ERR_BADTYPE
1.RNM2f	a share keeps files, folders and symbolic links: CREATE of a fifo answers NFS4ERR_BADTYPE
1.RNM3f	a share keeps files, folders and symbolic links: CREATE of a fifo answers NFS4ERR_BADTYPE
1.LKPP1f	a share keeps files, folders and symbolic links: CREATE of a fifo answers NFS4ERR_BADTYPE
1.PUTFH1c	a share keeps files, folders and symbolic links: CREATE of a character device answers NFS4ERR_BADTYPE
1.RNM1c	a share keeps files, folders and symbolic links: CREATE of a character device answers NFS4ERR_BADTYPE
1.RNM2c	a share keeps files, folders and symbolic links: CREATE of a character device answers NFS4ERR_BADTYPE
1.RNM3c	a share keeps files, folders and symbolic links: CREATE of a character device answers NFS4ERR_BADTYPE
1.LKPP1c	a share keeps files, folders and symbolic links: CREATE of a character device answers NFS4ERR_BADTYPE
1.PUTFH1b	a share keeps files, folders and symbolic links: CREATE of a block device answers NFS4ERR_BADTYPE
1.RNM1b	a share keeps files, folders and symbolic links: CREATE of a block device answers NFS4ERR_BADTYPE
1.RNM2b	a share keeps files, folders and symbolic links: CREATE of a block device answers NFS4ERR_BADTYPE
1.RNM3b	a share keeps files, folders and symbolic links: CREATE of a block device answers NFS4ERR_BADTYPE
1.LKPP1b	a share keeps files, folders and symbolic links: CREATE of a block device answers NFS4ERR_BADTYPE
1.RNM20	no hard links (an object has one key): LINK answers NFS4ERR_NOTSUPP
1.DELEG2	write delegations are not offered (optional, RFC 8881 10.4): an OPEN to write is given none
1.DELEG24	FATTR4_OPEN_ARGUMENTS (the delegation-extensions attribute) is not offered
1.DELEG25	FATTR4_OPEN_ARGUMENTS (the delegation-extensions attribute) is not offered
1.COMP5	pynfs itself: xdrlib3 will not encode the undefined op 0, so nothing reaches the server
1.RECC3	RFC 8881 18.51.3 is a MUST of the client; enforced only during grace, where OPEN/LOCK without reclaim already answer GRACE
LIST
)

# One minor version: pynfs with --json, then every test's verdict as "<code> <PASS|FAIL|WARN|OMIT> <name>".
run() {   # minor flags...
    local minor=$1; shift
    local out="$T/pynfs-$minor.json"
    ( cd "$PYNFS/nfs4.1" && PATH="$(dirname "$PY"):$PATH" timeout 1800 "$PY" testserver.py "127.0.0.1:$PN/fotos" \
        --minorversion="$minor" --maketree --json="$out" "$@" >"$T/pynfs-$minor.log" 2>&1 )
    "$PY" - "$out" "$minor" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception as e:
    print("ERROR json %s" % e); sys.exit(0)
for tc in d.get("testcase", []):
    v = "PASS"
    if "failure" in tc: v = "FAIL"
    elif "skipped" in tc: v = "OMIT"
    msg = (tc.get("failure") or {}).get("message", "") if isinstance(tc.get("failure"), dict) else ""
    print("%s.%s %s %s\t%s" % (sys.argv[2], tc.get("code", "?"), v, tc.get("name", "?"), str(msg).replace("\n", " ")[:300]))
PY
}
results=$( run 1 all; run 2 copy sparse xattr )
echo "$results" > "$T/pynfs-results.txt"
# PYNFS_OUT=<dir> keeps the verdicts and pynfs's own logs for a look afterwards.
[ -n "${PYNFS_OUT:-}" ] && mkdir -p "$PYNFS_OUT" && cp "$T"/pynfs-* "$PYNFS_OUT"/
grep -q '^ERROR' <<<"$results" && check "pynfs ran and wrote its results" "$(grep '^ERROR' <<<"$results")" ""
npass=$(grep -c ' PASS ' <<<"$results")
nfail=$(grep -c ' FAIL ' <<<"$results")
echo "  pynfs: $npass passed, $nfail failed, $(grep -c ' OMIT ' <<<"$results") not run (dependencies)"
check "pynfs ran tests at all" "$([ "$npass" -gt 50 ] && echo yes)" yes

# A FAIL outside the list is red; so is a listed test that passes now.
while IFS=$'\t' read -r head msg; do
    read -r code verdict name <<<"$head"
    listed=$(awk -F'\t' -v c="$code" '$1 == c {print "yes"}' <<<"$EXPECTED")
    if [ "$verdict" = FAIL ] && [ -z "$listed" ]; then
        check "pynfs $code ($name)" "FAIL: $msg" "PASS"
    elif [ "$verdict" = PASS ] && [ -n "$listed" ]; then
        check "pynfs $code passes now: take it out of EXPECTED" "PASS" "listed as failing"
    fi
done < <(grep -E ' (PASS|FAIL) ' <<<"$results")

drive_done
