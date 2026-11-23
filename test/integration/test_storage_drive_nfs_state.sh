#!/usr/bin/env bash
# Integration test: the state a Linux NFS client keeps on a drive of four shards -- its connections (nconnect=8), its
# opens and locks across a restart of the drive (the grace period, RFC 8881 8.4.2), and a folder of more names than one
# READDIR answers.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a mount with nconnect=8 whose connections land on shards that do not know its session: the mount, or a write
#     over one of its connections, fails
#   * a lock one process holds that a second process on another of the eight connections is given anyway
#   * a restart that forgets the clients that held state: the client's reclaim refused (NO_GRACE), its open file
#     unusable (EIO on the descriptor it kept), its lock lost to a second process
#   * a grace period that never ends: a new open after the restart waits for the whole lease
#   * a folder of 12,000 names that READDIR's cookies list with one missing or twice, before or after the restart
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage NFS drive, a client's state over shards and a restart ==="
command -v mount.nfs4 >/dev/null 2>&1 || { echo "  SKIP: mount.nfs4 is not installed (nfs-common)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate nfsstate
MNT=""
HOLD=""
cleanup() {
    [ -n "$HOLD" ] && sudo -n kill -9 "$HOLD" 2>/dev/null
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
PN=$((SL_PORT_BASE + 1933))
cat > "$SOCKETLEY_TMPD/shares" <<SHARES
[fotos]
bucket    = fotos
protocols = nfs
from      = 127.0.0.0/8
squash    = $KA
SHARES
drive_start nfsst --shards 4 --fsync interval --nfs "127.0.0.1:$PN" --shares "$SOCKETLEY_TMPD/shares"
up() { local _; for _ in $(seq 1 150); do (exec 3<>"/dev/tcp/127.0.0.1/$PN") 2>/dev/null && return 0; sleep 0.1; done; return 1; }
up || { echo "  FAIL [nfs port]: nothing listens on $PN"; exit 1; }
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

MNT=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
# hard: the client waits out the restart below rather than failing the descriptor it holds.
sudo -n mount -t nfs4 "127.0.0.1:/fotos" "$MNT" -o "vers=4.2,port=$PN,proto=tcp,nconnect=8,hard,timeo=20,actimeo=0" \
    >"$T/mount.out" 2>&1 || { echo "  FAIL [mount nconnect=8]: $(cat "$T/mount.out")"; rmdir "$MNT"; MNT=""; exit 1; }
conns() { ss -tnH state established "( dport = :$PN )" | wc -l; }

# Eight writers at once spread over the eight connections.
writers=()
for i in $(seq 1 8); do
    ( head -c $((512 << 10)) /dev/urandom > "$T/w$i.bin"; sudo -n cp "$T/w$i.bin" "$MNT/w$i.bin" ) &
    writers+=($!)
done
# Only the writers: a bare wait would wait for the daemon too.
wait "${writers[@]}"
check "nconnect=8 makes eight connections" "$(conns)" 8
ok=0
for i in $(seq 1 8); do [ "$(sha "$MNT/w$i.bin")" = "$(sha "$T/w$i.bin")" ] && ok=$((ok + 1)); done
check "eight files written at once over the eight connections read back" "$ok" 8
ok=0
for i in $(seq 1 8); do
    [ "$(s3 "$ANN" "$U/fotos/w$i.bin" | sha256sum | cut -d' ' -f1)" = "$(sha "$T/w$i.bin")" ] && ok=$((ok + 1))
done
check "and are S3's" "$ok" 8

# A folder of 12,000 names: more than any READDIR answers at once, so the client follows the cookies.
sudo -n python3 - "$MNT/many" <<'PY'
import os, sys
os.mkdir(sys.argv[1])
for i in range(12000):
    os.close(os.open(os.path.join(sys.argv[1], "n%05d" % i), os.O_CREAT | os.O_WRONLY, 0o644))
PY
listing() { ls -f "$MNT/many" | grep -v '^\.\.\?$' | sort | sha256sum | cut -d' ' -f1; }
want=$(python3 -c 'print("\n".join("n%05d" % i for i in range(12000)))' | sha256sum | cut -d' ' -f1)
check "12,000 names listed, each once" "$(listing)" "$want"

# A process holds a file open with a lock over the restart.
echo before | sudo -n tee "$MNT/held.txt" >/dev/null
sudo -n python3 - "$MNT/held.txt" "$T/held.ready" "$T/held.go" "$T/held.out" <<'PY' &
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDWR)
fcntl.lockf(fd, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
while not os.path.exists(sys.argv[3]):
    time.sleep(0.1)
try:
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, b"after the restart\n")
    os.fsync(fd)
    res = "written"
except OSError as e:
    res = "error " + e.strerror
open(sys.argv[4], "w").write(res)
os.close(fd)
PY
HOLD=$!
for _ in $(seq 1 100); do [ -e "$T/held.ready" ] && break; sleep 0.1; done
check "the holder has its lock" "$([ -e "$T/held.ready" ] && echo yes)" yes
check "a second process is refused the lock the first holds" \
    "$(sudo -n flock -x -n "$MNT/held.txt" echo taken 2>/dev/null || echo refused)" refused
records=$(cat "$T"/d/.fs/nfs-clients.* 2>/dev/null | wc -c)
check "the client holding state is written down" "$([ "$records" -gt 0 ] && echo yes)" yes

"$BIN" stop nfsst >/dev/null 2>&1
"$BIN" start nfsst >"$T/start.out" 2>&1 || echo "  FAIL [start]: $(cat "$T/start.out")"
up || echo "  FAIL [restart]: nothing listens on $PN again"
started=$(date +%s%N)
# The first open after the start: the client reclaims, says RECLAIM_COMPLETE, and the grace ends with it.
got=$(timeout 60 sudo -n cat "$MNT/w1.bin" | sha256sum | cut -d' ' -f1)
waited=$(( ($(date +%s%N) - started) / 1000000 ))
echo "  first read after the restart: ${waited} ms"
check "a file reads after the restart" "$got" "$(sha "$T/w1.bin")"
check "and the grace period ended when the client had reclaimed, not after a lease" \
    "$([ "$waited" -lt 45000 ] && echo yes || echo "no (${waited} ms)")" yes
check "the reclaimed lock is still refused to a second process" \
    "$(timeout 60 sudo -n flock -x -n "$MNT/held.txt" echo taken 2>/dev/null || echo refused)" refused
touch "$T/held.go"
for _ in $(seq 1 300); do [ -s "$T/held.out" ] && break; sleep 0.1; done
check "the descriptor kept over the restart still writes" "$(cat "$T/held.out" 2>/dev/null)" written
wait "$HOLD" 2>/dev/null; HOLD=""
check "and S3 has what it wrote" "$(s3 "$ANN" "$U/fotos/held.txt")" "after the restart"
check "the lock is let go with the close" \
    "$(timeout 60 sudo -n flock -x -n "$MNT/held.txt" echo taken 2>/dev/null)" taken
check "12,000 names listed after the restart, each once" "$(listing)" "$want"
check "the eight connections are back" "$(conns)" 8
drive_done
