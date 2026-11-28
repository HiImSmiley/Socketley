#!/usr/bin/env bash
# Integration test: two Linux cifs mounts of one share whose connections are on two shards of the storage. A program
# on the first holds a file open and writes it; the second renames it over another file (mv); the program writes
# again and closes. The renamed file holds every write, and the old name stays gone.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the writer's staging, on its own shard, left under the old name by a rename the other shard made: its writes
#     after the rename and its close make the old name again (storage_run::moved_elsewhere)
#   * the two mounts on one shard, so "across shards" would be said of nothing
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SMB drive, a file renamed over one cifs mount while a program on another writes it ==="
command -v mount.cifs >/dev/null 2>&1 || { echo "  SKIP: mount.cifs is not installed (cifs-utils)"; exit 0; }
sudo -n true 2>/dev/null || { echo "  SKIP: mounting needs root, and sudo -n asks for a password"; exit 0; }
daemon_isolate cifsrenx
A=""; B=""; WP=""
cleanup() {
    [ -n "$WP" ] && sudo -n kill "$WP" 2>/dev/null
    for m in "$A" "$B"; do [ -n "$m" ] && { sudo -n umount -f -l "$m" 2>/dev/null; rmdir "$m" 2>/dev/null; }; done
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
drive_start cifsrenx --shards 4
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT --data-binary "the old last" "$U/fotos/last"
mnt() { sudo -n mount -t cifs //127.0.0.1/fotos "$1" -o "port=$PS,username=$KA,password=$SA,vers=3.1.1,noperm,nosharesock"; }
A=$(mktemp -d "$T/mnt-XXXXXX"); B=$(mktemp -d "$T/mnt-XXXXXX")
mnt "$A" && mnt "$B" || { echo "  FAIL [mount]"; exit 1; }
sudo -n ls "$A" "$B" >/dev/null
# Each mount is one connection with a client GUID of its own: B again until the two are on two shards.
for _ in $(seq 1 16); do
    [ "$("$BIN" cifsrenx sessions --tsv | cut -f1 | sort -u | wc -l)" -ge 2 ] && break
    sudo -n umount "$B"; sleep 0.3; mnt "$B"; sudo -n ls "$B" >/dev/null
done
check "the two mounts' sessions are on two shards" "$("$BIN" cifsrenx sessions --tsv | cut -f1 | sort -u | wc -l)" 2

GO="$T/go"; READY="$T/ready"
sudo -n python3 - "$A/new" "$READY" "$GO" > "$T/writer.out" 2>&1 <<'PY' &
import os, sys, time
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
os.write(fd, b"sixteen bytes!!!"); os.fsync(fd)
open(sys.argv[2], "w").close()
while not os.path.exists(sys.argv[3]):
    time.sleep(0.05)
os.write(fd, b" and more"); os.fsync(fd)
os.close(fd)
print("writer done")
PY
WP=$!
for _ in $(seq 1 100); do [ -e "$READY" ] && break; sleep 0.1; done
sudo -n mv "$B/new" "$B/last"
touch "$GO"
for _ in $(seq 1 100); do kill -0 "$WP" 2>/dev/null || break; sleep 0.1; done
WP=""
sleep 1.5
check "the program's writes go on" "$(cat "$T/writer.out")" "writer done"
check "the renamed file holds them all" "$(s3 "$ANN" "$U/fotos/last")" "sixteen bytes!!! and more"
check "and the old name stays gone after the program's close" "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/new")" 404
drive_done
