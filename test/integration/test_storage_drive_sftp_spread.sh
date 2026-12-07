#!/usr/bin/env bash
# Integration test: a storage with four shards spreads its SFTP connections over all of them, each shard handing the
# ones it accepts to every shard in turn before the server says a word (sftp::listener::listen_handover). The kernel
# spreads them by a hash of their ports alone, which put 6 of rclone's 13 on one shard: that one, at 96% of a core,
# was the rate of all. A session handed over works as one accepted there: it signs in and lists.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * eight connections on fewer than four shards (no handover, or one handed on again)
#   * a session broken by its handover: the client's banner read on one shard and lost to the other
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage SFTP drive, connections spread over the shards ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's client is not installed"; exit 0; }
daemon_isolate sftpspread
HELD=()
cleanup() { for p in "${HELD[@]}"; do kill "$p" 2>/dev/null; done; daemon_stop; }
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1997)); PF=$((SL_PORT_BASE + 1998)); U="http://127.0.0.1:$P1"
ssh-keygen -q -t ed25519 -N '' -f "$T/id"
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/id.pub")" > "$T/creds"
"$BIN" create storage sftpspread -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" --shards 4 -s \
    > "$T/create" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$KA:$SA" -o /dev/null -X PUT "$U/fotos"
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o IdentitiesOnly=yes -i "$T/id")
for _ in $(seq 1 60); do echo "ls -1 /" | sftp -q -P "$PF" "${O[@]}" -b - ann@127.0.0.1 2>/dev/null | grep -qx fotos && break; sleep 0.5; done
# Every shard listening, and so its mailbox open: a connection for a shard still starting stays where it landed.
for _ in $(seq 1 300); do
    [ "$(ss -ltnpH "sport = :$PF" 2>/dev/null | grep -o 'pid=[0-9]*' | sort -u | wc -l)" -ge 4 ] && break; sleep 0.1
done
# Eight sessions held open: counted on the shards while they are, then each lists the shares and ends.
for i in $(seq 1 8); do
    mkfifo "$T/in$i"
    (sftp -q -P "$PF" "${O[@]}" -b "$T/in$i" ann@127.0.0.1 > "$T/out$i" 2>&1) &
    HELD+=($!)
    exec {fd}>"$T/in$i"; eval "w$i=$fd"
done
for _ in $(seq 1 50); do [ "$(ss -tnH "sport = :$PF" 2>/dev/null | wc -l)" -ge 8 ] && break; sleep 0.2; done
# A connection is handed to its shard after it is taken, which under load comes later than a second.
for _ in $(seq 1 50); do
    shards=$(ss -tnpH "sport = :$PF" 2>/dev/null | grep -o 'pid=[0-9]*' | sort -u | wc -l)
    [ "$shards" -ge 4 ] && break; sleep 0.2
done
check "eight connections are spread over all four shards" "$shards" 4
[ "$shards" = 4 ] || echo "  connections: $(ss -tnpH "sport = :$PF" 2>/dev/null | grep -o 'pid=[0-9]*' | sort | uniq -c | tr -s ' \n' ' ')"
for i in $(seq 1 8); do eval "fd=\$w$i"; printf 'ls -1 /\nbye\n' >&$fd; exec {fd}>&-; done
for p in "${HELD[@]}"; do for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done; done
HELD=()
n=0; for i in $(seq 1 8); do grep -qx /fotos "$T/out$i" 2>/dev/null && n=$((n + 1)); done
check "and each session, handed over or not, signs in and lists the shares" "$n" 8
# A client that reads the server's banner before it sends its own (ssh-keyscan does): every connection, whichever shard
# it goes to, is greeted. Handed over only at its first read, three of four waited with the client until it gave up.
greeted=$(python3 - "$PF" <<'PY'
import socket, sys
n = 0
for _ in range(8):
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), 3)
    s.settimeout(3)
    try:
        n += s.recv(64).startswith(b"SSH-2.0-")
    except OSError:
        pass
    s.close()
print(n)
PY
)
check "a client that waits for the server's banner first is greeted on every shard" "$greeted" 8
drive_done
