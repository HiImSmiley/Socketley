#!/usr/bin/env bash
# Integration test: a storage of two shards, where what a client reaches has to be found on the shard that holds it.
# Sessions: every connection of a client is served by the shard of its ClientGuid -- a TCP one handed there, a QUIC
# one the endpoint of another shard took relayed there -- so a channel bound over QUIC finds its session wherever its
# datagrams land. Opens: shard 0's open table holds every shard's, so an open under an application instance
# (APP_INSTANCE_ID) closes the old client's open of it on the other shard, a parked persistent one too, and an older
# _VERSION is refused there too.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a QUIC connection served by the shard that took it: its binding
#     USER_SESSION_DELETED (the session is the other shard's)
#   * the relay losing or reordering bytes: a channel's write read back wrong
#   * application instances seen per shard: the failover node's open a
#     SHARING_VIOLATION, the old open still reading, the parked one kept
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
. "$HERE/lib_certs.sh"
exec 2>&1

echo "=== Integration: storage SMB drive of two shards, sessions and opens across them ==="
PY=$(drive_python)
[ -n "$PY" ] || { echo "  SKIP: no Python with smbprotocol"; exit 0; }
"$PY" -c 'import spnego' 2>/dev/null || { echo "  SKIP: no pyspnego"; exit 0; }
daemon_isolate smbxshard
BRIDGE=""
trap '[ -n "$BRIDGE" ] && kill "$BRIDGE" 2>/dev/null; daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1941)); PS=$((SL_PORT_BASE + 1942)); PB=$((SL_PORT_BASE + 1943))
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$T/key.pem" -out "$T/cert.pem" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
cat > "$T/shares" <<'SHARES'
[fotos]
bucket = fotos

[ca]
bucket     = fotos
prefix     = ca/
persistent = on
SHARES
"$BIN" create storage xs -p "$P1" --dir "$T/d" --credentials "$T/creds" --tls --cert "$T/cert.pem" --key "$T/key.pem" \
    --smb "127.0.0.1:$PS,quic" --shares "$T/shares" --shards 2 -s >"$T/create.out" 2>&1 \
    || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
U="https://localhost:$P1"
for _ in $(seq 1 100); do [ "$(curl -s --cacert "$T/cert.pem" -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PS") 2>/dev/null && break; sleep 0.1; done
s3t() { curl -s -m 60 --cacert "$T/cert.pem" --aws-sigv4 "aws:amz:us-east-1:s3" -u "$ANN" "$@"; }
s3t -o /dev/null -X PUT "$U/fotos"
stat_of() { "$BIN" stats xs | sed -n "s/^$1://p" | awk '{s+=$1} END {print s+0}'; }
val() { sed -n "s/^$2 //p" <<<"$1"; }

# Opens: application instances across the shards.
o=$("$PY" "$HERE/lib_smb_cross_shard.py" appinst "$PS" "$KA" "$SA" fotos ca 2>&1)
check "the two clients are of different shards" "$(val "$o" shards)" "0 1"
check "the first client's open under an instance" "$(val "$o" a_open)" 0x0
check "the other shard's client under the same instance takes it over" "$(val "$o" b_takes_over)" 0x0
check "and the first open is closed: FILE_CLOSED" "$(val "$o" a_after)" 0xc0000128
check "a versioned open" "$(val "$o" v5_open)" 0x0
check "an older version from the other shard is FILE_FORCED_CLOSED" "$(val "$o" v4_open)" 0xc00000b6
check "and the open stays" "$(val "$o" v5_after_v4)" 0x0
check "a newer one takes over" "$(val "$o" v51_open) $(val "$o" v5_after_v51)" "0x0 0xc0000128"
check "a persistent open under an instance" "$(val "$o" p_open)" 0x0
check "parked when its client went, taken over by the other shard's client" "$(val "$o" q_takes_parked)" 0x0
check "which reads what the first one wrote" "$(val "$o" q_reads)" parked
grep -q Traceback <<<"$o" && { echo "  FAIL [python appinst]: $o"; FAIL=$((FAIL+1)); }

# Sessions: channels bound over QUIC, landing on either shard.
python3 "$HERE/lib_smb_quic.py" bridge "$PB" "$P1" "$T/cert.pem" > "$T/bridge.out" 2>&1 &
BRIDGE=$!
for _ in $(seq 1 100); do grep -q ready "$T/bridge.out" && break; sleep 0.1; done
b=$("$PY" "$HERE/lib_smb_cross_shard.py" bind "$PS" "$PB" "$KA" "$SA" fotos 8 2>&1)
check "eight channels over QUIC bound to a session of the TCP port" "$(val "$b" bound)" 8
check "and every one wrote and read its file" "$(val "$b" worked)" 8
check "some of them landed on the shard not the session's and were relayed to it" \
    "$([ "$(stat_of share_smb_relayed_to_shard)" -ge 1 ] && echo yes || echo "no ($(stat_of share_smb_relayed_to_shard))")" yes
# stats are published once a second or so.
for _ in $(seq 1 50); do [ "$(stat_of share_smb_channels_bound)" = 8 ] && break; sleep 0.1; done
check "the server counted the eight bindings" "$(stat_of share_smb_channels_bound)" 8
grep -q Traceback <<<"$b" && { echo "  FAIL [python bind]: $b"; FAIL=$((FAIL+1)); }

drive_done
