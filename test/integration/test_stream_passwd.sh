#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# `socketley stream passwd`: a --users line written without a daemon (scrypt for PLAIN, SCRAM-SHA-256 and -512 keys),
# other lines and an admin's word kept, a user removed -- then the file signing in a stream's Kafka clients with each
# mechanism (kcat, confluent-kafka) and an mqtt broker's client with the same line.
#
# What each part would catch:
#   * the command starting or needing a daemon
#   * a line another runtime cannot read, or one without the SCRAM keys a Kafka client signs in with
#   * a rewrite of the file that drops or reorders other users, or loses --admin
#   * --delete of a user that is not there answered as done
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
COMPAT="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
skip() { echo "  SKIP: $1 -- $2"; }

echo "=== Integration: socketley stream passwd ==="
export PATH="$COMPAT:$PATH"
daemon_isolate streampasswd
T=$SOCKETLEY_TMPD
P=$((SL_PORT_BASE + 1940))
PM=$((SL_PORT_BASE + 1945))
trap 'daemon_stop' EXIT
U=$T/stream.users

# No daemon is up yet: the command must not start one.
printf 'pencil-of-alice\n' | "$BIN" stream passwd "$U" alice >/dev/null 2>&1 && ok || bad "stream passwd writes a user without a daemon" "$(cat "$U" 2>&1)"
printf 'pencil-of-bob\n' | "$BIN" stream-passwd "$U" bob --admin >/dev/null 2>&1 && ok || bad "stream-passwd --admin writes a second" ""
printf 'pencil-of-carol\n' | "$BIN" stream passwd "$U" carol >/dev/null 2>&1
[ ! -S "$SOCKETLEY_SOCKET" ] && ok || bad "no daemon was started for it" "$(ls -la "$SOCKETLEY_SOCKET")"
[ "$(stat -c %a "$U")" = 600 ] && ok || bad "the file is 0600" "$(stat -c %a "$U")"
grep -qE '^alice:\$scrypt\$[^ ]+ scram-sha-256=[^ ]+ scram-sha-512=[^ ]+$' "$U" && ok || bad "alice's line holds scrypt and both SCRAM keys" "$(grep alice "$U")"
grep -qE '^bob:.* admin$' "$U" && ok || bad "bob's line ends in admin" "$(grep bob "$U")"
[ "$(cut -d: -f1 "$U" | tr '\n' ' ')" = "alice bob carol " ] && ok || bad "the users are in the order written" "$(cut -d: -f1 "$U")"
before_bob=$(grep '^bob:' "$U")
printf 'new-pencil-alice\n' | "$BIN" stream passwd "$U" alice >/dev/null 2>&1
[ "$(cut -d: -f1 "$U" | tr '\n' ' ')" = "alice bob carol " ] && [ "$(grep '^bob:' "$U")" = "$before_bob" ] && ok \
    || bad "a new password for alice keeps every other line as it was" "$(cat "$U")"
printf 'pencil-again-bob\n' | "$BIN" stream passwd "$U" bob >/dev/null 2>&1
grep -qE '^bob:.* admin$' "$U" && ok || bad "a new password for bob, without --admin, keeps him admin" "$(grep '^bob:' "$U")"
printf 'pencil-of-bob\n' | "$BIN" stream passwd "$U" bob >/dev/null 2>&1
"$BIN" stream passwd "$U" carol --delete >/dev/null 2>&1 && ! grep -q '^carol:' "$U" && ok || bad "--delete removes carol" "$(cat "$U")"
out=$("$BIN" stream passwd "$U" nobody --delete 2>&1); rc=$?
[ $rc = 1 ] && grep -qi 'no user' <<<"$out" && ok || bad "--delete of a user who is not there is exit 1, no user" "rc=$rc $out"
out=$(printf 'x\n' | "$BIN" stream passwd "$U" 'bad name' 2>&1); rc=$?
[ $rc = 1 ] && ok || bad "a user name with a space is refused" "rc=$rc $out"
grep -q 'bob' "$U" && grep -q 'admin' <<<"$(grep '^bob:' "$U")" && ok || bad "bob is still admin after alice's rewrite and carol's removal" "$(cat "$U")"

daemon_start "$BIN"
"$BIN" create stream s -p "$P" --users "$U" --dir "$T/d" -s >/dev/null 2>&1 && ok || bad "a stream with the file is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create mqtt m -p "$PM" --users "$U" -s >/dev/null 2>&1 && ok || bad "an mqtt broker with the same file is made" "$(tail -3 "$SOCKETLEY_DLOG")"
for q in "$P" "$PM"; do for _ in $(seq 1 100); do ss -ltn 2>/dev/null | grep -q ":$q " && break; sleep 0.1; done; done
"$BIN" s topic create t >/dev/null 2>&1

if command -v kcat >/dev/null 2>&1; then
    for mech in PLAIN SCRAM-SHA-256 SCRAM-SHA-512; do
        echo "by-$mech" | kcat -P -b "127.0.0.1:$P" -t t -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=$mech \
            -X sasl.username=alice -X sasl.password=new-pencil-alice 2>"$T/kcat.err"
        n=$("$BIN" s consume t --from earliest --count 10 2>/dev/null | grep -c "^by-$mech$")
        [ "$n" = 1 ] && ok || bad "kcat signs in as alice with $mech" "$(tail -2 "$T/kcat.err")"
    done
    echo "old" | timeout 20 kcat -P -b "127.0.0.1:$P" -t t -X security.protocol=SASL_PLAINTEXT -X sasl.mechanism=SCRAM-SHA-512 \
        -X sasl.username=alice -X sasl.password=pencil-of-alice -X message.timeout.ms=5000 2>/dev/null
    n=$("$BIN" s consume t --from earliest --count 10 2>/dev/null | grep -c '^old$')
    [ "$n" = 0 ] && ok || bad "alice's old password signs nobody in" "$n"
else
    skip "kcat signing in with each mechanism" "kcat is not installed"
fi
if python3 -c 'import confluent_kafka' 2>/dev/null; then
    out=$(timeout 60 python3 - "$P" <<'PY' 2>&1
import sys, confluent_kafka as ck, confluent_kafka.admin
a = ck.admin.AdminClient({"bootstrap.servers": "127.0.0.1:%s" % sys.argv[1], "security.protocol": "SASL_PLAINTEXT",
                          "sasl.mechanism": "SCRAM-SHA-512", "sasl.username": "bob", "sasl.password": "pencil-of-bob"})
f = a.create_topics([ck.admin.NewTopic("by-bob", 1)])
f["by-bob"].result(20)
print("made")
PY
)
    [ "$out" = made ] && ok || bad "confluent-kafka signs in as bob (SCRAM-SHA-512) and makes a topic" "$out"
fi
if command -v mosquitto_pub >/dev/null 2>&1; then
    mosquitto_pub -h 127.0.0.1 -p "$PM" -u alice -P new-pencil-alice -t x -m y -q 1 >/dev/null 2>&1 && ok \
        || bad "the mqtt broker signs alice in with the same line" ""
    mosquitto_pub -h 127.0.0.1 -p "$PM" -u alice -P wrong -t x -m y -q 1 >/dev/null 2>&1 && bad "and refuses a wrong password" "taken" || ok
elif python3 -c 'import paho.mqtt.client' 2>/dev/null; then
    out=$(timeout 30 python3 - "$PM" <<'PY' 2>&1
import sys, paho.mqtt.client as mqtt
def rc(user, pw):
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2) if hasattr(mqtt, "CallbackAPIVersion") else mqtt.Client()
    c.username_pw_set(user, pw)
    try:
        c.connect("127.0.0.1", int(sys.argv[1]), 5)
    except Exception as e:
        return "err"
    got = []
    c.on_connect = lambda *a: got.append(a[3] if len(a) > 3 else a[2])
    c.loop_start()
    import time
    for _ in range(50):
        if got: break
        time.sleep(0.1)
    c.loop_stop()
    return str(got[0]) if got else "none"
print(rc("alice", "new-pencil-alice"), rc("alice", "wrong"))
PY
)
    case $out in "Success "*|"0 "*) ok ;; *) bad "the mqtt broker signs alice in with the same line" "$out" ;; esac
    case $out in *" Success"|*" 0") bad "and refuses a wrong password" "$out" ;; *) ok ;; esac
else
    skip "an mqtt client signing in with the same line" "neither mosquitto_pub nor paho-mqtt is installed"
fi

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
