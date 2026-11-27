#!/usr/bin/env bash
# Integration test: signing in to a drive over SSH with a password and no idp, as OpenSSH's sftp asks for one -- a
# user's name and its login profile's password (scrypt), an access key and its secret -- by `password` and by
# `keyboard-interactive`; and a connection that never signs in, which is ended after the grace.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a login profile's password or an access key's secret not signing in over SSH, a wrong one or an unknown name
#     signing in
#   * the scrypt of a password run on the loop: hash_handoffs counts what went to a digest thread, and a sign-in by
#     a profile's password must raise it (the shard served nothing else for tens of milliseconds a guess before)
#   * guesses without end on one connection
#   * a password that matched lately hashed again, an unknown name costing no scrypt (the time would tell the names)
#   * a client that connects and never signs in holding its slot for the idle time (two hours) and not the grace
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives over SFTP, signing in with a password ==="
command -v sftp >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's client is not installed"; exit 0; }
daemon_isolate drvsftppw
trap daemon_stop EXIT
export SOCKETLEY_SSH_LOGIN_GRACE=3
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1983)); PF=$((SL_PORT_BASE + 1984)); U="http://127.0.0.1:$P1"
printf '[ann]\nadmin = true\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage drvsftppw -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" -s \
    >"$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
iam() { curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:iam" -u "$ANN" -o "$T/iam.out" -w '%{http_code}' "$U/" "$@"; }
check "IAM makes a user" "$(iam -d 'Action=CreateUser&UserName=alice&Version=2010-05-08')" 200
check "and its login profile" "$(iam -d 'Action=CreateLoginProfile&UserName=alice&Password=alicepassword1&Version=2010-05-08')" 200
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

printf '#!/bin/sh\ncat "%s/pw"\n' "$T" > "$T/askpass"; chmod +x "$T/askpass"
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile="$T/known" -o LogLevel=ERROR -o PubkeyAuthentication=no
   -o NumberOfPasswordPrompts=1)
# sign METHOD USER PASSWORD: "in" when sftp signed in and pwd answered.
sign() {
    printf '%s' "$3" > "$T/pw"
    echo pwd | SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
        sftp -q -P "$PF" "${O[@]}" -o PreferredAuthentications="$1" "$2@127.0.0.1" 2>&1 |
        grep -q 'Remote working directory: /$' && echo in || echo refused
}

# The figures of a worker reach `stats` a moment after they changed.
handoffs() { sleep 0.6; "$BIN" stats drvsftppw 2>/dev/null | sed -n 's/^hash_handoffs://p'; }
h0=$(handoffs)
# The storage reads its IAM file again within a moment of the change.
for _ in $(seq 1 20); do [ "$(sign password alice alicepassword1)" = in ] && break; sleep 0.5; done
check "a login profile's password signs in" "$(sign password alice alicepassword1)" in
h1=$(handoffs)
check "and its scrypt ran on a digest thread, not on the loop" "$([ $((h1 - h0)) -ge 1 ] && echo off-loop)" off-loop
check "the same password again is not hashed again" "$(sign password alice alicepassword1) $(( $(handoffs) - h1 ))" "in 0"
h2=$(handoffs)
check "a wrong password is refused" "$(sign password alice alicepassword9)" refused
check "and cost a scrypt off the loop" "$(( $(handoffs) - h2 ))" 1
h3=$(handoffs)
check "an unknown name is refused" "$(sign password nobody alicepassword1)" refused
check "at the cost of a known one" "$(( $(handoffs) - h3 ))" 1
check "keyboard-interactive takes the password" "$(sign keyboard-interactive alice alicepassword1)" in
check "and refuses a wrong one" "$(sign keyboard-interactive alice alicepassword9)" refused
h4=$(handoffs)
check "an access key and its secret sign in" "$(sign password "$KA" "$SA")" in
check "with no scrypt at all" "$(( $(handoffs) - h4 ))" 0
check "and a wrong secret does not" "$(sign password "$KA" "${SA}x")" refused

# Eight guesses on one connection: ended by the server at the sixth, as sshd's MaxAuthTries.
printf '%s' wrongpassword1 > "$T/pw"
check "the sixth wrong password ends the connection" \
    "$(echo pwd | SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none sftp -P "$PF" -o LogLevel=INFO -o NumberOfPasswordPrompts=8 "${O[@]}" -o PreferredAuthentications=password alice@127.0.0.1 2>&1 | grep -ci 'too many authentication failures')" 1

# A client that connects and says nothing more than its version: gone after the grace (3 s here), not kept for hours.
exec 7<>"/dev/tcp/127.0.0.1/$PF"
IFS= read -r -t 5 banner <&7
printf 'SSH-2.0-quiet\r\n' >&7
check "the server names itself" "${banner%%-socketley*}" "SSH-2.0"
t0=$(date +%s)
timeout 20 cat <&7 >/dev/null 2>&1
t1=$(date +%s)
exec 7<&- 7>&-
check "a connection that never signs in is ended after the grace" "$([ $((t1 - t0)) -ge 2 ] && [ $((t1 - t0)) -le 10 ] && echo ended)" ended
check "and one that signs in outlives it" "$( { echo pwd; sleep 6; echo pwd; } | { printf '%s' alicepassword1 > "$T/pw"; SSH_ASKPASS="$T/askpass" SSH_ASKPASS_REQUIRE=force DISPLAY=none sftp -q -P "$PF" "${O[@]}" -o PreferredAuthentications=password alice@127.0.0.1 2>&1; } | grep -c 'Remote working directory: /$')" 2
drive_done
