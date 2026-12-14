#!/usr/bin/env bash
# Integration test: the drive's SSH host keys and the host certificate its idp signs -- OpenSSH's client, trusting
# only the idp's authority (@cert-authority in known_hosts, StrictHostKeyChecking=yes), signs in to a drive of
# --domain files.drive.test on every one of its shards; the host keys are the same on each and kept over a restart.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * no host certificate asked of the idp, or one a client checking @cert-authority does not take (wrong
#     principal, a user certificate, not offered first)
#   * a shard that offers none: of several connections some are refused by a client that knows only the authority
#     (shard 0 alone asked for the certificate before)
#   * shards with host keys of their own, or new ones after a restart (a client warns of a changed host)
#   * host key files anyone else can read; an RSA key under 3072 bits
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, host keys and the idp's host certificate on every shard ==="
command -v sftp >/dev/null 2>&1 && command -v ssh-keyscan >/dev/null 2>&1 || { echo "  SKIP: OpenSSH is needed"; exit 0; }
daemon_isolate drsftphost
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PI=$((SL_PORT_BASE + 1985)); PF=$((SL_PORT_BASE + 1986)); P1=$((SL_PORT_BASE + 1987)); U="http://files.drive.test:$P1"
# The storage answers its --domain alone, so a request to it names it.
curl() { command curl --resolve "files.drive.test:$P1:127.0.0.1" "$@"; }
I="http://127.0.0.1:$PI"
printf 'cli - device ssh\n' > "$T/clients"
# The sign-in shared under drive.test (--cookie-domain): a runtime of it, as files.drive.test is, may ask for its own host
# certificate (an idp signs another runtime's names only below its --domain or that parent).
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "$I" --cookie-domain drive.test --ssh-ca 8 -s >/dev/null 2>&1 ||
    { echo "  FAIL [idp]: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$I/jwks")" = 200 ] && break; sleep 0.1; done
CA=$("$BIN" idp-ssh auth ca)
ssh-keygen -q -t ed25519 -N '' -f "$T/id" -C ann@test
printf '[ann]\n%s:%s\nssh_key = %s\n' "$KA" "$SA" "$(cat "$T/id.pub")" > "$T/creds"
"$BIN" create storage drsftphost -p "$P1" --dir "$T/d" --credentials "$T/creds" --idp auth --domain files.drive.test \
    --shards 4 --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"

# Only the authority is known: a host key without its certificate is refused.
echo "@cert-authority files.drive.test $CA" > "$T/known_ca"
by_ca() {
    echo 'ls -1 /' | sftp -q -P "$PF" -i "$T/id" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR \
        -o UserKnownHostsFile="$T/known_ca" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes \
        -o HostKeyAlias=files.drive.test -b - ann@127.0.0.1 2>&1 | grep -cx '/fotos'
}
# The shards ask the idp at their start; the answer is there within a moment.
for _ in $(seq 1 50); do [ "$(by_ca)" = 1 ] && break; sleep 0.2; done
sleep 1
n=0; for _ in $(seq 1 24); do [ "$(by_ca)" = 1 ] && n=$((n + 1)); done
check "a client that trusts only the idp's authority signs in on every shard, 24 connections of 24" "$n" 24
ssh-keyscan -p "$PF" -t ed25519 127.0.0.1 2>/dev/null | grep -v '^#' | cut -d' ' -f2- > "$T/scan1"
# The authority trusted for every name: the certificate still holds for the drive's own alone.
echo "@cert-authority * $CA" > "$T/known_any"
named() {
    echo 'ls -1 /' | sftp -q -P "$PF" -i "$T/id" -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR \
        -o UserKnownHostsFile="$T/known_any" -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes \
        -o HostKeyAlgorithms=ssh-ed25519-cert-v01@openssh.com -o HostKeyAlias="$1" -b - ann@127.0.0.1 2>&1 | grep -cx '/fotos'
}
check "the certificate names the drive's domain, and no other host" "$(named files.drive.test) $(named other.drive.test)" "1 0"

# One host key of each kind, the same whichever shard answers.
keys() { for _ in $(seq 1 12); do ssh-keyscan -p "$PF" -t "$1" 127.0.0.1 2>/dev/null | grep -v '^#' | cut -d' ' -f2-; done | sort | uniq | wc -l; }
check "one Ed25519 host key on every shard" "$(keys ed25519)" 1
check "one RSA host key on every shard" "$(keys rsa)" 1
check "the RSA key has 3072 bits" "$(ssh-keyscan -p "$PF" -t rsa 127.0.0.1 2>/dev/null | grep -v '^#' | ssh-keygen -l -f - | cut -d' ' -f1)" 3072
check "the key files are the owner's alone" "$(stat -c %a "$T/d/.ssh/host_ed25519" "$T/d/.ssh/host_rsa" | tr '\n' ' ')" "600 600 "
"$BIN" stop drsftphost >/dev/null 2>&1; "$BIN" start drsftphost >/dev/null 2>&1
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done
for _ in $(seq 1 20); do
    ssh-keyscan -p "$PF" -t ed25519 127.0.0.1 2>/dev/null | grep -v '^#' | cut -d' ' -f2- > "$T/scan2"
    [ -s "$T/scan2" ] && break; sleep 0.3
done
check "and the same after a restart" "$([ -s "$T/scan1" ] && cmp -s "$T/scan1" "$T/scan2" && echo same)" same
drive_done
