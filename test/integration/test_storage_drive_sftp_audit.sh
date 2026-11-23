#!/usr/bin/env bash
# Integration test: ssh-audit against a storage's --sftp -- no algorithm it fails or warns of, the strict exchange
# offered (Terrapin, CVE-2023-48795), no CVE named -- as an administrator checks a server before opening it to the net.
#
# The one note let pass: curve25519-sha256 (and @libssh.org) "warn" that they give no post-quantum protection, which
# ssh-audit (3.3 and later) says of every exchange that is not post-quantum. mlkem768x25519-sha256 comes first for the
# clients that have it (OpenSSH 9.9 on); curve25519 stays for those that do not (paramiko, sshj, PuTTY before 0.83,
# OpenSSH before 9.9), as share_P76 8.3 decides. The NIST curves are not offered: ecdh-sha2-nistp*, an ecdsa host key.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a weak algorithm offered (sha1, CBC, umac-64, a small group, ssh-rsa with SHA-1, a NIST curve): a finding
#   * the strict exchange not offered: kex-strict-s missing, Terrapin among the CVEs
#   * the post-quantum exchange dropped or not first: mlkem768x25519-sha256 not the first exchange
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp under ssh-audit ==="
SSH_AUDIT="${SSH_AUDIT:-$(command -v ssh-audit)}"
[ -n "$SSH_AUDIT" ] || { echo "  SKIP: ssh-audit is not installed (pip install ssh-audit, or SSH_AUDIT=...)"; exit 0; }
daemon_isolate drsshaudit
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
P1=$((SL_PORT_BASE + 1931)); PF=$((SL_PORT_BASE + 1945))
printf '[ann]\n%s:%s\n' "$KA" "$SA" > "$T/creds"
"$BIN" create storage drsshaudit -p "$P1" --dir "$T/d" --credentials "$T/creds" --sftp "127.0.0.1:$PF" -s \
    > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$PF") 2>/dev/null && break; sleep 0.1; done

"$SSH_AUDIT" -j -p "${SSH_AUDIT_PORT:-$PF}" 127.0.0.1 > "$T/audit.json" 2>&1
# One line per finding (section, algorithm, level) not let pass, the CVEs; then the exchanges and the banner.
python3 - "$T/audit.json" > "$T/found" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except ValueError:
    print("unread: " + open(sys.argv[1]).read()[:300]); sys.exit()
# Only the post-quantum note on curve25519, by its text: any other note on it fails as well.
pq = "does not provide protection against post-quantum attacks"
let_pass = {("kex", "curve25519-sha256", "warn", pq), ("kex", "curve25519-sha256@libssh.org", "warn", pq)}
for section in ("kex", "key", "enc", "mac"):
    for a in d.get(section, []):
        for level in ("fail", "warn"):
            for note in a.get("notes", {}).get(level, []):
                if (section, a["algorithm"], level, note) not in let_pass:
                    print("finding: %s %s [%s] %s" % (section, a["algorithm"], level, note))
for c in d.get("cves", []):
    print("cve: %s" % (c.get("name") if isinstance(c, dict) else c))
print("kex: " + ",".join(a["algorithm"] for a in d.get("kex", [])))
print("banner: %s" % (d.get("banner") or {}).get("raw", ""))
PY
grep -E '^(finding|cve|unread):' "$T/found" | sed 's/^/    /'
check "ssh-audit fails nothing and warns of nothing but curve25519 being no post-quantum exchange" "$(grep -cE '^(finding|cve|unread):' "$T/found")" 0
check "the post-quantum exchange first, the strict marker offered" \
    "$(sed -n 's/^kex: //p' "$T/found" | awk -F, '{print $1, ($0 ~ /kex-strict-s-v00@openssh.com/)}')" "mlkem768x25519-sha256 1"
check "no NIST curve is offered" "$(grep -c 'nistp' "$T/audit.json")" 0
check "the banner is socketley's" "$(sed -n 's/^banner: //p' "$T/found")" "SSH-2.0-socketley"
drive_done
