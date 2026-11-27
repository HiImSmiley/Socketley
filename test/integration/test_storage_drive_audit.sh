#!/usr/bin/env bash
# Integration test: where a network drive's audit goes beside its local ring -- each line through the notifier's
# outbox to the --notify-targets the share file names in audit_targets, and into the bucket's server access log --
# and the audit verb's filters.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * audit_targets not read, or its lines not handed to the notifier: the webhook given no line
#   * a target the share file does not name given lines: the other webhook given any
#   * the access log not written: no DRIVE.SMB.* line in the log bucket
#   * the verb's filters ignored: --user or --action giving other lines
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, the audit sent on ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate draudit
PIDS=()
trap 'for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; daemon_stop' EXIT
export SOCKETLEY_STORAGE_LOG_FLUSH_MS=300
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
HOOK=$((SL_PORT_BASE + 1947)); OTHER=$((SL_PORT_BASE + 1948))

# Two webhooks, each writing the bodies it is posted to a file of its own.
for p in "$HOOK" "$OTHER"; do
    python3 - "$p" "$T/hook-$p.log" <<'PY' &
import http.server, sys
port, out = int(sys.argv[1]), sys.argv[2]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        with open(out, "ab") as f:
            f.write(self.rfile.read(n) + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
    PIDS+=($!)
done
for p in "$HOOK" "$OTHER"; do
    for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && break; sleep 0.1; done
done
printf 'siem http://127.0.0.1:%s/audit\nevents http://127.0.0.1:%s/events\n' "$HOOK" "$OTHER" > "$T/targets"
cat > "$T/shares" <<'SHARES'
audit_targets = siem
[fotos]
write = *
SHARES
drive_start draudit --shares "$T/shares" --notify-targets "$T/targets"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
s3 "$ANN" -o /dev/null -X PUT "$U/logs"
cat > "$T/logging.xml" <<XML
<BucketLoggingStatus xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LoggingEnabled><TargetBucket>logs</TargetBucket><TargetPrefix>drive/</TargetPrefix></LoggingEnabled></BucketLoggingStatus>
XML
s3 "$ANN" -o /dev/null -X PUT --data-binary @"$T/logging.xml" "$U/fotos?logging"

echo 'eins' > "$T/a.txt"
smb "$BEN" fotos SMB3_11 "put $T/a.txt a.txt; rename a.txt b.txt; rm b.txt" >/dev/null
hooked() { grep -c "$1" "$T/hook-$HOOK.log" 2>/dev/null || echo 0; }
for _ in $(seq 1 50); do [ "$(hooked '"action":"remove"')" -ge 1 ] && break; sleep 0.2; done
check "the share file's audit target is given each line, a create among them" "$(hooked '"action":"create".*"key":"a.txt"')" 1
check "and the rename and the removal" "$(( $(hooked '"action":"rename"') + $(hooked '"action":"remove"') ))" 2
check "a line names its user and protocol" \
    "$(grep "\"user\":\"ben\"" "$T/hook-$HOOK.log" | grep "\"principal\":\"$KB\"" | grep -q '"protocol":"smb"' && echo yes)" yes
check "a target the share file does not name is given none" "$(grep -c '"action"' "$T/hook-$OTHER.log" 2>/dev/null || echo 0)" 0

# The bucket's access log: its lines delivered as objects under the prefix, each operation DRIVE.<PROTOCOL>.<ACTION>.
logged() { for k in $(s3 "$ANN" "$U/logs?list-type=2&prefix=drive/" | grep -oE '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g'); do
               s3 "$ANN" "$U/logs/$k"; done; }
for _ in $(seq 1 50); do logged | grep -q 'DRIVE.SMB.REMOVE' && break; sleep 0.2; done
check "the bucket's access log has the drive's actions" "$(logged | grep -oE 'DRIVE\.SMB\.(CREATE|RENAME|REMOVE)' | sort -u | tr '\n' ' ')" \
    "DRIVE.SMB.CREATE DRIVE.SMB.REMOVE DRIVE.SMB.RENAME "

# The verb's filters.
check "audit --action gives that action alone" "$("$BIN" draudit audit --action rename --json | grep -vc '"action":"rename"')" 0
check "audit --user gives that user alone, by its id or by the key it signed in with" \
    "$("$BIN" draudit audit --user ben --json | grep -vc '"user":"ben"') $("$BIN" draudit audit --user "$KB" --json | grep -vc '"user":"ben"') $("$BIN" draudit audit --user ben --json | grep -c '"user":"ben"' | sed 's/^[1-9][0-9]*$/some/')" "0 0 some"
check "and the table has a head" "$("$BIN" draudit audit 5 | head -1 | grep -c 'TIME (UTC)')" 1
drive_done
