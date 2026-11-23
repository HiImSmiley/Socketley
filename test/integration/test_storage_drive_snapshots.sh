#!/usr/bin/env bash
# Integration test: a share's snapshots -- `socketley <storage> snapshot <share> <name>` keeps the version that was a
# file's latest when it was made from a bucket lifecycle that expires noncurrent versions, while the version after it,
# which no snapshot saw, goes; Previous Versions (smbclient's allinfo) names the snapshot's moment and its @GMT path
# reads the file as it was; `snapshot ... remove` lets the kept version go too. The verb's refusals: a name already
# taken, a name of other characters, a share that is not there, a bucket that keeps no versions.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a snapshot that keeps nothing (the lifecycle expires the version it saw)
#   * a snapshot that keeps every version (the one after it stays too), or one that stays kept after its removal
#   * a snapshot Previous Versions does not list, or whose @GMT path reads another version
#   * a second snapshot of a name, a snapshot of a bucket without versions taken (it would keep nothing)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage share snapshots ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
# A lifecycle day of two seconds: NoncurrentDays=1 expires a version two seconds after the next was made.
export SOCKETLEY_STORAGE_LIFECYCLE_DAY_SECS=2
daemon_isolate drvsnap
trap daemon_stop EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
cat > "$T/shares" <<'SHARES'
[Fotos]
bucket = fotos

[plain]
bucket = plain
SHARES
drive_start drvsnap --shares "$T/shares"
for b in fotos plain; do s3 "$ANN" -o /dev/null -X PUT "$U/$b"; done
s3 "$ANN" -o /dev/null -X PUT --data '<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>' "$U/fotos?versioning"
LC='<LifecycleConfiguration><Rule><ID>nc</ID><Filter></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>'
code=$(s3 "$ANN" -o /dev/null -w '%{http_code}' -X PUT -H "Content-MD5: $(printf %s "$LC" | openssl md5 -binary | base64)" --data "$LC" "$U/fotos?lifecycle")
check "the lifecycle rule is taken" "$code" 200

put() { s3 "$ANN" -D - -o /dev/null -X PUT --data-binary "$1" "$U/fotos/doc.txt" | tr -d '\r' | awk -F': ' 'tolower($1) == "x-amz-version-id" {print $2}'; }
versions() { s3 "$ANN" "$U/fotos?versions&prefix=doc.txt" | grep -oE '<VersionId>[^<]+</VersionId>' | sed 's/<[^>]*>//g' | sort | tr '\n' ' '; }
V1=$(put "the first")
sleep 1.2
out=$("$BIN" drvsnap snapshot fotos before-update 2>&1)
check "a snapshot of the share is made (its name as any case of the share's)" "$out" ""
sleep 1.2
V2=$(put "the second")
sleep 1.2
V3=$(put "the third")
check "three versions" "$(versions | wc -w)" 3

check "the snapshot is listed" "$("$BIN" drvsnap snapshots 2>&1 | awk '$1 == "Fotos" && $2 == "before-update" && $5 == "fotos" {print "listed"}')" listed
check "a second snapshot of the name is refused" "$("$BIN" drvsnap snapshot Fotos before-update 2>&1)" "error: Fotos has a snapshot before-update already"
check "a name of other characters is refused" "$("$BIN" drvsnap snapshot Fotos 'not ok' 2>&1)" "error: a snapshot's name is 1 to 64 letters, digits, '.', '_' or '-'"
check "a share that is not there is refused" "$("$BIN" drvsnap snapshot nowhere x 2>&1)" "error: no share nowhere"
check "a bucket that keeps no versions is refused" "$("$BIN" drvsnap snapshot plain x 2>&1)" \
    "error: the bucket plain keeps no versions, so a snapshot of plain would keep nothing"

# The lifecycle expires the second (noncurrent, seen by no snapshot); the first stays, the snapshot saw it.
for _ in $(seq 1 60); do [[ " $(versions)" != *" $V2 "* ]] && break; sleep 0.5; done
check "the version no snapshot saw expires" "$([[ " $(versions)" == *" $V2 "* ]] && echo kept || echo gone)" gone
sleep 4
check "the version the snapshot saw stays, past its noncurrent days" "$([[ " $(versions)" == *" $V1 "* ]] && echo kept || echo gone)" kept
check "and reads as it was" "$(s3 "$ANN" "$U/fotos/doc.txt?versionId=$V1")" "the first"

# Previous Versions names the snapshot's moment; its @GMT path reads the first version.
at=$("$BIN" drvsnap snapshots --tsv 2>&1 | awk -F'\t' '$2 == "before-update" {print $3}')
s=$(date -u -d "$at UTC" +%s 2>/dev/null)
tokens=$(smb "$ANN" Fotos SMB3 'allinfo doc.txt' | grep -oE '@GMT-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{2}\.[0-9]{2}\.[0-9]{2}' | sort -u)
snap=""
for d in 0 1; do
    tok=$(date -u -d "@$((s + d))" +@GMT-%Y.%m.%d-%H.%M.%S 2>/dev/null)
    grep -qx -- "$tok" <<<"$tokens" && snap=$tok
done
check "allinfo lists the snapshot's moment" "$([ -n "$snap" ] && echo listed || echo "no (at $at; $(tr '\n' ' ' <<<"$tokens"))")" listed
if [ -n "$snap" ]; then
    rm -f "$T/g"
    smb "$ANN" Fotos SMB3 "get $snap\\doc.txt $T/g" >/dev/null
    check "and its @GMT path reads the version of that moment" "$(cat "$T/g" 2>/dev/null)" "the first"
fi

# Removed, the snapshot keeps nothing any more.
check "the snapshot is removed" "$("$BIN" drvsnap snapshot Fotos before-update remove 2>&1)" ""
check "removing it again is refused" "$("$BIN" drvsnap snapshot Fotos before-update remove 2>&1)" "error: Fotos has no snapshot before-update"
for _ in $(seq 1 60); do [[ " $(versions)" != *" $V1 "* ]] && break; sleep 0.5; done
check "without the snapshot the first version expires too" "$([[ " $(versions)" == *" $V1 "* ]] && echo kept || echo gone)" gone
check "the latest stays" "$(s3 "$ANN" "$U/fotos/doc.txt")" "the third"
check "and only it" "$(versions)" "$V3 "
check "no snapshots" "$("$BIN" drvsnap snapshots 2>&1)" "no snapshots"
drive_done
