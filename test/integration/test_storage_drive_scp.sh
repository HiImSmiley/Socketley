#!/usr/bin/env bash
# Integration test: OpenSSH's scp against a storage's --sftp, both ways it speaks -- over SFTP (scp's default since
# OpenSSH 9) and the old protocol (scp -O, `scp -t` and `scp -f` on the server) -- a file, a tree with -r and -p,
# and the bytes back. A file's last write is the object's, which -p's time does not change (as over SMB and NFS).
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * scp -t's records misread (C, D, E, T lines): a file or folder missing, a size wrong
#   * scp -f not sending a tree, or its window not kept: a download cut short
#   * -p's T line (or SETSTAT's times) refused: the tree not carried with -p
#   * a download past the share: a path above / answered
#   * an overwrite kept beside the file as a conflict copy (seen with every put over a name, H4-6)
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage --sftp, scp both ways ==="
command -v scp >/dev/null 2>&1 || { echo "  SKIP: OpenSSH's scp is needed"; exit 0; }
daemon_isolate drscp
trap 'daemon_stop' EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PF=$((SL_PORT_BASE + 1943))
ssh-keygen -q -t ed25519 -N '' -f "$T/key"
# As drive_start makes it, with ann's SSH key in the credentials from the start (they are read again once a minute).
P1=$((SL_PORT_BASE + 1931)); PS=$((SL_PORT_BASE + 1932)); U="http://127.0.0.1:$P1"
printf '[ann]\n%s:%s\nssh_key = %s\n[ben]\n%s:%s\n' "$KA" "$SA" "$(cat "$T/key.pub")" "$KB" "$SB" > "$T/creds"
"$BIN" create storage drscp -p "$P1" --dir "$T/d" --credentials "$T/creds" --smb "127.0.0.1:$PS" \
    --sftp "127.0.0.1:$PF" -s > "$T/create.out" 2>&1 || { echo "  FAIL [create]: $(cat "$T/create.out")"; exit 1; }
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
SSHO=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR)
up() { scp -q -P "$PF" -i "$T/key" "${SSHO[@]}" "$@" 2>&1; }
for _ in $(seq 1 30); do up /dev/null ann@127.0.0.1:/fotos/.probe >/dev/null && break; sleep 0.3; done

head -c $((3 << 20)) /dev/urandom > "$T/one.bin"
echo "a smaller file first" > "$T/two.bin"
mkdir -p "$T/tree/sub"
echo a > "$T/tree/a.txt"; echo b > "$T/tree/sub/b.txt"
touch -d '2020-01-02 03:04:05' "$T/tree/a.txt"
for mode in sftp old; do
    flag=(); [ "$mode" = old ] && flag=(-O)
    up "${flag[@]}" "$T/one.bin" "ann@127.0.0.1:/fotos/$mode-one.bin" >/dev/null
    check "$mode: a file up is the bucket's object" "$(s3 "$ANN" "$U/fotos/$mode-one.bin" | sha256sum | cut -d' ' -f1)" "$(sha "$T/one.bin")"
    up "${flag[@]}" "$T/two.bin" "ann@127.0.0.1:/fotos/$mode-two.bin" >/dev/null
    up "${flag[@]}" "$T/one.bin" "ann@127.0.0.1:/fotos/$mode-two.bin" >/dev/null
    check "$mode: a second copy over a name replaces it, no conflict copy beside it" \
        "$(s3 "$ANN" "$U/fotos?list-type=2&prefix=$mode-two" | grep -o '<Key>[^<]*</Key>' | tr '\n' ' ')$(s3 "$ANN" "$U/fotos/$mode-two.bin" | sha256sum | cut -d' ' -f1)" \
        "<Key>$mode-two.bin</Key> $(sha "$T/one.bin")"
    up "${flag[@]}" -r -p "$T/tree" "ann@127.0.0.1:/fotos/$mode-tree" >/dev/null
    check "$mode: a tree up with -r" "$(s3 "$ANN" "$U/fotos/$mode-tree/sub/b.txt")" "b"
    rm -rf "$T/down-$mode"; mkdir -p "$T/down-$mode"
    up "${flag[@]}" "ann@127.0.0.1:/fotos/$mode-one.bin" "$T/down-$mode/one.bin" >/dev/null
    check "$mode: a file down is the file" "$(sha "$T/down-$mode/one.bin")" "$(sha "$T/one.bin")"
    up "${flag[@]}" -r -p "ann@127.0.0.1:/fotos/$mode-tree" "$T/down-$mode/" >/dev/null
    check "$mode: a tree down with -r" "$(cat "$T/down-$mode/$mode-tree/sub/b.txt" 2>/dev/null)" "b"
done
check "a path above the shares is no way out" \
    "$(up -O "ann@127.0.0.1:/../../etc/passwd" "$T/passwd" >/dev/null; [ -s "$T/passwd" ] && grep -c root "$T/passwd" || echo 0)" 0
drive_done
