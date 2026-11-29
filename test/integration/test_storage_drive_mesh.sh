#!/usr/bin/env bash
# Integration test: a share file's mesh identity (share_P76 5.4) -- `from = mesh:<node>[/tag:<t>]`, `bind_user = mesh`,
# `mesh_login` over SMB and the NFS identity of AUTH_SYS -- judged by the whois file the mesh node writes beside
# its state (shared/net/mesh_whois), here written by the test as the node would, each check with another netmap.
# test_mesh_basic.sh shows two real nodes writing it.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * from = mesh: not read, or read from another file: a share offered whoever the address is, or to no one
#   * a tag not judged: a share for tag:laptop offered to a desk without it
#   * a routed address taken for a member: a user of a subnet router's LAN
#   * bind_user = mesh not judged: another user's password signing in from ann's laptop
#   * mesh_login not taken: a guest from ann's laptop refused without --anonymous, or let in from a server without a user
#   * NFS taking the uid AUTH_SYS claims, or the squash user, where whois names the user: a write the share grants
#     ann alone refused from her laptop, or let through from a server that is only the squash user
#   * a share file naming a mesh node with no whois file taken at start
# suite: isolated
set -uo pipefail
BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"
. "$HERE/lib_drive.sh"
exec 2>&1

echo "=== Integration: storage drives, the mesh identity of a share file ==="
command -v smbclient >/dev/null 2>&1 || { echo "  SKIP: smbclient is not installed"; exit 0; }
daemon_isolate drmesh
MNT=""
cleanup() {
    [ -n "$MNT" ] && { sudo -n umount -f -l "$MNT" 2>/dev/null; rmdir "$MNT" 2>/dev/null; }
    daemon_stop
}
trap cleanup EXIT
daemon_start "$BIN"
T="$SOCKETLEY_TMPD"
PN=$((SL_PORT_BASE + 1933))
# The mesh runtime "home"'s whois file, where this daemon's runtimes look for it.
SD=$(ls -d "$HOME"/.local/share/socketley/runtimes* 2>/dev/null | head -1)
[ -n "$SD" ] || { echo "  FAIL [state]: no state directory under $HOME"; exit 1; }
mkdir -p "$SD/mesh/home"; chmod 700 "$SD/mesh" "$SD/mesh/home"
WF="$SD/mesh/home/whois"
# A netmap: this machine's address (127.0.0.1) as the given line says. The storage looks again at most once a second.
netmap() {
    # The node's file as shared/net/mesh_whois writes it: the network's range, then each member's own address, its
    # name, user and tags. A routed address (a subnet router's LAN) has no line: the node names only its members.
    local line="${1#node }"
    case $1 in route\ *) line="";; esac
    { printf 'socketley-mesh-whois 1\nrange 100.64.0.0/10\n'; [ -n "$line" ] && printf '%s\n' "$line"; } > "$WF.new" && mv "$WF.new" "$WF"
    sleep 1.3
}
netmap "node 127.0.0.1 laptop ann tag:laptop"

cat > "$T/shares" <<SHARES
[laptops]
bucket = fotos
prefix = laptops/
write  = *
from   = mesh:home/tag:laptop

[mine]
bucket     = fotos
prefix     = mine/
write      = *
from       = mesh:home
bind_user  = mesh
mesh_login

[nfsmesh]
bucket    = fotos
prefix    = nfs/
protocols = nfs
from      = mesh:home
read      = *
write     = ann
squash    = $KC
SHARES
drive_start drmesh --nfs "127.0.0.1:$PN" --shares "$T/shares"
s3 "$ANN" -o /dev/null -X PUT "$U/fotos"
shares_of() { smbclient -L 127.0.0.1 -p "$PS" -U "${1%%:*}%${1#*:}" -m SMB3 -g 2>/dev/null | awk -F'|' '$1 == "Disk" {print $2}' | sort | tr '\n' ' '; }
for _ in $(seq 1 50); do [ -n "$(shares_of "$ANN")" ] && break; sleep 0.2; done

# ── from = mesh:, its tag, bind_user = mesh ──
check "ann's laptop: the laptops' share and her own" "$(shares_of "$ANN")" "laptops mine "
check "ben signing in from ann's laptop: the laptops' share, not hers" "$(shares_of "$BEN")" "laptops "
netmap "node 127.0.0.1 desk ben -"
check "ben's desk, with no tag: not the laptops' share; his own for him" "$(shares_of "$BEN")" "mine "
check "and nothing for ann from there" "$(shares_of "$ANN")" ""
netmap "route 127.0.0.0/8 router"
check "behind a router: no user, so no share bound to one" "$(shares_of "$ANN")" ""
netmap "node 100.64.0.5 other ann tag:laptop"
check "an address the file does not name: none of them" "$(shares_of "$ANN")" ""

# ── mesh_login: a guest from ann's laptop is ann, with no --anonymous ──
netmap "node 127.0.0.1 laptop ann tag:laptop"
echo "from the laptop" > "$T/g.txt"
smbclient //127.0.0.1/mine -p "$PS" -N -m SMB3 -c "put $T/g.txt guest.txt" > "$T/guest.out" 2>&1
check "a guest from ann's laptop writes as ann" "$(s3 "$ANN" "$U/fotos/mine/guest.txt")" "from the laptop"
netmap "node 127.0.0.1 nas - tag:server"
check "a guest from a server with no user is refused" \
    "$(smbclient //127.0.0.1/mine -p "$PS" -N -m SMB3 -c ls 2>&1 | grep -cE 'NT_STATUS_(LOGON_FAILURE|ACCESS_DENIED|BAD_NETWORK_NAME)')" 1

# ── NFS: the identity is the mesh user, never the uid AUTH_SYS claims ──
if command -v mount.nfs4 >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    mount_nfs() {
        local m; m=$(mktemp -d /tmp/socketley-nfs-XXXXXX)
        sudo -n mount -t nfs4 "127.0.0.1:/nfsmesh" "$m" -o "vers=4.1,port=$PN,proto=tcp,soft,timeo=50,retrans=2,actimeo=0" \
            > "$T/mount.out" 2>&1 || { rmdir "$m"; echo "  FAIL [mount]: $(cat "$T/mount.out")" >&2; return 1; }
        echo "$m"
    }
    netmap "node 127.0.0.1 laptop ann tag:laptop"
    MNT=$(mount_nfs)
    if [ -n "$MNT" ]; then
        sudo -n sh -c "echo by-ann > '$MNT/a.txt'" 2>"$T/w1.err"
        check "ann's laptop writes where only ann may (the mesh user)" "$(s3 "$ANN" "$U/fotos/nfs/a.txt")" "by-ann"
        sudo -n umount "$MNT"; rmdir "$MNT"; MNT=""
        netmap "node 127.0.0.1 nas - tag:server"
        MNT=$(mount_nfs)
        sudo -n sh -c "echo by-nas > '$MNT/b.txt'" 2>"$T/w2.err"
        check "a server with no user is the squash user, who may only read" \
            "$(s3 "$ANN" -o /dev/null -w '%{http_code}' "$U/fotos/nfs/b.txt") $(sudo -n cat "$MNT/a.txt")" "404 by-ann"
    fi
else
    echo "  (no NFS mount here: mount.nfs4 or sudo -n missing; the NFS checks are left out)"
fi

# ── a mesh node with no whois file is refused at start ──
printf '[x]\nbucket = fotos\nfrom = mesh:nowhere\n' > "$T/shares2"
out=$("$BIN" create storage drmesh2 -p $((SL_PORT_BASE + 1936)) --dir "$T/d2" --credentials "$T/creds" \
      --smb "127.0.0.1:$((SL_PORT_BASE + 1937))" --shares "$T/shares2" -s 2>&1)
"$BIN" stop drmesh2 >/dev/null 2>&1; "$BIN" remove drmesh2 >/dev/null 2>&1
check "from = mesh:nowhere without its whois file is refused, saying why" \
    "$(grep -c 'mesh:nowhere' <<<"$out$(tail -20 "$SOCKETLEY_DLOG")" | awk '{print ($1 > 0)}')" 1
drive_done
