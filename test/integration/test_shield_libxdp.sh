#!/usr/bin/env bash
# suite: host -- libxdp pins its dispatcher in /sys/fs/bpf, which only root writes, so this runs its daemon as root in a
# network namespace sudo made, on a veth there; it removes the pins of its own dispatcher and no other
# Integration test: a shield joins a libxdp dispatcher another tool put on its interface. Another program (built here
# with clang, attached through libxdp as xdp-loader does) holds the veth; the shield joins it, drops a banned address
# ahead of it and leaves it running; stopped, it leaves only the other; killed, its component stops filtering after the
# five seconds of its lease, and the next shield takes the dead one off.
#
# What each check would catch:
#   * an object libbpf or the verifier refuses (its text is in the note), or a shield that replaces the dispatcher
#   * a component that runs after the other program, or one whose drop the other still sees
#   * the other program cut off: packets the shield passes no longer reach it
#   * a component left in the dispatcher by a shield that stopped
#   * a lease never moved (nothing filtered) or never checked (a dead shield's bans held for good)
#   * a dead worker's component left beside a new one
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

stage() {
    . "$HERE/lib_daemon.sh"
    exec 2>&1
    PASS=0; FAIL=0
    check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
    has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }
    daemon_isolate shieldlx
    unset SOCKETLEY_CONFIG
    T=$SOCKETLEY_TMPD
    # The namespace is this test's alone, so a fixed port collides with nobody; lib_ports' locks are other users'
    # files in /tmp, which root may not open for writing there (fs.protected_regular).
    H=10.83.0.1; P=18980
    unshare -n sh -c 'echo $$ > "$1"; exec sleep 100000' sh "$T/nsb.pid" 2>/dev/null &
    disown $!
    for _ in $(seq 1 50); do [ -s "$T/nsb.pid" ] && break; sleep 0.1; done
    NSB=$(cat "$T/nsb.pid")
    IFX=""; DPID=""
    unpin() {   # this veth's dispatchers' pins, by its index and the dispatcher's program id, and nothing else
        local d
        for d in /sys/fs/bpf/xdp/dispatch-"$IFX"-*; do
            [ -e "$d" ] || continue
            [ -n "$DPIDS" ] && printf '%s\n' $DPIDS | grep -qx "${d##*-}" && rm -rf "$d"
        done
        rmdir /sys/fs/bpf/xdp 2>/dev/null
    }
    DPIDS=""
    note_dispatcher() { local id; id=$(ip -d link show lx0 2>/dev/null | sed -n 's|.*prog/xdp id \([0-9]*\).*|\1|p' | head -1); [ -n "$id" ] && DPIDS="$DPIDS $id"; }
    cleanup() { note_dispatcher; daemon_stop; ip link del lx0 2>/dev/null; unpin; kill "$NSB" 2>/dev/null; }
    trap cleanup EXIT
    ip link add lx0 type veth peer name lx1 netns "/proc/$NSB/ns/net"
    ip addr add "$H/16" dev lx0
    ip link set lx0 up
    IFX=$(ip -o link show lx0 | cut -d: -f1)
    inb() { nsenter -t "$NSB" -n -- "$@"; }
    inb ip link set lo up
    for a in 10.83.0.2 10.83.0.3; do inb ip addr add "$a/16" dev lx1; done
    inb ip link set lx1 up

    # The other program: counts each IPv4 packet it sees by the last byte of its source, and passes it.
    cat > "$T/other.c" <<'EOF'
#include <linux/bpf.h>
#define SEC(n) __attribute__((section(n), used))
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
struct { int (*type)[BPF_MAP_TYPE_ARRAY]; int (*max_entries)[256]; __u32 *key; __u64 *value; } other_seen SEC(".maps");
SEC("xdp") int other_pass(struct xdp_md *ctx)
{
    unsigned char *p = (unsigned char *)(long)ctx->data, *end = (unsigned char *)(long)ctx->data_end;
    if (p + 34 > end || p[12] != 0x08 || p[13] != 0x00)
        return XDP_PASS;
    __u32 k = p[29];
    __u64 *v = bpf_map_lookup_elem(&other_seen, &k);
    if (v)
        __sync_fetch_and_add(v, 1);
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
EOF
    cat > "$T/attach.py" <<'EOF'
import ctypes, socket, sys
x = ctypes.CDLL("libxdp.so.1")
x.xdp_program__open_file.restype = ctypes.c_void_p
x.xdp_program__open_file.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p]
x.libxdp_get_error.argtypes = [ctypes.c_void_p]; x.libxdp_get_error.restype = ctypes.c_long
x.xdp_program__attach.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
p = x.xdp_program__open_file(sys.argv[2].encode(), b"xdp", None)
if not p or x.libxdp_get_error(p): sys.exit("open: %d" % (x.libxdp_get_error(p) if p else -1))
rc = x.xdp_program__attach(p, socket.if_nametoindex(sys.argv[1]), 1, 0)
if rc: sys.exit("attach: %d" % rc)
EOF
    clang-18 -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c "$T/other.c" -o "$T/other.o" 2>&1
    out=$(python3 -I "$T/attach.py" lx0 "$T/other.o" 2>&1 | grep -v 'skipping unrecognized data section')
    check "another program holds lx0 through libxdp" "$out" ""
    note_dispatcher
    bt=$(ls /usr/lib/linux-tools-*/bpftool 2>/dev/null | tail -1)
    # What the other program saw from 10.83.0.$1.
    # This run's map by its id: a dispatcher an earlier run left pinned keeps a map of the same name, and a name then
    # matches two.
    sid=$("$bt" -j map show 2>/dev/null | python3 -I -c 'import json,sys; print(max((m["id"] for m in json.load(sys.stdin) if m.get("name") == "other_seen"), default=""))')
    seen() { "$bt" -j map lookup id "$sid" key "$1" 0 0 0 2>/dev/null | python3 -I -c 'import json,sys; v = json.load(sys.stdin)["value"]; print(v if isinstance(v, int) else int.from_bytes(bytes(int(b, 16) for b in v), "little"))'; }
    # Whether a component of worker $1 is loaded; another test's shields on the box have pids of their own.
    comp() { "$bt" prog show 2>/dev/null | grep -qE "name skl_sh_$1( |$)" && echo yes || echo no; }

    daemon_start "$BIN"
    mkdir -p "$T/site"; echo hello > "$T/site/index.html"
    out=$("$BIN" create shield sh --interface lx0 -s 2>&1)
    check "a shield on lx0 is made" "$out" ""
    "$BIN" create web site -p "$P" --bind "$H" --root "$T/site" --shield sh -s >/dev/null 2>&1
    for _ in $(seq 1 50); do ss -ltn "sport = :$P" | grep -q LISTEN && break; sleep 0.1; done
    st=""; for _ in $(seq 1 50); do st=$("$BIN" stats sh 2>&1); printf '%s' "$st" | grep -q "^xdp_interfaces:lx0=[a-z]" && break; sleep 0.1; done
    has "the shield joins the dispatcher" "$st" "xdp_interfaces:lx0=(native|generic) \(libxdp\)"
    printf '%s\n' "$st" | grep '^note:' | sed 's/^/    /'
    w1=$("$BIN" stats sh 2>/dev/null | sed -n 's/^pid://p' | head -1)
    check "its component sits in the dispatcher, named for its worker" "$(comp "$w1")" yes

    get() { local o rc; o=$(inb curl -s -m 2 --interface "$1" "http://$H:$P/index.html"); rc=$?; [ $rc -eq 0 ] && echo "$o" || echo "rc=$rc"; }
    check "before a ban the client is served" "$(get 10.83.0.2)" hello
    "$BIN" sh ban 10.83.0.2 1h >/dev/null 2>&1
    s0=$(seen 2)
    check "a banned address is dropped" "$(get 10.83.0.2)" "rc=28"
    s1=$(seen 2)
    check "before the other program sees it" "$s1" "$s0"
    o0=$(seen 3)
    check "another address is served" "$(get 10.83.0.3)" hello
    has "and the other program still sees what the shield passes" "$([ "$(seen 3)" -gt "${o0:-0}" ] && echo seen || echo "other_seen ${o0:-?} to $(seen 3)")" seen

    # Stopped: only the other stays, and the ban no longer holds in the driver.
    runtime_stop_reaped "$BIN" sh >/dev/null
    check "a stopped shield leaves its component nowhere" "$(comp "$w1")" no
    has "the other program is still on lx0" "$(ip -d link show lx0)" "prog/xdp"
    note_dispatcher

    # Killed: the lease runs out within five seconds; the next shield takes the dead component off.
    "$BIN" start sh >/dev/null 2>&1
    st=""; for _ in $(seq 1 50); do st=$("$BIN" stats sh 2>&1); printf '%s' "$st" | grep -q "^xdp_interfaces:lx0=[a-z].*libxdp" && break; sleep 0.1; done
    note_dispatcher
    w2=$("$BIN" stats sh 2>/dev/null | sed -n 's/^pid://p' | head -1)
    r=""; for _ in $(seq 1 30); do r=$(get 10.83.0.2); [ "$r" = "rc=28" ] && break; sleep 0.2; done
    check "started again, the ban is dropped in the driver" "$r" "rc=28"
    # The daemon and the worker killed, so nothing starts the shield again: datagrams from the banned address are
    # still dropped ahead of the other program inside the lease, and reach it past the lease.
    udp() { inb python3 -I -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.83.0.2", 0))
for _ in range(50): s.sendto(b"x", ("10.83.0.1", 9))'; sleep 0.3; }
    kill -9 "$SOCKETLEY_DPID" "$w2"
    wait "$SOCKETLEY_DPID" 2>/dev/null
    s2=$(seen 2); udp
    check "a killed shield's component still drops inside its lease" "$(seen 2)" "$s2"
    sleep 6
    s3=$(seen 2); udp
    has "and passes every packet past it" "$([ "$(seen 2)" -ge $(( ${s3:-0} + 50 )) ] && echo passed || echo "other_seen ${s3:-?} to $(seen 2)")" passed
    check "its component is still loaded, pinned by libxdp" "$(comp "$w2")" yes
    daemon_sweep "$SOCKETLEY_SOCKET"
    daemon_start "$BIN"
    w3=""; for _ in $(seq 1 100); do w3=$("$BIN" stats sh 2>/dev/null | sed -n 's/^pid://p' | head -1); [ -n "$w3" ] && "$BIN" stats sh 2>&1 | grep -q "lx0=[a-z].*libxdp" && break; sleep 0.1; done
    note_dispatcher
    check "the next shield takes the dead one's component off" "$(comp "$w2")" no
    check "and joins with its own" "$(comp "$w3")" yes
    s4=$(seen 2); udp
    check "whose ban, kept over the restart, drops again ahead of the other" "$(seen 2)" "$s4"

    runtime_stop_reaped "$BIN" sh >/dev/null
    [ "$FAIL" -gt 0 ] && tail -10 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
    echo "  $PASS passed, $FAIL failed"
    exit "$FAIL"
}

if [ -n "${SL_LX_STAGE:-}" ]; then
    stage
fi

echo "=== Integration: a shield joins a libxdp dispatcher ==="
if ! sudo -n true 2>/dev/null; then
    echo "  SKIP: libxdp pins in /sys/fs/bpf, which needs root, and sudo -n is not allowed here"
    exit 0
fi
for need in clang-18 python3; do
    command -v "$need" >/dev/null || { echo "  SKIP: no $need to build and attach the other program"; exit 0; }
done
if ! ls /usr/lib/x86_64-linux-gnu/libxdp.so.1 >/dev/null 2>&1 || ! ls /usr/lib/linux-tools-*/bpftool >/dev/null 2>&1; then
    echo "  SKIP: no libxdp.so.1 or no bpftool for this kernel"
    exit 0
fi
sudo -n unshare -n env SL_LX_STAGE=1 BIN="$BIN" PATH="$PATH" bash "$0"
rc=$?
echo "=== Results: $([ "$rc" -eq 0 ] && echo "all passed" || echo "$rc failed") ==="
exit "$rc"
