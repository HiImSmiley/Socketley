#!/usr/bin/env bash
# suite: host -- bpf() counts only the rights of the initial user namespace, so this needs sudo -n for a network
# namespace, a veth pair and the file capabilities of a copy; it never touches an interface of the host's own
# Integration test: a shield's XDP program on a veth. A user's daemon from a copy with cap_bpf and cap_net_admin
# permitted, as the packaged service has them, in a network namespace sudo made; the client is a second one.
#
# What each check would catch:
#   * the program not attached, or attached and saying nothing of its mode
#   * a ban that XDP does not drop: the SYN reaches the runtime, which counts a refusal at accept
#   * an allowlisted address dropped because a blocklist names its network
#   * a source over the packet rate banned, rather than only having the excess dropped
#   * a trap that bans on a SYN alone, which a forged source address would turn on anybody
#   * a trap that does not ban after a full handshake; a datagram to a trap port passed or banned
#   * a second shield on the same interface replacing the first's program
#   * a shield that stops and leaves its program on the interface
#   * the shield's rights in any other worker
#   * a store to the stack in the program, which the verifier fences for a loader without CAP_PERFMON (S1: three
#     fences put 139 ns on a dropped packet at 8 cores where the same lookups unfenced cost 97)
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
BPF_ADMIN=$(( (1 << 39) | (1 << 12) ))

stage() {
    . "$HERE/lib_daemon.sh"
    . "$HERE/lib_ports.sh"
    exec 2>&1
    PASS=0; FAIL=0
    check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
    has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }
    capmask() { local h; h=$(sed -n "s/^$2:[[:space:]]*//p" "/proc/$1/status" 2>/dev/null); echo $(( 16#${h:-0} )); }
    # sudo in a namespace of no network cannot resolve this host's name, and says so on every call.
    sudo() { command sudo "$@" 2> >(grep -v "unable to resolve host" >&2); }
    daemon_isolate shieldxdp
    unset SOCKETLEY_CONFIG
    T=$SOCKETLEY_TMPD
    H=10.80.0.1; P=$((SL_PORT_BASE + 1930))
    # The client's namespace, held by a sleeper whose own pid is written down, for nsenter.
    sudo -n unshare -n sh -c 'echo $$ > "$1"; exec sleep 100000' sh "$T/nsb.pid" 2>/dev/null &
    disown $!
    for _ in $(seq 1 50); do [ -s "$T/nsb.pid" ] && break; sleep 0.1; done
    NSB=$(cat "$T/nsb.pid")
    cleanup() { sudo -n kill "$NSB" 2>/dev/null; daemon_stop; }
    trap cleanup EXIT
    sudo -n ip link add sx0 type veth peer name sx1 netns "/proc/$NSB/ns/net"
    sudo -n ip addr add "$H/16" dev sx0
    sudo -n ip link set sx0 up
    inb() { sudo -n nsenter -t "$NSB" -n -- "$@"; }
    inb ip link set lo up
    for a in 10.80.0.2 10.80.0.3 10.80.0.5 10.80.1.7 10.80.1.8 10.80.2.2; do inb ip addr add "$a/16" dev sx1; done
    inb ip link set sx1 up
    printf '10.80.1.0/24\n' > "$T/block.txt"
    printf '10.80.1.7\n' > "$T/allow.txt"
    printf 'function on_start() self.rate(1000) end\n' > "$T/rate.lua"

    daemon_start "$DBIN"
    mkdir -p "$T/site"; echo hello > "$T/site/index.html"
    out=$("$BIN" create shield sh --interface sx0 --blocklist "$T/block.txt" --allowlist "$T/allow.txt" \
        --lua "$T/rate.lua" -s 2>&1)
    check "a shield on sx0 is made" "$out" ""
    "$BIN" create web site -p "$P" --bind "$H" --root "$T/site" --shield sh -s >/dev/null 2>&1
    "$BIN" create cache c -p $((P + 1)) -s >/dev/null 2>&1
    for _ in $(seq 1 50); do ss -ltn "sport = :$P" | grep -q LISTEN && break; sleep 0.1; done
    st=""; for _ in $(seq 1 30); do st=$("$BIN" stats sh 2>&1); printf '%s' "$st" | grep -q "^xdp:\(native\|generic\)" && break; sleep 0.1; done
    has "XDP is attached to sx0, and stats says how" "$st" "xdp_interfaces:sx0=(native|generic)"
    has "the kernel shows the program on sx0" "$(ip -d link show sx0)" "prog/xdp"
    # The program as the verifier rewrote it; /usr/sbin/bpftool is a wrapper that refuses a kernel it has no tools for.
    bt=$(ls /usr/lib/linux-tools-*/bpftool 2>/dev/null | tail -1)
    xid=$(ip -d link show sx0 | sed -n 's|.*prog/xdp id \([0-9]*\).*|\1|p' | head -1)
    if [ -n "$bt" ] && [ -n "$xid" ]; then
        check "the program has no speculation barrier for a packet to pay" \
            "$(sudo -n "$bt" prog dump xlated id "$xid" | grep -c nospec)" 0
    else
        echo "  (no bpftool for this kernel: the barriers are not counted)"
    fi
    sw=$("$BIN" stats sh 2>/dev/null | sed -n 's/^pid://p' | head -1)
    cw=$("$BIN" stats c 2>/dev/null | sed -n 's/^pid://p' | head -1)
    check "the shield's worker holds CAP_BPF and CAP_NET_ADMIN in effect" \
        "$(( $(capmask "$sw" CapEff) & BPF_ADMIN ))" "$BPF_ADMIN"
    check "a cache worker holds neither in effect, permitted or ambient" \
        "$(( ($(capmask "$cw" CapEff) | $(capmask "$cw" CapPrm) | $(capmask "$cw" CapAmb)) & BPF_ADMIN ))" 0
    check "nor does the daemon in effect" "$(( $(capmask "$SOCKETLEY_DPID" CapEff) & BPF_ADMIN ))" 0

    get() { local o rc; o=$(inb curl -s -m 2 --interface "$1" "http://$H:$P/index.html"); rc=$?; [ $rc -eq 0 ] && echo "$o" || echo "rc=$rc"; }
    num() { "$BIN" stats "$1" 2>/dev/null | sed -n "s/^$2://p" | head -1; }
    check "before a ban the client is served" "$(get 10.80.0.2)" hello

    # A ban: the SYN is dropped in the driver, so curl times out and the runtime never sees a connection.
    "$BIN" sh ban 10.80.0.2 1h >/dev/null 2>&1
    shed0=$(num site shed_banned)
    check "a banned address's SYN is dropped, no connection is made" "$(get 10.80.0.2)" "rc=28"
    has "and counted as dropped for its reason" "$(num sh dropped_manual)" "^[1-9]"
    after=$(num site shed_banned)
    check "and the runtime saw nothing to refuse" "${after:-0}" "${shed0:-0}"
    has "why says XDP drops it" "$("$BIN" sh why 10.80.0.2 2>&1)" "dropped by XDP"

    check "a blocklisted network's address is dropped" "$(get 10.80.1.8)" "rc=28"
    check "the allowlist goes first: its address in that network is served" "$(get 10.80.1.7)" hello
    has "and counted as dropped by the list" "$(num sh dropped_list)" "^[1-9]"

    # The packet rate: a burst past 1000 a second has its excess dropped, and bans nothing.
    inb python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.80.0.5", 0))
for i in range(20000): s.sendto(b"x", ("10.80.0.1", 9))'
    has "a burst past the rate is dropped" "$(num sh dropped_rate)" "^[1-9]"
    check "and bans nothing" "$("$BIN" sh why 10.80.0.5 2>&1)" "10.80.0.5: not banned"
    check "the source is served the moment its rate allows" "$(sleep 1; get 10.80.0.5)" hello

    # A forged SYN from an address nobody answers for: the trap answers, no handshake completes, nothing is banned.
    inb python3 -I - <<'EOF'
import socket, struct
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
src, dst = socket.inet_aton("10.80.9.9"), socket.inet_aton("10.80.0.1")
tcp = struct.pack("!HHIIBBHHH", 40000, 2323, 1, 0, 5 << 4, 0x02, 64240, 0, 0)
tcp = tcp[:16] + struct.pack("!H", csum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src, dst)
ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
for _ in range(3): s.sendto(ip + tcp, ("10.80.0.1", 0))
EOF
    sleep 1
    check "a forged SYN to a trap bans nothing" "$("$BIN" sh why 10.80.9.9 2>&1)" "10.80.9.9: not banned"
    has "the trap listens on 2323" "$("$BIN" stats sh 2>&1)" "^traps:.*2323"
    # A datagram to a trap port is dropped and bans nothing.
    inb python3 -I -c '
import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.80.2.2", 0))
for _ in range(5): s.sendto(b"x", ("10.80.0.1", 2323))'
    has "a datagram to a trap port is dropped" "$(num sh dropped_udp_trap)" "^[1-9]"
    check "and bans nothing" "$("$BIN" sh why 10.80.2.2 2>&1)" "10.80.2.2: not banned"
    # A full handshake at the trap bans.
    inb python3 -I -c '
import socket; s = socket.create_connection(("10.80.0.1", 2323), timeout=2, source_address=("10.80.0.3", 0)); s.close()'
    r=""; for _ in $(seq 1 20); do r=$("$BIN" sh why 10.80.0.3 2>&1); printf '%s' "$r" | grep -q banned && break; sleep 0.1; done
    has "a full handshake at a trap bans the address" "$r" "banned as 10.80.0.3, trap"
    check "which is then dropped at every port" "$(get 10.80.0.3)" "rc=28"

    # A second shield on the same interface does not replace the first's program.
    "$BIN" create shield other --interface sx0 -s >/dev/null 2>&1
    st2=""; for _ in $(seq 1 30); do st2=$("$BIN" stats other 2>&1); printf '%s' "$st2" | grep -q "^xdp_interfaces" && break; sleep 0.1; done
    has "a second shield leaves sx0 alone" "$st2" "xdp_interfaces:sx0=off"
    check "and the first's still drops" "$(get 10.80.0.2)" "rc=28"
    "$BIN" stop other >/dev/null 2>&1

    # The shield stopped: the program is gone with its worker.
    runtime_stop_reaped "$BIN" sh >/dev/null
    check "a stopped shield leaves no program on sx0" "$(ip -d link show sx0 | grep -c 'prog/xdp')" 0
    # A runtime looks at the ban file again within 100 ms, so the first try may come before it has.
    r=""; for _ in $(seq 1 20); do r=$(get 10.80.0.2); [ "$r" = hello ] && break; sleep 0.1; done
    check "and its bans no longer hold" "$r" hello

    [ "$FAIL" -gt 0 ] && tail -10 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
    echo "  $PASS passed, $FAIL failed"
    exit "$FAIL"
}

if [ -n "${SL_XDP_STAGE:-}" ]; then
    stage
fi

echo "=== Integration: a shield's XDP program on a veth ==="
if ! sudo -n true 2>/dev/null; then
    echo "  SKIP: bpf() needs the rights of the initial user namespace, and sudo -n is not allowed here"
    exit 0
fi
. "$HERE/lib_daemon.sh"
CAPD=$(cap_dir)
trap 'cap_sweep "$CAPD"; rm -rf "$CAPD"' EXIT
cp "$BIN" "$CAPD/socketley"
if ! sudo -n setcap "cap_bpf,cap_net_admin,cap_setpcap+p" "$CAPD/socketley" 2>/dev/null; then
    echo "  SKIP: sudo -n setcap does not work on $CAPD"
    exit 0
fi
# A user's daemon from the copy, in a network namespace sudo made for it; the namespace and its veth end with it.
sudo -n unshare -n sh -c \
    'ip link set lo up; u=$1 g=$2 h=$3 p=$4; shift 4; exec setpriv --reuid "$u" --regid "$g" --init-groups env HOME="$h" PATH="$p" "$@"' \
    sh "$(id -u)" "$(id -g)" "$HOME" "$PATH" env SL_XDP_STAGE=1 DBIN="$CAPD/socketley" BIN="$BIN" bash "$0"
rc=$?
echo "=== Results: $([ "$rc" -eq 0 ] && echo "all passed" || echo "$rc failed") ==="
exit "$rc"
