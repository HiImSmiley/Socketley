#!/usr/bin/env bash
# suite: host -- bpf() counts only the rights of the initial user namespace, so this needs sudo -n for a network
# namespace, a veth pair, a sysctl of that namespace and the file capabilities of a copy; no interface of the host's own
# Integration test: a shield's XDP SYN stage (Linux 6.0) on a veth. With net.ipv4.tcp_syncookies = 2 a flood of SYNs
# from forged sources past 10,000 a second to a runtime's port is answered in the driver with the kernel's cookie, and
# a real client still connects; with 1 the stage stays off and says why; a port no runtime holds is never answered.
#
# What each check would catch:
#   * the stage refused by the verifier or missing on a kernel that has the helpers, which stats names in its note
#   * a SYN-ACK from XDP with a wrong IP or TCP checksum, no MSS option, or not to the SYN's source and port
#   * a cookie the kernel does not take at the ACK, so a real client's handshake fails under a flood
#   * cookies sent while tcp_syncookies is not 2, so the kernel resets every such connection at its ACK
#   * a SYN to a port no runtime holds answered by the stage, which would turn the host into a SYN-ACK reflector
#   * a speculation barrier in the program with the stage (the stage must store only to the scratch and the packet)
set -u

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)

stage() {
    . "$HERE/lib_daemon.sh"
    . "$HERE/lib_ports.sh"
    exec 2>&1
    PASS=0; FAIL=0
    check() { if [ "$2" = "$3" ]; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got '$2', want '$3'"; fi; }
    has() { if printf '%s' "$2" | grep -qE -- "$3"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$1]: '$3' not in: $2"; fi; }
    sudo() { command sudo "$@" 2> >(grep -v "unable to resolve host" >&2); }
    daemon_isolate shieldsyn
    unset SOCKETLEY_CONFIG
    T=$SOCKETLEY_TMPD
    H=10.82.0.1; P=$((SL_PORT_BASE + 1970)); FREE=$((SL_PORT_BASE + 1971))
    sudo -n unshare -n sh -c 'echo $$ > "$1"; exec sleep 100000' sh "$T/nsb.pid" 2>/dev/null &
    disown $!
    for _ in $(seq 1 50); do [ -s "$T/nsb.pid" ] && break; sleep 0.1; done
    NSB=$(cat "$T/nsb.pid")
    FLOOD=""
    # iproute2's loader makes /sys/fs/bpf/tc/globals and the links ip and xdp to it where they are missing; taken away
    # again when this run made them.
    HAD_TC=$(sudo -n ls -d /sys/fs/bpf/tc 2>/dev/null)
    unpin() {
        [ -n "$HAD_TC" ] && return
        sudo -n rmdir /sys/fs/bpf/tc/globals 2>/dev/null
        for l in ip xdp; do [ -L "/sys/fs/bpf/$l" ] || sudo -n test -L "/sys/fs/bpf/$l" && sudo -n rm -f "/sys/fs/bpf/$l"; done
        sudo -n rmdir /sys/fs/bpf/tc 2>/dev/null
    }
    cleanup() { [ -n "$FLOOD" ] && sudo -n kill "$FLOOD" 2>/dev/null; sudo -n kill "$NSB" 2>/dev/null; daemon_stop; unpin; }
    trap cleanup EXIT
    sudo -n ip link add sy0 type veth peer name sy1 netns "/proc/$NSB/ns/net"
    sudo -n ip addr add "$H/16" dev sy0
    sudo -n ip link set sy0 up
    inb() { sudo -n nsenter -t "$NSB" -n -- "$@"; }
    inb ip link set lo up
    inb ip addr add 10.82.0.2/16 dev sy1
    inb ip link set sy1 up
    # XDP_TX on a veth in native mode needs NAPI at the peer; GRO on did not start it on Linux 7.2 (256 sent, then
    # every one an xdp_tx_error), an XDP program on the peer does: one that passes everything.
    printf '%s\n' '#include <linux/bpf.h>' \
        'int pass(struct xdp_md *c) __attribute__((section("xdp"), used));' 'int pass(struct xdp_md *c) { return XDP_PASS; }' \
        'char _license[] __attribute__((section("license"), used)) = "GPL";' > "$T/pass.c"
    clang-18 -O2 -target bpf -I/usr/include/x86_64-linux-gnu -c "$T/pass.c" -o "$T/pass.o" 2>&1
    inb ip link set dev sy1 xdpdrv obj "$T/pass.o" sec xdp 2>&1 | grep -v '^$' | sed 's/^/    peer: /'
    sudo -n sysctl -qw net.ipv4.tcp_syncookies=2

    daemon_start "$DBIN"
    mkdir -p "$T/site"; echo hello > "$T/site/index.html"
    out=$("$BIN" create shield sh --interface sy0 -s 2>&1)
    check "a shield on sy0 is made" "$out" ""
    "$BIN" create web site -p "$P" --bind "$H" --root "$T/site" --shield sh -s >/dev/null 2>&1
    for _ in $(seq 1 50); do ss -ltn "sport = :$P" | grep -q LISTEN && break; sleep 0.1; done
    st=""; for _ in $(seq 1 30); do st=$("$BIN" stats sh 2>&1); printf '%s' "$st" | grep -q "^syn_cookies:" && break; sleep 0.1; done
    has "XDP is attached to sy0" "$st" "xdp_interfaces:sy0=(native|generic)"
    has "the program has the SYN stage" "$st" "^syn_cookies:0"
    sleep 1.5   # the port list and the sysctl are read once a second
    st=$("$BIN" stats sh 2>&1)
    check "and no note says it is off" "$(printf '%s\n' "$st" | grep -c '^note:XDP SYN cookies off')" 0
    [ "$(printf '%s\n' "$st" | grep -c '^note:XDP SYN cookies off')" -gt 0 ] && printf '%s\n' "$st" | grep '^note:' | sed 's/^/    /'
    bt=$(ls /usr/lib/linux-tools-*/bpftool 2>/dev/null | tail -1)
    xid=$(ip -d link show sy0 | sed -n 's|.*prog/xdp id \([0-9]*\).*|\1|p' | head -1)
    if [ -n "$bt" ] && [ -n "$xid" ]; then
        check "the program with the stage has no speculation barrier" "$(sudo -n "$bt" prog dump xlated id "$xid" | grep -c nospec)" 0
    fi
    num() { "$BIN" stats sh 2>/dev/null | sed -n "s/^$1://p" | head -1; }

    # The flooder: SYNs from 250 forged sources in 10.82.200.0/24, as fast as one process sends, for $2 seconds.
    cat > "$T/flood.py" <<'EOF'
# flood.py PORT SECONDS [PROBE_FILE]: SYNs from forged sources as fast as one process sends; with PROBE_FILE, one
# handshake from 10.82.0.9 (an address nobody holds, so no stack answers for it) done by hand inside the flood, from
# the same process and so through the same CPU's bucket: its SYN-ACK read off sy1, the ACK sent with the cookie + 1.
import socket, struct, sys, time
dport, secs = int(sys.argv[1]), float(sys.argv[2])
probe = sys.argv[3] if len(sys.argv) > 3 else None
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
dst = socket.inet_aton("10.82.0.1")
def seg(src, sport, seq, ack, flags, opts=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 + len(opts) // 4) << 4, flags, 64240, 0, 0) + opts
    tcp = tcp[:16] + struct.pack("!H", csum(src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src, dst)
    return ip[:10] + struct.pack("!H", csum(ip)) + ip[12:] + tcp
pk = [seg(socket.inet_aton("10.82.200.%d" % i), 20000 + i * 8 + j, 1000 + i, 0, 0x02, b"\x02\x04\x05\xb4")
      for i in range(1, 251) for j in range(8)]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
cap = None
if probe:
    cap = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    cap.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)   # SO_RCVBUFFORCE: the flood's own SYN-ACKs land here too
    cap.bind(("sy1", 0))
    cap.setblocking(False)
me = socket.inet_aton("10.82.0.9"); sport = 40000; outcome = "none"; asked = 0
start = time.time(); end = start + secs; n = 0
half = len(pk) // 2
while time.time() < end:
    # Twice a second after the first, one SYN of the probe's in the middle of a batch, where the stage answers the
    # flood: one sent on its own after a batch was the kernel's every time (measured), the bucket having refilled.
    ask = cap is not None and outcome != "xdp" and time.time() > start + 1 and time.time() > asked + 0.5
    if ask:
        try:
            while True: cap.recv(2048)
        except BlockingIOError: pass
        sport += 1; asked = time.time()
    for k, p in enumerate(pk):
        s.sendto(p, ("10.82.0.1", 0))
        if ask and k == half:
            s.sendto(seg(me, sport, 7000, 0, 0x02, b"\x02\x04\x05\xb4"), ("10.82.0.1", 0))
    n += len(pk)
    if not ask:
        continue
    until = time.time() + 0.02
    while time.time() < until and outcome != "xdp":
        try:
            f = cap.recv(2048)[14:]
        except BlockingIOError:
            time.sleep(0.001); continue
        if f[9] != 6 or f[16:20] != me:
            continue
        t = f[(f[0] & 15) * 4:]
        fp, tp, seq, ack, off, fl, win = struct.unpack("!HHIIBBH", t[:16])
        if tp != sport or fl & 0x12 != 0x12:
            continue
        opts = t[20:(off >> 4) * 4]
        if win == 65535 and opts[:2] == b"\x02\x04" and set(opts[4:]) <= {1}:
            s.sendto(seg(me, sport, 7001, seq + 1, 0x10), ("10.82.0.1", 0)); outcome = "xdp"
        else:
            outcome = "kernel"
if probe:
    open(probe, "w").write("%s %d\n" % (outcome, sport))
print(n, file=sys.stderr)
EOF
    flood() { inb python3 -I "$T/flood.py" "$@" 2>"$T/flood.n" & FLOOD=$!; }
    synacks() {   # synacks PORT SECONDS: what the client's side saw come back to the forged sources, verbose
        inb timeout "$2" tcpdump -n -vv -i sy1 -c 200 "src port $1 and dst net 10.82.200.0/24 and tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)" 2>/dev/null
    }
    get() { local o rc; o=$(inb curl -s -m 3 --interface 10.82.0.2 "http://$H:$P/index.html"); rc=$?; [ $rc -eq 0 ] && echo "$o" || echo "rc=$rc"; }

    c0=$(num syn_cookies)
    flood "$P" 6 "$T/probe"
    sleep 0.5
    seen=$(synacks "$P" 3)
    r=$(get)
    wait "$FLOOD" 2>/dev/null; FLOOD=""
    c1=$(num syn_cookies)
    sent=$(cat "$T/flood.n" 2>/dev/null)
    has "the flood was past the stage's 10,000 a second" "$([ "${sent:-0}" -gt 60000 ] && echo past || echo "only ${sent:-0} in 6 s")" past
    has "the stage answered with cookies" "$([ "${c1:-0}" -gt "${c0:-0}" ] && echo answered || echo "syn_cookies ${c0:-?} to ${c1:-?}")" answered
    has "a SYN-ACK came back to a forged source" "$seen" "10\.82\.0\.1\.$P > 10\.82\.200\.[0-9]+\.[0-9]+: Flags \[S\.\]"
    has "with a correct TCP checksum and the SYN's sequence plus one as its ack" "$seen" "10\.82\.200\.[0-9]+\.[0-9]+: Flags \[S\.\], cksum 0x[0-9a-f]+ \(correct\), seq [0-9]+, ack 1[0-2][0-9][0-9],"
    check "and no checksum was wrong" "$(printf '%s' "$seen" | grep -ci 'incorrect\|bad cksum')" 0
    has "and an MSS option" "$seen" "options \[mss [0-9]+"
    check "a real client connects during the flood" "$r" hello
    read -r how pport < "$T/probe" 2>/dev/null
    check "a handshake inside the flood is answered by the stage" "${how:-none}" xdp
    check "and the kernel takes its cookie at the ACK: the connection is established" \
        "$(ss -tnH state established "( sport = :$P and dst 10.82.0.9:${pport:-0} )" | wc -l)" 1

    # With 1 the kernel would refuse the cookie: the stage stays off and says so.
    sudo -n sysctl -qw net.ipv4.tcp_syncookies=1
    note=""; for _ in $(seq 1 30); do note=$("$BIN" stats sh 2>&1 | grep '^note:XDP SYN cookies off'); [ -n "$note" ] && break; sleep 0.1; done
    has "with tcp_syncookies 1 stats says the stage is off" "$note" "tcp_syncookies is not 2"
    c2=$(num syn_cookies)
    flood "$P" 2; wait "$FLOOD" 2>/dev/null; FLOOD=""
    check "and it answers nothing" "$(num syn_cookies)" "$c2"
    check "the client still connects" "$(get)" hello

    # A port no runtime holds is the kernel's, whatever the flood.
    sudo -n sysctl -qw net.ipv4.tcp_syncookies=2
    sleep 1.5
    c3=$(num syn_cookies)
    flood "$FREE" 4
    sleep 0.5
    seen=$(synacks "$FREE" 2)
    wait "$FLOOD" 2>/dev/null; FLOOD=""
    check "a SYN to a port no runtime holds is never answered by the stage" "$(num syn_cookies)" "$c3"
    check "nor does any SYN-ACK come from it" "$(printf '%s' "$seen" | grep -c 'Flags \[S\.\]')" 0

    sudo -n sysctl -qw net.ipv4.tcp_syncookies=1
    [ "$FAIL" -gt 0 ] && tail -10 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
    echo "  $PASS passed, $FAIL failed"
    exit "$FAIL"
}

if [ -n "${SL_XDP_STAGE:-}" ]; then
    stage
fi

echo "=== Integration: a shield's XDP SYN stage on a veth ==="
if ! sudo -n true 2>/dev/null; then
    echo "  SKIP: bpf() needs the rights of the initial user namespace, and sudo -n is not allowed here"
    exit 0
fi
command -v clang-18 >/dev/null || { echo "  SKIP: no clang-18 for the peer's XDP program"; exit 0; }
kv=$(uname -r | cut -d. -f1-2)
if [ "$(printf '%s\n6.0\n' "$kv" | sort -V | head -1)" != 6.0 ]; then
    echo "  SKIP: the SYN stage needs Linux 6.0, this is $kv"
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
sudo -n unshare -n sh -c \
    'ip link set lo up; u=$1 g=$2 h=$3 p=$4; shift 4; exec setpriv --reuid "$u" --regid "$g" --init-groups env HOME="$h" PATH="$p" "$@"' \
    sh "$(id -u)" "$(id -g)" "$HOME" "$PATH" env SL_XDP_STAGE=1 DBIN="$CAPD/socketley" BIN="$BIN" bash "$0"
rc=$?
echo "=== Results: $([ "$rc" -eq 0 ] && echo "all passed" || echo "$rc failed") ==="
exit "$rc"
