#!/usr/bin/env bash
# suite: isolated -- its own user and network namespaces, daemon, socket, state directory and port window
# Integration test: CAP_NET_ADMIN and CAP_NET_RAW reach a mesh node's worker and no other. A daemon is given them the
# way the packaged service gives them (the ambient set; root in a user namespace of its own with SECBIT_NOROOT, so
# root's execve gives nothing back), and, where sudo -n can setcap a copy, by a file's capabilities.
#
# What each check would catch:
#   * every worker handed the mesh's capabilities: a cache worker with CAP_NET_ADMIN or CAP_NET_RAW in effect,
#     permitted or ambient, or, from a file's capabilities, still in its bounding set
#   * the daemon holding them in effect itself, where any bug of its own could use them
#   * a mesh node not given them: no CAP_NET_ADMIN in its worker, no interface, no link
#   * a node without them starting anyway and failing somewhere below: no sentence that says what it needs
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
ADMIN_RAW=$(( (1 << 12) | (1 << 13) ))
SETPCAP=$(( 1 << 8 ))

# capmask <pid> <field>: CapEff, CapPrm, CapAmb or CapBnd of a process, as a number.
capmask() { local h; h=$(sed -n "s/^$2:[[:space:]]*//p" "/proc/$1/status" 2>/dev/null); echo $(( 16#${h:-0} )); }
pid_of() { "$BIN" stats "$1" 2>/dev/null | sed -n 's/^pid://p' | head -1; }

stage() {   # the checks inside one daemon, given its capabilities by the caller
    . "$HERE/lib_daemon.sh"
    . "$HERE/lib_ports.sh"
    exec 2>&1
    PASS=0; FAIL=0
    check() { if eval "$2"; then PASS=$((PASS+1)); else FAIL=$((FAIL+1)); echo "  FAIL [$SL_CAPS_STAGE: $1]: ${3:-$2}"; fi; }
    ip link set lo up 2>/dev/null
    daemon_isolate meshcaps
    unset SOCKETLEY_CONFIG
    trap 'daemon_stop' EXIT
    daemon_start "$DBIN"
    PC=$((SL_PORT_BASE + 1990)); PK=$((SL_PORT_BASE + 1991))
    "$BIN" create cache c -p "$PK" -s >/dev/null 2>&1
    "$BIN" create mesh home --mode control -p "$PC" -s >/dev/null 2>&1
    for _ in $(seq 1 50); do ss -ltn "sport = :$PC" | grep -q LISTEN && break; sleep 0.1; done
    K=$("$BIN" home key create 2>&1)
    out=$("$BIN" create mesh n1 --mode node --to "http://127.0.0.1:$PC" --join "$K" --hostname n1 -p 41670 -s 2>&1)
    local cw nw
    for _ in $(seq 1 50); do cw=$(pid_of c); [ -n "$cw" ] && break; sleep 0.1; done
    case "$SL_CAPS_STAGE" in
    none)
        refused=""
        for _ in $(seq 1 50); do grep -q "a mesh node needs CAP_NET_ADMIN" "$SOCKETLEY_DLOG" && refused=1 && break; sleep 0.1; done
        check "a node without CAP_NET_ADMIN refuses to start, saying what it needs" '[ -n "$refused" ]' \
            "$out / $(grep -i 'mesh n1' "$SOCKETLEY_DLOG" | tail -3)"
        check "and makes no interface" '! ip link show sl-n1 >/dev/null 2>&1' "$(ip -br link 2>&1)"
        ;;
    file_ep)
        for _ in $(seq 1 100); do "$BIN" n1 peers 2>/dev/null | head -1 | grep -q " running " && break; sleep 0.1; done
        check "a binary whose capabilities are in effect on execve says every worker holds them, and how to keep them" \
            'grep -q "capabilities: every worker holds CAP_NET_ADMIN and CAP_NET_RAW.*+p" "$SOCKETLEY_DLOG"' \
            "$(grep capabilities "$SOCKETLEY_DLOG")"
        check "and its workers start: a cache worker runs, the node links" \
            '[ -n "$cw" ] && "$BIN" n1 peers 2>/dev/null | head -1 | grep -q " running "' "$("$BIN" n1 peers 2>&1 | head -1)"
        ;;
    *)
        for _ in $(seq 1 100); do "$BIN" n1 peers 2>/dev/null | head -1 | grep -q " running " && break; sleep 0.1; done
        nw=$(pid_of n1)
        check "the daemon says it keeps them for mesh nodes" \
            'grep -q "capabilities: CAP_NET_ADMIN and CAP_NET_RAW kept for mesh nodes" "$SOCKETLEY_DLOG"' \
            "$(grep capabilities "$SOCKETLEY_DLOG")"
        check "the daemon has neither in effect" '[ $(( $(capmask "$SOCKETLEY_DPID" CapEff) & (ADMIN_RAW | SETPCAP) )) -eq 0 ]' \
            "$(grep ^Cap "/proc/$SOCKETLEY_DPID/status")"
        check "a cache worker has neither in effect, permitted or ambient" \
            '[ -n "$cw" ] && [ $(( ($(capmask "$cw" CapEff) | $(capmask "$cw" CapPrm) | $(capmask "$cw" CapAmb)) & ADMIN_RAW )) -eq 0 ]' \
            "pid $cw: $(grep ^Cap "/proc/$cw/status" 2>&1)"
        check "a mesh node's worker has both in effect" \
            '[ -n "$nw" ] && [ $(( $(capmask "$nw" CapEff) & ADMIN_RAW )) -eq "$ADMIN_RAW" ]' "pid $nw: $(grep ^Cap "/proc/$nw/status" 2>&1)"
        check "and links, its interface up" '"$BIN" n1 peers 2>/dev/null | head -1 | grep -q " running " && ip link show sl-n1 >/dev/null 2>&1' \
            "$("$BIN" n1 peers 2>&1 | head -1); $(grep 'mesh n1' "$SOCKETLEY_DLOG" | tail -3)"
        if [ "$SL_CAPS_STAGE" = file ]; then
            check "a cache worker's bounding set holds neither, nor CAP_SETPCAP" \
                '[ $(( $(capmask "$cw" CapBnd) & (ADMIN_RAW | SETPCAP) )) -eq 0 ]' "$(grep ^Cap "/proc/$cw/status" 2>&1)"
            check "a mesh node's bounding set holds no CAP_SETPCAP" '[ $(( $(capmask "$nw" CapBnd) & SETPCAP )) -eq 0 ]' \
                "$(grep ^Cap "/proc/$nw/status" 2>&1)"
        fi
        ;;
    esac
    [ "$FAIL" -gt 0 ] && tail -8 "$SOCKETLEY_DLOG" | sed 's/^/    log: /'
    echo "  stage $SL_CAPS_STAGE: $PASS passed, $FAIL failed"
    exit "$FAIL"
}

if [ -n "${SL_CAPS_STAGE:-}" ]; then
    stage
fi

echo "=== Integration: a mesh node's capabilities, and no other worker's ==="
if ! unshare -rn true 2>/dev/null || ! command -v setpriv >/dev/null 2>&1; then
    echo "  SKIP: no unprivileged network namespace or no setpriv here"
    exit 0
fi
if ! unshare -rn ip link add sl-probe type wireguard 2>/dev/null; then
    echo "  SKIP: this kernel makes no WireGuard interface (modprobe wireguard)"
    exit 0
fi
TOTAL_FAIL=0
run_stage() { local name=$1; shift
    "$@" env SL_CAPS_STAGE="$name" DBIN="${DBIN:-$BIN}" BIN="$BIN" bash "$0"; local rc=$?
    TOTAL_FAIL=$((TOTAL_FAIL + rc)); }
NOROOT=(setpriv --securebits +noroot,+noroot_locked,+no_setuid_fixup,+no_setuid_fixup_locked)
run_stage ambient unshare -rn "${NOROOT[@]}" --inh-caps -all,+net_admin,+net_raw --ambient-caps -all,+net_admin,+net_raw
run_stage none unshare -rn "${NOROOT[@]}" --inh-caps -all --ambient-caps -all --bounding-set -all

# A file's capabilities, a user's daemon in a network namespace sudo made for it.
. "$HERE/lib_daemon.sh"
CAPD=$(cap_dir)
trap 'cap_sweep "$CAPD"; rm -rf "$CAPD"' EXIT
cp "$BIN" "$CAPD/socketley"
in_sudo_netns() {   # a user's daemon from the copy, in a network namespace sudo made for it
    sudo -n unshare -n sh -c \
        'ip link set lo up; u=$1 g=$2 h=$3 p=$4; shift 4; exec setpriv --reuid "$u" --regid "$g" --init-groups env HOME="$h" PATH="$p" "$@"' \
        sh "$(id -u)" "$(id -g)" "$HOME" "$PATH" "$@"; }
for f in p ep; do
    if sudo -n setcap "cap_net_admin,cap_net_raw,cap_setpcap+$f" "$CAPD/socketley" 2>/dev/null; then
        DBIN="$CAPD/socketley" run_stage "$([ $f = p ] && echo file || echo file_ep)" in_sudo_netns
        cap_sweep "$CAPD"
    else
        echo "  stage file+$f: SKIP, no sudo -n setcap"
    fi
done

echo "=== Results: $([ "$TOTAL_FAIL" -eq 0 ] && echo "all stages passed" || echo "$TOTAL_FAIL failed") ==="
exit "$TOTAL_FAIL"
