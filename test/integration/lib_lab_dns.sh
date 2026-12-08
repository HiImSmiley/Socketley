#!/usr/bin/env bash
# A namespace of DNS of the test's own, so a resolver under test asks nothing of the internet: dns runtimes serving
# a root (127.0.0.40), lab. (127.0.0.41), example.lab. and a reverse zone (127.0.0.42) and other.lab. (127.0.0.43),
# all on port 53 inside private user, network and mount namespaces, where a test also binds the resolver to
# 127.0.0.1:53 and points the machine's own /etc/resolv.conf at it, so glibc, dig and every other client ask it as
# they ask any resolver.
#
#   lab_enter "$@"        first thing in a file: run the rest of it again inside the namespaces (SKIP without them)
#   lab_resolv_conf       /etc/resolv.conf of the namespace names 127.0.0.1
#   lab_zones <dir>       the zone files; $LAB_EXAMPLE_EXTRA and $LAB_OTHER_EXTRA, when set, are added to
#                         example.lab's and other.lab's (other.lab is never signed, a signed lab's insecure child),
#                         $LAB_TLD_EXTRA to lab.'s and $LAB_ROOT_EXTRA to the root's, for a delegation of a test's
#                         own (under the root, one outside every zone of this machine)
#   lab_up <dir> [signed] the lab's runtimes created and started; signed: with --dnssec, each parent holding its
#                         child's DS and <dir>/anchor the root's, for SOCKETLEY_DNS_TRUST_ANCHOR
#   lab_wait <addr> <port> [udp|tcp]   until something listens there
#   lab_runtimes          the names lab_up made, for a cleanup
#
# The environment a daemon started after lab_env inherits: SOCKETLEY_DNS_ROOT_HINTS=127.0.0.40:53, and
# SOCKETLEY_DNS_TRUST_ANCHOR=none unless a test signs the lab.

# Certificates a strict verifier takes, whatever a test mints (lib_certs.sh).
. "$(dirname "${BASH_SOURCE[0]}")/lib_certs.sh"

lab_enter() {
    if [ -z "${LAB_INSIDE:-}" ]; then
        if ! timeout 20 unshare -r -n -m true 2>/dev/null; then
            echo "  SKIP: unprivileged user+net namespaces are not available here"
            echo "  Results: 0/0 passed (0 failed)"
            exit 0
        fi
        LAB_INSIDE=1 exec timeout 1500 unshare -r -n -m bash "$0" "$@"
    fi
    ip link set lo up 2>/dev/null
    # An address off loopback, as a real machine has: glibc's getaddrinfo with AI_ADDRCONFIG (getent ahosts, most
    # programs) counts no loopback address and, on a namespace of lo alone, asks no nameserver at all.
    ip link add lab0 type dummy 2>/dev/null && ip link set lab0 up 2>/dev/null
    ip addr add 10.250.0.1/24 dev lab0 2>/dev/null
    ip addr add fd00:250::1/64 dev lab0 nodad 2>/dev/null
}

lab_env() {
    export SOCKETLEY_DNS_ROOT_HINTS="127.0.0.40:53"
    export SOCKETLEY_DNS_TRUST_ANCHOR="${SOCKETLEY_DNS_TRUST_ANCHOR:-none}"
}

lab_resolv_conf() {
    printf 'nameserver 127.0.0.1\noptions timeout:3 attempts:1\n' > "$SOCKETLEY_TMPD/resolv.conf"
    mount --bind "$SOCKETLEY_TMPD/resolv.conf" /etc/resolv.conf 2>/dev/null
}

lab_wait() {
    local a=$1 p=$2 kind=${3:-udp} i
    # Until it listens, half a minute at most: a loaded machine took more than the ten seconds this once gave, and a
    # lab that was only slow read as one that never came up.
    for i in $(seq 1 300); do
        if [ "$kind" = udp ]; then ss -lun 2>/dev/null | grep -q "$a:$p " && return 0
        else ss -ltn 2>/dev/null | grep -q "$a:$p " && return 0; fi
        sleep 0.1
    done
    return 1
}

lab_runtimes() { echo "labroot labtld labex labother"; }

lab_zones() {
    local d=$1
    cat > "$d/example.zone" <<'EOF'
$ORIGIN example.lab.
$TTL 300
@          IN SOA ns1 hostmaster ( 1 1800 900 604800 5 )
           IN NS  ns1
           IN MX  10 mail
           IN TXT "v=spf1 -all"
ns1        IN A   127.0.0.42
mail       IN A   198.18.0.25
www        IN A   198.18.0.1
www        IN AAAA 2001:db8::1
alias      IN CNAME www
chain1     IN CNAME chain2
chain2     IN CNAME chain3
chain3     IN CNAME www
far        IN CNAME www.other.lab.
_sip._tcp  IN SRV 10 60 5060 sip
sip        IN A   198.18.0.60
short 5    IN A   198.18.0.5
ads        IN A   198.18.0.66
sub.ads    IN A   198.18.0.67
deep.sub.ads IN A 198.18.0.68
notads     IN A   198.18.0.69
ads-free   IN A   198.18.0.70
tracker    IN A   198.18.0.71
cloak      IN CNAME tracker
wild       IN A   198.18.0.72
x.wild     IN A   198.18.0.73
plain      IN A   198.18.0.74
x.plain    IN A   198.18.0.75
fine.ads   IN A   198.18.0.76
host1      IN A   198.18.0.77
host2      IN A   198.18.0.78
*.many     IN A   198.18.2.1
EOF
    for i in $(seq 1 40); do
        echo "big IN TXT \"record number $i, padded out to make the answer large: xxxxxxxxxxxxxxxxxxxx\""
    done >> "$d/example.zone"
    # Between 512 bytes and 1232: whole with EDNS, truncated without.
    for i in $(seq 1 12); do echo "mid IN TXT \"record $i of an answer of middling size: yyyyyyyyyyyyyyyyyyyyyy\""; done \
        >> "$d/example.zone"
    # A test's own records for example.lab, such as a TLSA, in the zone file's form.
    [ -n "${LAB_EXAMPLE_EXTRA:-}" ] && printf '%s\n' "$LAB_EXAMPLE_EXTRA" >> "$d/example.zone"
    cat > "$d/rev.zone" <<'EOF'
$ORIGIN 18.198.in-addr.arpa.
$TTL 300
@          IN SOA ns1.example.lab. hostmaster.example.lab. ( 1 1800 900 604800 60 )
           IN NS  ns1.example.lab.
1.0        IN PTR www.example.lab.
EOF
    cat > "$d/other.zone" <<'EOF'
$ORIGIN other.lab.
$TTL 300
@          IN SOA ns hostmaster ( 1 1800 900 604800 60 )
           IN NS  ns
ns         IN A   127.0.0.43
www        IN A   198.18.1.7
EOF
    [ -n "${LAB_OTHER_EXTRA:-}" ] && printf '%s\n' "$LAB_OTHER_EXTRA" >> "$d/other.zone"
    return 0
}

# The DS record runtime $1 signs its zone with, in the RFC 3597 form a parent's zone file takes.
lab_ds_rr() {
    local line owner tag alg dt hex i
    # Asked until the runtime has signed its zone and says the DS: its port is bound before its keys are there.
    for i in $(seq 1 300); do
        line=$("$BIN" dnssec "$1" 2>/dev/null | awk '$3 == "DS" && $1 == "'"$2"'" {print; exit}')
        read -r owner _ _ tag alg dt hex <<<"$line"
        [ -n "$hex" ] && break
        sleep 0.1
    done
    [ -n "$hex" ] || return 1
    printf '%s IN DS \\# %d %04x%02x%02x%s\n' "$owner" $((4 + ${#hex} / 2)) "$tag" "$alg" "$dt" "$hex"
}

lab_up() {
    local d=$1 signed=${2:-} sec="" ex_ds="" lab_ds=""
    [ "$signed" = signed ] && sec="--dnssec"
    lab_zones "$d"
    "$BIN" create dns labex -p 53 --bind 127.0.0.42 --zone "$d/example.zone,$d/rev.zone" $sec --proxy none --rrl 0 -s \
        >/dev/null 2>&1
    "$BIN" create dns labother -p 53 --bind 127.0.0.43 --zone "$d/other.zone" --proxy none --rrl 0 -s >/dev/null 2>&1
    lab_wait 127.0.0.42 53 || return 1
    lab_wait 127.0.0.43 53 || return 1
    [ -n "$sec" ] && { ex_ds=$(lab_ds_rr labex example.lab.) || return 1; }
    {
        printf '$ORIGIN lab.\n$TTL 3600\n@ IN SOA ns hostmaster ( 1 1800 900 604800 300 )\n  IN NS ns\n'
        printf 'ns IN A 127.0.0.41\na.root IN A 127.0.0.40\n'
        printf 'example IN NS ns1.example\nns1.example IN A 127.0.0.42\n%s\n' "$ex_ds"
        printf 'other IN NS ns.other\nns.other IN A 127.0.0.43\n'
        if [ -n "${LAB_TLD_EXTRA:-}" ]; then printf '%s\n' "$LAB_TLD_EXTRA"; fi
    } > "$d/lab.zone"
    "$BIN" create dns labtld -p 53 --bind 127.0.0.41 --zone "$d/lab.zone" $sec --proxy none --rrl 0 -s >/dev/null 2>&1
    lab_wait 127.0.0.41 53 || return 1
    [ -n "$sec" ] && { lab_ds=$(lab_ds_rr labtld lab.) || return 1; }
    {
        printf '$ORIGIN .\n$TTL 86400\n@ IN SOA a.root.lab. hostmaster.lab. ( 1 1800 900 604800 86400 )\n'
        printf '  IN NS a.root.lab.\nlab. IN NS ns.lab.\nns.lab. IN A 127.0.0.41\n%s\n' "$lab_ds"
        # The reverse zone hangs off the root here, its server named under lab. with no glue: asked for on the way.
        printf '18.198.in-addr.arpa. IN NS ns1.example.lab.\n'
        if [ -n "${LAB_ROOT_EXTRA:-}" ]; then printf '%s\n' "$LAB_ROOT_EXTRA"; fi
    } > "$d/root.zone"
    "$BIN" create dns labroot -p 53 --bind 127.0.0.40 --zone "$d/root.zone" $sec --proxy none --rrl 0 -s >/dev/null 2>&1
    lab_wait 127.0.0.40 53 || return 1
    if [ -n "$sec" ]; then
        local i
        for i in $(seq 1 300); do
            "$BIN" dnssec labroot 2>/dev/null | awk '$3 == "DS" && $1 == "."' > "$d/anchor"
            [ -s "$d/anchor" ] && break
            sleep 0.1
        done
        [ -s "$d/anchor" ] || return 1
    fi
    return 0
}
