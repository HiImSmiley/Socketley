# The 2000-port windows a test may claim, the fixed ones and every one from 31000 to the machine's ephemeral range
# (net.ipv4.ip_local_port_range), none inside it: a client socket in TIME_WAIT there refuses a listener's bind for a minute.
sl_port_windows() {
    local lo=32768 hi=60999 w
    read -r lo hi < /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null || true
    for w in 19000 21000 23000 25000 27000 29000 5000 7000 9000 11000 13000 15000 17000 3000; do
        if ((w + 2000 <= lo || w > hi)); then echo "$w"; fi
    done
    for ((w = 31000; w + 2000 <= lo; w += 2000)); do echo "$w"; done
}
