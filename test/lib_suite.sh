# What run_all.sh and run_group.sh both decide about a test file -- only ever
# sourced.

# SUITE_SHARD=k/n runs the k-th of n disjoint parts of the suite, so n machines
# share one run; a test belongs to the part its name hashes to, which
# test/ci/assert_suite.sh computes the same way for what each part owes.
suite_in_shard() {   # name -> 0 when SUITE_SHARD is unset or the name is this shard's
    [ -n "${SUITE_SHARD:-}" ] || return 0
    local k=${SUITE_SHARD%/*} n=${SUITE_SHARD#*/}
    [ $(( $(printf '%s' "$1" | cksum | cut -d' ' -f1) % n + 1 )) -eq "$k" ]
}

suite_shard_ok() {   # -> 0 when SUITE_SHARD is unset or a valid k/n
    [ -n "${SUITE_SHARD:-}" ] || return 0
    local k=${SUITE_SHARD%%/*} n=${SUITE_SHARD#*/}
    case "$SUITE_SHARD" in */*) ;; *) return 1 ;; esac
    case "$k" in ''|*[!0-9]*) return 1 ;; esac
    case "$n" in ''|*[!0-9]*) return 1 ;; esac
    [ "$n" -ge 1 ] && [ "$k" -ge 1 ] && [ "$k" -le "$n" ]
}

# A file that measures time or CPU, or that shares the suite's daemon, runs
# alone: the first measures nothing under load, the second has no daemon of
# its own to run beside anybody.  A file that isolates without daemon_isolate
# says so with `# suite: isolated`, which is a claim checked by reading it: 30
# such files ran alone for 350 s a suite, most of the serial phase.
suite_wants_serial() {   # file -> 0 when it must run alone
    grep -q '^# suite: quiet' "$1" && return 0
    grep -q '^# suite: isolated' "$1" && return 1
    grep -q 'daemon_isolate' "$1" || return 0
    return 1
}

# How many of lib_ports.sh's windows another test could claim right now, which
# is the parallelism the machine allows -- a job past it fails in a second with
# "no free 2000-port window", and xargs hands its slot the next file, which
# fails the same way until the list is gone.
suite_free_windows() {
    local listening w p busy n=0
    listening=$(ss -ltnH 2>/dev/null | awk '{ n = split($4, a, ":"); print a[n] }')
    . "$(dirname "${BASH_SOURCE[0]}")/integration/lib_windows.sh"
    for w in $(sl_port_windows); do
        flock -n "/tmp/socketley-ports-$w.lock" true 2>/dev/null || continue
        busy=""
        for p in $listening; do
            case "$p" in ''|*[!0-9]*) continue ;; esac
            if [ "$p" -ge "$w" ] && [ "$p" -lt $((w + 2000)) ]; then busy=1; break; fi
        done
        [ -z "$busy" ] && n=$((n + 1))
    done
    echo "$n"
}

# How many jobs of the given bytes fit beside what is already held, at least
# one: past it the box thrashes rather than fails.  A cgroup's memory.high
# throttles below what the machine has free, so its headroom counts too,
# against what its processes hold, since its page cache is given back first.
suite_mem_slots() {   # bytes per job -> how many fit
    local free cg lim l u n
    free=$(awk '/^MemAvailable:/ { print $2 * 1024 }' /proc/meminfo)
    # Up to the hierarchy's root and including it, which in a container's namespace is the container's own cgroup:
    # a shell in the root ("0::/") walked from /sys/fs/cgroup/ to / and stayed there, as dirname / is /.
    cg="/sys/fs/cgroup$(awk -F: '$1 == "0" { print $3 }' /proc/self/cgroup)"
    cg=${cg%/}
    while [ -d "$cg" ]; do
        for lim in memory.high memory.max; do
            l=$(cat "$cg/$lim" 2>/dev/null); u=$(awk '$1 == "anon" { print $2 }' "$cg/memory.stat" 2>/dev/null)
            case "$l$u" in ''|*[!0-9]*) continue ;; esac
            [ $((l - u)) -lt "$free" ] && free=$((l - u))
        done
        [ "$cg" = /sys/fs/cgroup ] && break
        cg=$(dirname "$cg")
    done
    n=$((free / $1)); [ "$n" -lt 1 ] && n=1
    echo "$n"
}

# How many sanitizer files run at once: each holds about 2 GiB, and its binary's pages are counted beside it.
suite_sanitize_slots() {
    suite_mem_slots 2684354560
}

# Where the last run's per-file seconds are kept, so the longest files start
# first and the run does not end on one 85-second file started last.
SUITE_DURATIONS="${SUITE_DURATIONS:-/tmp/socketley-test-durations-$(id -u)-${SOCKETLEY_CONFIG:-Release}}"

suite_longest_first() {   # list-file -> the same paths, slowest last run first
    awk -v d="$SUITE_DURATIONS" '
        BEGIN { while ((getline l < d) > 0) { split(l, a, " "); secs[a[2]] = a[1] } }
        { n = split($0, p, "/"); s = ($0 in secs) ? secs[$0] : ((p[n] in secs) ? secs[p[n]] : 30)
          printf "%d %s\n", s, $0 }' "$1" | sort -rn | cut -d' ' -f2-
}

suite_save_durations() {   # dir -> its <file>.secs merged into the record
    local dir=$1 tmp
    tmp=$(mktemp "${SUITE_DURATIONS}.XXXXXX") || return 0
    { cat "$SUITE_DURATIONS" 2>/dev/null
      for f in "$dir"/*.secs; do [ -f "$f" ] && echo "$(cat "$f") $(basename "$f" .secs)"; done
    } | awk '{ secs[$2] = $1 } END { for (k in secs) print secs[k], k }' > "$tmp"
    mv -f "$tmp" "$SUITE_DURATIONS"
}

# ─── Namespaces of a file's own ─────────────────────────────────────────────
# A file run in a user, network, mount and process namespace of its own has a
# loopback with every port, a /tmp of its own and a process table of its own:
# no port window, no shared socket and no other file's daemon can reach it, and
# the kernel ends every process it left when it ends.  A file that needs the
# host's own processes or files as root owns them says `# suite: host` and runs
# on the host beside the others, in a port window as before.  Where the machine forbids
# unprivileged user namespaces (Ubuntu's AppArmor default), files share the host
# as before.
suite_ns_ok() {
    unshare --user --map-current-user --keep-caps --net --mount --pid --fork --mount-proc \
        sh -c 'ip link set lo up && mount --bind /var/tmp /tmp && setpriv --inh-caps=-all --ambient-caps=-all true' \
        2>/dev/null
}

suite_ns_run() {   # root file [command] -> the exit of the file, or of the command named by it, run in namespaces of its own with its /tmp under root
    # A file that says `# suite: host` needs the host's network (its containers, its resolver) and runs on it, whoever
    # asks: run_all.sh sorted such files out itself, and a gate that did not ran them where they cannot pass.
    if [ -z "${3:-}" ] && [ -f "$2" ] && grep -q '^# suite: host' "$2"; then
        bash "$2"
        return
    fi
    local dir="$1/$(basename "$2" .sh)"
    rm -rf "$dir" "$dir.hosts" "$dir.sshconf"; mkdir -p "$dir" "$dir.sshconf"
    # The machine's name is its address beside the loopback, as the host's resolver, out of reach here, would say --
    # and only that: a line of the host's own for it (a container's, a cloud image's) comes first and names an address
    # this namespace does not have, so its name is taken out of every line that has it.
    { awk -v h="$(hostname)" '/^[[:space:]]*(#|$)/ { print; next }
          { o = $1; for (i = 2; i <= NF; i++) if ($i != h) o = o " " $i; if (o != $1) print o }' /etc/hosts
      echo "198.19.255.1 $(hostname)"; } > "$dir.hosts"
    # The file's HOME is one of its own, which hid the Python modules this user installed for the tests (lz4,
    # zstandard, kafka-python, boto3 under ~/.local): a helper that finds no module sends less or skips, and the
    # gate lost those rows without a word. Python is told where they are, as found before the namespace is entered.
    local pybase="${PYTHONUSERBASE:-$(python3 -m site --user-base 2>/dev/null)}"
    # So are the clients and the Kafka release of the compat kit under ~/.local/share/socketley-test/compat, which a
    # file finds through these names before its HOME: some twenty Kafka-tools rows were skipped in the namespace. And
    # the other systems a file compares with, found the same way (an ACME server, nats-server, Dovecot, Debezium,
    # Karapace).
    local compat="$HOME/.local/share/socketley-test/compat" perf="$HOME/socketley-perf"
    # The capabilities the namespace gives are kept for bringing the loopback up and mounting /tmp, and given up
    # before the file runs, so it is the user it would be on the host: a file of mode 000 is refused to it.
    PYTHONUSERBASE="$pybase" SOCKETLEY_COMPAT_BIN="${SOCKETLEY_COMPAT_BIN:-$compat/bin}" \
        SOCKETLEY_COMPAT_NODE="${SOCKETLEY_COMPAT_NODE:-$compat/node}" SOCKETLEY_COMPAT_GO="${SOCKETLEY_COMPAT_GO:-$compat/go}" \
        PEBBLE_DIR="${PEBBLE_DIR:-$HOME/.local/share/socketley-test/acme}" \
        NATS_SERVER="${NATS_SERVER:-$perf/stream/compet/nats/nats-server}" \
        DOVECOT_ROOT="${DOVECOT_ROOT:-$perf/search/compat/dovecot24/root}" \
        DEBEZIUM_DIR="${DEBEZIUM_DIR:-$perf/stream/compet/debezium-3.7.1}" \
        KARAPACE_VENV="${KARAPACE_VENV:-$perf/stream/compet/karapace-venv}" \
        unshare --user --map-current-user --keep-caps --net --mount --pid --fork --mount-proc --kill-child -- bash -c '
        ip link set lo up || exit 2
        # An address that is not loopback, which a test of what reaches this machine from elsewhere needs, in the
        # benchmarking range no test names: 192.0.2.x is what tests use for an address the host does not have, and
        # 198.18.0.x are the hosts of the lab zone (lib_lab_dns.sh), whose reverse lookup this name would answer first.
        # Without the dummy module, which a user namespace cannot load, it goes on the loopback device: the name of
        # the machine resolves to it, and a daemon advertising that name is dialled there by the other daemons.
        { ip link add sl0 type dummy 2>/dev/null && ip addr add 198.19.255.1/24 dev sl0 && ip link set sl0 up; } \
            || ip addr add 198.19.255.1/32 dev lo || exit 2
        mount --bind "$1.hosts" /etc/hosts || exit 2
        # The ssh client'"'"'s drop-in folder, empty here: its files are root'"'"'s, an owner this namespace does not map, and
        # OpenSSH 10 refuses a configuration file it cannot tell is root'"'"'s ("Bad owner or permissions on
        # /etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf"), so every SFTP, SCP and rsync file failed in the namespace.
        [ -d /etc/ssh/ssh_config.d ] && { mount --bind "$1.sshconf" /etc/ssh/ssh_config.d || exit 2; }
        mount --bind "$1" /tmp || exit 2
        export HOME=/tmp/home SOCKETLEY_SOCKET=/tmp/suite.sock
        mkdir -p "$HOME"
        [ -n "$3" ] && exec setpriv --inh-caps=-all --ambient-caps=-all bash -c "$3"
        exec setpriv --inh-caps=-all --ambient-caps=-all bash "$2"' _ "$dir" "$2" "${3:-}"
    local rc=$?
    # Its /tmp goes with it, as on tmpfs it is memory.
    chmod -R u+rwx "$dir" 2>/dev/null; rm -rf "$dir" "$dir.hosts" "$dir.sshconf"
    return "$rc"
}

# ─── A memory budget the suites on the machine share ────────────────────────
# A sanitizer process grows to some 400 MiB in its first seconds, so memory free
# at a job's start says nothing about what it will hold: twenty-eight files let
# in at once grew past the machine and the OOM killer took the gate.  So a job
# reserves what it held at its peak the last time, or a default for its build,
# from a budget of the machine's memory less a margin, and starts only once the
# reservations held fit; the first is always let in.  A sampler records each
# job's peak (its processes' share of anonymous memory and swap, found by the
# tag they inherit) for the next run.
SUITE_MEM_RECORD="${SUITE_MEM_RECORD:-/var/tmp/socketley-test-memory-$(id -u)-${SOCKETLEY_CONFIG:-Release}}"
SUITE_BUDGET_FILE="/tmp/socketley-suite-budget-$(id -u)"
# A tag names its run as well as its file, so a sampler counts none of a suite running beside its own.
SUITE_TAG_RUN="${SUITE_TAG_RUN:-${SOCKETLEY_CONFIG:-Release}.$$}"
export SUITE_TAG_RUN

suite_mem_need() {   # name -> kB to reserve
    local kb
    kb=$(awk -v n="$1" '$2 == n { print $1; exit }' "$SUITE_MEM_RECORD" 2>/dev/null)
    [ -n "$kb" ] || { [ "${SOCKETLEY_CONFIG:-Release}" = Sanitize ] && kb=1600000 || kb=500000; }
    echo $(( kb + kb / 5 + 50000 ))
}

# A reservation is a file of its own under the budget's directory, named by the run that holds it and the job's
# shell, so a run that was killed -- by a timeout, or by hand -- leaves nothing that the next one waits on for good:
# a reservation whose run is gone counts for nothing and is cleared. One number in one file, added to and taken
# from, kept a killed gate's 8.6 GB for ever, and every suite after it waited on memory no one held.
suite_budget_held() {   # -> kB held by runs that are alive
    local f run held=0
    for f in "$SUITE_BUDGET_FILE.d"/*; do
        [ -f "$f" ] || continue
        run=${f##*/}; run=${run%%.*}
        if kill -0 "$run" 2>/dev/null; then held=$((held + $(cat "$f" 2>/dev/null || echo 0)))
        else rm -f "$f"; fi
    done
    echo "$held"
}

# What the machine held before the suite came, less the suites already reserving, is no job's to spend: a laptop's
# editor and docker at 3.5 GB went uncounted and sixteen sanitizer files let in beside them paged it for two hours.
if [ -z "${SUITE_MEM_OTHER:-}" ]; then
    SUITE_MEM_OTHER=$(awk -v h="$(suite_budget_held)" '/^MemTotal:/ { t = $2 } /^MemAvailable:/ { a = $2 } /^Shmem:/ { s = $2 }
        END { o = t - a - s - h; print (o > 0 ? o : 0) }' /proc/meminfo)
    export SUITE_MEM_OTHER
fi

# A memory.high or memory.max on a cgroup the suite runs in throttles it to paging long before the machine is full:
# an agent slice's 6.6 GiB held two hours of a sanitizer pass to some fifty files.  So the room the tightest one
# left at the start caps the budget, less what the binaries' own pages need to stay in it.
suite_cgroup_room() {   # -> kB the tightest limit above this shell leaves, or nothing when none is set
    local d f lim used room min=""
    d=/sys/fs/cgroup$(awk -F: '$1 == "0" { print $3 }' /proc/self/cgroup 2>/dev/null)
    while [ "$d" != /sys/fs/cgroup ] && [ -f "$d/memory.stat" ]; do
        for f in memory.high memory.max; do
            lim=$(cat "$d/$f" 2>/dev/null) || continue
            [ "$lim" = max ] && continue
            used=$(awk '$1 == "anon" || $1 == "shmem" { s += $2 } END { print s + 0 }' "$d/memory.stat")
            room=$(( (lim - used) / 1024 ))
            if [ -z "$min" ] || [ "$room" -lt "$min" ]; then min=$room; fi
        done
        d=${d%/*}
    done
    echo "$min"
}
if [ -z "${SUITE_MEM_CAP+set}" ]; then
    SUITE_MEM_CAP=$(suite_cgroup_room)
    [ -n "$SUITE_MEM_CAP" ] && SUITE_MEM_CAP=$(( SUITE_MEM_CAP + $(suite_budget_held) - 1572864 ))
    export SUITE_MEM_CAP
fi

suite_budget_reserve() {   # kB
    local budget held ticket
    mkdir -p "$SUITE_BUDGET_FILE.d"
    ticket="$SUITE_BUDGET_FILE.d/${SUITE_TAG_RUN##*.}.$BASHPID"
    exec 8>"$SUITE_BUDGET_FILE.lock"
    while :; do
        # What the files' own /tmp holds, when it is tmpfs, is memory no reservation counts.
        budget=$(awk -v o="$SUITE_MEM_OTHER" -v c="$SUITE_MEM_CAP" '/^MemTotal:/ { t = $2 } /^Shmem:/ { s = $2 }
            END { b = t - s - o - 3145728; if (c != "" && c + 0 < b) b = c + 0; print b }' /proc/meminfo)
        flock 8
        held=$(suite_budget_held)
        if [ "$held" -le 0 ] || [ $((held + $1)) -le "$budget" ]; then
            echo "$1" > "$ticket"
            flock -u 8; exec 8>&-
            return 0
        fi
        flock -u 8
        sleep 0.5
    done
}

suite_budget_release() {   # kB
    rm -f "$SUITE_BUDGET_FILE.d/${SUITE_TAG_RUN##*.}.$BASHPID"
}

# Every two seconds, each tagged job's processes summed and its peak kept in `dir`/<tag>.mem.
suite_mem_sampler() {   # dir
    local dir=$1 d tag kb
    while :; do
        declare -A now=()
        for d in /proc/[0-9]*; do
            tag=$( { tr '\0' '\n' <"$d/environ"; } 2>/dev/null | sed -n "s|^SUITE_FILE_TAG=$SUITE_TAG_RUN/||p" )
            [ -n "$tag" ] || continue
            # Proportional, so the pages a forked worker still shares with its parent count once.
            kb=$(awk '/^(Pss_Anon|SwapPss):/ { s += $2 } END { print s + 0 }' "$d/smaps_rollup" 2>/dev/null) ||
                kb=$(awk '/^(RssAnon|VmSwap):/ { s += $2 } END { print s + 0 }' "$d/status" 2>/dev/null)
            now[$tag]=$(( ${now[$tag]:-0} + ${kb:-0} ))
        done
        for tag in "${!now[@]}"; do
            [ "${now[$tag]}" -gt "$(cat "$dir/$tag.mem" 2>/dev/null || echo 0)" ] && echo "${now[$tag]}" > "$dir/$tag.mem"
        done
        unset now
        sleep 2
    done
}

# A job marks its end, so the record tells a peak it reached from one a killed run cut short.
suite_mem_done() {   # tag
    [ -n "${SUITE_MEM_DIR:-}" ] && : > "$SUITE_MEM_DIR/$1.done"
    return 0
}

# A finished job's peak replaces the one recorded; a job the run was stopped in keeps the larger of the two.
suite_save_memory() {   # dir -> its <tag>.mem merged into the record
    local tmp f t
    [ -d "$1" ] || return 0
    tmp=$(mktemp "${SUITE_MEM_RECORD}.XXXXXX") || return 0
    { awk '{ print $1, $2, "old" }' "$SUITE_MEM_RECORD" 2>/dev/null
      for f in "$1"/*.mem; do
          [ -f "$f" ] || continue
          t=$(basename "$f" .mem)
          echo "$(cat "$f") $t $([ -f "$1/$t.done" ] && echo done || echo cut)"
      done
    } | awk '$3 == "old" || $3 == "done" || $1 > kb[$2] { kb[$2] = $1 } END { for (k in kb) print kb[k], k }' > "$tmp"
    mv -f "$tmp" "$SUITE_MEM_RECORD"
}

# A job's command in namespaces of its own when the run has them, so two suites' binaries never meet on a port.
suite_job() {   # name command
    if [ -n "${NS_ROOT:-}" ]; then suite_ns_run "$NS_ROOT" "job-$1" "$2"; else bash -c "$2"; fi
}

# Commands run side by side, a line of the list each, `name<TAB>command`, the
# command's output, exit and seconds left in `dir` under its name.
suite_run_jobs() {   # list dir parallel
    local list=$1 dir=$2 par=$3
    export SUITE_JOB_DIR="$dir"
    export -f suite_mem_need suite_mem_done suite_budget_held suite_budget_reserve suite_budget_release suite_ns_run suite_job
    export SUITE_MEM_RECORD SUITE_BUDGET_FILE SUITE_TAG_RUN SOCKETLEY_CONFIG NS_ROOT
    awk -F'\t' '{ print $1 }' "$list" | while IFS= read -r name; do
        printf '%s\0' "$name"
    done | xargs -0 -I{} -P"$par" bash -c '
        name=$1
        cmd=$(awk -F"\t" -v n="$name" "\$1 == n { print \$2; exit }" "$2")
        need=$(suite_mem_need "$name"); suite_budget_reserve "$need"
        t0=$(date +%s)
        SUITE_FILE_TAG="$SUITE_TAG_RUN/$name" suite_job "$name" "$cmd" > "$SUITE_JOB_DIR/$name.log" 2>&1
        echo $? > "$SUITE_JOB_DIR/$name.rc"
        suite_mem_done "$name"
        suite_budget_release "$need"
        echo $(( $(date +%s) - t0 )) > "$SUITE_JOB_DIR/$name.secs"' _ {} "$list"
}
