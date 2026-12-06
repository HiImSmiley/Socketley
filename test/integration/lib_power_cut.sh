# lib_power_cut.sh -- a power cut under a runtime's directory, for the tests of what an acknowledged write keeps.
#
# Each device is a dm-flakey target over a sparse loop image in $SOCKETLEY_TMPD, with ext4 on it, mounted where the
# test says.  pc_cut makes the named devices drop every write from then on, all at once (two of three nodes cut
# together); the test kills its processes, pc_unmount takes the filesystem down (what was only in the page cache goes
# with it, as in a power cut), and pc_restore mounts the device again as the disk holds it.
#
# Two traps, both seen (2026-11-26): a plain `dmsetup suspend` freezes the filesystem and the freeze syncs it, so the
# table is changed with --nolockfs; and ext4 writes what it holds out by itself every 5 s, so it is mounted commit=300.
#
# With PC_FLUSH_DELAY_MS set before pc_make, a dm-delay device over the flakey one holds every flush that long, so an
# answer given before its sync is done is lost at the cut by that margin, not by the ~1 ms a flush takes otherwise.
# PC_WRITE_DELAY_MS holds every write so too, and PC_MOUNT_OPTS adds mount options (sync: a write waits for the device,
# so the two make a disk that takes one write at a time, a few milliseconds each).
#
#   pc_need                 -- prints SKIP and returns 1 without sudo -n, dmsetup, losetup, mkfs.ext4 or dm-flakey
#                              (or dm-delay, with PC_FLUSH_DELAY_MS)
#   pc_make <name> <mnt>    -- a sparse device of PC_SIZE (256M) <name> made, formatted and mounted at <mnt>, owned by the test
#   pc_cut <name>...        -- the devices drop every write from now on, all suspended before any is changed
#   pc_unmount <name>       -- unmounted, waiting while the last process lets go; false if it stays busy
#   pc_restore <name>       -- writes pass again and the filesystem is mounted at its <mnt> as the disk holds it
#   pc_cleanup              -- every device unmounted, removed and its loop let go (from the test's EXIT trap); one
#                              still held is removed when it is let go, since a leaked device keeps its deleted
#                              image's space on /tmp (174 of them held 6.9 GB of the desktop's tmpfs, 2026-12-06)

declare -A PC_LOOP PC_DM PC_MNT PC_SECTORS PC_TOP

pc_need() {
    sudo -n true 2>/dev/null || { echo "  SKIP: needs sudo without a password"; return 1; }
    local t
    for t in dmsetup losetup mkfs.ext4 blockdev; do
        command -v "$t" >/dev/null 2>&1 || [ -x "/usr/sbin/$t" ] || { echo "  SKIP: $t is required"; return 1; }
    done
    sudo -n modprobe dm_flakey 2>/dev/null
    sudo -n dmsetup targets 2>/dev/null | grep -q '^flakey' || { echo "  SKIP: no dm-flakey"; return 1; }
    if [ -n "${PC_FLUSH_DELAY_MS:-}${PC_WRITE_DELAY_MS:-}" ]; then
        sudo -n modprobe dm_delay 2>/dev/null
        sudo -n dmsetup targets 2>/dev/null | grep -q '^delay' || { echo "  SKIP: no dm-delay"; return 1; }
    fi
    return 0
}

pc_table() {   # <name> up|down
    local n=$1
    if [ "$2" = up ]; then
        echo "0 ${PC_SECTORS[$n]} flakey ${PC_LOOP[$n]} 0 3600 0"
    else
        echo "0 ${PC_SECTORS[$n]} flakey ${PC_LOOP[$n]} 0 0 3600 1 drop_writes"
    fi
}

pc_mount() {
    local n=$1
    sudo -n mount -o "commit=300${PC_MOUNT_OPTS:+,$PC_MOUNT_OPTS}" "/dev/mapper/${PC_TOP[$n]}" "${PC_MNT[$n]}" &&
        sudo -n chown "$(id -u):$(id -g)" "${PC_MNT[$n]}"
}

pc_make() {
    local n=$1 mnt=$2
    truncate -s "${PC_SIZE:-256M}" "$SOCKETLEY_TMPD/pc-$n.img" || return 1
    PC_LOOP[$n]=$(sudo -n losetup -f --show "$SOCKETLEY_TMPD/pc-$n.img") || return 1
    PC_SECTORS[$n]=$(sudo -n blockdev --getsz "${PC_LOOP[$n]}")
    PC_DM[$n]="skl-pc-$$-$n"
    PC_MNT[$n]=$mnt
    sudo -n dmsetup create "${PC_DM[$n]}" --table "$(pc_table "$n" up)" || return 1
    PC_TOP[$n]=${PC_DM[$n]}
    if [ -n "${PC_FLUSH_DELAY_MS:-}${PC_WRITE_DELAY_MS:-}" ]; then
        # Reads pass at once, writes and flushes wait: dm-delay's second device triple is the write path, its third
        # the flush path.
        local f="/dev/mapper/${PC_DM[$n]}"
        PC_TOP[$n]="${PC_DM[$n]}-delay"
        sudo -n dmsetup create "${PC_TOP[$n]}" \
            --table "0 ${PC_SECTORS[$n]} delay $f 0 0 $f 0 ${PC_WRITE_DELAY_MS:-0} $f 0 ${PC_FLUSH_DELAY_MS:-0}" || return 1
    fi
    sudo -n mkfs.ext4 -q -F "/dev/mapper/${PC_TOP[$n]}" >/dev/null 2>&1 || return 1
    mkdir -p "$mnt"
    pc_mount "$n"
}

pc_cut() {
    local n
    for n in "$@"; do sudo -n dmsetup suspend --nolockfs "${PC_DM[$n]}" || return 1; done
    for n in "$@"; do sudo -n dmsetup reload "${PC_DM[$n]}" --table "$(pc_table "$n" down)" || return 1; done
    for n in "$@"; do sudo -n dmsetup resume "${PC_DM[$n]}" || return 1; done
}

pc_unmount() {
    local n=$1 i
    for i in $(seq 1 50); do
        sudo -n umount "${PC_MNT[$n]}" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

pc_restore() {
    local n=$1
    sudo -n dmsetup suspend --nolockfs "${PC_DM[$n]}" &&
        sudo -n dmsetup reload "${PC_DM[$n]}" --table "$(pc_table "$n" up)" &&
        sudo -n dmsetup resume "${PC_DM[$n]}" && pc_mount "$n"
}

pc_cleanup() {
    local n
    for n in "${!PC_DM[@]}"; do
        mountpoint -q "${PC_MNT[$n]}" 2>/dev/null && { pc_unmount "$n" || sudo -n umount -l "${PC_MNT[$n]}"; }
        # A device a killed process still holds goes when it lets go, and the loop with it, as the image's space does.
        [ "${PC_TOP[$n]:-}" != "${PC_DM[$n]}" ] && sudo -n dmsetup remove --deferred "${PC_TOP[$n]}" 2>/dev/null
        sudo -n dmsetup remove --deferred "${PC_DM[$n]}" 2>/dev/null
        [ -n "${PC_LOOP[$n]:-}" ] && sudo -n losetup -d "${PC_LOOP[$n]}" 2>/dev/null
    done
    return 0
}
