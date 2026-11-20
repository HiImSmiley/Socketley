# A stream's figures read only once they have seen what was sent -- only ever sourced.
#
#   stream_settled <runtime>   returns once every shard's figures in `stats` are from after everything sent before it
#
# A worker's figures reach the daemon on its own tick, so a read straight after a burst may be from before it, and a
# check comparing two such reads compares 0 with 0. A topic made here is the marker: every request sent before it was
# answered before it was made, so a shard whose figures count it has counted them too.
STREAM_SETTLED_N=0

stream_settled() {
    local rt=$1 want
    STREAM_SETTLED_N=$((STREAM_SETTLED_N + 1))
    "$BIN" "$rt" topic create "settled-$$-$STREAM_SETTLED_N" >/dev/null 2>&1 || return 1
    want=$("$BIN" "$rt" topics 2>/dev/null | grep -c .)
    for _ in $(seq 1 150); do
        "$BIN" stats "$rt" 2>/dev/null | awk -F: -v w="$want" \
            '$1 == "topics" {n++; if ($2 + 0 < w) low = 1} END {exit (n && !low) ? 0 : 1}' && return 0
        sleep 0.1
    done
    echo "  stream_settled: $rt's figures never counted the marker topic ($want topics)" >&2
    return 1
}
