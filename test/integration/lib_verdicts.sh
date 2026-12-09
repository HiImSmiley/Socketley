# The ok and bad lines a test's own script prints, counted by the test's ok and bad -- only ever sourced.

# A script that stopped on an exception is a failure, since every check after the one it stopped at never ran.
tally() {
    while IFS= read -r line; do
        case "$line" in
            ok\ *) ok ;;
            bad\ *) bad "${line#bad }" "" ;;
            Traceback*|SyntaxError:*) echo "  $line"; bad "the script ran to its end" "it stopped on an exception" ;;
            *) echo "  $line" ;;
        esac
    done
}

# tally_to_end: tally, and a FAIL when the script did not print its last line "end" -- a Python script its timeout
# kills dies with its buffered stdout and no Traceback, and every check it had would otherwise go uncounted.
tally_to_end() {
    local ended=0 line
    while IFS= read -r line; do
        [ "$line" = end ] && { ended=1; continue; }
        tally <<<"$line"
    done
    [ "$ended" = 1 ] || bad "the script ran to its end" "it did not finish within its timeout"
}

# helper <want> <command...>: a Python helper of the test's own that prints a line a check ("PASS"/"FAIL" or "ok"/"bad"),
# run to its end with every check it has. Its output and its exit come back as they were, except that a helper that
# died (a signal, a timeout, a Traceback) or ran another number of checks than the <want> this file declares for it
# (fewer only beside a SKIP it printed) gets a FAIL line and exit 1, since every check it did not reach is one nobody
# saw fail. A file's wrapper of several calls passes "${HW:-}", each call declaring its own as HW=<n>. A <want> of "?" prints how many it ran instead, and adds "<file>:<line> <count>" to $SL_HELPER_COUNTS.
# SL_HELPER_KILL_AFTER=<seconds> kills every helper that long into its run, which is how each file is seen red for it.
helper() {
    local want=$1; shift
    local out rc
    if [ -n "${SL_HELPER_KILL_AFTER:-}" ]; then
        out=$(timeout -s KILL "$SL_HELPER_KILL_AFTER" "$@" 2>&1); rc=$?
    else
        out=$("$@" 2>&1); rc=$?
    fi
    printf '%s\n' "$out"
    local name ran fails skips
    name=$(for a in "$@"; do case "$a" in *.py) basename "$a"; break ;; esac; done)
    name=${name:-the helper}
    ran=$(grep -cE '^ *(PASS|FAIL)([: []|$)|^(ok|bad)( |$)' <<<"$out")
    fails=$(grep -cE '^ *FAIL([: []|$)|^bad( |$)' <<<"$out")
    skips=$(grep -cE '^ *SKIP' <<<"$out")
    # A bound a sanitized build is not held to (lib_asan.py) was reached, so it counts as a check that ran.
    ran=$((ran + $(grep -cE '^ *NOT ASSERTED \[' <<<"$out")))
    # Helpers exit with their count of failures, so an exit past 123 is a signal only when it is not that count.
    if grep -q '^Traceback' <<<"$out" || { [ "$rc" -ge 124 ] && [ "$rc" -ne "$fails" ]; }; then
        echo "  FAIL [$name ran to its end]: it died (exit $rc) after $ran checks"
        return 1
    fi
    if [ "$want" = "?" ]; then
        echo "  helper $name: $ran checks"
        [ -n "${SL_HELPER_COUNTS:-}" ] && echo "$(basename "$0"):${BASH_LINENO[${#BASH_LINENO[@]}-2]} $ran" >> "$SL_HELPER_COUNTS"
    elif ! [ "$want" -ge 0 ] 2>/dev/null; then
        echo "  FAIL [$name has a count of checks declared]: it has '$want'"
        return 1
    elif [ "$ran" -ne "$want" ] && ! { [ "$skips" -gt 0 ] && [ "$ran" -lt "$want" ]; }; then
        echo "  FAIL [$name ran its $want checks]: it ran $ran"
        return 1
    fi
    return "$rc"
}
