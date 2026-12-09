#!/usr/bin/env bash
# suite: isolated -- no daemon, only files in a directory of its own
# Integration test: `socketley sql passwd` (and mqtt and stream passwd, which write through the same set_user_line)
# replaces a users file with the old one's owner, group and mode, and one root makes new is socketley's, the user the
# packaged daemon runs as. Before, root's passwd left root's 0600 every time, and `create sql --users` answered
# "Permission denied" from the daemon -- the manual's own example on a packaged install.
#
# Needs sudo without a password and a user socketley for the root cases; those are skipped without them.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file root makes new left root's, so a daemon running as socketley cannot read it
#   * a file given to socketley and 0640 by hand taken back to root's 0600 by the next passwd
#   * a non-root caller's own file losing the mode it was given
#   * either of the above while the line is not written at all (the line count is checked beside)
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
check() { [ "$2" = "$3" ] && ok || bad "$1" "got '$2', want '$3'"; }

D=$(mktemp -d)
chmod 755 "$D"
trap 'sudo -n rm -rf "$D" 2>/dev/null || rm -rf "$D"' EXIT

# A caller's own file keeps its mode.
echo pw1 | "$BIN" sql passwd "$D/own.users" alice >/dev/null
check own_new "$(stat -c %a "$D/own.users")" 600
chmod 640 "$D/own.users"
echo pw2 | "$BIN" sql passwd "$D/own.users" bob >/dev/null
check own_mode_kept "$(stat -c %a "$D/own.users")" 640
check own_lines "$(wc -l <"$D/own.users")" 2

if sudo -n true 2>/dev/null && id socketley >/dev/null 2>&1; then
    echo pw1 | sudo -n "$BIN" sql passwd "$D/root.users" alice >/dev/null
    check root_new_owner "$(stat -c %U:%a "$D/root.users")" socketley:600
    sudo -n -u socketley cat "$D/root.users" >/dev/null 2>&1 && ok || bad root_new_readable "socketley cannot read it"

    sudo -n chown root:socketley "$D/root.users"
    sudo -n chmod 640 "$D/root.users"
    echo pw2 | sudo -n "$BIN" mqtt passwd "$D/root.users" bob >/dev/null
    check root_kept "$(stat -c %U:%G:%a "$D/root.users")" root:socketley:640
    check root_lines "$(sudo -n cat "$D/root.users" | wc -l)" 2
    sudo -n -u socketley cat "$D/root.users" >/dev/null 2>&1 && ok || bad root_kept_readable "socketley cannot read it"
else
    echo "  SKIP: the root cases need sudo without a password and a user socketley"
fi

echo "  $PASS/$TOTAL passed"
[ "$FAIL" -eq 0 ]
