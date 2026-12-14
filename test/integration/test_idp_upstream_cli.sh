#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# `socketley <idp> provider ...`: set up at a terminal (a pty), question by question, the secret not echoed; set up
# from flags alone and from a pipe, with no question and no escape written; listed, changed with Enter keeping what
# was set, turned off and on; exported only to a pipe, imported elsewhere, and copied to other idps of the daemon.
#
# What each part would catch:
#   * a question asked where no terminal is, or one a flag answered asked again
#   * a secret echoed at the terminal, or shown by ls, or written to the runtime's configuration
#   * the redirect URL said after the client id was asked for, or not at all
#   * update losing a secret Enter was to keep
#   * export writing secrets to a terminal
#   * import or export-to losing a provider's secret or its no-signup, or not turning it on
#   * enable/disable touching the secrets, or remove leaving the provider offered
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
. "$HERE/lib_verdicts.sh"
has() { case "$1" in *"$2"*) ok ;; *) bad "$3" "$1" ;; esac; }
hasnt() { case "$1" in *"$2"*) bad "$3" "$1" ;; *) ok ;; esac; }

echo "=== Integration: socketley <idp> provider at a terminal and from a pipe ==="
daemon_isolate idpupcli
T=$SOCKETLEY_TMPD
P1=$((SL_PORT_BASE + 2091)); P2=$((SL_PORT_BASE + 2092)); P3=$((SL_PORT_BASE + 2093))
trap 'daemon_stop' EXIT
daemon_start "$BIN"
"$BIN" create idp auth -p "$P1" --domain auth.example.com -s >/dev/null 2>&1 && ok || bad "an idp is made" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" create idp auth2 -p "$P2" --domain login.example.org >/dev/null 2>&1 && ok || bad "a second, stopped" "-"
"$BIN" create idp auth3 -p "$P3" --domain sso.example.net >/dev/null 2>&1 && ok || bad "a third" "-"

# ── At a terminal: each question in turn, the redirect URL before them ──
tally_to_end < <(timeout 60 python3 - "$BIN" <<'PY'
import os, pty, sys, time, select, re
binary = sys.argv[1]
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))
def session(args, answers):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(binary, [binary] + args)
    out, i = b"", 0
    deadline = time.time() + 30
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.3)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        elif i < len(answers) and out.rstrip().endswith((b":", b"]")):
            os.write(fd, answers[i].encode() + b"\r")
            i += 1
    os.waitpid(pid, 0)
    return out.decode(errors="replace")
out = session(["auth", "provider", "add"], ["2", "app-id-1", "s3cr3t-at-the-terminal", "", "n"])
check("add without a provider offers a choice", "1) Google" in out and "4) GitHub" in out, True)
red = out.find("Redirect URL to register at Microsoft: https://auth.example.com/callback/outlook")
check("the redirect URL comes before the client id is asked for", 0 <= red < out.find("Client ID"), True)
check("the secret is not shown as it is typed", "s3cr3t-at-the-terminal" not in out, True)
check("the tenant defaults to common", "Tenant (common, consumers, organizations or an id) [common]" in out, True)
check("and the last question is about new accounts", "Allow new accounts through Microsoft? [Y/n]" in out, True)
check("it is set up, sign-in only", "Microsoft is set up at auth and offered on its sign-in page (sign-in only)" in out, True)
out = session(["auth", "provider", "update", "outlook"], ["", "", "", "y"])
check("update shows what is set and keeps it on Enter", ("[app-id-1]" in out, "[kept]" in out, "sign-in and sign-up" in out),
      (True, True, True))
print("end")
PY
)
ls_out=$("$BIN" auth provider ls 2>&1)
has "$ls_out" "outlook" "ls lists outlook"
has "$ls_out" "https://auth.example.com/callback/outlook" "with its redirect URL"
hasnt "$ls_out" "s3cr3t" "ls shows no secret"
pf=$(find "$HOME" -name auth.providers -path '*/idp/*' | head -1)
# common, the default, is kept as no tenant line at all.
{ ! grep -q "^tenant " "$pf" || grep -qx "tenant common" "$pf"; } && ok || bad "the tenant is kept" "$(grep -v secret "$pf")"
grep -q "^secret " "$pf" && ok || bad "the secret Enter kept is still there" "$(grep -c secret "$pf")"
grep -q "s3cr3t-at-the-terminal" "$pf" && bad "the secret is not kept in the clear" "found" || ok
grep -rq "s3cr3t" "$HOME" --include='*.json' && bad "no secret in the runtime's configuration" "found" || ok

# ── Without a terminal: flags, then lines of a pipe; no question, no escape ──
printf 'gh-secret\n' > "$T/gh.secret"
out=$("$BIN" auth provider add github --client-id Iv1.abc --secret-file "$T/gh.secret" no-signup </dev/null 2>&1)
has "$out" "GitHub is set up at auth" "add from flags alone"
hasnt "$out" "Client ID" "asks nothing"
case "$out" in *$'\e'*) bad "writes no escape" "$out" ;; *) ok ;; esac
out=$(printf 'goog-id\ngoog-secret\n\n' | "$BIN" auth provider add google 2>&1)
has "$out" "Google is set up at auth" "add from a pipe, a line a question"
hasnt "$out" "Client ID" "the questions are not written to a pipe"
out=$("$BIN" auth provider add discord </dev/null 2>&1); rc=$?
[ "$rc" != 0 ] && ok || bad "a provider missing its client id is refused" "rc $rc"
has "$out" "--client-id" "and says the flag that gives it"
out=$("$BIN" auth provider add oidc:corp --client-id c --secret-file "$T/gh.secret" </dev/null 2>&1)
has "$out" "--issuer" "an oidc: provider needs its issuer"
out=$("$BIN" auth provider add email --mail mx </dev/null 2>&1)
has "$out" "E-mail is set up" "e-mail is set up with its mail runtime"

# ── On and off; the secrets stay ──
"$BIN" auth provider disable github >/dev/null 2>&1
has "$("$BIN" auth provider ls)" "github" "disabled, it is still set up"
"$BIN" show auth 2>&1 | grep -qi "providers.*github" && bad "disable takes it out of --providers" "$("$BIN" show auth)" || ok
grep -q "gh-secret\|^secret" "$pf" && ok || bad "and keeps its secret" "-"
"$BIN" auth provider enable github >/dev/null 2>&1
"$BIN" show auth 2>&1 | grep -qi "providers.*github" && ok || bad "enable puts it back" "$("$BIN" show auth)"

# ── Export, only to a pipe ──
tally_to_end < <(timeout 30 python3 - "$BIN" <<'PY'
import os, pty, sys
binary = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execv(binary, [binary, "auth", "provider", "export"])
out = b""
while True:
    try:
        c = os.read(fd, 4096)
    except OSError:
        break
    if not c:
        break
    out += c
_, st = os.waitpid(pid, 0)
o = out.decode(errors="replace")
print(("ok" if os.WEXITSTATUS(st) != 0 and "pipe or a file" in o and "secret" not in o.split("\n", 1)[-1] else "bad export to a terminal is refused: %r" % o))
print("end")
PY
)
"$BIN" auth provider export > "$T/exported" 2>&1 && ok || bad "export to a file" "$(cat "$T/exported")"
head -1 "$T/exported" | grep -qx "socketley-idp-providers 1" && ok || bad "in its own format" "$(head -2 "$T/exported")"
out=$("$BIN" auth provider export | "$BIN" auth2 provider import 2>&1)
has "$out" "auth2: GitHub set up" "export | import carries github"
has "$out" "https://login.example.org/callback/github" "and says the redirect URL of the idp it went to"
cmp -s <(grep -v '^#' "$T/exported") <("$BIN" auth2 provider export | grep -v '^#') && ok || bad "with every secret and no-signup" "$(diff <("$BIN" auth provider export) <("$BIN" auth2 provider export))"
has "$("$BIN" auth2 provider ls)" "github" "and on at auth2"
out=$("$BIN" auth provider export-to auth3 google 2>&1)
has "$out" "https://sso.example.net/callback/google" "export-to copies google to auth3 with its redirect URL"
hasnt "$("$BIN" auth3 provider ls)" "github" "and only what was named"
out=$("$BIN" auth provider remove github 2>&1)
has "$out" "removed" "remove"
hasnt "$("$BIN" auth provider ls)" "github" "and it is gone"
"$BIN" show auth 2>&1 | grep -qi "providers.*github" && bad "and no longer offered" "$("$BIN" show auth)" || ok
out=$("$BIN" auth provider bogus 2>&1); [ $? != 0 ] && ok || bad "an unknown verb is refused" "$out"
out=$("$BIN" edit auth --providers google,facebook 2>&1); [ $? != 0 ] && ok || bad "--providers refuses an unknown provider" "$out"
out=$("$BIN" auth help 2>&1)
has "$out" "provider ls|add" "help lists provider"

echo "  Results: $PASS/$((PASS + FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
