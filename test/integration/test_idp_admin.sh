#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# The idp's admin page, /admin: the accounts changed in a browser by a member of admins, as `idp-user` changes them.
#
# What each check would catch:
#   * the page or its calls open to someone signed out, or to an account outside admins
#   * the page's script not running under its own Content-Security-Policy (the hash not the script's)
#   * a call made by another site, or by a form, taken: no X-Idp-Admin header, Sec-Fetch-Site cross-site
#   * a change taken without the admin proving again who they are, or a wrong password taken as proof, or one
#     admin's proof taken for another
#   * a password hash, an app password's hash or a drive password's NT hash in what the page reads
#   * a command the page must not run taken (show, verify, totp on, an app password made)
#   * a word with a line break smuggling a second argument into the command
#   * an admin disabling, deleting or demoting themselves here
#   * a change not made as the command makes it: an account added, its password, groups, disabled, signed out, removed
#   * with --shards, a change asked at a reading shard not made by shard 0, or not seen at once at the shard that asked
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(readlink -f "$BIN")
. "$(dirname "$0")/lib_daemon.sh"
. "$(dirname "$0")/lib_ports.sh"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
up() { for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$1/jwks")" = 200 ] && return 0; sleep 0.1; done; return 1; }

echo "=== Integration: the idp's admin page ==="
daemon_isolate idpadmin
T=$SOCKETLEY_TMPD
P1=$((SL_PORT_BASE + 1981))
P3=$((SL_PORT_BASE + 1982))
trap 'daemon_stop' EXIT
daemon_start "$BIN"

printf 'wiki wikisecret http://127.0.0.1:9/cb\nphone - device\n' > "$T/clients"
for port in $P1 $P3; do
    shards=1; [ "$port" = "$P3" ] && shards=3
    name=a$shards
    "$BIN" create idp "$name" -p "$port" --clients "$T/clients" --issuer "http://127.0.0.1:$port" --shards $shards -s >/dev/null 2>&1 \
        && ok || bad "an idp of $shards shard(s) is made" "$(tail -3 "$SOCKETLEY_DLOG")"
    up "$port" || bad "and answers" "$(tail -3 "$SOCKETLEY_DLOG")"
    "$BIN" idp-user "$name" add root --password rootpassword12 --groups admins,ops --name "Root R" >/dev/null 2>&1 && ok || bad "an admin is made" "$name"
    "$BIN" idp-user "$name" add ada --password adapassword123 --groups admins >/dev/null 2>&1 && ok || bad "a second admin is made" "$name"
    "$BIN" idp-user "$name" add eve --password evepassword123 >/dev/null 2>&1 && ok || bad "a person outside admins is made" "$name"
    "$BIN" idp-user "$name" app-password eve add laptop >/dev/null 2>&1 && ok || bad "eve has an app password" "$name"
done

cat > "$T/admin.py" <<'PY'
import sys, json, re, base64, hashlib, subprocess, http.client, urllib.parse
p1, p3, binp = sys.argv[1:4]
def check(name, got, want):
    print(("ok " if got == want else "bad ") + name + ("" if got == want else ": got %r, want %r" % (got, want)))
def req(port, method, path, body=None, headers=None, form=None):
    # A connection of its own each time, so the kernel hands the requests to every shard.
    c = http.client.HTTPConnection("127.0.0.1", int(port), timeout=10)
    h = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form); h["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body); h["Content-Type"] = "application/json"
    c.request(method, path, data, h)
    r = c.getresponse()
    out = (r.status, r.read().decode("utf-8", "replace"), r.getheaders())
    c.close()
    return out
def hdr(hs, name):
    return [v for k, v in hs if k.lower() == name.lower()]
def cookie(hs, name):
    for v in hdr(hs, "Set-Cookie"):
        if v.startswith(name + "="):
            return v.split(";")[0]
    return None
def sign_in(port, user, pw):
    st, _, hs = req(port, "POST", "/login", form=dict(rd="/", username=user, password=pw))
    return cookie(hs, "skl_idp")
def cli(*a):
    return subprocess.run([binp, *a], capture_output=True, text=True).stdout
API = {"X-Idp-Admin": "1"}
def api(port, method, path, ck, body=None, extra=None):
    h = dict(API); h["Cookie"] = ck
    h.update(extra or {})
    st, b, hs = req(port, method, "/admin/api/" + path, body=body, headers=h)
    try:
        j = json.loads(b)
    except Exception:
        j = None
    return st, j, hs

for port, name in ((p1, "a1"), (p3, "a3")):
    pre = name + ": "
    # ── who may come in ──
    st, _, hs = req(port, "GET", "/admin")
    check(pre + "signed out, /admin sends to the sign-in, back to /admin after", (st, hdr(hs, "Location")), (302, ["/login?rd=%2Fadmin"]))
    eve = sign_in(port, "eve", "evepassword123")
    check(pre + "eve signs in", bool(eve), True)
    check(pre + "an account outside admins is refused the page", req(port, "GET", "/admin", headers={"Cookie": eve})[0], 403)
    check(pre + "and its calls", api(port, "GET", "state", eve)[0], 403)
    root = sign_in(port, "root", "rootpassword12")
    st, page, hs = req(port, "GET", "/admin", headers={"Cookie": root})
    check(pre + "an admin is given the page", st, 200)
    csp = (hdr(hs, "Content-Security-Policy") or [""])[0]
    m = re.search(r"<script>(.*?)</script>", page, re.S)
    want = "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1).encode()).digest()).decode() + "'" if m else None
    check(pre + "its one script runs by the hash its policy names", bool(want) and want in csp and "script-src 'sha256-" in csp, True)
    check(pre + "and the kit is in it", "/*KIT*/" not in page and "function modal(" in page, True)
    st, _, hs = req(port, "GET", "/admin", headers={"Cookie": root, "Accept-Encoding": "gzip"})
    check(pre + "gzip where the browser takes it", hdr(hs, "Content-Encoding"), ["gzip"])
    # ── who may call ──
    check(pre + "a call without the page's header is refused", req(port, "GET", "/admin/api/state", headers={"Cookie": root})[0], 403)
    check(pre + "a call another site makes is refused", api(port, "GET", "state", root, extra={"Sec-Fetch-Site": "cross-site"})[0], 403)
    # ── what it reads ──
    st, s, _ = api(port, "GET", "state", root)
    check(pre + "the state is read", st, 200)
    names = sorted(u["username"] for u in (s or {}).get("users", []))
    check(pre + "with every account", names, ["ada", "eve", "root"])
    raw = json.dumps(s)
    check(pre + "and no hash of a password, app or drive password", any(x in raw for x in ("$scrypt", "scrypt$", "$7$")) or '"password":"' in raw, False)
    e = next(u for u in s["users"] if u["username"] == "eve")
    check(pre + "eve's app password by its label alone", [list(x) for x in e["app_passwords"]], [["label", "created"]])
    check(pre + "the clients, no secret among them", ([c["id"] for c in s["clients"]], "wikisecret" in raw), (["wiki", "phone"], False))
    check(pre + "not proved yet", s["me"]["proved"], 0)
    # ── proving again ──
    st, j, _ = api(port, "POST", "run", root, {"args": ["disable", "eve"]})
    check(pre + "a change is not made before the admin proves again", (st, (j or {}).get("prove")), (403, True))
    check(pre + "a wrong password proves nothing", api(port, "POST", "prove", root, {"password": "nope-nope-nope"})[0], 401)
    st, j, hs = api(port, "POST", "prove", root, {"password": "rootpassword12"})
    proof = cookie(hs, "skl_idp_admin")
    check(pre + "the right one does", (st, bool(proof)), (200, True))
    rp = root + "; " + (proof or "")
    check(pre + "and the state says so", 0 < api(port, "GET", "state", rp)[1]["me"]["proved"] <= 600, True)
    # Proved, so only the call's origin is what refuses these.
    st, _, _ = req(port, "POST", "/admin/api/run", headers={"Cookie": rp}, form=dict(args="disable"))
    check(pre + "a form posted at a change is refused", st, 403)
    st, _, _ = req(port, "POST", "/admin/api/run", headers={"Cookie": rp, "X-Idp-Admin": "1", "Sec-Fetch-Site": "same-site"}, body={"args": ["disable", "eve"]})
    check(pre + "and a call from a sibling site", st, 403)
    ada = sign_in(port, "ada", "adapassword123")
    st, j, _ = api(port, "POST", "run", ada + "; " + (proof or ""), {"args": ["disable", "eve"]})
    check(pre + "one admin's proof is not another's", (st, (j or {}).get("prove")), (403, True))
    # ── what it may not run ──
    for args in (["show", "eve"], ["verify", "eve", "x"], ["totp", "eve", "on"], ["app-password", "eve", "add", "x"], ["list", "x"], ["ssh", "eve", "00"]):
        check(pre + "the page does not run " + " ".join(args[:3]), api(port, "POST", "run", rp, {"args": args})[0], 400)
    st, _, _ = api(port, "POST", "run", rp, {"args": ["set", "eve", "name=x\ngroups=admins"]})
    check(pre + "a line break in a word is refused", st, 400)
    check(pre + "and eve is no admin", "admins" not in cli("idp-user", name, "show", "eve"), True)
    for args, what in ((["disable", "root"], "disable"), (["remove", "root"], "delete"), (["set", "root", "groups=ops"], "demote"),
                       (["passwd", "root", "--password", "anotherpassword1"], "set the password of")):
        check(pre + "an admin cannot " + what + " themselves here", api(port, "POST", "run", rp, {"args": args})[0], 409)
    # ── what it changes, as the command changes it ──
    run = lambda *a: api(port, "POST", "run", rp, {"args": list(a)})
    st, j, _ = run("add", "bob", "--name", "Bob B", "--email", "bob@example.com", "--groups", "ops", "--password", "bobpassword123")
    check(pre + "an account is added", (st, (j or {}).get("ok")), (200, True))
    shown = cli("idp-user", name, "show", "bob")
    check(pre + "as idp-user add makes it", ("name: Bob B" in shown, "groups: ops" in shown), (True, True))
    check(pre + "and bob signs in", bool(sign_in(port, "bob", "bobpassword123")), True)
    st, j, _ = api(port, "GET", "state", rp)
    check(pre + "the shard that was asked reads it at once", "bob" in [u["username"] for u in j["users"]], True)
    check(pre + "a username taken is refused with the command's reason", run("add", "bob")[1].get("message", ""), 'the username "bob" is taken')
    check(pre + "a password set", run("passwd", "bob", "--password", "newbobpassword1")[0], 200)
    check(pre + "the old one no longer signs in", sign_in(port, "bob", "bobpassword123"), None)
    check(pre + "the new one does", bool(sign_in(port, "bob", "newbobpassword1")), True)
    check(pre + "groups set", (run("set", "bob", "groups=ops,admins")[0], "groups: ops,admins" in cli("idp-user", name, "show", "bob")), (200, True))
    check(pre + "a field of its own set", (run("set", "bob", "mail_quota=5G")[0], "mail_quota: 5G" in cli("idp-user", name, "show", "bob")), (200, True))
    check(pre + "disabled", run("disable", "bob")[0], 200)
    check(pre + "and bob cannot sign in", sign_in(port, "bob", "newbobpassword1"), None)
    check(pre + "enabled", run("enable", "bob")[0], 200)
    check(pre + "and bob signs in again", bool(sign_in(port, "bob", "newbobpassword1")), True)
    check(pre + "an app password removed", (run("app-password", "eve", "remove", "laptop")[0], cli("idp-user", name, "app-password", "eve", "list").strip()), (200, ""))
    bob = sign_in(port, "bob", "newbobpassword1")
    check(pre + "bob, now in admins, reads the page", api(port, "GET", "state", bob)[0], 200)
    check(pre + "signed out everywhere", run("logout", "bob")[0], 200)
    check(pre + "and bob's session ends", api(port, "GET", "state", bob)[0], 401)
    check(pre + "deleted", run("remove", "bob")[0], 200)
    check(pre + "and gone", "bob" in cli("idp-user", name, "list"), False)
    check(pre + "a change of a gone account says so", run("disable", "bob")[1].get("message", ""), 'no account "bob"')
PY
while IFS= read -r line; do
    case "$line" in
        "ok "*) ok ;;
        "bad "*) bad "${line#bad }" "" ;;
        *) bad "python" "$line" ;;
    esac
done < <(python3 "$T/admin.py" "$P1" "$P3" "$BIN" 2>&1)

# What the admin ran is in the log with who ran it, and no password.
grep -q 'admin "root" ran passwd for "bob"' "$SOCKETLEY_DLOG" && ok || bad "a change is logged with who made it" "$(grep 'admin "' "$SOCKETLEY_DLOG" | head -3)"
grep -q 'newbobpassword1' "$SOCKETLEY_DLOG" && bad "no password in the log" "it is there" || ok

echo "  Results: $PASS/$((PASS+FAIL)) passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && echo "  OK" || { echo "  FAILED"; exit 1; }
