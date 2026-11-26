#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: IMAP SEARCH of the mail runtime against Dovecot 2.4.2 with fts-flatcurve, on the same messages.
# The same corpus (encoded words, quoted-printable and base64 bodies, an attachment, a folded header, HTML) is
# APPENDed to both, in the same order and with the same internal dates, and every SEARCH key is asked of both; the
# answers must be the same message numbers.  Where Dovecot's full-text search answers otherwise on purpose (flatcurve
# matches the string inside words, socketley the substring RFC 9051 6.4.4 asks for), or socketley does (it searches
# no attachment), the key is named in KNOWN with socketley's answer and the reason.
#
# Dovecot is found as `dovecot` on PATH, or unpacked from its Ubuntu packages under DOVECOT_ROOT (default
# ~/socketley-perf/search/compat/dovecot24/root), its paths to its own programs patched to a link of the same length;
# skipped without either, or without fts-flatcurve.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a SEARCH key whose answer differs from Dovecot's on the same messages (header keys, BODY, TEXT, OR, NOT, sets,
#     sizes, dates, flags, CHARSET)
#   * an encoded word, a quoted-printable or base64 body not decoded before the match (Dovecot decodes them)
#   * an attachment's text found where Dovecot does not, or an HTML part matched by its tags
#   * case or accents folded where Dovecot does not, or not where it does
#   * a key named apart (KNOWN) answered otherwise than named, or as Dovecot does, so the entry no longer holds
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_ready.sh"

command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
DVR="${DOVECOT_ROOT:-$HOME/socketley-perf/search/compat/dovecot24/root}"
if command -v dovecot >/dev/null 2>&1 && [ -d "$(dirname "$(command -v dovecot)")/../lib/dovecot/modules" ]; then
    DVSYS=1
elif [ -x "$DVR/usr/sbin/dovecot" ]; then
    DVSYS=0
else
    echo "  SKIP: Dovecot 2.4 is not installed (dovecot on PATH, or DOVECOT_ROOT)"; exit 0
fi

PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1)); PASS=$((PASS+1)); echo "  PASS: $1"; }
bad() { TOTAL=$((TOTAL+1)); FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }
tally() { while read -r verdict rest; do [ "$verdict" = ok ] && ok "$rest" || bad "${rest%%: *}" "${rest#*: }"; done; }

daemon_isolate mail_search_vs_dovecot
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1960))
IM=$((SL_PORT_BASE+1961))
PI=$((SL_PORT_BASE+1962))
PS=$((SL_PORT_BASE+1963))
DV=$((SL_PORT_BASE+1964))
DVLINK=""
cleanup() {
    [ -f "$T/dv/run/master.pid" ] && kill "$(cat "$T/dv/run/master.pid")" 2>/dev/null
    [ -n "$DVLINK" ] && rm -f "$DVLINK"
    daemon_stop
}
trap cleanup EXIT

echo "=== Integration: mail IMAP SEARCH against Dovecot 2.4 with fts-flatcurve ==="

# ── Dovecot, private: its own base, state, mail and log under T, as this user ──
B="$T/dv"
mkdir -p "$B/run" "$B/state" "$B/mail" "$B/home"
if [ "$DVSYS" = 1 ]; then
    DVBIN=$(command -v dovecot)
    MODS="$(dirname "$DVBIN")/../lib/dovecot/modules"
    LIBS=""
else
    # The packages' programs find each other and their modules by /usr/lib/dovecot and /usr/{s,}bin paths built in:
    # copied under B, and each such path patched to one of the same length through a link /tmp/dvNNNN to B
    # (/tmp/dvNNNN/lbdc for /usr/lib/dovecot, /tmp/dvNNNN/b/dvc for /usr/sbin/dovecot, ...).
    mkdir -p "$B/lbdc" "$B/b"
    for _ in $(seq 1 20); do
        DVLINK=/tmp/dv$(printf '%04d' $((RANDOM % 10000)))
        ln -sT "$B" "$DVLINK" 2>/dev/null && break
        DVLINK=""
    done
    [ -n "$DVLINK" ] || { bad "a link for Dovecot's paths" "no free /tmp/dvNNNN"; exit 1; }
    L="$DVLINK/lbdc"
    cp -a "$DVR/usr/lib/dovecot/." "$B/lbdc/"
    rm -f "$B/lbdc/modules/settings/libpigeonhole_settings.so"
    cp "$DVR/usr/sbin/dovecot" "$B/b/dvc"; cp "$DVR/usr/bin/doveconf" "$B/b/dcf"; cp "$DVR/usr/bin/doveadm" "$B/b/da"
    find "$B/lbdc" "$B/b" -type f | while read -r f; do
        LC_ALL=C grep -q -E "/usr/lib/dovecot|/usr/bin/dove|/usr/sbin/dovecot" "$f" &&
            LC_ALL=C sed -i -e "s|/usr/lib/dovecot|$L|g" -e "s|/usr/bin/doveconf|$DVLINK/b/dcf|g" \
                -e "s|/usr/sbin/dovecot|$DVLINK/b/dvc|g" -e "s|/usr/bin/doveadm|$DVLINK/b/da|g" "$f"
    done
    DVBIN="$B/b/dvc"
    MODS="$B/lbdc/modules"
    LIBS="$L:$DVR/usr/lib/x86_64-linux-gnu"
fi
ls "$MODS"/lib21_fts_flatcurve_plugin.so >/dev/null 2>&1 || { echo "  SKIP: Dovecot has no fts-flatcurve"; exit 0; }
ME=$(id -un); GR=$(id -gn)
cat > "$B/dovecot.conf" <<CONF
dovecot_config_version = 2.4.2
dovecot_storage_version = 2.4.2
import_environment {
  LD_LIBRARY_PATH = $LIBS
}
protocols = imap
listen = 127.0.0.1
base_dir = $B/run
state_dir = $B/state
default_internal_user = $ME
default_internal_group = $GR
default_login_user = $ME
log_path = $B/dovecot.log
ssl = no
auth_allow_cleartext = yes
auth_mechanisms = plain login
mail_driver = maildir
mail_path = $B/mail/%{user}
mail_home = $B/home/%{user}
passdb passwd-file {
  passwd_file_path = $B/passwd
}
userdb static {
  fields {
    uid = $ME
    gid = $GR
    home = $B/home/%{user}
  }
}
mail_plugins {
  fts = yes
  fts_flatcurve = yes
}
fts_autoindex = yes
fts_search_add_missing = yes
mail_fsync = never
fts flatcurve {
  substring_search = yes
}
language en {
  default = yes
}
language_tokenizers = generic email-address
service imap-login {
  chroot =
  inet_listener imap {
    port = $DV
  }
  inet_listener imaps {
    port = 0
  }
}
service anvil {
  chroot =
}
CONF
printf 'alice:{PLAIN}alicepassword1\n' > "$B/passwd"
LD_LIBRARY_PATH="$LIBS" "$DVBIN" -c "$B/dovecot.conf" > "$B/start.log" 2>&1 < /dev/null
ready_tcp 127.0.0.1 "$DV" || { bad "Dovecot starts" "$(tail -3 "$B/start.log" "$B/dovecot.log" 2>/dev/null)"; exit 1; }
DVVER=$(LD_LIBRARY_PATH="$LIBS" "$DVBIN" --version 2>/dev/null | cut -d' ' -f1)

# ── socketley: idp, storage, mail with its search index ──
daemon_start "$BIN"
printf 'spa - http://localhost:5173/cb\n' > "$T/clients"
"$BIN" create idp auth -p "$PI" --clients "$T/clients" --issuer "http://127.0.0.1:$PI" -s >/dev/null 2>&1
"$BIN" create storage st -p "$PS" --dir "$T/data" --anonymous -s >/dev/null 2>&1
for p in "$PI/jwks" "$PS/"; do
    for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p")" != 000 ] && break; sleep 0.1; done
done
"$BIN" idp-user auth add alice --password alicepassword1 --email alice@example.test >/dev/null 2>&1
"$BIN" create mail m --search-builtin -p "$P" --mail-domain example.test --idp auth --storage st/mail --imap "$IM" -s >/dev/null 2>&1
ready_tcp 127.0.0.1 "$IM" || bad "the mail runtime's IMAP listens" "$(tail -3 "$SOCKETLEY_DLOG")"

cat > "$T/t.py" <<'PY'
import base64, imaplib, re, sys, time
skl, dov, ver = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
CRLF = "\r\n"
def msg(n, head, body):
    return ("From: Carol <carol@else.test>\r\nMessage-ID: <m%d@else.test>\r\n" % n + head + CRLF + body).encode("latin-1")
CORPUS = [
    msg(1, "To: alice@example.test\r\nSubject: Quarterly report\r\nContent-Type: text/plain; charset=utf-8\r\n",
        "The figures for Q3 are attached below.\r\n"),
    msg(2, "To: alice@example.test\r\nCc: dave@example.test\r\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe_aus_K=C3=B6ln?=\r\n"
           "Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n",
        "Caf=E9 au lait, bitte\r\n"),
    msg(3, "To: alice@example.test\r\nSubject: Invoice 2026-118\r\nMIME-Version: 1.0\r\n"
           "Content-Type: multipart/mixed; boundary=XX\r\n",
        "--XX\r\nContent-Type: text/plain\r\n\r\nplease see the invoice\r\n"
        "--XX\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename=a.csv\r\n\r\nsecretcolumn,1\r\n"
        "--XX--\r\n"),
    msg(4, "To: a@x.test,\r\n\tbob@example.test\r\nSubject: Project\r\n Phoenix kickoff\r\n", "agenda follows\r\n"),
    msg(5, "To: alice@example.test\r\nSubject: map\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n",
        base64.b64encode(b"hidden treasure map").decode() + "\r\n"),
    msg(6, "To: alice@example.test\r\nSubject: alt\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=YY\r\n",
        "--YY\r\nContent-Type: text/plain\r\n\r\nBold statement\r\n--YY\r\nContent-Type: text/html\r\n\r\n"
        "<p><b>Bold</b> statement</p>\r\n--YY--\r\n"),
    msg(7, "To: alice@example.test\r\nSubject: Re: Quarterly report\r\nIn-Reply-To: <m1@else.test>\r\n",
        "Thanks, the numbers look fine. Unsubscribe-me never.\r\n"),
    msg(8, "To: Erin <erin@example.test>\r\nSubject: =?iso-8859-1?b?wHJ2b3RyZQ==?=\r\n"
           "Content-Type: text/plain; charset=utf-8\r\n", "Ünïcödé text with ümlauts and naïve words\r\n"),
    msg(9, "To: alice@example.test\r\nSubject: lunch at noon?\r\n",
        "Order 4711 for part ZX-90210 is in; see you at noon.\r\n"),
]
DATES = ['"01-Mar-2026 10:00:00 +0000"', '"05-Mar-2026 10:00:00 +0000"', '"10-Mar-2026 10:00:00 +0000"',
         '"15-Mar-2026 10:00:00 +0000"', '"20-Mar-2026 10:00:00 +0000"', '"25-Mar-2026 10:00:00 +0000"',
         '"01-Apr-2026 10:00:00 +0000"', '"05-Apr-2026 10:00:00 +0000"', '"10-Apr-2026 10:00:00 +0000"']
FLAGS = [r"(\Seen)", None, r"(\Flagged)", r"(\Seen \Answered)", None, r"(\Seen)", None, r"(\Draft)", None]
# Keys one of the two answers otherwise on purpose: socketley's answer must be the one given, with the reason.
# key -> (socketley's answer, why it is not Dovecot's)
FTS = "flatcurve matches the string inside any word (substring_search), the punctuation dropped; RFC 9051 6.4.4 the substring"
KNOWN = {
    "SUBJECT Re:": ("7", FTS + ": 're' is inside 'report' (1) and the decoded '\u00c0rvotre' (8)"),
    "SUBJECT report NOT SUBJECT Re:": ("1", FTS + ": NOT SUBJECT Re: leaves out 'Quarterly report' too"),
    "BODY ZX-90210": ("9", "flatcurve splits 'ZX-90210' at the hyphen into words and finds no word 'zx-90210';"
                           " RFC 9051 6.4.4 the substring, which is in message 9"),
    "BODY secretcolumn": ("", "socketley searches no attachment, text/* ones neither (man socketley, mail: SEARCH reads the"
                              " text parts but not its attachments); Dovecot's FTS indexes a text/csv attachment"),
}
QUERIES = [
    # headers, as RFC 9051 has them: substrings, case folded
    ["SUBJECT", "report"], ["SUBJECT", "Quarterly"], ["SUBJECT", "Phoenix"], ["SUBJECT", "Project Phoenix"],
    ["FROM", "carol"], ["FROM", "else.test"], ["TO", "bob@example.test"], ["TO", "erin"], ["CC", "dave"],
    ["HEADER", "Message-ID", "m5@"], ["HEADER", "In-Reply-To", "m1"], ["HEADER", "X-None", ""],
    ["HEADER", "Subject", "kickoff"], ["SUBJECT", "Re:"], ["SUBJECT", "2026-118"],
    ["CHARSET", "UTF-8", "SUBJECT", "Grüße"], ["CHARSET", "UTF-8", "SUBJECT", "Köln"],
    # bodies: decoded, words and starts of words
    ["BODY", "figures"], ["BODY", "FIGURES"], ["BODY", "invoice"], ["BODY", "treasure"], ["BODY", "agenda"],
    ["BODY", "statement"], ["BODY", "Q3"], ["BODY", "zzzz-nowhere"], ["BODY", "secretcolumn"],
    ["CHARSET", "UTF-8", "BODY", "Café"], ["CHARSET", "UTF-8", "BODY", "ümlauts"], ["BODY", "numbers look"],
    ["BODY", "fig"], ["BODY", "treas"], ["BODY", "4711"], ["BODY", "ZX-90210"], ["SUBJECT", "lunch"], ["BODY", "noon"],
    ["TEXT", "quarterly"], ["TEXT", "carol"], ["TEXT", "Phoenix"], ["TEXT", "statement"],
    # the rest of the keys, which no full-text index answers
    ["ALL"], ["SEEN"], ["UNSEEN"], ["FLAGGED"], ["ANSWERED"], ["DRAFT"], ["NOT", "SEEN"],
    ["SINCE", "10-Mar-2026"], ["BEFORE", "10-Mar-2026"], ["ON", "15-Mar-2026"],
    ["LARGER", "300"], ["SMALLER", "300"], ["1:3"], ["2,4:5"], ["UID", "1:4"],
    ["OR", "BODY", "figures", "SUBJECT", "map"], ["NOT", "BODY", "statement"], ["OR", "SEEN", "FLAGGED"],
    ["SUBJECT", "report", "NOT", "SUBJECT", "Re:"], ["SEEN", "BODY", "statement"], ["NOT", "TEXT", "carol"],
    ["OR", "SUBJECT", "invoice", "NOT", "FROM", "carol"], ["BODY", "figures", "SUBJECT", "report"],
]
def conn(port):
    M = imaplib.IMAP4("127.0.0.1", port); M.login("alice", "alicepassword1"); return M
def ask(M, q):
    args, lit = [], None
    for w in q:
        if any(ord(ch) > 127 for ch in w):
            lit = w.encode()
        else:
            args.append('"%s"' % w if (" " in w or w == "" or ":" in w and not re.match(r"^[0-9:,*]+$", w)) else w)
    if lit is not None:
        M.literal = lit
    typ, data = M.search(None, *args)
    if typ != "OK":
        return typ
    return " ".join(sorted(b" ".join(d for d in data if d).decode().split(), key=int))
def fill(port):
    M = conn(port)
    for i, m in enumerate(CORPUS):
        M.append("INBOX", FLAGS[i], DATES[i], m)
    M.select("INBOX")
    return M
S, D = fill(skl), fill(dov)
time.sleep(0.5)
same, diff, known = 0, [], 0
for q in QUERIES:
    a, b = ask(S, q), ask(D, q)
    k = " ".join(q)
    if k in KNOWN:
        want, why = KNOWN[k]
        known += 1
        if a != want or a == b:
            diff.append("%s: socketley %r, named as %r (Dovecot %r: %s)" % (k, a, want, b, why))
        continue
    if a == b:
        same += 1
    else:
        diff.append("%s: socketley %r, Dovecot %r" % (k, a, b))
print("ok every SEARCH key answers as Dovecot %s does (%d keys, %d named apart)" % (ver, same, known) if not diff else
      "bad answers as Dovecot %s: %s" % (ver, "; ".join(diff)))
found = sum(1 for q in QUERIES if ask(S, q) not in ("", "NO", "BAD"))
print("ok the answers hold messages (%d of %d keys)" % (found, len(QUERIES)) if found * 2 > len(QUERIES) else
      "bad answers hold messages: only %d of %d keys" % (found, len(QUERIES)))
PY

python3 "$T/t.py" "$IM" "$DV" "$DVVER" > "$T/t.out" 2> "$T/t.err" ||
    bad "the comparison runs" "$(tail -3 "$T/t.err" | tr '\n' ' ') (Dovecot log: $(tail -2 "$B/dovecot.log" | tr '\n' ' '))"
tally < "$T/t.out"

echo
echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 2 ]
