#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: a storage runtime's web search, its facets and --search -- the type facet counted over what the
# asker may read only, a type chosen narrowing the files and keeping the other types counted, folders left out under
# a facet; then no index without --search-builtin, answering the same, --search-builtin after a start filling it in,
# and the setting kept over a daemon restart.  Driven with S3 (curl's SigV4) and the web interface's /~ui/search.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a file the asker may not read counted in a facet (counted before the per-file check)
#   * a chosen type not narrowing the files, or its own facet counted under it
#   * a folder listed under a facet
#   * a runtime without --search-builtin still making an index, or answering otherwise; the old --search on taken
#   * --search-builtin (by import) not filling the index in from what the library holds, or not kept over a restart
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate storage_search_facets
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1966))
U="http://127.0.0.1:$P"
trap daemon_stop EXIT

echo "=== Integration: storage web search facets and --search ==="
daemon_start "$BIN"
cat > "$T/creds" <<EOF
[ann]
AKIAFACETANN0000000A:facetannsecretfacetannsecretfacetann000
[bob]
AKIAFACETBOB0000000B:facetbobsecretfacetbobsecretfacetbob000
EOF
A="AKIAFACETANN0000000A:facetannsecretfacetannsecretfacetann000"
B="AKIAFACETBOB0000000B:facetbobsecretfacetbobsecretfacetbob000"
same "--search takes on or off no more, a search runtime's name only" "$("$BIN" create storage bad -p $((P+1)) --dir "$T/bad" --search on -s 2>&1 | grep -c 'takes no on or off') $("$BIN" create storage bad -p $((P+1)) --dir "$T/bad" --search a/b -s 2>&1 | grep -c 'requires the name of a search runtime')" "1 1"
"$BIN" create storage st -p "$P" --dir "$T/d" --credentials "$T/creds" -s >/dev/null 2>&1 \
    || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
s3() { local who=$1; shift; curl -s -m 30 --aws-sigv4 "aws:amz:us-east-1:s3" -u "$who" -o /dev/null -w '%{http_code}' "$@"; }
s3 "$A" -X PUT -H 'x-amz-object-ownership: ObjectWriter' "$U/lib" >/dev/null
s3 "$A" -X PUT "$U/lib?policy" -d '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam:::user/bob"},"Action":"s3:ListBucket","Resource":"arn:aws:s3:::lib"}]}' >/dev/null
for f in "plan/summer-plan.pdf application/pdf" "plan/plan-notes.txt text/plain" "plan/plan-photo.jpg image/jpeg" "plan/plan-secret.pdf application/pdf"; do
    set -- $f
    grant=(-H 'x-amz-grant-read: id="bob"')
    [ "$1" = plan/plan-secret.pdf ] && grant=()
    s3 "$A" -X PUT -H "Content-Type: $2" "${grant[@]}" --data-binary x "$U/lib/$1" >/dev/null
done
ui() { curl -s -m 30 -u "$1" "$U/~ui/search?q=$2"; }
files() { jq_py 'print(sorted(x["key"] for x in d["results"] if not x.get("dir")))'; }
types() { jq_py 'print(sorted(d["facets"]["type"].items()))'; }
off_files=$(ui "$B" plan | files); off_types=$(ui "$B" plan | types); off_ann=$(ui "$A" plan | files)
same "off: no index is made" "$(find "$T/d" -name '.search*' | wc -l)" "0"
same "the type facet counts only what the asker may read" "$off_types" "[('image', 1), ('pdf', 1), ('text', 1)]"
same "and its owner every file" "$(ui "$A" plan | types)" "[('image', 1), ('pdf', 2), ('text', 1)]"
same "a chosen type narrows the files and keeps the others counted" "$(ui "$B" 'plan&type=pdf' | files) $(ui "$B" 'plan&type=pdf' | types)" "['plan/summer-plan.pdf'] [('image', 1), ('pdf', 1), ('text', 1)]"
same "a folder is left out under a facet, listed without one" "$(ui "$B" 'plan&type=pdf' | jq_py 'print(sum(1 for x in d["results"] if x.get("dir")))') $(ui "$B" plan | jq_py 'print(sum(1 for x in d["results"] if x.get("dir")))')" "0 1"

daemon_restart
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
same "no index is kept over a daemon restart" "$("$BIN" show st 2>/dev/null | grep -c '"search_builtin"') $(find "$T/d" -name '.search*' | wc -l)" "0 0"
# A storage runtime's own settings are changed by import, and read when it starts.
"$BIN" show st | python3 -c 'import json,sys; d=json.load(sys.stdin); d["search_builtin"]=True; print(json.dumps(d))' > "$T/st.json"
"$BIN" import st < "$T/st.json" >/dev/null 2>&1 || bad "import with search_builtin" "$(tail -3 "$SOCKETLEY_DLOG")"
"$BIN" stop st >/dev/null 2>&1; "$BIN" start st >/dev/null 2>&1
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
for _ in $(seq 1 100); do [ "$(stat_of st search_unready)" = 0 ] && [ -n "$(find "$T/d" -name '.search*')" ] && break; sleep 0.1; done
same "on: the index is made and filled in" "$([ -n "$(find "$T/d" -name '.search*')" ] && echo yes) $(stat_of st search_unready)" "yes 0"
same "on: the same files and facets as off" "$(ui "$B" plan | files) $(ui "$B" plan | types) $(ui "$A" plan | files)" "$off_files $off_types $off_ann"
daemon_restart
for _ in $(seq 1 100); do [ "$(curl -s -o /dev/null -w '%{http_code}' "$U/")" != 000 ] && break; sleep 0.1; done
same "--search-builtin is kept over a daemon restart" "$("$BIN" show st 2>/dev/null | grep -c '"search_builtin": *true')" "1"
same "and answers the same after it" "$(ui "$B" plan | types)" "$off_types"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 11 ] || exit 1
