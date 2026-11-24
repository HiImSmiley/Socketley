#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: Meilisearch's dynamic search rules (/dynamic-search-rules, the experimental dynamicSearchRules):
# refused until the feature is on, a rule made and read back as Meilisearch shows it, a change of one field keeping
# the others, actions replaced and cleared, the list paged and filtered by active and by words, the reserved uid
# refused, a deletion and a clear as tasks, the rules kept over a restart.  A rule's conditions are
# checked when it is written.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the routes answered with the feature off, or under another code than feature_not_enabled
#   * a rule not kept, or shown with other fields than Meilisearch's (lastUpdatedAt, active by default)
#   * a PATCH of the description losing the actions, or actions merged where they are replaced
#   * the list's total, offset or limit wrong, the active or words filter not applied
#   * __meilisearch_metadata taken as a uid
#   * a deletion or a clear not a task of no index, or the rules lost when the daemon starts again
#   * a rule with both isEmpty and words, or a time window ending before it starts, taken
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_search.sh"

daemon_isolate search_rules
T="$SOCKETLEY_TMPD"
P=$((SL_PORT_BASE+1999))
trap daemon_stop EXIT

echo "=== Integration: dynamic search rules ==="
daemon_start "$BIN"
search_keys "$T/keys"
"$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 || bad "create" "$(tail -3 "$SOCKETLEY_DLOG")"
wait_health "$P"
code() { jq_py 'print(d.get("code"))'; }
same "refused while the feature is off" \
    "$(api "$P" POST /dynamic-search-rules --data '{}' | code) $(api "$P" PATCH /dynamic-search-rules/a --data '{}' | code)" \
    "feature_not_enabled feature_not_enabled"
api "$P" PATCH /experimental-features --data '{"dynamicSearchRules":true}' >/dev/null

rule='{"description":"Black Friday 2025","precedence":10,"conditions":{"query":{"isEmpty":true}},"actions":{"pin":[{"indexUid":"products","id":"123","position":1}]}}'
t=$(api "$P" PATCH /dynamic-search-rules/black-friday --data "$rule")
same "a rule is a task of no index" "$(echo "$t" | jq_py 'print(d["type"], d["indexUid"])') $(wait_task "$P" "$(echo "$t" | task_of)")" "dsrUpdate None succeeded"
same "and is read back as Meilisearch shows it" \
    "$(api "$P" GET /dynamic-search-rules/black-friday | jq_py 'print(list(d.keys()), d["active"], d["actions"]["pin"][0]["id"])')" \
    "['uid', 'description', 'lastUpdatedAt', 'precedence', 'active', 'conditions', 'actions'] True 123"
wait_task "$P" "$(api "$P" PATCH /dynamic-search-rules/black-friday --data '{"description":"Only the description"}' | task_of)" >/dev/null
same "a change of one field keeps the others" \
    "$(api "$P" GET /dynamic-search-rules/black-friday | jq_py 'print(d["description"], d["precedence"], len(d["actions"]["pin"]))')" \
    "Only the description 10 1"
wait_task "$P" "$(api "$P" PATCH /dynamic-search-rules/black-friday --data '{"actions":{"scale":[{"indexUid":"products","ids":["9"],"weight":0.5}]}}' | task_of)" >/dev/null
same "actions are replaced, not merged" \
    "$(api "$P" GET /dynamic-search-rules/black-friday | jq_py 'print(sorted(d["actions"].keys()))')" "['scale']"
wait_task "$P" "$(api "$P" PATCH /dynamic-search-rules/black-friday --data '{"actions":{}}' | task_of)" >/dev/null
same "and cleared by an empty object" "$(api "$P" GET /dynamic-search-rules/black-friday | jq_py 'print(d["actions"])')" "{}"

for u in summer-deals christmas-sale; do
    wait_task "$P" "$(api "$P" PATCH /dynamic-search-rules/$u --data "{\"description\":\"Rule for $u\",\"active\":$([ $u = summer-deals ] && echo false || echo true)}" | task_of)" >/dev/null
done
same "the list is paged" \
    "$(api "$P" POST /dynamic-search-rules --data '{"offset":1,"limit":1}' | jq_py 'print(d["total"], d["offset"], d["limit"], len(d["results"]))')" "3 1 1 1"
same "and filtered by active and by words" \
    "$(api "$P" POST /dynamic-search-rules --data '{"filter":{"active":false}}' | jq_py 'print([r["uid"] for r in d["results"]])') $(api "$P" POST /dynamic-search-rules --data '{"filter":{"query":"christ"}}' | jq_py 'print([r["uid"] for r in d["results"]])') $(api "$P" POST /dynamic-search-rules --data '{"filter":{"query":"categories"}}' | jq_py 'print(d["total"])')" \
    "['summer-deals'] ['christmas-sale'] 0"
same "the reserved uid is refused" \
    "$(api "$P" PATCH /dynamic-search-rules/__meilisearch_metadata --data '{"description":"x"}' | code)" "invalid_dynamic_search_rule_uid"
same "a rule not there is not found" "$(api "$P" GET /dynamic-search-rules/nope | code)" "dynamic_search_rule_not_found"

daemon_restart; wait_health "$P"
same "the rules are kept over a restart" "$(api "$P" POST /dynamic-search-rules --data '{}' | jq_py 'print(d["total"])')" "3"
wait_task "$P" "$(api "$P" DELETE /dynamic-search-rules/summer-deals | task_of)" >/dev/null
same "a deletion takes one away" "$(api "$P" POST /dynamic-search-rules --data '{}' | jq_py 'print(d["total"])')" "2"
t=$(api "$P" DELETE /dynamic-search-rules | task_of)
same "a clear takes all, as a dsrClear task" \
    "$(wait_task "$P" "$t") $(api "$P" GET "/tasks/$t" | jq_py 'print(d["type"], d["details"]["deletedDocuments"])') $(api "$P" POST /dynamic-search-rules --data '{}' | jq_py 'print(d["total"])')" \
    "succeeded dsrClear 2 0"

same "conditions are checked when a rule is written" \
    "$(api "$P" PATCH /dynamic-search-rules/bad --data '{"conditions":{"query":{"isEmpty":true,"words":"x"}}}' | code) $(api "$P" PATCH /dynamic-search-rules/bad --data '{"conditions":{"time":{"start":"2026-02-01T00:00:00Z","end":"2026-01-01T00:00:00Z"}}}' | code)" \
    "invalid_dynamic_search_rule_conditions invalid_dynamic_search_rule_conditions"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 14 ] || exit 1
