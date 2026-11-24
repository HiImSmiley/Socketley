#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, state directory and port window, so it runs beside the others
# Integration test: Meilisearch's dynamic search rules (/dynamic-search-rules, the experimental dynamicSearchRules):
# refused until the feature is on, a rule made and read back as Meilisearch shows it, a change of one field keeping
# the others, actions replaced and cleared, the list paged and filtered by active and by words, the reserved uid
# refused, a deletion and a clear as tasks, the rules kept over a restart.  Then the rules applied in a search: a
# document pinned at its position (to an empty query only, or to one holding the rule's words), one hidden by a scale
# of weight 0 where the search's filter meets the rule's, one raised by a scale's weight with the scale first in its
# details, a rule whose time has not come doing nothing, and an inlineRule beside the saved ones with its conditions'
# outcomes in the metadata.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * the routes answered with the feature off, or under another code than feature_not_enabled
#   * a rule not kept, or shown with other fields than Meilisearch's (lastUpdatedAt, active by default)
#   * a PATCH of the description losing the actions, or actions merged where they are replaced
#   * the list's total, offset or limit wrong, the active or words filter not applied
#   * __meilisearch_metadata taken as a uid
#   * a deletion or a clear not a task of no index, or the rules lost when the daemon starts again
#   * a pin not at its position, applied to a query its conditions do not meet, or not shown as a pin in the details
#   * a scale of weight 0 not hiding, a filter condition met by another filter, a weight not raising, or a scaled
#     hit's details not starting with the scale
#   * a rule applied before its time, an inlineRule taken while the feature is off, its outcomes not in the metadata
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
ids() { jq_py 'print([h["id"] for h in d["hits"]])'; }
wait_task "$P" "$(api "$P" POST /indexes/products/documents --data '[{"id":1,"title":"red phone case","genre":"acc"},{"id":2,"title":"phone","genre":"tech"},{"id":3,"title":"blue phone","genre":"tech"},{"id":4,"title":"lamp","genre":"home"},{"id":5,"title":"desk","genre":"home"}]' | task_of)" >/dev/null
wait_task "$P" "$(api "$P" PATCH /indexes/products/settings --data '{"filterableAttributes":["genre"]}' | task_of)" >/dev/null

same "refused while the feature is off, an inlineRule too" \
    "$(api "$P" POST /indexes/products/search --data '{"q":"lamp","inlineRule":{"uid":"x"}}' | code)" "feature_not_enabled"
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

rule() { wait_task "$P" "$(api "$P" PATCH "/dynamic-search-rules/$1" --data "$2" | task_of)" >/dev/null; }
rule empty-pin '{"precedence":1,"conditions":{"query":{"isEmpty":true}},"actions":{"pin":[{"indexUid":"products","id":"5","position":0}]}}'
rule words-pin '{"conditions":{"query":{"words":"Lamp"}},"actions":{"pin":[{"id":"5","position":1}]}}'
rule later '{"conditions":{"time":{"start":"2999-01-01T00:00:00Z"}},"actions":{"pin":[{"id":"4","position":0}]}}'
rule elsewhere '{"actions":{"pin":[{"indexUid":"other","id":"3","position":0}]}}'
same "a pin to an empty query only, at its position, the rules of later or of another index doing nothing" \
    "$(api "$P" POST /indexes/products/search --data '{}' | ids) $(api "$P" POST /indexes/products/search --data '{"q":"desk"}' | ids)" \
    "[5, 1, 2, 3, 4] [5]"
same "a pin to a query holding the rule's words, placed after the hits before it, shown as a pin" \
    "$(api "$P" POST /indexes/products/search --data '{"q":"lamp","showRankingScore":true,"showRankingScoreDetails":true}' | jq_py 'print([h["id"] for h in d["hits"]], d["estimatedTotalHits"], d["hits"][1]["_rankingScore"], d["hits"][1]["_rankingScoreDetails"])')" \
    "[4, 5] 2 1.0 {'pin': {'order': 0, 'position': 1, 'precedence': None, 'ruleUid': 'words-pin'}}"
rule hide-tech '{"conditions":{"filter":{"values":{"genre":["tech","x"]}}},"actions":{"scale":[{"ids":["3"],"weight":0}]}}'
same "a scale of weight 0 hides where the search's filter meets the rule's, and only there" \
    "$(api "$P" POST /indexes/products/search --data '{"q":"phone","filter":"genre = tech"}' | ids) $(api "$P" POST /indexes/products/search --data '{"q":"phone","filter":"genre = acc OR genre = tech"}' | ids) $(api "$P" POST /indexes/products/search --data '{"q":"phone"}' | jq_py 'print(sorted(h["id"] for h in d["hits"]))')" \
    "[2] [2, 1] [1, 2, 3]"
rule promote '{"conditions":{"query":{"words":"phone"}},"actions":{"scale":[{"ids":["1"],"weight":3}]}}'
same "a weight raises a hit, its scale first in its details" \
    "$(api "$P" POST /indexes/products/search --data '{"q":"phone","showRankingScoreDetails":true}' | jq_py 'print([h["id"] for h in d["hits"]], list(d["hits"][0]["_rankingScoreDetails"].items())[0], d["hits"][0]["_rankingScoreDetails"]["words"]["order"])')" \
    "[1, 2, 3] ('scale', {'order': 0, 'actions': [{'ruleUid': 'promote', 'weight': 3.0}], 'totalWeight': 3.0}) 1"
same "an inlineRule beside the saved rules, its outcomes in the metadata" \
    "$(api "$P" POST /indexes/products/search -H 'Meili-Include-Metadata: true' --data '{"q":"lamp","inlineRule":{"uid":"preview","actions":{"pin":[{"id":"2","position":0}]}}}' | jq_py 'print([h["id"] for h in d["hits"]], d["metadata"]["inlineRuleConditionOutcomes"])')" \
    "[2, 5, 4] {'satisfiesActiveCondition': True}"
same "an inlineRule whose words the query lacks is not applied, and says which" \
    "$(api "$P" POST /indexes/products/search -H 'Meili-Include-Metadata: true' --data '{"q":"lamp","inlineRule":{"uid":"preview","conditions":{"query":{"words":"lamp shade"}},"actions":{"pin":[{"id":"2","position":0}]}}}' | jq_py 'print([h["id"] for h in d["hits"]], d["metadata"]["inlineRuleConditionOutcomes"])')" \
    "[4, 5] {'satisfiesActiveCondition': True, 'satisfiesQueryWordsCondition': {'missingWord': {'word': 'shade'}}}"
same "conditions are checked when a rule is written" \
    "$(api "$P" PATCH /dynamic-search-rules/bad --data '{"conditions":{"query":{"isEmpty":true,"words":"x"}}}' | code) $(api "$P" PATCH /dynamic-search-rules/bad --data '{"conditions":{"time":{"start":"2026-02-01T00:00:00Z","end":"2026-01-01T00:00:00Z"}}}' | code)" \
    "invalid_dynamic_search_rule_conditions invalid_dynamic_search_rule_conditions"

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ] && [ "$TOTAL" -eq 21 ] || exit 1
