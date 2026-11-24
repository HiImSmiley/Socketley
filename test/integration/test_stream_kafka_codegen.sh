#!/usr/bin/env bash
# suite: isolated -- it starts no daemon and touches no port, so it runs beside the others
# The stream's Kafka codecs are what scripts/kafka_codegen.py writes from Kafka's message specifications, and the topic
# settings table what scripts/kafka_topic_configs.sh reads from a Kafka release's TopicConfig: the checked-in files
# are regenerated in memory and compared, so a hand edit, or a specification changed without the code, is a failure
# here rather than a codec that disagrees with Kafka at run time.
#
# What each part would catch:
#   * kafka_messages.{h,cpp} edited by hand, or the generator changed and its output not checked in
#   * a specification file under spec/ updated without the codecs written again, or without test_kafka_codec's cases
#   * the topic settings table out of step with the Kafka release named (only where that release is installed)
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [$1]: $2"; }

echo "=== Integration: the stream's Kafka codecs and topic settings are what their generators write ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; exit 0; }
# A copy of test/ alone (a run outside the tree) has no generators to compare with.
[ -f "$ROOT/scripts/kafka_codegen.py" ] || { echo "  SKIP: no scripts/kafka_codegen.py beside this test (a copy of test/ alone)"; exit 0; }

out=$(python3 "$ROOT/scripts/kafka_codegen.py" --check 2>&1) && ok \
    || bad "kafka_messages.{h,cpp} are what kafka_codegen.py writes from spec/" "$out"
# test_kafka_codec's round-trip cases, from the same spec/: a message or version added there is taken round too.
out=$(python3 "$ROOT/scripts/kafka_codec_cases.py" --check 2>&1) && ok \
    || bad "test/unit/kafka_codec_cases.inc is what kafka_codec_cases.py writes from spec/" "$out"

# The settings table against the Kafka release the comparison tests use (lib_kafka.sh's KAFKA_HOME), where it is.
KAFKA_HOME="${KAFKA_HOME:-${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}/../kafka}"
libs="$KAFKA_HOME/libs"
if [ -d "$libs" ] && command -v java >/dev/null 2>&1; then
    out=$(bash "$ROOT/scripts/kafka_topic_configs.sh" --check "$libs" 2>&1) && ok \
        || bad "the topic settings table is what kafka_topic_configs.sh reads from $libs" "$out"
else
    echo "  SKIP: no Kafka release at $KAFKA_HOME (KAFKA_HOME names one) and a JDK for the topic settings table"
fi

echo
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ]
