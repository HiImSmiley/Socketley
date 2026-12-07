# lib_search_sdk.sh: an official Meilisearch SDK's own test suite run against a search runtime, its failures held
# against the list of those the same suite also fails against Meilisearch 1.56, or that differ on purpose
# (search_sdk_known/<lang>.txt, one test id a line, a reason after `#`).
#
# SOCKETLEY_SEARCH_SDKS names a directory holding sdk/<lang> (the SDK checked out at the tag its list names) and
# tools/ (the toolchains: go, rust, ruby, jdk, dotnet, swift, dart-sdk, and node and php where the system has none;
# node_modules in sdk/js, the venv beside, the PHP extensions in phpext).  Without it, or without the language's, the test is skipped with a notice.
# SDK_URL runs the suite against a server already up instead: Meilisearch itself started with --master-key $SDK_KEY,
# for the list (SDK_URL2 a second one, for meilisearch-dotnet's proxied-path fixture).  The suites hardcode the key
# `masterKey`, shorter than the 16 characters --keys asks for, so each runs on a copy whose integration tests name
# SDK_KEY instead (unit tests with mocked answers keep theirs).
# SDK_KEEP=<dir> keeps the suite's raw output and the ids it failed there.

sdk_main() {
    local lang=$1 tag=$2
    local sdks=${SOCKETLEY_SEARCH_SDKS:-}
    if [ -z "$sdks" ] || [ ! -d "$sdks/sdk/$lang" ]; then
        echo "  SKIP: no meilisearch-$lang checkout (set SOCKETLEY_SEARCH_SDKS to a directory holding sdk/$lang at $tag)"
        exit 0
    fi
    SDK_SRC="$sdks/sdk/$lang" SDK_TOOLS="$sdks/tools" SDK_DIR=$sdks
    local known="$HERE/search_sdk_known/$lang.txt"
    SDK_KEY=${SDK_KEY:-masterKey0123456789}
    OUT=$(mktemp -d)
    local url=${SDK_URL:-}
    if [ -z "$url" ]; then
        daemon_isolate "search_sdk_$lang"
        T="$SOCKETLEY_TMPD"
        P=$((SL_PORT_BASE+1990))
        trap 'daemon_stop; rm -rf "$OUT"' EXIT
        daemon_start "$BIN"
        printf 'admin %s admin\n' "$SDK_KEY" >"$T/keys"
        "$BIN" create search s -p "$P" --keys "$T/keys" --dir "$T/s" -s >/dev/null 2>&1 ||
            { echo "  FAIL: create: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
        url="http://127.0.0.1:$P"
        for _ in $(seq 100); do curl -s -o /dev/null "$url/health" && break; sleep 0.1; done
        # meilisearch-dotnet runs its suite a second time against a second server behind a path (its nginx's /api/,
        # which strips it): a second runtime here, as the server sees no path either way.
        if [ "$lang" = dotnet ]; then
            "$BIN" create search s2 -p "$((P + 1))" --keys "$T/keys" --dir "$T/s2" -s >/dev/null 2>&1 ||
                { echo "  FAIL: create s2: $(tail -3 "$SOCKETLEY_DLOG")"; exit 1; }
            SDK_URL2="http://127.0.0.1:$((P + 1))"
            for _ in $(seq 100); do curl -s -o /dev/null "$SDK_URL2/health" && break; sleep 0.1; done
        fi
    else
        trap 'rm -rf "$OUT"' EXIT
    fi
    echo "=== Integration: meilisearch-$lang $tag's own suite against $url ==="
    local start=$SECONDS
    "sdk_run_$lang" "${url%/}" >"$OUT/run.log" 2>&1
    sdk_results "$lang" >"$OUT/results.tsv" || { echo "  FAIL: the suite left no results"; tail -20 "$OUT/run.log"; exit 1; }
    [ -n "${SDK_KEEP:-}" ] && { mkdir -p "$SDK_KEEP"; cp -r "$OUT"/. "$SDK_KEEP/"; }
    local total passed failed
    total=$(wc -l <"$OUT/results.tsv"); passed=$(grep -c '^pass' "$OUT/results.tsv"); failed=$(grep -c '^fail' "$OUT/results.tsv")
    echo "  $total tests, $passed passed, $failed failed, $(grep -c '^skip' "$OUT/results.tsv") skipped in $((SECONDS - start)) s"
    # Ids compare without trailing blanks, and a reason starts at two blanks and `#`: RSpec's ids hold ` #method`.
    sed 's/[[:space:]]*$//' "$OUT/results.tsv" >"$OUT/results.trim"
    grep '^fail' "$OUT/results.trim" | cut -f2- | sort -u >"$OUT/failed.txt"
    sed -E '/^#/d; s/[[:space:]]{2,}#.*//; s/[[:space:]]+$//' "$known" 2>/dev/null | grep -v '^$' | sort -u >"$OUT/known.txt"
    local new gone
    new=$(comm -23 "$OUT/failed.txt" "$OUT/known.txt")
    gone=$(comm -13 "$OUT/failed.txt" "$OUT/known.txt" | while read -r id; do grep -qxF "pass	$id" "$OUT/results.trim" && echo "$id"; done)
    [ -n "$gone" ] && echo "  known failures that now pass (take them off $lang.txt):" && echo "$gone" | sed 's/^/    /'
    if [ "$total" -lt 10 ]; then
        echo "  FAIL: only $total tests ran"; tail -20 "$OUT/run.log"; exit 1
    fi
    if [ -n "$new" ]; then
        echo "  FAIL: $(echo "$new" | wc -l) failures beyond the known ones:"; echo "$new" | sed 's/^/    /'
        exit 1
    fi
    echo "  PASS: every failure is a known one ($(wc -l <"$OUT/known.txt") listed)"
}

# ---- each suite run, its raw output left in $OUT ----

# A copy of the SDK in $OUT/src, `masterKey` quoted in the files and directories given replaced by SDK_KEY; cd's there.
sdk_copy() {
    mkdir -p "$OUT/src" && tar -C "$SDK_SRC" --exclude=.git -cf - . | tar -C "$OUT/src" -xf - || return 1
    cd "$OUT/src" || return 1
    local f
    for f in "$@"; do
        grep -rlE "[\"']masterKey[\"']" "$f" | xargs -r sed -i -E "s/([\"'])masterKey([\"'])/\1$SDK_KEY\2/g"
    done
    ! grep -rqE "[\"']masterKey[\"']" "$@"
}

sdk_run_go() {
    sdk_copy integration/main_test.go && PATH="$SDK_TOOLS/go/bin:$PATH" GOPATH="$SDK_TOOLS/gopath" GOCACHE="$SDK_TOOLS/gocache" \
        GOTOOLCHAIN=local MEILISEARCH_URL="$1" go test -count=1 -p 1 -json -timeout 60m ./integration/ >"$OUT/raw.json"
}

sdk_run_rust() {
    cd "$SDK_SRC" && RUSTUP_HOME="$SDK_TOOLS/rust/rustup" CARGO_HOME="$SDK_TOOLS/rust/cargo" \
        PATH="$SDK_TOOLS/rust/cargo/bin:$PATH" CARGO_TARGET_DIR="$SDK_TOOLS/rust-target" MEILISEARCH_URL="$1" \
        MEILISEARCH_API_KEY="$SDK_KEY" cargo test --no-fail-fast -- --test-threads=4 >"$OUT/raw.txt" 2>&1
}

sdk_ruby_env() {
    local v; v=$(ls "$SDK_TOOLS/ruby/lib/ruby" | grep -E '^[0-9]' | head -1)
    export LD_LIBRARY_PATH="$SDK_TOOLS/ruby/lib" PATH="$SDK_TOOLS/ruby/bin:$PATH" GEM_HOME="$SDK_TOOLS/ruby-gems"
    export RUBYLIB="$SDK_TOOLS/ruby/lib/ruby/$v:$SDK_TOOLS/ruby/lib/ruby/$v/x86_64-linux:$SDK_TOOLS/ruby/lib/ruby/site_ruby/$v"
    export GEM_PATH="$SDK_TOOLS/ruby-gems:$SDK_TOOLS/ruby/lib/ruby/gems/$v" BUNDLE_PATH="$SDK_TOOLS/ruby-bundle"
}

sdk_run_ruby() {
    local hp=${1#http://}
    sdk_ruby_env
    # Ruby 4.0 ships logger as a bundled gem, which bundler loads only where the Gemfile names it; the SDK's is older.
    sdk_copy spec/spec_helper.rb && { grep -q "gem 'logger'" Gemfile || echo "gem 'logger'" >>Gemfile; } &&
        ruby "$SDK_TOOLS/ruby/bin/bundle" install --quiet &&
        MEILISEARCH_URL=${hp%:*} MEILISEARCH_PORT=${hp##*:} ruby "$SDK_TOOLS/ruby/bin/bundle" exec rspec \
            --format json --out "$OUT/raw.json"
}

sdk_run_java() {
    # Gradle 9 gives a registered Test task neither the test classes nor their classpath, so the SDK's integrationTest
    # ran nothing and left no results: the copy's build names them.
    sdk_copy src/test/java/com/meilisearch/integration && rm -rf build/test-results/integrationTest &&
        printf '\ntasks.named("integrationTest") {\n\ttestClassesDirs = sourceSets.test.output.classesDirs\n\tclasspath = sourceSets.test.runtimeClasspath\n}\n' >>build.gradle &&
        JAVA_HOME="$SDK_TOOLS/jdk" GRADLE_USER_HOME="$SDK_TOOLS/gradle-home" MEILISEARCH_HOST="$1" \
            ./gradlew --no-daemon -q integrationTest --continue
    cp -r build/test-results/integrationTest "$OUT/xml"
}

sdk_run_dotnet() {
    sdk_copy tests/Meilisearch.Tests/Fixtures/MeilisearchClientFixture.cs tests/Meilisearch.Tests/TenantTokenTests.cs &&
        DOTNET_ROOT="$SDK_TOOLS/dotnet" PATH="$SDK_TOOLS/dotnet:$PATH" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
        DOTNET_NOLOGO=1 NUGET_PACKAGES="$SDK_TOOLS/nuget" MEILISEARCH_URL="$1/" PROXIED_MEILISEARCH="${SDK_URL2:-$1}/" \
        dotnet test tests/Meilisearch.Tests --logger "trx;LogFileName=$OUT/raw.trx"
}

# --parallel with one worker: SwiftPM writes the xUnit file only for a parallel run, and the tests share the server.
sdk_run_swift() {
    sdk_copy Tests/MeiliSearchIntegrationTests && PATH="$SDK_TOOLS/swift/usr/bin:$PATH" MEILISEARCH_URL="$1" \
        swift test --scratch-path "$SDK_TOOLS/swift-build" --parallel --num-workers 1 --xunit-output "$OUT/raw.xml"
}

sdk_run_dart() {
    sdk_copy test/utils/client.dart && PATH="$SDK_TOOLS/dart-sdk/bin:$PATH" PUB_CACHE="$SDK_TOOLS/pub-cache" dart pub get >/dev/null &&
        PATH="$SDK_TOOLS/dart-sdk/bin:$PATH" PUB_CACHE="$SDK_TOOLS/pub-cache" MEILISEARCH_URL="$1" \
            dart test --concurrency=1 --reporter json >"$OUT/raw.json"
}

sdk_run_js() {
    local w="$OUT/work"
    mkdir -p "$w" && cp -r "$SDK_SRC/src" "$SDK_SRC/tests" "$SDK_SRC/package.json" "$SDK_SRC/vite.config.ts" \
        "$SDK_SRC/tsconfig.json" "$w/" && ln -s "$SDK_SRC/node_modules" "$w/node_modules" &&
        sed -i "s/^const MASTER_KEY = \"masterKey\";/const MASTER_KEY = \"$SDK_KEY\";/" "$w/tests/utils/meilisearch-test-utils.ts"
    cd "$w" && PATH="$SDK_TOOLS/node/bin:$PATH" MEILISEARCH_URL="$1" MEILISEARCH_URL_2="http://127.0.0.1:9" \
        node node_modules/vitest/vitest.mjs run \
        --reporter=junit --outputFile.junit="$OUT/raw.xml"
}

sdk_run_python() {
    local w="$OUT/work"
    mkdir -p "$w" && cp -r "$SDK_SRC/tests" "$SDK_SRC/datasets" "$w/" && printf '[pytest]\n' >"$w/pytest.ini"
    sed -i "s/^MASTER_KEY = \"masterKey\"/MASTER_KEY = \"$SDK_KEY\"/" "$w/tests/common.py"
    # wait_for_task measures with datetime.now(); a wall clock stepped back by NTP makes it time out at once.
    cat >>"$w/tests/conftest.py" <<'PY'

import datetime as _dt, time as _time
import meilisearch.task as _mtask
class _Monotonic:
    @classmethod
    def now(cls, tz=None):
        return _dt.datetime(2000, 1, 1) + _dt.timedelta(seconds=_time.monotonic())
_mtask.datetime = _Monotonic
PY
    cd "$w" && MEILISEARCH_URL="$1" "$SDK_DIR/venv/bin/python" -m pytest -q -p no:cacheprovider --timeout=120 \
        --junitxml="$OUT/raw.xml" tests
}

sdk_run_php() {
    cd "$SDK_SRC" && PATH="$SDK_TOOLS/php/bin:$PATH" PHP_INI_SCAN_DIR="/etc/php/8.3/cli/conf.d:$SDK_DIR/phpext/conf.d" MEILISEARCH_URL="$1" \
        MEILISEARCH_API_KEY="$SDK_KEY" \
        php vendor/bin/phpunit --log-junit "$OUT/raw.xml"
}

# ---- every suite's results as `pass|fail|skip <TAB> id`, one test a line ----

sdk_results() {
    python3 -I - "$1" "$OUT" <<'PY'
import glob, json, os, re, sys
import xml.etree.ElementTree as ET
lang, out = sys.argv[1], sys.argv[2]
res = {}
def put(i, s):
    if s == "fail" or i not in res:
        res[i] = s
def junit(paths):
    for p in paths:
        for tc in ET.parse(p).getroot().iter("testcase"):
            i = (tc.get("classname") or "") + "::" + (tc.get("name") or "")
            kids = {c.tag for c in tc}
            put(i, "fail" if kids & {"failure", "error"} else "skip" if "skipped" in kids else "pass")
if lang == "go":
    for line in open(os.path.join(out, "raw.json"), errors="replace"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("Test") and e.get("Action") in ("pass", "fail", "skip"):
            put(e["Test"], e["Action"])
elif lang == "rust":
    for line in open(os.path.join(out, "raw.txt"), errors="replace"):
        m = re.match(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", line)
        if m:
            put(m.group(1), {"ok": "pass", "FAILED": "fail", "ignored": "skip"}[m.group(2)])
elif lang == "ruby":
    for e in json.load(open(os.path.join(out, "raw.json")))["examples"]:
        put(e["full_description"], {"passed": "pass", "failed": "fail"}.get(e["status"], "skip"))
elif lang == "dotnet":
    ns = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}
    for r in ET.parse(os.path.join(out, "raw.trx")).getroot().iter("{%s}UnitTestResult" % ns["t"]):
        put(r.get("testName"), {"Passed": "pass", "Failed": "fail"}.get(r.get("outcome"), "skip"))
elif lang == "dart":
    names = {}
    for line in open(os.path.join(out, "raw.json"), errors="replace"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("type") == "testStart":
            names[e["test"]["id"]] = e["test"]["name"]
        elif e.get("type") == "testDone" and not e.get("hidden"):
            put(names.get(e["testID"], str(e["testID"])),
                "skip" if e.get("skipped") else "pass" if e.get("result") == "success" else "fail")
elif lang == "java":
    junit(glob.glob(os.path.join(out, "xml", "*.xml")))
else:
    junit([os.path.join(out, "raw.xml")])
if not res:
    sys.exit(1)
for i in sorted(res):
    print(res[i] + "\t" + i.replace("\t", " ").replace("\n", " "))
PY
}
