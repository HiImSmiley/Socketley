#!/usr/bin/env bash
# Integration test: the libFuzzer build of every fuzz target is the premake build's, target for target and source for
# source (test/fuzz/check_libfuzzer_sources.py), on every machine, clang or none.
#
# They had drifted: four targets no longer linked under libFuzzer (fuzz_db named a file since gone, fuzz_dns_resolver,
# fuzz_decoders and fuzz_metrics_remote lacked sources they had come to need) and three had no libFuzzer build at all,
# which nothing noticed, since only a machine with clang tries, and a target that does not build is one nobody fuzzes.
# On 2026-12-14 three more did not link (fuzz_idp_upstream without scrypt.cpp, fuzz_sqldb_copy_ops without db_range.cpp,
# db_geo.cpp and pg_format.cpp, fuzz_mail with a stray word among its sources) while this said "agree": it checked
# that the listed sources exist, not that they are enough. It now also reads the GCC objects a build leaves: a symbol
# the target's sources leave undefined and one core source defines is a source missing from the libFuzzer build.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
PASS=0; FAIL=0; TOTAL=0

echo "=== Integration: the libFuzzer build builds what premake builds ==="
command -v python3 >/dev/null 2>&1 || { echo "  SKIP: python3 is required"; echo "  Results: 0/0 passed (0 failed)"; exit 0; }
out=$(python3 "$ROOT/test/fuzz/check_libfuzzer_sources.py" "$ROOT" 2>&1); rc=$?
TOTAL=1
if [ "$rc" -eq 0 ]; then PASS=1; echo "  PASS: ${out##*$'\n'}"
else FAIL=1; echo "  FAIL [every fuzz target built from premake's sources]: $(head -c 2000 <<<"$out")"; fi

# The completeness check itself, on a tree of its own: one core source (a.cpp) calls b(), which another (b.cpp) defines
# and the fuzz source stubs. Built whole, they agree; with the core built and the target's own object not yet (a build
# cut short), the stub is not seen and b.cpp must not be called missing; with no stub, it is.
if command -v g++ >/dev/null 2>&1 && command -v nm >/dev/null 2>&1; then
    R=$(mktemp -d /tmp/socketley-fuzzagree-XXXXXX)
    trap 'rm -rf "$R"' EXIT
    mkdir -p "$R/test/fuzz" "$R/socketley" "$R/make/obj/x64/Release/socketley_sdk_asan" "$R/make/obj/x64/Release/fuzz_x"
    printf 'project "fuzz_x"\n    files { "test/fuzz/fuzz_x.cpp", "test/fuzz/fuzz_replay_main.cpp" }\n    fuzz_target_settings()\n' \
        >"$R/premake5.lua"
    printf 'ALL_TARGETS="fuzz_x"\nwant fuzz_x && build fuzz_x "$ROOT/test/fuzz/fuzz_x.cpp" "$ROOT/socketley/a.cpp"\n' \
        >"$R/test/fuzz/build_libfuzzer.sh"
    printf 'int b();\nint a() { return b(); }\n' >"$R/socketley/a.cpp"
    printf 'int b() { return 1; }\n' >"$R/socketley/b.cpp"
    printf 'int a();\nint b() { return 2; }\nint main() { return a(); }\n' >"$R/test/fuzz/fuzz_x.cpp"
    printf 'OBJDIR = obj/x64/Release/socketley_sdk_asan\n$(OBJDIR)/a.o: ../socketley/a.cpp\n$(OBJDIR)/b.o: ../socketley/b.cpp\n' \
        >"$R/make/socketley_sdk_asan.make"
    printf 'OBJDIR = obj/x64/Release/fuzz_x\n$(OBJDIR)/fuzz_x.o: ../test/fuzz/fuzz_x.cpp\n' >"$R/make/fuzz_x.make"
    core=$R/make/obj/x64/Release/socketley_sdk_asan
    g++ -c "$R/socketley/a.cpp" -o "$core/a.o" && g++ -c "$R/socketley/b.cpp" -o "$core/b.o" &&
        g++ -c "$R/test/fuzz/fuzz_x.cpp" -o "$R/make/obj/x64/Release/fuzz_x/fuzz_x.o"
    agree() { SOCKETLEY_CONFIG= python3 "$ROOT/test/fuzz/check_libfuzzer_sources.py" "$R" >/dev/null 2>&1 && echo agree || echo differ; }
    one() { TOTAL=$((TOTAL+1)); if [ "$2" = "$3" ]; then PASS=$((PASS+1)); echo "  PASS: $1"
            else FAIL=$((FAIL+1)); echo "  FAIL [$1]: got $2, want $3"; fi; }
    one "a target stubbing what its core source calls agrees" "$(agree)" agree
    rm -f "$R/make/obj/x64/Release/fuzz_x/fuzz_x.o"
    one "one whose own object is not built yet is not called short of a source" "$(agree)" agree
    printf 'int a();\nint main() { return a(); }\n' >"$R/test/fuzz/fuzz_x.cpp"
    g++ -c "$R/test/fuzz/fuzz_x.cpp" -o "$R/make/obj/x64/Release/fuzz_x/fuzz_x.o"
    one "one that leaves b() to b.cpp, which it does not name, is" "$(agree)" differ
fi

echo "  Results: $PASS/$TOTAL passed ($FAIL failed)"
[ "$FAIL" -eq 0 ]
