#!/usr/bin/env python3
"""Whether build_libfuzzer.sh builds what premake5.lua builds, so the two cannot drift apart again.

premake builds every fuzz target with GCC and the replay driver; build_libfuzzer.sh builds the same targets with clang
and libFuzzer from source lists of its own. They had drifted: fuzz_dns_resolver lacked four sources it had come to
need, and three targets premake builds had no libFuzzer build at all, which no run noticed, since a target that does
not build is one nobody fuzzes. For each premake project fuzz_*, this says:

  - it is in build_libfuzzer.sh's ALL_TARGETS, and nothing else is;
  - its .cpp sources there are premake's, less the replay driver (fuzz_replay_main.cpp), which libFuzzer replaces;
  - and, where premake links the core (fuzz_target_settings()), the rest of them are core sources that exist.

usage: check_libfuzzer_sources.py [<root>]; exit 0 when they agree, 1 with each difference on a line of its own.
"""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[2])
premake = (root / "premake5.lua").read_text()
script = (root / "test/fuzz/build_libfuzzer.sh").read_text()

# premake: each fuzz project's block, up to the next project, and the .cpp names in its files { } lists.
projects = {}
blocks = re.split(r'^project "', premake, flags=re.M)
for block in blocks[1:]:
    name = block.split('"', 1)[0]
    if not name.startswith("fuzz_"):
        continue
    sources = set()
    # A target linking the core takes its socketley/ sources from the library, which the libFuzzer build compiles in.
    core = "fuzz_target_settings()" in block
    for files in re.findall(r"files\s*\{(.*?)\}", block, flags=re.S):
        for s in re.findall(r'"([^"]+\.cpp)"', files):
            # premake's "dir/**.cpp" is every .cpp under dir, so it is compared as the files it names.
            found = [str(f.relative_to(root)) for f in sorted(root.glob(s.replace("**.cpp", "**/*.cpp")))] if "*" in s else [s]
            sources.update(f for f in found if not f.endswith("fuzz_replay_main.cpp"))
    projects[name] = (sources, core)

# build_libfuzzer.sh: ALL_TARGETS, and each "want X && build X ..." line with its continuations; arrays it expands
# ("${QUIC[@]}") are flags and libraries, not sources.
targets = set(re.search(r'^ALL_TARGETS="([^"]*)"', script, flags=re.M).group(1).split())
built = {}
lines = script.replace("\\\n", " ").splitlines()
for line in lines:
    m = re.match(r"\s*want (\S+)\s+&&\s+build (\S+)(.*)", line)
    if not m:
        continue
    built[m.group(1)] = {s.replace("$ROOT/", "") for s in re.findall(r'"(\$ROOT/[^"]+\.cpp)"', m.group(3))}

faults = []
for name in sorted(set(projects) - targets):
    faults.append("%s: premake builds it, build_libfuzzer.sh's ALL_TARGETS does not name it" % name)
for name in sorted(targets - set(projects)):
    faults.append("%s: in ALL_TARGETS, and premake has no such project" % name)
for name in sorted(set(projects) & targets):
    if name not in built:
        faults.append("%s: in ALL_TARGETS with no build line" % name)
        continue
    sources, core = projects[name]
    for s in sorted(sources - built[name]):
        faults.append("%s: premake builds %s, the libFuzzer build does not" % (name, s))
    for s in sorted(built[name] - sources):
        if core and s.startswith("socketley/"):
            if not (root / s).is_file():
                faults.append("%s: the libFuzzer build has %s, which does not exist" % (name, s))
            continue
        faults.append("%s: the libFuzzer build has %s, premake does not" % (name, s))
for f in faults:
    print(f)
print("%d fuzz targets, %s" % (len(projects), "the two builds agree" if not faults else "%d differences" % len(faults)))
sys.exit(1 if faults else 0)
