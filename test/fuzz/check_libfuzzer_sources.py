#!/usr/bin/env python3
"""Whether build_libfuzzer.sh builds what premake5.lua builds, so the two cannot drift apart again.

premake builds every fuzz target with GCC and the replay driver; build_libfuzzer.sh builds the same targets with clang
and libFuzzer from source lists of its own. They had drifted: fuzz_dns_resolver lacked four sources it had come to
need, and three targets premake builds had no libFuzzer build at all, which no run noticed, since a target that does
not build is one nobody fuzzes. For each premake project fuzz_*, this says:

  - it is in build_libfuzzer.sh's ALL_TARGETS, and nothing else is;
  - its .cpp sources there are premake's, less the replay driver (fuzz_replay_main.cpp), which libFuzzer replaces;
  - and, where premake links the core (fuzz_target_settings()), the rest of them are core sources that exist;
  - and that list is complete: nothing its sources call is left to a core source it does not name.

The last is read from the GCC objects a build leaves in make/obj: a symbol the target's objects leave undefined that
one core object defines is that object's source, missing from the libFuzzer build. Existence alone had let
fuzz_idp_upstream go without scrypt.cpp and fuzz_sqldb_copy_ops without db_range.cpp, db_geo.cpp and pg_format.cpp,
so neither linked under clang. With no objects yet (nothing built), that part says so and is skipped, and a target
whose own objects are missing (a build cut short) is skipped alone.

usage: check_libfuzzer_sources.py [<root>]; exit 0 when they agree, 1 with each difference on a line of its own.
"""
import os
import re
import subprocess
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
whole_sdk = set()
# A word on a build line that is no quoted path, flag or expansion is a file clang looks for and does not find, as a
# stray "fuzz_mail" among fuzz_mail's sources was.
stray = []
lines = script.replace("\\\n", " ").splitlines()
for line in lines:
    m = re.match(r"\s*want (\S+)\s+&&\s+build (\S+)(.*)", line)
    if not m:
        continue
    built[m.group(1)] = {s.replace("$ROOT/", "") for s in re.findall(r'"(\$ROOT/[^"]+\.cpp)"', m.group(3))}
    # One that links the SDK's objects whole ("${sdk_objs[@]}", or their archive "$sdk_lib") is complete by construction.
    if "sdk_objs" in m.group(3) or "sdk_lib" in m.group(3):
        whole_sdk.add(m.group(1))
    for word in re.sub(r'"[^"]*"', " ", m.group(3)).split():
        if not word.startswith(("-", "$")):
            stray.append("%s: its build line has the word %s, which is no source, flag or library" % (m.group(1), word))

faults = stray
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

# Completeness, from the objects of the core the fuzz targets link (socketley_sdk_asan; socketley_sdk under Sanitize)
# and of each fuzz project's own files: the make file names each object's source.
def objects_of(project, config):
    make = root / "make" / (project + ".make")
    if not make.is_file():
        return {}
    text = make.read_text()
    m = re.search(r"^OBJDIR = (obj/x64/%s/\S+)$" % re.escape(config), text, flags=re.M)
    if not m:
        return {}
    objdir = root / "make" / m.group(1)
    out = {}
    for obj, src in re.findall(r"^\$\(OBJDIR\)/(\S+\.o): \.\./(\S+\.cpp)$", text, flags=re.M):
        if (objdir / obj).is_file():
            out[src] = objdir / obj
    return out


def symbols(paths):
    """Each object's symbols: (defined strongly, defined at all, undefined), by `nm`, which reads GCC's LTO objects too."""
    out = {}
    paths = sorted(set(paths))
    for i in range(0, len(paths), 400):
        run = subprocess.run(["nm", "-A", "--no-sort"] + [str(p) for p in paths[i:i + 400]],
                             capture_output=True, text=True)
        for line in run.stdout.splitlines():
            file, _, rest = line.partition(":")
            parts = rest.split()
            if len(parts) < 2:
                continue
            kind, name = parts[-2], parts[-1]
            strong, defined, undefined = out.setdefault(file, (set(), set(), set()))
            if kind == "U":
                undefined.add(name)
            elif kind not in ("w", "v"):
                defined.add(name)
                if kind not in ("W", "V"):
                    strong.add(name)
    return out


config = "Sanitize" if os.environ.get("SOCKETLEY_CONFIG") == "Sanitize" else "Release"
core = objects_of("socketley_sdk" if config == "Sanitize" else "socketley_sdk_asan", config)
if not core:
    print("completeness: no %s objects of the core in make/obj (nothing built yet), so not checked" % config)
else:
    own = {name: objects_of(name, config) for name in built}
    syms = symbols(list(core.values()) + [o for objs in own.values() for o in objs.values()])
    source_of = {str(o): s for s, o in core.items()}
    provider = {}
    for o in core.values():
        for name in syms.get(str(o), (set(),))[0]:
            provider.setdefault(name, set()).add(source_of[str(o)])
    for name in sorted(set(built) - whole_sdk):
        objs = [o for o in (own[name].get(s) or core.get(s) for s in built[name]) if o is not None]
        # A target whose own objects are not built yet is not judged: the stubs its fuzz source defines (as
        # fuzz_mail_sessions.cpp defines dav_serve and webmail_page) would read as sources it leaves out.
        if len(objs) < len(built[name]):
            continue
        defined, undefined = set(), set()
        for o in objs:
            _, d, u = syms.get(str(o), (set(), set(), set()))
            defined |= d
            undefined |= u
        missing = {}
        for sym in undefined - defined:
            if len(provider.get(sym, ())) == 1:
                missing.setdefault(next(iter(provider[sym])), sym)
        for src in sorted(missing):
            faults.append("%s: its sources need %s from %s, which the libFuzzer build leaves out"
                          % (name, missing[src], src))

for f in faults:
    print(f)
print("%d fuzz targets, %s" % (len(projects), "the two builds agree" if not faults else "%d differences" % len(faults)))
sys.exit(1 if faults else 0)
