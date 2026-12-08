-- The machine's own architecture, or --arch=x64|arm64 when the makefiles are for another one.
newoption { trigger = "arch", value = "x64|arm64", description = "The architecture to build for, this machine's by default",
            allowed = { { "x64", "x86-64" }, { "arm64", "64-bit ARM" } } }
newoption { trigger = "sdk-runtimes", value = "mcp,web,...", description = "The runtime types libsocketley.so keeps; all by default (make clean after changing it)" }

-- What the SDK leaves out: a type the factory cannot make is dead code the linker drops.
local function sdk_without()
    local all = { "cache", "server", "client", "proxy", "storage", "dns", "sync", "idp", "db", "mqtt", "mail", "tunnel", "metrics", "mcp", "web", "stream", "search", "mesh", "sql" }
    local out = {}
    if not _OPTIONS["sdk-runtimes"] then return out end
    local keep = {}
    for t in _OPTIONS["sdk-runtimes"]:gmatch("[^,]+") do
        if not table.contains(all, t) then error("--sdk-runtimes: no runtime type " .. t) end
        keep[t] = true
    end
    for _, t in ipairs(all) do
        if not keep[t] then table.insert(out, "SOCKETLEY_WITHOUT_" .. t:upper()) end
    end
    return out
end

target_arch = _OPTIONS["arch"] or ((os.outputof("uname -m") or ""):match("aarch64") and "arm64" or "x64")

workspace "Socketley"
    system "linux"
    -- Sanitize = ASan + UBSan.  TSan = ThreadSanitizer, separate because the two
    -- runtimes cannot be loaded into the same process.
    --
    -- ON TSAN BEING QUIET.  The event loop is single-threaded today: one io_uring
    -- per daemon, every handler running on the same thread, so TSan is expected
    -- to report nothing at all and a clean tsan_x64 run proves very little right
    -- now.  It is here because the project is heading for one process per runtime
    -- and threads after that, and the moment the first shared structure crosses a
    -- thread boundary is exactly the moment nobody wants to also be discovering
    -- that the build does not have a TSan configuration, that the SDK archives do
    -- not build under it, and that the integration suite has never been run with
    -- it.  Standing the configuration up while it is trivially green is cheap;
    -- standing it up on the day it is needed is not.
    --
    -- Expect: tsan_x64 builds, tests pass, TSan says nothing.  If TSan ever does
    -- say something before the threading work lands, it is a genuine finding —
    -- most likely a signal handler or a std::atomic used across the daemon's
    -- fork boundary — and not a false positive to be suppressed.
    configurations { "Debug", "Dev", "Release", "Sanitize", "TSan", "Coverage" }
    -- One platform, the one being built for, so a config is release_x64 on x86-64 and release_arm64 on ARM.
    platforms { target_arch }
    filter "platforms:arm64"
        architecture "ARM64"
    filter {}
    location "make"

    -- sol2 takes thirdparty's LuaJIT through <lua.h>; let it look for a <lua.hpp> and on a system with another
    -- Lua's headers (Arch's 5.5 in /usr/include) it finds that one's, which includes that Lua's lua.h.
    defines { "SOL_NO_LUA_HPP=1" }

    -- Every project, since the SDK and the tests use event_loop.h too and a system without liburing has none.
    externalincludedirs { "thirdparty/liburing" }
    libdirs { "thirdparty/liburing" }

    -- HTTP/3: OpenSSL 3.5, ngtcp2 and nghttp3 as scripts/build-thirdparty.sh http3
    -- leaves them in thirdparty/, put before the system's so every project
    -- compiles and links against the one OpenSSL, statically.  Without them the
    -- tree builds as before against the system's OpenSSL, and a storage runtime
    -- speaks HTTP/1.1 and HTTP/2 only.
    http3 = os.isfile("thirdparty/openssl/lib/libssl.a") and os.isfile("thirdparty/ngtcp2/lib/libngtcp2.a")
        and os.isfile("thirdparty/ngtcp2/lib/libngtcp2_crypto_ossl.a") and os.isfile("thirdparty/nghttp3/lib/libnghttp3.a")
    -- The TLS libraries a project links, the QUIC ones first when HTTP/3 is built in, since a static archive is
    -- searched once, in order.
    function tls_libs()
        if http3 then
            return { "ngtcp2_crypto_ossl", "ngtcp2", "nghttp3", "ssl", "crypto" }
        end
        return { "ssl", "crypto" }
    end
    -- Archives built from other pins than scripts/build-thirdparty.sh names are another library: one from before
    -- enable-ktls builds a binary that never hands a key to the kernel, and says so nowhere.
    if http3 then
        local script = io.readfile("scripts/build-thirdparty.sh") or ""
        local want = {}
        for _, pin in ipairs({ "OPENSSL_TAG", "OPENSSL_OPTIONS_TAG", "NGHTTP3_TAG", "NGTCP2_TAG" }) do
            -- A pin of several words is quoted, as OPENSSL_OPTIONS_TAG is.
            table.insert(want, script:match("\n" .. pin .. '="([^"\n]*)"') or script:match("\n" .. pin .. "=(%S+)") or "?")
        end
        want = table.concat(want, " ")
        local built = (io.readfile("thirdparty/ngtcp2/.built") or ""):gsub("%s+$", "")
        if built ~= want then
            io.stderr:write("premake5: thirdparty/ was built from '" .. built .. "', scripts/build-thirdparty.sh pins '"
                .. want .. "': run scripts/build-thirdparty.sh http3\n")
        end
    end
    if http3 then
        includedirs { "thirdparty/openssl/include", "thirdparty/ngtcp2/include", "thirdparty/nghttp3/include" }
        libdirs { "thirdparty/openssl/lib", "thirdparty/ngtcp2/lib", "thirdparty/nghttp3/lib" }
        defines { "SOCKETLEY_HTTP3=1" }
    end

    -- Snowball's stemmers, as scripts/build-thirdparty.sh stemmer leaves them; without them the search library stems
    -- with its own light stemmers only.
    stemmer = os.isfile("thirdparty/libstemmer/lib/libstemmer.a")
    if stemmer then
        externalincludedirs { "thirdparty/libstemmer/include" }
        libdirs { "thirdparty/libstemmer/lib" }
        links { "stemmer" }
        defines { "SOCKETLEY_STEMMER=1" }
    end

    -- ICU's collation, as scripts/build-thirdparty.sh icu leaves it; without it the sql runtime has the C collation
    -- alone, and an ICU name or provider is refused.
    icu = os.isfile("thirdparty/icu/lib/libicui18n.a") and os.isfile("thirdparty/icu/lib/libicuuc.a")
        and os.isfile("thirdparty/icu/lib/libicudata.a")
    if icu then
        externalincludedirs { "thirdparty/icu/include" }
        libdirs { "thirdparty/icu/lib" }
        links { "icui18n", "icuuc", "icudata" }
        defines { "SOCKETLEY_ICU=1" }
    end

    -- ccache when it is present.  The workflow this pays for is toggling
    -- CPPFLAGS (trace, invariants): make does not notice that change, so the
    -- objects have to be deleted and everything recompiled although no source
    -- moved.  Without a cache that is eight minutes, with one it is under a
    -- minute.  Absent ccache the variables stay empty and nothing changes.
    if os.findlib and os.outputof then
        local cc = os.outputof("command -v ccache 2>/dev/null")
        if cc and cc ~= "" then
            premake.tools.gcc.tools.cc  = "ccache gcc"
            premake.tools.gcc.tools.cxx = "ccache g++"
        end
    end

    -- GCC 12 (Ubuntu 22.04's g++-12, which builds the package on the oldest glibc served) warns where it cannot follow
    -- a std::string's length through `"literal" + std::string&&` and pair moves: -Wrestrict, -Wstringop-overflow and
    -- -Warray-bounds on memcpy in char_traits.h with bounds past PTRDIFF_MAX (GCC bugs 105329, 105651, fixed in 13).
    -- Measured 2026-11-23: 52 such warnings at 50 places of every runtime and none of them real. Those three are turned
    -- off for GCC 12 alone, asked of the compiler the build uses; every later GCC keeps them.
    if os.outputof then
        local cxx = os.getenv("CXX") or "g++"
        local major = os.outputof(cxx .. " -dumpversion 2>/dev/null")
        if major and major:match("^12") then
            local quiet = { "-Wno-restrict", "-Wno-stringop-overflow", "-Wno-array-bounds" }
            buildoptions(quiet)
            linkoptions(quiet)
        end
    end

    -- Which linker Dev can actually use, asked rather than assumed.
    --
    -- This was `-fuse-ld=lld-18`, and it meant Dev did not link at all under the
    -- default toolchain: gcc rejects the versioned spelling outright
    -- ("unrecognized command-line option '-fuse-ld=lld-18'").  The unversioned
    -- spelling does not rescue it either -- gcc accepts the option and then
    -- fails with "collect2: cannot find 'ld'", because lld installs as
    -- ld.lld-18 and there is no unsuffixed ld.lld for gcc to find.  clang knows
    -- where its own lld lives and needs neither.
    --
    -- So the flag is added only when an unsuffixed ld.lld is on PATH, which is
    -- the one case every driver can resolve.  Without it Dev links with the
    -- default linker and is still the fast configuration: the speed comes from
    -- having no LTO, and lld only ever shortened what was left.
    local dev_linker = ""
    if os.outputof then
        local lld = os.outputof("command -v ld.lld 2>/dev/null")
        if lld and lld ~= "" then
            dev_linker = "-fuse-ld=lld"
        end
    end

    -- Workspace-wide Release hardening (applies to ALL projects)
    -- Dev: for iteration, tests and fuzzing.  No LTO, because LTO runs at every
    -- link no matter how much came out of the cache, and it is half the eight
    -- minutes.  NOT a replacement for Release: both crashes found on 2026-07-30
    -- reproduced only in the Release build and neither appeared in Debug, so a
    -- change is verified against Release or it is not verified.
    filter "configurations:Dev"
        optimize "On"
        symbols "On"
        buildoptions { "-fstack-protector-strong", "-march=native" }
        linkoptions { dev_linker, "-Wl,--as-needed" }
    filter {}

    -- ─── Release is the configuration that gets PACKAGED ────────────────────
    --
    -- packaging/build-deb.sh refuses to run without `make config=release_x64`,
    -- so whatever is set here ends up in socketley_*_amd64.deb — and a .deb
    -- tagged amd64 promises to run on any x86-64.
    --
    -- It was built with -march=native, which lets the compiler use every
    -- instruction the BUILD machine happens to have.  A package built on a
    -- recent host then dies with SIGILL on an older one, not at the feature
    -- that needed the instruction but wherever the code path is first reached.
    --
    -- x86-64-v2 is the floor: SSE4.2 and POPCNT, which is every x86-64 CPU
    -- since about 2009.  v3 (AVX2, ~2013) is a defensible choice too and is
    -- measurably faster for the masking in ws_protocol.h — but it is a decision
    -- about which machines the package supports, not a compiler detail, so it
    -- is written here as one line to change rather than inferred from whoever
    -- ran the build.
    --
    -- -mtune stays native: it only reorders for the local CPU and emits nothing
    -- an older one cannot execute.  For a package it is a no-op worth keeping
    -- because Dev and Release then schedule alike.
    filter "configurations:Release"
        optimize "Full"
        buildoptions {
            "-flto=auto",
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=2",
            "-fvisibility=hidden",
            "-mtune=native"
        }
        -- ─── HOW TO CHECK THIS, IF IT IS EVER CHANGED AGAIN ─────────────────
        --
        -- Two things made the first attempt at this report the wrong answer,
        -- and both are worth knowing before touching the line above.
        --
        -- `make` does not rebuild on a flag change.  Editing this file and
        -- running make recompiles nothing, because no source moved — so the
        -- binary still carries whatever the previous flags produced and
        -- measuring it measures the old build.  `make config=release_x64 clean`
        -- first, or the number is meaningless.  That is what made -march look
        -- as though it were being ignored.
        --
        -- And the object files cannot answer the question.  With -flto they
        -- hold GIMPLE, not machine code, so `objdump -d` over them reports no
        -- AVX2 whatever the flags say — including when there is AVX2 in the
        -- final binary.  The linked binary is the only thing worth
        -- disassembling in an LTO build:
        --
        --     objdump -d bin/Release/socketley | grep -cw vinserti128
        --
        -- Measured after a clean rebuild: 26 before this change, 0 after, with
        -- -march on the compile line alone.  gcc carries each translation
        -- unit's options into the LTO backend, so repeating it here buys
        -- nothing and is left out.
        linkoptions {
            "-flto=auto",
            "-Wl,-z,relro,-z,now",
            "-Wl,--as-needed",
            -- The C++ runtime linked in, because every CLI call and every worker otherwise loads and relocates it at exec.
            "-static-libstdc++",
            "-static-libgcc",
            -- GCC 15's LTO dies in record_argument_state inlining an IPA-SRA clone of std::map's recursive _M_erase.
            "$(shell $(CXX) -v 2>&1 | grep -Eq '^gcc version (1[5-9]|[2-9][0-9])[.]' && echo -fno-ipa-sra)"
        }
    filter {}
    -- The floor per architecture: x86-64-v2 as above, and armv8-a, which is every 64-bit ARM CPU.
    filter { "configurations:Release", "platforms:x64" }
        buildoptions { "-march=x86-64-v2" }
    filter { "configurations:Release", "platforms:arm64" }
        buildoptions { "-march=armv8-a" }
    filter {}

    -- Workspace-wide Sanitize settings (applies to ALL projects), matching the
    -- TSan block below.
    --
    -- -fno-sanitize-recover=all is the important part: without it UBSan prints a
    -- diagnostic and carries on, so an integration run under UBSan finishes with
    -- exit status 0 and a defect buried in the log.  A CI job that goes green on
    -- a run that found something is worse than no job.
    --
    -- -fsanitize=address,undefined is here rather than only in the per-project
    -- filters because a project that forgets it does not build at all: every
    -- object in libsocketley_sdk.a carries calls to __asan_* and __ubsan_*, so an
    -- executable linked without the runtime fails with several hundred undefined
    -- references and takes the whole job down with it.  bench_conn_transfer was
    -- added without a Sanitize filter and did exactly that, which is what the
    -- nightly's "Build (Sanitize)" step was failing on.  TSan has never been able
    -- to break this way because it was always stated once, here; Sanitize was
    -- stated sixteen times, and the seventeenth project was the one that mattered.
    -- The per-project filters keep their copies — repeating a flag costs nothing,
    -- and they still carry the symbols/optimize settings that differ per project.
    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "-fno-sanitize-recover=all" }
        linkoptions { "-fsanitize=address,undefined" }
    -- Not a PIE: its 30 million relocations of the sanitizers' metadata made 0.8 GB of .data private to every process.
    filter { "configurations:Sanitize", "kind:ConsoleApp" }
        linkoptions { "-no-pie" }
    filter {}

    -- Workspace-wide coverage settings (applies to ALL projects).
    --
    -- Stated once here for the reason the Sanitize comment above gives: a
    -- per-project copy is a list that goes stale silently, and the project it
    -- forgets is the one whose coverage you wanted.
    --
    -- NDEBUG, not DEBUG.  Coverage is only worth reading against the semantics
    -- that ship, and sol2's safety checks follow NDEBUG — a DEBUG-flavoured
    -- report would measure branches Release never executes.
    --
    -- `optimize "Off"` because line attribution is what is being asked for; an
    -- optimised build merges and reorders lines and answers a different
    -- question.  `-fprofile-update=atomic` because the daemon forks workers and
    -- non-atomic counters race across them, which silently undercounts.
    --
    -- gcov writes .gcda at process exit, so a process killed with SIGKILL
    -- contributes nothing, and the suite does sweep daemons that way as a
    -- fallback.  That was expected to gut the runtime numbers and does not:
    -- measured over a full run, all of daemon.cpp, proxy_instance.cpp,
    -- server_instance.cpp, lua_context.cpp, event_loop.cpp and
    -- runtime_manager.cpp record data, because the tests shut their daemons
    -- down cleanly and the sweep only ever catches stragglers.  Stated because
    -- the fear is the obvious one and it is worth knowing it was checked.
    --
    -- Run it as `SOCKETLEY_CONFIG=Coverage bash test/run_all.sh`.  Running a
    -- single test file directly will NOT use this build: the files default to
    -- bin/Release/socketley and only run_all.sh exports BIN.
    filter "configurations:Coverage"
        defines { "NDEBUG" }
        symbols "On"
        optimize "Off"
        buildoptions { "--coverage", "-fprofile-update=atomic" }
        linkoptions { "--coverage" }
    filter {}

    -- Workspace-wide TSan settings (applies to ALL projects).
    filter "configurations:TSan"
        defines { "DEBUG" }
        symbols "On"
        optimize "Off"
        buildoptions { "-fsanitize=thread", "-fno-omit-frame-pointer", "-fno-sanitize-recover=all" }
        linkoptions { "-fsanitize=thread" }
    filter {}

    -- Warnings are part of the build contract: the tree must stay clean under
    -- -Wall -Wextra.  Vendored headers go through externalincludedirs below so
    -- they are included with -isystem and cannot drown out our own diagnostics.
    warnings "Extra"

project "socketley"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    cdialect "C17"
    characterset "MBCS"
    buildoptions { "-pipe" }
    multiprocessorcompile "On"

    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    externalincludedirs {
        "thirdparty/liburing",
        "thirdparty/sol2",
        "thirdparty/luajit"
    }
    includedirs {
        "socketley",
        -- The SDK's public headers, because worker_api.cpp implements one.
        "sdk/include/linux"
    }

    -- The liburing floor, checked before anything in this project compiles.
    --
    -- liburing_version.h is also included by event_loop.h and
    -- runtime_instance.h, which is what makes the check correct; force-including
    -- it here is what makes it *legible*.  Without this the first file `make`
    -- happens to reach is whatever -j ordering picked, and on a system with
    -- liburing 2.5 the build prints several unrelated-looking errors from deep
    -- inside event_loop.cpp before anyone sees the one line that names the
    -- cause.  With it, the very first translation unit compiled fails with the
    -- required and found versions and the command that fixes it.
    --
    -- It costs two #defines per TU: the header includes
    -- <liburing/io_uring_version.h>, not <liburing.h>.
    forceincludes { "socketley/shared/loop/liburing_version.h" }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    -- liburing from its archive only, so no binary loads a liburing.so other than the version it was compiled against.
    links { "luajit", "uring:static" } links(tls_libs())

    files {
        "socketley/**.h",
        "socketley/**.cpp"
    }
    -- The bash builtin is a library of its own, loaded by bash.
    removefiles { "socketley/bash/**", "socketley/sdk/**" }

    filter "system:linux"
        systemversion "latest"
        defines { "SOCKETLEY_LINUX" }
    filter {}

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
        staticruntime "Off"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG", "RELEASE" }
        optimize "Full"
        staticruntime "Off"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        staticruntime "Off"
        optimize "Off"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── socketley-bash.so: `socketley send` as a bash builtin ───
-- Loaded into bash by `enable -f`, so it carries only the daemon request and the socket's path, and no sanitizer or
-- coverage runtime, which a bash process does not have: those configurations build it plain.
project "socketley_bash"
    kind "SharedLib"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    targetname "socketley-bash"
    targetprefix ""
    location("%{wks.location}")
    pic "On"
    includedirs { "socketley" }
    files {
        "socketley/bash/socketley_builtin.cpp",
        "socketley/shared/ipc/daemon_request.cpp",
        "socketley/shared/ipc/daemon_client.cpp",
        "socketley/shared/persist/paths.cpp"
    }
    -- Two symbols out and the statically linked C++ runtime kept inside, so `enable -f` binds what bash asks for and
    -- looks nothing else up by name: exported, the runtime cost each shell ~1,000 lookups at load.
    buildoptions { "-ffunction-sections", "-fdata-sections" }
    linkoptions { "-Wl,--version-script=../socketley/bash/socketley_bash.map", "-Wl,--gc-sections" }
    filter "system:linux"
        defines { "SOCKETLEY_LINUX" }
    filter "configurations:Release"
        defines { "NDEBUG", "RELEASE" }
        optimize "Full"
    filter "configurations:Sanitize or configurations:TSan or configurations:Coverage"
        removebuildoptions { "-fsanitize=address,undefined", "-fsanitize=thread", "-fno-sanitize-recover=all",
                             "--coverage", "-fprofile-update=atomic" }
        removelinkoptions { "-fsanitize=address,undefined", "-fsanitize=thread", "--coverage" }
    filter {}

-- ─── SDK: libsocketley.so, the C interface alone ──
-- Everything but skl_* is hidden, so a host with an OpenSSL of its own, as Node has, keeps it and this library keeps its.
project "socketley_shared"
    kind "SharedLib"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    targetname "socketley"
    location("%{wks.location}")
    pic "On"
    dependson { "socketley_sdk" }
    externalincludedirs { "thirdparty/sol2", "thirdparty/luajit" }
    includedirs { ".", "socketley", "sdk/include/linux" }
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    files { "socketley/sdk/capi.cpp" }
    links { "socketley_sdk", "luajit_pic", "uring:static" } links(tls_libs())
    linkoptions { "-Wl,--version-script=../sdk/socketley.map", "-Wl,-Bsymbolic", "-Wl,--gc-sections" }
    filter "system:linux"
        defines { "SOCKETLEY_LINUX" }
    filter "configurations:Release"
        defines { "NDEBUG", "RELEASE" }
        optimize "Full"
        buildoptions { "-fno-lto" }
    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── SDK: socketley_sdk static library ───

project "socketley_sdk"
    pic "On"
    kind "StaticLib"
    defines(sdk_without())
    buildoptions { "-ffunction-sections", "-fdata-sections" }
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    externalincludedirs {
        "thirdparty/sol2",
        "thirdparty/luajit"
    }
    includedirs {
        ".",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }

    files {
        "socketley/shared/**.h",
        "socketley/shared/**.cpp",
        "socketley/runtime/**.h",
        "socketley/runtime/**.cpp",
        -- The daemon too, because an SDK binary may serve the control socket
        -- itself via <socketley/daemon.h>.
        "socketley/daemon/**.h",
        "socketley/daemon/**.cpp",
        "socketley/sdk/**.cpp"
    }

    filter "system:linux"
        systemversion "latest"
        defines { "SOCKETLEY_LINUX" }
    filter {}

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
        staticruntime "Off"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG", "RELEASE" }
        optimize "Full"
        staticruntime "Off"
        -- An archive of GIMPLE links only with this gcc and compiles the whole library again at every link.
        buildoptions { "-fno-lto" }
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        staticruntime "Off"
        optimize "Off"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── SDK: socketley_sdk_nolua static library (SOCKETLEY_NO_LUA) ───

project "socketley_sdk_nolua"
    kind "StaticLib"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    externalincludedirs {
        "thirdparty/sol2",
        "thirdparty/luajit"
    }
    includedirs {
        ".",
        "socketley",
        "sdk/include/linux"
    }

    defines { "SOCKETLEY_NO_LUA" }

    files {
        "socketley/shared/**.h", "socketley/shared/**.cpp",
        "socketley/runtime/**.h", "socketley/runtime/**.cpp",
        "socketley/daemon/**.h", "socketley/daemon/**.cpp",
        "socketley/sdk/**.cpp"
    }

    filter "system:linux"
        systemversion "latest"
        defines { "SOCKETLEY_LINUX" }
    filter {}

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
        staticruntime "Off"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG", "RELEASE" }
        optimize "Full"
        staticruntime "Off"
        -- An archive of GIMPLE links only with this gcc and compiles the whole library again at every link.
        buildoptions { "-fno-lto" }
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        staticruntime "Off"
        optimize "Off"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: command hashing ───

project "test_command_hashing"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_command_hashing.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: fd placement ───

project "test_fd_placement"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_fd_placement.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: cache store ───

project "test_cache_store"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley"
    }

    files {
        "test/unit/test_cache_store.cpp",
        "socketley/runtime/cache/cache_store.cpp",
        "socketley/runtime/cache/cache_store.h"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the key-to-slot-to-shard map ───

project "test_cache_slots"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    -- Header-only on purpose: cache_shard_map.h answers a question with no
    -- state in it, and a test that had to link the cache runtime could not
    -- assert over all 16384 slots at four shard counts without an event loop.
    files {
        "test/unit/test_cache_slots.cpp",
        "socketley/shared/ipc/cache_shard_map.h"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the two shared shard regions ───

project "test_shard_stats"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    -- Header-only, and deliberately so: the whole of shard_stats.h depends on
    -- runtime_definitions.h for one constant, so this test links no runtime and
    -- can fork freely.  A test that had to bring up an event loop could not.
    files {
        "test/unit/test_shard_stats.cpp",
        "socketley/shared/ipc/shard_stats.h",
        "socketley/shared/ipc/shard_clients.h"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: request_call ───
--
-- Header-only: a request's replies from several shards, kept in order, failed under each rule, and read past once
-- the requester is gone.

project "test_request_call"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_request_call.cpp", "socketley/shared/ipc/request_call.h" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the FastCGI client codec ───

project "test_fastcgi"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_fastcgi.cpp", "socketley/shared/http/fastcgi.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

-- ─── Test: RESP3 from RESP2 ───

project "test_resp3"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_resp3.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

-- ─── Test: RESP parser ───

project "test_resp_parser"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_resp_parser.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: runtime name globs ───

project "test_name_glob"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_name_glob.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: lru_index ───
--
-- Header-only: the order, pins and moves of the LRU the caches share, against a list and a map as the model.

project "test_lru_index"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_lru_index.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Tests: the search library ───
--
-- shared/search/ with the little of shared/util it reads, nothing of the daemon.

local function search_unit(name)
    project(name)
        kind "ConsoleApp"
        language "C++"
        cppdialect "C++latest"
        targetdir ("bin/%{cfg.buildcfg}")
        location("%{wks.location}")
        includedirs { "thirdparty/doctest", "socketley" }
        files {
            "test/unit/" .. name .. ".cpp",
            "socketley/shared/search/**.cpp",
            "socketley/shared/util/lz4.cpp",
            "socketley/shared/util/unicode.cpp",
            "socketley/shared/util/crc.cpp",
            "socketley/shared/util/regex.cpp",
        }
        -- The journal is the runtime's, on the ring; these tests and fuzzers have none.
        removefiles { "socketley/shared/search/index_journal.cpp" }
        filter "configurations:Debug"
            defines { "DEBUG" }
            symbols "On"
        filter {}
        filter "configurations:Release"
            defines { "NDEBUG" }
            optimize "Full"
        filter {}
        filter "configurations:Sanitize"
            defines { "DEBUG" }
            symbols "On"
            buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
            linkoptions { "-fsanitize=address,undefined" }
        filter {}
end

search_unit "test_search_text"
search_unit "test_search_engine"
search_unit "test_search_analysis"
search_unit "test_search_structures"
search_unit "test_search_vectors"
-- The function documents/edit runs (runtime/search/search_edit.cpp), which reads the library's JSON alone.
search_unit "test_search_edit"
    files { "socketley/runtime/search/search_edit.cpp" }

-- ─── Test: flag value parsers ───
--
-- Nothing links against the daemon: the four parsers are inline in
-- flag_handlers.h, and S18's --storage parser is two sources of its own.

project "test_flag_parsers"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_flag_parsers.cpp",
            -- S18's --storage parser and credentials file, with what it calls: a URL's parse.
            "socketley/shared/storage/storage_target.cpp",
            "socketley/shared/persist/secret_file.cpp",
            "socketley/shared/http/http_url.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: managed runtime ───

project "test_request_channel"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_request_channel.cpp",
            "socketley/shared/ipc/request_channel.cpp",
            "socketley/shared/loop/event_loop.cpp", "socketley/shared/net/orderly_close.cpp" }

    links { "uring:static" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: server_conn's answers queued whole ───

project "test_conn_out"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_conn_out.cpp", "socketley/shared/util/spare_buffers.cpp" }

    links { "uring:static" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: a connection's unparsed bytes, taken off the front without moving them ───

project "test_in_buffer"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_in_buffer.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: managed runtime ───

project "test_managed_runtime"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_managed_runtime.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: pg_server, Postgres' server side, against the test engine ───

project "test_sql_pg_server"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sql_pg_server.cpp", "test/unit/pg_test_engine.h" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_keys, keys whose byte order is their values' order ───

project "test_sqldb_keys"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley" }

    files { "test/unit/test_sqldb_keys.cpp", "socketley/runtime/sql/db_keys.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_pages, the page format and its check ───

project "test_sqldb_numeric"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_numeric.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_pages, the page format and its check ───

project "test_sqldb_datetime"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_datetime.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_datetime.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_notify, LISTEN and NOTIFY held to the commit ───

project "test_sqldb_notify"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_notify.cpp",
        "socketley/runtime/sql/db_notify.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_types, text in and out of every type ───

project "test_sqldb_types"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_types.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_funcs, casts, operators, functions and their resolution ───

project "test_sqldb_funcs"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_funcs.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp"
    }
    links { "crypto" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_pages, the page format and its check ───

project "test_sqldb_locks"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_locks.cpp",
        "socketley/runtime/sql/db_locks.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_pages, the page format and its check ───

project "test_sqldb_txn"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley", "test/unit" }

    files {
        "test/unit/test_sqldb_txn.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_pages, the page format and its check ───

project "test_sqldb_isolation"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux",
        "test/unit"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_isolation.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_catalog, descriptors as catalog rows and their view per state ───

project "test_sqldb_catalog"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_catalog.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_exec, statements run end to end over the in-memory store ───

project "test_sqldb_exec"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "test/unit",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_exec.cpp",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── A Postgres server of pg_server and the test engine, for test_sql_pg_clients.sh ───

project "test_sqldb_session"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "test/unit",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_session.cpp",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp",
        "socketley/runtime/sql/db_ddl.cpp",
        "socketley/runtime/sql/db_partition.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_engine.cpp",
        "socketley/runtime/sql/db_txn_prepared.cpp",
        "socketley/runtime/sql/db_session.cpp",
        "socketley/runtime/sql/db_parts.cpp",
        "socketley/runtime/sql/db_ruleutils.cpp",
        "socketley/runtime/sql/db_plpgsql.cpp",
        "socketley/runtime/sql/db_pgcatalog.cpp",
        "socketley/runtime/sql/db_notify.cpp",
        "socketley/runtime/sql/db_changes.cpp",
        "socketley/runtime/sql/db_logical.cpp",
        "socketley/shared/sql/pg_logical.cpp",
        "socketley/shared/sql/change_event.cpp",
        "socketley/shared/sql/pg_types.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── A Postgres server of pg_server and the test engine, for test_sql_pg_clients.sh ───

project "test_sqldb_plan"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_plan.cpp",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}


project "test_sqldb_rewrite"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_rewrite.cpp",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── A Postgres server of pg_server and the test engine, for test_sql_pg_clients.sh ───

project "test_sqldb_stats"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_stats.cpp",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── A Postgres server of pg_server and the test engine, for test_sql_pg_clients.sh ───

project "test_sqldb_ddl"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_ddl.cpp",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── A Postgres server of pg_server and the test engine, for test_sql_pg_clients.sh ───

project "test_sqldb_pages"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley" }

    files { "test/unit/test_sqldb_pages.cpp", "socketley/runtime/sql/db_pages.cpp", "socketley/shared/util/crc.cpp",
            "socketley/shared/util/lz4.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_btree, the copy-on-write trees against a map ───

project "test_sqldb_btree"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley" }

    files {
        "test/unit/test_sqldb_btree.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/crc.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_versions, published roots and the pages older ones hold ───

project "test_sqldb_versions"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "thirdparty/doctest", "socketley" }

    files { "test/unit/test_sqldb_versions.cpp", "socketley/runtime/sql/db_versions.cpp" }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_wal, the commit bundles' log ───

project "test_sqldb_wal"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sqldb_wal.cpp", "socketley/runtime/sql/db_wal.cpp" }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: db_storage, one database on the disk: commits, snapshots, crashes, checkpoints ───

project "test_sqldb_storage"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/unit/test_sqldb_storage.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── A Postgres server of pg_server and the test engine, for test_sql_pg_clients.sh ───

project "test_sql_pg_live"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static", "pthread" } links(tls_libs())

    files { "test/unit/pg_live_server.cpp", "test/unit/pg_test_engine.h" }

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: pg_format, the binary forms of the core types ───

project "test_sql_pg_format"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sql_pg_format.cpp", "test/unit/pg_test_engine.h" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: sql_client against a scripted Postgres on a thread, on a real ring ───

project "test_sql_client"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sql_client.cpp" }
    links { "pthread" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: the Postgres wire codec, every message read and built ───

project "test_sql_pg_wire"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_sql_pg_wire.cpp",
        "socketley/shared/sql/pg_wire.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: --rules of the sql runtime, every selection and action, refusals, profile strict ───

project "test_sql_rules"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_sql_rules.cpp",
        "socketley/runtime/sql/sql_rules.cpp",
        "socketley/shared/sql/sql_lex.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/util/unicode.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: the shard key a statement names, and Postgres' hash partitioning ───

project "test_sql_shard_key"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_sql_shard_key.cpp",
        "socketley/shared/sql/sql_shard_key.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/shared/sql/sql_lex.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: pgoutput, the replication envelope, Postgres values as JSON, the change line ───

project "test_sql_pg_logical"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_sql_pg_logical.cpp",
        "socketley/shared/sql/pg_logical.cpp",
        "socketley/shared/sql/pg_repl.cpp",
        "socketley/shared/sql/pg_types.cpp",
        "socketley/shared/sql/change_event.cpp",
        "socketley/shared/util/base64.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: SCRAM as Postgres speaks it, client and server, -PLUS over a real handshake ───


project "test_sql_scram"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sql_scram.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Unit: the state file's JSON reader, as import and every start use it ───

project "test_state_json"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_state_json.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the runtime map a worker keeps ───

project "test_write_queue"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_write_queue.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the write queue's coalescing decision ───

project "test_hash_pool"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_hash_pool.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the write queue's coalescing decision ───

project "test_md5_mb"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_md5_mb.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the write queue's coalescing decision ───

project "test_worker_map"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_worker_map.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: WebSocket parser ───

project "test_ws_parser"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links(tls_libs())

    files { "test/unit/test_ws_parser.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: SDK control.h (header-only, no libs) ───

project "test_sdk_control"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "sdk/include/linux" }

    files { "test/unit/test_sdk_control.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Benchmark: floor_relay ───
--
-- The same idea as floor_server one hop further out: what four handoffs cost
-- when nothing between them is ours.  See the header of test/benchmark/floor_relay.c.

project "floor_relay"
    kind "ConsoleApp"
    language "C"
    cdialect "C17"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    buildoptions { "-pipe" }

    files { "test/benchmark/floor_relay.c" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Benchmark: floor_sockmap ───
--
-- The same four handoffs with the relay taken out of the loop entirely: a BPF
-- sockmap moves the bytes between the two sockets inside the kernel.  Needs
-- root to run (unprivileged BPF is off on this kernel) and answers one
-- question -- what the relay's own syscalls and copies are worth.  See the
-- header of test/benchmark/floor_sockmap.c.

project "floor_sockmap"
    kind "ConsoleApp"
    language "C"
    cdialect "C17"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    buildoptions { "-pipe" }

    files { "test/benchmark/floor_sockmap.c" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Benchmark: floor_pingpong ───
--
-- One duplex exchange, AF_UNIX against loopback TCP, interleaved -- the number
-- that sizes any change moving a leg between families, and the one that shows
-- CPU and latency coming apart.  See the header of test/benchmark/floor_pingpong.c.

project "floor_pingpong"
    kind "ConsoleApp"
    language "C"
    cdialect "C17"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    buildoptions { "-pipe" }

    files { "test/benchmark/floor_pingpong.c" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Benchmark: floor_server ───
--
-- The irreducible cost of the server benchmarks' traffic: accept, read, write.
-- Built alongside socketley_bench because it is only meaningful when driven by
-- it -- see the header of test/benchmark/floor_server.c.

project "floor_server"
    kind "ConsoleApp"
    language "C"
    cdialect "C17"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    buildoptions { "-pipe" }

    files { "test/benchmark/floor_server.c" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Benchmark: socketley_bench ───

project "socketley_bench"
    kind "ConsoleApp"
    language "C"
    cdialect "C17"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    buildoptions { "-pipe" }

    -- ssl and crypto because the fanout category can drive TLS connections, and
    -- one client for both arms is the whole point: a separate TLS load
    -- generator would compare two clients as well as two runtimes.
    links { "pthread", "m" } links(tls_libs())

    files { "test/benchmark/bench.c" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: SDK engine headers (links libsocketley_sdk.a) ───

project "test_sdk_engine"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "sdk/include/linux",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sdk_engine.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: SDK wrappers, functionally (links libsocketley_sdk.a) ───
-- test_sdk_engine is a compile test by design; this one starts the wrappers'
-- event loops and talks to them over real sockets.

project "test_sdk_runtime"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "sdk/include/linux",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "thirdparty/doctest",
        "socketley"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_sdk_runtime.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: SDK ws_client.h (header-only, no libs) ───

project "test_sdk_ws_client"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "sdk/include/linux" }

    files { "test/unit/test_sdk_ws_client.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Fuzz targets ───
--
-- Each target is one LLVMFuzzerTestOneInput.  These projects link it against
-- test/fuzz/fuzz_replay_main.cpp — a deterministic corpus replayer that needs
-- nothing but the compiler this project already builds with.  The
-- coverage-guided libFuzzer builds of the same sources are produced separately
-- by test/fuzz/build_libfuzzer.sh, which needs clang and is best-effort.
--
-- ASan+UBSan are forced on in every configuration except TSan, rather than left
-- to the Sanitize config.  A fuzz target built without sanitizers explores
-- inputs and reports nothing, which looks exactly like a target that found no
-- bugs.  The TSan exclusion is not optional: ASan and TSan cannot coexist in one
-- process, and these targets have no threads for TSan to look at anyway.
--
-- Recommended: make config=sanitize_x64 fuzz_resp fuzz_ws_frame fuzz_cache_ops fuzz_http_response fuzz_proxy_tunnel fuzz_event_loop fuzz_http_request

local function fuzz_target_settings()
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    filter "configurations:not TSan"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "-fno-sanitize-recover=all" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
        symbols "On"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        optimize "Off"
    filter {}
end

-- ─── Fuzz: the FastCGI client codec, what an application server sends a proxy ───

project "fuzz_fastcgi"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_fastcgi.cpp",
        "socketley/shared/http/fastcgi.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the request head six runtimes share, cookies, site paths, HPACK and DEFLATE ───

project "fuzz_http_codecs"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_http_codecs.cpp",
        "socketley/shared/http/hpack.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/crc.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the decoders no other target reaches: modified UTF-7, IDNA, MIME words, base64, %XX, a ZIP's layout, tar ───

project "fuzz_smb2"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_smb2.cpp",
        "socketley/runtime/storage/smb/smb_codec.cpp",
        "socketley/shared/util/unicode.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_ndr_srvsvc"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_ndr_srvsvc.cpp",
        "socketley/runtime/storage/smb/smb_rpc.cpp",
        "socketley/shared/util/unicode.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_smb_server"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_smb_server.cpp",
        "socketley/runtime/storage/smb/smb_server.cpp",
        "socketley/runtime/storage/smb/smb_compress.cpp",
        "socketley/runtime/storage/smb/smb_ifinfo.cpp",
        "socketley/shared/util/xpress.cpp",
        "socketley/runtime/storage/smb/smb_codec.cpp",
        "socketley/runtime/storage/smb/smb_crypto.cpp",
        "socketley/runtime/storage/smb/smb_info.cpp",
        "socketley/runtime/storage/smb/smb_rpc.cpp",
        "socketley/shared/crypto/ntlm.cpp",
        "socketley/shared/crypto/spnego.cpp",
        "socketley/shared/crypto/smb_kdf.cpp",
        "socketley/shared/storage/fs_names.cpp",
        "socketley/shared/storage/fs_handles.cpp",
        "socketley/shared/crypto/krb5_acceptor.cpp",
        "socketley/shared/crypto/krb5_codec.cpp",
        "socketley/shared/crypto/krb5_crypto.cpp",
        "socketley/shared/util/der.cpp",
        "socketley/shared/util/spare_buffers.cpp",
        "socketley/shared/util/unicode.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_ntlmssp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_ntlmssp.cpp",
        "socketley/shared/crypto/ntlm.cpp",
        "socketley/shared/util/unicode.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_shares_file"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_shares_file.cpp",
        "socketley/runtime/storage/fs_shares.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_fs_names"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_fs_names.cpp",
        "socketley/shared/storage/fs_names.cpp",
        "socketley/shared/util/unicode.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_dav_xml"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dav_xml.cpp",
        "socketley/shared/storage/fs_locks.cpp",
        "socketley/shared/http/dav_xml.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_spnego"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_spnego.cpp",
        "socketley/shared/crypto/spnego.cpp",
        "socketley/shared/util/der.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_oncrpc"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_oncrpc.cpp",
        "socketley/shared/net/oncrpc.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_wsd"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_wsd.cpp",
        "socketley/shared/net/wsd_soap.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_smb_sd"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_smb_sd.cpp",
        "socketley/runtime/storage/smb/smb_info.cpp",
        "socketley/shared/util/unicode.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the storage shards' messages to each other (shard_wire), the network drives' fs_* calls among them ───
project "fuzz_shard_wire"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { ".", "socketley", "test/fuzz" }
    links(tls_libs())

    files {
        "test/fuzz/fuzz_shard_wire.cpp",
        "socketley/runtime/storage/shard_wire.cpp",
        "socketley/runtime/storage/object_format.cpp",
        "socketley/runtime/storage/checksum.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/util/crc.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_krb5"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_krb5.cpp",
        "socketley/shared/crypto/krb5_codec.cpp",
        "socketley/shared/crypto/krb5_crypto.cpp",
        "socketley/shared/crypto/krb5_kdc.cpp",
        "socketley/shared/crypto/krb5_acceptor.cpp",
        "socketley/shared/crypto/krb5_gss.cpp",
        "socketley/shared/util/der.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_nfs4"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_nfs4.cpp",
        "socketley/runtime/storage/nfs/nfs4_server.cpp",
        "socketley/shared/net/file_send.cpp",
        "socketley/shared/net/oncrpc.cpp",
        "socketley/shared/storage/fs_names.cpp",
        "socketley/shared/storage/fs_handles.cpp",
        "socketley/shared/crypto/ntlm.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/crypto/krb5_gss.cpp",
        "socketley/shared/crypto/krb5_crypto.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_decoders"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_decoders.cpp",
        "socketley/shared/util/der.cpp",
        "socketley/runtime/mail/imap_utf7.cpp",
        "socketley/runtime/mail/mail_mime.cpp", "socketley/runtime/mail/mail_html.cpp",
        "socketley/runtime/mail/mail_compose.cpp",
        "socketley/runtime/mail/smtp_session.cpp",
        "socketley/shared/net/idna.cpp",
        "socketley/shared/net/public_suffix.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/persist/tar_archive.cpp",
        "socketley/shared/util/gzip.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/crc.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    links { "pthread" }

    fuzz_target_settings()

-- ─── Fuzz: RESP2 command parsing (header-only, no libs) ───

project "fuzz_resp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_resp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the search library ───────────────────────────────────────────
--
-- The text cutter, the filter language, the query line through a whole search, and a segment file as read from
-- disk: what a client's documents, queries and filters reach, and what a damaged disk hands back.

project "fuzz_search_tokenizer"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_tokenizer.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_filter"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_filter.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_query"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_query.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_documents"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_documents.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/search_es_dsl.cpp",
        "socketley/runtime/search/search_json.cpp",
        "socketley/shared/search/aggs.cpp",
        "socketley/shared/search/query.cpp",
        "socketley/shared/search/bm25.cpp",
        "socketley/shared/search/postings.cpp",
        "socketley/shared/search/regex_terms.cpp",
        "socketley/shared/util/regex.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_index_files"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_index_files.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/search/index_journal_batch.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_es_bulk"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_es_bulk.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/search_es_dsl.cpp",
        "socketley/shared/search/aggs.cpp",
        "socketley/shared/search/query.cpp",
        "socketley/shared/search/bm25.cpp",
        "socketley/shared/search/postings.cpp",
        "socketley/shared/search/regex_terms.cpp",
        "socketley/shared/util/regex.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_template"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_template.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/search_es_dsl.cpp",
        "socketley/shared/search/aggs.cpp",
        "socketley/shared/search/query.cpp",
        "socketley/shared/search/bm25.cpp",
        "socketley/shared/search/postings.cpp",
        "socketley/shared/search/regex_terms.cpp",
        "socketley/shared/util/regex.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_cdc"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_cdc.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/search/search_source_reply.cpp",
        "socketley/runtime/stream/stream_cdc_events.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_rank_diff"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_rank_diff.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_fst"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_fst.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/fst.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_cjk_dict"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_cjk_dict.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_ts_filter"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_ts_filter.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/ts_filter.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_edit"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_edit.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/search_edit.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_es_dsl"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_es_dsl.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/search_es_dsl.cpp",
        "socketley/shared/search/aggs.cpp",
        "socketley/shared/search/query.cpp",
        "socketley/shared/search/bm25.cpp",
        "socketley/shared/search/postings.cpp",
        "socketley/shared/search/regex_terms.cpp",
        "socketley/shared/util/regex.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_raft"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_raft.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/runtime/search/search_cluster_entry.cpp",
        "socketley/shared/cluster/raft_codec.cpp",
        "socketley/shared/cluster/raft.cpp",
        "socketley/shared/cluster/cluster_state.cpp",
    }
    fuzz_target_settings()

project "fuzz_search_segment"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    includedirs { "socketley", "test/fuzz" }
    files {
        "test/fuzz/fuzz_search_segment.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
    }
    fuzz_target_settings()


-- ─── Fuzz: the MQTT codec and broker ───────────────────────────────────────
--
-- What every peer of an mqtt runtime reaches with its first bytes, read with
-- the broker's whole state machine behind it on four connections at once.

project "fuzz_mqtt"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mqtt.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mqtt/mqtt_codec.cpp",
        "socketley/runtime/mqtt/mqtt_topics.cpp",
        "socketley/runtime/mqtt/mqtt_broker.cpp",
        "socketley/runtime/mqtt/mqtt_broker_store.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: what a mail runtime reads from others ─────────────────────────────
--
-- An SMTP client's bytes, a message as IMAP parses it, its DKIM signatures,
-- address lists and aliases, quoted-printable, and a Sieve script run on a message.

project "fuzz_mail"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mail.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mail/smtp_session.cpp",
        "socketley/runtime/mail/mail_compose.cpp",
        "socketley/runtime/mail/mail_dkim.cpp",
        "socketley/runtime/mail/mail_mime.cpp", "socketley/runtime/mail/mail_html.cpp",
        "socketley/runtime/mail/mail_aliases.cpp",
        "socketley/runtime/mail/mail_sieve.cpp", "socketley/shared/util/regex.cpp",
        "socketley/runtime/mail/mail_sieve_store.cpp",
        "socketley/runtime/mail/managesieve_session.cpp",
        "socketley/runtime/mail/imap_order.cpp",
        "socketley/runtime/mail/pop3_session.cpp",
        "socketley/runtime/mail/mail_mbox.cpp",
        "socketley/runtime/mail/mail_arc.cpp",
        "socketley/runtime/mail/mail_srs.cpp",
        "socketley/runtime/mail/mail_tls_policy.cpp",
        "socketley/shared/util/base64.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

-- ─── Fuzz: an HTTP/2 connection's frames, flow control and answers, as the entrance and the storage read them ───

project "fuzz_h2_session"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_h2_session.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/http/hpack.cpp",
        "socketley/shared/http/mux_head.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the QUIC endpoint's reading of strangers' datagrams ───

project "fuzz_quic_endpoint"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_quic_endpoint.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    -- Without QUIC's libraries the target is an empty one (its source says so), so the tree builds either way.
    if http3 then
        links { "ngtcp2_crypto_ossl", "ngtcp2", "ssl", "crypto" }
    end

    fuzz_target_settings()

-- ─── Fuzz: DNS over QUIC's reading of a client's streams ───

project "fuzz_doq"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_doq.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }
    -- Without QUIC's libraries the target is an empty one (its source says so), so the tree builds either way.
    if http3 then
        links { "ngtcp2" }
    end

    fuzz_target_settings()

-- ─── Fuzz: a DoH client's bytes on the way its connection is handed to the resolver ───

project "fuzz_doh"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_doh.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/http/hpack.cpp",
        "socketley/shared/http/mux_head.cpp",
        "socketley/shared/http/doh.cpp",
        "socketley/shared/http/doh_json.cpp",
        "socketley/shared/dns/text.cpp",
        "socketley/shared/dns/wire.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the Sieve interpreter's step budget, over scripts and messages made to cost ───

project "fuzz_h2_client"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_h2_client.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/http/hpack.cpp",
        "socketley/shared/http/h2_client.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the Sieve interpreter's step budget, over scripts and messages made to cost ───

project "fuzz_sieve_budget"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sieve_budget.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mail/mail_sieve.cpp", "socketley/shared/util/regex.cpp",
        "socketley/runtime/mail/mail_compose.cpp",
        "socketley/runtime/mail/mail_mime.cpp", "socketley/runtime/mail/mail_html.cpp",
        "socketley/runtime/mail/smtp_session.cpp",
        "socketley/shared/util/base64.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

-- ─── Fuzz: the IMAP and JMAP conversations, over a store the target keeps in memory ───

project "fuzz_mail_sessions"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mail_sessions.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mail/imap_session.cpp",
        "socketley/runtime/mail/jmap_session.cpp",
        "socketley/runtime/mail/jmap_methods.cpp",
        "socketley/runtime/mail/imap_order.cpp",
        "socketley/runtime/mail/imap_utf7.cpp",
        "socketley/runtime/mail/mail_compose.cpp",
        "socketley/runtime/mail/mail_mime.cpp", "socketley/runtime/mail/mail_html.cpp",
        "socketley/runtime/mail/mail_text.cpp",
        "socketley/runtime/mail/smtp_session.cpp",
        "socketley/runtime/mail/mail_setup.cpp",
        "socketley/shared/search/aggs.cpp",
        "socketley/shared/search/analyzer.cpp",
        "socketley/shared/search/bitmap.cpp",
        "socketley/shared/search/block_cache.cpp",
        "socketley/shared/search/bm25.cpp",
        "socketley/shared/search/cjk_dict.cpp",
        "socketley/shared/search/dates.cpp",
        "socketley/shared/search/decompound.cpp",
        "socketley/shared/search/doc_store.cpp",
        "socketley/shared/search/embedder.cpp",
        "socketley/shared/search/filter.cpp",
        "socketley/shared/search/fst.cpp",
        "socketley/shared/search/hnsw.cpp",
        "socketley/shared/search/index.cpp",
        "socketley/shared/search/language.cpp",
        "socketley/shared/search/paged_array.cpp",
        "socketley/shared/search/postings.cpp",
        "socketley/shared/search/query.cpp",
        "socketley/shared/search/regex_terms.cpp",
        "socketley/shared/search/search.cpp",
        "socketley/shared/search/segment.cpp",
        "socketley/shared/search/stem.cpp",
        "socketley/shared/search/text.cpp",
        "socketley/shared/search/tokenizer.cpp",
        "socketley/shared/search/unicode_segment.cpp",
        "socketley/shared/search/vectors.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/util/regex.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

-- ─── Fuzz: the JSON pair behind socketley.json_decode / json_encode ─────────
--
-- The one binding written to be pointed at data from the network, and the one
-- that had no depth limit: a few hundred kilobytes of nesting was a SIGSEGV.
-- It became fuzzable when the pair moved out of lua_context.cpp into
-- lua_json.h — see the header for why it had to.  Needs LuaJIT, because the
-- decoder builds Lua values.

project "fuzz_lua_json"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "thirdparty/sol2", "thirdparty/luajit" }
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "luajit" }

    files {
        "test/fuzz/fuzz_lua_json.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: WebSocket frame parsing (needs OpenSSL for the accept-key path) ───

project "fuzz_ws_frame"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links(tls_libs())

    files {
        "test/fuzz/fuzz_ws_frame.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the Raft wire codec and the frame splitting in front of it ───
--
-- Reachable by whoever can open a TCP connection to --raft-listen, before the
-- sender is known to be a member.  Two translation units of the tree and no
-- libraries, so it is as cheap as the parser targets.

project "fuzz_raft_msg"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_raft_msg.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/cluster/raft_codec.cpp",
        "socketley/shared/cluster/raft.cpp",
        "socketley/shared/cluster/cluster_state.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the fleet's state machine under any order of its operations ───

project "fuzz_cluster_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_cluster_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/cluster/cluster_state.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the overload gate every runtime asks ───

project "fuzz_overload"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_overload.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/runtime/overload.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the tunnel's multiplexing, and the SSH certificate reader ───

project "fuzz_link_mux"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_link_mux.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/link_mux.cpp"
    }

    fuzz_target_settings()

project "fuzz_stream_web"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_stream_web.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/stream/stream_web_parse.cpp",
        "socketley/shared/util/base64.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_stream_routes"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_stream_routes.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/stream/stream_routes.cpp",
        "socketley/runtime/stream/stream_cdc_events.cpp",
        "socketley/shared/ipc/runtime_target.cpp",
        "socketley/shared/http/http_url.cpp",
        "socketley/shared/util/base64.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_wireguard"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_wireguard.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/wireguard.cpp",
        "socketley/shared/net/tun_offload.cpp",
        "socketley/shared/crypto/noise_primitives.cpp",
        "socketley/shared/crypto/noise_handshake.cpp",
        "socketley/shared/crypto/noise_transport.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_noise"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_noise.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/crypto/noise_primitives.cpp",
        "socketley/shared/crypto/noise_handshake.cpp",
        "socketley/shared/crypto/noise_transport.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_netlink"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_netlink.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/rtnl.cpp",
        "socketley/shared/net/wg_netlink.cpp",
        "socketley/shared/crypto/noise_primitives.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_wg_config"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_wg_config.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/wg_config.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

project "fuzz_derp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_derp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/derp_server.cpp",
        "socketley/runtime/mesh/mesh_disco.cpp",
        "socketley/shared/crypto/nacl_box.cpp",
        "socketley/shared/crypto/noise_primitives.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_portmap"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_portmap.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/portmap_natpmp.cpp",
        "socketley/shared/net/portmap_pcp.cpp",
        "socketley/shared/net/portmap_upnp.cpp",
        "socketley/shared/net/ssdp.cpp"
    }

    fuzz_target_settings()

project "fuzz_mesh_policy"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mesh_policy.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mesh/mesh_policy.cpp",
        "socketley/shared/json/hujson.cpp"
    }

    fuzz_target_settings()

project "fuzz_mesh_ts2021"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mesh_ts2021.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mesh/mesh_tailscale.cpp",
        "socketley/shared/crypto/noise_primitives.cpp",
        "socketley/shared/crypto/noise_handshake.cpp",
        "socketley/shared/crypto/noise_transport.cpp",
        "socketley/shared/util/zstd_frame.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_mesh_relay_note"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mesh_relay_note.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_tls_hello"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_tls_hello.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_mesh_netmap"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mesh_netmap.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mesh/mesh_wire.cpp"
    }

    fuzz_target_settings()

project "fuzz_stream_config"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_stream_config.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/stream/stream_quota.cpp",
        "socketley/runtime/stream/stream_acl.cpp",
        "socketley/runtime/stream/stream_scram.cpp",
        "socketley/shared/crypto/sasl.cpp",
        "socketley/shared/util/base64.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_metrics_otlp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_metrics_otlp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/metrics/metrics_otlp.cpp"
    }

    fuzz_target_settings()

project "fuzz_amqp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_amqp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/stream/amqp/amqp_wire.cpp",
        "socketley/runtime/stream/amqp/amqp10_codec.cpp"
    }

    fuzz_target_settings()

project "fuzz_sasl_scram"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "crypto" }

    files {
        "test/fuzz/fuzz_sasl_scram.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/crypto/sasl.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_pg_wire_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_pg_wire_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/pg_wire.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_lex_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_lex_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/sql_lex.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_parse_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_parse_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp"
    }

    fuzz_target_settings()

project "fuzz_sqldb_copy_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sqldb_copy_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    fuzz_target_settings()

project "fuzz_sqldb_expr_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { ".", "socketley", "test/fuzz", "test/unit", "sdk/include/linux" }
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_sqldb_expr_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/sql/db_exec.cpp",
        "socketley/runtime/sql/db_exec_eval.cpp",
        "socketley/runtime/sql/db_exec_ops.cpp",
        "socketley/runtime/sql/db_exec_modify.cpp",
        "socketley/runtime/sql/db_hnsw.cpp",
        "socketley/runtime/sql/db_gin.cpp",
        "socketley/runtime/sql/db_copy.cpp",
        "socketley/runtime/sql/db_exec_spill.cpp",
        "socketley/runtime/sql/db_sequence.cpp",
        "socketley/runtime/sql/db_txn.cpp",
        "socketley/runtime/sql/db_ssi.cpp",
        "socketley/runtime/sql/db_locks.cpp",
        "socketley/runtime/sql/db_json.cpp",
        "socketley/runtime/sql/db_funcs_json.cpp",
        "socketley/runtime/sql/db_jsonpath.cpp",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/runtime/sql/db_funcs_array.cpp",
        "socketley/runtime/sql/db_funcs_time.cpp",
        "socketley/runtime/sql/db_funcs_catalog.cpp",
        "socketley/runtime/sql/db_funcs_numfmt.cpp",
        "socketley/runtime/sql/db_funcs_math.cpp",
        "socketley/runtime/sql/db_funcs_mysql.cpp",
        "socketley/runtime/sql/db_funcs_types.cpp",
        "socketley/shared/sql/pg_hash.cpp",
        "socketley/runtime/sql/db_funcs_vector.cpp",
        "socketley/runtime/sql/db_funcs_text.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/runtime/sql/db_bind.cpp",
        "socketley/runtime/sql/db_acl.cpp",
        "socketley/runtime/sql/db_bind_expr.cpp",
        "socketley/runtime/sql/db_plan.cpp",
        "socketley/runtime/sql/db_plan_expr.cpp",
        "socketley/runtime/sql/db_catalog.cpp",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp",
        "socketley/runtime/sql/db_numeric.cpp",
        "socketley/runtime/sql/db_numeric_math.cpp",
        "socketley/runtime/sql/db_types.cpp",
        "socketley/runtime/sql/db_vector.cpp",
        "socketley/runtime/sql/db_collation.cpp",
        "socketley/runtime/sql/db_uca900.cpp",
        "socketley/runtime/sql/db_datetime.cpp",
        "socketley/runtime/sql/db_funcs.cpp",
        "socketley/shared/util/unicode.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp",
        "socketley/runtime/sql/db_stats.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_my_binlog_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_my_binlog_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/my_binlog.cpp",
        "socketley/shared/sql/my_wire.cpp",
        "socketley/shared/sql/my_gtid.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/unicode.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_my_wire_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_my_wire_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/my_wire.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/crc.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_my_auth_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "crypto" }

    files {
        "test/fuzz/fuzz_sql_my_auth_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/my_auth.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_pg_logical_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_pg_logical_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/pg_logical.cpp",
        "socketley/shared/sql/pg_repl.cpp",
        "socketley/shared/sql/pg_types.cpp",
        "socketley/shared/sql/change_event.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()


project "fuzz_sql_change_event_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sql_change_event_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/pg_logical.cpp",
        "socketley/shared/sql/pg_types.cpp",
        "socketley/shared/sql/change_event.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

project "fuzz_sqldb_page_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sqldb_page_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/crc.cpp"
    }

    fuzz_target_settings()

project "fuzz_sqldb_regex_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_sqldb_regex_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/sql/db_regex.cpp",
        "socketley/shared/util/regex.cpp"
    }

    fuzz_target_settings()

project "fuzz_sqldb_wal_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { ".", "socketley", "test/fuzz", "sdk/include/linux" }
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_sqldb_wal_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/sql/db_storage.cpp",
        "socketley/runtime/sql/db_twophase.cpp",
        "socketley/runtime/sql/db_store.cpp",
        "socketley/runtime/sql/db_buffer.cpp",
        "socketley/runtime/sql/db_btree.cpp",
        "socketley/runtime/sql/db_bulk.cpp",
        "socketley/runtime/sql/db_pages.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/runtime/sql/db_versions.cpp",
        "socketley/runtime/sql/db_wal.cpp",
        "socketley/runtime/sql/db_checkpoint.cpp",
        "socketley/runtime/sql/db_keys.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_pg_server_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "crypto" }

    files {
        "test/fuzz/fuzz_sql_pg_server_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "test/unit/pg_test_engine.h",
        "socketley/shared/sql/pg_server.cpp",
        "socketley/shared/sql/pg_format.cpp",
        "socketley/shared/sql/pg_auth.cpp",
        "socketley/shared/sql/pg_wire.cpp",
        "socketley/shared/crypto/sasl.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

project "fuzz_sql_pg_auth_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "crypto" }

    files {
        "test/fuzz/fuzz_sql_pg_auth_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/sql/pg_auth.cpp",
        "socketley/shared/sql/pg_wire.cpp",
        "socketley/shared/crypto/sasl.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()


project "fuzz_nats"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_nats.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/stream/stream_nats_wire.h"
    }

    fuzz_target_settings()

project "fuzz_kafka_request"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_kafka_request.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/stream/kafka/kafka_messages.cpp",
        "socketley/shared/util/crc.cpp"
    }

    fuzz_target_settings()

project "fuzz_body_coding"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_body_coding.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/http/body_coding.cpp",
        "socketley/shared/util/brotli.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/gzip.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/crc.cpp"
    }

    fuzz_target_settings()

project "fuzz_stream_cluster"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_stream_cluster.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/cluster/nodes_file.cpp",
        "socketley/runtime/stream/stream_consumer_protocol.cpp",
        "socketley/runtime/stream/stream_txn.cpp",
        "socketley/runtime/stream/stream_share.cpp",
        "socketley/runtime/stream/stream_tier_manifest.cpp",
        "socketley/runtime/stream/stream_mirror_sources.cpp"
    }

    links { "crypto" }

    fuzz_target_settings()

project "fuzz_decompress"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_decompress.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/persist/segment_log_codec.cpp",
        "socketley/shared/persist/segment_log_batch.cpp",
        "socketley/shared/util/gzip.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/snappy.cpp",
        "socketley/shared/util/zstd.cpp"
    }

    fuzz_target_settings()

project "fuzz_ftp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_ftp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/storage/ftp/ftp_codec.cpp"
    }

    fuzz_target_settings()

project "fuzz_xpress"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_xpress.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/util/xpress.cpp"
    }

    fuzz_target_settings()

project "fuzz_protobuf_wire"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_protobuf_wire.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_worker_chan"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_worker_chan.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the SSH transport before and after the key exchange, and an SFTP session after the sign-in ───
--
-- Reachable by anything that can open the --sftp port: the transport from the first byte, the SFTP session once a
-- user signed in. libcrypto (the bundled OpenSSL's ML-KEM beside X25519) and the sources each needs.

project "fuzz_ssh"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_ssh.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/ssh_transport.cpp",
        "socketley/shared/net/ssh_auth.cpp",
        "socketley/shared/net/ssh_connection.cpp",
        "socketley/shared/crypto/ssh_cert.cpp",
        "socketley/shared/crypto/ssh_verify.cpp",
        "socketley/shared/crypto/ed25519.cpp",
        "socketley/shared/crypto/key_file.cpp",
        "socketley/shared/crypto/jws.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/crypto/ssh_cipher.cpp",
        "socketley/shared/crypto/noise_primitives.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/crc.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_sftp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_sftp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/storage/sftp/sftp_server.cpp",
        "socketley/runtime/storage/sftp/scp.cpp",
        "socketley/shared/net/ssh_connection.cpp",
        "socketley/shared/net/ssh_transport.cpp",
        "socketley/shared/crypto/ssh_cipher.cpp",
        "socketley/shared/crypto/noise_primitives.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/storage/fs_names.cpp",
        "socketley/shared/storage/fs_handles.cpp",
        "socketley/shared/crypto/ntlm.cpp",
        "socketley/shared/util/unicode.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_rsync"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_rsync.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/storage/sftp/rsync_server.cpp",
        "socketley/runtime/storage/sftp/rsync_wire.cpp",
        "socketley/shared/storage/block_delta.cpp",
        "socketley/shared/util/path_filter.cpp",
        "socketley/shared/net/ssh_connection.cpp",
        "socketley/shared/net/ssh_transport.cpp",
        "socketley/shared/crypto/ssh_cipher.cpp",
        "socketley/shared/crypto/noise_primitives.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/storage/fs_names.cpp",
        "socketley/shared/storage/fs_handles.cpp",
        "socketley/shared/crypto/ntlm.cpp",
        "socketley/shared/util/unicode.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

project "fuzz_ssh_cert"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_ssh_cert.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/crypto/ssh_cert.cpp",
        "socketley/shared/crypto/ed25519.cpp",
        "socketley/shared/crypto/key_file.cpp",
        "socketley/shared/crypto/jws.cpp",
        "socketley/shared/util/base64.cpp"
    }
    links { "crypto" }

    fuzz_target_settings()

-- ─── Fuzz: SigV4 request verification and the aws-chunked decoder ───
--
-- Reachable by anything that can send an HTTP request to a storage runtime, before the request is otherwise looked at.
-- One translation unit of the tree and libcrypto.

project "fuzz_s3_sigv4"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "crypto" }

    files {
        "test/fuzz/fuzz_s3_sigv4.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/storage/s3_sigv4.cpp",
        "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: a storage bucket's policy, its JSON reader and its compiler ───
--
-- Reachable by any access key through PutBucketPolicy, and by the bucket's directory at every start.
-- One translation unit of the tree, and nothing to link.

project "fuzz_bucket_policy"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_bucket_policy.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/storage/bucket_policy.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the dns runtime's query answerer and zone file reader ───

project "fuzz_dns"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dns.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/dns/wire.cpp",
        "socketley/runtime/dns/dns_access.cpp",
        "socketley/runtime/dns/dns_zone.cpp",
        "socketley/shared/dns/svcb.cpp",
        "socketley/runtime/dns/dns_answer.cpp",
        "socketley/runtime/dns/dns_sign.cpp", "socketley/shared/dns/canonical.cpp",
        "socketley/shared/crypto/jws.cpp", "socketley/shared/crypto/key_file.cpp", "socketley/shared/util/base64.cpp",
        "socketley/shared/net/dns_feed.cpp", "socketley/shared/persist/paths.cpp"
    }
    links { "crypto" }

    fuzz_target_settings()

-- ─── Fuzz: the resolver's readers of upstream answers, queries, lists, the cache and record data ───

project "fuzz_dns_resolver"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dns_resolver.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/dns/wire.cpp", "socketley/shared/dns/message.cpp", "socketley/shared/dns/cache.cpp", "socketley/shared/util/crc.cpp",
        "socketley/shared/dns/filter.cpp", "socketley/shared/util/regex.cpp", "socketley/shared/dns/resolver.cpp",
        "socketley/shared/dns/infra.cpp",
        "socketley/shared/dns/resolver_validate.cpp", "socketley/shared/dns/denial_cache.cpp", "socketley/shared/dns/validator.cpp",
        "socketley/shared/dns/canonical.cpp", "socketley/shared/dns/policy.cpp", "socketley/shared/dns/text.cpp"
    }
    links { "crypto" }

    fuzz_target_settings()

-- ─── Fuzz: the resolver cache's snapshot and a region laid over with strangers' bytes ───

project "fuzz_dns_cache"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dns_cache.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/dns/cache.cpp",
        "socketley/shared/dns/wire.cpp",
        "socketley/shared/util/crc.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the block/allow image's reader over bytes it did not build ───

project "fuzz_dns_filter"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dns_filter.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/dns/filter.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/dns/wire.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: a zone transfer's answer, TSIG-verified message by message ───

project "fuzz_dns_xfr"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dns_xfr.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/dns/xfr_client.cpp",
        "socketley/shared/dns/tsig.cpp",
        "socketley/shared/dns/wire.cpp"
    }
    links(tls_libs())

    fuzz_target_settings()

-- ─── Fuzz: multicast DNS, the responder's replies and a one-shot querier's answers ───

project "fuzz_mdns"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mdns.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/net/mdns.cpp",
        "socketley/shared/dns/wire.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: DNSSEC validation of the sets an upstream sends, and its budget ───

project "fuzz_dns_validator"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_dns_validator.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/dns/validator.cpp",
        "socketley/shared/dns/canonical.cpp",
        "socketley/shared/dns/message.cpp",
        "socketley/shared/dns/wire.cpp"
    }
    links { "crypto" }

    fuzz_target_settings()

-- ─── Fuzz: the db runtime's readers of a query, a patch, a document and a schema ───

project "fuzz_db"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "crypto" }

    files { "socketley/shared/util/crc.cpp",
        "test/fuzz/fuzz_db.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/db/db_doc.cpp",
        "socketley/runtime/db/db_schema.cpp",
        "socketley/shared/crypto/service_keys.cpp",
        "socketley/runtime/db/db_store.cpp",
        "socketley/shared/persist/segment_log_files.cpp",
        "socketley/shared/crypto/jws.cpp", "socketley/shared/crypto/key_file.cpp", "socketley/shared/util/base64.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the mcp runtime's reader of a client's message ───

project "fuzz_mcp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_mcp.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/mcp/mcp_protocol.cpp",
        "socketley/runtime/mcp/mcp_schema.cpp",
        "socketley/shared/util/regex.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the metrics runtime's chunk codec, block reader and head log reader ───

project "fuzz_metrics_chunk"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_metrics_chunk.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/metrics/metrics_chunk.cpp",
        "socketley/runtime/metrics/metrics_block.cpp",
        "socketley/shared/util/crc.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the metrics runtime's reader of the Prometheus text format ───

project "fuzz_metrics_text"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_metrics_text.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/metrics/metrics_text.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the metrics runtime's PromQL parser and evaluator over a small store ───

project "fuzz_metrics_query"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_metrics_query.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/metrics/metrics_query.cpp", "socketley/runtime/metrics/metrics_promql_parse.cpp",
        "socketley/runtime/metrics/metrics_promql_eval.cpp", "socketley/shared/util/regex.cpp",
        "socketley/runtime/metrics/metrics_text.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the metrics runtime's rules file, its templates and one evaluation over a small store ───

project "fuzz_metrics_rules"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz", "test/unit" }

    files {
        "test/fuzz/fuzz_metrics_rules.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/metrics/metrics_rules.cpp",
        "socketley/runtime/metrics/metrics_query.cpp", "socketley/runtime/metrics/metrics_promql_parse.cpp",
        "socketley/runtime/metrics/metrics_promql_eval.cpp", "socketley/shared/util/regex.cpp",
        "socketley/runtime/metrics/metrics_text.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: the metrics runtime's remote-write codec, Snappy and the WriteRequest protobuf ───

project "fuzz_metrics_remote"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_metrics_remote.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/metrics/metrics_remote.cpp",
        "socketley/shared/util/snappy.cpp"
    }

    fuzz_target_settings()


-- ─── Fuzz: the storage runtime's parsers of whole inputs ───
--
-- An LZ4 block and a compressed body's table, a SelectObjectContent request and its records, an ACL and grant headers,
-- and a JWT against a JWK Set: what a client sends and what the disk holds, each read whole.  Links the SDK, whose
-- storage files they are.

project "fuzz_ftp_session"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { ".", "socketley", "test/fuzz", "thirdparty/sol2", "thirdparty/luajit", "sdk/include/linux" }
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_ftp_session.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_storage_parsers"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { ".", "socketley", "test/fuzz", "thirdparty/sol2", "thirdparty/luajit", "sdk/include/linux" }
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_storage_parsers.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: cache_store as an operation sequence ───
--
-- Not a parser target.  It decodes the fuzzer's bytes into a program —
-- SET/GET/DEL/APPEND/EXPIRE, the collection commands, maxmemory and eviction
-- changes, save/load — and checks the store's invariants after every step.  See
-- the header comment in test/fuzz/fuzz_cache_ops.cpp for why the parsers cannot
-- reach the defects this one is for.
--
-- It compiles cache_store.cpp directly instead of linking socketley_sdk.  That
-- file needs nothing but libc, so the target stays three translation units and
-- is cheap enough for the per-push job, where fuzz_http_request is not.

project "fuzz_cache_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_cache_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/runtime/cache/cache_store.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: proxy HTTP response framing + pooling decision ───
--
-- The counterpart to fuzz_http_request, and the cheap one.  The response parser
-- used to be a block of statements inside handle_backend_read, reachable only
-- from a running daemon; it is now shared/http/http_framing.h, which
-- includes <charconv> and <string_view> and nothing else.  So this target is
-- three translation units like fuzz_resp, links no libraries, and belongs in
-- the per-push job — unlike fuzz_http_request, which still needs the whole SDK.

project "fuzz_http_response"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_http_response.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/http/http_framing.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the tunnel half of that same scanner ───────────────────────────
--
-- Same header, different question, and a separate target because the question
-- has to be *directed*.  fuzz_http_response explores response framing; nothing
-- in it or its corpus pins a 101, so the state a connection enters when it
-- stops carrying HTTP is reached only by coincidence.  This target builds the
-- switch itself on every input and then attacks what follows it, asserting the
-- one predicate both of the proxy's pooling paths ask — a live tunnel socket
-- must never become poolable.  See the header of test/fuzz/fuzz_proxy_tunnel.cpp.

project "fuzz_proxy_tunnel"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }

    files {
        "test/fuzz/fuzz_proxy_tunnel.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/http/http_framing.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: event_loop completion handling as a scripted order of CQEs ───
--
-- Not a parser target either.  It decodes the fuzzer's bytes into a sequence of
-- completions — op type, result, flags, owner slot, epoch — feeds them to
-- event_loop::dispatch_cqe(), and checks the loop's own accounting after every
-- one: the owner ledger, the per-descriptor counts, the provided-buffer groups.
-- The order completions arrive in is the kernel's to choose and is where every
-- lifetime defect this project found came from; this target makes that order an
-- input.  See the header comment in test/fuzz/fuzz_event_loop.cpp.
--
-- It compiles event_loop.cpp directly rather than linking socketley_sdk: that
-- file needs liburing and logging.h and nothing else of ours, so the target
-- stays three translation units.  liburing is a link dependency only — the
-- target never opens a ring.

-- ─── Fuzz: a stream partition's start after a crash (segment log recovery) ───

project "fuzz_segment_recover"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "uring:static" }

    files {
        "test/fuzz/fuzz_segment_recover.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/persist/segment_log.cpp",
        "socketley/shared/persist/segment_log_batch.cpp",
        "socketley/shared/persist/segment_log_codec.cpp",
        "socketley/shared/persist/segment_log_files.cpp",
        "socketley/shared/persist/segment_log_index.cpp",
        "socketley/shared/persist/segment_log_recover.cpp",
        "socketley/shared/loop/event_loop.cpp",
        "socketley/shared/net/orderly_close.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/gzip.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/snappy.cpp",
        "socketley/shared/util/zstd.cpp"
    }

    fuzz_target_settings()

project "fuzz_event_loop"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs { "socketley", "test/fuzz" }
    links { "uring:static" }

    files {
        "test/fuzz/fuzz_event_loop.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h",
        "socketley/shared/loop/event_loop.cpp",
        "socketley/shared/net/orderly_close.cpp"
    }

    fuzz_target_settings()

-- ─── Fuzz: proxy HTTP request line + header block ───
--
-- This one links the whole runtime.  parse_http_request_line and
-- rewrite_http_request are private members of proxy_instance defined in
-- proxy_instance.cpp, and there is no smaller translation unit that contains
-- them — so the target links socketley_sdk and reaches them through the
-- explicit-instantiation access idiom.  See the header comment in
-- test/fuzz/fuzz_http_request.cpp for why, and for the two-line change in
-- socketley/ that would make this unnecessary.
--
-- Consequence for CI: this target costs a full SDK build, so it belongs in the
-- nightly job rather than the per-push one.

project "fuzz_http_request"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_http_request.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: server and client runtimes as operation sequences ───
--
-- Not parser targets and not even byte targets.  Each decodes the fuzzer's
-- bytes into a program of lifecycle and connection operations — start, stop,
-- destroy, connect, send, reset, restart — and runs it against a real runtime on
-- a real io_uring event_loop, checking after every step that no completion can
-- outlive its owner, that every arm has its disarm, that no descriptor number is
-- named by a queued SQE after it was released, and that no connection struct
-- goes back to its pool with anything armed on it.  See the header comment in
-- test/fuzz/fuzz_runtime_ops.h for why none of that is reachable by mutating a
-- byte buffer.
--
-- They link socketley_sdk for the same reason fuzz_http_request does — the code
-- under test is the runtime — so they cost a full SDK build and belong in the
-- nightly job rather than the per-push one.
--
-- One difference from the libFuzzer build: SOCKETLEY_INVARIANTS is not defined
-- here.  These projects link the same socketley_sdk the daemon is built from, and
-- defining it would put the checks in invariants.h into the shipped binary.  The
-- clang build in test/fuzz/build_libfuzzer.sh compiles its own copy of the SDK
-- and does define it, so the in-tree pool-safety and reachability assertions are
-- live there.  The harness's own equivalents run in both.

-- ─── Fuzz: the state file's JSON reader, a document read, written and read again ───

project "fuzz_state_json"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_state_json.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: import's merge of a document into a runtime, against one restored from its state ───

project "fuzz_edit_merge"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_edit_merge.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: a server's WebSocket reassembly, driven on a connection with no socket ───

project "fuzz_ws_reassembly"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_ws_reassembly.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the cache's RESP command dispatch, every command of the table it answers COMMAND from ───

project "fuzz_resp_dispatch"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_resp_dispatch.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_server_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_server_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_runtime_ops.h",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

project "fuzz_client_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_client_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_runtime_ops.h",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Fuzz: the proxy as an operation sequence, with peers at both ends ───
--
-- The same shape as the two above and the same four inherited invariants, with
-- three of its own that the other two have no use for: no client is closed
-- without an answer once it has sent a whole request, no backend socket is
-- pooled off a message boundary, and no response reaches a client that did not
-- ask for it.  Every proxy defect this project found this week broke one of
-- those three and none of them crashed — see the header comment in
-- test/fuzz/fuzz_proxy_ops.cpp.
--
-- Unlike the server and client targets this one has peers on both sides: real
-- client sockets dialling the proxy's listener and real listening sockets the
-- proxy dials as its backends, with what each of them answers, how much of it,
-- and when they hang up all decided by the program.  That is what makes the
-- pool reachable at all.
--
-- It links socketley_sdk and LuaJIT for the same reason as its neighbours — the
-- code under test is the runtime, and the filter chain has no interface but a
-- script — so it costs a full SDK build and belongs in the nightly job.

project "fuzz_proxy_ops"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"

    includedirs {
        ".",
        "socketley",
        "test/fuzz",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files {
        "test/fuzz/fuzz_proxy_ops.cpp",
        "test/fuzz/fuzz_replay_main.cpp",
        "test/fuzz/fuzz_runtime_ops.h",
        "test/fuzz/fuzz_common.h"
    }

    fuzz_target_settings()

-- ─── Test: SDK cache_client.h (header-only, no libs) ───

project "test_sdk_cache_client"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs { "sdk/include/linux" }

    files { "test/unit/test_sdk_cache_client.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: connection identity and the two transfer mechanisms ───

project "test_conn_transfer"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_conn_transfer.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: a connection's read off the ring, decided in one place ───

project "test_ring_read"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_ring_read.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the one ear a UDP server has, and what re-arms it ───

project "test_udp_recv_ladder"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_udp_recv_ladder.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: what the event loop does on the oldest kernel it claims, played on this one ───

project "test_loop_kernel_floor"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_loop_kernel_floor.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: Raft, as whole simulated clusters ───
--
-- Its own copy of raft.cpp, built with the planted defects the harness has to
-- catch; the daemon's copy is compiled without them.

project "test_raft"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    defines { "SOCKETLEY_RAFT_FAULTS" }

    files {
        "test/unit/test_raft.cpp",
        "socketley/shared/cluster/raft.cpp",
        "socketley/shared/cluster/raft.h",
        "socketley/shared/cluster/raft_codec.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

-- Replication's decisions (runtime/stream/stream_isr.h) under a seeded simulation, built with the planted faults
-- the simulation has to catch; the stream's copy is compiled without them.

project "test_stream_isr"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    defines { "SOCKETLEY_ISR_FAULTS" }

    files {
        "test/unit/test_stream_isr.cpp",
        "socketley/runtime/stream/stream_isr.h"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the cluster's replicated desired state and its placement ───
--
-- Pure logic with no I/O, so it is two translation units and no libraries.

project "test_cluster_state"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_cluster_state.cpp",
        "socketley/shared/cluster/cluster_state.cpp",
        "socketley/shared/cluster/replica_role.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: what a runtime admits under load, the one gate every runtime asks ───

project "test_overload"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_overload.cpp",
        "socketley/shared/runtime/overload.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the cgroup tree a daemon is delegated, against a copy of one ───

project "test_cgroup"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_cgroup.cpp",
        "socketley/shared/runtime/cgroup.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: AWS Signature V4 verification, against the published vectors and boto3's own requests ───
--
-- Pure code over libcrypto, so one translation unit of the tree.

-- ─── Storage: a bucket policy's JSON reader and compiler, alone ───

project "test_storage_rpc"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_storage_rpc.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_unicode"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_unicode.cpp", "socketley/shared/util/unicode.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_unicode_ucd"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_unicode_ucd.cpp", "socketley/shared/util/unicode.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_der"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_der.cpp", "socketley/shared/util/der.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_ntlm"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_ntlm.cpp", "socketley/shared/crypto/ntlm.cpp", "socketley/shared/util/unicode.cpp" }

    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_spnego"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_spnego.cpp", "socketley/shared/crypto/spnego.cpp", "socketley/shared/util/der.cpp" }

    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_smb_crypto"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_smb_crypto.cpp", "socketley/shared/crypto/smb_kdf.cpp", "socketley/shared/crypto/spnego.cpp",
            "socketley/shared/util/der.cpp" }

    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_xpress"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_xpress.cpp", "socketley/shared/util/xpress.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_nc_api"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_nc_api.cpp", "socketley/runtime/storage/nextcloud/nc_api.cpp",
            "socketley/shared/http/dav_xml.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_smb_codec"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_smb_codec.cpp", "socketley/runtime/storage/smb/smb_codec.cpp", "socketley/shared/util/unicode.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_fs_names"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_storage_fs_names.cpp", "socketley/shared/storage/fs_names.cpp", "socketley/shared/util/unicode.cpp" }
    -- default_file_id is SHA-256's.
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_fs_shares"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_fs_shares.cpp", "socketley/runtime/storage/fs_shares.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_fs_handles"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_storage_fs_handles.cpp", "socketley/shared/storage/fs_handles.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_krb5"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_krb5.cpp", "socketley/shared/crypto/krb5_codec.cpp", "socketley/shared/crypto/krb5_crypto.cpp", "socketley/shared/crypto/krb5_kdc.cpp", "socketley/shared/crypto/krb5_acceptor.cpp", "socketley/shared/util/der.cpp", "socketley/shared/crypto/krb5_gss.cpp" }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_oncrpc"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_oncrpc.cpp", "socketley/shared/net/oncrpc.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_wsd"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_wsd.cpp", "socketley/shared/net/wsd_soap.cpp" }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_nfs4_server"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files { "test/unit/test_nfs4_server.cpp", "socketley/runtime/storage/nfs/nfs4_server.cpp", "socketley/shared/net/file_send.cpp", "socketley/shared/net/oncrpc.cpp", "socketley/shared/storage/fs_names.cpp", "socketley/shared/storage/fs_handles.cpp", "socketley/shared/crypto/ntlm.cpp", "socketley/shared/util/unicode.cpp", "socketley/shared/crypto/krb5_gss.cpp", "socketley/shared/crypto/krb5_crypto.cpp" }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_ssh_stack"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files { "test/unit/test_ssh_stack.cpp", "test/unit/ssh_test_client.h", "socketley/runtime/storage/sftp/sftp_server.cpp", "socketley/runtime/storage/sftp/scp.cpp", "socketley/runtime/storage/sftp/rsync_server.cpp", "socketley/runtime/storage/sftp/rsync_wire.cpp", "socketley/shared/storage/block_delta.cpp", "socketley/shared/util/path_filter.cpp", "socketley/shared/net/ssh_transport.cpp", "socketley/shared/net/ssh_auth.cpp", "socketley/shared/net/ssh_connection.cpp", "socketley/shared/crypto/ssh_cipher.cpp", "socketley/shared/crypto/ssh_cert.cpp", "socketley/shared/crypto/ssh_verify.cpp", "socketley/shared/crypto/ed25519.cpp", "socketley/shared/crypto/key_file.cpp", "socketley/shared/crypto/jws.cpp", "socketley/shared/util/base64.cpp", "socketley/shared/crypto/noise_primitives.cpp", "socketley/shared/util/deflate.cpp", "socketley/shared/util/inflate.cpp", "socketley/shared/util/crc.cpp", "socketley/shared/storage/fs_names.cpp", "socketley/shared/storage/fs_handles.cpp", "socketley/shared/crypto/ntlm.cpp", "socketley/shared/util/unicode.cpp" }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_smb_info"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_smb_info.cpp", "socketley/runtime/storage/smb/smb_info.cpp", "socketley/shared/util/unicode.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_smb_session_crypto"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_smb_session_crypto.cpp", "socketley/runtime/storage/smb/smb_crypto.cpp",
            "socketley/runtime/storage/smb/smb_codec.cpp", "socketley/shared/crypto/smb_kdf.cpp", "socketley/shared/util/unicode.cpp" }

    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_smb_server"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files {
        "test/unit/test_smb_server.cpp",
        "socketley/runtime/storage/smb/smb_server.cpp",
        "socketley/runtime/storage/smb/smb_compress.cpp",
        "socketley/runtime/storage/smb/smb_ifinfo.cpp",
        "socketley/shared/util/xpress.cpp",
        "socketley/runtime/storage/smb/smb_codec.cpp",
        "socketley/runtime/storage/smb/smb_crypto.cpp",
        "socketley/runtime/storage/smb/smb_info.cpp",
        "socketley/runtime/storage/smb/smb_rpc.cpp",
        "socketley/shared/crypto/ntlm.cpp",
        "socketley/shared/crypto/spnego.cpp",
        "socketley/shared/crypto/smb_kdf.cpp",
        "socketley/shared/storage/fs_names.cpp",
        "socketley/shared/storage/fs_handles.cpp",
        "socketley/shared/crypto/krb5_acceptor.cpp",
        "socketley/shared/crypto/krb5_codec.cpp",
        "socketley/shared/crypto/krb5_crypto.cpp",
        "socketley/shared/util/der.cpp",
        "socketley/shared/util/spare_buffers.cpp",
        "socketley/shared/util/unicode.cpp"
    }

    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_smb_rpc"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_smb_rpc.cpp", "socketley/runtime/storage/smb/smb_rpc.cpp", "socketley/shared/util/unicode.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_watched_file"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_watched_file.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_block_delta"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_block_delta.cpp",
        "socketley/shared/storage/block_delta.cpp",
        "socketley/shared/storage/s3_delta.cpp"
    }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_path_filter"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_path_filter.cpp",
        "socketley/shared/util/path_filter.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_fs_locks"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_storage_fs_locks.cpp",
        "socketley/shared/storage/fs_locks.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_policy"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_storage_policy.cpp",
        "socketley/runtime/storage/bucket_policy.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_compression"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files {
        "test/unit/test_compression.cpp",
        "socketley/shared/http/body_coding.cpp",
        "socketley/shared/util/brotli.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/persist/segment_log_codec.cpp",
        "socketley/shared/persist/segment_log_batch.cpp",
        "socketley/shared/util/gzip.cpp",
        "socketley/shared/util/inflate.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/lz4.cpp",
        "socketley/shared/util/snappy.cpp",
        "socketley/shared/util/zstd.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

project "test_sql_lex"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_sql_lex.cpp",
        "socketley/shared/sql/sql_lex.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

project "test_sql_parse"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_sql_parse.cpp",
        "socketley/shared/sql/sql_parse.cpp",
        "socketley/shared/sql/sql_deparse.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

project "test_sql_my_binlog"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files {
        "test/unit/test_sql_my_binlog.cpp",
        "socketley/shared/sql/my_binlog.cpp",
        "socketley/shared/sql/my_wire.cpp",
        "socketley/shared/sql/my_gtid.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

project "test_sql_my_wire"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "crypto" }

    files {
        "test/unit/test_sql_my_wire.cpp",
        "socketley/shared/sql/my_wire.cpp",
        "socketley/shared/sql/my_auth.cpp",
        "socketley/shared/sql/my_types.cpp",
        "socketley/shared/sql/my_gtid.cpp",
        "socketley/shared/crypto/ed25519.cpp",
        "socketley/shared/crypto/key_file.cpp",
        "socketley/shared/util/base64.cpp",
        "socketley/shared/util/crc.cpp",
        "socketley/shared/util/deflate.cpp",
        "socketley/shared/util/inflate.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

project "test_sasl"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "crypto" }

    files {
        "test/unit/test_sasl.cpp",
        "socketley/shared/crypto/sasl.cpp",
        "socketley/runtime/stream/stream_scram.cpp",
        "socketley/shared/crypto/password_file.cpp",
        "socketley/shared/util/base64.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_s3_sigv4"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "crypto" }

    files {
        "test/unit/test_s3_sigv4.cpp",
        "socketley/shared/storage/s3_sigv4.cpp",
        "socketley/shared/util/base64.cpp",
        -- The client's signed head (H11), checked against the verify above.
        "socketley/shared/storage/s3_head.cpp",
        "socketley/shared/http/http_url.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: placement, liveness and the serving lease, over real Raft nodes ───
--
-- The brain and the Raft core in virtual time, so a partition, a kill or a
-- late message is a line of the test and the invariant is checked every tick.

project "test_cluster_brain"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_cluster_brain.cpp",
        "socketley/shared/cluster/cluster_brain.cpp",
        "socketley/shared/cluster/cluster_state.cpp",
        "socketley/shared/cluster/replica_role.cpp",
        "socketley/shared/cluster/raft.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: Raft's WAL and snapshot files, and the io_uring writer ───

project "test_raft_storage"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_raft_storage.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Raft groups hosted on a loop (L18): three on one ring, an in-memory transport ───

project "test_raft_group"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_raft_group.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── The segment log a stream partition is, on a real ring and a real directory ───

project "test_segment_log"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_segment_log.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Storage: the object store, on a real ring and a real directory ───


-- The segment log against a real Kafka 4.4.0's files (test/data/kafka, make_golden.sh)
project "test_kafka_golden"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_kafka_golden.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Storage: the object store, on a real ring and a real directory ───

project "test_object_store"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_object_store.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_fs_move"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux",
        "test/unit"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_fs_move.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_fs_write"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux",
        "test/unit"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_fs_write.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_multipart"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_multipart.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_drive_parts"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_drive_parts.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_select"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_select.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_federation"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_federation.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_compression"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs()) links { "dl" }

    files { "test/unit/test_storage_compression.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_hpack"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_hpack.cpp", "socketley/shared/http/hpack.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_dns"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_dns.cpp", "test/unit/test_dns_iterator.cpp", "test/unit/test_dns_denial_cache.cpp",
        "test/unit/test_dns_validator.cpp", "socketley/shared/dns/text.cpp",
        "socketley/shared/dns/wire.cpp", "socketley/shared/dns/message.cpp", "socketley/shared/dns/cache.cpp", "socketley/shared/util/crc.cpp",
        "socketley/shared/dns/resolver.cpp", "socketley/shared/dns/infra.cpp", "socketley/shared/dns/resolver_validate.cpp", "socketley/shared/dns/denial_cache.cpp",
        "socketley/shared/dns/validator.cpp",
        "socketley/runtime/dns/dns_zone.cpp",
        "socketley/shared/dns/svcb.cpp",
        "socketley/runtime/dns/dns_answer.cpp",
        "socketley/runtime/dns/dns_sign.cpp", "socketley/shared/dns/canonical.cpp",
        "socketley/shared/crypto/jws.cpp", "socketley/shared/crypto/key_file.cpp", "socketley/shared/util/base64.cpp",
        "socketley/shared/net/dns_feed.cpp", "socketley/shared/persist/paths.cpp"
    }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the resolver's core in shared/dns ───

project "test_dns_core"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_dns_core.cpp",
        "test/unit/test_dns_feeds.cpp",
        "socketley/shared/dns/tsig.cpp",
        "socketley/shared/dns/rpz.cpp",
        "socketley/shared/dns/dnstap.cpp",
        "socketley/shared/dns/zone_probe.cpp",
        "socketley/shared/dns/apple_profile.cpp",
        "socketley/shared/dns/zonemd.cpp",
        "socketley/shared/dns/canonical.cpp",
        "socketley/shared/dns/wire.cpp",
        "socketley/shared/dns/message.cpp",
        "socketley/shared/dns/special_use.cpp",
        "socketley/shared/dns/cache.cpp", "socketley/shared/util/crc.cpp",
        "socketley/shared/dns/filter.cpp",
        "socketley/shared/util/regex.cpp",
        "socketley/shared/dns/policy.cpp",
        "socketley/shared/dns/text.cpp",
        "socketley/shared/http/doh.cpp",
        "socketley/shared/http/doh_json.cpp",
        "socketley/shared/util/base64.cpp"
    }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the most frequent items in fixed memory ───

project "test_top_k"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_top_k.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: address scopes ───

project "test_peer_address"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_peer_address.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Test: the loop's DNS client ───
--
-- dns_client.cpp alone, with getrandom defined by the test so its failure can be made.

project "test_dns_client"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files {
        "test/unit/test_dns_client.cpp",
        "socketley/shared/net/dns_client.cpp",
        "socketley/shared/dns/wire.cpp"
    }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_inflate"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_storage_inflate.cpp", "socketley/shared/util/inflate.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_sync_index"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    -- The index syncs through the loop's file_io, which the ring cases drive themselves.
    links { "dl", "uring:static" }

    files { "socketley/shared/util/crc.cpp", "test/unit/test_sync_index.cpp", "socketley/runtime/sync/sync_index.cpp",
            "socketley/shared/loop/event_loop.cpp", "socketley/shared/net/orderly_close.cpp",
            "socketley/shared/loop/file_io.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mutation_journal"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "socketley/shared/util/crc.cpp", "test/unit/test_mutation_journal.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_json"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_json.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_hujson"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_hujson.cpp", "socketley/shared/json/hujson.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_stun_codec"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_stun_codec.cpp", "socketley/shared/net/stun_codec.cpp", "socketley/shared/util/crc.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_nat_behavior"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_nat_behavior.cpp", "socketley/shared/net/nat_behavior.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_child_process"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl", "uring:static" }

    files { "test/unit/test_child_process.cpp", "socketley/shared/loop/child_process.cpp",
            "socketley/shared/loop/event_loop.cpp", "socketley/shared/net/orderly_close.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_persist"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl", "crypto" }

    files { "test/unit/test_persist.cpp", "socketley/shared/persist/tar_archive.cpp", "socketley/shared/util/deflate.cpp",
            "socketley/shared/util/inflate.cpp", "socketley/shared/util/gzip.cpp", "socketley/shared/util/crc.cpp",
            "socketley/shared/crypto/key_file.cpp", "socketley/shared/persist/secret_file.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_util"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }
    links(tls_libs())

    files { "test/unit/test_util.cpp", "socketley/shared/crypto/service_keys.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Every Kafka message at every version, encoded, decoded and encoded again ───
-- Its cases are written by scripts/kafka_codec_cases.py from the specifications kafka_codegen.py reads.

project "test_amqp10_credit"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")
    includedirs { "thirdparty/doctest", "socketley" }
    files { "test/unit/test_amqp10_credit.cpp" }
    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}
    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}
    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_kafka_codec"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_kafka_codec.cpp", "socketley/runtime/stream/kafka/kafka_messages.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_stream"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_stream.cpp", "socketley/runtime/stream/kafka/kafka_messages.cpp",
            "socketley/runtime/stream/stream_txn.cpp",
            "socketley/runtime/stream/stream_groups.cpp", "socketley/runtime/stream/stream_consumer_groups.cpp",
            "socketley/runtime/stream/stream_consumer_protocol.cpp",
            "socketley/runtime/stream/stream_topics.cpp",
            "socketley/shared/util/uuid.cpp",
            "socketley/runtime/stream/stream_acl.cpp", "socketley/runtime/stream/stream_quota.cpp", "socketley/shared/util/regex.cpp", "socketley/shared/util/unicode.cpp",
            "socketley/shared/util/crc.cpp", "socketley/shared/util/base64.cpp", "socketley/shared/ipc/runtime_target.cpp",
            "socketley/shared/http/http_url.cpp", "socketley/shared/sql/change_event.cpp",
            "socketley/shared/sql/pg_types.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_web_site"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_web_site.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_http_framing"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "dl" }

    files { "test/unit/test_http_framing.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_scrypt"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_scrypt.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_https_client"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_https_client.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_shards"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_shards.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_storage_crash"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_storage_crash.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_h3_pull"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    -- The endpoint is compiled into the test itself, whose cases reach its own structs.
    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_h3_pull.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_outbox"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_outbox.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- ─── Benchmark: the two cross-runtime transports against the in-process relay ───

project "bench_conn_transfer"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/benchmark/bench_conn_transfer.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

project "test_idp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    -- The account store syncs through the loop's file_io, which the test never opens a ring for.
    links { "crypto", "dl", "uring:static" }

    files { "socketley/shared/util/crc.cpp", "test/unit/test_idp.cpp", "socketley/runtime/idp/idp_logic.cpp", "socketley/runtime/idp/idp_accounts.cpp",
            "socketley/shared/persist/durable_journal.cpp",
            "socketley/shared/loop/event_loop.cpp", "socketley/shared/net/orderly_close.cpp", "socketley/shared/loop/file_io.cpp",
            "socketley/runtime/idp/idp_shard.cpp", "socketley/runtime/idp/idp_ssh_certs.cpp", "socketley/shared/crypto/jws.cpp",
            "socketley/shared/crypto/jwt_verify.cpp", "socketley/shared/http/session_verifier.cpp",
            "socketley/shared/crypto/key_file.cpp", "socketley/shared/crypto/ssh_cert.cpp", "socketley/shared/crypto/ed25519.cpp",
            "socketley/shared/persist/paths.cpp", "socketley/shared/util/base64.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_ssh_ca"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "crypto", "dl" }

    files { "test/unit/test_ssh_ca.cpp", "socketley/shared/crypto/ssh_cert.cpp", "socketley/shared/crypto/ed25519.cpp",
            "socketley/shared/crypto/key_file.cpp", "socketley/shared/crypto/jws.cpp", "socketley/shared/util/base64.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_link_mux"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_link_mux.cpp", "socketley/shared/net/link_mux.cpp", "socketley/runtime/tunnel/tunnel_registry.cpp",
            "socketley/shared/crypto/jws.cpp", "socketley/shared/crypto/key_file.cpp", "socketley/shared/util/base64.cpp",
            "socketley/shared/persist/paths.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_noise"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_noise.cpp", "socketley/shared/crypto/noise_primitives.cpp",
            "socketley/shared/crypto/noise_handshake.cpp", "socketley/shared/crypto/noise_transport.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_nacl_box"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_nacl_box.cpp", "socketley/shared/crypto/nacl_box.cpp",
            "socketley/shared/crypto/noise_primitives.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_portmap"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_portmap.cpp", "socketley/shared/net/portmap_natpmp.cpp",
            "socketley/shared/net/portmap_pcp.cpp", "socketley/shared/net/portmap_upnp.cpp",
            "socketley/shared/net/ssdp.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_derp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_derp.cpp", "socketley/shared/crypto/nacl_box.cpp",
            "socketley/shared/net/derp_server.cpp", "socketley/shared/net/derp_client.cpp",
            "socketley/shared/crypto/noise_primitives.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mesh"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_mesh.cpp", "socketley/runtime/mesh/mesh_wire.cpp", "socketley/runtime/mesh/mesh_registry.cpp",
            "socketley/shared/util/base64.cpp", "socketley/shared/net/mesh_whois.cpp", "socketley/shared/persist/paths.cpp",
            "socketley/shared/persist/durable_journal.cpp", "socketley/shared/util/crc.cpp",
            "socketley/shared/loop/event_loop.cpp", "socketley/shared/net/orderly_close.cpp", "socketley/shared/loop/file_io.cpp",
            "socketley/shared/util/zstd_frame.cpp", "socketley/runtime/mesh/mesh_tailscale.cpp",
            "socketley/shared/crypto/noise_primitives.cpp", "socketley/shared/crypto/noise_handshake.cpp",
            "socketley/shared/crypto/noise_transport.cpp", "test/unit/test_wireguard.cpp",
            "socketley/shared/net/wireguard.cpp", "socketley/shared/net/tun_offload.cpp" }
    links { "crypto", "dl", "uring:static" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mesh_policy"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_mesh_policy.cpp", "socketley/runtime/mesh/mesh_policy.cpp", "socketley/shared/json/hujson.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_wg_config"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_wg_config.cpp", "socketley/shared/net/wg_config.cpp", "socketley/shared/util/base64.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_netlink"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_netlink.cpp", "socketley/shared/net/rtnl.cpp", "socketley/shared/net/wg_netlink.cpp", "socketley/shared/net/nft.cpp",
            "socketley/shared/crypto/noise_primitives.cpp" }
    links { "crypto", "dl" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_qr_code"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_qr_code.cpp", "socketley/shared/util/qr_code.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mqtt"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_mqtt.cpp", "socketley/runtime/mqtt/mqtt_codec.cpp", "socketley/runtime/mqtt/mqtt_topics.cpp",
            "socketley/runtime/mqtt/mqtt_auth.cpp", "socketley/shared/crypto/password_file.cpp", "socketley/runtime/mqtt/mqtt_broker.cpp",
            "socketley/runtime/mqtt/mqtt_broker_store.cpp", "socketley/runtime/mqtt/mqtt_routes.cpp",
            "socketley/shared/util/base64.cpp", "socketley/shared/http/http_url.cpp",
            "socketley/shared/ipc/runtime_target.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_runtime_target"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_runtime_target.cpp", "socketley/shared/ipc/runtime_target.cpp", "socketley/shared/http/http_url.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mail_more"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        ".",
        "thirdparty/doctest",
        "thirdparty/sol2",
        "thirdparty/luajit",
        "socketley",
        "sdk/include/linux"
    }

    libdirs { "thirdparty/luajit", "thirdparty/liburing" }
    links { "socketley_sdk", "luajit", "uring:static" } links(tls_libs())

    files { "test/unit/test_mail_more.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mail"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "socketley/shared/util/crc.cpp", "test/unit/test_mail.cpp", "socketley/runtime/mail/smtp_session.cpp", "socketley/runtime/mail/mail_compose.cpp",
            "socketley/runtime/mail/mail_dkim.cpp", "socketley/runtime/mail/mail_aliases.cpp",
            "socketley/runtime/mail/mail_verify.cpp", "socketley/runtime/mail/mail_arc.cpp",
            "socketley/shared/dns/wire.cpp", "socketley/runtime/mail/mail_mime.cpp", "socketley/runtime/mail/mail_html.cpp",
            "test/unit/test_mail_sieve.cpp", "socketley/runtime/mail/mail_sieve.cpp",
            "socketley/shared/util/regex.cpp",
            "socketley/shared/util/base64.cpp", "socketley/runtime/mail/mail_tls_policy.cpp",
            "socketley/shared/net/public_suffix.cpp", "socketley/shared/net/idna.cpp",
            "socketley/runtime/mail/mail_sieve_store.cpp",
            "socketley/runtime/mail/managesieve_session.cpp", "socketley/runtime/mail/imap_order.cpp",
            "socketley/shared/util/deflate.cpp", "socketley/shared/util/inflate.cpp",
            -- mail_verify asks dns_client; Release's LTO drops the unreferenced call, a Sanitize link does not.
            "socketley/shared/net/dns_client.cpp" }
    links(tls_libs())

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_db"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    links { "crypto", "dl" }

    files { "socketley/shared/util/crc.cpp", "test/unit/test_db.cpp", "socketley/runtime/db/db_doc.cpp", "socketley/runtime/db/db_schema.cpp",
        "socketley/shared/crypto/service_keys.cpp",
            "socketley/runtime/db/db_store.cpp", "socketley/shared/persist/segment_log_files.cpp", "socketley/runtime/db/db_shard.cpp",
            "socketley/shared/crypto/jws.cpp", "socketley/shared/crypto/key_file.cpp", "socketley/shared/util/base64.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_mcp"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_mcp.cpp", "socketley/runtime/mcp/mcp_protocol.cpp", "socketley/runtime/mcp/mcp_schema.cpp",
            "socketley/shared/util/regex.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

project "test_metrics_store"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_metrics_store.cpp", "socketley/runtime/metrics/metrics_chunk.cpp",
            "socketley/runtime/metrics/metrics_index.cpp", "socketley/runtime/metrics/metrics_block.cpp",
            "socketley/runtime/metrics/metrics_store.cpp", "socketley/shared/util/regex.cpp",
            "socketley/runtime/metrics/metrics_query.cpp", "socketley/runtime/metrics/metrics_promql_parse.cpp",
            "socketley/runtime/metrics/metrics_promql_eval.cpp", "socketley/runtime/metrics/metrics_text.cpp",
            "socketley/shared/util/crc.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- The metrics runtime's reader of the Prometheus text format.
project "test_metrics_text"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files { "test/unit/test_metrics_text.cpp", "socketley/runtime/metrics/metrics_text.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- The metrics runtime's PromQL over a vector-backed store with fake tiers, and its regex engine.
project "test_metrics_query"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files { "test/unit/test_metrics_query.cpp",
            "socketley/runtime/metrics/metrics_query.cpp", "socketley/runtime/metrics/metrics_promql_parse.cpp",
            "socketley/runtime/metrics/metrics_promql_eval.cpp", "socketley/shared/util/regex.cpp",
            "socketley/runtime/metrics/metrics_text.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}


-- The metrics runtime's recording and alerting rules over a real store in a temporary directory.
project "test_metrics_rules"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley",
        "test/unit"
    }

    files { "test/unit/test_metrics_rules.cpp", "socketley/runtime/metrics/metrics_rules.cpp",
            "socketley/runtime/metrics/metrics_query.cpp", "socketley/runtime/metrics/metrics_promql_parse.cpp",
            "socketley/runtime/metrics/metrics_promql_eval.cpp", "socketley/shared/util/regex.cpp",
            "socketley/runtime/metrics/metrics_text.cpp", "socketley/runtime/metrics/metrics_store.cpp",
            "socketley/runtime/metrics/metrics_chunk.cpp", "socketley/runtime/metrics/metrics_index.cpp",
            "socketley/runtime/metrics/metrics_block.cpp", "socketley/shared/util/crc.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- The metrics runtime's remote-write codec: Snappy blocks and WriteRequests.
project "test_metrics_remote"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_metrics_remote.cpp", "socketley/runtime/metrics/metrics_remote.cpp",
            "socketley/shared/util/snappy.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}

-- The runtimes' latency histogram, its bucket bounds, and the catalog's histogram families.
project "test_latency_histogram"
    kind "ConsoleApp"
    language "C++"
    cppdialect "C++latest"
    targetdir ("bin/%{cfg.buildcfg}")
    location("%{wks.location}")

    includedirs {
        "thirdparty/doctest",
        "socketley"
    }

    files { "test/unit/test_latency_histogram.cpp", "socketley/shared/runtime/metric_catalog.cpp" }

    filter "configurations:Debug"
        defines { "DEBUG" }
        symbols "On"
    filter {}

    filter "configurations:Release"
        defines { "NDEBUG" }
        optimize "Full"
    filter {}

    filter "configurations:Sanitize"
        defines { "DEBUG" }
        symbols "On"
        buildoptions { "-fsanitize=address,undefined", "-fno-omit-frame-pointer" }
        linkoptions { "-fsanitize=address,undefined" }
    filter {}
