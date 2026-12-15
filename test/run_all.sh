#!/usr/bin/env bash
# Run all socketley tests (unit + integration)
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
# Which build to test, so both halves of the suite run against the same
# binaries -- setting only SOCKETLEY_BIN would have moved the integration half
# and left the unit half on bin/Release.
SOCKETLEY_CONFIG="${SOCKETLEY_CONFIG:-Release}"
BIN_DIR="${SOCKETLEY_BIN_DIR:-$ROOT/bin/$SOCKETLEY_CONFIG}"
PASS=0; FAIL=0

# Prefer the local build over an installed socketley, because the installed one
# can be months old and the suite would report success for code that was never
# executed.
if [ -n "${SOCKETLEY_BIN:-}" ]; then
    SYS_BIN="$SOCKETLEY_BIN"
elif [ -x "$BIN_DIR/socketley" ]; then
    SYS_BIN="$BIN_DIR/socketley"
else
    SYS_BIN="$(command -v socketley 2>/dev/null)"
fi
[ -x "$SYS_BIN" ] || { echo "ERROR: socketley not found (tried \$SOCKETLEY_BIN, $BIN_DIR/, PATH)"; exit 1; }
SYS_BIN=$(readlink -f "$SYS_BIN")
echo "Testing binary: $SYS_BIN"
# A smaller quarantine, shorter stacks kept for reports and freed memory given back sooner, for the sanitizer build's
# processes, so more files fit in memory side by side; a freed block is still held back 16 MiB long in each.
[ "$SOCKETLEY_CONFIG" = Sanitize ] &&
    export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}quarantine_size_mb=16:malloc_context_size=10:allocator_release_to_os_interval_ms=500"
# A file's bound in the parallel pass: test_sqldb_load takes 642 s in Release, and a sanitized build runs tens of times slower.
SUITE_FILE_SECS=${SUITE_FILE_SECS:-$([ "$SOCKETLEY_CONFIG" = Sanitize ] && echo 2700 || echo 900)}
export SUITE_FILE_SECS

# ─── A port window of this run's own ────────────────────────────────────────
# The port window is claimed once and exported, held for the whole run so two
# suites cannot swap windows underneath each other between tests.
. "$SCRIPT_DIR/integration/lib_ports.sh"
echo "Port window:    $SL_PORT_BASE-$((SL_PORT_BASE + 1999))"

# A HOME of this run's own, because the state directory comes from HOME and a
# shared daemon started with only the socket overridden persists into the
# developer's real inventory -- and restores their was_running runtimes onto
# real ports in the middle of a test run.
# What the caller installed under their own home stays found -- python's --user packages, the Pebble the ACME tests
# default to, the compatibility clients -- since the private HOME below is for socketley's state alone.
export PYTHONUSERBASE="${PYTHONUSERBASE:-$HOME/.local}"
export PEBBLE_DIR="${PEBBLE_DIR:-$HOME/.local/share/socketley-test/acme}"
export SLT_DIR="${SLT_DIR:-$HOME/.local/share/socketley-test/sqllogictest/test}"
export SOCKETLEY_COMPAT_BIN="${SOCKETLEY_COMPAT_BIN:-$HOME/.local/share/socketley-test/compat/bin}"
SUITE_HOME=$(mktemp -d "${TMPDIR:-/tmp}/socketley-suite-home.XXXXXX") || {
    echo "ERROR: could not create a private HOME for this run"; exit 1; }
export HOME="$SUITE_HOME"

# The run-level socket is private and nothing is started on it, because one
# fixed path coupled the runs -- removed by whichever finished first, with a
# daemon on it the other run's sweep was entitled to kill.
export SOCKETLEY_SOCKET="$SUITE_HOME/suite.sock"

# Two facts together, neither sufficient alone: the executable read out of
# /proc/<pid>/exe, which an argument cannot spoof, and the port window read out
# of the environment, because two runs in one worktree share the executable and
# each sweep SIGKILLed the other's daemons.
own_daemon_pids() {
    local d p out=""
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        [ "/proc/$p/exe" -ef "$SYS_BIN" ] || continue
        # A brace group rather than a redirection on the command, because
        # redirections apply left to right and bash reports a vanished process
        # as an error this walk races by construction.
        case "$( { tr '\0' ' ' <"/proc/$p/cmdline"; } 2>/dev/null )" in
            *" daemon "*|*" daemon") ;;
            *) continue ;;
        esac
        # Not `grep -q`, because it exits at its first match and under pipefail
        # the pipeline reports 141, taking the no-match branch precisely when
        # it matched.
        { tr '\0' '\n' <"/proc/$p/environ"; } 2>/dev/null \
            | grep -x "SL_PORT_BASE=$SL_PORT_BASE" >/dev/null || continue
        out="$out $p"
    done
    printf '%s' "${out# }"
}

# Split out from the sweep so the same two facts can be used to ASK the
# question as well as to act on it -- see the per-file leak check in the
# integration loop, which needs the pids rather than their absence.
sweep_own_daemons() {
    local p
    for p in $(own_daemon_pids); do
        kill -9 "$p" 2>/dev/null || true
    done
    return 0
}

# A suite that leaves daemons behind poisons the next thing anyone measures, so
# this is the backstop for a test that dies before its own trap can run.
cleanup() {
    sweep_own_daemons
    # After the daemons are gone and never before, guarded on the name it was
    # created with so an unset value cannot turn this into rm -rf on somebody's
    # home directory.
    case "${SUITE_HOME:-}" in
        */socketley-suite-home.*) rm -rf "$SUITE_HOME" ;;
    esac
    case "${NS_ROOT:-}" in
        /tmp/socketley-ns.*) chmod -R u+rwx "$NS_ROOT" 2>/dev/null; rm -rf "$NS_ROOT" ;;
    esac
}
trap cleanup EXIT

# A file that skipped some or all of itself exits 0 like one that ran, so what it said it skipped is collected and
# named at the end instead of being counted as a pass in silence.
SKIPPED=""
FAILED=""
note_skips() {   # name, log
    local line
    line=$(grep -m1 -E '^[[:space:]]*SKIP' "$2" 2>/dev/null | sed 's/^[[:space:]]*//' | cut -c1-120)
    [ -n "$line" ] && SKIPPED="$SKIPPED$1: $line"$'\n'
    return 0
}

run_test() {
    local name="$1" log
    shift
    log=$(mktemp)
    if "$@" 2>&1 | tee "$log"; [ "${PIPESTATUS[0]}" = 0 ]; then
        PASS=$((PASS+1))
    else
        FAIL=$((FAIL+1)); FAILED="$FAILED$name"$'\n'
    fi
    note_skips "$name" "$log"
    rm -f "$log"
    echo ""
}

# The jobs suite_run_jobs ran, their output in the list's order, each red one run again alone: green alone is
# counted as passed and named at the end, since a race that load exposes is still a race.
. "$SCRIPT_DIR/lib_suite.sh"
suite_shard_ok || { echo "ERROR: SUITE_SHARD=$SUITE_SHARD is not k/n with 1 <= k <= n"; exit 1; }
[ -n "${SUITE_SHARD:-}" ] && echo "Shard:          ${SUITE_SHARD%/*} of ${SUITE_SHARD#*/}"
# The peaks this run's jobs reach, sampled throughout and kept for the next run's reservations.
MEMDIR=$(mktemp -d); export SUITE_MEM_DIR=$MEMDIR
suite_mem_sampler "$MEMDIR" & SAMPLER_PID=$!
# A run stopped by a signal ends as one that finished: its daemons swept, its namespaces gone, the peaks it saw kept.
trap 'kill "$SAMPLER_PID" 2>/dev/null; suite_save_memory "$MEMDIR"; rm -rf "$MEMDIR"; cleanup' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
NS_ROOT=""
if [ -z "${SUITE_NO_NS:-}" ] && suite_ns_ok; then
    # On what /tmp is, tmpfs or a disk, so a file's syncs cost what they cost when it runs alone.
    # SUITE_NS_TMP puts the files' /tmp elsewhere: a machine whose /tmp is a tmpfs with a quota for the user (7.8 GiB on
    # the desktop) has no room for twenty files' data side by side.
    NS_ROOT=$(mktemp -d "${SUITE_NS_TMP:-/tmp}/socketley-ns.XXXXXX")
fi
export NS_ROOT SCRIPT_DIR
ALONE_ONLY=""
report_jobs() {   # list dir
    local name cmd
    while IFS=$'\t' read -r name cmd; do
        cat "$2/$name.log" 2>/dev/null
        note_skips "$name" "$2/$name.log"
        if [ "$(cat "$2/$name.rc" 2>/dev/null)" = 0 ]; then PASS=$((PASS+1)); echo ""; continue; fi
        echo "  -- red beside others; run again alone:"
        if suite_job "$name" "$cmd" 2>&1 </dev/null; then PASS=$((PASS+1)); ALONE_ONLY="$ALONE_ONLY $name"
        else FAIL=$((FAIL+1)); FAILED="$FAILED$name"$'\n'; fi
        echo ""
    done < "$1"
}

echo "=============================="
echo " Socketley Test Suite"
echo "=============================="
echo ""

# Unit tests
echo "--- Unit Tests ---"
echo ""
# Every unit-test binary the build produced rather than a list of names,
# because a list goes stale silently -- and it globs the output directory, so a
# stale binary from a deleted project is run and now named.

# The expectation is read from premake5.lua, because a run started mid-build
# found two binaries missing and reported 172 passed and exited 0 -- a partial
# glob being the case that produces a green run rather than an obvious one.
expected_targets() {   # PREFIX -> the project names premake5.lua defines, search_unit's among them
    sed -n "s/^\(project\|search_unit\) \"\($1[A-Za-z0-9_]*\)\".*/\2/p" "$ROOT/premake5.lua"
}

# missing_targets PREFIX  -> names defined by the build but absent from BIN_DIR
missing_targets() {
    local n missing=""
    for n in $(expected_targets "$1"); do
        [ -f "$BIN_DIR/$n" ] && [ -x "$BIN_DIR/$n" ] && continue
        missing="$missing $n"
    done
    printf '%s' "${missing# }"
}

UNIT_TARGETS=$(expected_targets test_ | tr '\n' ' ')
unit_expected=$(printf '%s' "$UNIT_TARGETS" | wc -w)
unit_missing=$(missing_targets test_)
# An unreadable premake5.lua makes the expectation vacuous and would wave
# through exactly the build this check exists to stop, so it is fatal.
if [ "$unit_expected" -eq 0 ]; then
    echo "ERROR: no test_* projects found in $ROOT/premake5.lua."
    echo "       This check derives what the build owes from that file; with no"
    echo "       expectation it cannot tell a complete build from half of one."
    exit 1
fi
# Before a single test runs, because a shortfall makes every number below it
# meaningless and ten minutes of integration tests would produce a total to be
# thrown away.
if [ -n "$unit_missing" ]; then
    echo "ERROR: premake5.lua defines $unit_expected unit test targets and"
    echo "       $BIN_DIR holds fewer.  Missing:"
    for m in $unit_missing; do echo "         $m"; done
    echo "       A build that is still linking looks exactly like this: the glob"
    echo "       finds what has been written so far, every one of them passes,"
    echo "       and the run reports a smaller total as a success.  Finish the"
    echo "       build (or delete the stale directory) and run again."
    exit 1
fi
echo "  ($unit_expected unit targets defined in premake5.lua, all present)"
echo ""

unit_found=0
UNIT_JOBS=$(mktemp); UNIT_DIR=$(mktemp -d)
for t in "$BIN_DIR"/test_*; do
    [ -f "$t" ] && [ -x "$t" ] || continue
    suite_in_shard "$(basename "$t")" || continue
    unit_found=$((unit_found + 1))
    case " $UNIT_TARGETS " in
        *" $(basename "$t") "*) ;;
        *) echo "NOTE: $(basename "$t") is in $BIN_DIR but no project builds it;"
           echo "      it is run below, and what it passes says nothing about this tree." ;;
    esac
    printf '%s\t%q\n' "$(basename "$t" | sed 's/^test_//')" "$t" >> "$UNIT_JOBS"
done
# Side by side, each binary its own process with nothing shared but the machine.
suite_run_jobs "$UNIT_JOBS" "$UNIT_DIR" "$(nproc)"
report_jobs "$UNIT_JOBS" "$UNIT_DIR"
rm -rf "$UNIT_JOBS" "$UNIT_DIR"

# An empty glob would otherwise sail through this section reporting nothing
# wrong, which is how a build that produced no tests passes a test suite.
if [ "$unit_found" -eq 0 ]; then
    echo "ERROR: no unit test binaries found in $BIN_DIR"
    exit 1
fi

# ─── Fuzz corpora, replayed ─────────────────────────────────────────────────
# Not a fuzz run but a deterministic replay of each committed corpus, here for
# cost and reach rather than a single uncaught defect -- globbed with the
# corpus derived from the target's name, where a missing mapping is an error
# rather than a skip.
echo "--- Fuzz Corpus Replay ---"
echo ""
FUZZ_CORPUS_DIR="$SCRIPT_DIR/fuzz/corpus"
# The same partial-glob check as the unit section and from the same authority,
# because these link last of all and a run started mid-build loses them first.
FUZZ_TARGETS=$(expected_targets fuzz_ | tr '\n' ' ')
fuzz_expected=$(printf '%s' "$FUZZ_TARGETS" | wc -w)
fuzz_missing=$(missing_targets fuzz_)
if [ "$fuzz_expected" -eq 0 ]; then
    echo "ERROR: no fuzz_* projects found in $ROOT/premake5.lua."
    exit 1
fi
if [ -n "$fuzz_missing" ]; then
    echo "ERROR: premake5.lua defines $fuzz_expected fuzz targets and $BIN_DIR"
    echo "       holds fewer.  Missing:"
    for m in $fuzz_missing; do echo "         $m"; done
    echo "       A target that is not there replays no corpus and reports no"
    echo "       finding, which is what a target that found nothing also does."
    exit 1
fi
echo "  ($fuzz_expected fuzz targets defined in premake5.lua, all present)"
echo ""
fuzz_found=0
FUZZ_JOBS=$(mktemp); FUZZ_DIR=$(mktemp -d)
# The corpus a fuzz target replays, set in `corpus`; empty for a target this list does not name.
fuzz_corpus_of() {
    case "$1" in
        fuzz_resp)           corpus=resp ;;
        fuzz_fastcgi)        corpus=fastcgi ;;
        fuzz_ws_frame)       corpus=ws ;;
        fuzz_http_request)   corpus=http ;;
        fuzz_http_response)  corpus=httpresp ;;
        fuzz_http_codecs)    corpus=httpcodecs ;;
        fuzz_idp_upstream)   corpus=idpupstream ;;
        fuzz_cache_ops)      corpus=cache ;;
        fuzz_client_ops)     corpus=client ;;
        fuzz_server_ops)     corpus=server ;;
        fuzz_proxy_ops)      corpus=proxy ;;
        fuzz_proxy_tunnel)   corpus=proxytunnel ;;
        fuzz_event_loop)     corpus=eventloop ;;
        fuzz_lua_json)       corpus=luajson ;;
        fuzz_lua_redis_libs) corpus=luaredislibs ;;
        fuzz_raft_msg)       corpus=raftmsg ;;
        fuzz_s3_sigv4)       corpus=s3sigv4 ;;
        fuzz_bucket_policy)  corpus=bucketpolicy ;;
        fuzz_storage_parsers) corpus=storageparsers ;;
        fuzz_dns)            corpus=dns ;;
        fuzz_dns_resolver)   corpus=dnsresolver ;;
        fuzz_db)             corpus=db ;;
        fuzz_mcp)            corpus=mcp ;;
        fuzz_metrics_chunk)  corpus=metrics_chunk ;;
        fuzz_metrics_text)   corpus=metrics_text ;;
        fuzz_metrics_query)  corpus=metrics_query ;;
        fuzz_metrics_rules)  corpus=metrics_rules ;;
        fuzz_metrics_remote) corpus=metrics_remote ;;
        fuzz_metrics_statsd) corpus=metrics_statsd ;;
        fuzz_metrics_syslog) corpus=metrics_syslog ;;
        fuzz_metrics_journal) corpus=metrics_journal ;;
        fuzz_mqtt)           corpus=mqtt ;;
        fuzz_mail)           corpus=mail ;;
        fuzz_mail_sessions)  corpus=mailsessions ;;
        fuzz_h2_session)     corpus=h2session ;;
        fuzz_h2_client)      corpus=h2client ;;
        fuzz_state_json)     corpus=statejson ;;
        fuzz_edit_merge)     corpus=editmerge ;;
        fuzz_ws_reassembly)  corpus=wsreassembly ;;
        fuzz_resp_dispatch)  corpus=respdispatch ;;
        fuzz_cache_rules)    corpus=cacherules ;;
        fuzz_search_redis)   corpus=searchredis ;;
        fuzz_json_path)      corpus=jsonpath ;;
        fuzz_vset_filter)    corpus=vsetfilter ;;
        fuzz_prob)           corpus=prob ;;
        fuzz_rdb_payload)    corpus=rdbpayload ;;
        fuzz_ts_label_filter) corpus=tslabelfilter ;;
        fuzz_sieve_budget)   corpus=sievebudget ;;
        fuzz_link_mux)     corpus=tunnelmux ;;
        fuzz_noise)          corpus=noise ;;
        fuzz_netlink)        corpus=netlink ;;
        fuzz_wg_config)      corpus=wgconfig ;;
        fuzz_mesh_netmap)    corpus=meshnetmap ;;
        fuzz_kafka_request)  corpus=kafka ;;
        fuzz_stream_cluster) corpus=streamcluster ;;
        fuzz_stream_web)     corpus=streamweb ;;
        fuzz_stream_routes)  corpus=streamroutes ;;
        fuzz_decompress)     corpus=decompress ;;
        fuzz_body_coding)    corpus=bodycoding ;;
        fuzz_segment_recover) corpus=segmentlog ;;
        fuzz_protobuf_wire)  corpus=protobufwire ;;
        fuzz_worker_chan)    corpus=workerchan ;;
        fuzz_search_tokenizer) corpus=searchtokenizer ;;
        fuzz_search_filter) corpus=searchfilter ;;
        fuzz_search_query) corpus=searchquery ;;
        fuzz_search_segment) corpus=searchsegment ;;
        fuzz_search_fst) corpus=searchfst ;;
        fuzz_search_cjk_dict) corpus=searchcjkdict ;;
        fuzz_search_ts_filter) corpus=searchtsfilter ;;
        fuzz_search_edit) corpus=searchedit ;;
        fuzz_search_es_dsl) corpus=searchesdsl ;;
        fuzz_search_raft) corpus=searchraft ;;
        fuzz_ssh_cert)       corpus=sshcert ;;
        fuzz_decoders)       corpus=decoders ;;
        fuzz_doq)            corpus=doq ;;
        fuzz_doh)            corpus=doh ;;
        fuzz_dns_cache)      corpus=dnscache ;;
        fuzz_dns_filter)     corpus=dnsfilter ;;
        fuzz_shield)         corpus=shield ;;
        fuzz_dns_validator)  corpus=dnsval ;;
        fuzz_quic_endpoint)  corpus=quic ;;
        fuzz_smb2)           corpus=smb2 ;;
        fuzz_smb_server)     corpus=smbserver ;;
        fuzz_ntlmssp)        corpus=ntlmssp ;;
        fuzz_spnego)         corpus=spnego ;;
        fuzz_ndr_srvsvc)     corpus=ndrsrvsvc ;;
        fuzz_stream_config)  corpus=streamconfig ;;
        fuzz_shares_file)    corpus=sharesfile ;;
        fuzz_fs_names)       corpus=fsnames ;;
        fuzz_dav_xml)        corpus=davxml ;;
        fuzz_dns_xfr)        corpus=dnsxfr ;;
        fuzz_mdns)           corpus=mdns ;;
        fuzz_stream_txn_log) corpus=streamtxnlog ;;
        fuzz_stream_tier_manifest) corpus=streamtiermanifest ;;
        fuzz_stream_share_state) corpus=streamsharestate ;;
        fuzz_metrics_otlp)   corpus=metricsotlp ;;
        fuzz_amqp)           corpus=amqp ;;
        fuzz_nats)           corpus=nats ;;
        fuzz_sasl_scram)     corpus=sasl_scram ;;
        fuzz_sql_pg_wire_ops) corpus=sqlpgwire ;;
        fuzz_sql_pg_auth_ops) corpus=sqlpgauth ;;
        fuzz_sql_pg_server_ops) corpus=sqlpgserver ;;
        fuzz_sqldb_page_ops) corpus=sqldbpage ;;
        fuzz_sqldb_regex_ops) corpus=sqldb_regex ;;
        fuzz_sqldb_wal_ops)  corpus=sqldbwal ;;
        fuzz_sqldb_range_ops) corpus=sqldb_range ;;
        fuzz_sqldb_copy_ops) corpus=sqldb_copy ;;
        fuzz_sqldb_expr_ops) corpus=sqldb_expr ;;
        fuzz_sql_pg_logical_ops) corpus=sqlpglogical ;;
        fuzz_sql_change_event_ops) corpus=sqlchange ;;
        fuzz_sql_lex_ops)     corpus=sqllex ;;
        fuzz_sql_parse_ops)   corpus=sqlparse ;;
        fuzz_sql_my_wire_ops) corpus=sqlmywire ;;
        fuzz_sql_my_auth_ops) corpus=sqlmyauth ;;
        fuzz_sql_my_binlog_ops) corpus=sqlmybinlog ;;
        # The drives' (share_P76) and the targets that came without a line here (mesh, search, cluster).
        fuzz_cluster_ops)    corpus=clusterops ;;
        fuzz_derp)           corpus=derp ;;
        fuzz_ftp)            corpus=ftp ;;
        fuzz_ftp_session)    corpus=ftpsession ;;
        fuzz_krb5)           corpus=krb5 ;;
        fuzz_webauthn)       corpus=webauthn ;;
        fuzz_mesh_policy)    corpus=meshpolicy ;;
        fuzz_mesh_relay_note) corpus=meshrelaynote ;;
        fuzz_mesh_ts2021)    corpus=meshts2021 ;;
        fuzz_nfs4)           corpus=nfs4 ;;
        fuzz_oncrpc)         corpus=oncrpc ;;
        fuzz_overload)       corpus=overload ;;
        fuzz_portmap)        corpus=portmap ;;
        fuzz_rsync)          corpus=rsync ;;
        fuzz_search_cdc)     corpus=searchcdc ;;
        fuzz_search_documents) corpus=searchdocuments ;;
        fuzz_search_es_bulk) corpus=searchesbulk ;;
        fuzz_search_index_files) corpus=searchindexfiles ;;
        fuzz_search_rank_diff) corpus=searchrankdiff ;;
        fuzz_search_template) corpus=searchtemplate ;;
        fuzz_sftp)           corpus=sftp ;;
        fuzz_shard_wire)     corpus=shardwire ;;
        fuzz_smb_sd)         corpus=smbsd ;;
        fuzz_ssh)            corpus=ssh ;;
        fuzz_tls_hello)      corpus=tlshello ;;
        fuzz_wireguard)      corpus=wireguard ;;
        fuzz_wsd)            corpus=wsd ;;
        fuzz_xpress)         corpus=xpress ;;
        *)                   corpus= ;;
    esac
}
# Every target named before any replays, each unmapped one with the directory that looks like its corpus, so a new
# fuzzer is told in one run what to add rather than found one at a time.
unmapped=0
for t in $FUZZ_TARGETS; do
    fuzz_corpus_of "$t"
    [ -n "$corpus" ] && continue
    guess=$(n=${t#fuzz_}; for d in "$n" "${n//_/}" "${n%%_*}"; do [ -d "$FUZZ_CORPUS_DIR/$d" ] && { echo "$d"; break; }; done)
    echo "ERROR: $t has no corpus mapping in run_all.sh${guess:+; test/fuzz/corpus/$guess looks like its corpus:}"
    [ -n "$guess" ] && printf '         %-20s corpus=%s ;;\n' "$t)" "$guess"
    unmapped=$((unmapped + 1))
done
if [ "$unmapped" -gt 0 ]; then
    echo "       A target nothing replays is a target that does not run."
    exit 1
fi
for f in "$BIN_DIR"/fuzz_*; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    fname=$(basename "$f")
    suite_in_shard "$fname" || continue
    fuzz_corpus_of "$fname"
    if [ ! -d "$FUZZ_CORPUS_DIR/$corpus" ]; then
        echo "ERROR: $fname maps to corpus '$corpus', which is not in $FUZZ_CORPUS_DIR"
        exit 1
    fi
    fuzz_found=$((fuzz_found + 1))
    printf '%s\t%q %q %q %q\n' "${fname#fuzz_}_corpus" timeout 300 "$f" "$FUZZ_CORPUS_DIR/$corpus" >> "$FUZZ_JOBS"
done
suite_run_jobs "$FUZZ_JOBS" "$FUZZ_DIR" "$(nproc)"
report_jobs "$FUZZ_JOBS" "$FUZZ_DIR"
rm -rf "$FUZZ_JOBS" "$FUZZ_DIR"

if [ "$fuzz_found" -eq 0 ]; then
    echo "ERROR: no fuzz targets found in $BIN_DIR"
    exit 1
fi

# Integration tests — each file brings up its own daemon
echo "--- Integration Tests ---"
echo ""

# Anything a previous run left on this window, which can only be a daemon whose
# ports are gone but which still holds a state directory that no longer exists.
sweep_own_daemons
sleep 0.2

export BIN="$SYS_BIN"

# ─── Which file left a daemon behind ────────────────────────────────────────
# The leak question is asked after every file and attributed to the file that
# produced it, because the sweeps tidy up silently and the damage lands on
# whatever runs next -- printed rather than counted as a failure, since a
# library check that can turn 151 files red gets switched off.
LEAKED_FILES=""
check_leaked_daemons() {
    local name=$1 pids i
    pids=$(own_daemon_pids)
    [ -n "$pids" ] || return 0
    # A daemon on its way out is not a leak, so only a file that already looks
    # like it leaked pays this second of grace.
    for i in 1 2 3 4 5 6 7 8 9 10; do
        sleep 0.1
        pids=$(own_daemon_pids)
        [ -n "$pids" ] || return 0
    done
    echo "WARNING: $name left this run's daemons running: $pids"
    echo "         They hold the ports of window $SL_PORT_BASE, and every file"
    echo "         after this one runs beside them.  Killed here so the rest of"
    echo "         this run is not measuring them."
    LEAKED_FILES="$LEAKED_FILES $name"
    sweep_own_daemons
    echo ""
    return 0
}

# ─── Side by side, then alone ───────────────────────────────────────────────
# Most files bring their own daemon, HOME and port window, and spend their
# time waiting on timeouts with fifteen cores idle -- run one after another the
# pair of suites took three hours.  So those run as many at a time as there are
# free port windows, the slowest first, and each claims a window of its own
# rather than inheriting this run's; a file that shares the suite's daemon, or
# says `# suite: quiet` because it measures time, CPU or the machine's memory,
# runs alone afterwards exactly as before.  Every file's output is printed in
# glob order once the parallel pass is over, and counted the same way.
. "$SCRIPT_DIR/lib_suite.sh"
PAR_LIST=$(mktemp); SERIAL_LIST=$(mktemp); QUIET_LIST=$(mktemp); RESDIR=$(mktemp -d)
# In namespaces of its own a file needs no port window and shares no socket, so every file but a quiet one runs side
# by side, and a quiet one runs on cores of its own beside them; without, as before.
for script in "$SCRIPT_DIR"/integration/test_*.sh; do
    [ -f "$script" ] || continue
    suite_in_shard "$(basename "$script")" || continue
    # SUITE_ONLY, a file of names (test_x.sh, one a line), runs those alone of the integration files: a gate chosen by
    # content, side by side as the whole suite runs, rather than one after another.
    [ -z "${SUITE_ONLY:-}" ] || grep -qxF "$(basename "$script")" "$SUITE_ONLY" || continue
    # SUITE_SKIP names files a machine cannot measure, which its caller gives the reason for; listed with the skips.
    case " ${SUITE_SKIP:-} " in *" $(basename "$script") "*)
        PASS=$((PASS+1)); SKIPPED="$SKIPPED$(basename "$script"): SKIP: named in SUITE_SKIP"$'\n'; continue ;; esac
    # A quiet file that needs the host's own network disturbs every other one, so it runs alone after them.
    if [ -n "$NS_ROOT" ] && grep -q '^# suite: quiet' "$script" && grep -q '^# suite: host' "$script"; then
        echo "$script" >> "$SERIAL_LIST"
    elif [ -n "$NS_ROOT" ] && grep -q '^# suite: quiet' "$script"; then echo "$script" >> "$QUIET_LIST"
    elif [ -n "$NS_ROOT" ] || ! suite_wants_serial "$script"; then echo "$script" >> "$PAR_LIST"
    else echo "$script" >> "$SERIAL_LIST"; fi
done
CORES=$(nproc)
QUIET_CPUS="" MAIN_CPUS=""
if [ -n "$NS_ROOT" ] && [ "$CORES" -ge 16 ] && [ -s "$QUIET_LIST" ]; then
    QUIET_CPUS="${SUITE_QUIET_CPUS:-0-3}"
    MAIN_CPUS="${SUITE_MAIN_CPUS:-4-$((CORES - 1))}"
elif [ -s "$QUIET_LIST" ]; then
    cat "$QUIET_LIST" >> "$SERIAL_LIST"; : > "$QUIET_LIST"
fi
if [ -n "$NS_ROOT" ]; then
    # Started while the memory they need is free, rather than counted from a guess at the start.
    PAR="${SUITE_PAR:-$CORES}"
else
    PAR="${SUITE_PAR:-$(suite_free_windows)}"
    [ "$PAR" -gt "$CORES" ] && PAR=$CORES
    if [ "$SOCKETLEY_CONFIG" = Sanitize ] && [ -z "${SUITE_PAR:-}" ]; then
        MEM_PAR=$(suite_sanitize_slots)
        [ "$PAR" -gt "$MEM_PAR" ] && PAR=$MEM_PAR
    fi
fi
# Marks every process of this run, so a daemon a parallel file leaked can be
# found without the window it claimed.
export SOCKETLEY_SUITE_RUN="$SUITE_HOME"

# A file in namespaces of its own unless it needs the host's, the same in the parallel pass and when run again alone.
run_file() {   # file
    if [ -n "${NS_ROOT:-}" ] && ! grep -q '^# suite: host' "$1"; then
        bash -c '. "$1/lib_suite.sh"; suite_ns_run "$2" "$3"' _ "$SCRIPT_DIR" "$NS_ROOT" "$1"
    else
        bash "$1"
    fi
}

run_one_parallel() {   # file -> its log, exit code and seconds in RESDIR
    local f=$1 name t0 rc tries=0
    name=$(basename "$f")
    local need; need=$(suite_mem_need "$name"); suite_budget_reserve "$need"
    export SUITE_FILE_TAG="$SUITE_TAG_RUN/$name"
    t0=$(date +%s)
    # A file that counts the machine's CPUs gets all of them back, whatever cores this pass was given.
    grep -q '^# suite: all-cpus' "$f" && taskset -cp "0-$(( $(nproc --all) - 1 ))" $$ >/dev/null
    while :; do
        ( unset SL_PORT_BASE; timeout "$SUITE_FILE_SECS" bash -c 'run_file "$1"' _ "$f" ) >"$RESDIR/$name.log" 2>&1
        rc=$?
        # A window taken by a file that is still tearing down is a wait, not a
        # failure -- counted as one, it emptied the whole list in seconds.
        if [ "$rc" = 2 ] && grep -q 'no free 2000-port window' "$RESDIR/$name.log" &&
           [ "$tries" -lt 300 ]; then
            tries=$((tries + 1)); sleep 1; continue
        fi
        break
    done
    echo "$rc" > "$RESDIR/$name.rc"
    suite_mem_done "$name"
    echo $(( $(date +%s) - t0 )) > "$RESDIR/$name.secs"
    suite_budget_release "$need"
}
export -f run_file run_one_parallel suite_mem_need suite_mem_done suite_budget_held suite_budget_reserve suite_budget_release
export SUITE_MEM_RECORD SUITE_BUDGET_FILE
export RESDIR

if [ "$PAR" -gt 1 ]; then
    echo "  ($(wc -l < "$PAR_LIST") files $PAR at a time${QUIET_CPUS:+, $(wc -l < "$QUIET_LIST") quiet ones one at a time on cores $QUIET_CPUS}${NS_ROOT:+, each in namespaces of its own}, $(wc -l < "$SERIAL_LIST") alone after them)"
    echo ""
    if [ -n "$QUIET_CPUS" ]; then
        suite_longest_first "$QUIET_LIST" | taskset -c "$QUIET_CPUS" xargs -d '\n' -n1 -P1 bash -c 'run_one_parallel "$1"' _ &
        quiet_pid=$!
        suite_longest_first "$PAR_LIST" | taskset -c "$MAIN_CPUS" xargs -d '\n' -n1 -P"$PAR" bash -c 'run_one_parallel "$1"' _
        wait "$quiet_pid"
    else
        suite_longest_first "$PAR_LIST" | xargs -d '\n' -n1 -P"$PAR" bash -c 'run_one_parallel "$1"' _
    fi
    # A file red beside others and green alone is load, not this tree -- but it
    # is named at the end, because a race that load exposes is still a race.
    # Every file run inside a loop that reads its list from stdin gets /dev/null, since one that reads stdin (ssh
    # does) ate the rest of the list: nineteen files went unreported and uncounted behind test_tunnel_forward.
    while IFS= read -r script; do
        name=$(basename "$script")
        cat "$RESDIR/$name.log" 2>/dev/null
        note_skips "$name" "$RESDIR/$name.log"
        if [ "$(cat "$RESDIR/$name.rc" 2>/dev/null)" = 0 ]; then PASS=$((PASS+1)); echo ""; continue; fi
        echo "  -- red beside $PAR others; run again alone:"
        if run_file "$script" 2>&1 </dev/null; then PASS=$((PASS+1)); ALONE_ONLY="$ALONE_ONLY $name"
        else FAIL=$((FAIL+1)); FAILED="$FAILED$name"$'\n'; fi
        echo ""
    done < <(sort "$PAR_LIST" "$QUIET_LIST")
    # What a parallel file left running, found by this run's mark.
    for d in /proc/[0-9]*; do
        p=${d#/proc/}
        [ "/proc/$p/exe" -ef "$SYS_BIN" ] || continue
        { tr '\0' '\n' <"/proc/$p/environ"; } 2>/dev/null \
            | grep -x "SOCKETLEY_SUITE_RUN=$SUITE_HOME" >/dev/null || continue
        echo "WARNING: a parallel file left pid $p running; killed"
        kill -9 "$p" 2>/dev/null || true
    done
else
    cat "$PAR_LIST" "$QUIET_LIST" >> "$SERIAL_LIST"
fi

while IFS= read -r script; do
    name=$(basename "$script" .sh)
    t0=$(date +%s)
    run_test "$name" bash "$script" </dev/null
    echo $(( $(date +%s) - t0 )) > "$RESDIR/$name.sh.secs"
    check_leaked_daemons "$name"
done < <(sort "$SERIAL_LIST")
suite_save_durations "$RESDIR"
rm -rf "$PAR_LIST" "$SERIAL_LIST" "$QUIET_LIST" "$RESDIR"

if [ -n "$LEAKED_FILES" ]; then
    echo "─── files that left a daemon running ──────────────────────────────"
    for f in $LEAKED_FILES; do echo "    $f"; done
    echo "    Each of these ran its cleanup and its daemon survived it.  The"
    echo "    usual cause is a variable the trap needs being assigned inside a"
    echo "    command substitution or another subshell, where it dies with the"
    echo "    subshell -- see the comment at the top of run_arm() in"
    echo "    integration/test_cache_publish_subscriber_reachable.sh."
    echo ""
fi

# Did anything drive the run-level socket, which nothing should, and is named
# rather than ignored -- because a test sharing a daemon is how this suite used
# to delete runtimes it never created.
if [ -e "$SOCKETLEY_SOCKET" ]; then
    echo "WARNING: a test used this run's fallback socket, $SOCKETLEY_SOCKET."
    echo "         Every file here is supposed to isolate before its first CLI"
    echo "         command; one of them did not, and shared a daemon with"
    echo "         whichever files ran around it."
    echo ""
fi

if [ -n "${ALONE_ONLY:-}" ]; then
    echo "─── green only when run alone ─────────────────────────────────────"
    for f in $ALONE_ONLY; do echo "    $f"; done
    echo "    Each failed beside the parallel pass and passed on its own.  Counted"
    echo "    as passed; read each one's first log above before calling it load."
    echo ""
fi

if [ -n "$SKIPPED" ]; then
    echo "─── files that skipped something ──────────────────────────────────"
    printf '%s' "$SKIPPED" | sed 's/^/    /'
    echo "    Counted as passed, since each ran what it could; what it could not is"
    echo "    a missing tool or permission on this machine, and the line says which."
    echo ""
fi

if [ -n "$FAILED" ]; then
    echo "─── failed ────────────────────────────────────────────────────────"
    printf '%s' "$FAILED" | sed 's/^/    /'
    echo ""
fi

echo "=============================="
echo " Summary: $PASS passed, $FAIL failed"
echo "=============================="

exit "$FAIL"
