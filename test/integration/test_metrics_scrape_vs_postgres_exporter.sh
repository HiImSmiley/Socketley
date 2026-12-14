#!/usr/bin/env bash
# suite: isolated -- its own daemon, socket, port window, Postgres and MySQL
# Integration test: a metrics runtime's --scrape lines that name a database (plan sql_P60 6.26, P2): postgres:// against
# a real Postgres, its series compared with the names and labels postgres_exporter 0.21.1 wrote for Postgres 18 with
# its default collectors; mysql:// against a real MySQL and against a sql runtime on MySQL's protocol whose user signs
# in by MariaDB's client_ed25519; query= lines, credentials= and a password that is wrong.
#
# ─── WHAT EACH ASSERTION WOULD CATCH ────────────────────────────────────────
#
#   * a series postgres_exporter writes that the scrape does not, or one under another name or other labels
#   * a setting not converted to seconds or bytes as the exporter converts it, or under its unconverted name
#   * pg_up or mysql_up 1 for a server that refused the sign-in, or the scrape itself counted down for it
#   * a credentials file others may read taken, a password in the url taken
#   * a query= line's numeric column not a gauge, its text column not a label
#   * MySQL's caching_sha2_password full path over the RSA key or over TLS broken, SHOW GLOBAL STATUS's Com_* not
#     mysql_global_status_commands_total{command}
#   * a sql runtime's ed25519 account let in without the signature, or not asked for client_ed25519 at all
set -uo pipefail

BIN="${BIN:-$(dirname "$0")/../../bin/Release/socketley}"
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib_ports.sh"
. "$HERE/lib_daemon.sh"
. "$HERE/lib_sql.sh"
. "$HERE/lib_mysql.sh"

# The exporter's snapshot was taken on Postgres 18; its settings are compared on 18 alone.
SQL_PG_VERSION=${SQL_PG_VERSION:-18}
[ -x "/usr/lib/postgresql/$SQL_PG_VERSION/bin/postgres" ] || SQL_PG_VERSION=""
export SQL_PG_VERSION

daemon_isolate metrics_scrape_db
T="$SOCKETLEY_TMPD"
PM=$((SL_PORT_BASE + 2010)); PG=$((SL_PORT_BASE + 2011)); MY=$((SL_PORT_BASE + 2012)); PS=$((SL_PORT_BASE + 2013))
PASS=0; FAIL=0; TOTAL=0
ok()  { TOTAL=$((TOTAL+1))
        if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  PASS: $3"
        else FAIL=$((FAIL+1)); echo "  FAIL [$3]: got '$1', want '$2'"; fi; }
trap 'kill ${IDLE:-} 2>/dev/null; my_stop; pg_stop; daemon_stop' EXIT

echo "=== Integration: --scrape postgres:// and mysql:// as postgres_exporter and mysqld_exporter ==="
pg_start "$PG" || { echo "  SKIP: no Postgres to scrape"; exit 0; }
pg_sql "CREATE ROLE monitor LOGIN PASSWORD 'mon-pw'; GRANT pg_monitor TO monitor" >/dev/null
printf 'mon-pw\n' > "$T/mon.creds"; chmod 600 "$T/mon.creds"
printf 'wrong\n' > "$T/bad.creds"; chmod 600 "$T/bad.creds"
printf 'mon-pw\n' > "$T/open.creds"; chmod 644 "$T/open.creds"
printf '# name SQL\nkinds SELECT %s AS kind, 2 AS n, 1.5 AS ratio\n' "'a'" > "$T/q"
cat > "$T/scrape" <<EOF
pg  postgres://monitor@127.0.0.1:$PG/postgres?sslmode=disable credentials=$T/mon.creds query=$T/q every=1s
bad postgres://monitor@127.0.0.1:$PG/postgres?sslmode=disable credentials=$T/bad.creds every=1s
EOF
daemon_start "$BIN"
# A session waiting in pg_sleep with no application_name, as in the exporter's snapshot, so wait_event has a value.
pg_sql "SET application_name = ''; SELECT pg_sleep(120)" >/dev/null 2>&1 &
IDLE=$!

printf 'x postgres://monitor@127.0.0.1:%s/postgres credentials=%s\n' "$PG" "$T/open.creds" > "$T/open"
out=$("$BIN" create metrics m0 -p "$PM" --scrape "$T/open" 2>&1); rc=$?
ok "$rc$(grep -c 'chmod 600' <<<"$out")" "11" "a credentials file others may read is refused"
"$BIN" remove m0 >/dev/null 2>&1
printf 'x postgres://monitor:mon-pw@127.0.0.1:%s/postgres\n' "$PG" > "$T/inurl"
out=$("$BIN" create metrics m0 -p "$PM" --scrape "$T/inurl" 2>&1); rc=$?
ok "$rc$(grep -c 'credentials=' <<<"$out")" "11" "a password in the url is refused, credentials= named"
"$BIN" remove m0 >/dev/null 2>&1

"$BIN" create metrics m -p "$PM" --every 1s --scrape "$T/scrape" -s >/dev/null 2>&1 ||
    { echo "  FATAL: create metrics: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
Q() { curl -s --data-urlencode "$2" "http://127.0.0.1:$PM$1"; }
val() { Q /api/v1/query "query=$1" | python3 -c 'import sys,json; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "-")'; }
for i in $(seq 1 100); do [ "$(val 'pg_up{job="pg"}')" = 1 ] && [ "$(val 'pg_up{job="bad"}')" = 0 ] && break; sleep 0.2; done

ok "$(val 'pg_up{job="pg"}')" "1" "pg_up 1 for the server that signs the monitor in"
ok "$(val 'pg_up{job="bad"}') $(val 'up{job="bad"}')" "0 1" "a wrong password: pg_up 0, the scrape itself up, as with the exporter"
ok "$("$BIN" m targets 2>/dev/null | grep -c '^bad.*28P01\|^bad.*password')" "1" "targets says why bad's server did not answer"
ok "$(val 'kinds_n{job="pg",kind="a"}') $(val 'kinds_ratio{job="pg",kind="a"}')" "2 1.5" \
   "a query= line: its numeric columns gauges, its text column a label"
ok "$(val 'pg_settings_shared_buffers_bytes{job="pg"}') $(val 'pg_settings_checkpoint_timeout_seconds{job="pg"}') $(val 'pg_settings_fsync{job="pg"}')" \
   "33554432 300 0" "settings in bytes and seconds as the exporter converts them, a bool as 0 or 1"

# Every family and its label names, the instance and job a scrape adds left out.
SERIES=$(Q /api/v1/series 'match[]={job="pg"}' | python3 -c '
import sys, json
fam = {}
for s in json.load(sys.stdin)["data"]:
    n = s["__name__"]
    if n.startswith(("up", "scrape_", "kinds_")):
        continue
    fam.setdefault(n, set()).update(k for k in s if k not in ("__name__", "instance", "job"))
for n in sorted(fam):
    print(n + ":" + " ".join(sorted(fam[n])))')

WANT_FAMILIES=$(cat <<'EOF'
pg_database_connection_limit:datname
pg_database_size_bytes:datname
pg_exporter_last_scrape_duration_seconds:
pg_exporter_last_scrape_error:
pg_exporter_scrapes_total:
pg_locks_count:datname mode
pg_replication_is_replica:
pg_replication_lag_seconds:
pg_replication_last_replay_seconds:
pg_roles_connection_limit:rolname
pg_scrape_collector_duration_seconds:collector
pg_scrape_collector_success:collector
pg_stat_activity_count:backend_type datname state usename wait_event wait_event_type
pg_stat_activity_max_tx_duration:backend_type datname state usename wait_event wait_event_type
pg_stat_archiver_archived_count:
pg_stat_archiver_failed_count:
pg_stat_bgwriter_buffers_alloc_total:
pg_stat_bgwriter_buffers_clean_total:
pg_stat_bgwriter_maxwritten_clean_total:
pg_stat_bgwriter_stats_reset_total:
pg_stat_database_active_time_seconds_total:datid datname
pg_stat_database_blk_read_time:datid datname
pg_stat_database_blk_write_time:datid datname
pg_stat_database_blks_hit:datid datname
pg_stat_database_blks_read:datid datname
pg_stat_database_conflicts:datid datname
pg_stat_database_conflicts_confl_active_logicalslot:datid datname server
pg_stat_database_conflicts_confl_bufferpin:datid datname server
pg_stat_database_conflicts_confl_deadlock:datid datname server
pg_stat_database_conflicts_confl_lock:datid datname server
pg_stat_database_conflicts_confl_snapshot:datid datname server
pg_stat_database_conflicts_confl_tablespace:datid datname server
pg_stat_database_deadlocks:datid datname
pg_stat_database_numbackends:datid datname
pg_stat_database_stats_reset:datid datname
pg_stat_database_temp_bytes:datid datname
pg_stat_database_temp_files:datid datname
pg_stat_database_tup_deleted:datid datname
pg_stat_database_tup_fetched:datid datname
pg_stat_database_tup_inserted:datid datname
pg_stat_database_tup_returned:datid datname
pg_stat_database_tup_updated:datid datname
pg_stat_database_xact_commit:datid datname
pg_stat_database_xact_rollback:datid datname
pg_static:server short_version version
pg_up:
pg_wal_segments:
pg_wal_size_bytes:
EOF
)
WANT_SETTINGS=$(cat <<'EOF'
pg_settings_allow_alter_system pg_settings_allow_in_place_tablespaces pg_settings_allow_system_table_mods
pg_settings_archive_timeout_seconds pg_settings_array_nulls pg_settings_authentication_timeout_seconds
pg_settings_autovacuum pg_settings_autovacuum_analyze_scale_factor pg_settings_autovacuum_analyze_threshold
pg_settings_autovacuum_freeze_max_age pg_settings_autovacuum_max_workers
pg_settings_autovacuum_multixact_freeze_max_age pg_settings_autovacuum_naptime_seconds
pg_settings_autovacuum_vacuum_cost_delay_seconds pg_settings_autovacuum_vacuum_cost_limit
pg_settings_autovacuum_vacuum_insert_scale_factor pg_settings_autovacuum_vacuum_insert_threshold
pg_settings_autovacuum_vacuum_max_threshold pg_settings_autovacuum_vacuum_scale_factor
pg_settings_autovacuum_vacuum_threshold pg_settings_autovacuum_work_mem_bytes pg_settings_autovacuum_worker_slots
pg_settings_backend_flush_after_bytes pg_settings_bgwriter_delay_seconds pg_settings_bgwriter_flush_after_bytes
pg_settings_bgwriter_lru_maxpages pg_settings_bgwriter_lru_multiplier pg_settings_block_size pg_settings_bonjour
pg_settings_check_function_bodies pg_settings_checkpoint_completion_target pg_settings_checkpoint_flush_after_bytes
pg_settings_checkpoint_timeout_seconds pg_settings_checkpoint_warning_seconds
pg_settings_client_connection_check_interval_seconds pg_settings_commit_delay pg_settings_commit_siblings
pg_settings_commit_timestamp_buffers_bytes pg_settings_cpu_index_tuple_cost pg_settings_cpu_operator_cost
pg_settings_cpu_tuple_cost pg_settings_cursor_tuple_fraction pg_settings_data_checksums
pg_settings_data_directory_mode pg_settings_data_sync_retry pg_settings_deadlock_timeout_seconds
pg_settings_debug_assertions pg_settings_debug_discard_caches pg_settings_debug_pretty_print
pg_settings_debug_print_parse pg_settings_debug_print_plan pg_settings_debug_print_rewritten
pg_settings_default_statistics_target pg_settings_default_transaction_deferrable
pg_settings_default_transaction_read_only pg_settings_effective_cache_size_bytes pg_settings_effective_io_concurrency
pg_settings_enable_async_append pg_settings_enable_bitmapscan pg_settings_enable_distinct_reordering
pg_settings_enable_gathermerge pg_settings_enable_group_by_reordering pg_settings_enable_hashagg
pg_settings_enable_hashjoin pg_settings_enable_incremental_sort pg_settings_enable_indexonlyscan
pg_settings_enable_indexscan pg_settings_enable_material pg_settings_enable_memoize pg_settings_enable_mergejoin
pg_settings_enable_nestloop pg_settings_enable_parallel_append pg_settings_enable_parallel_hash
pg_settings_enable_partition_pruning pg_settings_enable_partitionwise_aggregate pg_settings_enable_partitionwise_join
pg_settings_enable_presorted_aggregate pg_settings_enable_self_join_elimination pg_settings_enable_seqscan
pg_settings_enable_sort pg_settings_enable_tidscan pg_settings_escape_string_warning pg_settings_event_triggers
pg_settings_exit_on_error pg_settings_extra_float_digits pg_settings_from_collapse_limit pg_settings_fsync
pg_settings_full_page_writes pg_settings_geqo pg_settings_geqo_effort pg_settings_geqo_generations
pg_settings_geqo_pool_size pg_settings_geqo_seed pg_settings_geqo_selection_bias pg_settings_geqo_threshold
pg_settings_gin_fuzzy_search_limit pg_settings_gin_pending_list_limit_bytes pg_settings_gss_accept_delegation
pg_settings_hash_mem_multiplier pg_settings_hot_standby pg_settings_hot_standby_feedback
pg_settings_huge_page_size_bytes pg_settings_idle_in_transaction_session_timeout_seconds
pg_settings_idle_replication_slot_timeout_seconds pg_settings_idle_session_timeout_seconds
pg_settings_ignore_checksum_failure pg_settings_ignore_invalid_pages pg_settings_ignore_system_indexes
pg_settings_in_hot_standby pg_settings_integer_datetimes pg_settings_io_combine_limit_bytes
pg_settings_io_max_combine_limit_bytes pg_settings_io_max_concurrency pg_settings_io_workers pg_settings_jit
pg_settings_jit_above_cost pg_settings_jit_debugging_support pg_settings_jit_dump_bitcode pg_settings_jit_expressions
pg_settings_jit_inline_above_cost pg_settings_jit_optimize_above_cost pg_settings_jit_profiling_support
pg_settings_jit_tuple_deforming pg_settings_join_collapse_limit pg_settings_krb_caseins_users
pg_settings_lo_compat_privileges pg_settings_lock_timeout_seconds pg_settings_log_autovacuum_min_duration_seconds
pg_settings_log_checkpoints pg_settings_log_disconnections pg_settings_log_duration pg_settings_log_executor_stats
pg_settings_log_file_mode pg_settings_log_hostname pg_settings_log_lock_failures pg_settings_log_lock_waits
pg_settings_log_min_duration_sample_seconds pg_settings_log_min_duration_statement_seconds
pg_settings_log_parameter_max_length_bytes pg_settings_log_parameter_max_length_on_error_bytes
pg_settings_log_parser_stats pg_settings_log_planner_stats pg_settings_log_recovery_conflict_waits
pg_settings_log_replication_commands pg_settings_log_rotation_age_seconds pg_settings_log_rotation_size_bytes
pg_settings_log_startup_progress_interval_seconds pg_settings_log_statement_sample_rate
pg_settings_log_statement_stats pg_settings_log_temp_files_bytes pg_settings_log_transaction_sample_rate
pg_settings_log_truncate_on_rotation pg_settings_logging_collector pg_settings_logical_decoding_work_mem_bytes
pg_settings_maintenance_io_concurrency pg_settings_maintenance_work_mem_bytes
pg_settings_max_active_replication_origins pg_settings_max_connections pg_settings_max_files_per_process
pg_settings_max_function_args pg_settings_max_identifier_length pg_settings_max_index_keys
pg_settings_max_locks_per_transaction pg_settings_max_logical_replication_workers pg_settings_max_notify_queue_pages
pg_settings_max_parallel_apply_workers_per_subscription pg_settings_max_parallel_maintenance_workers
pg_settings_max_parallel_workers pg_settings_max_parallel_workers_per_gather pg_settings_max_pred_locks_per_page
pg_settings_max_pred_locks_per_relation pg_settings_max_pred_locks_per_transaction
pg_settings_max_prepared_transactions pg_settings_max_replication_slots pg_settings_max_slot_wal_keep_size_bytes
pg_settings_max_stack_depth_bytes pg_settings_max_standby_archive_delay_seconds
pg_settings_max_standby_streaming_delay_seconds pg_settings_max_sync_workers_per_subscription
pg_settings_max_wal_senders pg_settings_max_wal_size_bytes pg_settings_max_worker_processes
pg_settings_md5_password_warnings pg_settings_min_dynamic_shared_memory_bytes
pg_settings_min_parallel_index_scan_size_bytes pg_settings_min_parallel_table_scan_size_bytes
pg_settings_min_wal_size_bytes pg_settings_multixact_member_buffers_bytes pg_settings_multixact_offset_buffers_bytes
pg_settings_notify_buffers_bytes pg_settings_num_os_semaphores pg_settings_parallel_leader_participation
pg_settings_parallel_setup_cost pg_settings_parallel_tuple_cost pg_settings_port pg_settings_post_auth_delay_seconds
pg_settings_pre_auth_delay_seconds pg_settings_quote_all_identifiers pg_settings_random_page_cost
pg_settings_recovery_min_apply_delay_seconds pg_settings_recovery_target_inclusive
pg_settings_recursive_worktable_factor pg_settings_remove_temp_files_after_crash pg_settings_reserved_connections
pg_settings_restart_after_crash pg_settings_row_security pg_settings_scram_iterations pg_settings_segment_size_bytes
pg_settings_send_abort_for_crash pg_settings_send_abort_for_kill pg_settings_seq_page_cost
pg_settings_serializable_buffers_bytes pg_settings_server_version_num pg_settings_shared_buffers_bytes
pg_settings_shared_memory_size_bytes pg_settings_shared_memory_size_in_huge_pages pg_settings_ssl
pg_settings_ssl_passphrase_command_supports_reload pg_settings_ssl_prefer_server_ciphers
pg_settings_standard_conforming_strings pg_settings_statement_timeout_seconds pg_settings_subtransaction_buffers_bytes
pg_settings_summarize_wal pg_settings_superuser_reserved_connections pg_settings_sync_replication_slots
pg_settings_synchronize_seqscans pg_settings_syslog_sequence_numbers pg_settings_syslog_split_messages
pg_settings_tcp_keepalives_count pg_settings_tcp_keepalives_idle_seconds pg_settings_tcp_keepalives_interval_seconds
pg_settings_tcp_user_timeout_seconds pg_settings_temp_buffers_bytes pg_settings_temp_file_limit_bytes
pg_settings_trace_connection_negotiation pg_settings_trace_notify pg_settings_trace_sort pg_settings_track_activities
pg_settings_track_activity_query_size_bytes pg_settings_track_commit_timestamp pg_settings_track_cost_delay_timing
pg_settings_track_counts pg_settings_track_io_timing pg_settings_track_wal_io_timing
pg_settings_transaction_buffers_bytes pg_settings_transaction_deferrable pg_settings_transaction_read_only
pg_settings_transaction_timeout_seconds pg_settings_transform_null_equals pg_settings_unix_socket_permissions
pg_settings_update_process_title pg_settings_vacuum_buffer_usage_limit_bytes pg_settings_vacuum_cost_delay_seconds
pg_settings_vacuum_cost_limit pg_settings_vacuum_cost_page_dirty pg_settings_vacuum_cost_page_hit
pg_settings_vacuum_cost_page_miss pg_settings_vacuum_failsafe_age pg_settings_vacuum_freeze_min_age
pg_settings_vacuum_freeze_table_age pg_settings_vacuum_max_eager_freeze_failure_rate
pg_settings_vacuum_multixact_failsafe_age pg_settings_vacuum_multixact_freeze_min_age
pg_settings_vacuum_multixact_freeze_table_age pg_settings_vacuum_truncate pg_settings_wal_block_size
pg_settings_wal_buffers_bytes pg_settings_wal_decode_buffer_size_bytes pg_settings_wal_init_zero
pg_settings_wal_keep_size_bytes pg_settings_wal_log_hints pg_settings_wal_receiver_create_temp_slot
pg_settings_wal_receiver_status_interval_seconds pg_settings_wal_receiver_timeout_seconds pg_settings_wal_recycle
pg_settings_wal_retrieve_retry_interval_seconds pg_settings_wal_segment_size_bytes
pg_settings_wal_sender_timeout_seconds pg_settings_wal_skip_threshold_bytes pg_settings_wal_summary_keep_time_seconds
pg_settings_wal_writer_delay_seconds pg_settings_wal_writer_flush_after_bytes pg_settings_work_mem_bytes
pg_settings_zero_damaged_pages
EOF
)
missing=$(comm -23 <(sort <<<"$WANT_FAMILIES") <(grep -v '^pg_settings_' <<<"$SERIES" | sort))
extra=$(comm -13 <(sort <<<"$WANT_FAMILIES") <(grep -v '^pg_settings_' <<<"$SERIES" | sort))
ok "$missing" "" "every series postgres_exporter writes, by name and label names (missing ones listed)"
ok "$extra" "" "no series the exporter does not write, nor other labels (extra ones listed)"
if "$(pg_bin)/postgres" --version 2>/dev/null | grep -q ' 18\.'; then
    ok "$(comm -3 <(tr ' ' '\n' <<<"$WANT_SETTINGS" | grep . | sort) <(grep '^pg_settings_' <<<"$SERIES" | cut -d: -f1 | sort) | tr -d '\t' | tr '\n' ' ')" \
       "" "Postgres 18's settings under the exporter's names, the same set (differences listed)"
else
    echo "  NOTE: the settings set is compared on Postgres 18 alone; this is $(pg_bin)"
fi

# ── MySQL: a real server, then a sql runtime on MySQL's protocol with an ed25519 account ──
if my_start mysql "$MY"; then
    # Two accounts, so the one without TLS is never in the server's cache from a sign-in over TLS and takes the full path.
    my_user mysql mon mon-pw
    my_user mysql monrsa mon-pw
    printf 'mon-pw\n' > "$T/my.creds"; chmod 600 "$T/my.creds"
    cat >> "$T/scrape" <<EOF
my    mysql://monrsa@127.0.0.1:$MY?sslmode=disable credentials=$T/my.creds every=1s
mytls mysql://mon@127.0.0.1:$MY credentials=$T/my.creds every=1s
EOF
    for i in $(seq 1 100); do [ "$(val 'mysql_up{job="mytls"}')" = 1 ] && [ "$(val 'mysql_up{job="my"}')" = 1 ] && break; sleep 0.2; done
    ok "$(val 'mysql_up{job="my"}') $(val 'mysql_up{job="mytls"}')" "1 1" \
       "caching_sha2_password's full path over the server's RSA key, and over TLS"
    ok "$(val 'mysql_global_variables_max_connections{job="my"}')" "$(my_sql mysql 'SELECT @@max_connections')" \
       "SHOW GLOBAL VARIABLES as mysql_global_variables_*"
    ok "$(val 'mysql_global_status_commands_total{job="my",command="select"}' | grep -cE '^[0-9]+$')" "1" \
       "Com_select as mysql_global_status_commands_total{command=select}"
    ok "$(Q /api/v1/series 'match[]=mysql_version_info{job="my"}' | grep -c '"version":"8\.')" "1" "mysql_version_info names the version"
else
    echo "  NOTE: no MySQL server installed; its rows did not run"
fi

sql_users "$T/users" app app-pw --admin
printf 'ed-pw\n' | "$BIN" sql passwd "$T/users" ed --ed25519 >/dev/null 2>&1
chmod 600 "$T/users"
ok "$(grep -c '^ed:.* ed25519=[A-Za-z0-9+/]\{43\}$' "$T/users")" "1" "sql passwd --ed25519 writes the public key as MariaDB keeps it"
"$BIN" create sql s -p "$PS" --protocol mysql --users "$T/users" --dir "$T/s" -s >/dev/null 2>&1 ||
    { echo "  FATAL: create sql: $(tail -3 "$SOCKETLEY_DLOG")"; exit 2; }
printf 'ed-pw\n' > "$T/ed.creds"; chmod 600 "$T/ed.creds"
printf 'wrong\n' > "$T/edbad.creds"; chmod 600 "$T/edbad.creds"
printf 'one SELECT 1 AS v\n' > "$T/q1"
cat >> "$T/scrape" <<EOF
ed    mysql://ed@127.0.0.1:$PS?sslmode=disable credentials=$T/ed.creds query=$T/q1 every=1s
edbad mysql://ed@127.0.0.1:$PS?sslmode=disable credentials=$T/edbad.creds query=$T/q1 every=1s
EOF
for i in $(seq 1 100); do [ "$(val 'one_v{job="ed"}')" = 1 ] && [ "$(val 'mysql_up{job="edbad"}')" = 0 ] && break; sleep 0.2; done
ok "$(val 'one_v{job="ed"}') $(val 'mysql_up{job="ed"}')" "1 1" "an ed25519 account signs in by client_ed25519 and its query answers"
ok "$(val 'mysql_up{job="edbad"}') $(val 'one_v{job="edbad"}')" "0 -" "a wrong password's signature is refused"
if command -v mysql >/dev/null; then
    ok "$(timeout 20 mysql --no-defaults -h127.0.0.1 -P"$PS" -ued -ped-pw --ssl-mode=DISABLED -N -B -e 'SELECT 1' 2>&1 |
          grep -c client_ed25519)" "1" "the server asks a client of the account for client_ed25519"
fi

echo ""
echo "=== Results: $PASS/$TOTAL passed ==="
[ "$FAIL" -eq 0 ]
