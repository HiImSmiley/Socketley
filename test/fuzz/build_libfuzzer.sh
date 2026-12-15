#!/usr/bin/env bash
# clang is used here and only here, because libFuzzer is a clang feature and
# GCC has no equivalent, while the shipped binary is still GCC's -- with the
# GCC replay driver kept as a floor for machines with no clang and
# REQUIRE_LIBFUZZER=1 so a silent fallback cannot pass as a real run (exit 0
# built, 1 unavailable, 2 build failed); MemorySanitizer is deliberately
# absent, because it needs every dependency rebuilt under it and LuaJIT is
# hand-written assembly it cannot instrument at all.

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/bin/fuzz-libfuzzer"
REQUIRE="${REQUIRE_LIBFUZZER:-0}"

# All nine by default, narrowed by the per-push CI job to the five cheap ones
# because the SDK-linking targets drag in fifteen translation units -- and
# narrowing is always the caller's explicit decision, never a target dropped
# because building it failed.
ALL_TARGETS="fuzz_resp fuzz_ws_frame fuzz_cache_ops fuzz_http_response fuzz_event_loop fuzz_http_request fuzz_server_ops fuzz_client_ops fuzz_proxy_ops fuzz_raft_msg fuzz_s3_sigv4 fuzz_bucket_policy fuzz_dns fuzz_dns_resolver fuzz_dns_cache fuzz_dns_filter fuzz_shield fuzz_dns_validator fuzz_mdns fuzz_dns_xfr fuzz_db fuzz_metrics_text fuzz_metrics_statsd fuzz_metrics_query fuzz_metrics_rules fuzz_metrics_remote fuzz_metrics_syslog fuzz_metrics_journal fuzz_mqtt fuzz_mail fuzz_proxy_tunnel fuzz_link_mux fuzz_noise fuzz_netlink fuzz_wg_config fuzz_mesh_netmap fuzz_tls_hello fuzz_mesh_relay_note fuzz_wireguard fuzz_mesh_ts2021 fuzz_derp fuzz_portmap fuzz_mesh_policy fuzz_ssh_cert fuzz_metrics_chunk fuzz_mcp fuzz_http_codecs fuzz_fastcgi fuzz_lua_json fuzz_lua_redis_libs fuzz_storage_parsers fuzz_ftp_session fuzz_mail_sessions fuzz_h2_session fuzz_sieve_budget fuzz_state_json fuzz_json_path fuzz_vset_filter fuzz_prob fuzz_ts_label_filter fuzz_cache_rules fuzz_edit_merge fuzz_ws_reassembly fuzz_resp_dispatch fuzz_decoders fuzz_kafka_request fuzz_stream_config fuzz_stream_web fuzz_stream_routes fuzz_decompress fuzz_smb2 fuzz_smb_server fuzz_ndr_srvsvc fuzz_ntlmssp fuzz_shares_file fuzz_fs_names fuzz_dav_xml fuzz_spnego fuzz_protobuf_wire fuzz_worker_chan fuzz_quic_endpoint fuzz_doq fuzz_doh fuzz_h2_client fuzz_search_tokenizer fuzz_search_filter fuzz_search_query fuzz_search_segment fuzz_search_fst fuzz_search_cjk_dict fuzz_search_ts_filter fuzz_search_es_dsl fuzz_search_raft fuzz_search_edit fuzz_body_coding fuzz_search_rank_diff fuzz_search_cdc fuzz_search_documents fuzz_search_index_files fuzz_search_es_bulk fuzz_search_template fuzz_amqp fuzz_stream_cluster fuzz_metrics_otlp fuzz_nats fuzz_sasl_scram fuzz_sql_pg_auth_ops fuzz_sql_pg_server_ops fuzz_sqldb_page_ops fuzz_sqldb_regex_ops fuzz_sqldb_wal_ops fuzz_sqldb_copy_ops fuzz_sqldb_expr_ops fuzz_sqldb_range_ops fuzz_sql_pg_wire_ops fuzz_sql_lex_ops fuzz_sql_parse_ops fuzz_sql_my_wire_ops fuzz_sql_my_auth_ops fuzz_sql_my_binlog_ops fuzz_sql_pg_logical_ops fuzz_sql_change_event_ops fuzz_segment_recover fuzz_overload fuzz_cluster_ops fuzz_oncrpc fuzz_wsd fuzz_smb_sd fuzz_krb5 fuzz_nfs4 fuzz_xpress fuzz_ftp fuzz_ssh fuzz_sftp fuzz_rsync fuzz_shard_wire fuzz_webauthn fuzz_idp_upstream fuzz_search_redis fuzz_rdb_payload"
WANT="${LIBFUZZER_TARGETS:-$ALL_TARGETS}"

# Every target premake builds is built here, from the same sources (check_libfuzzer_sources.py).
python3 "$ROOT/test/fuzz/check_libfuzzer_sources.py" "$ROOT" || { echo "libfuzzer build: its sources are not premake's"; exit 2; }

want() {
    case " $WANT " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}

for t in $WANT; do
    case " $ALL_TARGETS " in
        *" $t "*) ;;
        *) echo "libfuzzer build: unknown target '$t' in LIBFUZZER_TARGETS"; exit 2 ;;
    esac
done

unavailable() {
    echo "libfuzzer build: $1"
    if [ "$REQUIRE" = "1" ]; then
        echo "libfuzzer build: REQUIRE_LIBFUZZER=1 was set, so this is a failure."
        exit 1
    fi
    echo "libfuzzer build: skipping (the GCC replay targets still run)."
    exit 1
}

CLANG="${CLANG:-}"
if [ -z "$CLANG" ]; then
    for c in clang++-19 clang++-18 clang++-17 clang++; do
        command -v "$c" >/dev/null 2>&1 && { CLANG="$c"; break; }
    done
fi
[ -n "$CLANG" ] || unavailable "no clang++ on PATH"

# -fsanitize=fuzzer needs a runtime that ships in a separate package on Debian,
# probed by compiling rather than by guessing at paths.
probe="$(mktemp -d)"
trap 'rm -rf "$probe"' EXIT
cat > "$probe/p.cc" <<'EOF'
#include <cstdint>
#include <cstddef>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }
EOF
if ! "$CLANG" -fsanitize=fuzzer,address,undefined "$probe/p.cc" -o "$probe/p" 2>"$probe/err"; then
    echo "libfuzzer build: probe failed with $CLANG:"
    sed 's/^/    /' "$probe/err" | head -10
    unavailable "clang cannot link -fsanitize=fuzzer (install libclang-rt-*-dev)"
fi

echo "libfuzzer build: using $($CLANG --version | head -1)"
mkdir -p "$OUT"

# The dialect premake5.lua builds every project with, C++latest, which GCC and clang both read as c++23.
FLAGS=(
    -std=c++23 -g -O1
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=all
    -fno-omit-frame-pointer
    -I"$ROOT/socketley"
    -I"$ROOT/test/fuzz"
)

rc=0

build() {
    local name="$1"; shift
    echo "  $name"
    if ! "$CLANG" "${FLAGS[@]}" "$@" -o "$OUT/$name" 2>"$probe/$name.err"; then
        echo "  FAILED: $name"
        sed 's/^/    /' "$probe/$name.err" | head -30
        rc=2
    fi
}

want fuzz_resp     && build fuzz_resp "$ROOT/test/fuzz/fuzz_resp.cpp"
# ICU's collation where scripts/build-thirdparty.sh icu left it, as premake links it; else the C collation alone.
ICU=()
if [ -f "$ROOT/thirdparty/icu/lib/libicui18n.a" ] && [ -f "$ROOT/thirdparty/icu/lib/libicuuc.a" ] &&
   [ -f "$ROOT/thirdparty/icu/lib/libicudata.a" ]; then
    ICU=(-DSOCKETLEY_ICU=1 -isystem "$ROOT/thirdparty/icu/include" "$ROOT/thirdparty/icu/lib/libicui18n.a"
         "$ROOT/thirdparty/icu/lib/libicuuc.a" "$ROOT/thirdparty/icu/lib/libicudata.a" -ldl)
fi
want fuzz_sqldb_copy_ops && build fuzz_sqldb_copy_ops "$ROOT/test/fuzz/fuzz_sqldb_copy_ops.cpp" \
    "$ROOT/socketley/runtime/sql/db_copy.cpp" "$ROOT/socketley/runtime/sql/db_numeric.cpp" \
    "$ROOT/socketley/runtime/sql/db_numeric_math.cpp" "$ROOT/socketley/runtime/sql/db_types.cpp" "$ROOT/socketley/runtime/sql/db_vector.cpp" \
    "$ROOT/socketley/runtime/sql/db_json.cpp" "$ROOT/socketley/runtime/sql/db_datetime.cpp" \
    "$ROOT/socketley/runtime/sql/db_keys.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/runtime/sql/db_collation.cpp" "$ROOT/socketley/runtime/sql/db_uca900.cpp" \
    "$ROOT/socketley/runtime/sql/db_range.cpp" "$ROOT/socketley/runtime/sql/db_geo.cpp" \
    "$ROOT/socketley/shared/sql/pg_format.cpp" "${ICU[@]}"
want fuzz_link_mux && build fuzz_link_mux "$ROOT/test/fuzz/fuzz_link_mux.cpp" "$ROOT/socketley/shared/net/link_mux.cpp"
want fuzz_noise && build fuzz_noise "$ROOT/test/fuzz/fuzz_noise.cpp" "$ROOT/socketley/shared/crypto/noise_primitives.cpp" \
    "$ROOT/socketley/shared/crypto/noise_handshake.cpp" "$ROOT/socketley/shared/crypto/noise_transport.cpp" -lcrypto
want fuzz_netlink && build fuzz_netlink "$ROOT/test/fuzz/fuzz_netlink.cpp" "$ROOT/socketley/shared/net/rtnl.cpp" \
    "$ROOT/socketley/shared/net/wg_netlink.cpp" "$ROOT/socketley/shared/crypto/noise_primitives.cpp" -lcrypto
want fuzz_wg_config && build fuzz_wg_config "$ROOT/test/fuzz/fuzz_wg_config.cpp" "$ROOT/socketley/shared/net/wg_config.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp"
want fuzz_mesh_netmap && build fuzz_mesh_netmap "$ROOT/test/fuzz/fuzz_mesh_netmap.cpp" "$ROOT/socketley/runtime/mesh/mesh_wire.cpp"
want fuzz_tls_hello && build fuzz_tls_hello "$ROOT/test/fuzz/fuzz_tls_hello.cpp"
want fuzz_mesh_relay_note && build fuzz_mesh_relay_note "$ROOT/test/fuzz/fuzz_mesh_relay_note.cpp"
want fuzz_wireguard && build fuzz_wireguard "$ROOT/test/fuzz/fuzz_wireguard.cpp" "$ROOT/socketley/shared/net/wireguard.cpp" \
    "$ROOT/socketley/shared/net/tun_offload.cpp" "$ROOT/socketley/shared/crypto/noise_primitives.cpp" \
    "$ROOT/socketley/shared/crypto/noise_handshake.cpp" "$ROOT/socketley/shared/crypto/noise_transport.cpp" -lcrypto
want fuzz_derp && build fuzz_derp "$ROOT/test/fuzz/fuzz_derp.cpp" "$ROOT/socketley/shared/net/derp_server.cpp" \
    "$ROOT/socketley/runtime/mesh/mesh_disco.cpp" "$ROOT/socketley/shared/crypto/nacl_box.cpp" \
    "$ROOT/socketley/shared/crypto/noise_primitives.cpp" -lcrypto
want fuzz_portmap && build fuzz_portmap "$ROOT/test/fuzz/fuzz_portmap.cpp" "$ROOT/socketley/shared/net/portmap_natpmp.cpp" \
    "$ROOT/socketley/shared/net/portmap_pcp.cpp" "$ROOT/socketley/shared/net/portmap_upnp.cpp" "$ROOT/socketley/shared/net/ssdp.cpp"
want fuzz_mesh_policy && build fuzz_mesh_policy "$ROOT/test/fuzz/fuzz_mesh_policy.cpp" "$ROOT/socketley/runtime/mesh/mesh_policy.cpp" \
    "$ROOT/socketley/shared/json/hujson.cpp"
want fuzz_mesh_ts2021 && build fuzz_mesh_ts2021 "$ROOT/test/fuzz/fuzz_mesh_ts2021.cpp" "$ROOT/socketley/runtime/mesh/mesh_tailscale.cpp" \
    "$ROOT/socketley/shared/crypto/noise_primitives.cpp" "$ROOT/socketley/shared/crypto/noise_handshake.cpp" \
    "$ROOT/socketley/shared/crypto/noise_transport.cpp" "$ROOT/socketley/shared/util/zstd_frame.cpp" -lcrypto
want fuzz_amqp && build fuzz_amqp "$ROOT/test/fuzz/fuzz_amqp.cpp" "$ROOT/socketley/runtime/stream/amqp/amqp_wire.cpp" "$ROOT/socketley/runtime/stream/amqp/amqp10_codec.cpp"
want fuzz_nats && build fuzz_nats "$ROOT/test/fuzz/fuzz_nats.cpp"
want fuzz_sasl_scram && build fuzz_sasl_scram "$ROOT/test/fuzz/fuzz_sasl_scram.cpp" "$ROOT/socketley/shared/crypto/sasl.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_sql_pg_auth_ops && build fuzz_sql_pg_auth_ops "$ROOT/test/fuzz/fuzz_sql_pg_auth_ops.cpp" "$ROOT/socketley/shared/sql/pg_auth.cpp" "$ROOT/socketley/shared/sql/pg_wire.cpp" "$ROOT/socketley/shared/crypto/sasl.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_sql_pg_server_ops && build fuzz_sql_pg_server_ops "$ROOT/test/fuzz/fuzz_sql_pg_server_ops.cpp" "$ROOT/socketley/shared/sql/pg_server.cpp" "$ROOT/socketley/shared/sql/pg_format.cpp" "$ROOT/socketley/shared/sql/pg_auth.cpp" "$ROOT/socketley/shared/sql/pg_wire.cpp" "$ROOT/socketley/shared/crypto/sasl.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_sqldb_page_ops && build fuzz_sqldb_page_ops "$ROOT/test/fuzz/fuzz_sqldb_page_ops.cpp" "$ROOT/socketley/runtime/sql/db_pages.cpp" "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp"
want fuzz_sqldb_regex_ops && build fuzz_sqldb_regex_ops "$ROOT/test/fuzz/fuzz_sqldb_regex_ops.cpp" "$ROOT/socketley/runtime/sql/db_regex.cpp" "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_json_path && build fuzz_json_path "$ROOT/test/fuzz/fuzz_json_path.cpp" "$ROOT/socketley/shared/json/jtree.cpp" \
    "$ROOT/socketley/shared/json/jpath.cpp" "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_vset_filter && build fuzz_vset_filter "$ROOT/test/fuzz/fuzz_vset_filter.cpp" "$ROOT/socketley/shared/search/vset_filter.cpp"
want fuzz_prob && build fuzz_prob "$ROOT/test/fuzz/fuzz_prob.cpp" "$ROOT/socketley/shared/prob/bloom.cpp" \
    "$ROOT/socketley/shared/prob/cuckoo.cpp" "$ROOT/socketley/shared/prob/sketch.cpp" "$ROOT/socketley/shared/prob/tdigest.cpp"
want fuzz_rdb_payload && build fuzz_rdb_payload "$ROOT/test/fuzz/fuzz_rdb_payload.cpp" \
    "$ROOT/socketley/shared/util/rdb_object.cpp" "$ROOT/socketley/shared/util/lzf.cpp" "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_ts_label_filter && build fuzz_ts_label_filter "$ROOT/test/fuzz/fuzz_ts_label_filter.cpp"
want fuzz_sql_pg_wire_ops && build fuzz_sql_pg_wire_ops "$ROOT/test/fuzz/fuzz_sql_pg_wire_ops.cpp" "$ROOT/socketley/shared/sql/pg_wire.cpp"
want fuzz_sql_pg_logical_ops && build fuzz_sql_pg_logical_ops "$ROOT/test/fuzz/fuzz_sql_pg_logical_ops.cpp" "$ROOT/socketley/shared/sql/pg_logical.cpp" "$ROOT/socketley/shared/sql/pg_repl.cpp" "$ROOT/socketley/shared/sql/pg_types.cpp" "$ROOT/socketley/shared/sql/change_event.cpp" "$ROOT/socketley/shared/util/base64.cpp"
want fuzz_sql_change_event_ops && build fuzz_sql_change_event_ops "$ROOT/test/fuzz/fuzz_sql_change_event_ops.cpp" "$ROOT/socketley/shared/sql/pg_logical.cpp" "$ROOT/socketley/shared/sql/pg_types.cpp" "$ROOT/socketley/shared/sql/change_event.cpp" "$ROOT/socketley/shared/util/base64.cpp"
want fuzz_sql_lex_ops && build fuzz_sql_lex_ops "$ROOT/test/fuzz/fuzz_sql_lex_ops.cpp" "$ROOT/socketley/shared/sql/sql_lex.cpp"
want fuzz_sql_parse_ops && build fuzz_sql_parse_ops "$ROOT/test/fuzz/fuzz_sql_parse_ops.cpp" "$ROOT/socketley/shared/sql/sql_parse.cpp" \
    "$ROOT/socketley/shared/sql/sql_deparse.cpp"
want fuzz_sql_my_wire_ops && build fuzz_sql_my_wire_ops "$ROOT/test/fuzz/fuzz_sql_my_wire_ops.cpp" "$ROOT/socketley/shared/sql/my_wire.cpp" \
    "$ROOT/socketley/shared/util/deflate.cpp" "$ROOT/socketley/shared/util/inflate.cpp" "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_sql_my_auth_ops && build fuzz_sql_my_auth_ops "$ROOT/test/fuzz/fuzz_sql_my_auth_ops.cpp" "$ROOT/socketley/shared/sql/my_auth.cpp" -lcrypto
want fuzz_sql_my_binlog_ops && build fuzz_sql_my_binlog_ops "$ROOT/test/fuzz/fuzz_sql_my_binlog_ops.cpp" "$ROOT/socketley/shared/sql/my_binlog.cpp" \
    "$ROOT/socketley/shared/sql/my_wire.cpp" "$ROOT/socketley/shared/sql/my_gtid.cpp" "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" "$ROOT/socketley/shared/util/deflate.cpp" "$ROOT/socketley/shared/util/inflate.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp"
want fuzz_metrics_otlp && build fuzz_metrics_otlp "$ROOT/test/fuzz/fuzz_metrics_otlp.cpp" "$ROOT/socketley/runtime/metrics/metrics_otlp.cpp"
want fuzz_kafka_request && build fuzz_kafka_request "$ROOT/test/fuzz/fuzz_kafka_request.cpp" \
    "$ROOT/socketley/runtime/stream/kafka/kafka_messages.cpp" "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_stream_cluster && build fuzz_stream_cluster "$ROOT/test/fuzz/fuzz_stream_cluster.cpp" \
    "$ROOT/socketley/shared/cluster/nodes_file.cpp" "$ROOT/socketley/runtime/stream/stream_consumer_protocol.cpp" \
    "$ROOT/socketley/runtime/stream/stream_txn.cpp" "$ROOT/socketley/runtime/stream/stream_share.cpp" \
    "$ROOT/socketley/runtime/stream/stream_tier_manifest.cpp" "$ROOT/socketley/runtime/stream/stream_mirror_sources.cpp" -lcrypto
want fuzz_stream_config && build fuzz_stream_config "$ROOT/test/fuzz/fuzz_stream_config.cpp" \
    "$ROOT/socketley/runtime/stream/stream_quota.cpp" "$ROOT/socketley/runtime/stream/stream_acl.cpp" \
    "$ROOT/socketley/runtime/stream/stream_scram.cpp" "$ROOT/socketley/shared/crypto/sasl.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_stream_web && build fuzz_stream_web "$ROOT/test/fuzz/fuzz_stream_web.cpp" \
    "$ROOT/socketley/runtime/stream/stream_web_parse.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_stream_routes && build fuzz_stream_routes "$ROOT/test/fuzz/fuzz_stream_routes.cpp" \
    "$ROOT/socketley/runtime/stream/stream_routes.cpp" "$ROOT/socketley/runtime/stream/stream_cdc_events.cpp" \
    "$ROOT/socketley/shared/ipc/runtime_target.cpp" "$ROOT/socketley/shared/http/http_url.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_protobuf_wire && build fuzz_protobuf_wire "$ROOT/test/fuzz/fuzz_protobuf_wire.cpp"
want fuzz_worker_chan && build fuzz_worker_chan "$ROOT/test/fuzz/fuzz_worker_chan.cpp"
want fuzz_search_tokenizer && build fuzz_search_tokenizer "$ROOT/test/fuzz/fuzz_search_tokenizer.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_search_filter && build fuzz_search_filter "$ROOT/test/fuzz/fuzz_search_filter.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_search_query && build fuzz_search_query "$ROOT/test/fuzz/fuzz_search_query.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_search_documents && build fuzz_search_documents "$ROOT/test/fuzz/fuzz_search_documents.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/search_es_dsl.cpp" "$ROOT/socketley/runtime/search/search_json.cpp" \
    "$ROOT/socketley/shared/search/aggs.cpp" "$ROOT/socketley/shared/search/query.cpp" \
    "$ROOT/socketley/shared/search/bm25.cpp" "$ROOT/socketley/shared/search/postings.cpp" "$ROOT/socketley/shared/search/regex_terms.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_search_index_files && build fuzz_search_index_files "$ROOT/test/fuzz/fuzz_search_index_files.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/shared/search/index_journal_batch.cpp"
want fuzz_search_es_bulk && build fuzz_search_es_bulk "$ROOT/test/fuzz/fuzz_search_es_bulk.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/search_es_dsl.cpp" \
    "$ROOT/socketley/shared/search/aggs.cpp" "$ROOT/socketley/shared/search/query.cpp" \
    "$ROOT/socketley/shared/search/bm25.cpp" "$ROOT/socketley/shared/search/postings.cpp" "$ROOT/socketley/shared/search/regex_terms.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_search_template && build fuzz_search_template "$ROOT/test/fuzz/fuzz_search_template.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/search_es_dsl.cpp" \
    "$ROOT/socketley/shared/search/aggs.cpp" "$ROOT/socketley/shared/search/query.cpp" \
    "$ROOT/socketley/shared/search/bm25.cpp" "$ROOT/socketley/shared/search/postings.cpp" "$ROOT/socketley/shared/search/regex_terms.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_search_cdc && build fuzz_search_cdc "$ROOT/test/fuzz/fuzz_search_cdc.cpp" \
    "$ROOT/socketley/runtime/search/search_source_reply.cpp" "$ROOT/socketley/runtime/stream/stream_cdc_events.cpp"
want fuzz_search_rank_diff && build fuzz_search_rank_diff "$ROOT/test/fuzz/fuzz_search_rank_diff.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_search_segment && build fuzz_search_segment "$ROOT/test/fuzz/fuzz_search_segment.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_search_fst && build fuzz_search_fst "$ROOT/test/fuzz/fuzz_search_fst.cpp" \
    "$ROOT/socketley/shared/search/fst.cpp"
want fuzz_search_cjk_dict && build fuzz_search_cjk_dict "$ROOT/test/fuzz/fuzz_search_cjk_dict.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_search_ts_filter && build fuzz_search_ts_filter "$ROOT/test/fuzz/fuzz_search_ts_filter.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/ts_filter.cpp"
want fuzz_search_edit && build fuzz_search_edit "$ROOT/test/fuzz/fuzz_search_edit.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/search_edit.cpp"
want fuzz_search_es_dsl && build fuzz_search_es_dsl "$ROOT/test/fuzz/fuzz_search_es_dsl.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/search_es_dsl.cpp" \
    "$ROOT/socketley/shared/search/aggs.cpp" "$ROOT/socketley/shared/search/query.cpp" \
    "$ROOT/socketley/shared/search/bm25.cpp" "$ROOT/socketley/shared/search/postings.cpp" "$ROOT/socketley/shared/search/regex_terms.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_search_raft && build fuzz_search_raft "$ROOT/test/fuzz/fuzz_search_raft.cpp" \
    "$ROOT/socketley/shared/search/bitmap.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/search.cpp" \
    "$ROOT/socketley/shared/search/segment.cpp" "$ROOT/socketley/shared/search/stem.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/block_cache.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/runtime/search/search_cluster_entry.cpp" \
    "$ROOT/socketley/shared/cluster/raft_codec.cpp" "$ROOT/socketley/shared/cluster/raft.cpp" \
    "$ROOT/socketley/shared/cluster/cluster_state.cpp"
want fuzz_body_coding && build fuzz_body_coding "$ROOT/test/fuzz/fuzz_body_coding.cpp" \
    "$ROOT/socketley/shared/http/body_coding.cpp" "$ROOT/socketley/shared/util/brotli.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/gzip.cpp" "$ROOT/socketley/shared/util/inflate.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_decompress && build fuzz_decompress "$ROOT/test/fuzz/fuzz_decompress.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_codec.cpp" "$ROOT/socketley/shared/persist/segment_log_batch.cpp" \
    "$ROOT/socketley/shared/util/gzip.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/shared/util/lz4.cpp" \
    "$ROOT/socketley/shared/util/snappy.cpp" "$ROOT/socketley/shared/util/zstd.cpp"
want fuzz_ftp && build fuzz_ftp "$ROOT/test/fuzz/fuzz_ftp.cpp" "$ROOT/socketley/runtime/storage/ftp/ftp_codec.cpp"
want fuzz_xpress && build fuzz_xpress "$ROOT/test/fuzz/fuzz_xpress.cpp" "$ROOT/socketley/shared/util/xpress.cpp"
want fuzz_ssh_cert && build fuzz_ssh_cert "$ROOT/test/fuzz/fuzz_ssh_cert.cpp" "$ROOT/socketley/shared/crypto/ssh_cert.cpp" \
    "$ROOT/socketley/shared/crypto/ed25519.cpp" "$ROOT/socketley/shared/crypto/key_file.cpp" \
    "$ROOT/socketley/shared/crypto/jws.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_ws_frame && build fuzz_ws_frame "$ROOT/test/fuzz/fuzz_ws_frame.cpp" -lssl -lcrypto
want fuzz_overload && build fuzz_overload "$ROOT/test/fuzz/fuzz_overload.cpp" "$ROOT/socketley/shared/runtime/overload.cpp"
want fuzz_cluster_ops && build fuzz_cluster_ops "$ROOT/test/fuzz/fuzz_cluster_ops.cpp" "$ROOT/socketley/shared/cluster/cluster_state.cpp"
want fuzz_raft_msg && build fuzz_raft_msg "$ROOT/test/fuzz/fuzz_raft_msg.cpp" \
    "$ROOT/socketley/shared/cluster/raft_codec.cpp" "$ROOT/socketley/shared/cluster/raft.cpp" \
    "$ROOT/socketley/shared/cluster/cluster_state.cpp"
want fuzz_s3_sigv4 && build fuzz_s3_sigv4 "$ROOT/test/fuzz/fuzz_s3_sigv4.cpp" \
    "$ROOT/socketley/shared/storage/s3_sigv4.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_bucket_policy && build fuzz_bucket_policy "$ROOT/test/fuzz/fuzz_bucket_policy.cpp" \
    "$ROOT/socketley/runtime/storage/bucket_policy.cpp"
want fuzz_dns && build fuzz_dns "$ROOT/test/fuzz/fuzz_dns.cpp" "$ROOT/socketley/shared/dns/wire.cpp" \
    "$ROOT/socketley/runtime/dns/dns_access.cpp" "$ROOT/socketley/runtime/dns/dns_zone.cpp" "$ROOT/socketley/runtime/dns/dns_answer.cpp" \
    "$ROOT/socketley/shared/dns/svcb.cpp" \
    "$ROOT/socketley/runtime/dns/dns_sign.cpp" "$ROOT/socketley/shared/dns/canonical.cpp" "$ROOT/socketley/shared/crypto/jws.cpp" \
    "$ROOT/socketley/shared/crypto/key_file.cpp" "$ROOT/socketley/shared/util/base64.cpp" \
    "$ROOT/socketley/shared/net/dns_feed.cpp" "$ROOT/socketley/shared/persist/paths.cpp" -lcrypto
want fuzz_dns_resolver && build fuzz_dns_resolver "$ROOT/test/fuzz/fuzz_dns_resolver.cpp" \
    "$ROOT/socketley/shared/dns/wire.cpp" "$ROOT/socketley/shared/dns/message.cpp" "$ROOT/socketley/shared/dns/cache.cpp" \
    "$ROOT/socketley/shared/dns/filter.cpp" "$ROOT/socketley/shared/dns/resolver.cpp" "$ROOT/socketley/shared/dns/infra.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp" \
    "$ROOT/socketley/shared/dns/resolver_validate.cpp" "$ROOT/socketley/shared/dns/validator.cpp" \
    "$ROOT/socketley/shared/dns/canonical.cpp" "$ROOT/socketley/shared/dns/denial_cache.cpp" \
    "$ROOT/socketley/shared/dns/policy.cpp" "$ROOT/socketley/shared/dns/text.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" -lcrypto
want fuzz_metrics_text && build fuzz_metrics_text "$ROOT/test/fuzz/fuzz_metrics_text.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_text.cpp"
want fuzz_metrics_statsd && build fuzz_metrics_statsd "$ROOT/test/fuzz/fuzz_metrics_statsd.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_statsd.cpp" "$ROOT/socketley/runtime/metrics/metrics_text.cpp"
want fuzz_metrics_query && build fuzz_metrics_query "$ROOT/test/fuzz/fuzz_metrics_query.cpp" -I"$ROOT/test/unit" \
    "$ROOT/socketley/runtime/metrics/metrics_query.cpp" "$ROOT/socketley/runtime/metrics/metrics_promql_parse.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_promql_eval.cpp" "$ROOT/socketley/shared/util/regex.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_text.cpp"
want fuzz_metrics_rules && build fuzz_metrics_rules "$ROOT/test/fuzz/fuzz_metrics_rules.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_rules.cpp" "$ROOT/socketley/runtime/metrics/metrics_query.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_promql_parse.cpp" "$ROOT/socketley/runtime/metrics/metrics_promql_eval.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp" "$ROOT/socketley/runtime/metrics/metrics_text.cpp"
want fuzz_metrics_remote && build fuzz_metrics_remote "$ROOT/test/fuzz/fuzz_metrics_remote.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_remote.cpp" "$ROOT/socketley/shared/util/snappy.cpp"
want fuzz_metrics_syslog && build fuzz_metrics_syslog "$ROOT/test/fuzz/fuzz_metrics_syslog.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_syslog.cpp" "$ROOT/socketley/runtime/metrics/metrics_push.cpp" \
    "$ROOT/socketley/shared/util/snappy.cpp"
want fuzz_metrics_journal && build fuzz_metrics_journal "$ROOT/test/fuzz/fuzz_metrics_journal.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_journal.cpp" -ldl
want fuzz_mqtt && build fuzz_mqtt "$ROOT/test/fuzz/fuzz_mqtt.cpp" "$ROOT/socketley/runtime/mqtt/mqtt_codec.cpp" \
    "$ROOT/socketley/runtime/mqtt/mqtt_topics.cpp" "$ROOT/socketley/runtime/mqtt/mqtt_broker.cpp" \
    "$ROOT/socketley/runtime/mqtt/mqtt_broker_store.cpp"
want fuzz_mail && build fuzz_mail "$ROOT/test/fuzz/fuzz_mail.cpp" "$ROOT/socketley/runtime/mail/smtp_session.cpp" \
    "$ROOT/socketley/runtime/mail/mail_compose.cpp" "$ROOT/socketley/runtime/mail/mail_dkim.cpp" \
    "$ROOT/socketley/runtime/mail/mail_mime.cpp" "$ROOT/socketley/runtime/mail/mail_html.cpp" \
    "$ROOT/socketley/runtime/mail/mail_aliases.cpp" "$ROOT/socketley/runtime/mail/mail_sieve.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp" "$ROOT/socketley/runtime/mail/mail_sieve_store.cpp" \
    "$ROOT/socketley/runtime/mail/managesieve_session.cpp" "$ROOT/socketley/runtime/mail/imap_order.cpp" \
    "$ROOT/socketley/runtime/mail/pop3_session.cpp" "$ROOT/socketley/runtime/mail/mail_mbox.cpp" \
    "$ROOT/socketley/runtime/mail/mail_arc.cpp" "$ROOT/socketley/runtime/mail/mail_srs.cpp" \
    "$ROOT/socketley/runtime/mail/mail_tls_policy.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lssl \
    -lcrypto
want fuzz_db && build fuzz_db "$ROOT/test/fuzz/fuzz_db.cpp" "$ROOT/socketley/runtime/db/db_doc.cpp" \
    "$ROOT/socketley/runtime/db/db_schema.cpp" "$ROOT/socketley/runtime/db/db_store.cpp" \
    "$ROOT/socketley/shared/crypto/service_keys.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_files.cpp" "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/crypto/jws.cpp" \
    "$ROOT/socketley/shared/crypto/key_file.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_http_codecs && build fuzz_http_codecs "$ROOT/test/fuzz/fuzz_http_codecs.cpp" "$ROOT/socketley/shared/http/hpack.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" "$ROOT/socketley/shared/util/deflate.cpp" "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_decoders && build fuzz_decoders "$ROOT/test/fuzz/fuzz_decoders.cpp" "$ROOT/socketley/shared/util/der.cpp" \
    "$ROOT/socketley/runtime/mail/imap_utf7.cpp" "$ROOT/socketley/runtime/mail/mail_mime.cpp" \
    "$ROOT/socketley/runtime/mail/mail_html.cpp" "$ROOT/socketley/runtime/mail/mail_compose.cpp" \
    "$ROOT/socketley/runtime/mail/smtp_session.cpp" "$ROOT/socketley/shared/net/idna.cpp" \
    "$ROOT/socketley/shared/net/name_gate.cpp" \
    "$ROOT/socketley/shared/net/public_suffix.cpp" "$ROOT/socketley/shared/util/base64.cpp" \
    "$ROOT/socketley/shared/persist/tar_archive.cpp" "$ROOT/socketley/shared/util/gzip.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" -lpthread
want fuzz_smb2 && build fuzz_smb2 "$ROOT/test/fuzz/fuzz_smb2.cpp" "$ROOT/socketley/runtime/storage/smb/smb_codec.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp"
want fuzz_ntlmssp && build fuzz_ntlmssp "$ROOT/test/fuzz/fuzz_ntlmssp.cpp" "$ROOT/socketley/shared/crypto/ntlm.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp" -lcrypto
want fuzz_shares_file && build fuzz_shares_file "$ROOT/test/fuzz/fuzz_shares_file.cpp" \
    "$ROOT/socketley/runtime/storage/fs_shares.cpp"
want fuzz_fs_names && build fuzz_fs_names "$ROOT/test/fuzz/fuzz_fs_names.cpp" "$ROOT/socketley/shared/storage/fs_names.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp"
want fuzz_dav_xml && build fuzz_dav_xml "$ROOT/test/fuzz/fuzz_dav_xml.cpp" "$ROOT/socketley/shared/storage/fs_locks.cpp" "$ROOT/socketley/shared/http/dav_xml.cpp"
want fuzz_spnego && build fuzz_spnego "$ROOT/test/fuzz/fuzz_spnego.cpp" "$ROOT/socketley/shared/crypto/spnego.cpp" \
    "$ROOT/socketley/shared/util/der.cpp"
want fuzz_ndr_srvsvc && build fuzz_ndr_srvsvc "$ROOT/test/fuzz/fuzz_ndr_srvsvc.cpp" \
    "$ROOT/socketley/runtime/storage/smb/smb_rpc.cpp" "$ROOT/socketley/shared/util/unicode.cpp"
want fuzz_smb_server && build fuzz_smb_server "$ROOT/test/fuzz/fuzz_smb_server.cpp" -I"$ROOT/test/unit" \
    "$ROOT/socketley/runtime/storage/smb/smb_server.cpp" "$ROOT/socketley/runtime/storage/smb/smb_codec.cpp" \
    "$ROOT/socketley/runtime/storage/smb/smb_compress.cpp" "$ROOT/socketley/runtime/storage/smb/smb_ifinfo.cpp" "$ROOT/socketley/shared/util/xpress.cpp" \
    "$ROOT/socketley/runtime/storage/smb/smb_crypto.cpp" "$ROOT/socketley/runtime/storage/smb/smb_info.cpp" \
    "$ROOT/socketley/runtime/storage/smb/smb_rpc.cpp" \
    "$ROOT/socketley/shared/crypto/ntlm.cpp" "$ROOT/socketley/shared/crypto/spnego.cpp" \
    "$ROOT/socketley/shared/crypto/smb_kdf.cpp" "$ROOT/socketley/shared/storage/fs_names.cpp" \
    "$ROOT/socketley/shared/storage/fs_handles.cpp" \
    "$ROOT/socketley/shared/util/der.cpp" "$ROOT/socketley/shared/util/spare_buffers.cpp" \
    "$ROOT/socketley/shared/crypto/krb5_acceptor.cpp" "$ROOT/socketley/shared/crypto/krb5_codec.cpp" \
    "$ROOT/socketley/shared/crypto/krb5_crypto.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp" -lcrypto
want fuzz_oncrpc && build fuzz_oncrpc "$ROOT/test/fuzz/fuzz_oncrpc.cpp" "$ROOT/socketley/shared/net/oncrpc.cpp"
want fuzz_wsd && build fuzz_wsd "$ROOT/test/fuzz/fuzz_wsd.cpp" "$ROOT/socketley/shared/net/wsd_soap.cpp" -lcrypto
want fuzz_smb_sd && build fuzz_smb_sd "$ROOT/test/fuzz/fuzz_smb_sd.cpp" \
    "$ROOT/socketley/runtime/storage/smb/smb_info.cpp" "$ROOT/socketley/shared/util/unicode.cpp"
want fuzz_shard_wire && build fuzz_shard_wire "$ROOT/test/fuzz/fuzz_shard_wire.cpp" \
    "$ROOT/socketley/runtime/storage/shard_wire.cpp" "$ROOT/socketley/runtime/storage/object_format.cpp" \
    "$ROOT/socketley/runtime/storage/checksum.cpp" "$ROOT/socketley/shared/util/base64.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" -lcrypto
want fuzz_webauthn && build fuzz_webauthn "$ROOT/test/fuzz/fuzz_webauthn.cpp" "$ROOT/socketley/shared/crypto/webauthn.cpp" \
    "$ROOT/socketley/shared/util/cbor.cpp" "$ROOT/socketley/shared/crypto/jwt_verify.cpp" \
    "$ROOT/socketley/shared/crypto/ed25519.cpp" "$ROOT/socketley/shared/crypto/key_file.cpp" \
    "$ROOT/socketley/shared/crypto/jws.cpp" "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_idp_upstream && build fuzz_idp_upstream "$ROOT/test/fuzz/fuzz_idp_upstream.cpp" \
    "$ROOT/socketley/runtime/idp/idp_upstream.cpp" "$ROOT/socketley/runtime/idp/idp_logic.cpp" \
    "$ROOT/socketley/shared/crypto/oidc_token.cpp" "$ROOT/socketley/shared/crypto/jwt_verify.cpp" \
    "$ROOT/socketley/shared/crypto/key_file.cpp" "$ROOT/socketley/shared/crypto/jws.cpp" \
    "$ROOT/socketley/shared/crypto/password_hash.cpp" "$ROOT/socketley/shared/crypto/scrypt.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" -lcrypto
want fuzz_krb5 && build fuzz_krb5 "$ROOT/test/fuzz/fuzz_krb5.cpp" "$ROOT/socketley/shared/crypto/krb5_codec.cpp" \
    "$ROOT/socketley/shared/crypto/krb5_crypto.cpp" "$ROOT/socketley/shared/crypto/krb5_kdc.cpp" \
    "$ROOT/socketley/shared/crypto/krb5_acceptor.cpp" "$ROOT/socketley/shared/util/der.cpp" \
    "$ROOT/socketley/shared/crypto/krb5_gss.cpp" -lcrypto
want fuzz_nfs4 && build fuzz_nfs4 "$ROOT/test/fuzz/fuzz_nfs4.cpp" -I"$ROOT/test/unit" \
    "$ROOT/socketley/runtime/storage/nfs/nfs4_server.cpp" "$ROOT/socketley/shared/net/file_send.cpp" \
    "$ROOT/socketley/shared/net/oncrpc.cpp" \
    "$ROOT/socketley/shared/storage/fs_names.cpp" "$ROOT/socketley/shared/storage/fs_handles.cpp" \
    "$ROOT/socketley/shared/crypto/ntlm.cpp" "$ROOT/socketley/shared/util/unicode.cpp" \
    "$ROOT/socketley/shared/crypto/krb5_gss.cpp" "$ROOT/socketley/shared/crypto/krb5_crypto.cpp" -lcrypto
# The SSH targets: the bundled OpenSSL 3.5, whose ML-KEM the transport offers.
SSH_OSSL=(-I"$ROOT/thirdparty/openssl/include" -L"$ROOT/thirdparty/openssl/lib" -l:libcrypto.a -ldl -lpthread)
want fuzz_ssh && build fuzz_ssh "$ROOT/test/fuzz/fuzz_ssh.cpp" -I"$ROOT/test/unit" \
    "$ROOT/socketley/shared/net/ssh_transport.cpp" \
    "$ROOT/socketley/shared/net/ssh_auth.cpp" \
    "$ROOT/socketley/shared/net/ssh_connection.cpp" \
    "$ROOT/socketley/shared/crypto/ssh_cert.cpp" \
    "$ROOT/socketley/shared/crypto/ssh_verify.cpp" \
    "$ROOT/socketley/shared/crypto/ed25519.cpp" \
    "$ROOT/socketley/shared/crypto/key_file.cpp" \
    "$ROOT/socketley/shared/crypto/jws.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" \
    "$ROOT/socketley/shared/crypto/ssh_cipher.cpp" \
    "$ROOT/socketley/shared/crypto/noise_primitives.cpp" \
    "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" "${SSH_OSSL[@]}"
want fuzz_sftp && build fuzz_sftp "$ROOT/test/fuzz/fuzz_sftp.cpp" -I"$ROOT/test/unit" \
    "$ROOT/socketley/runtime/storage/sftp/sftp_server.cpp" \
    "$ROOT/socketley/runtime/storage/sftp/scp.cpp" \
    "$ROOT/socketley/shared/net/ssh_connection.cpp" \
    "$ROOT/socketley/shared/net/ssh_transport.cpp" \
    "$ROOT/socketley/shared/crypto/ssh_cipher.cpp" \
    "$ROOT/socketley/shared/crypto/noise_primitives.cpp" \
    "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/storage/fs_names.cpp" \
    "$ROOT/socketley/shared/storage/fs_handles.cpp" \
    "$ROOT/socketley/shared/crypto/ntlm.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp" "${SSH_OSSL[@]}"
want fuzz_rsync && build fuzz_rsync "$ROOT/test/fuzz/fuzz_rsync.cpp" -I"$ROOT/test/unit" \
    "$ROOT/socketley/runtime/storage/sftp/rsync_server.cpp" \
    "$ROOT/socketley/runtime/storage/sftp/rsync_wire.cpp" \
    "$ROOT/socketley/shared/util/path_filter.cpp" \
    "$ROOT/socketley/shared/storage/block_delta.cpp" \
    "$ROOT/socketley/shared/net/ssh_connection.cpp" \
    "$ROOT/socketley/shared/net/ssh_transport.cpp" \
    "$ROOT/socketley/shared/crypto/ssh_cipher.cpp" \
    "$ROOT/socketley/shared/crypto/noise_primitives.cpp" \
    "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/storage/fs_names.cpp" \
    "$ROOT/socketley/shared/storage/fs_handles.cpp" \
    "$ROOT/socketley/shared/crypto/ntlm.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp" "${SSH_OSSL[@]}"
# The QUIC targets link the bundled OpenSSL 3.5 and ngtcp2, as the daemon does: ngtcp2's crypto backend needs 3.5's
# QUIC API. Each includes the source it fuzzes (quic_endpoint.cpp, doq.cpp), as premake builds it.
QUIC=(-I"$ROOT/thirdparty/openssl/include" -I"$ROOT/thirdparty/ngtcp2/include" -DSOCKETLEY_HTTP3=1)
QUIC_LIBS=(-L"$ROOT/thirdparty/ngtcp2/lib" -L"$ROOT/thirdparty/openssl/lib" -lngtcp2_crypto_ossl -lngtcp2
    -l:libssl.a -l:libcrypto.a -ldl -lpthread)
want fuzz_quic_endpoint && build fuzz_quic_endpoint "${QUIC[@]}" "$ROOT/test/fuzz/fuzz_quic_endpoint.cpp" "${QUIC_LIBS[@]}"
want fuzz_doq && build fuzz_doq "${QUIC[@]}" "$ROOT/test/fuzz/fuzz_doq.cpp" "${QUIC_LIBS[@]}"
want fuzz_dns_cache && build fuzz_dns_cache "$ROOT/test/fuzz/fuzz_dns_cache.cpp" -std=c++23 \
    "$ROOT/socketley/shared/dns/cache.cpp" "$ROOT/socketley/shared/dns/wire.cpp" "$ROOT/socketley/shared/util/crc.cpp"
want fuzz_dns_filter && build fuzz_dns_filter "$ROOT/test/fuzz/fuzz_dns_filter.cpp" -std=c++23 \
    "$ROOT/socketley/shared/dns/filter.cpp" "$ROOT/socketley/shared/dns/wire.cpp" "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_shield && build fuzz_shield "$ROOT/test/fuzz/fuzz_shield.cpp" -std=c++23 \
    "$ROOT/socketley/shared/net/shield_link.cpp" "$ROOT/socketley/shared/net/list_fetch.cpp" \
    "$ROOT/socketley/shared/http/challenge.cpp" "$ROOT/socketley/shared/crypto/jws.cpp" \
    "$ROOT/socketley/shared/http/https_client.cpp" "$ROOT/socketley/shared/net/dns_client.cpp" \
    "$ROOT/socketley/shared/persist/paths.cpp" "$ROOT/socketley/shared/util/base64.cpp" \
    "$ROOT/socketley/shared/crypto/key_file.cpp" "$ROOT/socketley/shared/dns/wire.cpp" \
    "$ROOT/socketley/shared/crypto/tls_context.cpp" "$ROOT/socketley/shared/crypto/ticket_keys.cpp" \
    "$ROOT/socketley/shared/crypto/cert_keeper.cpp" "$ROOT/socketley/shared/util/spare_buffers.cpp" \
    "$ROOT/socketley/shared/crypto/ja4.cpp" "$ROOT/socketley/shared/net/name_gate.cpp" \
    "$ROOT/socketley/shared/net/idna.cpp" -lssl -lcrypto
want fuzz_dns_validator && build fuzz_dns_validator "$ROOT/test/fuzz/fuzz_dns_validator.cpp" -std=c++23 \
    "$ROOT/socketley/shared/dns/validator.cpp" "$ROOT/socketley/shared/dns/canonical.cpp" \
    "$ROOT/socketley/shared/dns/message.cpp" "$ROOT/socketley/shared/dns/wire.cpp" -lcrypto
want fuzz_mdns && build fuzz_mdns "$ROOT/test/fuzz/fuzz_mdns.cpp" -std=c++23 \
    "$ROOT/socketley/shared/net/mdns.cpp" "$ROOT/socketley/shared/dns/wire.cpp"
want fuzz_dns_xfr && build fuzz_dns_xfr "$ROOT/test/fuzz/fuzz_dns_xfr.cpp" -std=c++23 \
    "$ROOT/socketley/shared/dns/xfr_client.cpp" "$ROOT/socketley/shared/dns/tsig.cpp" "$ROOT/socketley/shared/dns/wire.cpp" -lcrypto
want fuzz_doh && build fuzz_doh "$ROOT/test/fuzz/fuzz_doh.cpp" -std=c++23 "$ROOT/socketley/shared/http/hpack.cpp" \
    "$ROOT/socketley/shared/http/mux_head.cpp" "$ROOT/socketley/shared/http/doh.cpp" "$ROOT/socketley/shared/dns/wire.cpp" \
    "$ROOT/socketley/shared/http/doh_json.cpp" "$ROOT/socketley/shared/dns/text.cpp" "$ROOT/socketley/shared/util/base64.cpp"
want fuzz_h2_client && build fuzz_h2_client "$ROOT/test/fuzz/fuzz_h2_client.cpp" \
    "$ROOT/socketley/shared/http/hpack.cpp" "$ROOT/socketley/shared/http/h2_client.cpp"
want fuzz_h2_session && build fuzz_h2_session "$ROOT/test/fuzz/fuzz_h2_session.cpp" -std=c++23 \
    "$ROOT/socketley/shared/http/hpack.cpp" "$ROOT/socketley/shared/http/mux_head.cpp"
want fuzz_sieve_budget && build fuzz_sieve_budget "$ROOT/test/fuzz/fuzz_sieve_budget.cpp" -std=c++23 \
    "$ROOT/socketley/runtime/mail/mail_sieve.cpp" "$ROOT/socketley/runtime/mail/mail_compose.cpp" \
    "$ROOT/socketley/shared/util/regex.cpp" \
    "$ROOT/socketley/runtime/mail/mail_mime.cpp" "$ROOT/socketley/runtime/mail/mail_html.cpp" "$ROOT/socketley/runtime/mail/smtp_session.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" -lssl -lcrypto
want fuzz_fastcgi && build fuzz_fastcgi "$ROOT/test/fuzz/fuzz_fastcgi.cpp" "$ROOT/socketley/shared/http/fastcgi.cpp"
want fuzz_lua_json && build fuzz_lua_json "$ROOT/test/fuzz/fuzz_lua_json.cpp" -std=c++23 -DSOL_NO_LUA_HPP=1 \
    -isystem "$ROOT/thirdparty/sol2" -isystem "$ROOT/thirdparty/luajit" -L"$ROOT/thirdparty/luajit" -lluajit -ldl
want fuzz_lua_redis_libs && build fuzz_lua_redis_libs "$ROOT/test/fuzz/fuzz_lua_redis_libs.cpp" -std=c++23 \
    "$ROOT/socketley/shared/lua/lua_redis_libs.cpp" -isystem "$ROOT/thirdparty/luajit" -L"$ROOT/thirdparty/luajit" -lluajit -ldl
want fuzz_mail_sessions && build fuzz_mail_sessions "$ROOT/test/fuzz/fuzz_mail_sessions.cpp" \
    "$ROOT/socketley/runtime/mail/imap_session.cpp" "$ROOT/socketley/runtime/mail/jmap_session.cpp" \
    "$ROOT/socketley/runtime/mail/jmap_methods.cpp" "$ROOT/socketley/runtime/mail/imap_order.cpp" \
    "$ROOT/socketley/runtime/mail/imap_utf7.cpp" "$ROOT/socketley/runtime/mail/mail_compose.cpp" \
    "$ROOT/socketley/runtime/mail/mail_mime.cpp" "$ROOT/socketley/runtime/mail/mail_html.cpp" \
    "$ROOT/socketley/runtime/mail/mail_text.cpp" "$ROOT/socketley/runtime/mail/smtp_session.cpp" \
    "$ROOT/socketley/runtime/mail/mail_setup.cpp" "$ROOT/socketley/shared/search/aggs.cpp" \
    "$ROOT/socketley/shared/search/analyzer.cpp" "$ROOT/socketley/shared/search/bitmap.cpp" \
    "$ROOT/socketley/shared/search/block_cache.cpp" "$ROOT/socketley/shared/search/bm25.cpp" \
    "$ROOT/socketley/shared/search/cjk_dict.cpp" "$ROOT/socketley/shared/search/dates.cpp" \
    "$ROOT/socketley/shared/search/decompound.cpp" "$ROOT/socketley/shared/search/doc_store.cpp" \
    "$ROOT/socketley/shared/search/embedder.cpp" "$ROOT/socketley/shared/search/filter.cpp" \
    "$ROOT/socketley/shared/search/fst.cpp" "$ROOT/socketley/shared/search/hnsw.cpp" \
    "$ROOT/socketley/shared/search/index.cpp" "$ROOT/socketley/shared/search/language.cpp" \
    "$ROOT/socketley/shared/search/paged_array.cpp" "$ROOT/socketley/shared/search/postings.cpp" \
    "$ROOT/socketley/shared/search/query.cpp" "$ROOT/socketley/shared/search/regex_terms.cpp" \
    "$ROOT/socketley/shared/search/search.cpp" "$ROOT/socketley/shared/search/segment.cpp" \
    "$ROOT/socketley/shared/search/stem.cpp" "$ROOT/socketley/shared/search/text.cpp" \
    "$ROOT/socketley/shared/search/tokenizer.cpp" "$ROOT/socketley/shared/search/unicode_segment.cpp" \
    "$ROOT/socketley/shared/search/vectors.cpp" "$ROOT/socketley/shared/util/lz4.cpp" \
    "$ROOT/socketley/shared/util/unicode.cpp" "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/util/base64.cpp" "$ROOT/socketley/shared/util/regex.cpp" -std=c++23 \
    -lssl -lcrypto
want fuzz_mcp && build fuzz_mcp "$ROOT/test/fuzz/fuzz_mcp.cpp" "$ROOT/socketley/runtime/mcp/mcp_protocol.cpp" \
    "$ROOT/socketley/runtime/mcp/mcp_schema.cpp" "$ROOT/socketley/shared/util/regex.cpp"
want fuzz_metrics_chunk && build fuzz_metrics_chunk "$ROOT/test/fuzz/fuzz_metrics_chunk.cpp" \
    "$ROOT/socketley/runtime/metrics/metrics_chunk.cpp" "$ROOT/socketley/runtime/metrics/metrics_block.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp"

# fuzz_http_response is as cheap as the parser targets because the response
# framing was lifted into a header that includes nothing else of ours.
want fuzz_http_response && build fuzz_http_response "$ROOT/test/fuzz/fuzz_http_response.cpp"
want fuzz_proxy_tunnel && build fuzz_proxy_tunnel "$ROOT/test/fuzz/fuzz_proxy_tunnel.cpp"

# fuzz_event_loop is premake's three translation units and one system library,
# and it never opens a ring, so -luring is a link-time dependency only and the
# binary runs anywhere.
want fuzz_segment_recover && build fuzz_segment_recover "$ROOT/test/fuzz/fuzz_segment_recover.cpp" \
    "$ROOT/socketley/shared/persist/segment_log.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_batch.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_codec.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_files.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_index.cpp" \
    "$ROOT/socketley/shared/persist/segment_log_recover.cpp" \
    "$ROOT/socketley/shared/loop/event_loop.cpp" \
    "$ROOT/socketley/shared/net/orderly_close.cpp" \
    "$ROOT/socketley/shared/util/crc.cpp" \
    "$ROOT/socketley/shared/util/gzip.cpp" \
    "$ROOT/socketley/shared/util/inflate.cpp" \
    "$ROOT/socketley/shared/util/deflate.cpp" \
    "$ROOT/socketley/shared/util/lz4.cpp" \
    "$ROOT/socketley/shared/util/snappy.cpp" \
    "$ROOT/socketley/shared/util/zstd.cpp" \
    -luring

want fuzz_event_loop && build fuzz_event_loop \
    "$ROOT/test/fuzz/fuzz_event_loop.cpp" "$ROOT/socketley/shared/loop/event_loop.cpp" \
    "$ROOT/socketley/shared/net/orderly_close.cpp" -luring

# ─── the targets that link the runtime ──────────────────────────────────────
# The five runtime-linking targets cannot use premake's GCC archive, because
# one process cannot host both GCC's and clang's sanitizer runtimes, so the SDK
# sources are compiled here with clang and cached -- with SOCKETLEY_INVARIANTS
# defined for these objects and nowhere else, since the pool-safety and
# reachability checks compile to nothing without it and are half of what these
# targets exist to assert.
if want fuzz_http_request || want fuzz_server_ops || want fuzz_client_ops || \
   want fuzz_proxy_ops || want fuzz_storage_parsers || want fuzz_ftp_session || want fuzz_state_json || want fuzz_cache_rules || want fuzz_edit_merge || want fuzz_ws_reassembly || \
   want fuzz_resp_dispatch || want fuzz_cache_ops || want fuzz_search_redis || want fuzz_sqldb_wal_ops || want fuzz_sqldb_expr_ops || want fuzz_sqldb_range_ops; then
SDK_OBJ="$OUT/sdk-obj"
mkdir -p "$SDK_OBJ"
# What a build cut off mid-compile left under its temporary names.
rm -f "$SDK_OBJ"/*.tmp.*

SDK_INC=(-I"$ROOT" -I"$ROOT/socketley" -I"$ROOT/sdk/include/linux" -I"$ROOT/test/fuzz"
         -isystem "$ROOT/thirdparty/sol2" -isystem "$ROOT/thirdparty/luajit")
# premake's SOL_NO_LUA_HPP: sol2 includes luajit's headers itself, not a <lua.hpp> the system's Lua may provide.
SDK_DEF=(-DSOCKETLEY_LINUX -DDEBUG -DSOCKETLEY_INVARIANTS -DSOL_NO_LUA_HPP=1)

# The cache is keyed on mtime, which says nothing about flags, so the flag set
# is recorded next to the objects and a change to it empties the cache.
SDK_STAMP="$SDK_OBJ/.flags"
SDK_KEY="$CLANG|${SDK_DEF[*]}|c++23"
if [ "$(cat "$SDK_STAMP" 2>/dev/null)" != "$SDK_KEY" ]; then
    rm -f "$SDK_OBJ"/*.o "$SDK_OBJ"/*.d
    printf '%s' "$SDK_KEY" > "$SDK_STAMP"
fi

# The compiler records what it actually opened and that record decides, because
# comparing an object against its own .cpp misses a layout-changing header edit
# -- which produced one binary carrying two disagreeing pictures of the same
# class, reported as a UBSan failure with a reproducer that replays clean
# against a correctly built binary; a missing record rebuilds too, since an
# object that cannot show what went into it is not one to reuse.
sdk_object_current() {
    local obj=$1 src=$2 dep="${obj%.o}.d" p
    [ -f "$obj" ]      || return 1
    [ "$obj" -nt "$src" ] || return 1
    [ -f "$dep" ]      || return 1
    while read -r p; do
        [ -n "$p" ] || continue
        [ -e "$p" ] || return 1
        [ "$obj" -nt "$p" ] || return 1
    done < <(sed -e 's/^[^:]*://' -e 's/\\$//' "$dep" | tr -s ' \t' '\n' | grep -v '^$')
    return 0
}

# The source list is read out of premake's generated makefile rather than
# duplicated here, so a file added to the SDK cannot silently go un-fuzzed.
SDK_MAKE="$ROOT/make/socketley_sdk.make"
if [ ! -f "$SDK_MAKE" ]; then
    echo "  runtime targets: $SDK_MAKE not found — run ./scripts/premake5 gmake2 first"
    rc=2
else
    mapfile -t SDK_SRCS < <(grep -oE '\.\./[A-Za-z0-9_/.-]+\.cpp' "$SDK_MAKE" | sort -u | sed "s|^\.\./|$ROOT/|")
    if [ "${#SDK_SRCS[@]}" -eq 0 ]; then
        echo "  runtime targets: no sources parsed out of $SDK_MAKE"
        rc=2
    else
        echo "  runtime targets: ${#SDK_SRCS[@]} SDK sources"
        sdk_objs=()
        sdk_stale=()
        for src in "${SDK_SRCS[@]}"; do
            obj="$SDK_OBJ/$(echo "${src#"$ROOT/"}" | tr '/' '_').o"
            sdk_objs+=("$obj")
            sdk_object_current "$obj" "$src" || sdk_stale+=("$src")
        done
        # In parallel, JOBS at once: each object and its record land under a name of their own and are moved into
        # place whole, so a build cut off midway never leaves half an object behind.
        sdk_compile() {
            local src=$1 obj=$2 tmp="$2.tmp.$BASHPID"
            # -MD rather than -MMD, because the record has to name every header
            # the compiler opened and a bump to sol2 or luajit changes the
            # layout just as surely as one of ours.
            if "$CLANG" -std=c++23 -g -O1 \
                    -fsanitize=fuzzer-no-link,address,undefined \
                    -fno-sanitize-recover=all -fno-omit-frame-pointer \
                    -MD -MF "$tmp.d" \
                    "${SDK_DEF[@]}" "${SDK_INC[@]}" \
                    -c "$src" -o "$tmp" 2>"$tmp.err" &&
               mv "$tmp.d" "${obj%.o}.d" && mv "$tmp" "$obj"; then
                rm -f "$tmp.err"
                return 0
            fi
            echo "  FAILED (SDK): ${src#"$ROOT/"}"
            sed 's/^/    /' "$tmp.err" | head -20
            rm -f "$tmp" "$tmp.d" "$tmp.err"
            return 1
        }
        JOBS="${JOBS:-$(nproc)}"
        echo "  runtime targets: ${#sdk_stale[@]} to compile, $JOBS at once"
        sdk_fail=0
        running=0
        for src in "${sdk_stale[@]}"; do
            if [ "$running" -ge "$JOBS" ]; then
                wait -n || sdk_fail=1
                running=$((running - 1))
            fi
            [ "$sdk_fail" -eq 0 ] || break
            sdk_compile "$src" "$SDK_OBJ/$(echo "${src#"$ROOT/"}" | tr '/' '_').o" &
            running=$((running + 1))
        done
        while [ "$running" -gt 0 ]; do
            wait -n || sdk_fail=1
            running=$((running - 1))
        done

        if [ "$sdk_fail" -ne 0 ]; then
            rc=2
        else
            RT_LINK=("${SDK_INC[@]}" "${SDK_DEF[@]}"
                     -L"$ROOT/thirdparty/luajit" -lluajit -luring -lssl -lcrypto -ldl -lpthread)

            want fuzz_http_request && build fuzz_http_request \
                "$ROOT/test/fuzz/fuzz_http_request.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_server_ops && build fuzz_server_ops \
                "$ROOT/test/fuzz/fuzz_server_ops.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_client_ops && build fuzz_client_ops \
                "$ROOT/test/fuzz/fuzz_client_ops.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_proxy_ops && build fuzz_proxy_ops \
                "$ROOT/test/fuzz/fuzz_proxy_ops.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_storage_parsers && build fuzz_storage_parsers \
                "$ROOT/test/fuzz/fuzz_storage_parsers.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_ftp_session && build fuzz_ftp_session \
                "$ROOT/test/fuzz/fuzz_ftp_session.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_state_json && build fuzz_state_json \
                "$ROOT/test/fuzz/fuzz_state_json.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_cache_rules && build fuzz_cache_rules \
                "$ROOT/test/fuzz/fuzz_cache_rules.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_edit_merge && build fuzz_edit_merge \
                "$ROOT/test/fuzz/fuzz_edit_merge.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_ws_reassembly && build fuzz_ws_reassembly \
                "$ROOT/test/fuzz/fuzz_ws_reassembly.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_resp_dispatch && build fuzz_resp_dispatch \
                "$ROOT/test/fuzz/fuzz_resp_dispatch.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            # The store's module types and RDB values reach the rest of the cache, so it links the runtime too.
            want fuzz_cache_ops && build fuzz_cache_ops \
                "$ROOT/test/fuzz/fuzz_cache_ops.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            want fuzz_search_redis && build fuzz_search_redis \
                "$ROOT/test/fuzz/fuzz_search_redis.cpp" "${sdk_objs[@]}" "${RT_LINK[@]}"
            # The SDK holds the engine's sources too: as an archive, like premake's, it adds only what is missing.
            sdk_lib="$SDK_OBJ/libsdk_fuzz.a"
            if want fuzz_sqldb_wal_ops || want fuzz_sqldb_expr_ops || want fuzz_sqldb_range_ops; then
                rm -f "$sdk_lib"
                ar rcs "$sdk_lib" "${sdk_objs[@]}"
            fi
            want fuzz_sqldb_wal_ops && build fuzz_sqldb_wal_ops \
                "$ROOT/test/fuzz/fuzz_sqldb_wal_ops.cpp" "$ROOT/socketley/runtime/sql/db_storage.cpp" "$ROOT/socketley/runtime/sql/db_twophase.cpp" \
                "$ROOT/socketley/runtime/sql/db_store.cpp" "$ROOT/socketley/runtime/sql/db_buffer.cpp" \
                "$ROOT/socketley/runtime/sql/db_btree.cpp" "$ROOT/socketley/runtime/sql/db_pages.cpp" \
                "$ROOT/socketley/runtime/sql/db_versions.cpp" "$ROOT/socketley/runtime/sql/db_wal.cpp" \
                "$ROOT/socketley/runtime/sql/db_checkpoint.cpp" "$ROOT/socketley/runtime/sql/db_keys.cpp" \
                "$ROOT/socketley/runtime/sql/db_bulk.cpp" "$ROOT/socketley/shared/util/lz4.cpp" "$sdk_lib" "${RT_LINK[@]}"
            want fuzz_sqldb_range_ops && build fuzz_sqldb_range_ops \
                "$ROOT/test/fuzz/fuzz_sqldb_range_ops.cpp" "$sdk_lib" "${RT_LINK[@]}"
            want fuzz_sqldb_expr_ops && build fuzz_sqldb_expr_ops \
                -I"$ROOT/test/unit" "$ROOT/test/fuzz/fuzz_sqldb_expr_ops.cpp" \
                "$ROOT/socketley/runtime/sql/db_exec.cpp" "$ROOT/socketley/runtime/sql/db_exec_eval.cpp" \
                "$ROOT/socketley/runtime/sql/db_exec_ops.cpp" "$ROOT/socketley/runtime/sql/db_exec_modify.cpp" "$ROOT/socketley/runtime/sql/db_hnsw.cpp" \
                "$ROOT/socketley/runtime/sql/db_copy.cpp" "$ROOT/socketley/runtime/sql/db_exec_spill.cpp" \
                "$ROOT/socketley/runtime/sql/db_sequence.cpp" "$ROOT/socketley/runtime/sql/db_txn.cpp" "$ROOT/socketley/runtime/sql/db_ssi.cpp" \
                "$ROOT/socketley/runtime/sql/db_locks.cpp" "$ROOT/socketley/runtime/sql/db_json.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_json.cpp" "$ROOT/socketley/runtime/sql/db_funcs_array.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_time.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_catalog.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_mysql.cpp" \
                "$ROOT/socketley/runtime/sql/db_collation.cpp" \
                "$ROOT/socketley/runtime/sql/db_uca900.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_numfmt.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_math.cpp" "$ROOT/socketley/runtime/sql/db_funcs_types.cpp" "$ROOT/socketley/shared/sql/pg_hash.cpp" "$ROOT/socketley/runtime/sql/db_funcs_vector.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs_text.cpp" "$ROOT/socketley/runtime/sql/db_bind.cpp" \
                "$ROOT/socketley/runtime/sql/db_jsonpath.cpp" "$ROOT/socketley/runtime/sql/db_regex.cpp" \
                "$ROOT/socketley/runtime/sql/db_bulk.cpp" \
                "$ROOT/socketley/runtime/sql/db_acl.cpp" "$ROOT/socketley/runtime/sql/db_bind_expr.cpp" \
                "$ROOT/socketley/runtime/sql/db_plan.cpp" "$ROOT/socketley/runtime/sql/db_plan_expr.cpp" \
                "$ROOT/socketley/runtime/sql/db_catalog.cpp" "$ROOT/socketley/runtime/sql/db_storage.cpp" "$ROOT/socketley/runtime/sql/db_twophase.cpp" \
                "$ROOT/socketley/runtime/sql/db_store.cpp" "$ROOT/socketley/runtime/sql/db_buffer.cpp" \
                "$ROOT/socketley/runtime/sql/db_btree.cpp" "$ROOT/socketley/runtime/sql/db_pages.cpp" \
                "$ROOT/socketley/runtime/sql/db_versions.cpp" "$ROOT/socketley/runtime/sql/db_wal.cpp" \
                "$ROOT/socketley/runtime/sql/db_checkpoint.cpp" "$ROOT/socketley/runtime/sql/db_keys.cpp" \
                "$ROOT/socketley/runtime/sql/db_numeric.cpp" "$ROOT/socketley/runtime/sql/db_numeric_math.cpp" \
                "$ROOT/socketley/runtime/sql/db_types.cpp" "$ROOT/socketley/runtime/sql/db_vector.cpp" "$ROOT/socketley/runtime/sql/db_datetime.cpp" \
                "$ROOT/socketley/runtime/sql/db_funcs.cpp" "$ROOT/socketley/runtime/sql/db_stats.cpp" \
                "$ROOT/socketley/shared/util/crc.cpp" "$ROOT/socketley/shared/util/base64.cpp" \
                "$ROOT/socketley/shared/util/unicode.cpp" "$ROOT/socketley/shared/util/regex.cpp" \
                "$ROOT/socketley/shared/sql/sql_parse.cpp" "$ROOT/socketley/shared/sql/sql_deparse.cpp" \
                "$ROOT/socketley/runtime/sql/db_gin.cpp" "$ROOT/socketley/shared/util/lz4.cpp" \
                "$sdk_lib" "${RT_LINK[@]}" "${ICU[@]}"
        fi
    fi
fi
fi

if [ "$rc" -ne 0 ]; then
    echo "libfuzzer build: one or more targets failed to build"
    exit "$rc"
fi

# Checked per requested target rather than by counting files, because a count
# is satisfied by a stale binary left over from a previous run.
missing=0
for t in $WANT; do
    if [ ! -x "$OUT/$t" ]; then
        echo "libfuzzer build: $t was requested but $OUT/$t does not exist"
        missing=1
    fi
done
[ "$missing" -eq 0 ] || exit 2

echo "libfuzzer build: built [$WANT] in $OUT"
exit 0
