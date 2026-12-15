// INFO as Redis 8.12 lays it out: its sections and their fields, filled from what this cache counts.  A field is
// written when the cache has the figure; a section Redis has for a feature this cache does without (fork, AOF rewrite)
// gives that feature's idle values, which are true here.
#include "cache_instance.h"
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <ctime>
#include <random>
#include <string_view>
#include <unordered_set>

#include <sys/resource.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "../../shared/ipc/shard_stats.h"
#include "../../shared/loop/turn_clock.h"
#include "../../shared/util/version.h"


namespace
{
// Redis's way of writing a byte count for people: B under a KiB, then K, M, G, T, P with two decimals.
std::string human(uint64_t n)
{
    char b[48];
    const double d = static_cast<double>(n);
    if (n < 1024) std::snprintf(b, sizeof b, "%" PRIu64 "B", n);
    else if (n < (uint64_t{1} << 20)) std::snprintf(b, sizeof b, "%.2fK", d / 1024);
    else if (n < (uint64_t{1} << 30)) std::snprintf(b, sizeof b, "%.2fM", d / (1 << 20));
    else if (n < (uint64_t{1} << 40)) std::snprintf(b, sizeof b, "%.2fG", d / (1 << 30));
    else if (n < (uint64_t{1} << 50)) std::snprintf(b, sizeof b, "%.2fT", d / static_cast<double>(uint64_t{1} << 40));
    else std::snprintf(b, sizeof b, "%.2fP", d / static_cast<double>(uint64_t{1} << 50));
    return b;
}

std::string hex40()
{
    std::random_device rd;
    std::string s(40, '0');
    for (char& ch : s) ch = "0123456789abcdef"[rd() & 15];
    return s;
}

uint64_t rss_bytes()
{
    FILE* f = std::fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long long size = 0, res = 0;
    const int got = std::fscanf(f, "%llu %llu", &size, &res);
    std::fclose(f);
    return got == 2 ? res * static_cast<uint64_t>(sysconf(_SC_PAGESIZE)) : 0;
}

void kv(std::string& o, std::string_view k, std::string_view v)
{
    o.append(k);
    o.push_back(':');
    o.append(v);
    o.append("\r\n");
}
void kv(std::string& o, std::string_view k, uint64_t v) { kv(o, k, std::to_string(v)); }
void kvi(std::string& o, std::string_view k, int64_t v) { kv(o, k, std::to_string(v)); }
void kvf(std::string& o, std::string_view k, double v, const char* fmt = "%.2f")
{
    char b[48];
    std::snprintf(b, sizeof b, fmt, v);
    kv(o, k, b);
}

double secs(const timeval& t) { return static_cast<double>(t.tv_sec) + static_cast<double>(t.tv_usec) / 1e6; }
}   // namespace

void cache_instance::note_error_reply(std::string_view reply)
{
    ++m_stat_error_replies;
    // The code is the first word, as Redis keys errorstats; past 128 of them the rest go uncounted by name, as there.
    std::string_view code = reply.substr(1);
    if (!reply.empty() && reply[0] == '!')
    {
        // A RESP3 blob error: its length line, then the text.
        const size_t nl = reply.find("\r\n");
        code = nl == std::string_view::npos ? std::string_view() : reply.substr(nl + 2);
    }
    const size_t end = code.find_first_of(" \r\n");
    code = code.substr(0, end);
    if (code.empty()) return;
    auto it = m_error_codes.find(code);
    if (it != m_error_codes.end()) ++it->second;
    else if (m_error_codes.size() < 128) m_error_codes.emplace(std::string(code), 1);
}

void ext_ids(ext_state& x)
{
    if (x.run_id.empty()) x.run_id = hex40();
    if (x.replid.empty()) x.replid = hex40();
}

std::string ext_ctx::info(const std::vector<std::string>& want, bool all, bool everything)
{
    cache_instance& i = ci;
    ext_state& x = xs();
    ext_ids(x);
    const auto has = [&](std::string_view s) {
        return std::find(want.begin(), want.end(), s) != want.end();
    };
    // Redis's default sections; `all` adds the per-command ones, `everything` the modules' own on top.
    const auto dflt = [&](std::string_view s) { return all || everything || has(s) || has("default"); };
    const auto extra = [&](std::string_view s) { return all || everything || has(s); };
    const bool none = want.empty();
    const auto on = [&](std::string_view s, bool per_command) {
        return per_command ? extra(s) : (none || dflt(s));
    };

    // The runtime's figures on its shared port, every shard's summed; this shard's alone on its own port.
    const bool whole = !conn->cluster_port && i.m_shard_n > 1;
    const auto& tbl = i.shard_stats_table();
    const bool summed = whole && tbl.mapped() && tbl.count() == i.m_shard_n;
    uint64_t used = i.m_store.get_memory_used(), keys = i.m_store.size();
    if (summed)
        for (uint32_t sh = 0; sh < i.m_shard_n; ++sh)
            if (sh != i.m_shard_i)
            {
                keys += tbl.word_at(sh, 0);
                used += tbl.word_at(sh, 1);
            }
    auto fig = i.worker_figures();
    // Counters every shard keeps for itself, added up from what the siblings published at the end of their last turn.
    std::array<uint64_t, cache_instance::info_words> cnt{};
    i.info_figures(cnt);
    if (summed)
        for (uint32_t sh = 0; sh < i.m_shard_n; ++sh)
            if (sh != i.m_shard_i)
            {
                for (uint32_t k = 0; k < cache_instance::info_words; ++k)
                    cnt[k] += tbl.common_at(cache_instance::info_word(sh, k));
                const auto f = tbl.at(sh);
                fig.total_connections += f.total_connections;
                fig.bytes_in += f.bytes_in;
                fig.bytes_out += f.bytes_out;
            }
    const uint64_t commands = cnt[0], hits = cnt[1], misses = cnt[2], expired = cnt[3], evicted = cnt[4],
                   errors = cnt[5], expires = cnt[6];
    uint64_t subexpiry = i.m_store.member_ttl_keys();
    if (summed)
        for (uint32_t sh = 0; sh < i.m_shard_n; ++sh)
            if (sh != i.m_shard_i) subexpiry += tbl.common_at(cache_instance::subexpiry_word(sh));
    const auto now_wall = std::chrono::system_clock::now();
    const int64_t now_us = std::chrono::duration_cast<std::chrono::microseconds>(now_wall.time_since_epoch()).count();
    if (used > x.mem_peak)
    {
        x.mem_peak = used;
        x.mem_peak_s = now_us / 1000000;
    }
    // instantaneous_*: the rate since the sample before, taken again when that one is a tenth of a second old.
    if (now_us - x.rate_at_us >= 100000)
    {
        const double dt = static_cast<double>(now_us - x.rate_at_us) / 1e6;
        if (x.rate_at_us != 0 && dt > 0)
        {
            x.ops_per_sec = static_cast<double>(commands - x.rate_cmds) / dt;
            x.in_kbps = static_cast<double>(fig.bytes_in - x.rate_in) / dt / 1024;
            x.out_kbps = static_cast<double>(fig.bytes_out - x.rate_out) / dt / 1024;
            x.turns_per_sec = static_cast<double>(i.m_stat_turns - std::min(i.m_stat_turns, x.rate_turns)) / dt;
        }
        x.rate_turns = i.m_stat_turns;
        x.rate_at_us = now_us;
        x.rate_cmds = commands;
        x.rate_in = fig.bytes_in;
        x.rate_out = fig.bytes_out;
    }

    std::string o;
    o.reserve(4096);
    const auto section = [&](std::string_view title) {
        if (!o.empty()) o.append("\r\n");
        o.append("# ");
        o.append(title);
        o.append("\r\n");
    };

    if (on("server", false))
    {
        section("Server");
        kv(o, "redis_version", cache_dialect_version);
        kv(o, "socketley_version", SOCKETLEY_VERSION);
        kv(o, "redis_git_sha1", "00000000");
        kv(o, "redis_git_dirty", "0");
        // This build's own, from its version as Redis takes it from its sources.
        uint64_t build = 1469598103934665603ull;
        for (const char ch : std::string_view(SOCKETLEY_VERSION)) build = (build ^ static_cast<unsigned char>(ch)) * 1099511628211ull;
        char bid[17];
        std::snprintf(bid, sizeof bid, "%016" PRIx64, build);
        kv(o, "redis_build_id", bid);
        kv(o, "redis_mode", i.m_cluster_on ? "cluster" : "standalone");
        utsname u{};
        if (uname(&u) == 0) kv(o, "os", std::string(u.sysname) + " " + u.release + " " + u.machine);
        kv(o, "arch_bits", sizeof(void*) == 8 ? "64" : "32");
        kv(o, "monotonic_clock", "POSIX clock_gettime");
        kv(o, "multiplexing_api", "io_uring");
        kv(o, "atomicvar_api", "c11-builtin");
#if defined(__GNUC__)
        kv(o, "gcc_version", std::to_string(__GNUC__) + "." + std::to_string(__GNUC_MINOR__) + "." +
                                 std::to_string(__GNUC_PATCHLEVEL__));
#endif
        kv(o, "process_id", static_cast<uint64_t>(getpid()));
        kv(o, "process_supervised", "no");
        kv(o, "run_id", x.run_id);
        kv(o, "tcp_port", static_cast<uint64_t>(i.get_port()));
        kvi(o, "server_time_usec", now_us);
        const int64_t up = std::max<int64_t>(
            0, std::chrono::duration_cast<std::chrono::seconds>(now_wall - i.get_start_time()).count());
        kvi(o, "uptime_in_seconds", up);
        kvi(o, "uptime_in_days", up / 86400);
        kv(o, "hz", static_cast<uint64_t>(i.ttl_sweep_hz()));
        kv(o, "configured_hz", static_cast<uint64_t>(i.ttl_sweep_hz()));
        kvi(o, "lru_clock", (now_us / 1000000) & ((1 << 24) - 1));
        char exe[512];
        const ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
        kv(o, "executable", n > 0 ? std::string(exe, static_cast<size_t>(n)) : std::string());
        kv(o, "config_file", "");
        kv(o, "io_threads_active", "0");
        kv(o, "listener0", "name=tcp,bind=*,port=" + std::to_string(i.get_port()));
    }
    if (on("clients", false))
    {
        section("Clients");
        size_t pubsub = 0, watching = 0, in_max = 0, out_max = 0;
        std::vector<std::string_view> watched;
        for (const auto& [fd, cc] : i.m_clients)
        {
            if (!cc) continue;
            pubsub += cc->sub_count != 0;
            watching += !cc->watched.empty();
            for (const auto& k : cc->watched) watched.push_back(k);
            in_max = std::max(in_max, cc->partial.size());
            out_max = std::max(out_max, cc->response_buf.size());
        }
        std::sort(watched.begin(), watched.end());
        const size_t distinct = static_cast<size_t>(std::unique(watched.begin(), watched.end()) - watched.begin());
        size_t timed = 0;
        for (const auto& [seq, w] : i.m_blocked) timed += w.needs_tick();
        kv(o, "connected_clients", summed ? tbl.sum_active() : i.m_clients.size());
        kv(o, "cluster_connections", "0");
        // No --max-connections is the descriptor table's size, which is the bound then.
        kv(o, "maxclients", static_cast<uint64_t>(i.get_max_connections() ? i.get_max_connections() : cache_instance::MAX_FDS));
        kv(o, "client_recent_max_input_buffer", in_max);
        kv(o, "client_recent_max_output_buffer", out_max);
        kv(o, "blocked_clients", i.m_blocked.size());
        kv(o, "tracking_clients", i.m_trackers.size());
        kv(o, "pubsub_clients", pubsub);
        kv(o, "watching_clients", watching);
        kv(o, "clients_in_timeout_table", timed);
        // The clients that read in the last half second, as Redis counts them over its four 128 ms slots.
        const uint64_t now_ns = socketley::turn_clock::now_ns();
        size_t active = 0;
        for (const auto& [fd, cc] : i.m_clients)
            active += cc && (cc.get() == conn || (cc->cl_last_ns && now_ns - std::min(now_ns, cc->cl_last_ns) < 512'000'000));
        kv(o, "active_clients", active);
        kv(o, "total_watched_keys", distinct);
        kv(o, "total_blocking_keys", i.m_wait_key.size() + i.m_stream_wait_key.size());
        kv(o, "total_blocking_keys_on_nokey", "0");
    }
    if (on("memory", false))
    {
        section("Memory");
        const uint64_t rss = rss_bytes();
        const uint64_t sys = static_cast<uint64_t>(sysconf(_SC_PHYS_PAGES)) * static_cast<uint64_t>(sysconf(_SC_PAGESIZE));
        const uint64_t maxm = whole ? i.get_max_memory() : i.m_store.get_max_memory();
        kv(o, "used_memory", used);
        kv(o, "used_memory_human", human(used));
        kv(o, "used_memory_rss", rss);
        kv(o, "used_memory_rss_human", human(rss));
        kv(o, "used_memory_peak", x.mem_peak);
        kv(o, "used_memory_peak_human", human(x.mem_peak));
        kvi(o, "used_memory_peak_time", x.mem_peak_s);
        kvf(o, "used_memory_peak_perc", x.mem_peak ? 100.0 * static_cast<double>(used) / static_cast<double>(x.mem_peak) : 100.0, "%.2f%%");
        // Every counted byte is a key's or a value's here, so nothing is overhead and nothing was there at startup.
        kv(o, "used_memory_overhead", "0");
        kv(o, "used_memory_startup", "0");
        kv(o, "used_memory_dataset", used);
        kvf(o, "used_memory_dataset_perc", used ? 100.0 : 0.0, "%.2f%%");
        kv(o, "allocator_allocated", used);
        kv(o, "allocator_active", used);
        kv(o, "allocator_resident", rss);
        kv(o, "allocator_muzzy", "0");
        kv(o, "total_system_memory", sys);
        kv(o, "total_system_memory_human", human(sys));
        kv(o, "maxmemory", maxm);
        kv(o, "maxmemory_human", human(maxm));
        auto pol = x.config.find("maxmemory-policy");
        const auto ev = i.m_store.get_eviction();
        kv(o, "maxmemory_policy", pol != x.config.end() ? pol->second
                                  : ev == evict_none          ? "noeviction"
                                  : ev == evict_allkeys_random ? "allkeys-random"
                                  : ev == evict_volatile_lru    ? "volatile-lru"
                                  : ev == evict_volatile_random ? "volatile-random"
                                  : ev == evict_volatile_ttl    ? "volatile-ttl"
                                                               : "allkeys-lru");
        kvf(o, "allocator_frag_ratio", 1.0);
        kv(o, "allocator_frag_bytes", "0");
        kvf(o, "allocator_rss_ratio", used ? static_cast<double>(rss) / static_cast<double>(used) : 0.0);
        kvi(o, "allocator_rss_bytes", static_cast<int64_t>(rss) - static_cast<int64_t>(used));
        kvf(o, "rss_overhead_ratio", 1.0);
        kv(o, "rss_overhead_bytes", "0");
        kvf(o, "mem_fragmentation_ratio", used ? static_cast<double>(rss) / static_cast<double>(used) : 0.0);
        kvi(o, "mem_fragmentation_bytes", static_cast<int64_t>(rss) - static_cast<int64_t>(used));
        // Buffers Redis keeps outside its keyspace; none of them is counted in used_memory here.
        for (const char* f : {"mem_not_counted_for_evict", "mem_replication_backlog", "mem_total_replication_buffers",
                              "mem_replica_full_sync_buffer", "mem_clients_slaves", "mem_clients_normal",
                              "mem_clients_normal_shared", "mem_clients_normal_unshared",
                              "mem_cluster_slot_migration_output_buffer", "mem_cluster_slot_migration_input_buffer",
                              "mem_cluster_slot_migration_input_buffer_peak", "mem_cluster_links", "mem_aof_buffer"})
            kv(o, f, "0");
        kv(o, "mem_allocator", "libc");
        kv(o, "mem_overhead_db_hashtable_rehashing", "0");
        kv(o, "active_defrag_running", "0");
        kv(o, "lazyfree_pending_objects", "0");
        kv(o, "lazyfreed_objects", i.m_stat_lazyfreed + i.m_store.lazyfreed());
    }
    if (on("persistence", false))
    {
        section("Persistence");
        kv(o, "loading", "0");
        kv(o, "async_loading", "0");
        // A dump here is written by a child whose pages are not followed, so the copy-on-write figures stay at nought.
        for (const char* f : {"current_cow_peak", "current_cow_size", "current_cow_size_age"}) kv(o, f, "0");
        kv(o, "current_fork_perc", "0.00");
        kv(o, "current_save_keys_processed", "0");
        kv(o, "current_save_keys_total", "0");
        kvi(o, "rdb_changes_since_last_save", static_cast<int64_t>(i.m_dirty));
        kv(o, "rdb_bgsave_in_progress", "0");
        kvi(o, "rdb_last_save_time",
            x.last_save_s ? x.last_save_s
                          : std::chrono::duration_cast<std::chrono::seconds>(i.get_start_time().time_since_epoch()).count());
        kv(o, "rdb_last_bgsave_status", "ok");
        kv(o, "rdb_last_bgsave_time_sec", i.m_stat_snapshots ? "0" : "-1");
        kv(o, "rdb_current_bgsave_time_sec", "-1");
        kv(o, "rdb_saves", i.m_stat_snapshots);
        kv(o, "rdb_saves_consecutive_failures", "0");
        kv(o, "rdb_last_cow_size", "0");
        kv(o, "rdb_last_load_keys_expired", "0");
        kv(o, "rdb_last_load_keys_loaded", "0");
        kv(o, "aof_enabled", i.m_journal.is_open() ? "1" : "0");
        kv(o, "aof_rewrite_in_progress", "0");
        kv(o, "aof_rewrite_scheduled", "0");
        kv(o, "aof_last_rewrite_time_sec", "-1");
        kv(o, "aof_current_rewrite_time_sec", "-1");
        kv(o, "aof_last_bgrewrite_status", "ok");
        kv(o, "aof_rewrites", "0");
        kv(o, "aof_rewrites_consecutive_failures", "0");
        kv(o, "aof_last_write_status", "ok");
        kv(o, "aof_last_cow_size", "0");
        kv(o, "backup_in_progress",
           x.backup_state == ext_state::backup_pending || x.backup_state == ext_state::backup_incrementing ? "1" : "0");
        kv(o, "module_fork_in_progress", "0");
        kv(o, "module_fork_last_cow_size", "0");
    }
    // One loop serves every connection of a shard, as Redis's main thread does with io-threads 1.
    if (on("threads", false))
    {
        section("Threads");
        kv(o, "io_thread_0", "clients=" + std::to_string(i.m_clients.size()) + ",reads=" + std::to_string(i.m_stat_reads) +
                                 ",writes=" + std::to_string(i.m_stat_writes));
    }
    if (on("stats", false))
    {
        section("Stats");
        kv(o, "total_connections_received", fig.total_connections);
        kv(o, "total_commands_processed", commands);
        kvi(o, "instantaneous_ops_per_sec", static_cast<int64_t>(x.ops_per_sec));
        kv(o, "total_net_input_bytes", fig.bytes_in);
        kv(o, "total_net_output_bytes", fig.bytes_out);
        // Replication here is a command stream, not Redis's SYNC, so its byte figures stay at nought.
        kv(o, "total_net_repl_input_bytes", "0");
        kv(o, "total_net_repl_output_bytes", "0");
        kvf(o, "instantaneous_input_kbps", x.in_kbps);
        kvf(o, "instantaneous_output_kbps", x.out_kbps);
        kv(o, "instantaneous_input_repl_kbps", "0.00");
        kv(o, "instantaneous_output_repl_kbps", "0.00");
        kv(o, "rejected_connections", "0");
        kv(o, "sync_full", "0");
        kv(o, "sync_partial_ok", "0");
        kv(o, "sync_partial_err", "0");
        // This shard's own: the words the shards publish for INFO are all taken.
        kv(o, "expired_subkeys", i.m_stat_expired_subkeys);
        kv(o, "expired_subkeys_active", i.m_stat_expired_subkeys_active);
        kv(o, "expired_keys", expired);
        kv(o, "expired_keys_active", i.m_stat_keys_expired_active);
        kv(o, "expired_stale_perc", "0.00");
        kv(o, "expired_time_cap_reached_count", "0");
        kv(o, "expire_cycle_cpu_milliseconds", i.m_stat_expire_cycle_us / 1000);
        kv(o, "evicted_keys", evicted);
        kv(o, "blessed_keys", i.m_store.blessed_keys().size());
        // Clients and scripts are never evicted here, so these count nothing.
        kv(o, "evicted_clients", "0");
        kv(o, "evicted_scripts", "0");
        kv(o, "total_eviction_exceeded_time", "0");
        kv(o, "current_eviction_exceeded_time", "0");
        kv(o, "keyspace_hits", hits);
        kv(o, "keyspace_misses", misses);
        kv(o, "pubsub_channels", i.m_store.channel_count());
        kv(o, "pubsub_patterns", i.m_store.patterns().size());
        kv(o, "pubsubshard_channels", i.m_store.schannels().size());
        // Nothing here forks and nothing defragments, so their figures are nought by construction.
        kv(o, "latest_fork_usec", "0");
        kv(o, "total_forks", "0");
        kv(o, "migrate_cached_sockets", "0");
        kv(o, "slave_expires_tracked_keys", "0");
        kv(o, "active_defrag_hits", "0");
        kv(o, "active_defrag_misses", "0");
        kv(o, "active_defrag_key_hits", "0");
        kv(o, "active_defrag_key_misses", "0");
        kv(o, "total_active_defrag_time", "0");
        kv(o, "current_active_defrag_time", "0");
        // Keys in the tracking table, the client entries under them, and the distinct broadcast prefixes.
        size_t tracked_items = 0;
        for (const auto& [k, readers] : i.m_tracked) tracked_items += readers.size();
        std::unordered_set<std::string_view> prefixes;
        for (const int fd : i.m_trackers)
            if (const auto it = i.m_clients.find(fd); it != i.m_clients.end() && it->second && it->second->tr_bcast)
            {
                if (it->second->tr_prefixes.empty()) prefixes.insert(std::string_view());
                for (const auto& p : it->second->tr_prefixes) prefixes.insert(p);
            }
        kv(o, "tracking_total_keys", i.m_tracked.size());
        kv(o, "tracking_total_items", tracked_items);
        kv(o, "tracking_total_prefixes", prefixes.size());
        kv(o, "unexpected_error_replies", "0");
        kv(o, "total_error_replies", errors);
        kv(o, "dump_payload_sanitizations", "0");
        kv(o, "total_reads_processed", i.m_stat_reads);
        kv(o, "total_writes_processed", i.m_stat_writes);
        for (const char* f : {"io_threaded_reads_processed", "io_threaded_writes_processed", "io_threaded_total_prefetch_batches",
                              "io_threaded_total_prefetch_entries", "client_query_buffer_limit_disconnections",
                              "client_output_buffer_limit_disconnections", "reply_buffer_shrinks", "reply_buffer_expands"})
            kv(o, f, "0");
        // The loop's turns are counted, not timed: one clock read a turn is all a worker takes.
        kv(o, "eventloop_cycles", i.m_stat_turns);
        kv(o, "eventloop_duration_sum", "0");
        kv(o, "eventloop_duration_cmd_sum", "0");
        kvi(o, "instantaneous_eventloop_cycles_per_sec", static_cast<int64_t>(x.turns_per_sec));
        kv(o, "instantaneous_eventloop_duration_usec", "0");
        kv(o, "eventloop_cycles_with_clients_processing", i.m_stat_busy_turns);
        kv(o, "total_client_processing_events", i.m_stat_reads);
        // The connections' last reads too, whose commands no later read has counted yet.
        uint64_t pipe_sum = i.m_stat_pipe_sum, pipe_cnt = i.m_stat_pipe_cnt;
        for (const auto& [fd, cc] : i.m_clients)
            if (cc && cc->cl_cmds != cc->cl_mark)
            {
                pipe_sum += cc->cl_cmds - cc->cl_mark;
                ++pipe_cnt;
            }
        kv(o, "avg_pipeline_length_sum", pipe_sum);
        kv(o, "avg_pipeline_length_cnt", pipe_cnt);
        kvf(o, "avg_pipeline_length", pipe_cnt ? static_cast<double>(pipe_sum) / static_cast<double>(pipe_cnt) : 0.0);
        kv(o, "slowlog_commands_count", x.slow_logged);
        kvf(o, "slowlog_commands_time_ms_max", static_cast<double>(x.slow_us_max) / 1000.0);
        kvf(o, "slowlog_commands_time_ms_sum", static_cast<double>(x.slow_us_sum) / 1000.0);
        kv(o, "slow_command_off_cpu_events", x.off_cpu_events);
        kv(o, "eventloop_off_cpu_events", x.loop_off_cpu_events);
        // Redis keeps one template per distinct field set, held by template hashes and prepared fieldsets alike.
        std::vector<std::string> shapes;
        size_t template_keys = 0;
        const auto shape_of = [&shapes](std::vector<std::string_view>& names)
        {
            std::sort(names.begin(), names.end());
            std::string s;
            for (const auto n : names) { s += std::to_string(n.size()); s += ':'; s.append(n.data(), n.size()); }
            shapes.push_back(std::move(s));
        };
        std::vector<std::string_view> names;
        i.m_store.each_template([&](const hash_inner& h)
        {
            ++template_keys;
            names.clear();
            for (const auto& [f, v] : h) names.push_back(f);
            shape_of(names);
        });
        for (const auto& [fd, cc] : i.m_clients)
            if (cc && cc->cl_meta)
                for (const auto& fs : cc->cl_meta->fieldsets)
                {
                    names.assign(fs.fields.begin(), fs.fields.end());
                    shape_of(names);
                }
        std::sort(shapes.begin(), shapes.end());
        kv(o, "hash_templates", static_cast<size_t>(std::unique(shapes.begin(), shapes.end()) - shapes.begin()));
        kv(o, "hash_template_keys", template_keys);
        uint64_t denied[4]{};
        core_c_acl_denials(i, denied);
        kv(o, "acl_access_denied_auth", denied[0]);
        kv(o, "acl_access_denied_cmd", denied[1]);
        kv(o, "acl_access_denied_key", denied[2]);
        kv(o, "acl_access_denied_channel", denied[3]);
        kv(o, "acl_access_denied_tls_cert", "0");
    }
    if (on("replication", false))
    {
        section("Replication");
        const auto f = server();
        if (f.role == 2)
        {
            kv(o, "role", "slave");
            const auto colon = f.leader.rfind(':');
            kv(o, "master_host", colon == std::string_view::npos ? f.leader : f.leader.substr(0, colon));
            kv(o, "master_port", colon == std::string_view::npos ? std::string_view("0") : f.leader.substr(colon + 1));
            const bool up = i.m_master && i.m_master->synced;
            kv(o, "master_link_status", up ? "up" : "down");
            kv(o, "master_sync_in_progress", i.m_master && !i.m_master->synced ? "1" : "0");
        }
        else
        {
            kv(o, "role", "master");
            size_t live = 0;
            for (const auto& fl : i.m_followers) live += fl && !fl->dead && fl->fd >= 0;
            kv(o, "connected_slaves", live + x.rreplicas.size());
        }
        kv(o, "master_failover_state", "no-failover");
        kv(o, "master_replid", x.replid);
        kv(o, "master_replid2", std::string(40, '0'));
        kv(o, "master_repl_offset", std::to_string(x.rrepl_offset));
        kv(o, "second_repl_offset", "-1");
        kv(o, "repl_backlog_active", "0");
        const auto bl = x.config.find("repl-backlog-size");
        kv(o, "repl_backlog_size", bl != x.config.end() ? bl->second : std::string("1048576"));
        kv(o, "repl_backlog_first_byte_offset", "0");
        kv(o, "repl_backlog_histlen", "0");
    }
    if (on("cpu", false))
    {
        section("CPU");
        rusage self{}, kids{}, th{};
        getrusage(RUSAGE_SELF, &self);
        getrusage(RUSAGE_CHILDREN, &kids);
        getrusage(RUSAGE_THREAD, &th);
        kvf(o, "used_cpu_sys", secs(self.ru_stime), "%.6f");
        kvf(o, "used_cpu_user", secs(self.ru_utime), "%.6f");
        kvf(o, "used_cpu_sys_children", secs(kids.ru_stime), "%.6f");
        kvf(o, "used_cpu_user_children", secs(kids.ru_utime), "%.6f");
        kvf(o, "used_cpu_sys_main_thread", secs(th.ru_stime), "%.6f");
        kvf(o, "used_cpu_user_main_thread", secs(th.ru_utime), "%.6f");
    }
    if (on("hotkeys", false))
    {
        section("Hotkeys");
        if (core_c_hot_session(i))
        {
            kv(o, "hotkeys-tracking-active", x.hot_on ? "1" : "0");
            kv(o, "hotkeys-cmd-cpu-time", "0");
        }
    }
    if (on("modules", false) || has("module_list"))
    {
        section("Modules");
        for (const auto& m : cache_module_list())
            kv(o, "module", "name=" + std::string(m.first) + ",ver=" + std::to_string(m.second) +
                                ",api=1,filters=0,usedby=[],using=[],options=[]");
    }
    if (on("commandstats", true))
    {
        section("Commandstats");
        for (const auto& [name, st] : x.cmd_stats)
        {
            char b[256];
            int w = std::snprintf(b, sizeof b, "calls=%" PRIu64 ",usec=%" PRIu64 ",usec_per_call=%.2f,rejected_calls=%" PRIu64
                                  ",failed_calls=%" PRIu64,
                                  st.calls, st.usec, st.calls ? static_cast<double>(st.usec) / static_cast<double>(st.calls) : 0.0,
                                  st.rejected, st.failed);
            // The slow log's share, named only for a command it took, as Redis 8.12 names it.
            if (st.slow_count && w > 0 && static_cast<size_t>(w) < sizeof b)
                std::snprintf(b + w, sizeof b - static_cast<size_t>(w),
                              ",slowlog_count=%" PRIu64 ",slowlog_time_ms_sum=%.2f,slowlog_time_ms_max=%.2f", st.slow_count,
                              static_cast<double>(st.slow_us_sum) / 1000.0, static_cast<double>(st.slow_us_max) / 1000.0);
            kv(o, "cmdstat_" + name, b);
        }
    }
    if (on("errorstats", false))
    {
        section("Errorstats");
        for (const auto& [code, n] : i.m_error_codes) kv(o, "errorstat_" + code, "count=" + std::to_string(n));
    }
    if (on("latencystats", true))
    {
        section("Latencystats");
        // The upper edge of the power-of-two bucket each percentile falls in, in microseconds.
        static constexpr double pcts[] = {50, 99, 99.9};
        for (const auto& [name, st] : x.cmd_stats)
        {
            if (!st.calls) continue;
            std::string v;
            for (double p : pcts)
            {
                const double need = p / 100.0 * static_cast<double>(st.calls);
                uint64_t cum = 0;
                size_t b = 0;
                for (; b < std::size(st.hist); ++b)
                {
                    cum += st.hist[b];
                    if (static_cast<double>(cum) >= need) break;
                }
                char t[64];
                std::snprintf(t, sizeof t, "%sp%g=%.3f", v.empty() ? "" : ",", p,
                              static_cast<double>(uint64_t{1} << std::min<size_t>(b, 39)));
                v += t;
            }
            kv(o, "latency_percentiles_usec_" + name, v);
        }
    }
    if (on("cluster", false))
    {
        section("Cluster");
        kv(o, "cluster_enabled", i.m_cluster_on ? "1" : "0");
    }
    if (on("keyspace", false))
    {
        section("Keyspace");
        if (keys > 0)
        {
            std::string line = "keys=" + std::to_string(keys);
            // avg_ttl is an estimate, and this shard's sample stands for all, since keys spread evenly by slot.
            size_t seen = 0;
            const int64_t sum = i.m_store.ttl_sample_ms(64, seen);
            line += ",expires=" + std::to_string(expires) +
                    ",avg_ttl=" + std::to_string(seen ? sum / static_cast<int64_t>(seen) : 0) + ",subexpiry=" + std::to_string(subexpiry);
            kv(o, "db0", line);
        }
    }
    // Every value walked, so only when asked for by name, by `all` or by `everything`: the default INFO a monitor
    // polls stays as cheap as it was on a large keyspace.
    if (extra("keysizes"))
    {
        section("Keysizes");
        cache_store::key_size_bins k;
        i.m_store.key_sizes(k);
        static constexpr const char* names[] = {"strings_sizes", "lists_items", "sets_items",
                                                "zsets_items", "hashes_items", "streams_items"};
        for (int t = 0; t < 6; ++t)
        {
            std::string line;
            for (int b = 0; b < 65; ++b)
            {
                if (!k.v[t][b]) continue;
                // The bin's lower bound, with K, M, G, T, P for powers of 1024 as Redis writes them.
                std::string label = "0";
                if (b > 0)
                {
                    const int e = b - 1;
                    static constexpr const char* unit[] = {"", "K", "M", "G", "T", "P", "E"};
                    label = std::to_string(uint64_t{1} << (e % 10)) + unit[e / 10];
                }
                line += (line.empty() ? "" : ",") + label + "=" + std::to_string(k.v[t][b]);
            }
            if (!line.empty()) kv(o, std::string("db0_distrib_") + names[t], line);
        }
    }
    // Rows only while stream-stats is on, which this cache does not keep.
    if (all || everything || has("streams")) section("Streams");
    // The Redis Query Engine's sections, last, asked for by name, by `modules` or by `everything` (cache_ft.cpp).
    if (everything || has("modules") || has("search"))
    {
        if (!o.empty()) o.append("\r\n");
        i.ft().info(o);
    }
    return o;
}

void cache_instance::info_figures(std::array<uint64_t, info_words>& out) const
{
    out = {m_stat_commands,      m_stat_get_hits,     m_stat_get_misses,      m_stat_keys_expired,
           m_store.evicted() - m_evicted_base, m_stat_error_replies, m_store.expires_count()};
}

void cache_instance::publish_info_words()
{
    if (const uint64_t sub = m_store.member_ttl_keys(); sub != m_pub_subexpiry)
    {
        m_pub_subexpiry = sub;
        if (auto* w = shard_stats_table().common_word(subexpiry_word(m_shard_i)))
            w->store(sub, std::memory_order_relaxed);
    }
    std::array<uint64_t, info_words> now;
    info_figures(now);
    if (now == m_pub_info)
        return;
    m_pub_info = now;
    auto& tbl = shard_stats_table();
    for (uint32_t k = 0; k < info_words; ++k)
        if (auto* w = tbl.common_word(info_word(m_shard_i, k)))
            w->store(now[k], std::memory_order_relaxed);
}

uint64_t cache_rss_bytes() { return rss_bytes(); }
