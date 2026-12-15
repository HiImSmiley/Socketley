#pragma once
// The runtime-wide state of Redis 8's newer commands, made at the first one: the keyspace notifications' classes,
// SLOWLOG and LATENCY, the clients in MONITOR, FUNCTION's libraries, HOTKEYS, the module families' settings.
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

struct ext_state
{
    // notify-keyspace-events, as Redis's letters: a bit per class.
    uint32_t notify{0};
    std::string notify_text;

    struct slow_entry
    {
        uint64_t id;
        int64_t when_s;
        int64_t micros;
        std::vector<std::string> args;
        std::string peer, name;
        int argc;
        // An upper bound on the time it spent on the CPU, 0 when not measured (under 10 ms, or off-cpu-tracking no).
        int64_t cpu_us;
        // The command's name as INFO COMMANDSTATS keys it.
        std::string cmd;
    };
    std::deque<slow_entry> slowlog;
    uint64_t slow_next{0};
    int64_t slower_than_us{10000};
    size_t slow_max{128};
    bool off_cpu{true};
    // Logged commands that spent at least 10 ms of their time off the CPU (INFO slow_command_off_cpu_events).
    uint64_t off_cpu_events{0};
    // Commands the slow log took since the last CONFIG RESETSTAT (INFO slowlog_commands_count).
    uint64_t slow_logged{0};
    // slowlog-entry-max-argc and slowlog-entry-max-string-len: how much of a command an entry keeps.
    int64_t slow_argc_max{32}, slow_str_max{128};
    // The time the logged commands took since CONFIG RESETSTAT, summed and the longest (INFO slowlog_commands_time_ms_*).
    uint64_t slow_us_sum{0}, slow_us_max{0};
    // Event-loop turns 10 ms or more off the CPU, counted where a command in them was (INFO eventloop_off_cpu_events).
    uint64_t loop_off_cpu_events{0};
    // A blocked command's entry by its connection, logged when the client leaves the wait, as Redis logs it.
    std::unordered_map<int, slow_entry> slow_held;
    // Held entries whose clients another command served, logged once that command has been.
    std::vector<slow_entry> slow_after;

    // LATENCY: per event, (unix seconds, ms) samples, the latest 160.
    int64_t latency_threshold_ms{0};
    std::map<std::string, std::deque<std::pair<int64_t, int64_t>>> latency;
    std::map<std::string, int64_t> latency_max;

    // Per command, its calls and time and a histogram of its microseconds by powers of two (LATENCY HISTOGRAM).
    struct cmd_stat
    {
        uint64_t calls{0}, usec{0}, failed{0}, rejected{0};
        // The calls the slow log took, their time summed and the longest (INFO COMMANDSTATS slowlog_*).
        uint64_t slow_count{0}, slow_us_sum{0}, slow_us_max{0};
        uint64_t hist[40]{};
    };
    std::map<std::string, cmd_stat> cmd_stats;
    // Whether CONFIG SET named the slow log or latency tracking, which turns timing every command on.
    bool timing{false};

    // MONITOR: the descriptors that asked.
    std::set<int> monitors;

    // SYNC and PSYNC: the links that follow this cache as Redis replicas, those already told SELECT, the bytes sent to
    // them, how deep the commands now running are nested, and the effects the outermost one has gathered so far.
    std::set<int> rreplicas;
    std::set<int> rrepl_selected;
    int64_t rrepl_offset{0};
    int rrepl_depth{0};
    std::vector<std::vector<std::string>> rrepl_pending;
    // What a write woke (a blocked pop served by its push), each told after it as a unit of its own.
    std::vector<std::vector<std::string>> rrepl_woken;

    // CONFIG SET values the cache keeps but does not act on beyond answering them back.
    std::map<std::string, std::string> config;

    // HOTKEYS.
    bool hot_on{false};
    std::unordered_map<std::string, uint64_t> hot_cpu, hot_net;
    int64_t hot_started_ms{0};
    uint64_t hot_k{10};
    bool hot_cpu_on{true}, hot_net_on{false};

    // INFO: this runtime's run_id and replication id, and the last sample instantaneous_ops_per_sec is taken against.
    std::string run_id, replid;
    int64_t rate_at_us{0};
    uint64_t rate_cmds{0}, rate_in{0}, rate_out{0};
    double ops_per_sec{0}, in_kbps{0}, out_kbps{0}, turns_per_sec{0};
    uint64_t rate_turns{0};
    uint64_t mem_peak{0};
    int64_t mem_peak_s{0};

    // Unix ms of the last dump this runtime wrote (LASTSAVE).
    int64_t last_save_s{0};
    // BACKUP: Redis's state, the reason a backup failed, when it started and was sealed (s), and the files pinned.
    enum backup_states : int { backup_idle, backup_pending, backup_incrementing, backup_sealed, backup_failed };
    int backup_state{backup_idle};
    std::string backup_error, backup_dir, backup_base, backup_incr, backup_manifest;
    int64_t backup_start_s{0}, backup_end_s{0};
    // Family settings and their state, owned by each family's file.
    std::shared_ptr<void> functions;
    // CLIENT, ACL, FUNCTION's state (cache_core_c.cpp); `gate` runs its check before every command, `script_check`
    // before every command a script calls, `in_gate` while the gate itself runs one.
    std::shared_ptr<void> core_c;
    bool gate{false}, in_gate{false}, script_check{false};
    std::shared_ptr<void> json_cfg, ts_cfg, bf_cfg, vset_cfg, ar_cfg;
};

// The notification classes, one bit each, as Redis 8.12 numbers them.
enum : uint32_t
{
    nk_keyspace   = 1u << 0,   // K
    nk_keyevent   = 1u << 1,   // E
    nk_generic    = 1u << 2,   // g
    nk_string     = 1u << 3,   // $
    nk_list       = 1u << 4,   // l
    nk_set        = 1u << 5,   // s
    nk_hash       = 1u << 6,   // h
    nk_zset       = 1u << 7,   // z
    nk_expired    = 1u << 8,   // x
    nk_evicted    = 1u << 9,   // e
    nk_stream     = 1u << 10,  // t
    nk_keymiss    = 1u << 11,  // m
    nk_module     = 1u << 13,  // d
    nk_new        = 1u << 14,  // n
    nk_overwrite  = 1u << 15,  // o
    nk_typechange = 1u << 16,  // c
    nk_bitmap     = 1u << 18,  // b
    nk_subspace   = 1u << 19,  // S
    nk_subevent   = 1u << 20,  // T
    nk_subitem    = 1u << 21,  // I
    nk_subspevent = 1u << 22,  // V
    nk_array      = 1u << 23,  // a
    nk_all        = nk_generic | nk_string | nk_list | nk_set | nk_hash | nk_zset | nk_expired | nk_evicted |
                    nk_stream | nk_module | nk_bitmap | nk_array,
    // The four forms a subkey event takes, and every channel family an event can be told on.
    nk_sub        = nk_subspace | nk_subevent | nk_subitem | nk_subspevent,
    nk_told_on    = nk_keyspace | nk_keyevent | nk_sub
};

inline uint32_t notify_bit(char c)
{
    switch (c)
    {
        case 'K': return nk_keyspace;   case 'E': return nk_keyevent;
        case 'g': return nk_generic;    case '$': return nk_string;
        case 'l': return nk_list;       case 's': return nk_set;
        case 'h': return nk_hash;       case 'z': return nk_zset;
        case 'x': return nk_expired;    case 'e': return nk_evicted;
        case 't': return nk_stream;     case 'm': return nk_keymiss;
        case 'd': return nk_module;     case 'n': return nk_new;
        case 'o': return nk_overwrite;  case 'c': return nk_typechange;
        case 'b': return nk_bitmap;     case 'a': return nk_array;
        case 'S': return nk_subspace;   case 'T': return nk_subevent;
        case 'I': return nk_subitem;    case 'V': return nk_subspevent;
        case 'A': return nk_all;
        default:  return 0;
    }
}

// Redis's keyspaceEventsFlagsToString: the classes in its order, A for all of them.
inline std::string notify_text_of(uint32_t f)
{
    std::string s;
    if ((f & nk_all) == nk_all) s += 'A';
    else
    {
        const char order[] = "g$lshzxetdba";
        for (const char* c = order; *c; ++c)
            if (f & notify_bit(*c)) s += *c;
    }
    const char tail[] = "nocKEmSTIV";
    for (const char* c = tail; *c; ++c)
        if (f & notify_bit(*c)) s += *c;
    return s;
}
