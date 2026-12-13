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
    };
    std::deque<slow_entry> slowlog;
    uint64_t slow_next{0};
    int64_t slower_than_us{10000};
    size_t slow_max{128};

    // LATENCY: per event, (unix seconds, ms) samples, the latest 160.
    int64_t latency_threshold_ms{0};
    std::map<std::string, std::deque<std::pair<int64_t, int64_t>>> latency;
    std::map<std::string, int64_t> latency_max;

    // MONITOR: the descriptors that asked.
    std::set<int> monitors;

    // CONFIG SET values the cache keeps but does not act on beyond answering them back.
    std::map<std::string, std::string> config;

    // HOTKEYS.
    bool hot_on{false};
    std::unordered_map<std::string, uint64_t> hot_cpu, hot_net;
    int64_t hot_started_ms{0};
    uint64_t hot_k{10};
    bool hot_cpu_on{true}, hot_net_on{false};

    // Unix ms of the last dump this runtime wrote (LASTSAVE).
    int64_t last_save_s{0};
    // Family settings and their state, owned by each family's file.
    std::shared_ptr<void> functions;
    std::shared_ptr<void> json_cfg, ts_cfg, bf_cfg, vset_cfg;
};

// The notification classes, one bit each.
enum : uint32_t
{
    nk_keyspace = 1u << 0,   // K
    nk_keyevent = 1u << 1,   // E
    nk_generic  = 1u << 2,   // g
    nk_string   = 1u << 3,   // $
    nk_list     = 1u << 4,   // l
    nk_set      = 1u << 5,   // s
    nk_hash     = 1u << 6,   // h
    nk_zset     = 1u << 7,   // z
    nk_expired  = 1u << 8,   // x
    nk_evicted  = 1u << 9,   // e
    nk_stream   = 1u << 10,  // t
    nk_keymiss  = 1u << 11,  // m
    nk_module   = 1u << 12,  // d
    nk_new      = 1u << 13,  // n
    nk_overwrite = 1u << 14, // o
    nk_typechange = 1u << 15,// c
    nk_all      = nk_generic | nk_string | nk_list | nk_set | nk_hash | nk_zset | nk_expired | nk_evicted |
                  nk_stream | nk_module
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
        const char order[] = "g$lshzxetd";
        for (const char* c = order; *c; ++c)
            if (f & notify_bit(*c)) s += *c;
    }
    if (f & nk_keyspace) s += 'K';
    if (f & nk_keyevent) s += 'E';
    if (f & nk_keymiss) s += 'm';
    if (f & nk_new) s += 'n';
    if (f & nk_overwrite) s += 'o';
    if (f & nk_typechange) s += 'c';
    return s;
}
