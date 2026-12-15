// The door of Redis 8's newer commands into the cache: one table of every family's commands, the context each runs
// in, the module types' place in the store (DUMP/RESTORE, OBJECT, a follower's copy), the replication record that
// carries any of them binary-safe, and the keyspace notifications.
#include "cache_instance.h"
#include "cache_ext.h"
#include "cache_ext_impl.h"
#include "cache_ext_state.h"
#include "resp_command_table.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <climits>
#include <chrono>
#include <cstring>
#include <ctime>

#include "../../shared/ipc/cache_command.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/wall_clock.h"

// ─── the module types ───────────────────────────────────────────────────────

std::string_view ext_type_name(ext_kind k)
{
    switch (k)
    {
        case ext_kind::json:       return "ReJSON-RL";
        case ext_kind::timeseries: return "TSDB-TYPE";
        case ext_kind::bloom:      return "MBbloom--";
        case ext_kind::cuckoo:     return "MBbloomCF";
        case ext_kind::cms:        return "CMSk-TYPE";
        case ext_kind::topk:       return "TopK-TYPE";
        case ext_kind::tdigest:    return "TDIS-TYPE";
        case ext_kind::vectorset:  return "vectorset";
        case ext_kind::array:      return "array";
        case ext_kind::sugtrie:    return "trietype0";
    }
    return "none";
}

uint8_t ext_kind_of_name(std::string_view name)
{
    for (uint8_t k = 1; k <= 10; ++k)
    {
        const std::string_view n = ext_type_name(static_cast<ext_kind>(k));
        if (n.size() == name.size() && std::equal(n.begin(), n.end(), name.begin(), [](char a, char b) {
                return (a | 0x20) == (b | 0x20);
            }))
            return k;
    }
    return 0;
}

// A family not linked in reads nothing back.
__attribute__((weak)) std::unique_ptr<ext_object> ext_load_json(std::string_view) { return nullptr; }
__attribute__((weak)) std::unique_ptr<ext_object> ext_load_ts(std::string_view) { return nullptr; }
__attribute__((weak)) std::unique_ptr<ext_object> ext_load_prob(ext_kind, std::string_view) { return nullptr; }
__attribute__((weak)) std::unique_ptr<ext_object> ext_load_vset(std::string_view) { return nullptr; }
__attribute__((weak)) std::unique_ptr<ext_object> ext_load_array(std::string_view) { return nullptr; }
__attribute__((weak)) std::unique_ptr<ext_object> ext_load_sug(std::string_view) { return nullptr; }
__attribute__((weak)) bool ext_gather_ts(const std::string_view*, size_t, std::string&) { return false; }
__attribute__((weak)) bool ext_config_ts(std::string_view, std::string_view, std::string&, std::string& stored)
{
    (void)stored;
    return true;
}
__attribute__((weak)) ext_family ext_family_bits() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_geo() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_core() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_core2() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_core3() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_core4() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_server() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_json() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_prob() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_ts() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_vset() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_array() { return {nullptr, 0}; }
__attribute__((weak)) ext_family ext_family_search() { return {nullptr, 0}; }

std::unique_ptr<ext_object> ext_deserialize(ext_kind k, std::string_view blob)
{
    switch (k)
    {
        case ext_kind::json:       return ext_load_json(blob);
        case ext_kind::timeseries: return ext_load_ts(blob);
        case ext_kind::bloom: case ext_kind::cuckoo: case ext_kind::cms: case ext_kind::topk: case ext_kind::tdigest:
            return ext_load_prob(k, blob);
        case ext_kind::vectorset:  return ext_load_vset(blob);
        case ext_kind::array:      return ext_load_array(blob);
        case ext_kind::sugtrie:    return ext_load_sug(blob);
    }
    return nullptr;
}

ext_object* cache_store::ext_find(std::string_view key, ext_kind k, bool& wrong)
{
    wrong = false;
    check_expiry(key);
    if (!m_ext.empty())
        if (auto it = m_ext.find(key); it != m_ext.end())
        {
            if (it->second.p && it->second.p->kind() == k) { touch_lru(key); return it->second.p.get(); }
            wrong = true;
            return nullptr;
        }
    wrong = exists(key);
    return nullptr;
}

const ext_object* cache_store::ext_get(std::string_view key, ext_kind k, bool& wrong) const
{
    return const_cast<cache_store*>(this)->ext_find(key, k, wrong);
}

const ext_object* cache_store::ext_any(std::string_view key) const
{
    if (m_ext.empty()) return nullptr;
    auto it = m_ext.find(key);
    return it == m_ext.end() ? nullptr : it->second.p.get();
}

ext_object* cache_store::ext_make(std::string_view key, std::unique_ptr<ext_object> v)
{
    const size_t need = new_key_cost(key.size()) + v->heap_bytes();
    if (!check_memory(need, key))
        return nullptr;
    const bool fresh = m_on_new && !exists(key);
    auto it = m_ext.insert_or_assign(std::string(key), ext_value(std::move(v))).first;
    track_add(entry_cost(it->first, it->second));
    touch_lru(key);
    if (fresh && m_on_new) m_on_new(m_on_new_ctx, key);
    return it->second.p.get();
}

const std::string* cache_store::string_peek(std::string_view key, bool& wrong)
{
    wrong = false;
    check_expiry(key);
    if (auto it = m_data.find(key); it != m_data.end())
    {
        touch_lru(key);
        return &it->second;
    }
    wrong = has_type_conflict_for_string(key);
    return nullptr;
}

// ─── DUMP and RESTORE ───────────────────────────────────────────────────────
// A payload is the value's type, its body, a version and a CRC-64 over both, as Redis's is shaped (its own bytes are
// RDB's; a payload is only ever read back by this cache).

namespace
{
enum : uint8_t { dump_string = 0, dump_list = 1, dump_set = 2, dump_hash = 3, dump_zset = 4, dump_stream = 5,
                 dump_ext = 6, dump_set_ex = 7, dump_hash_ex = 8 };
constexpr uint16_t dump_version = 1;

void put_u32(std::string& o, uint32_t v) { o.append(reinterpret_cast<const char*>(&v), 4); }
void put_i64(std::string& o, int64_t v) { o.append(reinterpret_cast<const char*>(&v), 8); }
void put_str(std::string& o, std::string_view s) { put_u32(o, static_cast<uint32_t>(s.size())); o.append(s); }

void seal(std::string& out)
{
    out.append(reinterpret_cast<const char*>(&dump_version), 2);
    const uint64_t c = socketley::crc::crc64nvme(out.data(), out.size());
    out.append(reinterpret_cast<const char*>(&c), 8);
}

struct reader
{
    const char* p;
    const char* e;
    bool u32(uint32_t& v)
    {
        if (e - p < 4) return false;
        std::memcpy(&v, p, 4);
        p += 4;
        return true;
    }
    bool str(std::string& s)
    {
        uint32_t n = 0;
        if (!u32(n) || static_cast<size_t>(e - p) < n) return false;
        s.assign(p, n);
        p += n;
        return true;
    }
    bool i64(int64_t& v)
    {
        if (e - p < 8) return false;
        std::memcpy(&v, p, 8);
        p += 8;
        return true;
    }
};

// A hash's or set's member deadlines behind its members, as their count and (member, unix ms) pairs.
void put_member_ttls(std::string& out, const member_deadlines& d)
{
    put_u32(out, static_cast<uint32_t>(d.size()));
    d.each([&](std::string_view m, int64_t at) {
        put_str(out, m);
        put_i64(out, at);
    });
}
}   // namespace

void cache_store::dump_value(const ext_value& v, std::string& out, bool saved)
{
    out.push_back(static_cast<char>(dump_ext));
    out.push_back(static_cast<char>(v.p->kind()));
    if (saved) v.p->serialize_saved(out);
    else v.p->serialize(out);
    seal(out);
}

bool cache_store::dump_key(std::string_view key, std::string& out)
{
    check_expiry(key);
    out.clear();
    if (dump_rdb(key, out)) return true;
    if (auto it = m_data.find(key); it != m_data.end())
    {
        out.push_back(static_cast<char>(dump_string));
        out.append(it->second);
    }
    else if (auto it = m_lists.find(key); it != m_lists.end())
    {
        out.push_back(static_cast<char>(dump_list));
        put_u32(out, static_cast<uint32_t>(it->second.size()));
        for (const auto& v : it->second) put_str(out, v);
    }
    else if (auto it = m_sets.find(key); it != m_sets.end())
    {
        const member_deadlines* d = member_ttl_capable(key) ? member_ttls(key) : nullptr;
        out.push_back(static_cast<char>(d ? dump_set_ex : dump_set));
        put_u32(out, static_cast<uint32_t>(it->second.size()));
        for (const auto& m : it->second) put_str(out, m);
        if (d) put_member_ttls(out, *d);
    }
    else if (auto it = m_hashes.find(key); it != m_hashes.end())
    {
        const member_deadlines* d = member_ttl_capable(key) ? member_ttls(key) : nullptr;
        out.push_back(static_cast<char>(d ? dump_hash_ex : dump_hash));
        put_u32(out, static_cast<uint32_t>(it->second.size()));
        for (const auto& [f, v] : it->second) { put_str(out, f); put_str(out, v); }
        if (d) put_member_ttls(out, *d);
    }
    else if (auto it = m_zsets.find(key); it != m_zsets.end())
    {
        out.push_back(static_cast<char>(dump_zset));
        put_u32(out, static_cast<uint32_t>(it->second.size()));
        for (const auto& [sc, m] : it->second.order)
        {
            put_str(out, m);
            out.append(reinterpret_cast<const char*>(&sc), 8);
        }
    }
    else if (auto it = m_streams.find(key); it != m_streams.end())
    {
        out.push_back(static_cast<char>(dump_stream));
        it->second.serialize(out);
    }
    else if (auto it = m_ext.find(key); it != m_ext.end())
    {
        dump_value(it->second, out);
        return true;
    }
    else
        return false;
    seal(out);
    return true;
}

cache_store::restore_result cache_store::restore_key(std::string_view key, std::string_view payload, int64_t ttl_ms,
                                                     bool replace, bool whole)
{
    // This cache's own payload ends in its version 1 and a CRC-64/NVMe, which a Redis payload's CRC-64/Jones never
    // matches; anything else is read as Redis's.
    if (payload.size() >= 11)
    {
        uint16_t ver = 0;
        std::memcpy(&ver, payload.data() + payload.size() - 10, 2);
        uint64_t crc = 0;
        std::memcpy(&crc, payload.data() + payload.size() - 8, 8);
        if (ver == dump_version && socketley::crc::crc64nvme(payload.data(), payload.size() - 8) == crc)
            return restore_own(key, payload, ttl_ms, replace, whole);
    }
    return restore_rdb(key, payload, ttl_ms, replace);
}

cache_store::restore_result cache_store::restore_own(std::string_view key, std::string_view payload, int64_t ttl_ms,
                                                     bool replace, bool whole)
{
    check_expiry(key);
    if (exists(key) && !replace)
        return restore_result::busy;
    const std::string_view body = payload.substr(1, payload.size() - 11);
    reader r{body.data(), body.data() + body.size()};
    std::string k(key);
    const auto done = [&]() {
        if (ttl_ms > 0) set_expiry_ms(key, ttl_ms);
        return restore_result::ok;
    };
    // The member deadlines behind a set's or hash's members, read before the key changes.
    std::vector<std::pair<std::string, int64_t>> due;
    const auto read_ttls = [&]() {
        uint32_t n = 0;
        if (!r.u32(n)) return false;
        for (uint32_t i = 0; i < n; ++i)
        {
            std::string m;
            int64_t at = 0;
            if (!r.str(m) || !r.i64(at)) return false;
            due.emplace_back(std::move(m), at);
        }
        return true;
    };
    // Those deadlines given to the key restored, the members already past theirs left out.
    const auto with_ttls = [&]() {
        adopt_loaded_member_ttls(std::string(key), due, socketley::wall::now_ms());
        if (!exists(key)) return restore_result::ok;
        return done();
    };
    if (!check_memory(new_key_cost(key.size()) + body.size(), key))
        return restore_result::denied;
    switch (static_cast<uint8_t>(payload[0]))
    {
        case dump_string:
            del(key);
            adopt_loaded_string(std::move(k), std::string(body));
            return done();
        case dump_list:
        {
            uint32_t n = 0;
            if (!r.u32(n)) return restore_result::bad_payload;
            list_inner l;
            for (uint32_t i = 0; i < n; ++i)
            {
                std::string v;
                if (!r.str(v)) return restore_result::bad_payload;
                l.push_back(std::move(v));
            }
            if (l.empty()) return restore_result::bad_payload;
            del(key);
            adopt_loaded_list(std::move(k), std::move(l));
            return done();
        }
        case dump_set:
        case dump_set_ex:
        {
            uint32_t n = 0;
            if (!r.u32(n)) return restore_result::bad_payload;
            set_inner s;
            for (uint32_t i = 0; i < n; ++i)
            {
                std::string v;
                if (!r.str(v)) return restore_result::bad_payload;
                s.insert(std::move(v));
            }
            if (s.empty()) return restore_result::bad_payload;
            const bool ex = static_cast<uint8_t>(payload[0]) == dump_set_ex;
            if (ex && !read_ttls()) return restore_result::bad_payload;
            del(key);
            adopt_loaded_set(std::move(k), std::move(s));
            return ex ? with_ttls() : done();
        }
        case dump_hash:
        case dump_hash_ex:
        {
            uint32_t n = 0;
            if (!r.u32(n)) return restore_result::bad_payload;
            hash_inner h;
            for (uint32_t i = 0; i < n; ++i)
            {
                std::string f, v;
                if (!r.str(f) || !r.str(v)) return restore_result::bad_payload;
                h.set(f, v);
            }
            if (h.size() == 0) return restore_result::bad_payload;
            const bool ex = static_cast<uint8_t>(payload[0]) == dump_hash_ex;
            if (ex && !read_ttls()) return restore_result::bad_payload;
            del(key);
            adopt_loaded_hash(std::move(k), std::move(h));
            return ex ? with_ttls() : done();
        }
        case dump_zset:
        {
            uint32_t n = 0;
            if (!r.u32(n)) return restore_result::bad_payload;
            zset_inner z;
            for (uint32_t i = 0; i < n; ++i)
            {
                std::string m;
                double sc = 0;
                if (!r.str(m) || r.e - r.p < 8) return restore_result::bad_payload;
                std::memcpy(&sc, r.p, 8);
                r.p += 8;
                double old = 0;
                if (z.score_of(m, old)) z.rescore(m, old, sc);
                else z.add(sc, m);
            }
            if (z.empty()) return restore_result::bad_payload;
            del(key);
            adopt_loaded_zset(std::move(k), std::move(z));
            return done();
        }
        case dump_stream:
        {
            stream_inner s;
            if (!s.deserialize(body)) return restore_result::bad_payload;
            del(key);
            adopt_loaded_stream(std::move(k), std::move(s));
            return done();
        }
        case dump_ext:
        {
            if (body.empty()) return restore_result::bad_payload;
            auto v = ext_deserialize(static_cast<ext_kind>(body[0]), body.substr(1));
            if (!v) return restore_result::bad_payload;
            // A client's series comes back standing alone, as RedisTimeSeries restores one: its rules and source stay
            // behind.
            if (!whole && v->kind() == ext_kind::timeseries) v = v->clone();
            del(key);
            adopt_loaded_ext(std::move(k), ext_value(std::move(v)));
            return done();
        }
        default:
            return restore_result::bad_payload;
    }
}

namespace
{
// A string Redis would hold as an integer: digits only, no leading zero or '+', and within int64.
bool int_like(std::string_view v, int64_t& n)
{
    if (v.empty() || v.size() > 20) return false;
    const size_t i = v[0] == '-' ? 1 : 0;
    if (i == v.size() || (v[i] == '0' && v.size() > i + 1) || (i == 1 && v[i] == '0')) return false;
    for (size_t k = i; k < v.size(); ++k)
        if (v[k] < '0' || v[k] > '9') return false;
    return std::from_chars(v.data(), v.data() + v.size(), n).ec == std::errc{};
}

// The bytes one element takes in a listpack, its header and back-length included, as the format documents them.
size_t listpack_entry(std::string_view v)
{
    int64_t n = 0;
    size_t e = 0;
    if (int_like(v, n))
        e = n >= 0 && n <= 127 ? 1 : n >= -4096 && n <= 4095 ? 2 : n >= INT16_MIN && n <= INT16_MAX ? 3
            : n >= -8388608 && n <= 8388607 ? 4 : n >= INT32_MIN && n <= INT32_MAX ? 5 : 9;
    else
        e = v.size() + (v.size() <= 63 ? 1 : v.size() <= 4095 ? 2 : 5);
    return e + (e <= 127 ? 1 : e < 16383 ? 2 : e < 2097151 ? 3 : e < 268435455 ? 4 : 5);
}
}   // namespace

std::string_view cache_store::encoding(std::string_view key) const
{
    m_enc_track = true;
    encoding_settle();
    return encoding_read(key);
}

// What Redis's lazyfree weighs a value by: its elements in a table form, a quicklist's nodes, and 1 for one block.
size_t cache_store::free_effort(std::string_view key) const
{
    size_t n = 0;
    if (const auto it = m_lists.find(key); it != m_lists.end()) n = it->second.size();
    else if (const auto st = m_sets.find(key); st != m_sets.end()) n = st->second.size();
    else if (const auto ht = m_hashes.find(key); ht != m_hashes.end()) n = ht->second.size();
    else if (const auto zt = m_zsets.find(key); zt != m_zsets.end()) n = zt->second.order.size();
    // A stream's blocks, and each group with its pending entries, stand for Redis's radix tree nodes and allocations.
    else if (const auto xt = m_streams.find(key); xt != m_streams.end())
    {
        size_t e = xt->second.block_count();
        if (const auto* g = xt->second.groups())
            for (const auto& [name, grp] : *g) e += 1 + grp.pel.size();
        return std::max<size_t>(e, 1);
    }
    // Under 65 elements no form weighs more than the threshold, and the form is not worth working out.
    if (n <= 64) return 1;
    const std::string_view e = encoding_read(key);
    if (e == "hashtable" || e == "btree" || e == "skiplist") return n;
    if (e != "quicklist") return 1;
    // A quicklist's nodes: the fill in entries, or its listpacks' bytes over the node size.
    static constexpr size_t levels[] = {4096, 8192, 16384, 32768, 65536};
    const int64_t fill = m_enc_lim.list_size;
    if (fill > 0) return (n + static_cast<size_t>(fill) - 1) / static_cast<size_t>(fill);
    const size_t node = levels[std::min<int64_t>(-fill, 5) - 1];
    size_t nodes = 1, bytes = 7;
    for (std::string_view v : m_lists.find(key)->second)
    {
        const size_t b = listpack_entry(v);
        if (bytes + b > node) { ++nodes; bytes = 7; }
        bytes += b;
    }
    return nodes;
}

std::string_view cache_store::encoding_read(std::string_view key) const
{
    const auto held_it = m_enc_held.empty() ? m_enc_held.end() : m_enc_held.find(std::string(key));
    const uint8_t held = held_it == m_enc_held.end() ? 0 : held_it->second;
    const auto hold = [&](uint8_t level) {
        if (level > held) m_enc_held[std::string(key)] = level;
    };
    const enc_limits& lim = m_enc_lim;
    if (auto it = m_data.find(key); it != m_data.end())
    {
        const std::string& v = it->second;
        // APPEND, SETRANGE and the bit commands leave a string raw whatever it reads as.
        if (held == enc_raw) return "raw";
        int64_t n = 0;
        if (int_like(v, n)) return "int";
        // A HyperLogLog is made raw by PFADD whatever its size.
        if (v.size() >= 16 && v.compare(0, 4, "HYLL") == 0) return "raw";
        return v.size() <= 44 ? "embstr" : "raw";
    }
    if (auto it = m_lists.find(key); it != m_lists.end())
    {
        // A list is a listpack until it outgrows list-max-listpack-size (entries when positive, bytes when negative),
        // and a quicklist goes back only when a write shrinks it to half that, as Redis converts on shrinking only.
        static constexpr size_t levels[] = {4096, 8192, 16384, 32768, 65536};
        const int64_t fill = lim.list_size;
        const size_t size_limit = fill < 0 ? levels[std::min<int64_t>(-fill, 5) - 1] : 8192;
        const size_t count_limit = fill < 0 ? SIZE_MAX : static_cast<size_t>(std::max<int64_t>(fill, 1));
        const size_t count = it->second.size();
        size_t bytes = 7;
        bool large = false;
        if (count <= count_limit && count * 2 + 7 <= size_limit)
        {
            for (std::string_view e : it->second)
            {
                bytes += listpack_entry(e);
                large = large || e.size() > size_limit;
                if (bytes > size_limit) break;
            }
        }
        else
            bytes = SIZE_MAX;
        const std::string k(key);
        if (bytes > size_limit || count > count_limit)
        {
            hold(enc_quick);
            m_enc_qlen[k] = count;
            return "quicklist";
        }
        const bool half = fill < 0 ? bytes <= size_limit / 2 : count <= count_limit / 2;
        if (held == enc_quick)
        {
            const auto seen = m_enc_qlen.find(k);
            const bool shrunk = seen == m_enc_qlen.end() || count < seen->second;
            if (large || !half || !shrunk)
            {
                m_enc_qlen[k] = count;
                return "quicklist";
            }
            if (seen != m_enc_qlen.end()) m_enc_qlen.erase(seen);
        }
        if (held_it != m_enc_held.end()) m_enc_held.erase(held_it);
        return "listpack";
    }
    if (auto it = m_sets.find(key); it != m_sets.end())
    {
        const size_t count = it->second.size();
        bool ints = true;
        size_t longest = 0;
        for (const auto& m : it->second)
        {
            int64_t n = 0;
            ints = ints && int_like(m, n);
            longest = std::max(longest, m.size());
        }
        const bool packs = count <= static_cast<size_t>(std::max<int64_t>(lim.set_entries, 0)) &&
                           longest <= static_cast<size_t>(std::max<int64_t>(lim.set_value, 0));
        // A set that was given member deadlines is listpackex while small, never intset.
        if (member_ttl_capable(key))
        {
            if (held == enc_table || !packs)
            {
                hold(enc_table);
                return "hashtable";
            }
            return "listpackex";
        }
        // Intset, listpack and hashtable are left only upwards: a set that once held a string stays a listpack.
        if (held == enc_table) return "hashtable";
        if (ints && held == 0 && count <= static_cast<size_t>(std::max<int64_t>(lim.set_intset, 0))) return "intset";
        if (packs && !(ints && held == 0))
        {
            hold(enc_set_listpack);
            return "listpack";
        }
        hold(enc_table);
        return "hashtable";
    }
    if (auto it = m_hashes.find(key); it != m_hashes.end())
    {
        bool small = it->second.size() <= static_cast<size_t>(std::max<int64_t>(lim.hash_entries, 0));
        const size_t cap = static_cast<size_t>(std::max<int64_t>(lim.hash_value, 0));
        for (const auto& [f, v] : it->second)
            if (f.size() > cap || v.size() > cap)
            {
                small = false;
                break;
            }
        if (is_template(key)) return small ? "template-listpack" : "template-array";
        // A hash that outgrew its listpack stays a hashtable.
        if (held == enc_table || !small)
        {
            hold(enc_table);
            return "hashtable";
        }
        if (member_ttl_capable(key)) return "listpackex";
        return "listpack";
    }
    // A sorted set's two forms are Redis 8.12's two, and like them its packed form is left only for good.
    if (auto it = m_zsets.find(key); it != m_zsets.end())
        return it->second.order.big() ? "btree" : "listpack";
    if (m_streams.find(key) != m_streams.end()) return "stream";
    if (auto it = m_ext.find(key); it != m_ext.end())
        return it->second.p && it->second.p->kind() == ext_kind::array ? "sliced-array" : "raw";
    return {};
}

// ─── the table ──────────────────────────────────────────────────────────────

namespace
{
struct ext_entry
{
    uint32_t h;
    const ext_cmd* c;
};

const std::vector<ext_entry>& ext_table()
{
    static const std::vector<ext_entry> t = [] {
        std::vector<ext_entry> v;
        for (const ext_family f : { ext_family_bits(), ext_family_geo(), ext_family_core(), ext_family_server(),
                                    ext_family_json(), ext_family_prob(), ext_family_ts(), ext_family_vset(),
                                    ext_family_array(), ext_family_core2(), ext_family_core3(), ext_family_core4(),
                                    ext_family_search() })
            for (size_t i = 0; i < f.n; ++i) v.push_back({ fnv1a(f.cmds[i].name), &f.cmds[i] });
        std::sort(v.begin(), v.end(), [](const ext_entry& a, const ext_entry& b) { return a.h < b.h; });
        return v;
    }();
    return t;
}

// Every routed command asks this, the core's own included, so it is one probe of an open table rather than a search.
const ext_cmd* ext_lookup(uint32_t h)
{
    static constexpr uint32_t mask = 4095;
    static const auto index = [] {
        std::array<ext_entry, mask + 1> a{};
        for (const ext_entry& e : ext_table())
        {
            uint32_t i = e.h & mask;
            while (a[i].c && a[i].h != e.h) i = (i + 1) & mask;
            // The first of equal hashes is the one the sorted table's search found.
            if (!a[i].c) a[i] = e;
        }
        return a;
    }();
    for (uint32_t i = h & mask;; i = (i + 1) & mask)
    {
        if (!index[i].c) return nullptr;
        if (index[i].h == h) return index[i].c;
    }
}
}   // namespace

bool cache_instance::ext_owns(uint32_t h)
{
    return cache_command_meta(h).ext;
}

bool cache_instance::ext_writes(uint32_t h)
{
    const ext_cmd* c = ext_lookup(h);
    return c && (c->flags & xf_write);
}

bool cache_instance::save_points_set() const
{
    if (!m_xs) return false;
    const auto it = m_xs->config.find("save");
    return it != m_xs->config.end() && !it->second.empty();
}

ext_state& cache_instance::xs()
{
    if (!m_xs) m_xs = std::make_unique<ext_state>();
    return *m_xs;
}

void cache_instance::ext_command(client_connection* conn, uint32_t h, std::string_view* args, int argc)
{
    const ext_cmd* c = ext_lookup(h);
    // A container's subcommand, for CLIENT LIST's cmd=.
    if (c && argc > 1 && !conn->in_exec) conn->cl_sub = fnv1a_lower(args[1]);
    std::string& rb = conn->response_buf;
    const bool r3 = conn->resp_proto == 3 || m_reply_r3;
    ext_ctx ctx{ *this, conn, args, argc, h, rw{ rb, r3 }, m_store };
    if (!c)
    {
        ctx.out.err("ERR unknown command");
        return;
    }
    if ((c->flags & xf_write) && ctx.readonly_refused())
        return;
    c->fn(ctx);
}

// ─── the context ────────────────────────────────────────────────────────────

bool ext_ctx::readonly_refused()
{
    if (ci.m_mode != cache_mode_readonly || ci.m_applying_replicated)
        return false;
    out.err("READONLY You can't write against a read only replica.");
    return true;
}

void ext_ctx::repl_key(std::string_view key)
{
    if (!ci.write_done()) return;
    if (key.find(' ') != std::string_view::npos || key.find('\n') != std::string_view::npos)
    {
        ci.repl_unfaithful(key);
        return;
    }
    std::string rec = "rapply ";
    rec.append(key.empty() ? std::string_view("-") : key);
    rec.push_back(' ');
    socketley::stream_args_encode(rec, a, static_cast<size_t>(n));
    ci.replicate_command(rec);
}

void ext_ctx::repl()
{
    repl_key(n > 1 ? a[1] : std::string_view{});
}

void ext_ctx::repl_as(std::string_view key, const std::vector<std::string_view>& args)
{
    if (!ci.write_done()) return;
    if (key.find(' ') != std::string_view::npos || key.find('\n') != std::string_view::npos)
    {
        ci.repl_unfaithful(key);
        return;
    }
    std::string rec = "rapply ";
    rec.append(key.empty() ? std::string_view("-") : key);
    rec.push_back(' ');
    socketley::stream_args_encode(rec, args.data(), args.size());
    ci.replicate_command(rec);
}

void ext_ctx::repl_as(std::string_view key, std::initializer_list<std::string_view> args)
{
    repl_as(key, std::vector<std::string_view>(args));
}

void ext_ctx::notify(char cls, std::string_view event, std::string_view key, const std::vector<std::string_view>* subs)
{
    ci.keyspace_notify(notify_bit(cls), event, key, subs);
}

void ext_ctx::ready(std::string_view key)
{
    ci.key_ready(key);
}

void ext_ctx::touched(std::string_view key)
{
    ci.note_key_written(key);
}

bool ext_ctx::applying() const { return ci.m_applying_replicated; }
bool ext_ctx::in_script() const
{
#ifndef SOCKETLEY_NO_LUA
    return ci.m_script_depth > 0;
#else
    return false;
#endif
}
bool ext_ctx::in_multi() const { return conn->in_exec; }
int64_t ext_ctx::now_ms() const { return socketley::wall::now_ms(); }
ext_state& ext_ctx::xs() { return ci.xs(); }

// ─── keyspace notifications ─────────────────────────────────────────────────

void cache_instance::keyspace_notify(uint32_t cls, std::string_view event, std::string_view key,
                                     const std::vector<std::string_view>* subs)
{
    if (SOCKETLEY_LIKELY(!m_xs) || !(m_xs->notify & cls) || !(m_xs->notify & nk_told_on))
        return;
    // Inside a watched core command the events wait for the ones its outcome adds before them (cache_core_a.cpp).
    if (m_ks_depth > 0)
    {
        m_ks_queue.push_back({ cls, std::string(event), std::string(key), {} });
        if (subs) m_ks_queue.back().subs.assign(subs->begin(), subs->end());
        return;
    }
    ks_publish(cls, event, key, subs);
}

void cache_instance::ks_publish(uint32_t cls, std::string_view event, std::string_view key,
                                const std::vector<std::string_view>* subs)
{
    if (!m_xs || !(m_xs->notify & cls)) return;
    const auto send = [&](std::string_view ch, std::string_view msg) {
        publish(ch, msg);
        // A subscriber connected to another shard hears it too.
        if (m_shard_n > 1) fan_publish_siblings(ch, msg);
    };
    if (m_xs->notify & nk_keyspace)
    {
        std::string ch = "__keyspace@0__:";
        ch.append(key);
        send(ch, event);
    }
    if (m_xs->notify & nk_keyevent)
    {
        std::string ch = "__keyevent@0__:";
        ch.append(event);
        send(ch, key);
    }
    if (!subs || subs->empty() || !(m_xs->notify & nk_sub)) return;
    // Redis 8.12's subkey channels name each field or member as its length, a colon and its bytes, comma-joined.
    const auto counted = [](std::string& out, std::string_view s) {
        out.append(std::to_string(s.size()));
        out.push_back(':');
        out.append(s);
    };
    std::string list;
    for (const std::string_view s : *subs)
    {
        if (!list.empty()) list.push_back(',');
        counted(list, s);
    }
    if (m_xs->notify & nk_subspace)
    {
        std::string ch = "__subkeyspace@0__:", msg(event);
        ch.append(key);
        msg.push_back('|');
        msg.append(list);
        send(ch, msg);
    }
    if (m_xs->notify & nk_subevent)
    {
        std::string ch = "__subkeyevent@0__:", msg;
        ch.append(event);
        counted(msg, key);
        msg.push_back('|');
        msg.append(list);
        send(ch, msg);
    }
    if (m_xs->notify & nk_subitem)
        for (const std::string_view s : *subs)
        {
            std::string ch = "__subkeyspaceitem@0__:";
            ch.append(key);
            ch.push_back('\n');
            ch.append(s);
            send(ch, event);
        }
    if (m_xs->notify & nk_subspevent)
    {
        std::string ch = "__subkeyspaceevent@0__:";
        ch.append(event);
        ch.push_back('|');
        ch.append(key);
        send(ch, list);
    }
}

// ─── the replication record ─────────────────────────────────────────────────

// "rapply <key> <encoded arguments>": a command of these families as a client sent it (or the effect it had), run
// again by the follower and the journal's replay as a client's command, its answer dropped.
void cache_instance::ext_apply_record(client_connection* conn, std::string_view args, std::string& rb)
{
    std::vector<std::string_view> a;
    const size_t sp = args.find(' ');
    if (!m_applying_replicated || sp == std::string_view::npos ||
        !socketley::stream_args_decode(args.substr(sp + 1), a) || a.empty())
    {
        rb.append("failed: unknown command\n", 24);
        return;
    }
    std::string held;
    held.swap(conn->response_buf);
    const uint8_t proto = conn->resp_proto;
    conn->resp_proto = 2;
    process_resp_command_local(conn, a.data(), static_cast<int>(a.size()));
    conn->resp_proto = proto;
    const bool failed = !conn->response_buf.empty() && conn->response_buf[0] == '-';
    conn->response_buf.swap(held);
    rb.append(failed ? "failed: refused\n" : "ok\n");
}

// ─── keys of any command, by Redis's key specs ──────────────────────────────

const resp_command_info* cache_command_info(std::string_view name)
{
    static const auto index = [] {
        std::vector<std::pair<uint32_t, const resp_command_info*>> t;
        for (const auto& c : resp_command_table) t.emplace_back(fnv1a(c.name), &c);
        std::sort(t.begin(), t.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
        return t;
    }();
    const uint32_t h = fnv1a_lower(name);
    auto it = std::lower_bound(index.begin(), index.end(), h, [](const auto& e, uint32_t v) { return e.first < v; });
    return it != index.end() && it->first == h ? it->second : nullptr;
}

std::atomic<const cache_meta_slot*> cache_meta_slots{nullptr};

// The direct key index of `h` shifted into its word: a one-key command whose router asks nothing but where that key
// lives, which every check process_resp_command_routed makes before its classification passes untouched.
static int32_t cache_direct_word(uint32_t h)
{
    if (cache_classify(h) != cache_cmd_class::single_key || cache_needs_one_shard(h)) return 0;
    switch (h)
    {
        case fnv1a("exists"): case fnv1a("touch"): case fnv1a("del"): case fnv1a("unlink"):
        case fnv1a("multi"): case fnv1a("exec"): case fnv1a("discard"): case fnv1a("unwatch"):
        case fnv1a("reset"): case fnv1a("quit"): case fnv1a("watch"):
        case fnv1a("eval"): case fnv1a("evalsha"): case fnv1a("xread"): case fnv1a("xreadgroup"):
            return 0;
        default:
            return cache_key_arg(h) << 1;
    }
}

const cache_meta_slot* cache_meta_build()
{
    static constexpr uint32_t mask = (1u << cache_meta_bits) - 1;
    static const auto table = [] {
        std::array<cache_meta_slot, mask + 1> t{};
        // Open addressing spread by a Fibonacci multiply; the first entry of a hash is the one asked, as the sorted
        // tables' searches found it.
        const auto slot = [&t](uint32_t key) -> cache_meta_slot& {
            uint32_t i = (key * 0x9E3779B1u) >> (32 - cache_meta_bits);
            while (t[i].v != 0 && t[i].h != key) i = (i + 1) & mask;
            return t[i];
        };
        for (const auto& c : resp_command_table)
        {
            if (c.name.find('|') != std::string_view::npos || c.arity == 0) continue;
            cache_meta_slot& e = slot(fnv1a(c.name));
            if (e.v != 0) continue;
            // A container's count is its subcommand's to judge, so no count of arguments passes its entry.
            const uint32_t h = fnv1a(c.name);
            e = {h, (c.help3.empty() ? c.arity : cache_arity_container) * 8 | cache_direct_word(h)};
        }
        // A command only the families know has no arity here, and its bit alone keeps the slot taken.
        for (const ext_entry& x : ext_table())
        {
            cache_meta_slot& e = slot(x.h);
            e.h = x.h;
            e.v = (e.v & ~6) | 1;
        }
        return t;
    }();
    cache_meta_slots.store(table.data(), std::memory_order_release);
    return table.data();
}

int cache_command_arity(uint32_t h)
{
    return cache_command_meta(h).arity;
}

namespace
{
// The name a command was registered under, as COMMAND INFO gives it: a module's may be upper case.
std::string_view registered_name(const resp_command_info& c)
{
    const std::string_view i = c.info3;
    const size_t a = i.find("\r\n$");
    const size_t b = a == std::string_view::npos ? a : i.find("\r\n", a + 2);
    const size_t e = b == std::string_view::npos ? b : i.find("\r\n", b + 2);
    return e == std::string_view::npos ? c.name : i.substr(b + 2, e - b - 2);
}
}   // namespace

void cache_arity_error(std::string& rb, std::string_view name)
{
    rb.append("-ERR wrong number of arguments for '");
    const size_t at = rb.size();
    resp::append_one_line(rb, name);
    for (size_t k = at; k < rb.size(); ++k)
        if (rb[k] >= 'A' && rb[k] <= 'Z') rb[k] = static_cast<char>(rb[k] + 32);
    rb.append("' command\r\n");
}

bool cache_arity_refused(std::string& rb, const std::string_view* args, int argc, bool inside)
{
    const resp_command_info* c = cache_command_info(args[0]);
    if (!c) return false;
    // This cache's own forms of a Redis command, which Redis's count does not allow: DBSIZE TYPE <type>.
    if (c->name == "dbsize" && argc == 3 && fnv1a_lower(args[1]) == fnv1a("type")) return false;
    // A sibling's part or a journal's line carries a marker argument (\x01...); a client's \x01 is a value like any.
    if (inside)
        for (int i = 1; i < argc; ++i)
            if (!args[i].empty() && args[i][0] == '\x01') return false;
    const auto fits = [&](const resp_command_info& x) { return x.arity >= 0 ? argc == x.arity : argc >= -x.arity; };
    if (!c->help3.empty() && argc >= 2)
    {
        // A subcommand is judged by its own count, and one the table does not know is the container's to refuse.
        std::string full = lower(args[0]);
        full += '|';
        full += lower(args[1]);
        c = cache_command_info(full);
        if (!c || fits(*c)) return false;
        cache_arity_error(rb, c->name);
        return true;
    }
    if (fits(*c)) return false;
    rb.append("-ERR wrong number of arguments for '");
    resp::append_one_line(rb, registered_name(*c));
    rb.append("' command\r\n");
    return true;
}

bool cache_flagged_readonly(const std::string_view* args, int argc)
{
    if (argc >= 1 && !cache_command_info(args[0])) return cache_is_read_only(fnv1a_lower(args[0]));
    return cache_flagged(args, argc, "readonly");
}

bool cache_flagged(const std::string_view* args, int argc, std::string_view flag)
{
    const resp_command_info* c = argc >= 1 ? cache_command_info(args[0]) : nullptr;
    if (!c) return false;
    if (!c->help3.empty() && argc >= 2)
    {
        std::string sub = lower(args[0]);
        sub += '|';
        sub += lower(args[1]);
        if (const resp_command_info* s = cache_command_info(sub)) c = s;
    }
    for (std::string_view s = c->flags; !s.empty();)
    {
        const size_t sp = s.find(' ');
        if (s.substr(0, sp) == flag) return true;
        s = sp == std::string_view::npos ? std::string_view{} : s.substr(sp + 1);
    }
    return false;
}

// The keys `args` names by its command's key specs (a container's subcommand by its own), appended to `out`; with
// `writes_only` only those a spec says may be written.
void cache_spec_keys(const std::string_view* args, int argc, std::vector<std::string_view>& out, bool writes_only,
                     std::vector<const resp_key_spec*>* specs, bool* bad)
{
    if (argc < 1) return;
    const resp_command_info* c = cache_command_info(args[0]);
    if (!c) return;
    if (c->nspecs == 0 && argc >= 2)
    {
        std::string sub = lower(args[0]);
        sub += '|';
        sub += lower(args[1]);
        if (const resp_command_info* s = cache_command_info(sub)) c = s;
    }
    // SORT's STORE key has a spec Redis cannot write down (begin_search unknown), found here as its sortGetKeys does:
    // past LIMIT's two words and BY's and GET's one, the last STORE wins.
    const bool sort_store = c->name == "sort";
    if (sort_store && c->nspecs >= 1 && !writes_only && argc >= 2)
    {
        out.push_back(args[1]);
        if (specs) specs->push_back(&c->specs[0]);
    }
    if (sort_store)
    {
        int store = -1;
        for (int i = 2; i < argc; ++i)
        {
            if (ieq(args[i], "limit")) i += 2;
            else if (ieq(args[i], "get") || ieq(args[i], "by")) i += 1;
            else if (ieq(args[i], "store") && i + 1 < argc) store = i + 1;
        }
        if (store > 0)
        {
            out.push_back(args[store]);
            if (specs && c->nspecs >= 2) specs->push_back(&c->specs[1]);
        }
        return;
    }
    // A spec that runs past the arguments names no key of its own, as Redis's getKeysUsingKeySpecs finds none: the
    // command then refuses itself, where a CROSSSLOT for those keys would answer first.  The keys earlier specs named
    // stay, so CMS.MERGE's destination still finds the shard that answers for it, as a standalone server would.
    size_t out0 = out.size(), specs0 = specs ? specs->size() : 0;
    const auto invalid = [&] {
        if (bad) *bad = true;
        out.resize(out0);
        if (specs) specs->resize(specs0);
    };
    for (uint8_t si = 0; si < c->nspecs; ++si)
    {
        out0 = out.size();
        specs0 = specs ? specs->size() : 0;
        const resp_key_spec& s = c->specs[si];
        if (writes_only && !s.write) continue;
        int begin = -1;
        if (s.bs == 1) begin = s.bs_index;
        else if (s.bs == 2)
        {
            const int from = s.bs_index;
            if (from >= 0)
            {
                for (int i = from; i < argc; ++i)
                    if (ieq(args[i], lower(s.keyword))) { begin = i + 1; break; }
            }
            else
            {
                for (int i = argc + from; i >= 1; --i)
                    if (ieq(args[i], lower(s.keyword))) { begin = i + 1; break; }
            }
        }
        if (begin < 1 || begin >= argc) continue;
        if (s.fk == 1)
        {
            int last = s.p1;
            if (last >= 0) last = begin + last;
            else if (s.p3 > 0) last = begin + ((argc - begin) / s.p3) - 1;   // limit: a share of what is left
            else last = argc + last;
            const int step = s.p2 > 0 ? s.p2 : 1;
            if (last >= argc) return invalid();
            for (int i = begin; i <= last; i += step)
            {
                out.push_back(args[i]);
                if (specs) specs->push_back(&s);
            }
        }
        else if (s.fk == 2)
        {
            const int numidx = begin + s.p1;
            if (numidx >= argc) return invalid();
            int64_t num = 0;
            if (!pi64(args[numidx], num) || num < 0) return invalid();
            const int first = begin + s.p2;
            const int step = s.p3 > 0 ? s.p3 : 1;
            if (num > 0 && first + (num - 1) * step >= argc) return invalid();
            for (int64_t i = 0; i < num; ++i)
            {
                out.push_back(args[first + static_cast<int>(i) * step]);
                if (specs) specs->push_back(&s);
            }
        }
    }
}

void cache_instance::key_ready(std::string_view key)
{
    while (wake_one_waiter(key)) {}
}

ext_ctx::server_facts ext_ctx::server() const
{
    return { ci.m_repl_role == cache_instance::repl_follower ? 2 : ci.m_repl_role == cache_instance::repl_leader ? 1 : 0,
             ci.m_followers.size(), ci.m_replicate_target, ci.m_persistent_path, ci.m_journal.is_open(),
             ci.m_shard_n, ci.m_shard_i };
}

void ext_ctx::ttl_marked() { ci.mark_ttl_keys(); }

void ext_ctx::core(const std::vector<std::string_view>& args)
{
    std::vector<std::string_view> v(args);
    // The core writes RESP2; under RESP3 a sibling's answer is converted where the client's is.
    ci.process_resp_command_local(conn, v.data(), static_cast<int>(v.size()), fnv1a_lower(v[0]));
}

// ─── MONITOR, SLOWLOG, LATENCY ──────────────────────────────────────────────

void cache_instance::ext_hooks_update()
{
    m_ext_hooks = m_xs && (!m_xs->monitors.empty() || !m_xs->rreplicas.empty() || m_xs->timing || m_xs->gate || m_xs->hot_on);
    m_ext_nofast = m_ext_hooks || (m_xs && m_xs->notify != 0);
    m_ks_notify = m_xs && (m_xs->notify & nk_told_on) && (m_xs->notify & ~nk_told_on);
    m_store.log_evictions(m_ks_notify && (m_xs->notify & nk_evicted) ? &m_ks_evicted : nullptr);
    // A module type's new key says "new" where it is made, before the command's own event.
    if (m_ks_notify && (m_xs->notify & nk_new))
        m_store.on_new([](void* ci, std::string_view k) { static_cast<cache_instance*>(ci)->keyspace_notify(nk_new, "new", k); },
                       this);
    else
        m_store.on_new(nullptr, nullptr);
}

namespace
{

bool has_flag(std::string_view flags, std::string_view f)
{
    for (std::string_view s = flags; !s.empty();)
    {
        const size_t sp = s.find(' ');
        if (s.substr(0, sp) == f) return true;
        s = sp == std::string_view::npos ? std::string_view{} : s.substr(sp + 1);
    }
    return false;
}

// An argument as Redis's sdscatrepr writes it: quoted, with escapes for quotes, backslashes and unprintable bytes.
void quote_arg(std::string& out, std::string_view a)
{
    out.push_back('"');
    for (unsigned char ch : a)
    {
        switch (ch)
        {
            case '\\': out.append("\\\\"); break;
            case '"': out.append("\\\""); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            case '\a': out.append("\\a"); break;
            case '\b': out.append("\\b"); break;
            default:
                if (ch >= 0x20 && ch < 0x7f) out.push_back(static_cast<char>(ch));
                else
                {
                    static constexpr char hx[] = "0123456789abcdef";
                    out.append("\\x");
                    out.push_back(hx[ch >> 4]);
                    out.push_back(hx[ch & 15]);
                }
        }
    }
    out.push_back('"');
}

}   // namespace

void cache_instance::ext_observe(client_connection* conn, std::string_view* args, int argc)
{
    // CLIENT PAUSE, CLIENT REPLY and the ACL see a command first.
    if (m_xs->gate && !m_xs->in_gate)
    {
        core_c_observe(*this, conn, args, argc);
        return;
    }
    // A command a transaction queues is seen when EXEC runs it, as Redis feeds MONITOR and the slow log from there.
    if (conn->in_multi)
    {
        const uint32_t h = fnv1a_lower(args[0]);
        if (h != fnv1a("exec") && h != fnv1a("discard") && h != fnv1a("multi") && h != fnv1a("watch") &&
            h != fnv1a("reset") && h != fnv1a("quit"))
        {
            m_in_hook = true;
            process_resp_command(conn, args, argc);
            m_in_hook = false;
            return;
        }
    }
    ext_run_observed(conn, args, argc, false);
}

namespace
{
int64_t thread_cpu_ns()
{
    timespec ts{};
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000 + ts.tv_nsec;
}
}

void cache_instance::ext_latency_add(const std::string& event, int64_t ms)
{
    if (!m_xs) return;
    ext_state& x = *m_xs;
    if (x.latency_threshold_ms <= 0 || ms < x.latency_threshold_ms) return;
    auto& s = x.latency[event];
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    if (!s.empty() && s.back().first == now) s.back().second = std::max(s.back().second, ms);
    else s.emplace_back(now, ms);
    while (s.size() > 160) s.pop_front();
    x.latency_max[event] = std::max(x.latency_max[event], ms);
}

namespace
{

// The arguments Redis shows as "(redacted)" in the slow log: AUTH's, HELLO's and MIGRATE's credentials, an ACL user's
// name and rules, and the value of a CONFIG SET parameter it keeps secret.
std::vector<bool> slow_redacted(const std::string_view* a, int argc)
{
    std::vector<bool> hide(static_cast<size_t>(argc), false);
    const auto from = [&](int lo, int hi) { for (int i = lo; i < hi && i < argc; ++i) hide[static_cast<size_t>(i)] = true; };
    const uint32_t h = fnv1a_lower(a[0]);
    const uint32_t sub = argc > 1 ? fnv1a_lower(a[1]) : 0;
    if (h == fnv1a("auth")) from(1, argc);
    else if (h == fnv1a("hello"))
    {
        for (int i = 2; i + 2 < argc; ++i)
            if (fnv1a_lower(a[i]) == fnv1a("auth")) { from(i + 1, i + 3); break; }
    }
    else if (h == fnv1a("migrate"))
    {
        for (int i = 6; i < argc; ++i)
        {
            const uint32_t w = fnv1a_lower(a[i]);
            if (w == fnv1a("keys")) break;
            if (w == fnv1a("auth")) { from(i + 1, i + 2); ++i; }
            else if (w == fnv1a("auth2")) { from(i + 1, i + 3); i += 2; }
        }
    }
    else if (h == fnv1a("acl") && (sub == fnv1a("setuser") || sub == fnv1a("getuser") || sub == fnv1a("deluser")))
        from(2, argc);
    else if (h == fnv1a("config") && sub == fnv1a("set"))
        for (int i = 2; i + 1 < argc; i += 2)
        {
            const uint32_t p = fnv1a_lower(a[i]);
            if (p == fnv1a("masteruser") || p == fnv1a("masterauth") || p == fnv1a("requirepass") ||
                p == fnv1a("tls-key-file-pass") || p == fnv1a("tls-client-key-file-pass"))
                from(i + 1, i + 2);
        }
    return hide;
}

// An entry into the slow log and its totals, the oldest dropped past slowlog-max-len.
void slow_push(ext_state& x, ext_state::slow_entry&& e)
{
    e.id = x.slow_next++;
    ++x.slow_logged;
    const uint64_t us = static_cast<uint64_t>(std::max<int64_t>(e.micros, 0));
    x.slow_us_sum += us;
    x.slow_us_max = std::max(x.slow_us_max, us);
    auto& st = x.cmd_stats[e.cmd];
    ++st.slow_count;
    st.slow_us_sum += us;
    st.slow_us_max = std::max(st.slow_us_max, us);
    x.slowlog.push_front(std::move(e));
    while (x.slowlog.size() > x.slow_max) x.slowlog.pop_back();
}

}   // namespace

void cache_instance::slow_release(int fd)
{
    ext_state& x = *m_xs;
    const auto it = x.slow_held.find(fd);
    if (it == x.slow_held.end()) return;
    // Served by another client's command, it is logged after that command, as Redis serves it once the command ran.
    if (m_in_hook) x.slow_after.push_back(std::move(it->second));
    else if (x.slower_than_us >= 0 && x.slow_max > 0 && it->second.micros >= x.slower_than_us)
        slow_push(x, std::move(it->second));
    x.slow_held.erase(it);
}

void cache_instance::ext_run_observed(client_connection* conn, std::string_view* args, int argc, bool local)
{
    ext_state& x = *m_xs;
    const resp_command_info* info = cache_command_info(args[0]);
    // A container's flags are its subcommand's: CONFIG GET is an admin command where CONFIG names none.
    std::string name = lower(args[0]);
    if (info && !info->help3.empty() && argc > 1)
        if (const resp_command_info* sub = cache_command_info(name + "|" + lower(args[1])))
        {
            info = sub;
            name = std::string(sub->name);
        }
    const bool admin = info && has_flag(info->flags, "admin");
    // What Redis refuses before running it -- an unknown command or subcommand, a wrong count -- MONITOR never sees.
    const bool known = info && (info->help3.empty() || argc < 2 || info->name.find('|') != std::string_view::npos ||
                                fnv1a_lower(args[1]) == fnv1a("help"));
    const bool fits = info && (info->arity >= 0 ? argc == info->arity : argc >= -info->arity);
    // The line MONITOR shows, taken before the command runs because it may consume its arguments' buffer.
    std::string line;
#ifndef SOCKETLEY_NO_LUA
    const bool from_script = m_script_depth > 0;
#else
    const bool from_script = false;
#endif
    if (!x.monitors.empty() && !admin && known && fits && (conn->fd >= 0 || from_script))
    {
        const auto now = std::chrono::system_clock::now().time_since_epoch();
        const int64_t us = std::chrono::duration_cast<std::chrono::microseconds>(now).count();
        char ts[48];
        std::snprintf(ts, sizeof ts, "+%lld.%06lld [0 ", static_cast<long long>(us / 1000000),
                      static_cast<long long>(us % 1000000));
        line = ts;
        // A script's calls show as Redis shows them, under the name "lua" instead of a peer.
        line += from_script ? std::string("lua") : cache_peer_addr(conn->fd, false);
        line.push_back(']');
        // AUTH hides all it was given, HELLO the user and password after its AUTH.
        const bool auth = fnv1a_lower(args[0]) == fnv1a("auth");
        const bool hello = fnv1a_lower(args[0]) == fnv1a("hello");
        int hide_from = auth ? 1 : argc, hide_to = argc;
        if (hello)
            for (int i = 2; i + 2 < argc; ++i)
                if (fnv1a_lower(args[i]) == fnv1a("auth"))
                {
                    hide_from = i + 1;
                    hide_to = i + 3;
                    break;
                }
        for (int i = 0; i < argc; ++i)
        {
            line.push_back(' ');
            if (i >= hide_from && i < hide_to) line.append("\"(redacted)\"");
            else quote_arg(line, args[i]);
        }
        line.append("\r\n");
    }
    // The slow log's copy of the arguments, taken for the same reason, and only when the log could take it.
    const bool skip_slow = fnv1a_lower(args[0]) == fnv1a("exec");
    const bool may_log =
        x.timing && x.slower_than_us >= 0 && x.slow_max > 0 && !skip_slow && known && fits && !from_script;
    std::vector<std::string> shown;
    if (may_log)
    {
        // slowlog-entry-max-argc keeps the name and fills its last slot with the count of what it left out.
        const int keep = static_cast<int>(std::min<int64_t>(argc, x.slow_argc_max));
        const size_t len = static_cast<size_t>(x.slow_str_max);
        const std::vector<bool> hide = slow_redacted(args, argc);
        shown.reserve(static_cast<size_t>(keep));
        for (int i = 0; i < keep; ++i)
        {
            if (i == keep - 1 && argc > keep)
            {
                shown.push_back("... (" + std::to_string(argc - keep + 1) + " more arguments)");
                break;
            }
            // A secret is replaced before the cut, so a short limit cuts "(redacted)" as well.
            const std::string_view v = hide[static_cast<size_t>(i)] ? std::string_view("(redacted)") : args[i];
            std::string a(v.substr(0, len));
            if (v.size() > len) a += "... (" + std::to_string(v.size() - len) + " more bytes)";
            shown.push_back(std::move(a));
        }
    }
    // Fed before the command runs, so a script's calls follow the EVAL that made them, as in Redis.
    if (!line.empty())
        for (int fd : x.monitors)
        {
            if (fd < 0 || fd >= MAX_FDS || !m_conn_idx[fd] || fd == conn->fd) continue;
            client_connection* m = m_conn_idx[fd];
            if (m->closing) continue;
            m->write_queue.push_coalesced(line, 16384);
            if (!m->write_pending && !flush_write_queue(m)) m->closing = true;
        }
    const bool was = m_in_hook;
    m_in_hook = true;
    const size_t at = conn->response_buf.size();
    // HOTKEYS: the keys and the request's size, read before the command may consume its arguments.
    const bool hot = x.hot_on && known && fits && conn->fd >= 0;
    std::vector<std::string> hot_keys;
    uint64_t hot_in = 0;
    if (hot) core_c_hot_keys(args, argc, hot_keys, hot_in);
    // SYNC replicas: the command as it came, since running it may consume its arguments, and whether it wrote.
    const bool feed = !x.rreplicas.empty();
    std::vector<std::string> fed;
    const uint64_t writes0 = m_write_seq;
    int64_t ttl0 = -2;
    if (feed)
    {
        ++x.rrepl_depth;
        fed.assign(args, args + argc);
        if (argc > 1 && fnv1a_lower(args[0]) == fnv1a("increx")) ttl0 = m_store.expire_time(args[1], true);
        rrepl_note(args, argc);
    }
    const int64_t cpu0 = x.timing || hot ? thread_cpu_ns() : 0;
    const auto t0 = std::chrono::steady_clock::now();
    if (local) process_resp_command_local(conn, args, argc);
    else process_resp_command(conn, args, argc);
    const int64_t us =
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
    const int64_t cpu_ns = x.timing || hot ? thread_cpu_ns() - cpu0 : 0;
    m_in_hook = was;
    // Entries of the commands this one served, logged once it has been, whatever the path it returns by.
    struct after_flush
    {
        ext_state& x;
        bool outer;
        ~after_flush()
        {
            if (!outer || x.slow_after.empty()) return;
            for (auto& e : x.slow_after)
                if (x.slower_than_us >= 0 && x.slow_max > 0 && e.micros >= x.slower_than_us) slow_push(x, std::move(e));
            x.slow_after.clear();
        }
    } flush_after{x, !was};
    if (feed)
    {
        --x.rrepl_depth;
        // A transaction or a script is told by the effects of the commands it ran, never as itself.
        const uint32_t fh = fnv1a_lower(fed[0]);
        const bool container = fh == fnv1a("exec") || fh == fnv1a("eval") || fh == fnv1a("evalsha") ||
                               fh == fnv1a("eval_ro") || fh == fnv1a("evalsha_ro") || fh == fnv1a("fcall") ||
                               fh == fnv1a("fcall_ro");
        const std::string_view reply = std::string_view(conn->response_buf).substr(std::min(at, conn->response_buf.size()));
        // PUBLISH changes nothing and is propagated all the same, as Redis does outside a cluster.
        // An XADD that answers an ID wrote, or found its IDMP id already there, which Redis propagates as well.
        const bool forced = (fh == fnv1a("publish") && !reply.empty() && reply[0] == ':') ||
                            (fh == fnv1a("xadd") && !reply.empty() && reply[0] == '$' && !reply.starts_with("$-1"));
        m_rrepl_wrote = m_write_seq != writes0;
        if (!container && (m_rrepl_wrote || forced)) rrepl_effects(fed, reply, ttl0, x.rrepl_pending);
        m_rrepl_wrote = true;
        if (x.rrepl_depth == 0) rrepl_flush();
    }
    // HOTKEYS: the command's CPU and bytes to the keys it names (cache_core_c.cpp).
    if (hot && x.hot_on)
        core_c_hot(*this, hot_keys, hot_in + (conn->response_buf.size() > at ? conn->response_buf.size() - at : 0),
                   static_cast<uint64_t>(cpu_ns / 1000));
    if (!x.timing || !known) return;
    auto& st = x.cmd_stats[name];
    // A wrong count is refused before it runs in Redis, so it is a rejected call and not a call.
    if (!fits)
    {
        ++st.rejected;
        return;
    }
    ++st.calls;
    if (conn->response_buf.size() > at && (conn->response_buf[at] == '-' || conn->response_buf[at] == '!'))
        ++st.failed;
    st.usec += static_cast<uint64_t>(us);
    int b = 0;
    while (b < 39 && (int64_t{1} << b) < us) ++b;
    ++st.hist[b];
    // The command may have changed the threshold or the length, and Redis reads both once it has run; a command that
    // blocked is held and logged when its client leaves the wait (slow_release).
    const bool held = may_log && conn->blocked && conn->fd >= 0;
    if (may_log && x.slower_than_us >= 0 && x.slow_max > 0 && (held || us >= x.slower_than_us))
    {
        ext_state::slow_entry e;
        e.id = 0;
        e.when_s = static_cast<int64_t>(std::time(nullptr));
        e.micros = us;
        e.args = std::move(shown);
        e.peer = conn->fd >= 0 ? cache_peer_addr(conn->fd, false) : std::string();
        e.name = conn->client_name;
        e.argc = argc;
        e.cmd = name;
        // Measured from 10 ms on, as Redis does; a run of this length always used some CPU, so the floor is 1.
        e.cpu_us = 0;
        if (x.off_cpu && us >= 10000)
        {
            e.cpu_us = std::max<int64_t>(1, std::min<int64_t>((cpu_ns + 999) / 1000, us));
            // The turn that ran it was off the CPU as long as the command was.
            if (us - e.cpu_us >= 10000) { ++x.off_cpu_events; ++x.loop_off_cpu_events; }
        }
        if (held) x.slow_held[conn->fd] = std::move(e);
        else slow_push(x, std::move(e));
    }
    ext_latency_add(info && has_flag(info->flags, "fast") ? "fast-command" : "command", us / 1000);
}

// ─── shards ────────────────────────────────────────────────────────────────

bool cache_instance::ext_route(client_connection* conn, std::string_view* args, int argc)
{
    // A command that reads every key by a filter is run on each shard, marked so it answers with what it found, and
    // the parts are put together by its family (ext_gather_merge).
    if (SOCKETLEY_UNLIKELY(m_shard_n > 1) && !conn->cluster_port && argc > 0 &&
        !(args[argc - 1].size() > 1 && args[argc - 1][0] == '\x01'))
        if (const ext_cmd* c = ext_lookup(fnv1a_lower(args[0])); c && (c->flags & xf_gather) && can_cross(conn))
        {
            // FT.SEARCH asks the shards their statistics first, and in a second round (ft_second_round), into the
            // slot's second half of parts, their best hits scored by the statistics of all.
            const bool two = fnv1a_lower(args[0]) == fnv1a("ft.search");
            std::string raw;
            resp::encode_array_header_into(raw, argc + 1);
            for (int i = 0; i < argc; ++i) resp::encode_bulk_into(raw, args[i]);
            const bool r3 = conn->resp_proto == 3;
            resp::encode_bulk_into(raw, two ? (r3 ? std::string_view("\x01gathers3") : std::string_view("\x01gathers"))
                                            : (r3 ? std::string_view("\x01gather3") : std::string_view("\x01gather")));
            const uint32_t s = slot_open(conn, true, cache_merge::gather, two ? 2 * m_shard_n : m_shard_n);
            if (two)
            {
                m_collect->slots[s].tag.ft_round = true;
                m_collect->ft_rounds = true;
            }
            for (uint32_t sh = 0; sh < m_shard_n; ++sh) route_part(conn, sh, s, sh, raw, true);
            return true;
        }
    thread_local std::vector<std::string_view> keys;
    keys.clear();
    cache_spec_keys(args, argc, keys, false);
    if (keys.empty()) return false;
    // Keys in two slots are refused as Redis Cluster refuses them, though one shard may hold both slots.
    const uint32_t slot0 = cache_slot_of(keys[0]);
    const uint32_t owner = cache_shard_of_slot(slot0, m_shard_n);
    for (size_t i = 1; i < keys.size(); ++i)
        if (cache_slot_of(keys[i]) != slot0)
        {
            run_in_reply_order(conn, [&] {
                resp::encode_error_code_into(conn->response_buf,
                                             "CROSSSLOT Keys in request don't hash to the same slot");
            });
            return true;
        }
    note_key_owner(conn, owner);
    if (owner == m_shard_i) return false;
    if (conn->cluster_port)
    {
        const std::string_view k = keys[0];
        run_in_reply_order(conn, [&] { emit_moved(conn, k, owner, true); });
        return true;
    }
    if (SOCKETLEY_UNLIKELY(!can_cross(conn)))
    {
        run_in_reply_order(conn, [&] {
            emit_unrouted(conn, args[0], true, "names a key another shard owns, and this path cannot wait for it");
        });
        return true;
    }
    // HIMPORT SET names a fieldset this connection holds, so the owner is sent the fields with the values; one too short
    // for its count goes as it came, for the owner to refuse as Redis does before looking for the fieldset.
    std::vector<std::string> spelled;
    std::vector<std::string_view> spelled_v;
    if (SOCKETLEY_UNLIKELY(argc >= 5 && fnv1a_lower(args[0]) == fnv1a("himport") &&
                           fnv1a_lower(args[1]) == fnv1a("set")) &&
        himport_spelled(conn, args, argc, spelled))
    {
        spelled_v.assign(spelled.begin(), spelled.end());
        args = spelled_v.data();
        argc = static_cast<int>(spelled_v.size());
    }
    // The sibling answers in the client's protocol when the verb carries the RESP3 mark.
    const uint32_t slot = slot_open(conn, true, cache_merge::single, 1);
    std::string raw;
    resp::encode_array_header_into(raw, argc);
    if (conn->resp_proto == 3)
    {
        std::string v = "\x03";
        v.append(args[0]);
        resp::encode_bulk_into(raw, v);
    }
    else
        resp::encode_bulk_into(raw, args[0]);
    for (int i = 1; i < argc; ++i) resp::encode_bulk_into(raw, args[i]);
    route_part(conn, owner, slot, 0, raw, true);
    return true;
}

bool ext_gather_merge(const std::string_view* parts, size_t n, std::string& out)
{
    // A shard's refusal is the answer, as every shard reads the command alike.
    for (size_t i = 0; i < n; ++i)
        if (!parts[i].empty() && parts[i][0] == '-')
        {
            out.append(parts[i]);
            return true;
        }
    std::vector<std::string_view> blobs;
    for (size_t i = 0; i < n; ++i)
    {
        const std::string_view p = parts[i];
        // A shard a second round did not ask.
        if (p.empty()) continue;
        const size_t eol = p.find("\r\n");
        size_t len = 0;
        if (p.size() < 4 || p[0] != '$' || eol == std::string_view::npos ||
            std::from_chars(p.data() + 1, p.data() + eol, len).ec != std::errc{} || eol + 2 + len + 2 != p.size())
            return false;
        blobs.push_back(p.substr(eol + 2, len));
    }
    if (!blobs.empty() && blobs[0].starts_with("ft\n")) return ext_gather_ft(blobs.data(), blobs.size(), out);
    return !blobs.empty() && blobs[0].starts_with("ts\n") && ext_gather_ts(blobs.data(), blobs.size(), out);
}

// ─── blocking ──────────────────────────────────────────────────────────────

bool cache_instance::wake_rerun(uint64_t seq, client_connection* c)
{
    const std::vector<std::string> args = m_blocked[seq].rerun;
    std::vector<std::string_view> v(args.begin(), args.end());
    const size_t mark = c->response_buf.size();
    const uint64_t writes0 = m_write_seq;
    m_ext_waking = true;
    if (SOCKETLEY_UNLIKELY(m_xs && !m_xs->rreplicas.empty())) rrepl_note(v.data(), static_cast<int>(v.size()));
    process_resp_command_local(c, v.data(), static_cast<int>(v.size()), fnv1a_lower(v[0]));
    m_ext_waking = false;
    // What it did goes to the SYNC replicas as the non-blocking command Redis propagates in its place.
    if (SOCKETLEY_UNLIKELY(m_xs && !m_xs->rreplicas.empty()) && m_write_seq != writes0)
    {
        std::vector<std::vector<std::string>> fx;
        rrepl_effects(args, std::string_view(c->response_buf).substr(mark), -2, fx);
        for (auto& e : fx) rrepl_woken(std::move(e));
    }
    // Still nothing for it: it keeps its place, and the key's elements are left for nobody behind it either.
    if (c->response_buf.size() == mark) return false;
    forget_waiter(seq);
    c->blocked = false;
    pump(c);
    if (SOCKETLEY_UNLIKELY(!flush_responses(c))) c->closing = true;
    return true;
}

bool ext_ctx::waking() const { return ci.m_ext_waking; }

bool ext_ctx::block(const std::vector<std::string_view>& keys, double secs)
{
    if (ci.m_ext_waking) return true;
    if (conn->fd < 0)
    {
        out.err("ERR a blocking command waits on the shard that owns its keys -- connect to that shard's own "
                "cluster port to block on them");
        return false;
    }
    if (in_multi() || in_script() || conn->blocked)
    {
        out.null_array();
        return false;
    }
    cache_instance::blocked_pop w;
    w.fd = conn->fd;
    w.resp = true;
    w.seq = ++ci.m_block_seq;
    for (auto k : keys) w.keys.emplace_back(k);
    for (int i = 0; i < n; ++i) w.rerun.emplace_back(a[i]);
    rw t{ w.timeout_reply, out.r3 };
    t.null_array();
    if (secs > 0 && secs < 1e9)
        w.deadline = std::chrono::steady_clock::now() + std::chrono::microseconds(static_cast<int64_t>(secs * 1e6));
    const uint64_t seq = w.seq;
    auto [it, fresh] = ci.m_blocked.emplace(seq, std::move(w));
    (void)fresh;
    auto& parked = it->second;
    if (parked.needs_tick()) ++ci.m_ticking_waiters;
    parked.slots.reserve(parked.keys.size());
    for (const auto& k : parked.keys)
    {
        auto& q = ci.m_wait_key[k];
        parked.slots.push_back(q.insert(q.end(), seq));
    }
    ci.m_wait_fd[conn->fd] = seq;
    conn->blocked = true;
    ci.arm_block_timer();
    return true;
}

void ext_ctx::block_timeout_reply(std::string_view r)
{
    if (ci.m_ext_waking || !conn || conn->fd < 0) return;
    auto it = ci.m_wait_fd.find(conn->fd);
    if (it == ci.m_wait_fd.end()) return;
    auto b = ci.m_blocked.find(it->second);
    if (b != ci.m_blocked.end()) b->second.timeout_reply.assign(r);
}

void cache_instance::ext_note_ready(std::string_view* args, int argc)
{
    thread_local std::vector<std::string_view> keys;
    keys.clear();
    cache_spec_keys(args, argc, keys, true);
    for (auto k : keys)
    {
        auto it = m_wait_key.find(k);
        if (it == m_wait_key.end() || it->second.empty()) continue;
        // A parked command of these families is run again, and a BLPOP is served too where a write other than a
        // push (RENAME, SORT ... STORE, COPY) put a list under its key.
        auto b = m_blocked.find(it->second.front());
        if (b != m_blocked.end() && !b->second.stream) m_ext_ready.emplace_back(k);
    }
}
