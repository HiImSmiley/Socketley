// DUMP and RESTORE in Redis's RDB object format, so a payload travels between this cache and Redis 8.12 both ways: a
// key is written in the form its OBJECT ENCODING names, and every form Redis has written since 2.4 is read back.

#include "cache_store.h"
#include "../../shared/util/rdb_object.h"
#include "../../shared/util/rdb_writer.h"
#include "../../shared/util/wall_clock.h"

#include <algorithm>
#include <climits>
#include <cmath>
#include <cstdint>

namespace rdb = socketley::rdb;

namespace
{
// Members with their deadline (-1 for none), put in the order Redis keeps a listpack with deadlines in: those that
// have one by deadline, then the others as they were.
struct timed
{
    std::string_view m;
    std::string_view v;
    int64_t at;
};

void deadline_order(std::vector<timed>& t)
{
    std::stable_sort(t.begin(), t.end(), [](const timed& a, const timed& b) {
        const uint64_t x = a.at < 0 ? UINT64_MAX : static_cast<uint64_t>(a.at);
        const uint64_t y = b.at < 0 ? UINT64_MAX : static_cast<uint64_t>(b.at);
        return x < y;
    });
}

// The earliest deadline among them, 0 when none has one.
int64_t earliest(const std::vector<timed>& t)
{
    int64_t m = 0;
    for (const timed& e : t)
        if (e.at >= 0 && (m == 0 || e.at < m)) m = e.at;
    return m;
}
}   // namespace

bool cache_store::dump_rdb(std::string_view key, std::string& out) const
{
    if (!rdb_value(key, out, m_dump.compress)) return false;
    rdb::seal_payload(out, rdb::payload_version, true);
    return true;
}

bool cache_store::rdb_value(std::string_view key, std::string& out, bool z) const
{
    const auto type = [&](rdb::object_type t) { out.push_back(static_cast<char>(t)); };
    const auto finish = [] { return true; };

    if (auto it = m_data.find(key); it != m_data.end())
    {
        type(rdb::t_string);
        rdb::put_encoded(out, it->second, z);
        return finish();
    }

    if (auto it = m_lists.find(key); it != m_lists.end())
    {
        // A listpack is written as a quicklist of one packed node, as Redis writes it.
        std::vector<std::string> nodes;
        rdb::listpack lp;
        if (encoding_read(key) == "listpack")
            for (std::string_view e : it->second) lp.add(e);
        else
        {
            // The nodes a list pushed at its tail fills: up to list-max-listpack-size entries, or until the next
            // element and Redis's 8-byte margin would take a node past that many bytes (8 KiB for an entry count).
            static constexpr size_t levels[] = {4096, 8192, 16384, 32768, 65536};
            const int64_t fill = m_enc_lim.list_size;
            const size_t size_limit = fill < 0 ? levels[std::min<int64_t>(-fill, 5) - 1] : 8192;
            const size_t count_limit = fill < 0 ? SIZE_MAX : static_cast<size_t>(std::max<int64_t>(fill, 1));
            for (std::string_view e : it->second)
            {
                if (lp.count() > 0 && (lp.bytes() + e.size() + 8 > size_limit || lp.count() + 1 > count_limit))
                {
                    nodes.push_back(lp.finish());
                    lp = rdb::listpack();
                }
                lp.add(e);
            }
            // A quicklist that fits one node under today's limits was cut under smaller ones, and one node would
            // load back as a listpack, so it is written as two.
            if (nodes.empty() && lp.count() >= 2)
            {
                const size_t half = lp.count() / 2;
                rdb::listpack head;
                lp = rdb::listpack();
                size_t i = 0;
                for (std::string_view e : it->second) (i++ < half ? head : lp).add(e);
                nodes.push_back(head.finish());
            }
        }
        nodes.push_back(lp.finish());
        type(rdb::t_list_quicklist_2);
        rdb::put_len(out, nodes.size());
        for (const std::string& n : nodes)
        {
            rdb::put_len(out, 2);
            rdb::put_encoded(out, n, z);
        }
        return finish();
    }

    if (auto it = m_sets.find(key); it != m_sets.end())
    {
        const std::string_view enc = encoding_read(key);
        const member_deadlines* d = member_ttl_capable(key) ? member_ttls(key) : nullptr;
        if (enc == "intset")
        {
            std::vector<int64_t> v;
            v.reserve(it->second.size());
            for (const auto& m : it->second)
            {
                int64_t n = 0;
                rdb::listpack::int_like(m, n);
                v.push_back(n);
            }
            std::sort(v.begin(), v.end());
            type(rdb::t_set_intset);
            rdb::put_encoded(out, rdb::intset(v), z);
            return finish();
        }
        if (enc == "listpack")
        {
            rdb::listpack lp;
            for (const auto& m : it->second) lp.add(m);
            type(rdb::t_set_listpack);
            rdb::put_encoded(out, lp.finish(), z);
            return finish();
        }
        std::vector<timed> t;
        t.reserve(it->second.size());
        for (const auto& m : it->second) t.push_back({m, {}, d ? d->get(m) : -1});
        const int64_t min = earliest(t);
        if (enc == "listpackex")
        {
            deadline_order(t);
            rdb::listpack lp;
            for (const timed& e : t)
            {
                lp.add(e.m);
                lp.add_int(e.at < 0 ? 0 : e.at);
            }
            type(rdb::t_set_listpack_ex);
            rdb::put_ms(out, min);
            rdb::put_encoded(out, lp.finish(), z);
            return finish();
        }
        // A table: with deadlines each one relative to the earliest, one past it so that 0 stays free for none.
        type(min ? rdb::t_set_metadata : rdb::t_set);
        if (min) rdb::put_ms(out, min);
        rdb::put_len(out, t.size());
        for (const timed& e : t)
        {
            if (min) rdb::put_len(out, e.at < 0 ? 0 : static_cast<uint64_t>(e.at - min + 1));
            rdb::put_encoded(out, e.m, z);
        }
        return finish();
    }

    if (auto it = m_hashes.find(key); it != m_hashes.end())
    {
        const std::string_view enc = encoding_read(key);
        if (is_template(key))
        {
            // Self-contained, as DUMP writes a template hash: the field names as a listpack, then the values as a
            // listpack behind the template's number or one by one.
            const bool packed = enc == "template-listpack";
            // In template order, shorter names first and then by their bytes, the only order Redis reads one in.
            std::vector<std::pair<std::string_view, std::string_view>> fv;
            fv.reserve(it->second.size());
            for (const auto& [f, v] : it->second) fv.emplace_back(f, v);
            std::sort(fv.begin(), fv.end(), [](const auto& a, const auto& b) {
                return a.first.size() != b.first.size() ? a.first.size() < b.first.size() : a.first < b.first;
            });
            type(packed ? rdb::t_hash_tmpl_lp : rdb::t_hash_tmpl_array);
            rdb::put_len(out, 0);
            rdb::listpack names;
            for (const auto& e : fv) names.add(e.first);
            rdb::put_encoded(out, names.finish(), z);
            if (packed)
            {
                rdb::listpack vals;
                vals.add_int(0);
                for (const auto& e : fv) vals.add(e.second);
                rdb::put_encoded(out, vals.finish(), z);
            }
            else
                for (const auto& e : fv) rdb::put_encoded(out, e.second, z);
            return finish();
        }
        if (enc == "listpack")
        {
            rdb::listpack lp;
            for (const auto& [f, v] : it->second)
            {
                lp.add(f);
                lp.add(v);
            }
            type(rdb::t_hash_listpack);
            rdb::put_encoded(out, lp.finish(), z);
            return finish();
        }
        const member_deadlines* d = member_ttl_capable(key) ? member_ttls(key) : nullptr;
        std::vector<timed> t;
        t.reserve(it->second.size());
        for (const auto& [f, v] : it->second) t.push_back({f, v, d ? d->get(f) : -1});
        const int64_t min = earliest(t);
        if (enc == "listpackex")
        {
            deadline_order(t);
            rdb::listpack lp;
            for (const timed& e : t)
            {
                lp.add(e.m);
                lp.add(e.v);
                lp.add_int(e.at < 0 ? 0 : e.at);
            }
            type(rdb::t_hash_listpack_ex);
            rdb::put_ms(out, min);
            rdb::put_encoded(out, lp.finish(), z);
            return finish();
        }
        type(min ? rdb::t_hash_metadata : rdb::t_hash);
        if (min) rdb::put_ms(out, min);
        rdb::put_len(out, t.size());
        for (const timed& e : t)
        {
            if (min) rdb::put_len(out, e.at < 0 ? 0 : static_cast<uint64_t>(e.at - min + 1));
            rdb::put_encoded(out, e.m, z);
            rdb::put_encoded(out, e.v, z);
        }
        return finish();
    }

    if (auto it = m_zsets.find(key); it != m_zsets.end())
    {
        const zskiplist& order = it->second.order;
        if (!order.big())
        {
            rdb::listpack lp;
            std::string score;
            for (const auto& [sc, m] : order)
            {
                lp.add(m);
                // An integral score within half of long long's range is an integer entry, as Redis writes it.
                constexpr double half = static_cast<double>(LLONG_MAX / 2);
                if (sc >= -half && sc <= half && sc == static_cast<double>(static_cast<long long>(sc)))
                {
                    lp.add_int(static_cast<long long>(sc));
                    continue;
                }
                score.clear();
                ext_double_text(score, sc);
                lp.add(score);
            }
            type(rdb::t_zset_listpack);
            rdb::put_encoded(out, lp.finish(), z);
            return finish();
        }
        // The larger form from the highest score down, as Redis writes it.
        std::vector<std::pair<double, std::string_view>> all;
        all.reserve(order.size());
        for (const auto& [sc, m] : order) all.emplace_back(sc, m);
        type(rdb::t_zset_2);
        rdb::put_len(out, all.size());
        for (auto r = all.rbegin(); r != all.rend(); ++r)
        {
            rdb::put_encoded(out, r->second, z);
            rdb::put_double(out, r->first);
        }
        return finish();
    }
    return false;
}

cache_store::restore_result cache_store::restore_rdb(std::string_view key, std::string_view payload, int64_t ttl_ms,
                                                     bool replace)
{
    // Redis's order: the version and checksum, then a key already there, then the value itself.
    uint16_t version = 0;
    if (!rdb::payload_footer_ok(payload, m_dump.skip_check, version))
        return restore_result::bad_payload;
    check_expiry(key);
    if (exists(key) && !replace)
        return restore_result::busy;
    rdb::object o;
    if (!rdb::read_object(payload.substr(0, payload.size() - 10), version, o))
        return restore_result::bad_format;
    if (!check_memory(new_key_cost(key.size()) + payload.size(), key))
        return restore_result::denied;
    del(key);
    const std::string k(key);
    using kind = rdb::object::kind;
    switch (o.k)
    {
        case kind::string:
            adopt_loaded_string(std::string(k), std::move(o.str));
            break;
        case kind::list:
        {
            list_inner l;
            for (std::string& e : o.items) l.push_back(std::move(e));
            const size_t len = l.size();
            adopt_loaded_list(std::string(k), std::move(l));
            if (o.quick) encoding_quick(k, len);
            break;
        }
        case kind::set:
        {
            set_inner s;
            for (const std::string& m : o.items) s.insert(m);
            adopt_loaded_set(std::string(k), std::move(s));
            break;
        }
        case kind::zset:
        {
            // The form is picked once every member is in, as Redis picks it: a set that ends up packed has its -0
            // scores made 0, one that does not keeps them.
            zset_inner zs;
            for (size_t i = 0; i < o.items.size(); ++i) zs.order.emplace(o.scores[i], o.items[i]);
            if (!zs.order.big())
                for (size_t i = 0; i < o.items.size(); ++i)
                    if (o.scores[i] == 0 && std::signbit(o.scores[i])) zs.rescore(o.items[i], o.scores[i], 0.0);
            adopt_loaded_zset(std::string(k), std::move(zs));
            break;
        }
        case kind::hash:
        {
            hash_inner h;
            for (size_t i = 0; i < o.items.size(); ++i) h.set(o.items[i], o.values[i]);
            if (o.templ) template_order(h);
            adopt_loaded_hash(std::string(k), std::move(h));
            if (o.templ) mark_template(k);
            break;
        }
    }
    if (o.with_ttls)
    {
        // The members' deadlines, the ones already past dropping their members as loading does.
        std::vector<std::pair<std::string, int64_t>> due;
        for (size_t i = 0; i < o.ttls.size(); ++i)
            if (o.ttls[i] != 0) due.emplace_back(o.items[i], o.ttls[i]);
        adopt_loaded_member_ttls(k, due, socketley::wall::now_ms());
        if (!exists(key)) return restore_result::ok;
    }
    if (ttl_ms > 0) set_expiry_ms(key, ttl_ms);
    return restore_result::ok;
}
