// FT.SUGADD, FT.SUGGET, FT.SUGDEL, FT.SUGLEN: the Redis Query Engine's suggestion dictionaries, a value of their own
// type at a key (TYPE trietype0), with Redis's scores (a prefix's match by the share of the entry it covers, an entry
// the prefix is whole as 2^31, a fuzzy match taken down by its edits), and the table that names every FT.* command
// so the shards route it: the keyed ones by their key, the others to every shard, their parts put together.
#include <algorithm>
#include <cmath>
#include <cstring>
#include <optional>
#include <vector>

#include "cache_ext_impl.h"
#include "cache_ft.h"
#include "cache_store.h"
#include "../../shared/search/rq_query.h"
#include "../../shared/search/rq_text.h"

namespace
{

struct entry
{
    std::string s;
    double score{0};
    std::optional<std::string> payload;
};

class sug_trie final : public ext_object
{
public:
    std::vector<entry> entries;

    ext_kind kind() const override { return ext_kind::sugtrie; }
    std::unique_ptr<ext_object> clone() const override { return std::make_unique<sug_trie>(*this); }
    size_t heap_bytes() const override
    {
        size_t n = sizeof(*this) + entries.capacity() * sizeof(entry);
        for (const entry& e : entries)
            n += e.s.capacity() + (e.payload ? e.payload->capacity() : 0);
        return n;
    }
    void serialize(std::string& out) const override
    {
        out += '\x01';
        const auto u32 = [&](uint32_t v) {
            char b[4];
            std::memcpy(b, &v, 4);
            out.append(b, 4);
        };
        u32(static_cast<uint32_t>(entries.size()));
        for (const entry& e : entries)
        {
            u32(static_cast<uint32_t>(e.s.size()));
            out += e.s;
            char b[8];
            std::memcpy(b, &e.score, 8);
            out.append(b, 8);
            out += e.payload ? '\x01' : '\x00';
            if (e.payload)
            {
                u32(static_cast<uint32_t>(e.payload->size()));
                out += *e.payload;
            }
        }
    }
    size_t size() const override { return entries.size(); }

    entry* find(std::string_view s)
    {
        for (entry& e : entries)
            if (e.s == s)
                return &e;
        return nullptr;
    }
};

size_t runes(std::string_view s)
{
    size_t n = 0;
    for (const char c : s)
        n += (static_cast<unsigned char>(c) & 0xC0) != 0x80;
    return n;
}

sug_trie* sug_at(ext_ctx& c, std::string_view key, bool& wrong)
{
    c.st.check_expiry(key);
    return static_cast<sug_trie*>(c.st.ext_find(key, ext_kind::sugtrie, wrong));
}

void sugadd(ext_ctx& c)
{
    if (c.n < 4)
        return c.out.arity("ft.sugadd");
    double score = 0;
    {
        std::string t(c.a[3]);
        char* e = nullptr;
        score = std::strtod(t.c_str(), &e);
        if (t.empty() || *e || std::isnan(score))
            return c.out.err("ERR invalid score");
    }
    bool incr = false;
    std::optional<std::string> payload;
    for (int i = 4; i < c.n; ++i)
    {
        if (ieq(c.a[i], "incr"))
            incr = true;
        else if (ieq(c.a[i], "payload") && i + 1 < c.n)
            payload = std::string(c.a[++i]);
        else
            return c.out.err("Unknown argument `" + std::string(c.a[i]) + "`");
    }
    bool wrong = false;
    sug_trie* t = sug_at(c, c.a[1], wrong);
    if (wrong)
        return c.out.wrongtype();
    if (!t)
    {
        auto made = std::make_unique<sug_trie>();
        ext_object* o = c.st.ext_make(c.a[1], std::move(made));
        if (!o)
            return c.out.err("OOM command not allowed when used memory > 'maxmemory'.");
        t = static_cast<sug_trie*>(o);
    }
    const std::string s(c.a[2]);
    c.st.ext_change(c.a[1], *t, [&](ext_object&) {
        if (s.empty())
            return;
        if (entry* e = t->find(s))
        {
            e->score = incr ? e->score + score : score;
            if (payload)
                e->payload = payload;
        }
        else
            t->entries.push_back(entry{s, score, payload});
    });
    c.out.integer(static_cast<int64_t>(t->entries.size()));
    c.repl();
}

void sugget(ext_ctx& c)
{
    if (c.n < 3)
        return c.out.arity("ft.sugget");
    bool fuzzy = false, withscores = false, withpayloads = false;
    int64_t max = 5;
    for (int i = 3; i < c.n; ++i)
    {
        if (ieq(c.a[i], "fuzzy"))
            fuzzy = true;
        else if (ieq(c.a[i], "withscores"))
            withscores = true;
        else if (ieq(c.a[i], "withpayloads"))
            withpayloads = true;
        else if (ieq(c.a[i], "max"))
        {
            if (i + 1 >= c.n)
                return c.out.err("SEARCH_PARSE_ARGS MAX: Expected an argument, but none provided");
            if (!pi64(c.a[i + 1], max))
                return c.out.err("SEARCH_PARSE_ARGS MAX: Could not convert argument to expected type");
            if (max <= 0)
                return c.out.err("SEARCH_PARSE_ARGS MAX: Value is outside acceptable bounds");
            ++i;
        }
        else
            return c.out.err("SEARCH_PARSE_ARGS Unrecognized argument: " + std::string(c.a[i]));
    }
    bool wrong = false;
    sug_trie* t = sug_at(c, c.a[1], wrong);
    if (wrong)
        return c.out.wrongtype();
    const std::string prefix = socketley::search::rq::fold(c.a[2]);
    const size_t plen = runes(prefix);
    struct found
    {
        const entry* e;
        float score;
    };
    std::vector<found> hits;
    if (t && !prefix.empty())
        for (const entry& e : t->entries)
        {
            const std::string low = socketley::search::rq::fold(e.s);
            int dist = -1;
            if (low.starts_with(prefix))
                dist = 0;
            else if (fuzzy)
            {
                // The least edits between the prefix and some beginning of the entry.
                for (size_t k = 0; k <= low.size(); ++k)
                {
                    if (k < low.size() && (static_cast<unsigned char>(low[k]) & 0xC0) == 0x80)
                        continue;
                    if (socketley::search::rq::edit_distance_within(low.substr(0, k), prefix, 1))
                    {
                        const int d = socketley::search::rq::edit_distance(low.substr(0, k), prefix);
                        if (dist < 0 || d < dist)
                            dist = d;
                    }
                }
            }
            if (dist < 0)
                continue;
            const size_t len = runes(low);
            float sc = len <= plen ? 2147483648.0f
                                   : static_cast<float>(e.score) / std::sqrt(static_cast<float>(len - plen + 1));
            if (dist > 0)
                sc *= std::exp(-2.0f * static_cast<float>(dist));
            hits.push_back({&e, sc});
        }
    std::stable_sort(hits.begin(), hits.end(), [](const found& a, const found& b) { return a.score > b.score; });
    if (hits.size() > static_cast<size_t>(max))
        hits.resize(static_cast<size_t>(max));
    c.out.arr(hits.size() * (1 + withscores + withpayloads));
    for (const found& h : hits)
    {
        c.out.bulk(h.e->s);
        if (withscores)
            c.out.dbl(static_cast<double>(h.score));
        if (withpayloads)
        {
            if (h.e->payload)
                c.out.bulk(*h.e->payload);
            else
                c.out.null();
        }
    }
}

void sugdel(ext_ctx& c)
{
    if (c.n != 3)
        return c.out.arity("ft.sugdel");
    bool wrong = false;
    sug_trie* t = sug_at(c, c.a[1], wrong);
    if (wrong)
        return c.out.wrongtype();
    if (!t)
        return c.out.integer(0);
    bool gone = false;
    c.st.ext_change(c.a[1], *t, [&](ext_object&) {
        const auto it = std::find_if(t->entries.begin(), t->entries.end(), [&](const entry& e) { return e.s == c.a[2]; });
        if (it != t->entries.end())
        {
            t->entries.erase(it);
            gone = true;
        }
    });
    if (gone && t->entries.empty())
        c.st.del(c.a[1]);
    c.out.integer(gone ? 1 : 0);
    if (gone)
        c.repl();
}

void suglen(ext_ctx& c)
{
    if (c.n != 2)
        return c.out.arity("ft.suglen");
    bool wrong = false;
    sug_trie* t = sug_at(c, c.a[1], wrong);
    if (wrong)
        return c.out.wrongtype();
    c.out.integer(t ? static_cast<int64_t>(t->entries.size()) : 0);
}

// The FT.* commands cache_ft answers: listed here so the shards route them, never called from here.
void ft_routed(ext_ctx& c) { c.out.err("ERR FT.* is answered by the cache's FT engine"); }

constexpr uint8_t g = xf_gather;

const ext_cmd cmds[] = {
    {"ft.sugadd", sugadd, xf_write},
    {"ft.sugget", sugget, 0},
    {"ft.sugdel", sugdel, xf_write},
    {"ft.suglen", suglen, 0},
    {"ft.create", ft_routed, g},
    {"ft._createifnx", ft_routed, g},
    {"ft.alter", ft_routed, g},
    {"ft._alterifnx", ft_routed, g},
    {"ft.dropindex", ft_routed, g},
    {"ft._dropindexifx", ft_routed, g},
    {"ft.drop", ft_routed, g},
    {"ft._dropifx", ft_routed, g},
    {"ft.aliasadd", ft_routed, g},
    {"ft._aliasaddifnx", ft_routed, g},
    {"ft.aliasupdate", ft_routed, g},
    {"ft.aliasdel", ft_routed, g},
    {"ft._aliasdelifx", ft_routed, g},
    {"ft.dictadd", ft_routed, g},
    {"ft.dictdel", ft_routed, g},
    {"ft.synupdate", ft_routed, g},
    {"ft.synadd", ft_routed, g},
    {"ft.config", ft_routed, g},
    {"ft.search", ft_routed, g},
    {"ft.aggregate", ft_routed, g},
    {"ft.profile", ft_routed, g},
    {"ft.hybrid", ft_routed, g},
    {"ft.info", ft_routed, g},
    {"ft.tagvals", ft_routed, g},
    {"ft.spellcheck", ft_routed, g},
    {"ft.mget", ft_routed, g},
    {"ft.add", ft_routed, 0},
    {"ft.safeadd", ft_routed, 0},
    {"ft.del", ft_routed, 0},
    {"ft.get", ft_routed, 0},
};

}   // namespace

ext_family ext_family_search()
{
    return {cmds, std::size(cmds)};
}

std::unique_ptr<ext_object> ext_load_sug(std::string_view blob)
{
    if (blob.empty() || blob[0] != '\x01')
        return nullptr;
    size_t at = 1;
    const auto u32 = [&](uint32_t& v) {
        if (blob.size() - at < 4)
            return false;
        std::memcpy(&v, blob.data() + at, 4);
        at += 4;
        return true;
    };
    auto t = std::make_unique<sug_trie>();
    uint32_t n = 0;
    if (!u32(n))
        return nullptr;
    for (uint32_t i = 0; i < n; ++i)
    {
        entry e;
        uint32_t len = 0;
        if (!u32(len) || blob.size() - at < len)
            return nullptr;
        e.s.assign(blob.substr(at, len));
        at += len;
        if (blob.size() - at < 9)
            return nullptr;
        std::memcpy(&e.score, blob.data() + at, 8);
        at += 8;
        const bool has = blob[at++] != 0;
        if (has)
        {
            uint32_t pl = 0;
            if (!u32(pl) || blob.size() - at < pl)
                return nullptr;
            e.payload = std::string(blob.substr(at, pl));
            at += pl;
        }
        t->entries.push_back(std::move(e));
    }
    return t;
}
