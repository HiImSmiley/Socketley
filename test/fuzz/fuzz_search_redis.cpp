// Fuzz target: the cache's FT.* commands (socketley/runtime/cache/cache_ft*.cpp) and the Redis Query Engine readers
// under them (socketley/shared/search/rq_query.cpp, rq_expr.cpp, rq_agg.cpp): the query language in every dialect,
// APPLY and FILTER expressions, FT.AGGREGATE's pipeline, FT.HYBRID's arguments, and the shards' parts as the client's
// shard puts them together.
//
// Reachable by any client of a cache: every FT.* argument is sent as it is, and a part comes from a shard.
//
// Each input runs against a fresh store holding a few hashes under an index of every field type.  The first byte
// picks the mode, by its value modulo 7; its next bits pick the dialect and the protocol.
//
//   0  The rest is a query: FT.SEARCH, FT.EXPLAIN, FT.AGGREGATE and FT.PROFILE are asked it.
//   1  The rest, cut at blanks and NUL, is FT.SEARCH's arguments after the index.
//   2  The rest, cut the same way, is FT.AGGREGATE's arguments after the query `*`.
//   3  The rest, cut the same way, is FT.HYBRID's arguments after the index.
//   4  The rest is an expression: APPLY and FILTER are asked it, over loaded fields and over none.
//   5  The rest, cut the same way, is an FT.* verb its first word picks and its arguments.
//   6  The rest, cut at NUL, is the parts the shards answered, put together as the client's shard does.
//
// What must hold, beside no report from the sanitizers: every reply is one whole RESP value, nothing missing and
// nothing after it; two parts a shard gives are put together as one whole reply; parts no shard would give are read
// without harm; and a cursor a reply opens reads and closes.

#include "fuzz_common.h"
#include "runtime/cache/cache_ft.h"
#include "runtime/cache/cache_store.h"
#include "shared/search/phonetic.h"
#include "shared/search/rq_text.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace
{

// The end of the one RESP value at `at`, or npos where it is cut short or malformed.
size_t resp_end(std::string_view s, size_t at, int depth)
{
    if (depth > 64 || at >= s.size())
        return std::string_view::npos;
    const char t = s[at];
    const size_t nl = s.find("\r\n", at);
    if (nl == std::string_view::npos)
        return std::string_view::npos;
    const std::string_view line = s.substr(at + 1, nl - at - 1);
    size_t next = nl + 2;
    const auto count = [&](int64_t& n) {
        n = 0;
        bool neg = false;
        size_t i = 0;
        if (!line.empty() && line[0] == '-')
            neg = true, ++i;
        if (i >= line.size())
            return false;
        for (; i < line.size(); ++i)
        {
            if (line[i] < '0' || line[i] > '9' || n > (int64_t{1} << 40))
                return false;
            n = n * 10 + (line[i] - '0');
        }
        n = neg ? -n : n;
        return true;
    };
    switch (t)
    {
        case '+': case '-': case ':': case ',': case '(': case '#': case '_':
            return next;
        case '$': case '=': case '!':
        {
            int64_t n = 0;
            if (!count(n))
                return std::string_view::npos;
            if (n == -1 && t == '$')
                return next;
            if (n < 0 || next + static_cast<size_t>(n) + 2 > s.size() || s.substr(next + static_cast<size_t>(n), 2) != "\r\n")
                return std::string_view::npos;
            return next + static_cast<size_t>(n) + 2;
        }
        case '*': case '%': case '~': case '>': case '|':
        {
            int64_t n = 0;
            if (!count(n))
                return std::string_view::npos;
            if (n == -1 && t == '*')
                return next;
            if (n < 0)
                return std::string_view::npos;
            const int64_t items = t == '%' || t == '|' ? n * 2 : n;
            for (int64_t i = 0; i < items; ++i)
            {
                next = resp_end(s, next, depth + 1);
                if (next == std::string_view::npos)
                    return next;
            }
            // An attribute map comes before the value it describes.
            return t == '|' ? resp_end(s, next, depth + 1) : next;
        }
        default:
            return std::string_view::npos;
    }
}

struct world
{
    cache_store store;
    cache_ft ft{store, std::string()};
    bool r3{false};

    std::string run(const std::vector<std::string>& args)
    {
        std::vector<std::string_view> v(args.begin(), args.end());
        std::string rb;
        std::vector<std::string> doomed;
        std::vector<std::vector<std::string>> hsets;
        ft.command(v.data(), static_cast<int>(v.size()), rb, doomed, r3, &hsets);
        while (ft.work(1'000'000))
        {
        }
        FUZZ_CHECK(!rb.empty(), "an FT.* command gave no reply");
        FUZZ_CHECK(resp_end(rb, 0, 0) == rb.size(), "an FT.* reply is not one whole RESP value");
        return rb;
    }

    void hset(const std::string& key, const std::vector<std::pair<std::string, std::string>>& fields)
    {
        for (const auto& [f, v] : fields)
            store.hset(key, f, v);
        ft.touched(key);
    }

    world()
    {
        run({"FT.CREATE", "idx", "ON", "HASH", "PREFIX", "1", "d:", "SCHEMA", "title", "TEXT", "WEIGHT", "2", "SORTABLE",
             "body", "TEXT", "NOSTEM", "price", "NUMERIC", "SORTABLE", "tags", "TAG", "SEPARATOR", ",", "loc", "GEO",
             "shape", "GEOSHAPE", "v", "VECTOR", "FLAT", "6", "TYPE", "FLOAT32", "DIM", "2", "DISTANCE_METRIC", "L2",
             "e", "TEXT", "INDEXEMPTY", "INDEXMISSING"});
        const std::string v1("\x00\x00\x80\x3f\x00\x00\x00\x00", 8), v2("\x00\x00\x00\x00\x00\x00\x80\x3f", 8);
        hset("d:1", {{"title", "Red apple pie"}, {"body", "baked with cinnamon"}, {"price", "5"}, {"tags", "fruit,dessert"},
                     {"loc", "13.40,52.52"}, {"shape", "POINT (1 1)"}, {"v", v1}, {"e", ""}});
        hset("d:2", {{"title", "Green apple"}, {"body", "sour and crisp"}, {"price", "2"}, {"tags", "fruit"},
                     {"loc", "13.41,52.51"}, {"v", v2}});
        hset("d:3", {{"title", "Blue sky"}, {"body", "no apple here"}, {"price", "9"}, {"tags", "weather"}});
        hset("d:4", {{"title", "Cherry pie"}, {"price", "7"}, {"tags", "dessert"}});
        run({"FT.SYNUPDATE", "idx", "g1", "apple", "pomme"});
        run({"FT.DICTADD", "dd", "foo", "bar"});
        run({"FT.ALIASADD", "al", "idx"});
    }
};

// A bulk string's bytes, as the client's shard takes a part out of a shard's reply.
std::string unbulk(const std::string& rb)
{
    const size_t nl = rb.find("\r\n");
    if (rb.empty() || rb[0] != '$' || nl == std::string::npos)
        return {};
    const size_t n = std::stoul(rb.substr(1, nl - 1));
    return nl + 2 + n <= rb.size() ? rb.substr(nl + 2, n) : std::string();
}

// A request's arguments back out of the array of bulk strings it was sent as.
std::vector<std::string> bulks(const std::string& raw)
{
    std::vector<std::string> out;
    size_t at = raw.find("\r\n");
    if (raw.empty() || raw[0] != '*' || at == std::string::npos)
        return out;
    for (at += 2; at < raw.size() && raw[at] == '$';)
    {
        const size_t nl = raw.find("\r\n", at);
        if (nl == std::string::npos)
            break;
        const size_t n = std::stoul(raw.substr(at + 1, nl - at - 1));
        if (nl + 2 + n > raw.size())
            break;
        out.push_back(raw.substr(nl + 2, n));
        at = nl + 4 + n;
    }
    return out;
}

std::vector<std::string> words(std::string_view s)
{
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s)
    {
        if (c == ' ' || c == '\0' || c == '\n')
        {
            if (!cur.empty())
                out.push_back(std::move(cur));
            cur.clear();
            continue;
        }
        cur += c;
    }
    if (!cur.empty())
        out.push_back(std::move(cur));
    if (out.size() > 64)
        out.resize(64);
    return out;
}

// A cursor the reply opened, read once and closed.
void cursor(world& w, const std::string& rb)
{
    if (w.r3 || rb.size() < 4 || rb[0] != '*' || rb.compare(0, 4, "*2\r\n") != 0)
        return;
    const size_t first = resp_end(rb, 4, 0);
    if (first == std::string::npos || first >= rb.size() || rb[first] != ':')
        return;
    const std::string id = rb.substr(first + 1, rb.find("\r\n", first) - first - 1);
    if (id == "0")
        return;
    w.run({"FT.CURSOR", "READ", "idx", id, "COUNT", "1"});
    w.run({"FT.CURSOR", "DEL", "idx", id});
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1 || size > (16u << 10))
        return 0;
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    // A sound code is at most four of Double Metaphone's letters, and a word cut at its Han characters is all of it.
    {
        const std::string code = socketley::search::rq::metaphone_primary(rest);
        FUZZ_CHECK(code.size() <= 4 && code.find_first_not_of("0AFHJKLMNPRSTX") == std::string::npos,
                   "a sound code holds a letter Double Metaphone has none of");
        std::string whole;
        for (const std::string& piece : socketley::search::rq::han_pieces(rest))
        {
            FUZZ_CHECK(!piece.empty(), "a word cut at its Han characters gave an empty piece");
            whole += piece;
        }
        FUZZ_CHECK(whole == rest, "a word cut at its Han characters lost or gained bytes");
    }
    const std::string dialect = std::to_string(1 + (data[0] >> 3) % 4);
    world w;
    w.r3 = (data[0] >> 5) & 1;
    switch (data[0] % 7)
    {
        case 0:
        {
            const std::string q(rest);
            w.run({"FT.SEARCH", "idx", q, "DIALECT", dialect, "WITHSCORES", "HIGHLIGHT", "SUMMARIZE"});
            w.run({"FT.SEARCH", "idx", q, "DIALECT", dialect, "SORTBY", "price", "PARAMS", "2", "p", "apple"});
            w.run({"FT.EXPLAIN", "idx", q, "DIALECT", dialect});
            w.run({"FT.AGGREGATE", "idx", q, "DIALECT", dialect, "LOAD", "1", "@title"});
            w.run({"FT.PROFILE", "idx", "SEARCH", "QUERY", q, "DIALECT", dialect});
            w.run({"FT.SPELLCHECK", "idx", q, "DIALECT", dialect, "TERMS", "INCLUDE", "dd"});
            break;
        }
        case 1:
        {
            std::vector<std::string> a{"FT.SEARCH", "idx"};
            for (auto& x : words(rest))
                a.push_back(std::move(x));
            if (a.size() == 2)
                a.push_back("*");
            w.run(a);
            break;
        }
        case 2:
        {
            std::vector<std::string> a{"FT.AGGREGATE", "idx", "*"};
            for (auto& x : words(rest))
                a.push_back(std::move(x));
            cursor(w, w.run(a));
            break;
        }
        case 3:
        {
            std::vector<std::string> a{"FT.HYBRID", "idx"};
            for (auto& x : words(rest))
                a.push_back(std::move(x));
            w.run(a);
            break;
        }
        case 4:
        {
            const std::string e(rest);
            w.run({"FT.AGGREGATE", "idx", "*", "LOAD", "3", "@title", "@body", "@tags", "APPLY", e, "AS", "x", "SORTBY",
                   "2", "@x", "ASC"});
            w.run({"FT.AGGREGATE", "idx", "*", "APPLY", e, "AS", "x"});
            w.run({"FT.AGGREGATE", "idx", "*", "LOAD", "1", "@body", "FILTER", e});
            w.run({"FT.AGGREGATE", "idx", "*", "GROUPBY", "1", "@tags", "REDUCE", "COUNT", "0", "AS", "n", "APPLY", e,
                   "AS", "x"});
            break;
        }
        case 5:
        {
            static const char* const verbs[] = {"FT.CREATE",   "FT.ALTER",     "FT.SPELLCHECK", "FT.SUGADD",
                                                "FT.SUGGET",   "FT.SUGDEL",    "FT.CURSOR",     "FT.TAGVALS",
                                                "FT.SYNUPDATE", "FT.DICTADD",  "FT.DICTDEL",    "FT.ALIASUPDATE",
                                                "FT.INFO",     "FT.PROFILE",   "FT.DROPINDEX",  "FT.EXPLAINCLI",
                                                "FT.MGET",     "FT.GET",       "FT.ADD",        "FT.DEL",
                                                "FT._LIST",    "FT.CONFIG"};
            std::vector<std::string> ws = words(rest);
            const size_t pick = ws.empty() ? 0 : static_cast<unsigned char>(ws[0][0]) % (sizeof verbs / sizeof *verbs);
            std::vector<std::string> a{verbs[pick]};
            // FT.CONFIG SET would change what every later input runs under.
            if (a[0] == "FT.CONFIG")
                a.push_back("GET");
            for (size_t i = 1; i < ws.size(); ++i)
                a.push_back(std::move(ws[i]));
            w.run(a);
            w.run({"FT.SEARCH", "idx", "*", "SORTBY", "price"});
            break;
        }
        case 6:
        {
            // A part this shard gives reads as one; the fuzzer's parts are read without harm.
            const std::string part =
                unbulk(w.run({"FT.SEARCH", "idx", "apple", "DIALECT", dialect, w.r3 ? "\x01gather3" : "\x01gather"}));
            FUZZ_CHECK(!part.empty(), "a shard's part is no bulk string");
            std::string out;
            const std::string_view own[] = {part, part};
            ext_gather_ft(own, 2, out);
            FUZZ_CHECK(!out.empty() && resp_end(out, 0, 0) == out.size(), "two shards' parts made no whole reply");
            std::vector<std::string> parts;
            size_t at = 0;
            for (size_t nul; (nul = rest.find('\0', at)) != std::string_view::npos && parts.size() < 8; at = nul + 1)
                parts.emplace_back(rest.substr(at, nul - at));
            parts.emplace_back(rest.substr(std::min(at, rest.size())));
            parts.push_back(part);
            std::vector<std::string_view> pv(parts.begin(), parts.end());
            // A part only a broken shard would send may pass through as it is, so these are held to no harm alone.
            out.clear();
            ext_gather_ft(pv.data(), pv.size(), out);
        }
        {
            // A two-round search: each shard's statistics, summed into the request every shard scores by.
            const std::string mark = w.r3 ? "\x01gathers3" : "\x01gathers";
            const std::string stats = unbulk(w.run({"FT.SEARCH", "idx", "apple", "DIALECT", dialect, mark}));
            FUZZ_CHECK(!stats.empty(), "a shard's statistics are no bulk string");
            const std::string_view two[] = {stats, stats};
            std::string raw;
            FUZZ_CHECK(ext_gather_ft_global(two, 2, raw), "two shards' statistics made no second round");
            const std::vector<std::string> second = bulks(raw);
            FUZZ_CHECK(second.size() > 2, "the second round is no request");
            const std::string g = unbulk(w.run(second));
            FUZZ_CHECK(!g.empty(), "a shard's second round is no bulk string");
            std::string out;
            const std::string_view both[] = {stats, stats, g, g};
            ext_gather_ft(both, 4, out);
            FUZZ_CHECK(!out.empty() && resp_end(out, 0, 0) == out.size(), "two rounds made no whole reply");
            // Statistics a broken shard would send, read by the summing and by every shard's second round.
            std::vector<std::string> parts{stats};
            size_t at = 0;
            for (size_t nul; (nul = rest.find('\0', at)) != std::string_view::npos && parts.size() < 8; at = nul + 1)
                parts.emplace_back(rest.substr(at, nul - at));
            parts.emplace_back(rest.substr(std::min(at, rest.size())));
            std::vector<std::string_view> pv(parts.begin(), parts.end());
            raw.clear();
            ext_gather_ft_global(pv.data(), pv.size(), raw);
            w.run({"FT.SEARCH", "idx", "apple", "DIALECT", dialect, std::string(rest),
                   w.r3 ? "\x01gatherg3" : "\x01gatherg"});
            pv.push_back(g);
            out.clear();
            ext_gather_ft(pv.data(), pv.size(), out);
            break;
        }
    }
    return 0;
}
