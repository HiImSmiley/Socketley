// Fuzz target: the RDB object reader RESTORE runs on a client's payload, the LZF codec and the listpack writer.
//
// A RESTORE payload is whatever a client sends, checksum included, so every byte of it is chosen by a client.  The
// first byte picks the mode and the RDB version the payload claims; the rest is the payload's body, type byte first.
//
// Beyond not crashing: a value the reader accepts is whole (a score beside every member, a value beside every field, a
// deadline beside every member when the form carries them, no NaN score, no repeated member or field), and written
// again in Redis's plain forms it reads back the same; LZF decompresses what it compressed to the same bytes; and a
// listpack built from any strings reads back as those strings.

#include "fuzz_common.h"
#include "../../socketley/shared/util/lzf.h"
#include "../../socketley/shared/util/rdb_object.h"
#include "../../socketley/shared/util/rdb_writer.h"

#include <cmath>
#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace rdb = socketley::rdb;

namespace {

// The value written again in a plain form of its kind, as a body read_object takes.
std::string rewrite(const rdb::object& o)
{
    std::string b;
    using kind = rdb::object::kind;
    switch (o.k)
    {
        case kind::string:
            b.push_back(static_cast<char>(rdb::t_string));
            rdb::put_encoded(b, o.str, true);
            break;
        case kind::list:
        {
            rdb::listpack lp;
            for (const auto& e : o.items) lp.add(e);
            b.push_back(static_cast<char>(rdb::t_list_quicklist_2));
            rdb::put_len(b, 1);
            rdb::put_len(b, 2);
            rdb::put_encoded(b, lp.finish(), true);
            break;
        }
        case kind::set:
            b.push_back(static_cast<char>(rdb::t_set));
            rdb::put_len(b, o.items.size());
            for (const auto& m : o.items) rdb::put_encoded(b, m, true);
            break;
        case kind::zset:
            b.push_back(static_cast<char>(rdb::t_zset_2));
            rdb::put_len(b, o.items.size());
            for (size_t i = 0; i < o.items.size(); ++i)
            {
                rdb::put_encoded(b, o.items[i], true);
                rdb::put_double(b, o.scores[i]);
            }
            break;
        case kind::hash:
            b.push_back(static_cast<char>(rdb::t_hash));
            rdb::put_len(b, o.items.size());
            for (size_t i = 0; i < o.items.size(); ++i)
            {
                rdb::put_encoded(b, o.items[i], true);
                rdb::put_encoded(b, o.values[i], true);
            }
            break;
    }
    return b;
}

void check_whole(const rdb::object& o)
{
    using kind = rdb::object::kind;
    if (o.k == kind::zset)
    {
        FUZZ_CHECK(o.scores.size() == o.items.size(), "a score beside every member");
        for (double d : o.scores) FUZZ_CHECK(!std::isnan(d), "no NaN score");
    }
    if (o.k == kind::hash) FUZZ_CHECK(o.values.size() == o.items.size(), "a value beside every field");
    if (o.with_ttls)
    {
        FUZZ_CHECK(o.ttls.size() == o.items.size(), "a deadline beside every member");
        for (int64_t t : o.ttls) FUZZ_CHECK(t >= 0 && static_cast<uint64_t>(t) <= rdb::deadline_max, "a deadline in range");
    }
    if (o.k == kind::set || o.k == kind::zset || o.k == kind::hash)
    {
        const std::set<std::string> uniq(o.items.begin(), o.items.end());
        FUZZ_CHECK(uniq.size() == o.items.size(), "no repeated member");
    }
    if (o.k != kind::string) FUZZ_CHECK(!o.items.empty(), "no empty collection");
}

void same(const rdb::object& a, const rdb::object& b)
{
    FUZZ_CHECK(a.k == b.k && a.str == b.str && a.items == b.items && a.values == b.values, "rewritten value reads back");
    FUZZ_CHECK(a.scores.size() == b.scores.size(), "rewritten scores read back");
    for (size_t i = 0; i < a.scores.size(); ++i)
        FUZZ_CHECK(a.scores[i] == b.scores[i] && std::signbit(a.scores[i]) == std::signbit(b.scores[i]),
                   "rewritten score reads back bit for bit");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1) return 0;
    const uint8_t sel = data[0];
    const std::string_view body(reinterpret_cast<const char*>(data + 1), size - 1);
    switch (sel % 3)
    {
        case 0:
        {
            const uint16_t version = static_cast<uint16_t>((sel / 3) % 18);
            rdb::object o;
            if (!rdb::read_object(body, version, o)) return 0;
            check_whole(o);
            rdb::object again;
            const std::string b = rewrite(o);
            FUZZ_CHECK(rdb::read_object(b, rdb::payload_version, again), "a rewritten value is read");
            same(o, again);
            return 0;
        }
        case 1:
        {
            std::vector<uint8_t> packed(body.size() + 64), back(body.size() + 1);
            const size_t n = socketley::lzf::compress(reinterpret_cast<const uint8_t*>(body.data()), body.size(),
                                                      packed.data(), packed.size());
            if (n == 0) return 0;
            const size_t m = socketley::lzf::decompress(packed.data(), n, back.data(), back.size());
            FUZZ_CHECK(m == body.size() && std::memcmp(back.data(), body.data(), m) == 0, "LZF round trip");
            // And whatever the input, decompressing it stays inside the buffer it was given.
            std::vector<uint8_t> out(256);
            socketley::lzf::decompress(reinterpret_cast<const uint8_t*>(body.data()), body.size(), out.data(), out.size());
            return 0;
        }
        default:
        {
            // Strings cut at NUL bytes, built into a listpack and read back.
            std::vector<std::string> items;
            size_t start = 0;
            for (size_t i = 0; i <= body.size(); ++i)
                if (i == body.size() || body[i] == '\0')
                {
                    items.emplace_back(body.substr(start, i - start));
                    start = i + 1;
                }
            rdb::listpack lp;
            for (const auto& s : items) lp.add(s);
            std::vector<std::string> back;
            FUZZ_CHECK(rdb::listpack_entries(lp.finish(), rdb::payload_version, back), "a built listpack reads");
            FUZZ_CHECK(back == items, "a built listpack reads back its strings");
            return 0;
        }
    }
}
