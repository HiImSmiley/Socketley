#include "rdb_object.h"

#include "crc.h"
#include "lzf.h"

#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <string>
#include <unordered_set>

namespace socketley::rdb
{
namespace
{

struct cursor
{
    const uint8_t* p;
    const uint8_t* e;
    size_t left() const { return static_cast<size_t>(e - p); }
};

uint64_t le(const uint8_t* p, int n)
{
    uint64_t v = 0;
    for (int i = n - 1; i >= 0; --i) v = v << 8 | p[i];
    return v;
}

// A length as 6, 14, 32 or 64 bits; the two top bits set mark a special encoding, whose kind is the low six bits.
bool get_len(cursor& c, uint64_t& n, bool* encoded = nullptr)
{
    if (c.left() < 1) return false;
    const uint8_t b = *c.p++;
    if (encoded) *encoded = false;
    switch (b >> 6)
    {
        case 0: n = b & 0x3f; return true;
        case 1:
            if (c.left() < 1) return false;
            n = static_cast<uint64_t>(b & 0x3f) << 8 | *c.p++;
            return true;
        case 2:
        {
            const int w = b == 0x80 ? 4 : b == 0x81 ? 8 : 0;
            if (w == 0 || c.left() < static_cast<size_t>(w)) return false;
            n = 0;
            for (int i = 0; i < w; ++i) n = n << 8 | *c.p++;
            return true;
        }
        default:
            // Where a plain length is expected, Redis reads the special kind as the length, and so does this.
            if (encoded) *encoded = true;
            n = b & 0x3f;
            return true;
    }
}

constexpr uint64_t max_alloc = uint64_t{1} << 32;

bool get_str(cursor& c, std::string& s)
{
    uint64_t n = 0;
    bool enc = false;
    if (!get_len(c, n, &enc)) return false;
    if (!enc)
    {
        if (n > c.left()) return false;
        s.assign(reinterpret_cast<const char*>(c.p), n);
        c.p += n;
        return true;
    }
    if (n <= 2)
    {
        const int w = n == 0 ? 1 : n == 1 ? 2 : 4;
        if (c.left() < static_cast<size_t>(w)) return false;
        const uint64_t raw = le(c.p, w);
        c.p += w;
        const int64_t v = w == 1 ? static_cast<int8_t>(raw) : w == 2 ? static_cast<int16_t>(raw)
                                                                       : static_cast<int32_t>(raw);
        s = std::to_string(v);
        return true;
    }
    if (n != 3) return false;
    uint64_t clen = 0, ulen = 0;
    if (!get_len(c, clen) || !get_len(c, ulen) || clen > c.left()) return false;
    // A back-reference of three bytes yields at most 264, so a larger claim is refused before anything is sized to it.
    if (ulen > clen * 88 + 32 || ulen > max_alloc) return false;
    s.resize(ulen);
    const size_t got = lzf::decompress(c.p, clen, reinterpret_cast<uint8_t*>(s.data()), ulen);
    if (got != ulen) return false;
    c.p += clen;
    return true;
}

bool get_ms(cursor& c, int64_t& v)
{
    if (c.left() < 8) return false;
    v = static_cast<int64_t>(le(c.p, 8));
    c.p += 8;
    return true;
}

bool get_bin_double(cursor& c, double& d)
{
    if (c.left() < 8) return false;
    const uint64_t bits = le(c.p, 8);
    std::memcpy(&d, &bits, 8);
    c.p += 8;
    return true;
}

// The first sorted-set format's score: a length byte, 253-255 for NaN and the infinities, then the digits.
bool get_text_double(cursor& c, double& d)
{
    if (c.left() < 1) return false;
    const uint8_t n = *c.p++;
    if (n == 253) { d = NAN; return true; }
    if (n == 254) { d = INFINITY; return true; }
    if (n == 255) { d = -INFINITY; return true; }
    if (c.left() < n) return false;
    const std::string t(reinterpret_cast<const char*>(c.p), n);
    c.p += n;
    char* end = nullptr;
    d = std::strtod(t.c_str(), &end);
    return end != t.c_str();
}

// A score as a listpack holds it: the whole string a number, never NaN.
bool score_of(const std::string& s, double& d)
{
    if (s.empty() || s.size() > 128 || std::isspace(static_cast<unsigned char>(s[0]))) return false;
    char* end = nullptr;
    d = std::strtod(s.c_str(), &end);
    return end == s.c_str() + s.size() && !std::isnan(d);
}

bool int_value(const std::string& s, int64_t& v)
{
    if (s.empty()) return false;
    const auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}

// The bytes a listpack's back-length takes for an entry of `l` bytes.
size_t backlen_bytes(uint64_t l)
{
    return l <= 127 ? 1 : l < 16383 ? 2 : l < 2097151 ? 3 : l < 268435455 ? 4 : 5;
}

// Whether `p` holds the back-length of an `l`-byte entry, as every version writes it or, for the RDB versions Redis
// 8.8 to 8.10 wrote (14 and 15), the byte-shorter form they gave lengths 16383, 2097151 and 268435455.
size_t backlen_match(const uint8_t* p, size_t avail, uint64_t l, uint16_t version)
{
    const size_t w = backlen_bytes(l);
    if (avail >= w)
    {
        bool ok = true;
        for (size_t i = 0; i < w && ok; ++i)
        {
            const uint64_t part = (l >> (7 * (w - 1 - i))) & 127;
            const uint8_t want = static_cast<uint8_t>(i == 0 ? part : part | 128);
            ok = p[i] == want;
        }
        if (ok) return w;
    }
    const bool boundary = l == 16383 || l == 2097151 || l == 268435455;
    if (boundary && version >= 14 && version <= 15 && avail >= w - 1)
    {
        bool ok = p[0] == 0x7f;
        for (size_t i = 1; i < w - 1 && ok; ++i) ok = p[i] == 0xff;
        if (ok) return w - 1;
    }
    return 0;
}

// Members with a deadline first, by deadline, then the ones without, the order Redis keeps a listpack with them in.
bool deadline_ordered(const std::vector<int64_t>& ttls)
{
    int64_t prev = 0;
    bool none_seen = false;
    for (int64_t at : ttls)
    {
        if (at == 0) none_seen = true;
        else if (none_seen || at < prev) return false;
        else prev = at;
    }
    return true;
}

bool no_dups(const std::vector<std::string>& v, size_t start, size_t step)
{
    std::unordered_set<std::string_view> seen;
    seen.reserve(v.size() / step + 1);
    for (size_t i = start; i < v.size(); i += step)
        if (!seen.insert(v[i]).second) return false;
    return true;
}

bool ziplist_entries(std::string_view zl, std::vector<std::string>& out)
{
    const auto* b = reinterpret_cast<const uint8_t*>(zl.data());
    const size_t n = zl.size();
    if (n < 11 || le(b, 4) != n || b[n - 1] != 0xff) return false;
    const uint64_t tail = le(b + 4, 4);
    const uint64_t count = le(b + 8, 2);
    size_t at = 10, prev = 0, last = 10, got = 0;
    while (at < n - 1)
    {
        const size_t start = at;
        size_t prevlen = b[at++];
        if (prevlen == 254)
        {
            if (n - 1 - at < 4) return false;
            prevlen = le(b + at, 4);
            at += 4;
        }
        else if (prevlen == 255)
            return false;
        if (prevlen != prev || at >= n - 1) return false;
        const uint8_t e = b[at++];
        std::string v;
        size_t slen = 0;
        bool str = true;
        if (e >> 6 == 0) slen = e & 0x3f;
        else if (e >> 6 == 1)
        {
            if (at >= n - 1) return false;
            slen = static_cast<size_t>(e & 0x3f) << 8 | b[at++];
        }
        else if (e == 0x80)
        {
            if (n - 1 - at < 4) return false;
            slen = static_cast<size_t>(b[at]) << 24 | static_cast<size_t>(b[at + 1]) << 16 |
                   static_cast<size_t>(b[at + 2]) << 8 | b[at + 3];
            at += 4;
        }
        else
        {
            str = false;
            int w = 0;
            int64_t iv = 0;
            switch (e)
            {
                case 0xc0: w = 2; break;
                case 0xd0: w = 4; break;
                case 0xe0: w = 8; break;
                case 0xf0: w = 3; break;
                case 0xfe: w = 1; break;
                default:
                    if (e >= 0xf1 && e <= 0xfd) iv = (e & 0x0f) - 1;
                    else return false;
            }
            if (w)
            {
                if (n - 1 - at < static_cast<size_t>(w)) return false;
                const uint64_t raw = le(b + at, w);
                at += w;
                iv = w == 1 ? static_cast<int8_t>(raw) : w == 2 ? static_cast<int16_t>(raw)
                   : w == 3 ? (static_cast<int32_t>(raw << 8) >> 8) : w == 4 ? static_cast<int32_t>(raw)
                            : static_cast<int64_t>(raw);
            }
            v = std::to_string(iv);
        }
        if (str)
        {
            if (n - 1 - at < slen) return false;
            v.assign(reinterpret_cast<const char*>(b + at), slen);
            at += slen;
        }
        out.push_back(std::move(v));
        prev = at - start;
        last = start;
        ++got;
    }
    if (at != n - 1 || tail != last) return false;
    return count == 65535 || count == got;
}

bool intset_entries(std::string_view is, std::vector<std::string>& out)
{
    const auto* b = reinterpret_cast<const uint8_t*>(is.data());
    if (is.size() < 8) return false;
    const uint64_t w = le(b, 4), count = le(b + 4, 4);
    if ((w != 2 && w != 4 && w != 8) || count == 0 || (is.size() - 8) != count * w) return false;
    int64_t prev = 0;
    for (uint64_t i = 0; i < count; ++i)
    {
        const uint64_t raw = le(b + 8 + i * w, static_cast<int>(w));
        const int64_t v = w == 2 ? static_cast<int16_t>(raw) : w == 4 ? static_cast<int32_t>(raw)
                                                                       : static_cast<int64_t>(raw);
        if (i > 0 && v <= prev) return false;
        prev = v;
        out.push_back(std::to_string(v));
    }
    return true;
}

// The hash form of Redis 2.4 and earlier: a count byte, then each field and value behind its length, the value's
// unused bytes behind it, and an end marker.
bool zipmap_entries(std::string_view zm, std::vector<std::string>& out)
{
    const auto* b = reinterpret_cast<const uint8_t*>(zm.data());
    const size_t n = zm.size();
    if (n < 2 || b[n - 1] != 0xff) return false;
    size_t at = 1;
    const auto len = [&](size_t& l) {
        if (at >= n - 1) return false;
        l = b[at++];
        if (l == 254)
        {
            // The long form is for lengths that do not fit the short one only.
            if (n - 1 - at < 4) return false;
            l = le(b + at, 4);
            at += 4;
            if (l < 254) return false;
        }
        return l != 255;
    };
    while (at < n - 1)
    {
        size_t fl = 0, vl = 0;
        if (!len(fl) || n - 1 - at < fl) return false;
        out.emplace_back(reinterpret_cast<const char*>(b + at), fl);
        at += fl;
        if (!len(vl) || at >= n - 1) return false;
        const size_t free = b[at++];
        if (n - 1 - at < vl || n - 1 - at - vl < free) return false;
        out.emplace_back(reinterpret_cast<const char*>(b + at), vl);
        at += vl + free;
    }
    if (at != n - 1) return false;
    // The count byte is the number of pairs while below 254, and "unknown" from there.
    return b[0] >= 254 || b[0] == out.size() / 2;
}

bool get_lp(cursor& c, uint16_t version, std::vector<std::string>& out)
{
    std::string blob;
    return get_str(c, blob) && listpack_entries(blob, version, out);
}

// A member's or field's deadline from a listpack entry: 0 for none, else within RDB's bound.
bool lp_deadline(const std::string& s, int64_t& at)
{
    return int_value(s, at) && at >= 0 && static_cast<uint64_t>(at) <= deadline_max;
}

// The field names a template hash's payload carries: a listpack of them, or a count and the names one by one;
// either way at least one, in Redis's template order (shorter first, then by bytes) and without repeats.
bool template_fields(cursor& c, uint16_t version, std::vector<std::string>& fields)
{
    uint64_t fmt = 0;
    if (!get_len(c, fmt)) return false;
    if (fmt == 0)
    {
        if (!get_lp(c, version, fields)) return false;
    }
    else if (fmt == 1)
    {
        uint64_t n = 0;
        if (!get_len(c, n) || n > c.left()) return false;
        for (uint64_t i = 0; i < n; ++i)
        {
            std::string f;
            if (!get_str(c, f)) return false;
            fields.push_back(std::move(f));
        }
    }
    else
        return false;
    if (fields.empty()) return false;
    for (size_t i = 1; i < fields.size(); ++i)
    {
        const std::string& a = fields[i - 1];
        const std::string& b = fields[i];
        if (a.size() > b.size() || (a.size() == b.size() && a.compare(b) >= 0)) return false;
    }
    return true;
}

}   // namespace

bool payload_footer_ok(std::string_view payload, bool skip_checksum, uint16_t& version)
{
    if (payload.size() < 10) return false;
    const auto* f = reinterpret_cast<const uint8_t*>(payload.data()) + payload.size() - 10;
    version = static_cast<uint16_t>(f[0] | f[1] << 8);
    if (version > payload_version) return false;
    if (skip_checksum) return true;
    const uint64_t want = le(f + 2, 8);
    if (want == 0) return true;
    return crc::crc64jones(payload.data(), payload.size() - 8) == want;
}

bool listpack_entries(std::string_view lp, uint16_t version, std::vector<std::string>& out)
{
    const auto* b = reinterpret_cast<const uint8_t*>(lp.data());
    const size_t n = lp.size();
    if (n < 7 || le(b, 4) != n || b[n - 1] != 0xff) return false;
    const uint64_t count = le(b + 4, 2);
    size_t at = 6, got = 0;
    const size_t end = n - 1;
    while (at < end)
    {
        const uint8_t e = b[at];
        const size_t avail = end - at;
        size_t size = 0, hdr = 0, slen = 0;
        bool str = false;
        int64_t iv = 0;
        if ((e & 0x80) == 0) { size = 1; iv = e; }
        else if ((e & 0xc0) == 0x80) { str = true; hdr = 1; slen = e & 0x3f; }
        else if ((e & 0xe0) == 0xc0)
        {
            if (avail < 2) return false;
            size = 2;
            iv = static_cast<int64_t>((e & 0x1f) << 8 | b[at + 1]);
            if (iv >= 4096) iv -= 8192;
        }
        else if ((e & 0xf0) == 0xe0)
        {
            if (avail < 2) return false;
            str = true;
            hdr = 2;
            slen = static_cast<size_t>(e & 0x0f) << 8 | b[at + 1];
        }
        else if (e == 0xf0)
        {
            if (avail < 5) return false;
            str = true;
            hdr = 5;
            slen = le(b + at + 1, 4);
        }
        else if (e >= 0xf1 && e <= 0xf4)
        {
            const int w = e == 0xf1 ? 2 : e == 0xf2 ? 3 : e == 0xf3 ? 4 : 8;
            if (avail < static_cast<size_t>(1 + w)) return false;
            size = 1 + w;
            const uint64_t raw = le(b + at + 1, w);
            iv = w == 2 ? static_cast<int16_t>(raw) : w == 3 ? (static_cast<int32_t>(raw << 8) >> 8)
               : w == 4 ? static_cast<int32_t>(raw) : static_cast<int64_t>(raw);
        }
        else
            return false;
        if (str)
        {
            if (avail < hdr || avail - hdr < slen) return false;
            size = hdr + slen;
        }
        if (size > avail) return false;
        const size_t bl = backlen_match(b + at + size, avail - size, size, version);
        if (bl == 0) return false;
        if (str) out.emplace_back(reinterpret_cast<const char*>(b + at + hdr), slen);
        else out.push_back(std::to_string(iv));
        at += size + bl;
        ++got;
    }
    if (at != end) return false;
    return count == 65535 || count == got;
}

bool read_object(std::string_view body, uint16_t version, object& out)
{
    out = object{};
    cursor c{reinterpret_cast<const uint8_t*>(body.data()), reinterpret_cast<const uint8_t*>(body.data()) + body.size()};
    if (c.left() < 1) return false;
    const uint8_t type = *c.p++;
    using kind = object::kind;
    std::vector<std::string>& items = out.items;
    // A count read from the payload sizes nothing until the bytes behind it are there.
    const auto count = [&](uint64_t& n) { return get_len(c, n) && n <= c.left(); };
    const auto strings = [&](uint64_t n, std::vector<std::string>& v) {
        for (uint64_t i = 0; i < n; ++i)
        {
            std::string s;
            if (!get_str(c, s)) return false;
            v.push_back(std::move(s));
        }
        return true;
    };
    // Pairs of field and value, or member and score, split out of one flat run.
    const auto split_pairs = [&](std::vector<std::string>& flat, size_t tuple) {
        if (flat.empty() || flat.size() % tuple != 0) return false;
        const size_t n = flat.size() / tuple;
        items.reserve(n);
        for (size_t i = 0; i < n; ++i)
        {
            items.push_back(std::move(flat[i * tuple]));
            if (out.k == kind::hash) out.values.push_back(std::move(flat[i * tuple + 1]));
            else if (out.k == kind::zset)
            {
                double d = 0;
                if (!score_of(flat[i * tuple + 1], d)) return false;
                out.scores.push_back(d);
            }
            if (tuple == 3 || (out.k == kind::set && tuple == 2))
            {
                int64_t at = 0;
                if (!lp_deadline(flat[i * tuple + tuple - 1], at)) return false;
                out.ttls.push_back(at);
            }
        }
        return no_dups(items, 0, 1);
    };

    switch (type)
    {
        case t_string:
            out.k = kind::string;
            return get_str(c, out.str);

        case t_list:
        case t_set:
        {
            out.k = type == t_list ? kind::list : kind::set;
            uint64_t n = 0;
            if (!count(n) || n == 0 || !strings(n, items)) return false;
            return type == t_list || no_dups(items, 0, 1);
        }

        case t_zset:
        case t_zset_2:
        {
            out.k = kind::zset;
            uint64_t n = 0;
            if (!count(n) || n == 0) return false;
            for (uint64_t i = 0; i < n; ++i)
            {
                std::string m;
                double d = 0;
                if (!get_str(c, m)) return false;
                if (!(type == t_zset_2 ? get_bin_double(c, d) : get_text_double(c, d)) || std::isnan(d)) return false;
                items.push_back(std::move(m));
                out.scores.push_back(d);
            }
            return no_dups(items, 0, 1);
        }

        case t_hash:
        {
            out.k = kind::hash;
            uint64_t n = 0;
            if (!count(n) || n == 0) return false;
            for (uint64_t i = 0; i < n; ++i)
            {
                std::string f, v;
                if (!get_str(c, f) || !get_str(c, v)) return false;
                items.push_back(std::move(f));
                out.values.push_back(std::move(v));
            }
            return no_dups(items, 0, 1);
        }

        case t_hash_metadata:
        case t_hash_metadata_pre_ga:
        case t_set_metadata:
        {
            out.k = type == t_set_metadata ? kind::set : kind::hash;
            out.with_ttls = true;
            int64_t min = 0;
            if (type != t_hash_metadata_pre_ga)
            {
                if (!get_ms(c, min)) return false;
                // Redis refuses a set's smallest deadline past the bound and only logs a hash's.
                if (type == t_set_metadata && static_cast<uint64_t>(min) > deadline_max) return false;
            }
            uint64_t n = 0;
            if (!count(n) || n == 0) return false;
            for (uint64_t i = 0; i < n; ++i)
            {
                uint64_t ttl = 0;
                if (!get_len(c, ttl)) return false;
                // Relative to the smallest deadline, one past it so that 0 stays free for none; absolute before GA.
                const uint64_t at = ttl == 0 ? 0 : type == t_hash_metadata_pre_ga ? ttl
                                                  : ttl + static_cast<uint64_t>(min) - 1;
                if (ttl != 0 && (ttl > deadline_max || at > deadline_max)) return false;
                std::string m;
                if (!get_str(c, m)) return false;
                items.push_back(std::move(m));
                if (out.k == kind::hash)
                {
                    std::string v;
                    if (!get_str(c, v)) return false;
                    out.values.push_back(std::move(v));
                }
                out.ttls.push_back(static_cast<int64_t>(at));
            }
            return no_dups(items, 0, 1);
        }

        case t_list_quicklist:
        case t_list_quicklist_2:
        {
            out.k = kind::list;
            uint64_t n = 0;
            if (!count(n) || n == 0) return false;
            size_t nodes = 0;
            for (uint64_t i = 0; i < n; ++i)
            {
                uint64_t container = 2;
                if (type == t_list_quicklist_2 && (!get_len(c, container) || (container != 1 && container != 2)))
                    return false;
                std::string blob;
                if (!get_str(c, blob) || blob.empty()) return false;
                const size_t before = items.size();
                if (container == 1)
                {
                    items.push_back(std::move(blob));
                    out.quick = true;
                }
                else if (type == t_list_quicklist_2 ? !listpack_entries(blob, version, items)
                                                    : !ziplist_entries(blob, items))
                    return false;
                // An empty node is skipped, as Redis skips it.
                nodes += items.size() > before;
            }
            out.quick = out.quick || nodes != 1;
            return !items.empty();
        }

        case t_hash_zipmap:
        case t_list_ziplist:
        case t_set_intset:
        case t_set_listpack:
        case t_set_listpack_ex:
        case t_zset_ziplist:
        case t_zset_listpack:
        case t_hash_ziplist:
        case t_hash_listpack:
        case t_hash_listpack_ex_pre_ga:
        case t_hash_listpack_ex:
        {
            if (type == t_hash_listpack_ex || type == t_set_listpack_ex)
            {
                int64_t min = 0;
                if (!get_ms(c, min)) return false;
            }
            std::string blob;
            if (!get_str(c, blob)) return false;
            std::vector<std::string> flat;
            switch (type)
            {
                case t_hash_zipmap:
                    out.k = kind::hash;
                    if (!zipmap_entries(blob, flat)) return false;
                    return split_pairs(flat, 2);
                case t_list_ziplist:
                    out.k = kind::list;
                    out.quick = true;
                    return ziplist_entries(blob, items) && !items.empty();
                case t_set_intset:
                    out.k = kind::set;
                    return intset_entries(blob, items);
                case t_set_listpack:
                    out.k = kind::set;
                    return listpack_entries(blob, version, items) && !items.empty() && no_dups(items, 0, 1);
                case t_set_listpack_ex:
                {
                    out.k = kind::set;
                    out.with_ttls = true;
                    return listpack_entries(blob, version, flat) && split_pairs(flat, 2) && deadline_ordered(out.ttls);
                }
                case t_zset_ziplist:
                    out.k = kind::zset;
                    return ziplist_entries(blob, flat) && split_pairs(flat, 2);
                case t_zset_listpack:
                    out.k = kind::zset;
                    return listpack_entries(blob, version, flat) && split_pairs(flat, 2);
                case t_hash_ziplist:
                    out.k = kind::hash;
                    return ziplist_entries(blob, flat) && split_pairs(flat, 2);
                case t_hash_listpack:
                    out.k = kind::hash;
                    return listpack_entries(blob, version, flat) && split_pairs(flat, 2);
                default:
                    out.k = kind::hash;
                    out.with_ttls = true;
                    return listpack_entries(blob, version, flat) && split_pairs(flat, 3) && deadline_ordered(out.ttls);
            }
        }

        case t_hash_tmpl_lp:
        case t_hash_tmpl_array:
        {
            out.k = kind::hash;
            out.templ = true;
            if (!template_fields(c, version, items)) return false;
            if (type == t_hash_tmpl_array) return strings(items.size(), out.values);
            std::vector<std::string> vals;
            std::string blob;
            int64_t id = 0;
            if (!get_str(c, blob) || blob.empty() || !listpack_entries(blob, version, vals)) return false;
            // The first entry is the template's number where it was written, an integer, then one value per field.
            if (vals.size() != items.size() + 1 || !int_value(vals[0], id)) return false;
            out.values.assign(std::make_move_iterator(vals.begin() + 1), std::make_move_iterator(vals.end()));
            return true;
        }

        default:
            return false;
    }
}

}   // namespace socketley::rdb
