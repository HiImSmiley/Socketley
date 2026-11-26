#pragma once
// RESP3 (HELLO 3) from the RESP2 the cache writes: one reply rewritten by a shape that says, as Redis 8 answers that
// command under RESP3, which arrays are maps, sets or member/score pairs and which strings are doubles; every null is
// `_` and the rest is copied as it is.  The cache answers RESP2 everywhere and a RESP3 connection's reply passes here.
//
// A shape is a short text, read once:
//   .          the reply as it is (its nulls made `_`)
//   m  m(X)    a flat array of key, value ... made a map, each value as X (default .)
//   s          an array made a set
//   d          a bulk string made a double (an integer is left an integer)
//   p          a flat array of member, score ... made an array of [member, double] pairs
//   a(X)       an array whose every element is X
//   [X,Y,...]  an array whose first element is X, second Y, ... and any further one .
//   k(X)       an array of [key, value] pairs made a map of key to value, each value as X (XREAD's)
//   v          a bulk string made a verbatim string of format txt (INFO's)
//   {k:X,...}  a flat array of field, value ... made a map, the value of field k as X and of any other as .
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace resp3
{

struct shape
{
    enum kind : uint8_t { same, map, set, dbl, pairs, array, tuple, keyed, verbatim, fields };
    kind k{same};
    std::unique_ptr<shape> each;                                    // map's values, array's elements, keyed's values
    std::vector<std::pair<std::string, std::unique_ptr<shape>>> by; // fields' named values, tuple's by position
};

namespace detail
{

inline std::unique_ptr<shape> parse_shape(std::string_view& t)
{
    auto s = std::make_unique<shape>();
    if (t.empty()) return s;
    const char c = t.front();
    t.remove_prefix(1);
    const auto inner = [&]() -> std::unique_ptr<shape> {
        if (t.empty() || t.front() != '(') return std::make_unique<shape>();
        t.remove_prefix(1);
        auto x = parse_shape(t);
        if (!t.empty() && t.front() == ')') t.remove_prefix(1);
        return x;
    };
    switch (c)
    {
        case 'm': s->k = shape::map; s->each = inner(); break;
        case 's': s->k = shape::set; break;
        case 'd': s->k = shape::dbl; break;
        case 'p': s->k = shape::pairs; break;
        case 'a': s->k = shape::array; s->each = inner(); break;
        case 'k': s->k = shape::keyed; s->each = inner(); break;
        case 'v': s->k = shape::verbatim; break;
        case '[':
            s->k = shape::tuple;
            while (!t.empty() && t.front() != ']')
            {
                s->by.emplace_back(std::string(), parse_shape(t));
                if (!t.empty() && t.front() == ',') t.remove_prefix(1);
            }
            if (!t.empty()) t.remove_prefix(1);
            break;
        case '{':
            s->k = shape::fields;
            while (!t.empty() && t.front() != '}')
            {
                const size_t colon = t.find(':');
                if (colon == std::string_view::npos) { t = {}; break; }
                std::string name(t.substr(0, colon));
                t.remove_prefix(colon + 1);
                auto v = parse_shape(t);
                s->by.emplace_back(std::move(name), std::move(v));
                if (!t.empty() && t.front() == ',') t.remove_prefix(1);
            }
            if (!t.empty()) t.remove_prefix(1);
            break;
        default: break;   // '.' and anything unknown: as it is
    }
    return s;
}

// One RESP2 element at `in[at]`: its type byte, the text of its header line, and where what follows it begins.
struct head
{
    char        type{0};
    std::string_view line;   // after the type byte, without CRLF
    size_t      next{0};     // the first byte after the header line
    bool        ok{false};
};

inline head read_head(std::string_view in, size_t at)
{
    head h;
    if (at >= in.size()) return h;
    const size_t crlf = in.find("\r\n", at);
    if (crlf == std::string_view::npos) return h;
    h.type = in[at];
    h.line = in.substr(at + 1, crlf - at - 1);
    h.next = crlf + 2;
    h.ok = true;
    return h;
}

inline bool read_count(std::string_view line, int64_t& n)
{
    if (line.empty()) return false;
    bool neg = false;
    size_t i = 0;
    if (line[0] == '-') { neg = true; i = 1; }
    if (i >= line.size()) return false;
    n = 0;
    for (; i < line.size(); ++i)
    {
        if (line[i] < '0' || line[i] > '9') return false;
        n = n * 10 + (line[i] - '0');
        if (n > (int64_t{1} << 40)) return false;
    }
    if (neg) n = -n;
    return true;
}

// The whole element at `at`, copied as `s` says; false when the input is not a whole RESP2 reply.
inline bool put(std::string_view in, size_t& at, const shape* s, std::string& out);

inline bool put_n(std::string_view in, size_t& at, int64_t n, const shape* each, std::string& out)
{
    for (int64_t i = 0; i < n; ++i)
        if (!put(in, at, each, out)) return false;
    return true;
}

inline void header(std::string& out, char type, int64_t n)
{
    out += type;
    out += std::to_string(n);
    out += "\r\n";
}

// A bulk string's text, for a field name.
inline bool bulk_text(std::string_view in, size_t at, std::string_view& text)
{
    const head h = read_head(in, at);
    int64_t len = 0;
    if (!h.ok || h.type != '$' || !read_count(h.line, len) || len < 0) return false;
    if (h.next + static_cast<size_t>(len) + 2 > in.size()) return false;
    text = in.substr(h.next, static_cast<size_t>(len));
    return true;
}

inline bool put(std::string_view in, size_t& at, const shape* s, std::string& out)
{
    const head h = read_head(in, at);
    if (!h.ok) return false;
    const shape::kind k = s ? s->k : shape::same;
    switch (h.type)
    {
        // RESP2's one-line types, and RESP3's (a reply made RESP3 already passes again unchanged).
        case '+': case '-': case ':': case '_': case ',': case '#': case '(':
            out.append(in.substr(at, h.next - at));
            at = h.next;
            return true;
        case '=': case '!':
        {
            int64_t len = 0;
            if (!read_count(h.line, len) || len < 0) return false;
            const size_t end = h.next + static_cast<size_t>(len);
            if (end + 2 > in.size()) return false;
            out.append(in.substr(at, end + 2 - at));
            at = end + 2;
            return true;
        }
        case '%': case '~': case '>':
        {
            int64_t n = 0;
            if (!read_count(h.line, n) || n < 0) return false;
            out.append(in.substr(at, h.next - at));
            at = h.next;
            return put_n(in, at, h.type == '%' ? 2 * n : n, nullptr, out);
        }
        case '$':
        {
            int64_t len = 0;
            if (!read_count(h.line, len)) return false;
            if (len < 0) { out += "_\r\n"; at = h.next; return true; }
            const size_t end = h.next + static_cast<size_t>(len);
            if (end + 2 > in.size()) return false;
            if (k == shape::dbl)
            {
                out += ',';
                out.append(in.substr(h.next, static_cast<size_t>(len)));
                out += "\r\n";
            }
            else if (k == shape::verbatim)
            {
                header(out, '=', len + 4);
                out += "txt:";
                out.append(in.substr(h.next, static_cast<size_t>(len)));
                out += "\r\n";
            }
            else
                out.append(in.substr(at, end + 2 - at));
            at = end + 2;
            return true;
        }
        case '*':
        {
            int64_t n = 0;
            if (!read_count(h.line, n)) return false;
            at = h.next;
            if (n < 0) { out += "_\r\n"; return true; }
            switch (k)
            {
                case shape::map:
                    if (n % 2) return false;
                    header(out, '%', n / 2);
                    for (int64_t i = 0; i < n / 2; ++i)
                        if (!put(in, at, nullptr, out) || !put(in, at, s->each.get(), out)) return false;
                    return true;
                case shape::fields:
                    if (n % 2) return false;
                    header(out, '%', n / 2);
                    for (int64_t i = 0; i < n / 2; ++i)
                    {
                        std::string_view name;
                        const shape* v = nullptr;
                        if (bulk_text(in, at, name))
                            for (const auto& [f, fs] : s->by)
                                if (f == name) { v = fs.get(); break; }
                        if (!put(in, at, nullptr, out) || !put(in, at, v, out)) return false;
                    }
                    return true;
                case shape::set:
                    header(out, '~', n);
                    return put_n(in, at, n, nullptr, out);
                case shape::pairs:
                {
                    if (n % 2) return false;
                    static const shape d = [] { shape x; x.k = shape::dbl; return x; }();
                    header(out, '*', n / 2);
                    for (int64_t i = 0; i < n / 2; ++i)
                    {
                        out += "*2\r\n";
                        if (!put(in, at, nullptr, out) || !put(in, at, &d, out)) return false;
                    }
                    return true;
                }
                case shape::array:
                    header(out, '*', n);
                    return put_n(in, at, n, s->each.get(), out);
                case shape::tuple:
                    header(out, '*', n);
                    for (int64_t i = 0; i < n; ++i)
                    {
                        const size_t pos = static_cast<size_t>(i);
                        if (!put(in, at, pos < s->by.size() ? s->by[pos].second.get() : nullptr, out)) return false;
                    }
                    return true;
                case shape::keyed:
                    header(out, '%', n);
                    for (int64_t i = 0; i < n; ++i)
                    {
                        const head p = read_head(in, at);
                        int64_t two = 0;
                        if (!p.ok || p.type != '*' || !read_count(p.line, two) || two != 2) return false;
                        at = p.next;
                        if (!put(in, at, nullptr, out) || !put(in, at, s->each.get(), out)) return false;
                    }
                    return true;
                default:
                    header(out, '*', n);
                    return put_n(in, at, n, nullptr, out);
            }
        }
        default:
            return false;
    }
}

}   // namespace detail

// Whether `in` is one reply that is the same in RESP3, so it need not be read again: a simple string, an error, an
// integer, or a bulk string that is not null.
inline bool unchanged(std::string_view in)
{
    if (in.size() < 3) return false;
    const char t = in[0];
    if (t == '+' || t == '-' || t == ':')
        return in.find("\r\n") == in.size() - 2;
    if (t != '$' || in[1] == '-') return false;
    size_t len = 0, i = 1;
    for (; i < in.size() && in[i] >= '0' && in[i] <= '9'; ++i) len = len * 10 + static_cast<size_t>(in[i] - '0');
    return i + 2 + len + 2 == in.size() && in[i] == '\r';
}

// A shape from its text (see the head of this file).
inline std::unique_ptr<shape> parse(std::string_view text)
{
    return detail::parse_shape(text);
}

// `in` (whole RESP2 replies, one after another) as RESP3 by `s` for the first and as they are for the rest; false,
// with `out` as it was, when `in` is not whole RESP2.
inline bool convert(std::string_view in, const shape* s, std::string& out)
{
    const size_t mark = out.size();
    size_t at = 0;
    bool first = true;
    while (at < in.size())
    {
        if (!detail::put(in, at, first ? s : nullptr, out)) { out.resize(mark); return false; }
        first = false;
    }
    return true;
}

}   // namespace resp3
