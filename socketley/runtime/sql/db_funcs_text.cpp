// Text's functions past the core ones (plan sqldb_P61 6.3): concat, format, the regexp family, encode and decode,
// digests and quoting, as Postgres' varlena.c, regexp.c and encode.c answer them.
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <climits>
#include <cstdlib>
#include <optional>

#include "../../shared/crypto/mac.h"
#include "../../shared/sql/sql_keywords.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/regex.h"
#include "../../shared/util/unicode.h"
#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

type_oid arg_type(eval_context& cx, size_t i) { return i < cx.types.size() ? cx.types[i] : types::text; }

std::string text_of(eval_context& cx, size_t i, const datum& d)
{
    std::string s;
    const type_oid t = arg_type(cx, i);
    // bool's text in these functions is its output, t and f, as Postgres' concat writes it.
    to_text(type_ref{t, -1}, d, s, &session_zone(cx));
    return s;
}

ROW_FN(concat_fn)
{
    UNUSED_ROW;
    std::string s;
    for (size_t i = 0; i < a.size(); ++i)
        if (!n[i])
            s += text_of(cx, i, a[i]);
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(concat_ws_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    std::string s;
    bool first = true;
    for (size_t i = 1; i < a.size(); ++i)
    {
        if (n[i])
            continue;
        if (!first)
            s.append(sv(a[0]));
        first = false;
        s += text_of(cx, i, a[i]);
    }
    o = bytes_out(cx, std::move(s));
    return true;
}

std::string quote_ident(std::string_view s)
{
    bool safe = !s.empty() && ((s[0] >= 'a' && s[0] <= 'z') || s[0] == '_');
    for (const char c : s)
        safe = safe && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_');
    // A keyword Postgres would not take bare is quoted too.
    if (safe)
    {
        const auto k = ast::keyword_class(s);
        safe = k == ast::kw_class::none || k == ast::kw_class::unreserved;
    }
    if (safe)
        return std::string(s);
    std::string r = "\"";
    for (const char c : s)
    {
        if (c == '"')
            r += '"';
        r += c;
    }
    return r + "\"";
}

std::string quote_literal(std::string_view s)
{
    std::string r;
    const bool bs = s.find('\\') != std::string_view::npos;
    if (bs)
        r += 'E';
    r += '\'';
    for (const char c : s)
    {
        if (c == '\'' || c == '\\')
            r += c;
        r += c;
    }
    return r + "'";
}

ROW_FN(quote_ident_fn)
{
    UNUSED_ROW;
    o = bytes_out(cx, quote_ident(sv(a[0])));
    return true;
}

template <bool NULLABLE>
ROW_FN(quote_literal_fn)
{
    UNUSED_ROW;
    if (n[0])
    {
        if (!NULLABLE)
            return on = true, true;
        o = bytes_out(cx, "NULL");
        return true;
    }
    o = bytes_out(cx, quote_literal(text_of(cx, 0, a[0])));
    return true;
}

// format(fmt, VARIADIC args): %s, %I, %L with an optional n$ position, a - flag and a width (* reads it).
ROW_FN(format_fn)
{
    UNUSED_ROW;
    if (n[0])
        return on = true, true;
    const std::string_view f = sv(a[0]);
    std::string out;
    size_t next = 1;
    for (size_t i = 0; i < f.size(); ++i)
    {
        if (f[i] != '%')
        {
            out += f[i];
            continue;
        }
        if (++i >= f.size())
        {
            e = err("22023", "unterminated format() type specifier");
            return false;
        }
        if (f[i] == '%')
        {
            out += '%';
            continue;
        }
        const auto number = [&](size_t& at, int64_t& v) {
            const size_t start = at;
            v = 0;
            while (at < f.size() && f[at] >= '0' && f[at] <= '9')
                v = v * 10 + (f[at++] - '0');
            return at > start;
        };
        size_t arg = 0;
        bool left = false;
        int64_t width = 0;
        // A position (n$), then the flag, then the width (a number or *, itself with an optional n$).
        {
            size_t at = i;
            int64_t v = 0;
            if (number(at, v) && at < f.size() && f[at] == '$')
            {
                if (v == 0)
                {
                    e = err("22023", "format specifies argument 0, but arguments are numbered from 1");
                    return false;
                }
                arg = static_cast<size_t>(v);
                i = at + 1;
            }
        }
        while (i < f.size() && f[i] == '-')
        {
            left = true;
            ++i;
        }
        if (i < f.size() && f[i] == '*')
        {
            ++i;
            size_t wa = next;
            size_t at = i;
            int64_t v = 0;
            if (number(at, v) && at < f.size() && f[at] == '$')
            {
                wa = static_cast<size_t>(v);
                i = at + 1;
            }
            else
                ++next;
            if (wa >= a.size())
            {
                e = err("22023", "too few arguments for format()");
                return false;
            }
            int64_t w = 0;
            if (!n[wa])
            {
                // The width argument is read as an integer.
                const std::string t = text_of(cx, wa, a[wa]);
                char* end = nullptr;
                w = std::strtoll(t.c_str(), &end, 10);
                if (t.empty() || *end != '\0' || w < INT32_MIN || w > INT32_MAX)
                {
                    e = err("22P02", "invalid input syntax for type integer: \"" + t + "\"");
                    return false;
                }
            }
            if (w < 0)
            {
                left = true;
                w = -w;
            }
            width = w;
        }
        else
            number(i, width);
        if (i >= f.size())
        {
            e = err("22023", "unterminated format() type specifier");
            return false;
        }
        const char type = f[i];
        if (type != 's' && type != 'I' && type != 'L')
        {
            e = err("22023", std::string("unrecognized format() type specifier \"") + type + "\"");
            return false;
        }
        if (!arg)
            arg = next++;
        else
            next = arg + 1;
        if (arg >= a.size())
        {
            e = err("22023", "too few arguments for format()");
            return false;
        }
        std::string v;
        if (n[arg])
        {
            if (type == 'I')
            {
                e = err("22004", "null values cannot be formatted as an SQL identifier");
                return false;
            }
            v = type == 'L' ? "NULL" : "";
        }
        else
        {
            v = text_of(cx, arg, a[arg]);
            if (type == 'I')
                v = quote_ident(v);
            else if (type == 'L')
                v = quote_literal(v);
        }
        const auto len = static_cast<int64_t>(chars(v));
        if (len < width)
        {
            const std::string pad(static_cast<size_t>(width - len), ' ');
            v = left ? v + pad : pad + v;
        }
        out += v;
    }
    o = bytes_out(cx, std::move(out));
    return true;
}

ROW_FN(md5_fn)
{
    UNUSED_ROW;
    const std::string d = crypto::md5(sv(a[0]));
    static const char* hex = "0123456789abcdef";
    std::string s;
    for (const unsigned char c : d)
    {
        s += hex[c >> 4];
        s += hex[c & 15];
    }
    o = bytes_out(cx, std::move(s));
    return true;
}

template <int BITS>
ROW_FN(sha_fn)
{
    UNUSED_ROW;
    const EVP_MD* md = BITS == 224 ? EVP_sha224() : BITS == 256 ? EVP_sha256() : BITS == 384 ? EVP_sha384() : EVP_sha512();
    o = bytes_out(cx, crypto::digest(md, sv(a[0])));
    return true;
}

ROW_FN(encode_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]);
    std::string fmt;
    if (!unicode::fold(sv(a[1]), fmt))
        fmt.assign(sv(a[1]));
    std::string s;
    if (fmt == "hex")
    {
        static const char* hex = "0123456789abcdef";
        for (const unsigned char c : b)
        {
            s += hex[c >> 4];
            s += hex[c & 15];
        }
    }
    else if (fmt == "base64")
    {
        // Lines of 76 characters, as Postgres' encode writes MIME's base64.
        const std::string all = base64::encode(b);
        for (size_t i = 0; i < all.size(); i += 76)
        {
            if (i)
                s += '\n';
            s += all.substr(i, 76);
        }
    }
    else if (fmt == "escape")
    {
        for (const unsigned char c : b)
        {
            if (c == '\\')
                s += "\\\\";
            else if (c == 0 || c >= 0x80)
            {
                char buf[8];
                std::snprintf(buf, sizeof buf, "\\%03o", c);
                s += buf;
            }
            else
                s += static_cast<char>(c);
        }
    }
    else
    {
        e = err("22023", "unrecognized encoding: \"" + std::string(sv(a[1])) + "\"");
        return false;
    }
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(decode_fn)
{
    UNUSED_ROW;
    const std::string_view t = sv(a[0]);
    std::string fmt;
    if (!unicode::fold(sv(a[1]), fmt))
        fmt.assign(sv(a[1]));
    std::string s;
    if (fmt == "hex")
    {
        const auto nib = [](char c) {
            return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        };
        for (size_t i = 0; i < t.size();)
        {
            if (t[i] == ' ' || t[i] == '\t' || t[i] == '\n' || t[i] == '\r')
            {
                ++i;
                continue;
            }
            const int h = nib(t[i]);
            if (h < 0)
            {
                e = err("22023", std::string("invalid hexadecimal digit: \"") + t[i] + "\"");
                return false;
            }
            if (i + 1 >= t.size() || nib(t[i + 1]) < 0)
            {
                e = i + 1 >= t.size() ? err("22023", "invalid hexadecimal data: odd number of digits")
                                      : err("22023", std::string("invalid hexadecimal digit: \"") + t[i + 1] + "\"");
                return false;
            }
            s += static_cast<char>(h * 16 + nib(t[i + 1]));
            i += 2;
        }
    }
    else if (fmt == "base64")
    {
        std::string compact;
        for (const char c : t)
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
                compact += c;
        if (!base64::decode(compact, s))
        {
            e = err("22023", "invalid base64 end sequence");
            return false;
        }
    }
    else if (fmt == "escape")
    {
        for (size_t i = 0; i < t.size(); ++i)
        {
            if (t[i] != '\\')
            {
                s += t[i];
                continue;
            }
            if (i + 1 < t.size() && t[i + 1] == '\\')
            {
                s += '\\';
                ++i;
                continue;
            }
            if (i + 3 < t.size() + 0 && t[i + 1] >= '0' && t[i + 1] <= '3' && t[i + 2] >= '0' && t[i + 2] <= '7' &&
                t[i + 3] >= '0' && t[i + 3] <= '7')
            {
                s += static_cast<char>((t[i + 1] - '0') * 64 + (t[i + 2] - '0') * 8 + (t[i + 3] - '0'));
                i += 3;
                continue;
            }
            e = err("22P02", "invalid input syntax for type bytea");
            return false;
        }
    }
    else
    {
        e = err("22023", "unrecognized encoding: \"" + std::string(sv(a[1])) + "\"");
        return false;
    }
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(initcap_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    std::string r;
    bool word = false;
    for (size_t i = 0; i < s.size();)
    {
        const size_t at = i;
        const uint32_t cp = unicode::decode(s, i);
        const std::string_view ch = s.substr(at, i - at);
        std::string mapped;
        const bool alnum = cp < 0x80 ? std::isalnum(static_cast<int>(cp)) != 0 : cp != unicode::invalid;
        if (alnum)
        {
            if (!(word ? unicode::fold(ch, mapped) : unicode::upcase(ch, mapped)))
                mapped.assign(ch);
        }
        else
            mapped.assign(ch);
        r += mapped;
        word = alnum;
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

ROW_FN(ascii_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    size_t i = 0;
    o.i32 = s.empty() ? 0 : static_cast<int32_t>(unicode::decode(s, i));
    return true;
}

ROW_FN(chr_fn)
{
    UNUSED_ROW;
    const int32_t c = a[0].i32;
    if (c == 0)
    {
        e = err("54000", "null character not permitted");
        return false;
    }
    if (c < 0)
    {
        e = err("22023", "character number must be positive");
        return false;
    }
    if (c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
    {
        e = err("54000", "requested character too large for encoding: " + std::to_string(c));
        return false;
    }
    std::string s;
    unicode::append(s, static_cast<uint32_t>(c));
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(translate_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]), from = sv(a[1]), to = sv(a[2]);
    std::vector<std::string_view> fc, tc;
    for (size_t i = 0; i < from.size();)
    {
        const size_t at = i;
        unicode::decode(from, i);
        fc.push_back(from.substr(at, i - at));
    }
    for (size_t i = 0; i < to.size();)
    {
        const size_t at = i;
        unicode::decode(to, i);
        tc.push_back(to.substr(at, i - at));
    }
    std::string r;
    for (size_t i = 0; i < s.size();)
    {
        const size_t at = i;
        unicode::decode(s, i);
        const std::string_view ch = s.substr(at, i - at);
        const auto it = std::find(fc.begin(), fc.end(), ch);
        if (it == fc.end())
            r.append(ch);
        else if (static_cast<size_t>(it - fc.begin()) < tc.size())
            r.append(tc[static_cast<size_t>(it - fc.begin())]);
    }
    o = bytes_out(cx, std::move(r));
    return true;
}

template <type_oid T>
ROW_FN(to_hex_fn)
{
    UNUSED_ROW;
    char buf[24];
    if (T == types::int4)
        std::snprintf(buf, sizeof buf, "%x", static_cast<uint32_t>(a[0].i32));
    else
        std::snprintf(buf, sizeof buf, "%llx", static_cast<unsigned long long>(a[0].i64));
    o = bytes_out(cx, buf);
    return true;
}

ROW_FN(bit_length_fn)
{
    UNUSED_ROW;
    o.i32 = static_cast<int32_t>(a[0].s.n * 8);
    return true;
}

// overlay(s placing r from f [for c]): s before f, then r, then s from f + c on (a start before 1 is all of s).
ROW_FN(overlay_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]), r = sv(a[1]);
    const int64_t from = a[2].i32, count = a.size() > 3 ? a[3].i32 : static_cast<int64_t>(chars(r));
    if (from < 1)
    {
        e = err("22011", "negative substring length not allowed");
        return false;
    }
    const int64_t rest = from + count;
    if (rest > INT32_MAX || rest < INT32_MIN)
    {
        e = err("22003", "integer out of range");
        return false;
    }
    std::string out(s.substr(0, offset_of(s, from - 1)));
    out.append(r);
    out.append(s.substr(rest <= 1 ? 0 : offset_of(s, rest - 1)));
    o = bytes_out(cx, std::move(out));
    return true;
}

// ── the regexp family ───────────────────────────────────────────────────────

struct re_flags
{
    bool global = false, fold = false;
};

bool read_flags(std::string_view f, re_flags& out, db_error& e)
{
    for (const char c : f)
        switch (c)
        {
        case 'g': out.global = true; break;
        case 'i': out.fold = true; break;
        case 'c': out.fold = false; break;
        case 'n': case 'm': case 'p': case 'w': case 's': case 't': case 'x': case 'b': case 'e': case 'q': break;
        default:
            e = err("22023", std::string("invalid regular expression option: \"") + c + "\"");
            return false;
        }
    return true;
}

bool compile(std::string_view pat, bool fold, regex& re, db_error& e)
{
    std::string why;
    if (!re.compile(pat, why, regex::syntax::re2, true, fold))
    {
        e = err("2201B", "invalid regular expression: " + why);
        return false;
    }
    return true;
}

// Every match of `re` in `s` from `from` on, each as its groups' byte offsets in `s`.
std::vector<std::vector<int>> all_matches(const regex& re, std::string_view s, bool global)
{
    std::vector<std::vector<int>> out;
    size_t at = 0;
    while (at <= s.size())
    {
        std::vector<int> g;
        if (!re.matches(s.substr(at), g, re.group_count()))
            break;
        for (int& x : g)
            if (x >= 0)
                x += static_cast<int>(at);
        const size_t end = static_cast<size_t>(g[1]);
        out.push_back(std::move(g));
        if (!global)
            break;
        // An empty match moves on by one character.
        at = end > static_cast<size_t>(out.back()[0]) ? end : end + (end < s.size() ? char_len(static_cast<unsigned char>(s[end])) : 1);
    }
    return out;
}

ROW_FN(regexp_replace_fn)
{
    UNUSED_ROW;
    re_flags fl;
    if (a.size() > 3 && !read_flags(sv(a[3]), fl, e))
        return false;
    regex re;
    if (!compile(sv(a[1]), fl.fold, re, e))
        return false;
    const std::string_view s = sv(a[0]), rep = sv(a[2]);
    std::string out;
    size_t last = 0;
    for (const auto& g : all_matches(re, s, fl.global))
    {
        out.append(s.substr(last, static_cast<size_t>(g[0]) - last));
        for (size_t i = 0; i < rep.size(); ++i)
        {
            if (rep[i] != '\\' || i + 1 >= rep.size())
            {
                out += rep[i];
                continue;
            }
            const char c = rep[++i];
            int k = -1;
            if (c == '&')
                k = 0;
            else if (c >= '1' && c <= '9')
                k = c - '0';
            if (k >= 0)
            {
                if (2 * k + 1 < static_cast<int>(g.size()) && g[static_cast<size_t>(2 * k)] >= 0)
                    out.append(s.substr(static_cast<size_t>(g[static_cast<size_t>(2 * k)]),
                                        static_cast<size_t>(g[static_cast<size_t>(2 * k + 1)] - g[static_cast<size_t>(2 * k)])));
            }
            else if (c == '\\')
                out += '\\';
            else
            {
                out += '\\';
                out += c;
            }
        }
        last = static_cast<size_t>(g[1]);
    }
    out.append(s.substr(last));
    o = bytes_out(cx, std::move(out));
    return true;
}

datum make_text_array(eval_context& cx, const std::vector<std::optional<std::string>>& items)
{
    array_value v;
    v.elem = types::text;
    for (const auto& x : items)
    {
        datum d{};
        if (x)
            d.s = cx.out->copy(*x);
        v.items.push_back(d);
        v.nulls.push_back(!x);
    }
    if (!v.items.empty())
    {
        v.dims = {static_cast<int32_t>(v.items.size())};
        v.lbounds = {1};
    }
    datum d{};
    d.s = array_write(v, *cx.out);
    return d;
}

std::vector<std::optional<std::string>> groups_of(std::string_view s, const std::vector<int>& g)
{
    std::vector<std::optional<std::string>> out;
    const size_t ng = g.size() / 2;
    for (size_t k = ng > 1 ? 1 : 0; k < ng; ++k)
        out.push_back(g[2 * k] < 0 ? std::nullopt
                                   : std::optional<std::string>(std::string(s.substr(static_cast<size_t>(g[2 * k]),
                                                                                      static_cast<size_t>(g[2 * k + 1] - g[2 * k])))));
    return out;
}

ROW_FN(regexp_match_fn)
{
    UNUSED_ROW;
    re_flags fl;
    if (a.size() > 2 && !read_flags(sv(a[2]), fl, e))
        return false;
    if (fl.global)
    {
        e = err("22023", "regexp_match() does not support the \"global\" option");
        return false;
    }
    regex re;
    if (!compile(sv(a[1]), fl.fold, re, e))
        return false;
    const auto m = all_matches(re, sv(a[0]), false);
    if (m.empty())
        return on = true, true;
    o = make_text_array(cx, groups_of(sv(a[0]), m[0]));
    return true;
}

ROW_FN(regexp_split_fn)
{
    UNUSED_ROW;
    re_flags fl;
    if (a.size() > 2 && !read_flags(sv(a[2]), fl, e))
        return false;
    if (fl.global)
    {
        e = err("22023", "regexp_split_to_array() does not support the \"global\" option");
        return false;
    }
    regex re;
    if (!compile(sv(a[1]), fl.fold, re, e))
        return false;
    const std::string_view s = sv(a[0]);
    std::vector<std::optional<std::string>> parts;
    size_t last = 0;
    for (const auto& g : all_matches(re, s, true))
    {
        // An empty match at the very start or end splits nothing, as Postgres' regexp_split skips it.
        if (g[0] == g[1] && (static_cast<size_t>(g[0]) == 0 || static_cast<size_t>(g[0]) >= s.size()))
            continue;
        parts.emplace_back(std::string(s.substr(last, static_cast<size_t>(g[0]) - last)));
        last = static_cast<size_t>(g[1]);
    }
    parts.emplace_back(std::string(s.substr(last)));
    o = make_text_array(cx, parts);
    return true;
}

ROW_FN(regexp_like_fn)
{
    UNUSED_ROW;
    re_flags fl;
    if (a.size() > 2 && !read_flags(sv(a[2]), fl, e))
        return false;
    if (fl.global)
    {
        e = err("22023", "regexp_like() does not support the \"global\" option");
        return false;
    }
    regex re;
    if (!compile(sv(a[1]), fl.fold, re, e))
        return false;
    o.b = re.matches(sv(a[0]));
    return true;
}

ROW_FN(regexp_count_fn)
{
    UNUSED_ROW;
    regex re;
    if (!compile(sv(a[1]), false, re, e))
        return false;
    o.i32 = static_cast<int32_t>(all_matches(re, sv(a[0]), true).size());
    return true;
}

}   // namespace

void register_text(registry& g)
{
    using namespace types;
    add_fn(g, "concat", {any}, text, concat_fn, false, volatility::stable, true);
    add_fn(g, "concat_ws", {text, any}, text, concat_ws_fn, false, volatility::stable, true);
    add_fn(g, "format", {text}, text, format_fn, false, volatility::stable);
    add_fn(g, "format", {text, any}, text, format_fn, false, volatility::stable, true);
    add_fn(g, "quote_ident", {text}, text, quote_ident_fn);
    add_fn(g, "quote_literal", {text}, text, quote_literal_fn<false>);
    add_fn(g, "quote_literal", {anyelement}, text, quote_literal_fn<false>, true, volatility::stable);
    add_fn(g, "quote_nullable", {text}, text, quote_literal_fn<true>, false);
    add_fn(g, "quote_nullable", {anyelement}, text, quote_literal_fn<true>, false, volatility::stable);
    add_fn(g, "md5", {text}, text, md5_fn);
    add_fn(g, "md5", {bytea}, text, md5_fn);
    add_fn(g, "sha224", {bytea}, bytea, sha_fn<224>);
    add_fn(g, "sha256", {bytea}, bytea, sha_fn<256>);
    add_fn(g, "sha384", {bytea}, bytea, sha_fn<384>);
    add_fn(g, "sha512", {bytea}, bytea, sha_fn<512>);
    add_fn(g, "encode", {bytea, text}, text, encode_fn);
    add_fn(g, "decode", {text, text}, bytea, decode_fn);
    add_fn(g, "initcap", {text}, text, initcap_fn);
    add_fn(g, "ascii", {text}, int4, ascii_fn);
    add_fn(g, "chr", {int4}, text, chr_fn);
    add_fn(g, "translate", {text, text, text}, text, translate_fn);
    add_fn(g, "to_hex", {int4}, text, to_hex_fn<int4>);
    add_fn(g, "to_hex", {int8}, text, to_hex_fn<int8>);
    add_fn(g, "bit_length", {text}, int4, bit_length_fn);
    add_fn(g, "bit_length", {bytea}, int4, bit_length_fn);
    add_fn(g, "overlay", {text, text, int4}, text, overlay_fn);
    add_fn(g, "overlay", {text, text, int4, int4}, text, overlay_fn);
    add_fn(g, "regexp_replace", {text, text, text}, text, regexp_replace_fn);
    add_fn(g, "regexp_replace", {text, text, text, text}, text, regexp_replace_fn);
    add_fn(g, "regexp_match", {text, text}, text_array, regexp_match_fn);
    add_fn(g, "regexp_match", {text, text, text}, text_array, regexp_match_fn);
    add_fn(g, "regexp_split_to_array", {text, text}, text_array, regexp_split_fn);
    add_fn(g, "regexp_split_to_array", {text, text, text}, text_array, regexp_split_fn);
    add_fn(g, "regexp_like", {text, text}, bool_, regexp_like_fn);
    add_fn(g, "regexp_like", {text, text, text}, bool_, regexp_like_fn);
    add_fn(g, "regexp_count", {text, text}, int4, regexp_count_fn);
    add_srf(g, "regexp_matches", {text, text}, text_array);
    add_srf(g, "regexp_matches", {text, text, text}, text_array);
    add_srf(g, "regexp_split_to_table", {text, text}, text);
    add_srf(g, "regexp_split_to_table", {text, text, text}, text);
}

}   // namespace socketley::sql::db::fn
