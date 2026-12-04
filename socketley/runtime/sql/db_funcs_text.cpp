// Text's functions past the core ones (plan sqldb_P61 6.3): concat, format, the regexp family, encode and decode,
// digests and quoting, as Postgres' varlena.c, regexp.c and encode.c answer them.
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <optional>

#include "../../shared/crypto/mac.h"
#include "../../shared/sql/sql_keywords.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/crc.h"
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
            e.hint = "For a single \"%\" use \"%%\".";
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
                if (v == 0)
                {
                    e = err("22023", "format specifies argument 0, but arguments are numbered from 1");
                    return false;
                }
                // The value then comes from the argument after the width's, as text_format counts them.
                wa = static_cast<size_t>(v);
                next = wa + 1;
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
            e.hint = "For a single \"%\" use \"%%\".";
            return false;
        }
        const char type = f[i];
        if (type != 's' && type != 'I' && type != 'L')
        {
            e = err("22023", std::string("unrecognized format() type specifier \"") + type + "\"");
            e.hint = "For a single \"%\" use \"%%\".";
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

// pgcrypto's digest and hmac: the algorithm by its name as pgcrypto takes it, any case.
const EVP_MD* pgcrypto_md(std::string_view name, db_error& e)
{
    std::string n(name);
    for (char& c : n)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    const EVP_MD* md = n == "md5" ? EVP_md5() : n == "sha1" ? EVP_sha1() : n == "sha224" ? EVP_sha224()
                       : n == "sha256" ? EVP_sha256() : n == "sha384" ? EVP_sha384() : n == "sha512" ? EVP_sha512()
                                                                                       : nullptr;
    if (!md)
        e = err("39000", "Cannot use \"" + std::string(name) + "\": No such hash algorithm");
    return md;
}

ROW_FN(digest_fn)
{
    UNUSED_ROW;
    const EVP_MD* md = pgcrypto_md(sv(a[1]), e);
    if (!md)
        return false;
    o = bytes_out(cx, crypto::digest(md, sv(a[0])));
    return true;
}

ROW_FN(hmac_fn)
{
    UNUSED_ROW;
    const EVP_MD* md = pgcrypto_md(sv(a[2]), e);
    if (!md)
        return false;
    o = bytes_out(cx, crypto::hmac(md, sv(a[1]), sv(a[0])));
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

// parse_re_flags: g, i/c, the newline modes n (m), p, w and s, x for expanded syntax, q for a literal pattern.
struct re_flags
{
    bool global = false, fold = false, expanded = false, quote = false;
    bool dot_nl = true, line_anchors = false;
};

bool read_flags(std::string_view f, re_flags& out, db_error& e)
{
    for (const char c : f)
        switch (c)
        {
        case 'g': out.global = true; break;
        case 'i': out.fold = true; break;
        case 'c': out.fold = false; break;
        case 'n':
        case 'm': out.dot_nl = false, out.line_anchors = true; break;
        case 'p': out.dot_nl = false, out.line_anchors = false; break;
        case 'w': out.dot_nl = true, out.line_anchors = true; break;
        case 's': out.dot_nl = true, out.line_anchors = false; break;
        case 'x': out.expanded = true; break;
        case 't': out.expanded = false; break;
        case 'q': out.quote = true; break;
        case 'b': case 'e': break;
        default:
            e = err("22023", std::string("invalid regular expression option: \"") + c + "\"");
            return false;
        }
    return true;
}

// The pattern as the engine reads it: quoted whole for q, without blanks and #-comments outside brackets for x,
// the newline mode as inline flags.
std::string effective_pattern(std::string_view pat, const re_flags& fl)
{
    std::string p;
    if (fl.quote)
    {
        for (const char c : pat)
        {
            if (std::strchr("\\.^$|?*+()[]{}", c))
                p += '\\';
            p += c;
        }
    }
    else if (fl.expanded)
    {
        bool in_class = false;
        for (size_t i = 0; i < pat.size(); ++i)
        {
            const char c = pat[i];
            if (c == '\\' && i + 1 < pat.size())
            {
                p += c;
                p += pat[++i];
                continue;
            }
            if (in_class)
            {
                p += c;
                in_class = c != ']';
                continue;
            }
            if (c == '[')
                in_class = true;
            else if (std::isspace(static_cast<unsigned char>(c)))
                continue;
            else if (c == '#')
            {
                while (i < pat.size() && pat[i] != '\n')
                    ++i;
                continue;
            }
            p += c;
        }
    }
    else
        p.assign(pat);
    if (!fl.dot_nl || fl.line_anchors)
        p = std::string("(?") + (fl.line_anchors ? "m" : "") + (fl.dot_nl ? "" : "-s") + ")" + p;
    return p;
}

bool compile(std::string_view pat, const re_flags& fl, regex& re, db_error& e)
{
    std::string why;
    if (!re.compile(effective_pattern(pat, fl), why, regex::syntax::re2, true, fl.fold))
    {
        e = regex_error(why);
        return false;
    }
    return true;
}

// Every match of `re` in `s` from byte `from` on, each as its groups' byte offsets in `s`; an anchor reads the whole
// of `s`, so ^ matches at its start only.
std::vector<std::vector<int>> all_matches(const regex& re, std::string_view s, bool global, size_t from = 0)
{
    std::vector<std::vector<int>> out;
    size_t at = from;
    while (at <= s.size())
    {
        std::vector<int> g;
        if (!re.matches_from(s, at, g, re.group_count()))
            break;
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
    {
        // textregexreplace: digits where the flags go were most likely a start.
        const std::string_view f = sv(a[3]);
        if (!f.empty() && std::all_of(f.begin(), f.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); }))
            e.hint = "If you meant to use regexp_replace() with a start parameter, cast the fourth argument to integer "
                     "explicitly.";
        return false;
    }
    regex re;
    if (!compile(sv(a[1]), fl, re, e))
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
    if (!compile(sv(a[1]), fl, re, e))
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
    if (!compile(sv(a[1]), fl, re, e))
        return false;
    const std::string_view s = sv(a[0]);
    std::vector<std::optional<std::string>> parts;
    size_t last = 0, prev_end = 0;
    for (const auto& g : all_matches(re, s, true))
    {
        // A match splits only where it starts inside the string and ends past the last one, as Postgres'
        // ignore_degenerate keeps it.
        const auto so = static_cast<size_t>(g[0]), eo = static_cast<size_t>(g[1]);
        const bool keep = so < s.size() && eo > prev_end;
        prev_end = eo;
        if (!keep)
            continue;
        parts.emplace_back(std::string(s.substr(last, so - last)));
        last = eo;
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
    if (!compile(sv(a[1]), fl, re, e))
        return false;
    o.b = re.matches(sv(a[0]));
    return true;
}

ROW_FN(regexp_count_fn)
{
    UNUSED_ROW;
    regex re;
    if (!compile(sv(a[1]), re_flags{}, re, e))
        return false;
    o.i32 = static_cast<int32_t>(all_matches(re, sv(a[0]), true).size());
    return true;
}

// ── the regexp family's long forms (Postgres 15) ────────────────────────────

bool positive(const char* what, int64_t v, int64_t floor, db_error& e)
{
    if (v >= floor)
        return true;
    e = err("22023", std::string("invalid value for parameter \"") + what + "\": " + std::to_string(v));
    return false;
}

// The matches of the pattern from character `start` on, groups at byte offsets of the whole string.
bool matches_from(eval_context& cx, A a, size_t pat, int64_t start, std::string_view flags, const char* fn,
                  std::vector<std::vector<int>>& out, regex& re, db_error& e)
{
    (void)cx;
    re_flags fl;
    if (!read_flags(flags, fl, e))
        return false;
    if (fl.global)
    {
        e = err("22023", std::string(fn) + " does not support the \"global\" option");
        return false;
    }
    if (!compile(sv(a[pat]), fl, re, e))
        return false;
    // A start past the text's end finds nothing, at its end an empty match still can.
    const std::string_view s = sv(a[0]);
    if (static_cast<size_t>(start - 1) > chars(s))
        return out.clear(), true;
    out = all_matches(re, s, true, offset_of(s, start - 1));
    return true;
}

ROW_FN(regexp_count_long_fn)
{
    UNUSED_ROW;
    const int64_t start = a.size() > 2 ? a[2].i32 : 1;
    if (!positive("start", start, 1, e))
        return false;
    std::vector<std::vector<int>> m;
    regex re;
    if (!matches_from(cx, a, 1, start, a.size() > 3 ? sv(a[3]) : "", "regexp_count()", m, re, e))
        return false;
    o.i32 = static_cast<int32_t>(m.size());
    return true;
}

// regexp_instr(string, pattern [, start [, N [, endoption [, flags [, subexpr]]]]]): a position in characters, 0
// for none.
ROW_FN(regexp_instr_fn)
{
    UNUSED_ROW;
    const int64_t start = a.size() > 2 ? a[2].i32 : 1, nth = a.size() > 3 ? a[3].i32 : 1,
                  endopt = a.size() > 4 ? a[4].i32 : 0;
    int64_t sub = a.size() > 6 ? a[6].i32 : 0;
    if (!positive("start", start, 1, e) || !positive("n", nth, 1, e))
        return false;
    if (endopt != 0 && endopt != 1)
    {
        e = err("22023", "invalid value for parameter \"endoption\": " + std::to_string(endopt));
        return false;
    }
    if (!positive("subexpr", sub, 0, e))
        return false;
    std::vector<std::vector<int>> m;
    regex re;
    if (!matches_from(cx, a, 1, start, a.size() > 5 ? sv(a[5]) : "", "regexp_instr()", m, re, e))
        return false;
    o.i32 = 0;
    // Without groups the whole match is the one subexpression, as setup_regexp_matches keeps it.
    const int groups = re.group_count() - 1;
    if (static_cast<size_t>(nth) > m.size() || sub > std::max(groups, 1))
        return true;
    if (groups == 0)
        sub = 0;
    const auto& g = m[static_cast<size_t>(nth - 1)];
    const int at = g[static_cast<size_t>(2 * sub + endopt)];
    if (at < 0)
        return true;
    o.i32 = static_cast<int32_t>(chars(sv(a[0]).substr(0, static_cast<size_t>(at)))) + 1;
    return true;
}

// regexp_substr(string, pattern [, start [, N [, flags [, subexpr]]]]): the text, NULL for none.
ROW_FN(regexp_substr_fn)
{
    UNUSED_ROW;
    const int64_t start = a.size() > 2 ? a[2].i32 : 1, nth = a.size() > 3 ? a[3].i32 : 1;
    int64_t sub = a.size() > 5 ? a[5].i32 : 0;
    if (!positive("start", start, 1, e) || !positive("n", nth, 1, e) || !positive("subexpr", sub, 0, e))
        return false;
    std::vector<std::vector<int>> m;
    regex re;
    if (!matches_from(cx, a, 1, start, a.size() > 4 ? sv(a[4]) : "", "regexp_substr()", m, re, e))
        return false;
    // Without groups the whole match is the one subexpression, as setup_regexp_matches keeps it.
    const int groups = re.group_count() - 1;
    if (static_cast<size_t>(nth) > m.size() || sub > std::max(groups, 1))
        return on = true, true;
    if (groups == 0)
        sub = 0;
    const auto& g = m[static_cast<size_t>(nth - 1)];
    const int b = g[static_cast<size_t>(2 * sub)], en = g[static_cast<size_t>(2 * sub + 1)];
    if (b < 0)
        return on = true, true;
    o = bytes_out(cx, std::string(sv(a[0]).substr(static_cast<size_t>(b), static_cast<size_t>(en - b))));
    return true;
}

// regexp_replace(string, pattern, replacement, start [, N [, flags]]): N 0 replaces every match, else the Nth.
ROW_FN(regexp_replace_long_fn)
{
    UNUSED_ROW;
    const int64_t start = a[3].i32;
    if (!positive("start", start, 1, e))
        return false;
    re_flags fl;
    if (a.size() > 5 && !read_flags(sv(a[5]), fl, e))
        return false;
    int64_t nth = a.size() > 4 ? a[4].i32 : (fl.global ? 0 : 1);
    if (!positive("n", nth, 0, e))
        return false;
    regex re;
    if (!compile(sv(a[1]), fl, re, e))
        return false;
    const std::string_view s = sv(a[0]), rep = sv(a[2]);
    const size_t from = offset_of(s, start - 1);
    std::string out(s.substr(0, from));
    size_t last = from;
    int64_t k = 0;
    for (const auto& g : all_matches(re, s, true, from))
    {
        ++k;
        if (nth != 0 && k != nth)
            continue;
        out.append(s.substr(last, static_cast<size_t>(g[0]) - last));
        for (size_t i = 0; i < rep.size(); ++i)
        {
            if (rep[i] != '\\' || i + 1 >= rep.size())
            {
                out += rep[i];
                continue;
            }
            const char c = rep[++i];
            const int grp = c == '&' ? 0 : (c >= '1' && c <= '9') ? c - '0' : -1;
            if (grp >= 0)
            {
                if (2 * grp + 1 < static_cast<int>(g.size()) && g[static_cast<size_t>(2 * grp)] >= 0)
                    out.append(s.substr(static_cast<size_t>(g[static_cast<size_t>(2 * grp)]),
                                        static_cast<size_t>(g[static_cast<size_t>(2 * grp + 1)] - g[static_cast<size_t>(2 * grp)])));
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
        if (nth != 0)
            break;
    }
    out.append(s.substr(last));
    o = bytes_out(cx, std::move(out));
    return true;
}

// ── bytea ───────────────────────────────────────────────────────────────────

ROW_FN(bytea_position_fn)
{
    UNUSED_ROW;
    const std::string_view h = sv(a[0]), needle = sv(a[1]);
    const size_t at = h.find(needle);
    o.i32 = at == std::string_view::npos ? 0 : static_cast<int32_t>(at) + 1;
    return true;
}

// substring(bytea from s [for l]): bytes, as bytea_substring_with_len counts them.
ROW_FN(bytea_substr_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]);
    const int64_t st = a[1].i32;
    int64_t from = st, to = static_cast<int64_t>(b.size()) + 1;
    if (a.size() > 2)
    {
        if (a[2].i32 < 0)
        {
            e = err("22011", "negative substring length not allowed");
            return false;
        }
        to = st + a[2].i32;
    }
    from = std::max<int64_t>(from, 1);
    to = std::min<int64_t>(to, static_cast<int64_t>(b.size()) + 1);
    o = bytes_out(cx, from < to ? std::string(b.substr(static_cast<size_t>(from - 1), static_cast<size_t>(to - from)))
                                : std::string());
    return true;
}

template <int SIDE>   // 0 both, 1 leading, 2 trailing
ROW_FN(bytea_trim_fn)
{
    UNUSED_ROW;
    std::string_view b = sv(a[0]);
    const std::string_view set = sv(a[1]);
    if (SIDE != 2)
        while (!b.empty() && set.find(b.front()) != std::string_view::npos)
            b.remove_prefix(1);
    if (SIDE != 1)
        while (!b.empty() && set.find(b.back()) != std::string_view::npos)
            b.remove_suffix(1);
    o = bytes_out(cx, std::string(b));
    return true;
}

ROW_FN(bytea_reverse_fn)
{
    UNUSED_ROW;
    std::string b(sv(a[0]));
    std::reverse(b.begin(), b.end());
    o = bytes_out(cx, std::move(b));
    return true;
}

// overlay(bytea placing bytea from s [for l]).
ROW_FN(bytea_overlay_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]), r = sv(a[1]);
    const int64_t from = a[2].i32, len = a.size() > 3 ? a[3].i32 : static_cast<int64_t>(r.size());
    if (from < 1)
    {
        e = err("22011", "negative substring length not allowed");
        return false;
    }
    if (len < 0)
    {
        e = err("22011", "negative substring length not allowed");
        return false;
    }
    const size_t head = static_cast<size_t>(std::min<int64_t>(from - 1, static_cast<int64_t>(b.size())));
    const size_t tail = static_cast<size_t>(std::min<int64_t>(from - 1 + len, static_cast<int64_t>(b.size())));
    std::string out(b.substr(0, head));
    out.append(r);
    out.append(b.substr(tail));
    o = bytes_out(cx, std::move(out));
    return true;
}

bool byte_index(int64_t n, int64_t limit, db_error& e)
{
    if (n >= 0 && n < limit)
        return true;
    e = err("2202E", "index " + std::to_string(n) + " out of valid range, 0.." + std::to_string(limit - 1));
    return false;
}

ROW_FN(get_byte_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]);
    if (!byte_index(a[1].i32, static_cast<int64_t>(b.size()), e))
        return false;
    o.i32 = static_cast<unsigned char>(b[static_cast<size_t>(a[1].i32)]);
    return true;
}

ROW_FN(set_byte_fn)
{
    UNUSED_ROW;
    std::string b(sv(a[0]));
    if (!byte_index(a[1].i32, static_cast<int64_t>(b.size()), e))
        return false;
    b[static_cast<size_t>(a[1].i32)] = static_cast<char>(a[2].i32);
    o = bytes_out(cx, std::move(b));
    return true;
}

ROW_FN(get_bit_fn)
{
    UNUSED_ROW;
    const std::string_view b = sv(a[0]);
    const int64_t bit = a[1].i64;
    if (!byte_index(bit, static_cast<int64_t>(b.size()) * 8, e))
        return false;
    o.i32 = (static_cast<unsigned char>(b[static_cast<size_t>(bit / 8)]) >> (bit % 8)) & 1;
    return true;
}

ROW_FN(set_bit_fn)
{
    UNUSED_ROW;
    std::string b(sv(a[0]));
    const int64_t bit = a[1].i64;
    if (!byte_index(bit, static_cast<int64_t>(b.size()) * 8, e))
        return false;
    if (a[2].i32 != 0 && a[2].i32 != 1)
    {
        e = err("22023", "new bit must be 0 or 1");
        return false;
    }
    const auto mask = static_cast<unsigned char>(1u << (bit % 8));
    auto& c = reinterpret_cast<unsigned char&>(b[static_cast<size_t>(bit / 8)]);
    c = a[2].i32 ? static_cast<unsigned char>(c | mask) : static_cast<unsigned char>(c & ~mask);
    o = bytes_out(cx, std::move(b));
    return true;
}

ROW_FN(bit_count_fn)
{
    UNUSED_ROW;
    int64_t bits = 0;
    for (const char c : sv(a[0]))
        bits += __builtin_popcount(static_cast<unsigned char>(c));
    o.i64 = bits;
    return true;
}

template <bool C>
ROW_FN(crc_fn)
{
    UNUSED_ROW;
    o.i64 = C ? socketley::crc::crc32c(sv(a[0])) : socketley::crc::crc32(sv(a[0]));
    return true;
}

// unistr: \XXXX, \+XXXXXX, \uXXXX, \UXXXXXXXX and \\ in a text, as Postgres' unistr reads them.
ROW_FN(unistr_fn)
{
    UNUSED_ROW;
    const std::string_view s = sv(a[0]);
    std::string out;
    const auto hex = [&](size_t at, size_t len, uint32_t& v) {
        if (at + len > s.size())
            return false;
        v = 0;
        for (size_t k = 0; k < len; ++k)
        {
            const char c = s[at + k];
            const int d = std::isdigit(static_cast<unsigned char>(c)) ? c - '0'
                        : std::isxdigit(static_cast<unsigned char>(c)) ? (std::tolower(static_cast<unsigned char>(c)) - 'a' + 10) : -1;
            if (d < 0)
                return false;
            v = v * 16 + static_cast<uint32_t>(d);
        }
        return true;
    };
    const auto bad = [&] {
        e = err("42601", "invalid Unicode escape");
        e.hint = "Unicode escapes must be \\XXXX, \\+XXXXXX, \\uXXXX, or \\UXXXXXXXX.";
        return false;
    };
    uint32_t pending_high = 0;
    for (size_t i = 0; i < s.size();)
    {
        if (s[i] != '\\')
        {
            if (pending_high)
            {
                e = err("42601", "invalid Unicode surrogate pair");
                return false;
            }
            out += s[i++];
            continue;
        }
        if (i + 1 < s.size() && s[i + 1] == '\\')
        {
            if (pending_high)
            {
                e = err("42601", "invalid Unicode surrogate pair");
                return false;
            }
            out += '\\';
            i += 2;
            continue;
        }
        uint32_t cp = 0;
        size_t len = 0;
        if (i + 1 < s.size() && s[i + 1] == '+' && hex(i + 2, 6, cp))
            len = 8;
        else if (i + 1 < s.size() && s[i + 1] == 'u' && hex(i + 2, 4, cp))
            len = 6;
        else if (i + 1 < s.size() && s[i + 1] == 'U' && hex(i + 2, 8, cp))
            len = 10;
        else if (hex(i + 1, 4, cp))
            len = 5;
        else
            return bad();
        i += len;
        // is_valid_unicode_codepoint: 1 to 0x10FFFF.
        if (cp > 0x10ffff || cp == 0)
        {
            char buf[48];
            std::snprintf(buf, sizeof buf, "invalid Unicode code point: %04X", cp);
            e = err("22023", buf);
            return false;
        }
        if (cp >= 0xd800 && cp <= 0xdbff)
        {
            if (pending_high)
            {
                e = err("42601", "invalid Unicode surrogate pair");
                return false;
            }
            pending_high = cp;
            continue;
        }
        if (cp >= 0xdc00 && cp <= 0xdfff)
        {
            if (!pending_high)
            {
                e = err("42601", "invalid Unicode surrogate pair");
                return false;
            }
            cp = 0x10000 + ((pending_high - 0xd800) << 10) + (cp - 0xdc00);
            pending_high = 0;
        }
        else if (pending_high)
        {
            e = err("42601", "invalid Unicode surrogate pair");
            return false;
        }
        if (cp < 0x80)
            out += static_cast<char>(cp);
        else if (cp < 0x800)
            out += {static_cast<char>(0xc0 | (cp >> 6)), static_cast<char>(0x80 | (cp & 0x3f))};
        else if (cp < 0x10000)
            out += {static_cast<char>(0xe0 | (cp >> 12)), static_cast<char>(0x80 | ((cp >> 6) & 0x3f)),
                    static_cast<char>(0x80 | (cp & 0x3f))};
        else
            out += {static_cast<char>(0xf0 | (cp >> 18)), static_cast<char>(0x80 | ((cp >> 12) & 0x3f)),
                    static_cast<char>(0x80 | ((cp >> 6) & 0x3f)), static_cast<char>(0x80 | (cp & 0x3f))};
    }
    if (pending_high)
    {
        e = err("42601", "invalid Unicode surrogate pair");
        return false;
    }
    o = bytes_out(cx, std::move(out));
    return true;
}

}   // namespace

bool compile_like_regex(std::string_view pattern, bool fold, bool dot_nl, bool line_anchors, bool quote, regex& re,
                        db_error& e)
{
    re_flags fl;
    fl.fold = fold;
    fl.quote = quote;
    fl.dot_nl = dot_nl || quote;
    fl.line_anchors = line_anchors && !quote;
    return compile(pattern, fl, re, e);
}

bool regexp_matches_rows(eval_context& cx, std::string_view s, std::string_view pattern, std::string_view flags,
                         std::vector<datum>& out, db_error& e)
{
    re_flags fl;
    if (!read_flags(flags, fl, e))
        return false;
    regex re;
    if (!compile(pattern, fl, re, e))
        return false;
    for (const auto& g : all_matches(re, s, fl.global))
        out.push_back(make_text_array(cx, groups_of(s, g)));
    return true;
}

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
    for (const type_oid t : {text, bytea})
    {
        add_fn(g, "digest", {t, text}, bytea, digest_fn);
        add_fn(g, "hmac", {t, t, text}, bytea, hmac_fn);
    }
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
    add_fn(g, "regexp_count", {text, text, int4}, int4, regexp_count_long_fn);
    add_fn(g, "regexp_count", {text, text, int4, text}, int4, regexp_count_long_fn);
    add_fn(g, "regexp_instr", {text, text}, int4, regexp_instr_fn);
    add_fn(g, "regexp_instr", {text, text, int4}, int4, regexp_instr_fn);
    add_fn(g, "regexp_instr", {text, text, int4, int4}, int4, regexp_instr_fn);
    add_fn(g, "regexp_instr", {text, text, int4, int4, int4}, int4, regexp_instr_fn);
    add_fn(g, "regexp_instr", {text, text, int4, int4, int4, text}, int4, regexp_instr_fn);
    add_fn(g, "regexp_instr", {text, text, int4, int4, int4, text, int4}, int4, regexp_instr_fn);
    add_fn(g, "regexp_substr", {text, text}, text, regexp_substr_fn);
    add_fn(g, "regexp_substr", {text, text, int4}, text, regexp_substr_fn);
    add_fn(g, "regexp_substr", {text, text, int4, int4}, text, regexp_substr_fn);
    add_fn(g, "regexp_substr", {text, text, int4, int4, text}, text, regexp_substr_fn);
    add_fn(g, "regexp_substr", {text, text, int4, int4, text, int4}, text, regexp_substr_fn);
    add_fn(g, "regexp_replace", {text, text, text, int4}, text, regexp_replace_long_fn);
    add_fn(g, "regexp_replace", {text, text, text, int4, int4}, text, regexp_replace_long_fn);
    add_fn(g, "regexp_replace", {text, text, text, int4, int4, text}, text, regexp_replace_long_fn);
    add_fn(g, "position", {bytea, bytea}, int4, bytea_position_fn);
    for (const char* n : {"substring", "substr"})
    {
        add_fn(g, n, {bytea, int4}, bytea, bytea_substr_fn);
        add_fn(g, n, {bytea, int4, int4}, bytea, bytea_substr_fn);
    }
    add_fn(g, "btrim", {bytea, bytea}, bytea, bytea_trim_fn<0>);
    add_fn(g, "ltrim", {bytea, bytea}, bytea, bytea_trim_fn<1>);
    add_fn(g, "rtrim", {bytea, bytea}, bytea, bytea_trim_fn<2>);
    add_fn(g, "reverse", {bytea}, bytea, bytea_reverse_fn);
    add_fn(g, "overlay", {bytea, bytea, int4}, bytea, bytea_overlay_fn);
    add_fn(g, "overlay", {bytea, bytea, int4, int4}, bytea, bytea_overlay_fn);
    add_fn(g, "get_byte", {bytea, int4}, int4, get_byte_fn);
    add_fn(g, "set_byte", {bytea, int4, int4}, bytea, set_byte_fn);
    add_fn(g, "get_bit", {bytea, int8}, int4, get_bit_fn);
    add_fn(g, "set_bit", {bytea, int8, int4}, bytea, set_bit_fn);
    add_fn(g, "bit_count", {bytea}, int8, bit_count_fn);
    add_fn(g, "crc32", {bytea}, int8, crc_fn<false>);
    add_fn(g, "crc32c", {bytea}, int8, crc_fn<true>);
    add_fn(g, "unistr", {text}, text, unistr_fn);
    add_srf(g, "regexp_matches", {text, text}, text_array);
    add_srf(g, "regexp_matches", {text, text, text}, text_array);
    add_srf(g, "regexp_split_to_table", {text, text}, text);
    add_srf(g, "regexp_split_to_table", {text, text, text}, text);
}

}   // namespace socketley::sql::db::fn

namespace socketley::sql::db
{

std::string quote_identifier(std::string_view s)
{
    return fn::quote_ident(s);
}

}   // namespace socketley::sql::db
