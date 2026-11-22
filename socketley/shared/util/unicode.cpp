#include "unicode.h"

#include <algorithm>
#include <vector>

namespace socketley::unicode
{

namespace
{

#include "unicode_tables.inc"

constexpr uint32_t s_base = 0xAC00, l_base = 0x1100, v_base = 0x1161, t_base = 0x11A7;
constexpr uint32_t l_count = 19, v_count = 21, t_count = 28, n_count = v_count * t_count, s_count = l_count * n_count;

// Decoded whole, or false at the first byte that begins no code point.
bool code_points(std::string_view in, std::vector<uint32_t>& out)
{
    out.clear();
    out.reserve(in.size());
    for (size_t i = 0; i < in.size();)
    {
        const uint32_t cp = decode(in, i);
        if (cp == invalid)
            return false;
        out.push_back(cp);
    }
    return true;
}

void encode(const std::vector<uint32_t>& cps, std::string& out)
{
    out.clear();
    out.reserve(cps.size());
    for (const uint32_t cp : cps)
        append(out, cp);
}

void decompose(uint32_t cp, std::vector<uint32_t>& out)
{
    if (cp >= s_base && cp < s_base + s_count)
    {
        const uint32_t s = cp - s_base;
        out.push_back(l_base + s / n_count);
        out.push_back(v_base + (s % n_count) / t_count);
        if (const uint32_t t = s % t_count; t != 0)
            out.push_back(t_base + t);
        return;
    }
    const auto it = std::lower_bound(std::begin(decompositions), std::end(decompositions), cp,
                                     [](const decomposition& d, uint32_t c) { return d.cp < c; });
    if (it == std::end(decompositions) || it->cp != cp)
    {
        out.push_back(cp);
        return;
    }
    out.insert(out.end(), decomposition_pool + it->at, decomposition_pool + it->at + it->len);
}

// Each run of non-starters into ascending combining class, keeping the order of equal ones.
// A code point's compatibility decomposition, its canonical one where it has none of its own.
void decompose_compat(uint32_t cp, std::vector<uint32_t>& out)
{
    const auto it = std::lower_bound(std::begin(compat_decompositions), std::end(compat_decompositions), cp,
                                     [](const long_decomposition& d, uint32_t c) { return d.cp < c; });
    if (it == std::end(compat_decompositions) || it->cp != cp)
    {
        decompose(cp, out);
        return;
    }
    out.insert(out.end(), compat_decomposition_pool + it->at, compat_decomposition_pool + it->at + it->len);
}

void canonical_order(std::vector<uint32_t>& cps)
{
    for (size_t i = 0; i < cps.size();)
    {
        if (combining_class(cps[i]) == 0)
        {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < cps.size() && combining_class(cps[j]) != 0)
            ++j;
        std::stable_sort(cps.begin() + static_cast<std::ptrdiff_t>(i), cps.begin() + static_cast<std::ptrdiff_t>(j),
                         [](uint32_t a, uint32_t b) { return combining_class(a) < combining_class(b); });
        i = j;
    }
}

uint32_t compose(uint32_t a, uint32_t b)
{
    if (a >= l_base && a < l_base + l_count && b >= v_base && b < v_base + v_count)
        return s_base + ((a - l_base) * v_count + (b - v_base)) * t_count;
    if (a >= s_base && a < s_base + s_count && (a - s_base) % t_count == 0 && b > t_base && b < t_base + t_count)
        return a + (b - t_base);
    const uint64_t key = (static_cast<uint64_t>(a) << 21) | b;
    const auto it = std::lower_bound(std::begin(compositions), std::end(compositions), key,
                                     [](const composition& c, uint64_t k) { return c.pair < k; });
    return it != std::end(compositions) && it->pair == key ? it->cp : invalid;
}

void decomposed(const std::vector<uint32_t>& in, std::vector<uint32_t>& out)
{
    out.clear();
    out.reserve(in.size() + in.size() / 4);
    for (const uint32_t cp : in)
        decompose(cp, out);
    canonical_order(out);
}

// UAX #15's canonical composition: each character joins the last starter it is not blocked from.
void composed(std::vector<uint32_t>& d)
{
    size_t w = 0, starter = SIZE_MAX;
    uint8_t last_cc = 0;
    for (size_t r = 0; r < d.size(); ++r)
    {
        const uint32_t c  = d[r];
        const uint8_t  cc = combining_class(c);
        if (starter != SIZE_MAX && (w - 1 == starter || (last_cc != 0 && last_cc < cc)))
            if (const uint32_t joined = compose(d[starter], c); joined != invalid)
            {
                d[starter] = joined;
                continue;
            }
        if (cc == 0)
        {
            starter = w;
            last_cc = 0;
        }
        else
            last_cc = cc;
        d[w++] = c;
    }
    d.resize(w);
}

bool ascii(std::string_view s)
{
    return std::all_of(s.begin(), s.end(), [](char c) { return static_cast<uint8_t>(c) < 0x80; });
}

}   // namespace

const char* version()
{
    return unicode_version;
}

uint8_t combining_class(uint32_t cp)
{
    if (cp < 0x300)
        return 0;
    const auto it = std::upper_bound(std::begin(ccc_ranges), std::end(ccc_ranges), cp,
                                     [](uint32_t c, const ccc_range& r) { return c < r.first; });
    if (it == std::begin(ccc_ranges))
        return 0;
    const ccc_range& r = *(it - 1);
    return cp <= r.last ? r.ccc : 0;
}

bool to_utf16le(std::string_view utf8, std::string& out)
{
    out.clear();
    out.reserve(utf8.size() * 2);
    const auto unit = [&out](uint32_t u)
    {
        out += static_cast<char>(u & 0xff);
        out += static_cast<char>(u >> 8);
    };
    for (size_t i = 0; i < utf8.size();)
    {
        const uint32_t cp = decode(utf8, i);
        if (cp == invalid)
        {
            out.clear();
            return false;
        }
        if (cp < 0x10000)
            unit(cp);
        else
        {
            unit(0xd800 + ((cp - 0x10000) >> 10));
            unit(0xdc00 + ((cp - 0x10000) & 0x3ff));
        }
    }
    return true;
}

bool from_utf16le(std::string_view u16, std::string& out)
{
    out.clear();
    if (u16.size() % 2)
        return false;
    out.reserve(u16.size());
    const auto at = [&u16](size_t i)
    {
        return static_cast<uint32_t>(static_cast<uint8_t>(u16[i])) | static_cast<uint32_t>(static_cast<uint8_t>(u16[i + 1])) << 8;
    };
    for (size_t i = 0; i < u16.size(); i += 2)
    {
        uint32_t cp = at(i);
        if (cp >= 0xdc00 && cp <= 0xdfff)
        {
            out.clear();
            return false;
        }
        if (cp >= 0xd800 && cp <= 0xdbff)
        {
            const uint32_t lo = i + 3 < u16.size() ? at(i + 2) : 0;
            if (lo < 0xdc00 || lo > 0xdfff)
            {
                out.clear();
                return false;
            }
            cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            i += 2;
        }
        append(out, cp);
    }
    return true;
}

bool nfd(std::string_view in, std::string& out)
{
    std::vector<uint32_t> cps, d;
    if (!code_points(in, cps))
    {
        out.clear();
        return false;
    }
    decomposed(cps, d);
    encode(d, out);
    return true;
}

bool nfc(std::string_view in, std::string& out)
{
    if (ascii(in))
    {
        out.assign(in);
        return true;
    }
    std::vector<uint32_t> cps, d;
    if (!code_points(in, cps))
    {
        out.clear();
        return false;
    }
    decomposed(cps, d);
    composed(d);
    encode(d, out);
    return true;
}

bool nfkd(std::string_view in, std::string& out)
{
    std::vector<uint32_t> cps, d;
    if (!code_points(in, cps))
    {
        out.clear();
        return false;
    }
    d.reserve(cps.size() + cps.size() / 4);
    for (const uint32_t cp : cps)
        decompose_compat(cp, d);
    canonical_order(d);
    encode(d, out);
    return true;
}

bool nfkc(std::string_view in, std::string& out)
{
    if (ascii(in))
    {
        out.assign(in);
        return true;
    }
    std::vector<uint32_t> cps, d;
    if (!code_points(in, cps))
    {
        out.clear();
        return false;
    }
    d.reserve(cps.size() + cps.size() / 4);
    for (const uint32_t cp : cps)
        decompose_compat(cp, d);
    canonical_order(d);
    composed(d);
    encode(d, out);
    return true;
}

bool fold_full(std::string_view in, std::string& out)
{
    std::vector<uint32_t> cps, d;
    if (!code_points(in, cps))
    {
        out.clear();
        return false;
    }
    d.reserve(cps.size());
    for (const uint32_t cp : cps)
    {
        const auto it = std::lower_bound(std::begin(full_folds), std::end(full_folds), cp,
                                         [](const long_decomposition& f, uint32_t c) { return f.cp < c; });
        if (it != std::end(full_folds) && it->cp == cp)
            d.insert(d.end(), full_fold_pool + it->at, full_fold_pool + it->at + it->len);
        else
            d.push_back(cp);
    }
    encode(d, out);
    return true;
}

bool nfkc_casefold(std::string_view in, std::string& out)
{
    // NFC(NFKC_CF(NFD(X))): each code point of the canonical decomposition mapped, then composed again.
    std::vector<uint32_t> cps, d, mapped;
    if (!code_points(in, cps))
    {
        out.clear();
        return false;
    }
    decomposed(cps, d);
    mapped.reserve(d.size());
    for (const uint32_t cp : d)
    {
        const auto it = std::upper_bound(std::begin(nfkc_cf_ranges), std::end(nfkc_cf_ranges), cp,
                                         [](uint32_t c, const cf_range& r) { return c < r.first; });
        if (it != std::begin(nfkc_cf_ranges) && cp <= (it - 1)->last)
            mapped.insert(mapped.end(), nfkc_cf_pool + (it - 1)->at, nfkc_cf_pool + (it - 1)->at + (it - 1)->len);
        else
            mapped.push_back(cp);
    }
    decomposed(mapped, d);
    composed(d);
    encode(d, out);
    return true;
}

bool is_nfc(std::string_view in)
{
    if (ascii(in))
        return true;
    std::string out;
    return nfc(in, out) && out == in;
}

uint32_t fold(uint32_t cp)
{
    if (cp < 0x80)
        return cp >= 'A' && cp <= 'Z' ? cp + 32 : cp;
    const auto it = std::lower_bound(std::begin(folds), std::end(folds), cp,
                                     [](const fold_entry& f, uint32_t c) { return f.cp < c; });
    return it != std::end(folds) && it->cp == cp ? it->to : cp;
}

bool fold(std::string_view in, std::string& out)
{
    out.clear();
    out.reserve(in.size());
    for (size_t i = 0; i < in.size();)
    {
        const uint32_t cp = decode(in, i);
        if (cp == invalid)
        {
            out.clear();
            return false;
        }
        append(out, fold(cp));
    }
    return true;
}

uint32_t upcase(uint32_t cp)
{
    if (cp < 0x80)
        return cp >= 'a' && cp <= 'z' ? cp - 32 : cp;
    const auto it = std::lower_bound(std::begin(uppers), std::end(uppers), cp,
                                     [](const fold_entry& f, uint32_t c) { return f.cp < c; });
    return it != std::end(uppers) && it->cp == cp ? it->to : cp;
}

bool upcase(std::string_view in, std::string& out)
{
    out.clear();
    out.reserve(in.size());
    for (size_t i = 0; i < in.size();)
    {
        const uint32_t cp = decode(in, i);
        if (cp == invalid)
        {
            out.clear();
            return false;
        }
        append(out, upcase(cp));
    }
    return true;
}

uint32_t sfm_to_native(uint32_t cp)
{
    if (cp >= 0xf001 && cp <= 0xf01f)
        return cp - 0xf000;
    switch (cp)
    {
        case 0xf020: return '"';
        case 0xf021: return '*';
        case 0xf022: return ':';
        case 0xf023: return '<';
        case 0xf024: return '>';
        case 0xf025: return '?';
        case 0xf026: return '\\';
        case 0xf027: return '|';
        case 0xf028: return ' ';
        case 0xf029: return '.';
        default:     return cp;
    }
}

uint32_t sfm_from_native(uint32_t cp, bool last)
{
    if (cp >= 0x01 && cp <= 0x1f)
        return 0xf000 + cp;
    switch (cp)
    {
        case '"':  return 0xf020;
        case '*':  return 0xf021;
        case ':':  return 0xf022;
        case '<':  return 0xf023;
        case '>':  return 0xf024;
        case '?':  return 0xf025;
        case '\\': return 0xf026;
        case '|':  return 0xf027;
        case ' ':  return last ? 0xf028 : cp;
        case '.':  return last ? 0xf029 : cp;
        default:   return cp;
    }
}

}   // namespace socketley::unicode
