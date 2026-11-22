#pragma once
// Text as the file protocols carry it: UTF-8 code points one at a time, UTF-16LE (SMB), the canonical normal forms
// a name is compared in (NFC and NFD, UAX #15), simple case folding for a lookup that ignores case, and the
// Services for Macintosh characters Windows and macOS clients write for those a Windows name cannot hold.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::unicode
{

inline constexpr uint32_t invalid = 0xFFFFFFFF;

// The code point that begins at `i` of `s`, and `i` moved past it; `invalid` for a byte that begins none in its
// shortest form (RFC 3629: no surrogate, none past U+10FFFF), `i` then moved by one.
inline uint32_t decode(std::string_view s, size_t& i)
{
    const auto b = static_cast<uint8_t>(s[i]);
    const size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 0;
    if (n == 0 || i + n > s.size())
    {
        ++i;
        return invalid;
    }
    uint32_t cp = n == 1 ? b : n == 2 ? (b & 0x1fu) : n == 3 ? (b & 0x0fu) : (b & 0x07u);
    for (size_t k = 1; k < n; ++k)
    {
        const auto c = static_cast<uint8_t>(s[i + k]);
        if ((c & 0xc0) != 0x80)
        {
            ++i;
            return invalid;
        }
        cp = (cp << 6) | (c & 0x3fu);
    }
    static constexpr uint32_t least[] = {0, 0, 0x80, 0x800, 0x10000};
    if (cp < least[n] || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
    {
        ++i;
        return invalid;
    }
    i += n;
    return cp;
}

// `cp` in UTF-8 after `out`; a surrogate or a value past U+10FFFF is written as U+FFFD.
inline void append(std::string& out, uint32_t cp)
{
    if ((cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
        cp = 0xfffd;
    if (cp < 0x80)
        out += static_cast<char>(cp);
    else if (cp < 0x800)
    {
        out += static_cast<char>(0xc0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3f));
    }
    else if (cp < 0x10000)
    {
        out += static_cast<char>(0xe0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        out += static_cast<char>(0x80 | (cp & 0x3f));
    }
    else
    {
        out += static_cast<char>(0xf0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
        out += static_cast<char>(0x80 | (cp & 0x3f));
    }
}

// The length of the longest start of `s`, at most `n` bytes, that ends between two characters.
inline size_t cut(std::string_view s, size_t n)
{
    if (s.size() <= n)
        return s.size();
    while (n > 0 && (static_cast<uint8_t>(s[n]) & 0xc0) == 0x80)
        --n;
    return n;
}

// UTF-8 as UTF-16LE and back; false for input that is not well-formed (an unpaired surrogate in UTF-16).
bool to_utf16le(std::string_view utf8, std::string& out);
bool from_utf16le(std::string_view utf16le, std::string& out);

uint8_t combining_class(uint32_t cp);
// The canonical decomposition (NFD) and composition (NFC) of well-formed UTF-8; false, `out` cleared, otherwise.
bool nfd(std::string_view in, std::string& out);
bool nfc(std::string_view in, std::string& out);
// Whether `in` is already NFC, at once for ASCII.
bool is_nfc(std::string_view in);
// The compatibility decomposition (NFKD) and composition (NFKC) of well-formed UTF-8; false, `out` cleared, otherwise.
bool nfkd(std::string_view in, std::string& out);
bool nfkc(std::string_view in, std::string& out);
// Unicode's full case folding (CaseFolding.txt, statuses C and F), a code point to as many as three.
bool fold_full(std::string_view in, std::string& out);
// NFKC_Casefold (DerivedNormalizationProps.txt, NFKC_CF): compatibility-normalized, fully case-folded, the default
// ignorables taken out, as identifiers and search keys compare.
bool nfkc_casefold(std::string_view in, std::string& out);

// Unicode's simple case folding (CaseFolding.txt, statuses C and S), one code point for one, and of a string.
uint32_t fold(uint32_t cp);
bool fold(std::string_view in, std::string& out);
// Simple uppercase, one code point for one, as NTLM's user name and Windows' own comparisons take it.
uint32_t upcase(uint32_t cp);
bool upcase(std::string_view in, std::string& out);

// The characters a Windows name cannot hold as Services for Macintosh writes them, in the private-use range
// U+F001..U+F029 (Linux cifs "mapposix", macOS): a control character, " * : < > ? \ | and a name's last space or
// period. To the character itself, and back from it, `last` saying whether it ends its name.
uint32_t sfm_to_native(uint32_t cp);
uint32_t sfm_from_native(uint32_t cp, bool last);

// The Unicode version the tables are of.
const char* version();

}   // namespace socketley::unicode
