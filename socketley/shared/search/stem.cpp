#include "stem.h"

#include <vector>

#include "../util/unicode.h"

#ifdef SOCKETLEY_STEMMER
#include <libstemmer.h>
#endif

namespace socketley::search
{

namespace
{

struct language
{
    std::string_view iso1, iso3, snowball;
};

// The languages Snowball stems, by the names a caller may give.
constexpr language languages[] = {
    {"ar", "ara", "arabic"},     {"hy", "hye", "armenian"},   {"eu", "eus", "basque"},     {"ca", "cat", "catalan"},
    {"da", "dan", "danish"},     {"nl", "nld", "dutch"},      {"en", "eng", "english"},    {"fi", "fin", "finnish"},
    {"fr", "fra", "french"},     {"de", "deu", "german"},     {"el", "ell", "greek"},      {"hi", "hin", "hindi"},
    {"hu", "hun", "hungarian"},  {"id", "ind", "indonesian"}, {"ga", "gle", "irish"},      {"it", "ita", "italian"},
    {"lt", "lit", "lithuanian"}, {"ne", "nep", "nepali"},     {"no", "nor", "norwegian"},  {"nb", "nob", "norwegian"},
    {"pt", "por", "portuguese"}, {"ro", "ron", "romanian"},   {"ru", "rus", "russian"},    {"sr", "srp", "serbian"},
    {"es", "spa", "spanish"},    {"sv", "swe", "swedish"},    {"ta", "tam", "tamil"},      {"tr", "tur", "turkish"},
    {"yi", "yid", "yiddish"},
};

const language* find_language(std::string_view name)
{
    for (const language& l : languages)
        if (name == l.iso1 || name == l.iso3 || name == l.snowball)
            return &l;
    return nullptr;
}

std::vector<uint32_t> cps(std::string_view s)
{
    std::vector<uint32_t> out;
    for (size_t i = 0; i < s.size();)
    {
        uint32_t c = unicode::decode(s, i);
        out.push_back(c == unicode::invalid ? 0xFFFD : c);
        if (c == unicode::invalid)
            ++i;
    }
    return out;
}

std::string utf8(const std::vector<uint32_t>& v, size_t len)
{
    std::string out;
    for (size_t i = 0; i < len && i < v.size(); ++i)
        unicode::append(out, v[i]);
    return out;
}

bool ends(const std::vector<uint32_t>& s, size_t len, std::string_view suffix)
{
    if (suffix.size() > len)
        return false;
    for (size_t i = 0; i < suffix.size(); ++i)
        if (s[len - suffix.size() + i] != static_cast<unsigned char>(suffix[i]))
            return false;
    return true;
}

// Accented vowels to their plain letter, as the light stemmers fold them first.
void plain_vowels(std::vector<uint32_t>& s)
{
    for (uint32_t& c : s)
        switch (c)
        {
            case 0xE0: case 0xE1: case 0xE2: case 0xE4: c = 'a'; break;
            case 0xE8: case 0xE9: case 0xEA: case 0xEB: c = 'e'; break;
            case 0xEC: case 0xED: case 0xEE: case 0xEF: c = 'i'; break;
            case 0xF2: case 0xF3: case 0xF4: case 0xF6: c = 'o'; break;
            case 0xF9: case 0xFA: case 0xFB: case 0xFC: c = 'u'; break;
            default: break;
        }
}

// Lucene's GermanLightStemmer (Savoy): umlauts plain, then two rounds of inflection taken off.
size_t german_light(std::vector<uint32_t>& s)
{
    plain_vowels(s);
    size_t len = s.size();
    const auto st_ending = [](uint32_t c) {
        return c == 'b' || c == 'd' || c == 'f' || c == 'g' || c == 'h' || c == 'k' || c == 'l' || c == 'm' ||
               c == 'n' || c == 't';
    };
    if (len > 5 && ends(s, len, "ern"))
        len -= 3;
    else if (len > 4 && s[len - 2] == 'e' && (s[len - 1] == 'm' || s[len - 1] == 'n' || s[len - 1] == 'r' || s[len - 1] == 's'))
        len -= 2;
    else if (len > 3 && s[len - 1] == 'e')
        len -= 1;
    else if (len > 3 && s[len - 1] == 's' && st_ending(s[len - 2]))
        len -= 1;
    if (len > 5 && ends(s, len, "est"))
        len -= 3;
    else if (len > 4 && s[len - 2] == 'e' && (s[len - 1] == 'r' || s[len - 1] == 'n'))
        len -= 2;
    else if (len > 4 && s[len - 2] == 's' && s[len - 1] == 't' && st_ending(s[len - 3]))
        len -= 2;
    return len;
}

// Lucene's SpanishLightStemmer.
size_t spanish_light(std::vector<uint32_t>& s)
{
    size_t len = s.size();
    if (len < 5)
        return len;
    plain_vowels(s);
    switch (s[len - 1])
    {
        case 'o': case 'a': case 'e': return len - 1;
        case 's':
            if (s[len - 2] == 'e' && s[len - 3] == 's' && s[len - 4] == 'e')
                return len - 2;
            if (s[len - 2] == 'e' && s[len - 3] == 'c')
            {
                s[len - 3] = 'z';
                return len - 2;
            }
            if (s[len - 2] == 'o' || s[len - 2] == 'a' || s[len - 2] == 'e')
                return len - 2;
            break;
        default: break;
    }
    return len;
}

// Lucene's ItalianLightStemmer.
size_t italian_light(std::vector<uint32_t>& s)
{
    size_t len = s.size();
    if (len < 6)
        return len;
    plain_vowels(s);
    switch (s[len - 1])
    {
        case 'e': return s[len - 2] == 'i' || s[len - 2] == 'h' ? len - 2 : len - 1;
        case 'i': return s[len - 2] == 'h' || s[len - 2] == 'i' ? len - 2 : len - 1;
        case 'a': return s[len - 2] == 'i' ? len - 2 : len - 1;
        case 'o': return s[len - 2] == 'i' ? len - 2 : len - 1;
        default: return len;
    }
}

// Lucene's SwedishLightStemmer.
size_t swedish_light(std::vector<uint32_t>& s)
{
    size_t len = s.size();
    if (len > 4 && s[len - 1] == 's')
        --len;
    if (len > 7 && (ends(s, len, "elser") || ends(s, len, "heten")))
        return len - 5;
    if (len > 6 && (ends(s, len, "arne") || ends(s, len, "erna") || ends(s, len, "ande") || ends(s, len, "else") ||
                    ends(s, len, "aste") || ends(s, len, "orna") || ends(s, len, "aren")))
        return len - 4;
    if (len > 5 && (ends(s, len, "are") || ends(s, len, "ast") || ends(s, len, "het")))
        return len - 3;
    if (len > 4 && (ends(s, len, "ar") || ends(s, len, "er") || ends(s, len, "or") || ends(s, len, "en") ||
                    ends(s, len, "at") || ends(s, len, "te") || ends(s, len, "et")))
        return len - 2;
    if (len > 3 && (s[len - 1] == 't' || s[len - 1] == 'a' || s[len - 1] == 'e' || s[len - 1] == 'n'))
        return len - 1;
    return len;
}

}   // namespace

std::string minimal_english(std::string_view word)
{
    std::vector<uint32_t> s = cps(word);
    size_t len = s.size();
    // Lucene's EnglishMinimalStemmer: plurals only.
    if (len < 3 || s[len - 1] != 's')
        return std::string(word);
    switch (s[len - 2])
    {
        case 'u': case 's': return std::string(word);
        case 'e':
            if (len > 3 && s[len - 3] == 'i' && s[len - 4] != 'a' && s[len - 4] != 'e')
            {
                s[len - 3] = 'y';
                return utf8(s, len - 2);
            }
            if (s[len - 3] == 'i' || s[len - 3] == 'a' || s[len - 3] == 'o' || s[len - 3] == 'e')
                return std::string(word);
            [[fallthrough]];
        default: return utf8(s, len - 1);
    }
}

std::string possessive_english(std::string_view word)
{
    for (const std::string_view tail : {std::string_view("'s"), std::string_view("\xE2\x80\x99s"),
                                        std::string_view("\xEF\xBC\x87s")})
        if (word.size() > tail.size() && word.ends_with(tail))
            return std::string(word.substr(0, word.size() - tail.size()));
    return std::string(word);
}

std::string light_stem(std::string_view iso639_1, std::string_view word)
{
    std::vector<uint32_t> s = cps(word);
    size_t len = s.size();
    if (iso639_1 == "de")
        len = german_light(s);
    else if (iso639_1 == "es")
        len = spanish_light(s);
    else if (iso639_1 == "it")
        len = italian_light(s);
    else if (iso639_1 == "sv")
        len = swedish_light(s);
    else if (iso639_1 == "en")
        return minimal_english(word);
    else
        return std::string(word);
    return utf8(s, len);
}

#ifdef SOCKETLEY_STEMMER
struct stemmer::snowball
{
    sb_stemmer* s{nullptr};
    ~snowball()
    {
        if (s)
            sb_stemmer_delete(s);
    }
};
#else
struct stemmer::snowball
{
};
#endif

const char* stemmer::snowball_name(std::string_view language)
{
    const auto* l = find_language(language);
    return l ? l->snowball.data() : nullptr;
}

stemmer::stemmer(std::string_view lang, kind k) : m_kind(k)
{
    const auto* l = find_language(lang);
    m_lang = l ? std::string(l->iso1) : std::string(lang);
    switch (k)
    {
        case kind::minimal_english:
        case kind::possessive_english: m_active = true; return;
        case kind::light: m_active = m_lang == "de" || m_lang == "es" || m_lang == "it" || m_lang == "sv" || m_lang == "en"; return;
        case kind::snowball:
#ifdef SOCKETLEY_STEMMER
            if (l)
            {
                m_sb = std::make_unique<snowball>();
                m_sb->s = sb_stemmer_new(std::string(l->snowball).c_str(), "UTF_8");
                if (!m_sb->s)
                    m_sb.reset();
            }
#endif
            m_active = m_sb || m_lang == "de" || m_lang == "es" || m_lang == "it" || m_lang == "sv" || m_lang == "en";
            return;
    }
}

stemmer::~stemmer() = default;

std::unique_ptr<stemmer> stemmer_for(std::string_view role)
{
    const size_t colon = role.find(':');
    if (colon == std::string_view::npos)
        return std::make_unique<stemmer>(role);
    const std::string_view k = role.substr(0, colon), lang = role.substr(colon + 1);
    if (k == "light")
        return std::make_unique<stemmer>(lang, stemmer::kind::light);
    if (k == "minimal")
        return std::make_unique<stemmer>(lang, stemmer::kind::minimal_english);
    if (k == "possessive")
        return std::make_unique<stemmer>(lang, stemmer::kind::possessive_english);
    return std::make_unique<stemmer>(role);
}

bool stem_role_known(std::string_view role)
{
    const size_t colon = role.find(':');
    if (colon == std::string_view::npos)
        return stemmer::snowball_name(role) != nullptr;
    const std::string_view k = role.substr(0, colon), lang = role.substr(colon + 1);
    const char* name = stemmer::snowball_name(lang);
    if (!name)
        return false;
    if (k == "light")
        return stemmer(lang, stemmer::kind::light).active();
    // The minimal and possessive stemmers are English's alone.
    return (k == "minimal" || k == "possessive") && std::string_view(name) == "english";
}

std::string stemmer::stem(std::string_view word) const
{
    switch (m_kind)
    {
        case kind::minimal_english: return minimal_english(word);
        case kind::possessive_english: return possessive_english(word);
        case kind::light: return light_stem(m_lang, word);
        case kind::snowball: break;
    }
#ifdef SOCKETLEY_STEMMER
    if (m_sb)
    {
        std::lock_guard lock(m_mu);
        const sb_symbol* out = sb_stemmer_stem(m_sb->s, reinterpret_cast<const sb_symbol*>(word.data()),
                                               static_cast<int>(word.size()));
        if (out)
            return std::string(reinterpret_cast<const char*>(out), static_cast<size_t>(sb_stemmer_length(m_sb->s)));
        return std::string(word);
    }
#endif
    return light_stem(m_lang, word);
}

}   // namespace socketley::search
