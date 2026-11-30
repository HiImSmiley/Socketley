#include "sql_shard_key.h"

#include <cctype>
#include <charconv>
#include <vector>

#include "pg_hash.h"
#include "pg_types.h"

namespace socketley::sql
{

namespace
{

// One token of the text: a word (identifier or keyword, quoted ones unquoted), a literal (its value), a parameter, or
// one character of punctuation; comments are passed over.
struct token
{
    enum class kind : uint8_t { word, quoted_word, number, string, param, punct };
    kind k{kind::punct};
    std::string text;
};

bool iequal(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

std::vector<token> tokens(std::string_view t, size_t most = 4096)
{
    std::vector<token> out;
    size_t i = 0;
    const auto word_char = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || static_cast<unsigned char>(c) >= 0x80;
    };
    while (i < t.size() && out.size() < most)
    {
        const char c = t[i];
        if (std::isspace(static_cast<unsigned char>(c)))
            ++i;
        else if (c == '-' && i + 1 < t.size() && t[i + 1] == '-')
        {
            const size_t nl = t.find('\n', i);
            i = nl == std::string_view::npos ? t.size() : nl + 1;
        }
        else if (c == '/' && i + 1 < t.size() && t[i + 1] == '*')
        {
            // Nested as Postgres nests them.
            int depth = 0;
            do
            {
                if (t.compare(i, 2, "/*") == 0)
                    ++depth, i += 2;
                else if (t.compare(i, 2, "*/") == 0)
                    --depth, i += 2;
                else
                    ++i;
            } while (depth > 0 && i < t.size());
        }
        else if (c == '\'' || ((c == 'e' || c == 'E') && i + 1 < t.size() && t[i + 1] == '\''))
        {
            // A string literal, '' doubled inside, E'' with its backslash escapes kept as written.
            const bool e = c != '\'';
            i += e ? 2 : 1;
            std::string v;
            while (i < t.size())
            {
                if (t[i] == '\'' && i + 1 < t.size() && t[i + 1] == '\'')
                    v += '\'', i += 2;
                else if (t[i] == '\'')
                {
                    ++i;
                    break;
                }
                else if (e && t[i] == '\\' && i + 1 < t.size())
                    v += t[i + 1], i += 2;
                else
                    v += t[i++];
            }
            out.push_back({token::kind::string, std::move(v)});
        }
        else if (c == '$' && i + 1 < t.size() && std::isdigit(static_cast<unsigned char>(t[i + 1])))
        {
            size_t j = i + 1;
            while (j < t.size() && std::isdigit(static_cast<unsigned char>(t[j])))
                ++j;
            out.push_back({token::kind::param, std::string(t.substr(i + 1, j - i - 1))});
            i = j;
        }
        else if (c == '$')
        {
            // A dollar-quoted string, $tag$ ... $tag$.
            const size_t close = t.find('$', i + 1);
            if (close == std::string_view::npos)
                break;
            const std::string_view tag = t.substr(i, close - i + 1);
            const size_t end = t.find(tag, close + 1);
            if (end == std::string_view::npos)
                break;
            out.push_back({token::kind::string, std::string(t.substr(close + 1, end - close - 1))});
            i = end + tag.size();
        }
        else if (c == '"')
        {
            std::string v;
            ++i;
            while (i < t.size())
            {
                if (t[i] == '"' && i + 1 < t.size() && t[i + 1] == '"')
                    v += '"', i += 2;
                else if (t[i] == '"')
                {
                    ++i;
                    break;
                }
                else
                    v += t[i++];
            }
            out.push_back({token::kind::quoted_word, std::move(v)});
        }
        else if (std::isdigit(static_cast<unsigned char>(c)) ||
                 (c == '-' && i + 1 < t.size() && std::isdigit(static_cast<unsigned char>(t[i + 1])) &&
                  (out.empty() || out.back().k == token::kind::punct)))
        {
            size_t j = i + 1;
            while (j < t.size() && (std::isalnum(static_cast<unsigned char>(t[j])) || t[j] == '.'))
                ++j;
            out.push_back({token::kind::number, std::string(t.substr(i, j - i))});
            i = j;
        }
        else if (word_char(c))
        {
            size_t j = i;
            while (j < t.size() && word_char(t[j]))
                ++j;
            out.push_back({token::kind::word, std::string(t.substr(i, j - i))});
            i = j;
        }
        else
            out.push_back({token::kind::punct, std::string(1, c)}), ++i;
    }
    return out;
}

bool names(const token& t, std::string_view key)
{
    return (t.k == token::kind::word && iequal(t.text, key)) || (t.k == token::kind::quoted_word && t.text == key);
}

bool value_token(const token& t)
{
    return t.k == token::kind::number || t.k == token::kind::string || t.k == token::kind::param;
}

shard_key from_value(const token& t, shard_key::from literal_how)
{
    shard_key k;
    if (t.k == token::kind::param)
    {
        k.how = shard_key::from::param;
        if (std::from_chars(t.text.data(), t.text.data() + t.text.size(), k.param).ec != std::errc{})
            k.param = 0;
    }
    else
    {
        k.how = literal_how;
        k.value = t.text;
    }
    return k;
}

// `shard_key=<v>` in a hint's text, the value up to the next blank, comma or semicolon.
std::optional<std::string> hint_value(std::string_view h)
{
    const size_t at = h.find("shard_key");
    if (at == std::string_view::npos)
        return std::nullopt;
    size_t i = at + 9;
    while (i < h.size() && h[i] == ' ')
        ++i;
    if (i >= h.size() || h[i] != '=')
        return std::nullopt;
    ++i;
    while (i < h.size() && h[i] == ' ')
        ++i;
    size_t j = i;
    while (j < h.size() && h[j] != ' ' && h[j] != ',' && h[j] != ';')
        ++j;
    std::string v(h.substr(i, j - i));
    if (v.size() >= 2 && (v.front() == '\'' || v.front() == '"') && v.back() == v.front())
        v = v.substr(1, v.size() - 2);
    if (v.empty())
        return std::nullopt;
    return v;
}

}   // namespace

shard_key find_shard_key(std::string_view text, const statement_info& info, std::string_view key_column)
{
    if (auto v = hint_value(info.hint))
        return {shard_key::from::hint, std::move(*v), 0};
    for (size_t i = 0; i < info.set_count; ++i)
        if (!info.sets[i].reset && iequal(info.sets[i].name, "socketley.shard_key"))
        {
            std::string v(info.sets[i].value);
            if (v.size() >= 2 && v.front() == '\'' && v.back() == '\'')
                v = v.substr(1, v.size() - 2);
            return {shard_key::from::set, std::move(v), 0};
        }
    if (key_column.empty())
        return {};
    const auto t = tokens(text);
    // An INSERT's column list: the key's place in it, then the value at that place of the first VALUES row.
    if (!t.empty() && t[0].k == token::kind::word && iequal(t[0].text, "insert"))
    {
        size_t i = 0;
        while (i < t.size() && !(t[i].k == token::kind::punct && t[i].text == "("))
            ++i;
        int place = -1, at = 0;
        for (++i; i < t.size() && !(t[i].k == token::kind::punct && t[i].text == ")"); ++i)
        {
            if (t[i].k == token::kind::punct && t[i].text == ",")
                ++at;
            else if (names(t[i], key_column) && place < 0)
                place = at;
        }
        while (place >= 0 && i < t.size() && !(t[i].k == token::kind::word && iequal(t[i].text, "values")))
            ++i;
        if (place >= 0 && i + 1 < t.size() && t[i + 1].text == "(")
        {
            int col = 0, depth = 0;
            for (size_t j = i + 2; j < t.size(); ++j)
            {
                if (t[j].k == token::kind::punct && t[j].text == "(")
                    ++depth;
                else if (t[j].k == token::kind::punct && t[j].text == ")")
                {
                    if (depth-- == 0)
                        break;
                }
                else if (depth == 0 && t[j].k == token::kind::punct && t[j].text == ",")
                    ++col;
                else if (depth == 0 && col == place)
                {
                    // Only a value alone in its place is a key; an expression is not one.
                    const bool alone = j + 1 < t.size() && (t[j + 1].text == "," || t[j + 1].text == ")");
                    if (value_token(t[j]) && alone)
                        return from_value(t[j], shard_key::from::insert);
                    return {};
                }
            }
        }
    }
    // `key = value` or `value = key`, the key bare or qualified (t.key).
    for (size_t i = 0; i + 2 < t.size(); ++i)
    {
        if (names(t[i], key_column) && t[i + 1].k == token::kind::punct && t[i + 1].text == "=" && value_token(t[i + 2]))
        {
            // Not a comparison inside a longer expression on the right (key = 4 + x).
            const bool ends = i + 3 >= t.size() || t[i + 3].k == token::kind::word || t[i + 3].text == ")" ||
                              t[i + 3].text == ";" || t[i + 3].text == ",";
            if (ends)
                return from_value(t[i + 2], shard_key::from::literal);
        }
        if (value_token(t[i]) && t[i + 1].k == token::kind::punct && t[i + 1].text == "=" && names(t[i + 2], key_column))
            return from_value(t[i], shard_key::from::literal);
    }
    return {};
}

std::optional<uint32_t> shard_of(std::string_view value, uint32_t type_oid, uint32_t shards)
{
    if (shards == 0)
        return std::nullopt;
    uint64_t h = 0;
    switch (type_oid)
    {
    case pg::oid::int2:
    case pg::oid::int4:
    case pg::oid::int8:
    {
        int64_t v = 0;
        const auto r = std::from_chars(value.data(), value.data() + value.size(), v);
        if (r.ec != std::errc{} || r.ptr != value.data() + value.size())
            return std::nullopt;
        if (type_oid == pg::oid::int2 && (v < INT16_MIN || v > INT16_MAX))
            return std::nullopt;
        if (type_oid == pg::oid::int4 && (v < INT32_MIN || v > INT32_MAX))
            return std::nullopt;
        h = type_oid == pg::oid::int8 ? pg::hashint8extended(v, pg::hash_partition_seed)
                                      : pg::hashint4extended(static_cast<int32_t>(v), pg::hash_partition_seed);
        break;
    }
    case pg::oid::text:
    case pg::oid::varchar: h = pg::hashtextextended(value, pg::hash_partition_seed); break;
    case pg::oid::bpchar: h = pg::hashbpcharextended(value, pg::hash_partition_seed); break;
    default: return std::nullopt;
    }
    const uint64_t one[] = {h};
    return static_cast<uint32_t>(pg::partition_remainder(one, shards));
}

}   // namespace socketley::sql
