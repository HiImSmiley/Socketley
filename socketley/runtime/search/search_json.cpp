#include "search_json.h"
#include "../../shared/search/embedder.h"
#include "../../shared/search/stem.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <set>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/random_id.h"

namespace socketley::search
{

namespace
{

jvalue str(std::string s)
{
    jvalue v;
    v.k = jvalue::kind::string;
    v.s = std::move(s);
    return v;
}

jvalue num(std::string s)
{
    jvalue v;
    v.k = jvalue::kind::number;
    v.s = std::move(s);
    return v;
}

jvalue boolean(bool b)
{
    jvalue v;
    v.k = jvalue::kind::boolean;
    v.b = b;
    return v;
}

jvalue arr(std::vector<std::string> items)
{
    jvalue v;
    v.k = jvalue::kind::array;
    for (auto& s : items)
        v.items.push_back(str(std::move(s)));
    return v;
}

jvalue obj()
{
    jvalue v;
    v.k = jvalue::kind::object;
    return v;
}

jvalue* field_of(jvalue& o, std::string_view name)
{
    for (auto& [n, v] : o.members)
        if (n == name)
            return &v;
    return nullptr;
}

void set_member(jvalue& o, const std::string& name, jvalue v)
{
    if (jvalue* m = field_of(o, name))
        *m = std::move(v);
    else
        o.members.emplace_back(name, std::move(v));
}

const std::vector<std::string> default_rules = {"words", "typo", "proximity", "attributeRank", "sort",
                                                "wordPosition", "exactness"};

bool is_uint(const jvalue& v, uint64_t& out)
{
    if (v.k != jvalue::kind::number || v.s.find_first_of(".eE-") != std::string::npos)
        return false;
    return std::from_chars(v.s.data(), v.s.data() + v.s.size(), out).ec == std::errc{};
}

std::string type_error(std::string_view at, std::string_view want, const jvalue& v)
{
    return "Invalid value type" + (at.empty() ? std::string() : " at `" + std::string(at) + "`") + ": expected " +
           std::string(want) + ", but found " + found(v);
}

}   // namespace

std::string api_error::json() const
{
    std::string type = "invalid_request";
    if (code == "missing_authorization_header" || code == "missing_master_key" || code == "invalid_api_key")
        type = "auth";
    else if (code == "internal" || code == "index_creation_failed")
        type = "internal";
    else if (code == "io_error" || code == "no_space_left_on_device")
        type = "system";
    return "{\"message\":" + jstr(message) + ",\"code\":" + jstr(code) + ",\"type\":\"" + type +
           "\",\"link\":\"https://docs.meilisearch.com/errors#" + code + "\"}";
}

api_error api_fail(std::string code, std::string message)
{
    api_error e;
    e.code = std::move(code);
    e.message = std::move(message);
    const std::string& c = e.code;
    if (c == "missing_authorization_header" || c == "missing_master_key")
        e.status = 401;
    else if (c == "invalid_api_key")
        e.status = 403;
    else if (c == "api_key_not_found" || c == "batch_not_found" || c == "document_not_found" ||
             c == "index_not_found" || c == "task_not_found" || c == "webhook_not_found" || c == "chat_not_found")
        e.status = 404;
    else if (c == "api_key_already_exists" || c == "index_already_exists")
        e.status = 409;
    else if (c == "payload_too_large")
        e.status = 413;
    else if (c == "invalid_content_type" || c == "missing_content_type" || c == "unsupported_media_type")
        e.status = 415;
    else if (c == "internal" || c == "index_creation_failed")
        e.status = 500;
    else if (c == "unimplemented_non_streaming_chat_completions")
        e.status = 501;
    return e;
}

std::string jstr(std::string_view s)
{
    return json::quote(s);
}

std::string found(const jvalue& v)
{
    std::string text;
    write_json(text, v);
    switch (v.k)
    {
        case jvalue::kind::null: return "null";
        case jvalue::kind::boolean: return "a boolean: `" + text + "`";
        case jvalue::kind::number:
            if (v.s.find_first_of(".eE") != std::string::npos)
                return "a number: `" + text + "`";
            return (v.s[0] == '-' ? "a negative integer: `" : "a positive integer: `") + text + "`";
        case jvalue::kind::string: return "a string: `" + text + "`";
        case jvalue::kind::array: return "an array: `" + text + "`";
        case jvalue::kind::object: return "an object: `" + text + "`";
    }
    return text;
}

int64_t now_ns()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

int64_t mono_ns()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

std::string rfc3339(int64_t ns)
{
    const time_t s = static_cast<time_t>(ns / 1000000000);
    int64_t frac = ns % 1000000000;
    struct tm t{};
    gmtime_r(&s, &t);
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour,
                  t.tm_min, t.tm_sec);
    std::string out = buf;
    if (frac)
    {
        char f[16];
        std::snprintf(f, sizeof f, ".%09lld", static_cast<long long>(frac));
        std::string fs = f;
        while (fs.back() == '0')
            fs.pop_back();
        out += fs;
    }
    return out + "Z";
}

std::string iso_duration(int64_t ns)
{
    if (ns <= 0)
        return "PT0S";
    const int64_t s = ns / 1000000000, f = ns % 1000000000;
    std::string out = "PT" + std::to_string(s);
    if (f)
    {
        char b[16];
        if (f % 1000000 == 0)
            std::snprintf(b, sizeof b, ".%03lld", static_cast<long long>(f / 1000000));
        else if (f % 1000 == 0)
            std::snprintf(b, sizeof b, ".%06lld", static_cast<long long>(f / 1000));
        else
            std::snprintf(b, sizeof b, ".%09lld", static_cast<long long>(f));
        out += b;
    }
    return out + "S";
}

namespace
{

std::string uuid_from(unsigned char* b, int version)
{
    b[6] = static_cast<unsigned char>((b[6] & 0x0f) | (version << 4));
    b[8] = static_cast<unsigned char>((b[8] & 0x3f) | 0x80);
    static const char* hex = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out += '-';
        out += hex[b[i] >> 4];
        out += hex[b[i] & 15];
    }
    return out;
}

}   // namespace

std::string uuid_v4()
{
    unsigned char b[16];
    random_bytes(b, sizeof b);
    return uuid_from(b, 4);
}

std::string uuid_v7()
{
    unsigned char b[16];
    random_bytes(b, sizeof b);
    const uint64_t ms = static_cast<uint64_t>(now_ns() / 1000000);
    for (int i = 0; i < 6; ++i)
        b[i] = static_cast<unsigned char>(ms >> (8 * (5 - i)));
    return uuid_from(b, 7);
}

std::string url_decode(std::string_view s)
{
    std::string out;
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] == '+')
            out += ' ';
        else if (s[i] == '%' && i + 2 < s.size())
        {
            int v = 0;
            if (std::from_chars(s.data() + i + 1, s.data() + i + 3, v, 16).ptr == s.data() + i + 3)
            {
                out += static_cast<char>(v);
                i += 2;
            }
            else
                out += s[i];
        }
        else
            out += s[i];
    }
    return out;
}

jvalue query_object(std::string_view query)
{
    jvalue o = obj();
    size_t at = 0;
    while (at < query.size())
    {
        size_t amp = query.find('&', at);
        if (amp == std::string_view::npos)
            amp = query.size();
        const std::string_view pair = query.substr(at, amp - at);
        const size_t eq = pair.find('=');
        const std::string name = url_decode(pair.substr(0, eq));
        if (!name.empty())
            set_member(o, name, str(eq == std::string_view::npos ? std::string() : url_decode(pair.substr(eq + 1))));
        at = amp + 1;
    }
    return o;
}

// ---- settings ----

const std::vector<std::pair<std::string, std::string>>& setting_names()
{
    static const std::vector<std::pair<std::string, std::string>> names = {
        {"displayedAttributes", "displayed-attributes"},   {"searchableAttributes", "searchable-attributes"},
        {"filterableAttributes", "filterable-attributes"}, {"sortableAttributes", "sortable-attributes"},
        {"rankingRules", "ranking-rules"},                 {"stopWords", "stop-words"},
        {"nonSeparatorTokens", "non-separator-tokens"},    {"separatorTokens", "separator-tokens"},
        {"dictionary", "dictionary"},                      {"synonyms", "synonyms"},
        {"distinctAttribute", "distinct-attribute"},       {"proximityPrecision", "proximity-precision"},
        {"typoTolerance", "typo-tolerance"},               {"faceting", "faceting"},
        {"pagination", "pagination"},                      {"embedders", "embedders"},
        {"searchCutoffMs", "search-cutoff-ms"},            {"localizedAttributes", "localized-attributes"},
        {"facetSearch", "facet-search"},                   {"prefixSearch", "prefix-search"},
        {"chat", "chat"},
    };
    return names;
}

bool setting_takes_patch(std::string_view key)
{
    return key == "typoTolerance" || key == "faceting" || key == "pagination" || key == "embedders" || key == "chat";
}

jvalue default_settings()
{
    jvalue s = obj();
    s.members.emplace_back("displayedAttributes", arr({"*"}));
    s.members.emplace_back("searchableAttributes", arr({"*"}));
    s.members.emplace_back("filterableAttributes", arr({}));
    s.members.emplace_back("sortableAttributes", arr({}));
    s.members.emplace_back("rankingRules", arr(default_rules));
    s.members.emplace_back("stopWords", arr({}));
    s.members.emplace_back("nonSeparatorTokens", arr({}));
    s.members.emplace_back("separatorTokens", arr({}));
    s.members.emplace_back("dictionary", arr({}));
    s.members.emplace_back("synonyms", obj());
    s.members.emplace_back("distinctAttribute", jvalue{});
    s.members.emplace_back("proximityPrecision", str("byWord"));
    jvalue typo = obj();
    typo.members.emplace_back("enabled", boolean(true));
    jvalue sizes = obj();
    sizes.members.emplace_back("oneTypo", num("5"));
    sizes.members.emplace_back("twoTypos", num("9"));
    typo.members.emplace_back("minWordSizeForTypos", sizes);
    typo.members.emplace_back("disableOnWords", arr({}));
    typo.members.emplace_back("disableOnAttributes", arr({}));
    typo.members.emplace_back("disableOnNumbers", boolean(false));
    s.members.emplace_back("typoTolerance", typo);
    jvalue faceting = obj();
    faceting.members.emplace_back("maxValuesPerFacet", num("100"));
    jvalue by = obj();
    by.members.emplace_back("*", str("alpha"));
    faceting.members.emplace_back("sortFacetValuesBy", by);
    s.members.emplace_back("faceting", faceting);
    jvalue pagination = obj();
    pagination.members.emplace_back("maxTotalHits", num("1000"));
    s.members.emplace_back("pagination", pagination);
    s.members.emplace_back("embedders", obj());
    s.members.emplace_back("searchCutoffMs", jvalue{});
    s.members.emplace_back("localizedAttributes", jvalue{});
    s.members.emplace_back("facetSearch", boolean(true));
    s.members.emplace_back("prefixSearch", str("indexingTime"));
    // What a chat workspace's search of the index is told of it (the chatCompletions feature); kept, never run here.
    jvalue chat = obj();
    chat.members.emplace_back("description", str(""));
    chat.members.emplace_back("documentTemplate", str("{% for field in fields %}{% if field.is_searchable and field.value != "
                                                     "nil %}{{ field.name }}: {{ field.value }}\n{% endif %}{% endfor %}"));
    chat.members.emplace_back("documentTemplateMaxBytes", num("400"));
    chat.members.emplace_back("searchParameters", obj());
    s.members.emplace_back("chat", chat);
    return s;
}

namespace
{

std::string code_of(std::string_view key)
{
    if (key == "chat")
        return "invalid_settings_index_chat";
    std::string out = "invalid_settings_";
    for (const char c : key)
        if (c >= 'A' && c <= 'Z')
        {
            out += '_';
            out += static_cast<char>(c + 32);
        }
        else
            out += c;
    return out;
}

// A list of strings; `at` is where it stands for the message.
bool strings(const jvalue& v, std::string_view at, const std::string& code, std::vector<std::string>& out,
             api_error& err)
{
    if (v.k != jvalue::kind::array)
    {
        err = api_fail(code, type_error(at, "an array", v));
        return false;
    }
    out.clear();
    for (size_t i = 0; i < v.items.size(); ++i)
    {
        if (v.items[i].k != jvalue::kind::string)
        {
            err = api_fail(code, type_error(std::string(at) + "[" + std::to_string(i) + "]", "a string", v.items[i]));
            return false;
        }
        out.push_back(v.items[i].s);
    }
    return true;
}

jvalue sorted_set(std::vector<std::string> v)
{
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    return arr(std::move(v));
}

bool valid_rule(const std::string& r)
{
    static const std::set<std::string> plain = {"words", "typo", "proximity", "attribute", "attributeRank",
                                                "wordPosition", "sort", "exactness", "x-socketley-exactField"};
    if (plain.count(r))
        return true;
    const size_t colon = r.rfind(':');
    return colon != std::string::npos && colon > 0 &&
           (r.compare(colon + 1, std::string::npos, "asc") == 0 || r.compare(colon + 1, std::string::npos, "desc") == 0);
}

// One setting's value checked and brought to the form GET shows; null is the default.
bool setting_value(const std::string& key, const jvalue& v, std::string_view at, jvalue& out, api_error& err)
{
    const std::string code = code_of(key);
    if (v.k == jvalue::kind::null)
    {
        const jvalue d = default_settings();
        for (const auto& [n, dv] : d.members)
            if (n == key)
                out = dv;
        return true;
    }
    std::vector<std::string> list;
    if (key == "displayedAttributes" || key == "searchableAttributes")
    {
        if (!strings(v, at, code, list, err))
            return false;
        if (std::find(list.begin(), list.end(), "*") != list.end())
            list = {"*"};
        out = arr(list);
        return true;
    }
    if (key == "sortableAttributes" || key == "stopWords" || key == "nonSeparatorTokens" || key == "separatorTokens" ||
        key == "dictionary")
    {
        if (!strings(v, at, code, list, err))
            return false;
        out = sorted_set(list);
        return true;
    }
    if (key == "rankingRules")
    {
        if (!strings(v, at, code, list, err))
            return false;
        bool attribute = false, split = false;
        for (size_t i = 0; i < list.size(); ++i)
        {
            if (list[i].rfind("_geoPoint(", 0) == 0)
            {
                err = api_fail(code, "Invalid value at `" + std::string(at) + "[" + std::to_string(i) + "]`: `_geoPoint` is a "
                                     "reserved keyword and thus can't be used as a ranking rule. `_geoPoint` can only be "
                                     "used for sorting at search time");
                return false;
            }
            if (!valid_rule(list[i]))
            {
                err = api_fail(code, "Invalid value at `" + std::string(at) + "[" + std::to_string(i) + "]`: `" + list[i] +
                                         "` ranking rule is invalid. Valid ranking rules are words, typo, sort, "
                                         "proximity, attribute, exactness and custom ranking rules.");
                return false;
            }
            attribute = attribute || list[i] == "attribute";
            split = split || list[i] == "attributeRank" || list[i] == "wordPosition";
        }
        if (attribute && split)
        {
            err = api_fail(code, "Mixed usage of the attribute, attributeRank, and wordPosition ranking rules. You must "
                                 "either use the attribute ranking rule alone or the attributeRank and wordPosition "
                                 "ranking rules.");
            return false;
        }
        out = arr(list);
        return true;
    }
    if (key == "filterableAttributes")
    {
        if (v.k != jvalue::kind::array)
        {
            err = api_fail(code, type_error(at, "an array", v));
            return false;
        }
        out = v;
        for (size_t i = 0; i < out.items.size(); ++i)
        {
            jvalue& e = out.items[i];
            if (e.k == jvalue::kind::string)
                continue;
            if (e.k != jvalue::kind::object)
            {
                err = api_fail(code, type_error(std::string(at) + "[" + std::to_string(i) + "]", "a string", e));
                return false;
            }
            if (!field_of(e, "attributePatterns"))
            {
                err = api_fail(code, "Missing field `attributePatterns` inside `[" + std::to_string(i) + "]`");
                return false;
            }
            for (const auto& [n, m] : e.members)
                if (n != "attributePatterns" && n != "features")
                {
                    err = api_fail(code, "Unknown field `" + n + "` inside `[" + std::to_string(i) +
                                             "]`: expected one of `attributePatterns`, `features`");
                    return false;
                }
            // The features filled in as Meilisearch shows them.
            jvalue f = obj();
            bool facet = false, eq = true, cmp = false;
            if (jvalue* given = field_of(e, "features"); given && given->k == jvalue::kind::object)
            {
                if (jvalue* fs = field_of(*given, "facetSearch"); fs && fs->k == jvalue::kind::boolean)
                    facet = fs->b;
                if (jvalue* fl = field_of(*given, "filter"); fl && fl->k == jvalue::kind::object)
                {
                    if (jvalue* q = field_of(*fl, "equality"); q && q->k == jvalue::kind::boolean)
                        eq = q->b;
                    if (jvalue* c = field_of(*fl, "comparison"); c && c->k == jvalue::kind::boolean)
                        cmp = c->b;
                }
            }
            f.members.emplace_back("facetSearch", boolean(facet));
            jvalue fl = obj();
            fl.members.emplace_back("equality", boolean(eq));
            fl.members.emplace_back("comparison", boolean(cmp));
            f.members.emplace_back("filter", fl);
            set_member(e, "features", f);
            jvalue patterns = *field_of(e, "attributePatterns");
            e.members.clear();
            e.members.emplace_back("attributePatterns", patterns);
            e.members.emplace_back("features", f);
        }
        return true;
    }
    if (key == "synonyms")
    {
        if (v.k != jvalue::kind::object)
        {
            err = api_fail(code, type_error(at, "an object", v));
            return false;
        }
        std::map<std::string, std::vector<std::string>> m;
        for (const auto& [name, values] : v.members)
        {
            if (!strings(values, std::string(at) + "." + name, code, list, err))
                return false;
            // A synonym's words in the order given, each once, as Meilisearch keeps them.
            std::vector<std::string> once;
            for (auto& w : list)
                if (std::find(once.begin(), once.end(), w) == once.end())
                    once.push_back(std::move(w));
            m[name] = std::move(once);
        }
        out = obj();
        for (auto& [name, values] : m)
            out.members.emplace_back(name, arr(values));
        return true;
    }
    if (key == "distinctAttribute")
    {
        if (v.k != jvalue::kind::string)
        {
            err = api_fail(code, type_error(at, "a string", v));
            return false;
        }
        out = v;
        return true;
    }
    if (key == "proximityPrecision" || key == "prefixSearch")
    {
        const bool prox = key == "proximityPrecision";
        if (v.k != jvalue::kind::string ||
            (prox ? (v.s != "byWord" && v.s != "byAttribute") : (v.s != "indexingTime" && v.s != "disabled")))
        {
            err = api_fail(code, v.k == jvalue::kind::string
                                     ? "Unknown value `" + v.s + "`" + (at.empty() ? "" : " at `" + std::string(at) + "`") +
                                           (prox ? ": expected one of `byWord`, `byAttribute`"
                                                 : ": expected one of `indexingTime`, `disabled`")
                                     : type_error(at, "a string", v));
            return false;
        }
        out = v;
        return true;
    }
    if (key == "facetSearch")
    {
        if (v.k != jvalue::kind::boolean)
        {
            err = api_fail(code, type_error(at, "a boolean", v));
            return false;
        }
        out = v;
        return true;
    }
    if (key == "searchCutoffMs")
    {
        uint64_t n = 0;
        if (!is_uint(v, n))
        {
            err = api_fail(code, type_error(at, "a positive integer", v));
            return false;
        }
        out = v;
        return true;
    }
    if (key == "localizedAttributes")
    {
        if (v.k != jvalue::kind::array)
        {
            err = api_fail(code, type_error(at, "an array", v));
            return false;
        }
        // The locales Meilisearch's tokenizer names (whatlang's ISO 639-3 codes), and ISO 639-1's two letters.
        static constexpr std::string_view locales[] = {
            "epo", "eng", "rus", "cmn", "spa", "por", "ita", "ben", "fra", "deu", "ukr", "kat", "ara", "hin", "jpn",
            "heb", "yid", "pol", "amh", "jav", "kor", "nob", "dan", "swe", "fin", "tur", "nld", "hun", "ces", "ell",
            "bul", "bel", "mar", "kan", "ron", "slv", "hrv", "srp", "mkd", "lit", "lav", "est", "tam", "vie", "urd",
            "tha", "guj", "uzb", "pan", "aze", "ind", "tel", "pes", "mal", "ori", "mya", "nep", "sin", "khm", "tuk",
            "aka", "zul", "sna", "afr", "lat", "slk", "cat", "tgl", "hye", "zho"};
        for (size_t i = 0; i < v.items.size(); ++i)
        {
            if (v.items[i].k != jvalue::kind::object || !value_at(v.items[i], "attributePatterns"))
            {
                err = api_fail(code, "Missing field `attributePatterns` inside `[" + std::to_string(i) + "]`");
                return false;
            }
            const jvalue* ls = value_at(v.items[i], "locales");
            for (size_t k = 0; ls && ls->k == jvalue::kind::array && k < ls->items.size(); ++k)
            {
                const jvalue& l = ls->items[k];
                const bool two = l.k == jvalue::kind::string && l.s.size() == 2 &&
                                 l.s.find_first_not_of("abcdefghijklmnopqrstuvwxyz") == std::string::npos;
                if (!two && (l.k != jvalue::kind::string ||
                             std::find(std::begin(locales), std::end(locales), l.s) == std::end(locales)))
                {
                    err = api_fail(code, "Unknown value `" + l.s + "` at `[" + std::to_string(i) + "].locales[" +
                                             std::to_string(k) + "]`: expected one of the ISO 639-3 locales Meilisearch "
                                             "names, such as `eng`, `fra`, `jpn` or `cmn`");
                    return false;
                }
            }
        }
        out = v;
        return true;
    }
    if (key == "embedders")
    {
        if (v.k != jvalue::kind::object)
        {
            err = api_fail(code, type_error(at, "an object", v));
            return false;
        }
        // Each embedder: the vectors documents carry (`userProvided`) with their dimensions, or a service that computes
        // them (openAi, ollama, rest); huggingFace is refused with a hint, as socketley runs no model itself.
        for (const auto& [name, e] : v.members)
        {
            if (e.k == jvalue::kind::null)
                continue;
            embedder_config c;
            std::string why;
            if (!read_embedder(name, e, c, why))
            {
                err = api_fail("invalid_settings_embedders", why);
                return false;
            }
        }
        out = v;
        return true;
    }
    return true;
}

// An object setting merged field by field into what it was.
bool merge_object(const std::string& key, jvalue& cur, const jvalue& v, std::string_view at, api_error& err)
{
    const std::string code = code_of(key);
    if (v.k == jvalue::kind::null)
        return setting_value(key, v, at, cur, err);
    if (v.k != jvalue::kind::object)
    {
        err = api_fail(code, type_error(at, "an object", v));
        return false;
    }
    // Embedders are named by the index: each one checked as a whole, set, replaced by a patch's fields, or removed by
    // null.
    if (key == "embedders")
    {
        jvalue next = cur;
        for (const auto& [name, value] : v.members)
        {
            if (value.k == jvalue::kind::null)
            {
                std::erase_if(next.members, [&](const auto& m) { return m.first == name; });
                continue;
            }
            jvalue merged = value;
            if (const jvalue* had = value_at(next, name); had && had->k == jvalue::kind::object && value.k == jvalue::kind::object)
            {
                merged = *had;
                for (const auto& [f, x] : value.members)
                    set_member(merged, f, x);
            }
            jvalue one;
            one.k = jvalue::kind::object;
            one.members.emplace_back(name, merged);
            jvalue checked;
            if (!setting_value(key, one, at, checked, err))
                return false;
            set_member(next, name, merged);
        }
        cur = std::move(next);
        return true;
    }
    const jvalue defaults = [&] {
        jvalue d = default_settings();
        return *field_of(d, key);
    }();
    for (const auto& [name, value] : v.members)
    {
        const jvalue* dv = nullptr;
        for (const auto& [dn, dval] : defaults.members)
            if (dn == name)
                dv = &dval;
        if (!dv)
        {
            std::string list;
            for (const auto& [dn, dval] : defaults.members)
                list += (list.empty() ? "`" : ", `") + dn + "`";
            err = api_fail(code, "Unknown field `" + name + "`: expected one of " + list);
            return false;
        }
        jvalue* slot = field_of(cur, name);
        if (value.k == jvalue::kind::null)
        {
            *slot = *dv;
            continue;
        }
        if (dv->k == jvalue::kind::object)
        {
            if (value.k != jvalue::kind::object)
            {
                err = api_fail(code, type_error("." + name, "an object", value));
                return false;
            }
            for (const auto& [n2, v2] : value.members)
            {
                static constexpr std::string_view chat_params[] = {"hybrid", "limit", "sort", "distinct", "matchingStrategy",
                                                                   "attributesToSearchOn", "rankingScoreThreshold"};
                if (name == "searchParameters" &&
                    std::find(std::begin(chat_params), std::end(chat_params), n2) == std::end(chat_params))
                {
                    err = api_fail(code, "Unknown field `" + n2 + "` inside `.searchParameters`: expected one of `hybrid`, "
                                         "`limit`, `sort`, `distinct`, `matchingStrategy`, `attributesToSearchOn`, "
                                         "`rankingScoreThreshold`");
                    return false;
                }
                if (name == "sortFacetValuesBy" && v2.k == jvalue::kind::string && v2.s != "alpha" && v2.s != "count" &&
                    v2.s != "sampledCount")
                {
                    err = api_fail(code, "Unknown value `" + v2.s + "` at `.sortFacetValuesBy." + n2 +
                                             "`: expected one of `alpha`, `count`, `sampledCount`");
                    return false;
                }
                set_member(*slot, n2, v2.k == jvalue::kind::null && value_at(*dv, n2) ? *value_at(*dv, n2) : v2);
            }
            if (name == "minWordSizeForTypos")
            {
                uint64_t one = 0, two = 0;
                is_uint(*field_of(*slot, "oneTypo"), one);
                is_uint(*field_of(*slot, "twoTypos"), two);
                if (one > 255 || two > 255 || two < one)
                {
                    err = api_fail(code, "Invalid value at `.minWordSizeForTypos`: `minWordSizeForTypos` setting is "
                                         "invalid. `oneTypo` and `twoTypos` fields should be between `0` and `255`, and "
                                         "`twoTypos` should be greater or equals to `oneTypo` but found `oneTypo: " +
                                             std::to_string(one) + "` and twoTypos: " + std::to_string(two) + "`.");
                    return false;
                }
            }
            continue;
        }
        if (dv->k == jvalue::kind::number)
        {
            uint64_t n = 0;
            if (!is_uint(value, n))
            {
                err = api_fail(code, type_error("." + name, "a positive integer", value));
                return false;
            }
            if (name == "maxTotalHits" && n == 0)
            {
                err = api_fail(code, "Invalid value at `.maxTotalHits`: a non-zero integer value lower than "
                                     "`18446744073709551615` was expected, but found a zero");
                return false;
            }
        }
        else if (dv->k == jvalue::kind::boolean && value.k != jvalue::kind::boolean)
        {
            err = api_fail(code, type_error("." + name, "a boolean", value));
            return false;
        }
        else if (dv->k == jvalue::kind::string && value.k != jvalue::kind::string)
        {
            err = api_fail(code, type_error("." + name, "a string", value));
            return false;
        }
        else if (dv->k == jvalue::kind::array)
        {
            std::vector<std::string> list;
            if (!strings(value, "." + name, code, list, err))
                return false;
        }
        *slot = value;
    }
    return true;
}

}   // namespace

bool merge_settings(jvalue& settings, const jvalue& patch, std::string_view key, api_error& err)
{
    // Settings kept before a setting was known lack it: it stands at its default.
    if (settings.k == jvalue::kind::object)
        for (auto& [name, value] : default_settings().members)
            if (!field_of(settings, name))
                settings.members.emplace_back(name, std::move(value));
    if (!key.empty())
    {
        jvalue* cur = field_of(settings, key);
        if (setting_takes_patch(key))
            return merge_object(std::string(key), *cur, patch, "", err);
        jvalue out;
        if (!setting_value(std::string(key), patch, "", out, err))
            return false;
        *cur = std::move(out);
        return true;
    }
    if (patch.k != jvalue::kind::object)
    {
        err = api_fail("bad_request", type_error("", "an object", patch));
        return false;
    }
    for (const auto& [name, value] : patch.members)
    {
        bool known = name == tenant_filter_setting || name == "x-socketley-stemming" || name == "x-socketley-decompound" ||
                     name == "x-socketley-german-normalization" || name == "x-socketley-grams" ||
                     name == "x-socketley-segmentation" || name == "x-socketley-dates" || name == "x-socketley-live" || name == "x-socketley-mapping" || name == "x-socketley-typesense" ||
                     name == "x-socketley-storedAttributes";
        for (const auto& [n, path] : setting_names())
            known = known || n == name;
        if (!known)
        {
            std::string list;
            for (const auto& [n, path] : setting_names())
                list += (list.empty() ? "`" : ", `") + n + "`";
            err = api_fail("bad_request", "Unknown field `" + name + "`: expected one of " + list);
            return false;
        }
    }
    jvalue next = settings;
    for (const auto& [name, value] : patch.members)
    {
        // socketley's own: an Elasticsearch index's mapping or a Typesense collection's schema, kept as given.
        if (name == "x-socketley-mapping" || name == "x-socketley-typesense")
        {
            if (value.k == jvalue::kind::null)
                std::erase_if(next.members, [&](const auto& m) { return m.first == name; });
            else if (value.k == jvalue::kind::object)
                set_member(next, name, value);
            else
            {
                err = api_fail("bad_request", type_error("." + name, "an object", value));
                return false;
            }
            continue;
        }
        // socketley's own: the fields documents are stored with (every one where unset); the others are indexed alone.
        if (name == "x-socketley-storedAttributes")
        {
            bool strings = value.k == jvalue::kind::array;
            for (const jvalue& x : value.items)
                strings = strings && x.k == jvalue::kind::string;
            if (value.k == jvalue::kind::null)
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-storedAttributes"; });
            else if (strings)
                set_member(next, name, value);
            else
            {
                err = api_fail("invalid_settings_stored_attributes",
                               type_error(".x-socketley-storedAttributes", "an array of strings", value));
                return false;
            }
            continue;
        }
        // socketley's own: the live fields, a bitmap per value that a change flips a bit of without indexing the text
        // again (PATCH .../x-socketley-live, a source's live events); filterable and facetable as any filterable field.
        if (name == "x-socketley-live")
        {
            bool strings = value.k == jvalue::kind::array;
            for (const jvalue& x : value.items)
                strings = strings && x.k == jvalue::kind::string && !x.s.empty();
            if (value.k == jvalue::kind::null || (strings && value.items.empty()))
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-live"; });
            else if (strings)
                set_member(next, name, value);
            else
            {
                err = api_fail("bad_request", type_error(".x-socketley-live", "an array of field names", value));
                return false;
            }
            continue;
        }
        // socketley's own: the fields whose ISO 8601 dates are numbers too (an Elasticsearch mapping's date fields).
        if (name == "x-socketley-dates")
        {
            bool strings = value.k == jvalue::kind::array;
            for (const jvalue& x : value.items)
                strings = strings && x.k == jvalue::kind::string;
            if (value.k == jvalue::kind::null || (strings && value.items.empty()))
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-dates"; });
            else if (strings)
                set_member(next, name, value);
            else
            {
                err = api_fail("bad_request", type_error(".x-socketley-dates", "an array of strings", value));
                return false;
            }
            continue;
        }
        // socketley's own: the dictionary Han, kana, Hangul and Thai are cut by, a file's name in the runtime's
        // dictionaries directory (never a path, so a client cannot have any other file read), or null for pairs.
        if (name == "x-socketley-segmentation")
        {
            const bool plain = value.k == jvalue::kind::string && !value.s.empty() && value.s.size() <= 128 &&
                               value.s[0] != '.' && value.s.find_first_not_of(
                                   "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == std::string::npos;
            if (value.k == jvalue::kind::null)
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-segmentation"; });
            else if (plain)
                set_member(next, name, value);
            else
            {
                err = api_fail("bad_request", type_error(".x-socketley-segmentation",
                                                         "a dictionary's file name (letters, digits, `.`, `_`, `-`)", value));
                return false;
            }
            continue;
        }
        // socketley's own: compounds split into their parts (true, or the words that are the only parts), or not
        // (false, null).
        if (name == "x-socketley-decompound")
        {
            // A word list alone, or one with its bounds as Elasticsearch's dictionary_decompounder names them.
            const jvalue* list = value.k == jvalue::kind::object ? value_at(value, "words") : &value;
            bool words = list && list->k == jvalue::kind::array && !list->items.empty() &&
                         std::all_of(list->items.begin(), list->items.end(),
                                     [](const jvalue& w) { return w.k == jvalue::kind::string; });
            if (words && value.k == jvalue::kind::object)
                for (const auto& [k, v] : value.members)
                {
                    uint64_t n = 0;
                    words = words && (k == "words" || (k == "only_longest_match" && v.k == jvalue::kind::boolean) ||
                                      ((k == "min_subword_size" || k == "max_subword_size" || k == "min_word_size") &&
                                       is_uint(v, n) && n >= 1 && n <= 64));
                }
            if (value.k == jvalue::kind::null || (value.k == jvalue::kind::boolean && !value.b))
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-decompound"; });
            else if (value.k == jvalue::kind::boolean || words)
                set_member(next, name, value);
            else
            {
                err = api_fail("invalid_settings_decompound",
                               type_error(".x-socketley-decompound", "a boolean, an array of words or an object of words and their bounds", value));
                return false;
            }
            continue;
        }
        // socketley's own: German's written-out umlauts read as the umlauts (true), or not (false, null).
        if (name == "x-socketley-german-normalization")
        {
            if (value.k == jvalue::kind::null || (value.k == jvalue::kind::boolean && !value.b))
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-german-normalization"; });
            else if (value.k == jvalue::kind::boolean)
                set_member(next, name, value);
            else
            {
                err = api_fail("invalid_settings_german_normalization",
                               type_error(".x-socketley-german-normalization", "a boolean", value));
                return false;
            }
            continue;
        }
        // socketley's own: each word's grams indexed beside it, {"edge": [min, max], "all": [min, max]}, or null.
        if (name == "x-socketley-grams")
        {
            if (value.k == jvalue::kind::null)
            {
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-grams"; });
                continue;
            }
            bool good = value.k == jvalue::kind::object && !value.members.empty();
            if (good)
                for (const auto& [k, v] : value.members)
                {
                    uint64_t lo = 0, hi = 0;
                    good = good && (k == "edge" || k == "all") && v.k == jvalue::kind::array && v.items.size() == 2 &&
                           is_uint(v.items[0], lo) && is_uint(v.items[1], hi) && lo >= 1 && lo <= hi && hi <= 20;
                }
            if (!good)
            {
                err = api_fail("invalid_settings_grams",
                               "Invalid value at `.x-socketley-grams`: expected an object of `edge` and `all`, each "
                               "[min, max] with 1 <= min <= max <= 20, or null.");
                return false;
            }
            set_member(next, name, value);
            continue;
        }
        // socketley's own: a stemming language (ISO 639) or null for none, shown only once set; `light:`, `minimal:`
        // or `possessive:` before the language names that kind of stemmer.
        if (name == "x-socketley-stemming")
        {
            if (value.k == jvalue::kind::null)
                std::erase_if(next.members, [](const auto& m) { return m.first == "x-socketley-stemming"; });
            else if (value.k == jvalue::kind::string && stem_role_known(value.s))
                set_member(next, name, value);
            else
            {
                err = api_fail("invalid_settings_stemming",
                               "Invalid value at `.x-socketley-stemming`: expected a language Snowball stems, such as "
                               "`en` or `deu`, `light:de`, `minimal:en`, `possessive:en`, or null.");
                return false;
            }
            continue;
        }
        // socketley's own: a filter as a string, shown only once set, so a Meilisearch client never sees it.
        if (name == tenant_filter_setting)
        {
            if (value.k == jvalue::kind::null)
                std::erase_if(next.members, [](const auto& m) { return m.first == tenant_filter_setting; });
            else if (value.k == jvalue::kind::string)
                set_member(next, name, value);
            else
            {
                err = api_fail("invalid_settings_tenant_filter", type_error("." + name, "a string", value));
                return false;
            }
            continue;
        }
        jvalue* cur = field_of(next, name);
        if (setting_takes_patch(name))
        {
            if (!merge_object(name, *cur, value, "." + name, err))
                return false;
            continue;
        }
        jvalue out;
        if (!setting_value(name, value, "." + name, out, err))
        {
            // Errors of a whole settings object name the field they are at.
            if (err.message.rfind("Invalid value at `[", 0) == 0)
                err.message.insert(18, "." + name);
            return false;
        }
        *cur = std::move(out);
    }
    settings = std::move(next);
    return true;
}

index_settings typed_settings(const jvalue& s, std::string_view dictionaries)
{
    index_settings t;
    const auto list = [&](const char* name) {
        std::vector<std::string> out;
        if (const jvalue* v = value_at(s, name); v && v->k == jvalue::kind::array)
            for (const auto& i : v->items)
                if (i.k == jvalue::kind::string)
                    out.push_back(i.s);
        return out;
    };
    t.searchable = list("searchableAttributes");
    t.displayed = list("displayedAttributes");
    t.sortable = list("sortableAttributes");
    t.ranking_rules = list("rankingRules");
    t.stop_words = list("stopWords");
    t.separator_tokens = list("separatorTokens");
    t.non_separator_tokens = list("nonSeparatorTokens");
    t.dictionary = list("dictionary");
    if (const jvalue* f = value_at(s, "filterableAttributes"))
        for (const auto& e : f->items)
        {
            if (e.k == jvalue::kind::string)
                t.filterable.push_back({e.s, true, true, true});
            else if (const jvalue* ps = value_at(e, "attributePatterns"))
            {
                const jvalue* feat = value_at(e, "features");
                filterable_rule r;
                r.facet_search = feat && value_at(*feat, "facetSearch") && value_at(*feat, "facetSearch")->b;
                const jvalue* fl = feat ? value_at(*feat, "filter") : nullptr;
                r.equality = !fl || !value_at(*fl, "equality") || value_at(*fl, "equality")->b;
                r.comparison = fl && value_at(*fl, "comparison") && value_at(*fl, "comparison")->b;
                for (const auto& p : ps->items)
                {
                    r.pattern = p.s;
                    t.filterable.push_back(r);
                }
            }
        }
    if (const jvalue* syn = value_at(s, "synonyms"))
        for (const auto& [name, values] : syn->members)
        {
            const text_cutter cut(t.text());
            auto& slot = t.synonyms[cut.normalize(name)];
            for (const auto& v : values.items)
                slot.push_back(v.s);
        }
    if (const jvalue* d = value_at(s, "distinctAttribute"); d && d->k == jvalue::kind::string)
        t.distinct = d->s;
    if (const jvalue* p = value_at(s, "proximityPrecision"); p && p->k == jvalue::kind::string)
        t.proximity_by_attribute = p->s == "byAttribute";
    if (const jvalue* typo = value_at(s, "typoTolerance"))
    {
        if (const jvalue* e = value_at(*typo, "enabled"))
            t.typo_enabled = e->b;
        uint64_t n = 0;
        if (const jvalue* o = value_at(*typo, "minWordSizeForTypos.oneTypo"); o && is_uint(*o, n))
            t.one_typo = static_cast<uint32_t>(n);
        if (const jvalue* o = value_at(*typo, "minWordSizeForTypos.twoTypos"); o && is_uint(*o, n))
            t.two_typos = static_cast<uint32_t>(n);
        if (const jvalue* w = value_at(*typo, "disableOnWords"))
            for (const auto& i : w->items)
                t.typo_off_words.push_back(i.s);
        if (const jvalue* a = value_at(*typo, "disableOnAttributes"))
            for (const auto& i : a->items)
                t.typo_off_attributes.push_back(i.s);
        if (const jvalue* d = value_at(*typo, "disableOnNumbers"))
            t.typo_off_numbers = d->b;
    }
    if (const jvalue* f = value_at(s, "faceting"))
    {
        uint64_t n = 0;
        if (const jvalue* m = value_at(*f, "maxValuesPerFacet"); m && is_uint(*m, n))
            t.max_values_per_facet = static_cast<uint32_t>(std::min<uint64_t>(n, UINT32_MAX));
        if (const jvalue* by = value_at(*f, "sortFacetValuesBy"))
        {
            t.sort_facet_values_by.clear();
            for (const auto& [n2, v] : by->members)
                t.sort_facet_values_by[n2] = v.s;
        }
    }
    if (const jvalue* p = value_at(s, "pagination.maxTotalHits"))
    {
        uint64_t n = 0;
        if (is_uint(*p, n))
            t.max_total_hits = static_cast<uint32_t>(std::min<uint64_t>(n, UINT32_MAX));
    }
    if (const jvalue* fs = value_at(s, "facetSearch"); fs && fs->k == jvalue::kind::boolean)
        t.facet_search = fs->b;
    if (const jvalue* ps = value_at(s, "prefixSearch"); ps && ps->k == jvalue::kind::string)
        t.prefix_search = ps->s != "disabled";
    if (const jvalue* st = value_at(s, "x-socketley-stemming"); st && st->k == jvalue::kind::string)
        t.roles.stem = st->s;
    // An Elasticsearch mapping's dense_vector fields are embedders whose vectors stand in the field, and its first
    // geo_point is the documents' point.
    if (const jvalue* m = value_at(s, "x-socketley-mapping"); m && m->k == jvalue::kind::object)
    {
        // _source as Elasticsearch takes it: off stores no field, includes stores those, excludes leaves those out.
        if (const jvalue* src = value_at(*m, "_source"); src && src->k == jvalue::kind::object)
        {
            if (const jvalue* en = value_at(*src, "enabled"); en && en->k == jvalue::kind::boolean && !en->b)
                t.roles.stored.emplace();
            const auto names = [](const jvalue* l, std::vector<std::string>& into) {
                if (l && l->k == jvalue::kind::array)
                    for (const jvalue& x : l->items)
                        if (x.k == jvalue::kind::string)
                            into.push_back(x.s);
            };
            if (const jvalue* inc = value_at(*src, "includes"); inc && inc->k == jvalue::kind::array && !inc->items.empty())
            {
                t.roles.stored.emplace();
                names(inc, *t.roles.stored);
            }
            names(value_at(*src, "excludes"), t.roles.unstored);
        }
        std::vector<std::pair<std::string, const jvalue*>> stack;
        if (const jvalue* props = value_at(*m, "properties"); props && props->k == jvalue::kind::object)
            for (const auto& [name, spec] : props->members)
                stack.push_back({name, &spec});
        while (!stack.empty())
        {
            auto [path, spec] = stack.back();
            stack.pop_back();
            const jvalue* type = spec->k == jvalue::kind::object ? value_at(*spec, "type") : nullptr;
            const std::string kind = type && type->k == jvalue::kind::string ? type->s : std::string();
            if (kind == "dense_vector")
            {
                embedder_role r;
                r.name = r.field = path;
                uint64_t n = 0;
                if (const jvalue* d = value_at(*spec, "dims"); d && is_uint(*d, n))
                    r.dims = static_cast<uint32_t>(n);
                // index_options.type as Elasticsearch names it: int8 (its default) and int4 walk over int8 codes,
                // bbq over sign bits, plain hnsw over the f32.
                const jvalue* io = value_at(*spec, "index_options");
                const jvalue* it = io && io->k == jvalue::kind::object ? value_at(*io, "type") : nullptr;
                if (it && it->k == jvalue::kind::string)
                    r.quant = it->s == "hnsw" || it->s == "flat" ? vec_quant::none
                              : it->s.rfind("bbq", 0) == 0     ? vec_quant::binary
                                                               : vec_quant::int8;
                t.roles.embedders.push_back(std::move(r));
            }
            else if (kind == "geo_point" && t.roles.geo_field.empty())
                t.roles.geo_field = path;
            if (const jvalue* sub = spec->k == jvalue::kind::object ? value_at(*spec, "properties") : nullptr;
                sub && sub->k == jvalue::kind::object)
                for (const auto& [name, x] : sub->members)
                    stack.push_back({path + "." + name, &x});
        }
    }
    if (const jvalue* sa = value_at(s, "x-socketley-storedAttributes"); sa && sa->k == jvalue::kind::array)
    {
        t.roles.stored.emplace();
        for (const jvalue& x : sa->items)
            t.roles.stored->push_back(x.s);
    }
    if (const jvalue* ds = value_at(s, "x-socketley-dates"); ds && ds->k == jvalue::kind::array)
        for (const jvalue& x : ds->items)
            t.roles.dates.push_back(x.s);
    if (const jvalue* lv = value_at(s, "x-socketley-live"); lv && lv->k == jvalue::kind::array)
        for (const jvalue& x : lv->items)
            t.roles.live.push_back(x.s);
    if (const jvalue* dc = value_at(s, "x-socketley-decompound"); dc && dc->k == jvalue::kind::boolean)
        t.roles.decompound = dc->b;
    else if (dc && (dc->k == jvalue::kind::array || dc->k == jvalue::kind::object))
    {
        t.roles.decompound = true;
        const jvalue* list = dc->k == jvalue::kind::object ? value_at(*dc, "words") : dc;
        if (list && list->k == jvalue::kind::array)
            for (const jvalue& w : list->items)
                t.roles.decompound_words.push_back(w.s);
        uint64_t n = 0;
        if (const jvalue* x = value_at(*dc, "min_subword_size"); x && is_uint(*x, n))
            t.roles.decompound_min_sub = static_cast<uint32_t>(n);
        if (const jvalue* x = value_at(*dc, "max_subword_size"); x && is_uint(*x, n))
            t.roles.decompound_max_sub = static_cast<uint32_t>(n);
        if (const jvalue* x = value_at(*dc, "min_word_size"); x && is_uint(*x, n))
            t.roles.decompound_min_word = static_cast<uint32_t>(n);
        if (const jvalue* x = value_at(*dc, "only_longest_match"); x && x->k == jvalue::kind::boolean)
            t.roles.decompound_longest = x->b;
    }
    if (const jvalue* gn = value_at(s, "x-socketley-german-normalization"); gn && gn->k == jvalue::kind::boolean)
        t.german_normalization = gn->b;
    if (const jvalue* gr = value_at(s, "x-socketley-grams"); gr && gr->k == jvalue::kind::object)
        for (const auto& [k, v] : gr->members)
        {
            uint64_t lo = 0, hi = 0;
            if (v.items.size() != 2 || !is_uint(v.items[0], lo) || !is_uint(v.items[1], hi))
                continue;
            (k == "edge" ? t.roles.edge_min : t.roles.gram_min) = static_cast<uint32_t>(lo);
            (k == "edge" ? t.roles.edge_max : t.roles.gram_max) = static_cast<uint32_t>(hi);
        }
    if (const jvalue* em = value_at(s, "embedders"); em && em->k == jvalue::kind::object)
        for (const auto& [name, e] : em->members)
        {
            embedder_config c;
            std::string why;
            if (!read_embedder(name, e, c, why))
                continue;
            embedder_role r;
            r.name = name;
            r.dims = c.dimensions;
            r.quant = c.quant;
            r.half = c.half;
            if (c.computes())
            {
                r.fingerprint = c.fingerprint();
                r.tmpl = c.tmpl;
                r.max_bytes = c.template_max_bytes;
                r.searchable = t.searchable;
            }
            t.roles.embedders.push_back(std::move(r));
        }
    if (const jvalue* la = value_at(s, "localizedAttributes"); la && la->k == jvalue::kind::array)
        for (const auto& rule : la->items)
        {
            std::pair<std::vector<std::string>, std::vector<std::string>> r;
            if (const jvalue* p = value_at(rule, "attributePatterns"))
                for (const auto& x : p->items)
                    r.first.push_back(x.s);
            if (const jvalue* l = value_at(rule, "locales"))
                for (const auto& x : l->items)
                    r.second.push_back(x.s);
            t.localized.push_back(std::move(r));
        }
    if (const jvalue* c = value_at(s, "searchCutoffMs"))
    {
        uint64_t n = 0;
        if (is_uint(*c, n))
            t.search_cutoff_ms = static_cast<uint32_t>(n);
    }
    // Last, so the synonyms above are folded without reading the dictionary.
    if (const jvalue* sg = value_at(s, "x-socketley-segmentation"); sg && sg->k == jvalue::kind::string && !dictionaries.empty())
        t.segmentation = std::string(dictionaries) + "/" + sg->s;
    return t;
}

// ---- searches ----

bool read_filter(const jvalue& f, std::vector<filter_node>& out, api_error& err, const std::string& code)
{
    const auto one = [&](const std::string& text, filter_node& n) {
        if (text.find_first_not_of(" \t\r\n") == std::string::npos)
        {
            n.k = filter_node::kind::all_of;
            return true;
        }
        filter_error fe;
        if (!parse_filter(text, n, fe))
        {
            err = api_fail(code, fe.message);
            return false;
        }
        return true;
    };
    if (f.k == jvalue::kind::null)
        return true;
    if (f.k == jvalue::kind::string)
    {
        filter_node n;
        if (!one(f.s, n))
            return false;
        out.push_back(std::move(n));
        return true;
    }
    if (f.k != jvalue::kind::array)
    {
        std::string t;
        write_json(t, f);
        err = api_fail(code, "Invalid syntax for the filter parameter: `expected String, Array, found: " + t + "`.");
        return false;
    }
    for (const jvalue& e : f.items)
    {
        if (e.k == jvalue::kind::string)
        {
            filter_node n;
            if (!one(e.s, n))
                return false;
            out.push_back(std::move(n));
        }
        else if (e.k == jvalue::kind::array)
        {
            filter_node any;
            any.k = filter_node::kind::any_of;
            for (const jvalue& x : e.items)
            {
                if (x.k != jvalue::kind::string)
                {
                    std::string t;
                    write_json(t, x);
                    err = api_fail(code, "Invalid syntax for the filter parameter: `expected String, found: " + t + "`.");
                    return false;
                }
                filter_node n;
                if (!one(x.s, n))
                    return false;
                any.kids.push_back(std::move(n));
            }
            out.push_back(std::move(any));
        }
        else
        {
            std::string t;
            write_json(t, e);
            err = api_fail(code, "Invalid syntax for the filter parameter: `expected String, [String], found: " + t + "`.");
            return false;
        }
    }
    return true;
}

// The documents of a payload, as Meilisearch reads its three formats; false with `err`.
bool read_documents(std::string_view kind, char delim, std::string_view body, std::vector<jvalue>& out, api_error& err)
{
    if (body.empty() || body.find_first_not_of(" \t\r\n") == std::string_view::npos)
    {
        err = api_fail("missing_payload", "A " + std::string(kind) + " payload is missing.");
        return false;
    }
    // Each document as deep as json::document_depth, in a list or alone, as each reader of it after reads it.
    const json::json_policy policy{json::document_depth, false, false, true};
    if (kind == "json")
    {
        jvalue v;
        if (!json::json_reader(body, json::json_policy{json::document_depth + 1, false, false, true}).document(v) ||
            (v.k == jvalue::kind::object && json::nesting_depth(v) > json::document_depth))
        {
            err = api_fail("malformed_payload", "The `json` payload provided is malformed. `Couldn't serialize document "
                                                "value: the payload is not valid JSON`.");
            return false;
        }
        if (v.k == jvalue::kind::object)
            out.push_back(std::move(v));
        else if (v.k == jvalue::kind::array)
        {
            for (auto& e : v.items)
            {
                if (e.k != jvalue::kind::object)
                {
                    err = api_fail("malformed_payload", "The `json` payload provided is malformed. `Couldn't serialize "
                                                        "document value: data are neither an object nor a list of objects`.");
                    return false;
                }
                out.push_back(std::move(e));
            }
        }
        else
        {
            err = api_fail("malformed_payload", "The `json` payload provided is malformed. `Couldn't serialize document "
                                                "value: data are neither an object nor a list of objects`.");
            return false;
        }
        return true;
    }
    if (kind == "ndjson")
    {
        // A stream of objects, as Meilisearch reads it, apart by lines or by nothing at all (meilisearch-rust's
        // `{...}{...}`): each object's end found by its braces, strings and their escapes stepped over.
        size_t at = 0;
        while (at < body.size())
        {
            at = body.find_first_not_of(" \t\r\n", at);
            if (at == std::string_view::npos)
                break;
            size_t end = at;
            if (body[at] == '{')
            {
                int depth = 0;
                bool in_string = false;
                for (; end < body.size(); ++end)
                {
                    const char c = body[end];
                    if (in_string)
                    {
                        if (c == '\\')
                            ++end;
                        else if (c == '"')
                            in_string = false;
                    }
                    else if (c == '"')
                        in_string = true;
                    else if (c == '{')
                        ++depth;
                    else if (c == '}' && --depth == 0)
                    {
                        ++end;
                        break;
                    }
                }
            }
            else
                end = std::min(body.find('\n', at), body.size());
            const std::string_view line = body.substr(at, std::min(end, body.size()) - at);
            at = end;
            jvalue v;
            if (!json::json_reader(line, policy).document(v) || v.k != jvalue::kind::object)
            {
                err = api_fail("malformed_payload", "The `ndjson` payload provided is malformed. `Couldn't serialize "
                                                    "document value: a line is not a JSON object`.");
                return false;
            }
            out.push_back(std::move(v));
        }
        return true;
    }
    // CSV: a header of `name[:string|number|boolean]`, RFC 4180 quoting.
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> row;
    std::string cell;
    bool quoted_cell = false, in_quotes = false;
    for (size_t i = 0; i <= body.size(); ++i)
    {
        const char c = i < body.size() ? body[i] : '\n';
        if (in_quotes)
        {
            if (c == '"' && i + 1 < body.size() && body[i + 1] == '"')
            {
                cell += '"';
                ++i;
            }
            else if (c == '"')
                in_quotes = false;
            else
                cell += c;
            continue;
        }
        if (c == '"' && cell.empty())
        {
            in_quotes = quoted_cell = true;
            continue;
        }
        if (c == delim)
        {
            row.push_back(cell);
            cell.clear();
            continue;
        }
        if (c == '\r')
            continue;
        if (c == '\n')
        {
            if (!row.empty() || !cell.empty() || quoted_cell)
            {
                row.push_back(cell);
                rows.push_back(row);
            }
            row.clear();
            cell.clear();
            quoted_cell = false;
            continue;
        }
        cell += c;
    }
    if (rows.empty())
    {
        err = api_fail("missing_payload", "A csv payload is missing.");
        return false;
    }
    std::vector<std::pair<std::string, std::string>> head;
    for (const auto& h : rows[0])
    {
        const size_t colon = h.rfind(':');
        std::string type = colon == std::string::npos ? "string" : h.substr(colon + 1);
        if (type != "string" && type != "number" && type != "boolean")
            type = "string";
        head.push_back({colon == std::string::npos || h.substr(colon + 1) != type ? h : h.substr(0, colon), type});
    }
    for (size_t r = 1; r < rows.size(); ++r)
    {
        jvalue doc;
        doc.k = jvalue::kind::object;
        for (size_t c = 0; c < head.size(); ++c)
        {
            const std::string value = c < rows[r].size() ? rows[r][c] : std::string();
            jvalue v;
            if (value.empty())
                v.k = jvalue::kind::null;
            else if (head[c].second == "number")
            {
                double d = 0;
                if (std::from_chars(value.data(), value.data() + value.size(), d).ptr != value.data() + value.size())
                {
                    err = api_fail("malformed_payload", "The `csv` payload provided is malformed: `Error parsing number \"" +
                                                            value + "\" at line " + std::to_string(r) + ": invalid float literal`.");
                    return false;
                }
                v.k = jvalue::kind::number;
                v.s = value;
            }
            else if (head[c].second == "boolean")
            {
                if (value != "true" && value != "false")
                {
                    err = api_fail("malformed_payload", "The `csv` payload provided is malformed: `Error parsing boolean \"" +
                                                            value + "\" at line " + std::to_string(r) + "`.");
                    return false;
                }
                v.k = jvalue::kind::boolean;
                v.b = value == "true";
            }
            else
            {
                v.k = jvalue::kind::string;
                v.s = value;
            }
            doc.members.emplace_back(head[c].first, std::move(v));
        }
        out.push_back(std::move(doc));
    }
    return true;
}

bool search_from_query(std::string_view query, jvalue& out, api_error& err)
{
    static const std::set<std::string> lists = {"attributesToRetrieve", "attributesToCrop", "attributesToHighlight",
                                                "facets", "attributesToSearchOn", "locales"};
    static const std::set<std::string> numbers = {"offset", "limit", "page", "hitsPerPage", "cropLength"};
    static const std::set<std::string> bools = {"showMatchesPosition", "showRankingScore", "showRankingScoreDetails",
                                                "showPerformanceDetails", "retrieveVectors"};
    static const std::vector<std::string> known = {
        "q", "offset", "limit", "page", "hitsPerPage", "attributesToRetrieve", "attributesToCrop", "cropLength",
        "cropMarker", "attributesToHighlight", "highlightPreTag", "highlightPostTag", "showMatchesPosition", "filter",
        "sort", "distinct", "facets", "matchingStrategy", "attributesToSearchOn", "rankingScoreThreshold", "locales",
        "hybridEmbedder", "hybridSemanticRatio", "vector", "retrieveVectors", "personalizeUserContext", "useNetwork",
        "showRankingScore", "showRankingScoreDetails", "showPerformanceDetails"};
    const jvalue q = query_object(query);
    out = obj();
    for (const auto& [name, value] : q.members)
    {
        if (std::find(known.begin(), known.end(), name) == known.end())
        {
            std::string list;
            for (const auto& k : known)
                list += (list.empty() ? "`" : ", `") + k + "`";
            err = api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of " + list);
            return false;
        }
        const std::string& s = value.s;
        if (lists.count(name))
        {
            std::vector<std::string> parts;
            size_t at = 0;
            while (at <= s.size())
            {
                const size_t c = s.find(',', at);
                parts.push_back(s.substr(at, c == std::string::npos ? std::string::npos : c - at));
                if (c == std::string::npos)
                    break;
                at = c + 1;
            }
            out.members.emplace_back(name, arr(parts));
        }
        else if (name == "sort")
        {
            // Commas inside _geoPoint(...) belong to it.
            std::vector<std::string> parts;
            std::string cur;
            int depth = 0;
            for (const char c : s)
            {
                if (c == '(')
                    ++depth;
                if (c == ')')
                    --depth;
                if (c == ',' && depth == 0)
                {
                    parts.push_back(cur);
                    cur.clear();
                }
                else
                    cur += c;
            }
            parts.push_back(cur);
            out.members.emplace_back(name, arr(parts));
        }
        else if (numbers.count(name))
        {
            uint64_t n = 0;
            if (std::from_chars(s.data(), s.data() + s.size(), n).ptr != s.data() + s.size() || s.empty())
            {
                err = api_fail("invalid_search_" + code_of(name).substr(17),
                               "Invalid value in parameter `" + name + "`: could not parse `" + s + "` as a positive integer");
                return false;
            }
            out.members.emplace_back(name, num(s));
        }
        else if (bools.count(name))
        {
            if (s != "true" && s != "false")
            {
                err = api_fail("invalid_search_" + code_of(name).substr(17),
                               "Invalid value in parameter `" + name + "`: could not parse `" + s +
                                   "` as a boolean, expected either `true` or `false`");
                return false;
            }
            out.members.emplace_back(name, boolean(s == "true"));
        }
        else if (name == "rankingScoreThreshold")
            out.members.emplace_back(name, num(s));
        // As Meilisearch's GET search: a vector comma-separated, and the hybrid object's two fields as parameters.
        else if (name == "vector")
        {
            jvalue v;
            v.k = jvalue::kind::array;
            size_t at = 0;
            while (at <= s.size() && !s.empty())
            {
                const size_t c = s.find(',', at);
                const std::string part = s.substr(at, c == std::string::npos ? std::string::npos : c - at);
                double d = 0;
                const auto r = std::from_chars(part.data(), part.data() + part.size(), d);
                if (part.empty() || r.ptr != part.data() + part.size())
                {
                    err = api_fail("invalid_search_vector", "Invalid value in parameter `vector`: could not parse `" + part +
                                                                "` as a number");
                    return false;
                }
                v.items.push_back(num(part));
                if (c == std::string::npos)
                    break;
                at = c + 1;
            }
            out.members.emplace_back(name, std::move(v));
        }
        else if (name == "hybridEmbedder" || name == "hybridSemanticRatio")
        {
            jvalue* hybrid = nullptr;
            for (auto& [k, x] : out.members)
                if (k == "hybrid")
                    hybrid = &x;
            if (!hybrid)
            {
                out.members.emplace_back("hybrid", obj());
                hybrid = &out.members.back().second;
            }
            if (name == "hybridEmbedder")
                hybrid->members.emplace_back("embedder", str(s));
            else
            {
                double d = 0;
                const auto r = std::from_chars(s.data(), s.data() + s.size(), d);
                if (s.empty() || r.ptr != s.data() + s.size())
                {
                    err = api_fail("invalid_search_semantic_ratio", "Invalid value in parameter `hybridSemanticRatio`: "
                                                                    "could not parse `" + s + "` as a number");
                    return false;
                }
                hybrid->members.emplace_back("semanticRatio", num(s));
            }
        }
        else if (name == "filter")
        {
            jvalue j;
            if (json::json_reader(s, json::json_policy{32, false, false, true}).document(j))
                out.members.emplace_back(name, j);
            else
                out.members.emplace_back(name, str(s));
        }
        else
            out.members.emplace_back(name, str(s));
    }
    return true;
}

bool read_search(const jvalue& body, search_request& out, api_error& err, std::string_view where)
{
    static const std::vector<std::string> known = {
        "q", "offset", "limit", "page", "hitsPerPage", "attributesToRetrieve", "attributesToCrop", "cropLength",
        "cropMarker", "attributesToHighlight", "highlightPreTag", "highlightPostTag", "showMatchesPosition", "filter",
        "sort", "distinct", "facets", "matchingStrategy", "attributesToSearchOn", "rankingScoreThreshold", "locales",
        "hybrid", "vector", "retrieveVectors", "media", "personalize", "useNetwork", "showRankingScore",
        "showRankingScoreDetails", "showPerformanceDetails", "inlineRule", "x-socketley-disjunctiveFacets",
        "x-socketley-hierarchicalFacets", "x-socketley-typos", "x-socketley-dropFirst", "x-socketley-stages"};
    const std::string prefix = where.empty() ? std::string() : "Inside `" + std::string(where) + "`: ";
    if (body.k != jvalue::kind::object)
    {
        err = api_fail("bad_request", prefix + type_error("", "an object", body));
        return false;
    }
    out = search_request{};
    const auto code = [](const std::string& name) {
        std::string c = "invalid_search_";
        for (const char ch : name)
            if (ch >= 'A' && ch <= 'Z')
            {
                c += '_';
                c += static_cast<char>(ch + 32);
            }
            else
                c += ch;
        return c;
    };
    const auto fail = [&](const std::string& name, std::string msg) {
        err = api_fail(code(name), prefix + std::move(msg));
        return false;
    };
    for (const auto& [name, v] : body.members)
    {
        if (std::find(known.begin(), known.end(), name) == known.end() && name != "indexUid" && name != "federationOptions")
        {
            std::string list;
            for (const auto& k : known)
                list += (list.empty() ? "`" : ", `") + k + "`";
            err = api_fail("bad_request", prefix + "Unknown field `" + name + "`: expected one of " + list);
            return false;
        }
        const std::string at = "." + name;
        const auto uint_of = [&](size_t& slot) {
            uint64_t n = 0;
            if (!is_uint(v, n))
                return fail(name, type_error(at, "a positive integer", v));
            slot = static_cast<size_t>(n);
            return true;
        };
        const auto bool_of = [&](bool& slot) {
            if (v.k != jvalue::kind::boolean)
                return fail(name, type_error(at, "a boolean", v));
            slot = v.b;
            return true;
        };
        const auto list_of = [&](std::vector<std::string>& slot) {
            if (v.k == jvalue::kind::null)
                return true;
            std::vector<std::string> l;
            api_error e;
            if (!strings(v, at, code(name), l, e))
                return fail(name, e.message);
            slot = std::move(l);
            return true;
        };
        const auto string_of = [&](std::string& slot) {
            if (v.k != jvalue::kind::string)
                return fail(name, type_error(at, "a string", v));
            slot = v.s;
            return true;
        };
        if (name == "q")
        {
            if (v.k == jvalue::kind::null)
                continue;
            if (v.k != jvalue::kind::string)
                return fail(name, type_error(at, "a string", v));
            out.q = v.s;
        }
        else if (name == "offset" && !uint_of(out.offset))
            return false;
        else if (name == "limit" && !uint_of(out.limit))
            return false;
        else if (name == "page" || name == "hitsPerPage")
        {
            if (v.k == jvalue::kind::null)
                continue;
            size_t n = 0;
            if (!uint_of(n))
                return false;
            (name == "page" ? out.page : out.hits_per_page) = n;
        }
        else if (name == "cropLength" && !uint_of(out.crop_length))
            return false;
        else if (name == "attributesToRetrieve" && !list_of(out.retrieve))
            return false;
        else if (name == "attributesToCrop" && !list_of(out.crop))
            return false;
        else if (name == "attributesToHighlight" && !list_of(out.highlight))
            return false;
        else if (name == "facets" && !list_of(out.facets))
            return false;
        else if (name == "attributesToSearchOn" && !list_of(out.search_on))
            return false;
        else if (name == "attributesToSearchOn")
            out.search_on_given = v.k != jvalue::kind::null;
        else if (name == "sort" && !list_of(out.sort))
            return false;
        else if (name == "cropMarker" && !string_of(out.crop_marker))
            return false;
        else if (name == "highlightPreTag" && !string_of(out.pre_tag))
            return false;
        else if (name == "highlightPostTag" && !string_of(out.post_tag))
            return false;
        else if (name == "showMatchesPosition" && !bool_of(out.matches_position))
            return false;
        else if (name == "showRankingScore" && !bool_of(out.show_score))
            return false;
        else if (name == "showRankingScoreDetails" && !bool_of(out.show_details))
            return false;
        else if (name == "distinct")
        {
            if (v.k == jvalue::kind::null)
                continue;
            std::string d;
            if (!string_of(d))
                return false;
            out.distinct = d;
        }
        else if (name == "matchingStrategy")
        {
            if (v.k != jvalue::kind::string || (v.s != "last" && v.s != "all" && v.s != "frequency"))
                return fail(name, v.k == jvalue::kind::string
                                      ? "Unknown value `" + v.s + "` at `.matchingStrategy`: expected one of `last`, `all`, `frequency`"
                                      : type_error(at, "a string", v));
            out.strategy = v.s == "all" ? matching::all : v.s == "frequency" ? matching::frequency : matching::last;
        }
        // A Typesense query's typo rules: {"max": n, "oneTypo": chars, "twoTypos": chars}, each optional.
        else if (name == "x-socketley-typos")
        {
            if (v.k != jvalue::kind::object)
                return fail(name, type_error(at, "an object", v));
            for (const auto& [k, x] : v.members)
            {
                uint64_t n = 0;
                if ((k != "max" && k != "oneTypo" && k != "twoTypos") || !is_uint(x, n) || n > 1000)
                    return fail(name, "Invalid value at `.x-socketley-typos." + k + "`: expected `max`, `oneTypo` or "
                                      "`twoTypos` as a positive integer");
                if (k == "max")
                    out.max_typos = static_cast<int>(std::min<uint64_t>(n, 2));
                else
                    (k == "oneTypo" ? out.one_typo : out.two_typos) = std::max<size_t>(1, static_cast<size_t>(n));
            }
        }
        // Facets counted as if the filters on their own fields were not there.
        else if (name == "x-socketley-disjunctiveFacets")
        {
            if (!list_of(out.disjunctive))
                return false;
        }
        // Typesense's stages: {"typos": typo_tokens_threshold, "drops": drop_tokens_threshold}.
        else if (name == "x-socketley-stages")
        {
            if (v.k != jvalue::kind::object)
                return fail(name, type_error(at, "an object", v));
            out.staged = true;
            for (const auto& [k, x] : v.members)
            {
                uint64_t n = 0;
                if ((k != "typos" && k != "drops") || !is_uint(x, n))
                    return fail(name, "Invalid value at `.x-socketley-stages." + k + "`: expected `typos` or `drops` "
                                      "as a positive integer");
                (k == "typos" ? out.typo_threshold : out.drop_threshold) = n;
            }
        }
        // Words dropped from the left, as Typesense's drop_tokens_mode left_to_right does.
        else if (name == "x-socketley-dropFirst")
        {
            bool first = false;
            if (!bool_of(first))
                return false;
            if (first)
                out.strategy = matching::first;
        }
        else if (name == "rankingScoreThreshold")
        {
            if (v.k == jvalue::kind::null)
                continue;
            double d = -1;
            if (v.k == jvalue::kind::number)
                std::from_chars(v.s.data(), v.s.data() + v.s.size(), d);
            if (v.k != jvalue::kind::number || d < 0 || d > 1)
                return fail(name, "Invalid value at `.rankingScoreThreshold`: the value of `rankingScoreThreshold` is "
                                  "invalid, expected a float between `0.0` and `1.0`.");
            out.score_threshold = d;
        }
        else if (name == "filter")
        {
            api_error e;
            if (!read_filter(v, out.filters, e, "invalid_search_filter"))
            {
                err = api_fail(e.code, prefix + e.message);
                return false;
            }
        }
        else if (name == "vector" && v.k != jvalue::kind::null && !value_at(body, "hybrid"))
        {
            err = api_fail("missing_search_hybrid",
                           prefix + "Invalid request: missing `hybrid` parameter when `vector` or `media` are present.");
            return false;
        }
        else if (name == "vector" && v.k == jvalue::kind::array)
        {
            for (const jvalue& x : v.items)
            {
                if (x.k != jvalue::kind::number)
                {
                    err = api_fail("invalid_search_vector", prefix + "Invalid value type at `.vector`: expected a number.");
                    return false;
                }
                out.vector.push_back(std::strtof(x.s.c_str(), nullptr));
            }
        }
        else if (name == "hybrid" && v.k == jvalue::kind::object)
        {
            const jvalue* e = value_at(v, "embedder");
            if (!e || e->k != jvalue::kind::string)
            {
                err = api_fail("invalid_search_hybrid_query", prefix + "Missing field `embedder` inside `.hybrid`");
                return false;
            }
            out.embedder = e->s;
            if (const jvalue* r = value_at(v, "semanticRatio"))
            {
                const double ratio = std::strtod(r->s.c_str(), nullptr);
                if (r->k != jvalue::kind::number || ratio < 0 || ratio > 1)
                {
                    err = api_fail("invalid_search_semantic_ratio",
                                   prefix + "Invalid value at `.hybrid.semanticRatio`: the value of `semanticRatio` is "
                                            "invalid, expected a float between `0.0` and `1.0`.");
                    return false;
                }
                out.semantic_ratio = ratio;
            }
        }
    }
    return true;
}

bool index_uid_valid(std::string_view uid)
{
    if (uid.empty() || uid.size() > 400)
        return false;
    return std::all_of(uid.begin(), uid.end(), [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    });
}

bool index_pattern_covers(const std::string& p, const std::string& uid)
{
    if (p == "*")
        return true;
    if (!p.empty() && p.back() == '*')
        return uid.compare(0, p.size() - 1, p, 0, p.size() - 1) == 0;
    return p == uid;
}

namespace
{

bool path_there(const std::string& p)
{
    struct stat st{};
    return ::lstat(p.c_str(), &st) == 0;
}

void sync_directory(const std::string& p)
{
    const int fd = ::open(p.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return;
    if (::fsync(fd) < 0) {}
    ::close(fd);
}

std::string swap_todo_text(uint64_t task, size_t done, const std::vector<swap_pair>& pairs)
{
    std::string text = std::to_string(task) + "\n" + std::to_string(done) + "\n";
    for (const swap_pair& p : pairs)
        text += p.a + "\t" + p.b + "\t" + (p.rename ? "1" : "0") + "\n";
    return text;
}

}   // namespace

void swap_directories(const std::string& dir, uint64_t task, const std::vector<swap_pair>& pairs, size_t done,
                      bool resume, bool sync)
{
    const std::string base = dir + "/indexes/", todo = dir + "/swap.todo";
    const std::string mark = "/.swap-" + std::to_string(task);
    const durability how = sync ? durability::data_and_dir : durability::none;
    if (!resume)
        replace_file(todo, swap_todo_text(task, done, pairs), how);
    for (size_t i = done; i < pairs.size(); ++i)
    {
        const std::string a = base + pairs[i].a, b = base + pairs[i].b, tmp = a + ".swap";
        if (pairs[i].rename)
        {
            if (path_there(a) && !path_there(b) && ::rename(a.c_str(), b.c_str()) < 0) {}
        }
        else if (!(resume && path_there(b + mark)))
        {
            if (!path_there(tmp))
            {
                // Not begun: the marker first, on the disk before the directory it lies in moves.
                const int fd = ::open((a + mark).c_str(), O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
                if (fd >= 0)
                    ::close(fd);
                if (sync)
                    sync_directory(a);
                if (::rename(a.c_str(), tmp.c_str()) < 0) {}
            }
            if (path_there(b) && !path_there(a) && ::rename(b.c_str(), a.c_str()) < 0) {}
            if (path_there(tmp) && ::rename(tmp.c_str(), b.c_str()) < 0) {}
        }
        if (sync)
            sync_directory(base);
        // Counted before its marker goes, so no state between reads as a pair not begun.
        replace_file(todo, swap_todo_text(task, i + 1, pairs), how);
        if (!pairs[i].rename)
            ::unlink((b + mark).c_str());
        resume = false;
    }
}

bool read_swap_todo(const std::string& dir, uint64_t& task, size_t& done, std::vector<swap_pair>& pairs)
{
    std::string text;
    if (!read_whole_file(dir + "/swap.todo", text))
        return false;
    std::vector<std::string> lines;
    for (size_t at = 0; at < text.size();)
    {
        const size_t nl = text.find('\n', at);
        if (nl == std::string::npos)
            return false;
        lines.push_back(text.substr(at, nl - at));
        at = nl + 1;
    }
    if (lines.size() < 2 || std::from_chars(lines[0].data(), lines[0].data() + lines[0].size(), task).ec != std::errc{} ||
        std::from_chars(lines[1].data(), lines[1].data() + lines[1].size(), done).ec != std::errc{})
        return false;
    pairs.clear();
    for (size_t i = 2; i < lines.size(); ++i)
    {
        const size_t t1 = lines[i].find('\t'), t2 = lines[i].rfind('\t');
        if (t1 == std::string::npos || t2 == t1)
            return false;
        swap_pair p{lines[i].substr(0, t1), lines[i].substr(t1 + 1, t2 - t1 - 1), lines[i].substr(t2 + 1) == "1"};
        if (!index_dir_name_ok(p.a) || !index_dir_name_ok(p.b))
            return false;
        pairs.push_back(std::move(p));
    }
    return done <= pairs.size();
}

bool index_dir_name_ok(std::string_view uid)
{
    if (uid.empty() || uid.size() > 400 || uid == "." || uid == "..")
        return false;
    return std::none_of(uid.begin(), uid.end(), [](char c) {
        return c == '/' || c == '\\' || static_cast<unsigned char>(c) < 0x20 || c == 0x7f;
    });
}

void remove_tree(const std::string& path)
{
    if (DIR* d = ::opendir(path.c_str()))
    {
        while (const dirent* e = ::readdir(d))
        {
            const std::string n = e->d_name;
            if (n == "." || n == "..")
                continue;
            const std::string p = path + "/" + n;
            struct stat st{};
            if (::lstat(p.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
                remove_tree(p);
            else
                ::unlink(p.c_str());
        }
        ::closedir(d);
    }
    ::rmdir(path.c_str());
}

// Settings as answers and dumps show them: an embedder's apiKey redacted, the rest as kept.
std::string hidden_secret(const std::string& s)
{
    return redacted_key(s);
}

std::string shown_settings(const std::string& kept)
{
    if (kept.find("\"apiKey\"") == std::string::npos)
        return kept;
    jvalue s;
    if (!json::json_reader(kept, json::json_policy{64, true, false, false}).document(s))
        return kept;
    for (auto& [name, x] : s.members)
        if (name == "embedders")
            redact_embedder_keys(x);
    std::string out;
    write_json(out, s);
    return out;
}

}   // namespace socketley::search
