#include "search_schema.h"

#include "../../shared/ipc/runtime_target.h"
#include "../../shared/sql/change_event.h"

#include <algorithm>
#include <charconv>
#include <set>

#include "search_json.h"
#include "../../shared/search/stem.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/size_suffix.h"

namespace socketley::search
{

namespace
{

std::vector<std::string_view> words_of(std::string_view line)
{
    std::vector<std::string_view> out;
    size_t at = 0;
    while (at < line.size())
    {
        while (at < line.size() && (line[at] == ' ' || line[at] == '\t'))
            ++at;
        size_t end = at;
        while (end < line.size() && line[end] != ' ' && line[end] != '\t')
            ++end;
        if (end > at)
            out.push_back(line.substr(at, end - at));
        at = end;
    }
    return out;
}

// A comma-separated list as a JSON array of strings, its empty items left out.
std::string list_json(std::string_view v)
{
    std::string out = "[";
    size_t at = 0;
    while (at <= v.size())
    {
        const size_t comma = std::min(v.find(',', at), v.size());
        if (comma > at)
        {
            if (out.size() > 1)
                out += ',';
            json::quote_into(out, v.substr(at, comma - at));
        }
        at = comma + 1;
    }
    return out + "]";
}

bool access_of(std::string_view w, index_access& out)
{
    static constexpr std::pair<std::string_view, index_access> words[] = {
        {"private", index_access::private_}, {"owner", index_access::owner},     {"shared", index_access::shared},
        {"public", index_access::public_},   {"catalog", index_access::catalog},
    };
    for (const auto& [name, a] : words)
        if (w == name)
        {
            out = a;
            return true;
        }
    return false;
}

}   // namespace

bool parse_schema(std::string_view text, schema_lines& out, std::string& why)
{
    std::set<std::string, std::less<>> seen;
    size_t number = 0;
    for (size_t at = 0; at <= text.size();)
    {
        const size_t nl = std::min(text.find('\n', at), text.size());
        std::string_view line = text.substr(at, nl - at);
        at = nl + 1;
        ++number;
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        const auto w = words_of(line);
        if (w.empty())
            continue;
        const auto fail = [&](std::string what) {
            why = "line " + std::to_string(number) + ": " + what;
            return false;
        };
        schema_line l;
        l.uid = std::string(w[0]);
        if (!index_uid_valid(l.uid))
            return fail("`" + l.uid + "` is not an index uid: letters, digits, - and _, at most 512 bytes");
        if (w.size() < 2 || !access_of(w[1], l.access))
            return fail("an index names its access next: private, owner, shared, public or catalog");
        if (!seen.insert(l.uid).second)
            return fail("the index `" + l.uid + "` is named twice");
        std::string filter, facets, settings, langs;
        bool stem_on = false;
        const auto add = [&](std::string_view name, const std::string& value) {
            if (!settings.empty())
                settings += ',';
            json::quote_into(settings, name);
            settings += ':' + value;
        };
        for (size_t i = 2; i < w.size(); ++i)
        {
            // A switch is a bare word, given for on: typos are forgiven unless no-typo says not, and stemming and
            // compound words are split only where the word is given.
            if (w[i] == "no-typo")
            {
                add("typoTolerance", "{\"enabled\":false}");
                continue;
            }
            if (w[i] == "stemming")
            {
                stem_on = true;
                continue;
            }
            if (w[i] == "decompound")
            {
                add("x-socketley-decompound", "true");
                continue;
            }
            const size_t eq = w[i].find('=');
            if (eq == std::string_view::npos || eq == 0 || eq + 1 == w[i].size())
                return fail("`" + std::string(w[i]) + "` is not key=value nor a switch: no-typo, stemming, decompound");
            const std::string_view k = w[i].substr(0, eq), v = w[i].substr(eq + 1);
            if (k == "pk")
                l.pk = std::string(v);
            else if (k == "search")
                add("searchableAttributes", list_json(v));
            else if (k == "filter")
                filter = std::string(v);
            else if (k == "facets")
                facets = std::string(v);
            // live=a,b: fields a source changes often (online/offline), each a bitmap per value, filtered as any.
            else if (k == "live")
            {
                add("x-socketley-live", list_json(v));
                filter += (filter.empty() ? "" : ",") + std::string(v);
            }
            else if (k == "sort")
                add("sortableAttributes", list_json(v));
            else if (k == "distinct")
                add("distinctAttribute", json::quote(v));
            else if (k == "lang")
            {
                langs = std::string(v.substr(0, v.find(',')));
                add("localizedAttributes", "[{\"attributePatterns\":[\"*\"],\"locales\":" + list_json(v) + "}]");
            }
            else if (k == "typo" || k == "stemming" || k == "decompound")
                return fail(std::string(k) + "= is gone: a switch is a bare word, given for on (" +
                            (k == "typo" ? "no-typo turns typos off" : std::string(k) + " turns it on") + ")");
            else if (k == "segmentation")
            {
                if (v.empty() || v[0] == '.' || v.size() > 128 ||
                    v.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != std::string_view::npos)
                    return fail("segmentation= takes a file name in the runtime's dictionaries directory");
                add("x-socketley-segmentation", "\"" + std::string(v) + "\"");
            }
            else if (k == "partitions")
            {
                uint32_t n = 0;
                if (std::from_chars(v.data(), v.data() + v.size(), n).ec != std::errc{} || n < 1 || n > 64)
                    return fail("partitions= takes a count from 1 to 64");
                l.partitions = n;
            }
            else if (k == "source" && v.starts_with("storage://"))
            {
                // source=storage://<storage runtime>/<bucket>: a bucket's names, each shard's followed as a db
                // collection, each document's _acl the bucket's token (b:<storage>/<bucket>).
                const std::string_view rest = v.substr(10);
                const size_t slash = rest.find('/');
                const std::string_view rt = rest.substr(0, slash);
                const std::string_view bucket = slash == std::string_view::npos ? std::string_view() : rest.substr(slash + 1);
                constexpr std::string_view name_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
                if (rt.empty() || bucket.empty() || bucket.size() > 63 || rt.find_first_not_of(name_chars) != std::string_view::npos ||
                    bucket.find_first_not_of(name_chars) != std::string_view::npos)
                    return fail("source=storage:// takes storage://<storage runtime>/<bucket>");
                l.source_runtime = std::string(rt);
                l.source_collection = std::string(bucket);
                l.source_stream = false;
                l.source_sharded = true;
                l.source_kind = "storage";
            }
            else if (k == "source" && v.starts_with("mail://"))
            {
                // source=mail://<mail runtime>: the users' messages, each shard's followed as a db collection, each
                // document's _acl its mailbox's and its folders' tokens.
                const std::string_view rt = v.substr(7);
                if (rt.empty() || rt.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
                                      std::string_view::npos)
                    return fail("source=mail:// takes mail://<mail runtime>");
                l.source_runtime = std::string(rt);
                l.source_collection = "messages";
                l.source_stream = false;
                l.source_sharded = true;
                l.source_kind = "mail";
            }
            else if (k == "source" && v.starts_with("idp://"))
            {
                // source=idp://<idp runtime>/users: the provider's accounts, followed as a db collection is, the
                // provider answering the same call; a hidden or disabled account comes with its _acl (g:admins).
                const std::string_view rest = v.substr(6);
                const size_t slash = rest.find('/');
                const std::string_view rt = rest.substr(0, slash);
                if (slash == std::string_view::npos || rest.substr(slash + 1) != "users" || rt.empty() ||
                    rt.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") !=
                        std::string_view::npos)
                    return fail("source=idp:// takes idp://<idp runtime>/users");
                l.source_runtime = std::string(rt);
                l.source_collection = "users";
                l.source_stream = false;
            }
            else if (k == "source" && v.starts_with("sql://"))
            {
                // source=sql://<sql runtime>/<database>/<schema.table>: one table's rows, followed through the sql
                // runtime's change feed as a db collection is.
                socketley::runtime_target t;
                std::string why;
                std::vector<std::pair<std::string, std::string>> tables;
                if (!socketley::parse_runtime_target(v, {socketley::kind_bit(socketley::target_kind::sql), false, 0}, t,
                                                     why) ||
                    !socketley::sql::feed_tables_of(t.detail, tables, why) || tables.size() != 1)
                    return fail("source=sql:// takes sql://<sql runtime>/<database>/<schema.table>, one table" +
                                (why.empty() ? std::string() : ": " + why));
                l.source_runtime = t.runtime;
                l.source_collection = t.name;
                l.source_table = tables[0].first + "." + tables[0].second;
                l.source_stream = false;
                l.source_kind = "sql";
            }
            else if (k == "source")
            {
                socketley::runtime_target t;
                std::string why;
                const bool stream = v.starts_with("stream://");
                if ((!v.starts_with("db://") && !stream) ||
                    !socketley::parse_runtime_target(
                        v, {socketley::kind_bit(stream ? socketley::target_kind::stream : socketley::target_kind::db), false, 0},
                        t, why) ||
                    t.name.empty() || t.keyed || t.name.find('%') != std::string::npos)
                    return fail("source= takes db://<db runtime>/<collection>, stream://<stream runtime>/<topic>, idp://<idp runtime>/users, storage://<storage runtime>/<bucket>, mail://<mail runtime> or sql://<sql runtime>/<database>/<schema.table>" +
                                (why.empty() ? std::string() : ": " + why));
                l.source_runtime = t.runtime;
                l.source_collection = t.name;
                l.source_stream = stream;
            }
            else if (k == "embedder")
            {
                // embedder=ollama:<model>[@<url>] or openAi:<model>@<url> (an OpenAI-compatible server beside it):
                // the index's embedder `default`, its documents' vectors computed from their searchable fields.
                const size_t colon = v.find(':');
                const std::string_view src = v.substr(0, colon);
                if (colon == std::string_view::npos || (src != "ollama" && src != "openAi"))
                    return fail("embedder= takes ollama:<model>[@<url>] or openAi:<model>@<url>");
                std::string_view rest = v.substr(colon + 1);
                const size_t at = rest.find('@');
                const std::string_view model = rest.substr(0, at);
                const std::string_view url = at == std::string_view::npos ? std::string_view() : rest.substr(at + 1);
                if (model.empty() || (src == "openAi" && url.empty()))
                    return fail("embedder= takes ollama:<model>[@<url>] or openAi:<model>@<url>");
                std::string e = "{\"default\":{\"source\":" + json::quote(src) + ",\"model\":" + json::quote(model);
                if (!url.empty())
                    e += ",\"url\":" + json::quote(url);
                add("embedders", e + "}}");
            }
            else if (k == "max_docs" || k == "max_bytes")
            {
                uint64_t n = 0;
                size_t bytes = 0;
                const bool good = k == "max_docs"
                                      ? std::from_chars(v.data(), v.data() + v.size(), n).ec == std::errc{} &&
                                            n > 0
                                      : parse_size_suffix(v, bytes) && bytes > 0;
                if (!good)
                    return fail(std::string(k) + (k == "max_docs" ? "= takes a count above 0" : "= takes a size such as 10G"));
                (k == "max_docs" ? l.max_docs : l.max_bytes) = k == "max_docs" ? n : bytes;
            }
            else
                return fail("`" + std::string(k) +
                            "` is not a key: pk, search, filter, facets, sort, distinct, lang, live, segmentation, partitions, "
                            "source, embedder, max_docs, max_bytes");
        }
        // Stemming in the line's first language, which Snowball (or a light stemmer) must know.
        if (stem_on)
        {
            if (langs.empty() || !stemmer::snowball_name(langs))
                return fail("stemming takes the language from lang=, one Snowball stems (en, de, fr, ...)");
            add("x-socketley-stemming", json::quote(langs));
        }
        // A facet is filtered by, as in Meilisearch: facets= names filterable attributes too.
        if (!filter.empty() || !facets.empty())
            add("filterableAttributes", list_json(filter + (filter.empty() || facets.empty() ? "" : ",") + facets));
        l.settings = "{" + settings + "}";
        l.text = std::string(line);
        out.push_back(std::move(l));
    }
    return true;
}

}   // namespace socketley::search
