// The chat workspaces of Meilisearch's chatCompletions feature (/chats): each workspace's settings kept, listed,
// shown with its apiKey hidden, reset and deleted, as the SDKs call them.  socketley has no LLM backend, so a chat
// completion is answered as Meilisearch answers one whose model cannot be reached: a stream of one error event, then
// [DONE].  The workspaces are held in memory, as webhooks are.
#include "search_run.h"

#include <algorithm>
#include <charconv>
#include <iterator>
#include <optional>

#include "search_json.h"

namespace socketley::search
{

namespace
{

constexpr std::string_view chat_fields[] = {"source", "orgId", "projectId", "apiVersion", "deploymentId",
                                            "baseUrl", "apiKey", "prompts"};
constexpr std::string_view prompt_fields[] = {"system", "searchDescription", "searchQParam", "searchFilterParam",
                                              "searchIndexUidParam"};
constexpr std::string_view sources[] = {"openAi", "mistral", "azureOpenAi", "vLlm"};

// Meilisearch 1.56's prompts, as a workspace starts with them.
jvalue default_prompts()
{
    jvalue p;
    p.k = jvalue::kind::object;
    const auto add = [&](const char* name, std::string text) {
        jvalue v;
        v.k = jvalue::kind::string;
        v.s = std::move(text);
        p.members.emplace_back(name, std::move(v));
    };
    add("system",
        "You are a highly capable research assistant with access to powerful search tools. IMPORTANT INSTRUCTIONS:1. "
        "When answering questions, you MUST make multiple tool calls (at least 2-3) to gather comprehensive "
        "information.2. Use different search queries for each tool call - vary keywords, rephrase questions, and explore "
        "different semantic angles to ensure broad coverage.3. Always explicitly announce BEFORE making each tool call "
        "by saying: \"I'll search for [specific information] now.\"4. Combine information from ALL tool calls to provide "
        "complete, nuanced answers rather than relying on a single source.5. For complex topics, break down your "
        "research into multiple targeted queries rather than using a single generic search. Meilisearch doesn't use "
        "the colon (:) syntax to filter but rather the equal (=) one. Separate filters from query and keep the q "
        "parameter empty if needed. Same for the filter parameter: keep it empty if need be. If you need to find "
        "documents that CONTAINS keywords simply put the keywords in the q parameter do no use a filter for this "
        "purpose. Whenever you get an error, read the error message and fix your error. ");
    add("searchDescription",
        "Query: 'best story about Rust before 2018' with year: 2018, 2020, 2021\nlabel: analysis, golang, "
        "javascript\ntype: story, link\nvote: 300, 298, 278\n: {\"q\": \"\", \"filter\": \"category = Rust AND type = "
        "story AND year < 2018 AND vote > 100\"}\nQuery: 'A black or green car that can go fast with red brakes' with "
        "maxspeed_kmh: 200, 150, 130\ncolor: black, grey, red, green\nbrand: Toyota, Renault, Jeep, Ferrari\n: {\"q\": "
        "\"red brakes\", \"filter\": \"maxspeed_kmh > 150 AND color IN ['black', green]\"}\nQuery: 'Superman movie "
        "released in 2018 or after' with year: 2018, 2020, 2021\ngenres: Drama, Comedy, Adventure, Fiction\n: "
        "{\"q\":\"Superman\",\"filter\":\"genres IN [Adventure, Fiction] AND year >= 2018\"}");
    add("searchQParam",
        "The search query string used to find relevant documents in the index. This should contain keywords or "
        "phrases that best represent what the user is looking for. More specific queries will yield more precise "
        "results.");
    add("searchFilterParam",
        "The search filter string used to find relevant documents in the index. It supports parentheses, `=`, `!=`, "
        "`>=`, `>`, `<=`, `<`, `IN`, `NOT IN`, `TO`, `EXISTS`, `NOT EXISTS`, `IS NULL`, `IS NOT NULL`, `IS EMPTY`, `IS "
        "NOT EMPTY`, `_geoRadius`, or `_geoBoundingBox`. Here is an example: \"price > 100 AND category = "
        "'electronics'\". The following is a list of fields that can be filtered on: ");
    add("searchIndexUidParam",
        "The name of the index to search within. An index is a collection of documents organized for search. "
        "Selecting the right index ensures the most relevant results for the user query.");
    return p;
}

jvalue default_chat()
{
    jvalue s;
    s.k = jvalue::kind::object;
    for (const std::string_view f : chat_fields)
    {
        jvalue v;
        if (f == "source")
        {
            v.k = jvalue::kind::string;
            v.s = "openAi";
        }
        else if (f == "prompts")
            v = default_prompts();
        s.members.emplace_back(std::string(f), std::move(v));
    }
    return s;
}

jvalue* slot_of(jvalue& o, std::string_view name)
{
    for (auto& [n, v] : o.members)
        if (n == name)
            return &v;
    return nullptr;
}

std::string listed(const std::string_view* names, size_t n)
{
    std::string out;
    for (size_t i = 0; i < n; ++i)
        out += (i ? ", `" : "`") + std::string(names[i]) + "`";
    return out;
}

// `patch` laid over `kept` (a workspace's settings, or the defaults): a field set to null goes back to its default.
bool merge_chat(jvalue& kept, const jvalue& patch, api_error& err)
{
    if (patch.k != jvalue::kind::object)
    {
        err = api_fail("bad_request", "Invalid value type: expected an object, but found " + found(patch));
        return false;
    }
    const jvalue defaults = default_chat();
    jvalue next = kept;
    for (const auto& [name, v] : patch.members)
    {
        if (std::find(std::begin(chat_fields), std::end(chat_fields), name) == std::end(chat_fields))
        {
            err = api_fail("bad_request", "Unknown field `" + name + "`: expected one of " +
                                              listed(chat_fields, std::size(chat_fields)));
            return false;
        }
        jvalue& slot = *slot_of(next, name);
        if (v.k == jvalue::kind::null)
        {
            slot = *value_at(defaults, name);
            continue;
        }
        if (name == "prompts")
        {
            if (v.k != jvalue::kind::object)
            {
                err = api_fail("bad_request", "Invalid value type at `.prompts`: expected an object, but found " + found(v));
                return false;
            }
            if (slot.k != jvalue::kind::object)
                slot = default_prompts();
            for (const auto& [pn, pv] : v.members)
            {
                if (std::find(std::begin(prompt_fields), std::end(prompt_fields), pn) == std::end(prompt_fields))
                {
                    err = api_fail("bad_request", "Unknown field `" + pn + "` inside `.prompts`: expected one of " +
                                                      listed(prompt_fields, std::size(prompt_fields)));
                    return false;
                }
                if (pv.k != jvalue::kind::string && pv.k != jvalue::kind::null)
                {
                    err = api_fail("bad_request", "Invalid value type at `.prompts." + pn + "`: expected a string, but found " +
                                                      found(pv));
                    return false;
                }
                jvalue& ps = *slot_of(slot, pn);
                ps = pv.k == jvalue::kind::null ? *value_at(default_prompts(), pn) : pv;
            }
            continue;
        }
        if (v.k != jvalue::kind::string)
        {
            err = api_fail("bad_request", "Invalid value type at `." + name + "`: expected a string, but found " + found(v));
            return false;
        }
        if (name == "source" && std::find(std::begin(sources), std::end(sources), v.s) == std::end(sources))
        {
            err = api_fail("bad_request", "Unknown value `" + v.s + "` at `.source`: expected one of " +
                                              listed(sources, std::size(sources)));
            return false;
        }
        slot = v;
    }
    kept = std::move(next);
    return true;
}

std::string shown(const jvalue& settings)
{
    jvalue s = settings;
    if (jvalue* key = slot_of(s, "apiKey"); key && key->k == jvalue::kind::string)
        key->s = hidden_secret(key->s);
    std::string out;
    write_json(out, s);
    return out;
}

}   // namespace

search_run::response search_run::r_chats(request& r, who& w)
{
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    const auto method_not = [&](const char* allow) {
        out.status = 405;
        out.extra = std::string("Allow: ") + allow + "\r\n";
        return out;
    };
    // The key's right first, then the feature, as Meilisearch checks them.
    const auto may = [&](const char* action, const char* what) -> std::optional<api_error> {
        if (auto e = authenticate(r, action, w))
            return e;
        if (!m_features["chatCompletions"])
            return api_fail("feature_not_enabled", std::string(what) + " requires enabling the `chat completions` "
                                                   "experimental feature. See https://github.com/orgs/meilisearch/discussions/835");
        return std::nullopt;
    };
    const auto& p = r.parts;
    const std::string& m = r.method;
    if (p.size() == 1)
    {
        if (m != "GET")
            return method_not("GET");
        if (auto e = may("chats.get", "listing the chats"))
            return fail(*e);
        size_t offset = 0, limit = 20;
        const jvalue q = query_object(r.query);
        for (const auto& [name, v] : q.members)
        {
            if (name != "offset" && name != "limit")
                return fail(api_fail("bad_request", "Unknown parameter `" + name + "`: expected one of `offset`, `limit`"));
            size_t n = 0;
            if (v.s.empty() || std::from_chars(v.s.data(), v.s.data() + v.s.size(), n).ptr != v.s.data() + v.s.size())
                return fail(api_fail("bad_request", "Invalid value in parameter `" + name + "`: could not parse `" + v.s +
                                                         "` as a positive integer"));
            (name == "offset" ? offset : limit) = n;
        }
        std::string body = "{\"results\":[";
        size_t i = 0, shown_n = 0;
        for (const auto& [uid, s] : m_chats)
        {
            if (i++ < offset || shown_n >= limit)
                continue;
            body += (shown_n++ ? ",{\"uid\":" : "{\"uid\":") + jstr(uid) + "}";
        }
        out.body = body + "],\"offset\":" + std::to_string(offset) + ",\"limit\":" + std::to_string(limit) +
                   ",\"total\":" + std::to_string(m_chats.size()) + "}";
        return out;
    }
    const std::string uid = p[1];
    const auto it = m_chats.find(uid);
    if (p.size() == 2)
    {
        if (m != "GET" && m != "DELETE")
            return method_not("GET, DELETE");
        if (auto e = may(m == "GET" ? "chats.get" : "chats.delete", m == "GET" ? "getting a chat" : "deleting a chat"))
            return fail(*e);
        if (it == m_chats.end())
            return fail(api_fail("chat_not_found", "chat " + uid + " not found"));
        if (m == "DELETE")
        {
            m_chats.erase(it);
            out.status = 204;
            return out;
        }
        out.body = "{\"uid\":" + jstr(uid) + "}";
        return out;
    }
    if (p.size() == 3 && p[2] == "settings")
    {
        if (m != "GET" && m != "PATCH" && m != "DELETE")
            return method_not("GET, PATCH, DELETE");
        if (auto e = may(m == "GET" ? "chatsSettings.get" : "chatsSettings.update", "using the /chats/settings route"))
            return fail(*e);
        if (m == "PATCH")
        {
            bool good = false;
            const jvalue patch = [&] {
                jvalue v;
                good = json::json_reader(r.body, json::json_policy{16, false, false, true}).document(v);
                return v;
            }();
            if (!good)
                return fail(api_fail("malformed_payload", "The json payload provided is malformed."));
            jvalue kept = it == m_chats.end() ? default_chat() : it->second;
            api_error err;
            if (!merge_chat(kept, patch, err))
                return fail(err);
            out.body = shown(kept);
            m_chats[uid] = std::move(kept);
            return out;
        }
        if (it == m_chats.end())
            return fail(api_fail("chat_not_found", "Chat `" + uid + "` not found"));
        if (m == "DELETE")
            it->second = default_chat();
        out.body = shown(it->second);
        return out;
    }
    if (p.size() == 4 && p[2] == "chat" && p[3] == "completions")
    {
        if (m != "POST")
            return method_not("POST");
        if (auto e = may("chatCompletions", "using the /chats/chat/completions route"))
            return fail(*e);
        if (it == m_chats.end())
            return fail(api_fail("chat_not_found", "Chat `" + uid + "` not found"));
        jvalue body;
        if (!json::json_reader(r.body, json::json_policy{32, false, false, true}).document(body) ||
            body.k != jvalue::kind::object)
            return fail(api_fail("bad_request", "Invalid value type: expected an object"));
        const jvalue* stream = value_at(body, "stream");
        if (!stream || stream->k != jvalue::kind::boolean || !stream->b)
            return fail(api_fail("unimplemented_non_streaming_chat_completions", "Non-streamed chat completions is not implemented"));
        // No model to send the conversation to: the stream Meilisearch gives when its model cannot answer.
        out.extra = "Content-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\n";
        out.body = "data: {\"event_id\":" + jstr(uuid_v4()) +
                   ",\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"code\":null,\"message\":"
                   "\"socketley's search runtime has no LLM backend, so a chat completion is never answered here: the "
                   "workspace's settings are kept for Meilisearch clients, but no model is called. Send the conversation "
                   "to the model yourself and search through the /indexes routes.\",\"param\":null,\"event_id\":null}}\n\n"
                   "data: [DONE]\n\n";
        return out;
    }
    out.status = 404;
    return out;
}

}   // namespace socketley::search
