// Meilisearch's /render-template (the experimental renderRoute): a template -- an embedder's documentTemplate, an
// index's chat documentTemplate, one given inline, or an inline fragment of templates in JSON -- rendered on a
// document given inline or read from an index, by the documentTemplate engine the embedders render with.
#include "search_run.h"

#include <cstdlib>

#include "search_instance.h"
#include "search_json.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/search/embedder.h"

namespace socketley::search
{


search_run::response search_run::r_render(request& r, who& w)
{
    response out;
    const auto fail = [&](const api_error& e) {
        out.status = e.status;
        out.body = e.json();
        return out;
    };
    if (r.method != "POST")
    {
        out.status = 405;
        out.extra = "Allow: POST\r\n";
        return out;
    }
    // Both rights, as Meilisearch asks them: the settings a template comes from, the documents it is rendered on.
    if (auto e = authenticate(r, "settings.get", w))
        return fail(*e);
    if (auto e = authenticate(r, "documents.get", w))
        return fail(*e);
    if (!m_features["renderRoute"])
        return fail(api_fail("feature_not_enabled", "calling the /render-template route requires enabling the "
                                                    "`render_route` experimental feature. See "
                                                    "https://github.com/orgs/meilisearch/discussions/888"));
    jvalue body;
    if (!json::json_reader(r.body.empty() ? std::string_view("{}") : std::string_view(r.body),
                           json::json_policy{64, true, false, true})
             .document(body))
        return fail(api_fail("malformed_payload", "The json payload provided is malformed."));
    const jvalue* tmpl = value_at(body, "template");
    if (!tmpl || tmpl->k != jvalue::kind::object)
        return fail(api_fail("invalid_render_template", "Missing field `template`"));
    const jvalue* kind = value_at(*tmpl, "kind");
    if (!kind || kind->k != jvalue::kind::string)
        return fail(api_fail("invalid_render_template", "Missing field `kind` inside `.template`"));
    const auto string_of_t = [&](const char* name) -> std::string {
        const jvalue* v = value_at(*tmpl, name);
        return v && v->k == jvalue::kind::string ? v->s : std::string();
    };
    size_t max_bytes = default_template_max_bytes;
    if (const jvalue* mb = value_at(*tmpl, "documentTemplateMaxBytes"); mb && mb->k == jvalue::kind::number)
        max_bytes = static_cast<size_t>(std::strtoull(mb->s.c_str(), nullptr, 10));
    // The template: its text, or a fragment's JSON.
    jvalue shown;
    bool fragment = false;
    const std::string& k = kind->s;
    if (k == "inlineDocumentTemplate")
    {
        const jvalue* in = value_at(*tmpl, "inline");
        if (!in || in->k != jvalue::kind::string)
            return fail(api_fail("invalid_render_template",
                                 "Invalid value at `.template.inline`: an inline document template is a string"));
        shown = *in;
    }
    else if (k == "inlineFragment")
    {
        if (!m_features["multimodal"])
            return fail(api_fail("feature_not_enabled", "rendering an inline fragment requires enabling the `multimodal` "
                                                        "experimental feature. See "
                                                        "https://github.com/orgs/meilisearch/discussions/846"));
        const jvalue* in = value_at(*tmpl, "inline");
        if (!in)
            return fail(api_fail("invalid_render_template", "Missing field `inline` inside `.template`"));
        shown = *in;
        fragment = true;
    }
    else if (k == "documentTemplate" || k == "chatDocumentTemplate" || k == "indexingFragment" || k == "searchFragment")
    {
        const std::string uid = string_of_t("indexUid");
        api_index* ix = uid.empty() ? nullptr : find_index(uid);
        if (!ix)
            return fail(api_fail("invalid_render_template", uid.empty() ? "Missing field `indexUid` inside `.template`"
                                                                         : "Index `" + uid + "` not found."));
        jvalue settings;
        json::json_reader(ix->settings_json, json::json_policy{64, true, false, false}).document(settings);
        if (k == "chatDocumentTemplate")
        {
            const jvalue* chat = value_at(settings, "chat");
            const jvalue* t = chat ? value_at(*chat, "documentTemplate") : nullptr;
            shown.k = jvalue::kind::string;
            shown.s = t && t->k == jvalue::kind::string ? t->s : std::string(default_document_template());
        }
        else
        {
            const std::string name = string_of_t("embedder");
            const jvalue* all = value_at(settings, "embedders");
            const jvalue* e = all && !name.empty() ? value_at(*all, name) : nullptr;
            if (!e)
                return fail(api_fail("invalid_render_template",
                                     "Embedder `" + name + "` not found in index `" + uid + "`."));
            if (k == "documentTemplate")
            {
                const jvalue* t = value_at(*e, "documentTemplate");
                shown.k = jvalue::kind::string;
                shown.s = t && t->k == jvalue::kind::string ? t->s : std::string(default_document_template());
                if (const jvalue* mb = value_at(*e, "documentTemplateMaxBytes"); mb && mb->k == jvalue::kind::number)
                    max_bytes = static_cast<size_t>(std::strtoull(mb->s.c_str(), nullptr, 10));
            }
            else
            {
                // A fragment of the embedder's indexingFragments or searchFragments, by its name.
                const jvalue* frags = value_at(*e, k == "indexingFragment" ? "indexingFragments" : "searchFragments");
                const std::string fname = string_of_t("fragment");
                const jvalue* f = frags && !fname.empty() ? value_at(*frags, fname) : nullptr;
                const jvalue* v = f ? value_at(*f, "value") : nullptr;
                if (!v)
                    return fail(api_fail("invalid_render_template", "Fragment `" + fname + "` not found in embedder `" +
                                                                        name + "` of index `" + uid + "`."));
                shown = *v;
                fragment = true;
            }
        }
    }
    else
        return fail(api_fail("invalid_render_template",
                             "Unknown value `" + k + "` at `.template.kind`: expected one of `documentTemplate`, "
                                                     "`chatDocumentTemplate`, `indexingFragment`, `searchFragment`, "
                                                     "`inlineDocumentTemplate`, `inlineFragment`"));
    std::string answer_template;
    write_json(answer_template, shown);
    // The input: a document inline, one of an index by its id, or none (the template alone comes back).
    const jvalue* input = value_at(body, "input");
    if (!input || input->k == jvalue::kind::null)
    {
        out.body = "{\"template\":" + answer_template + ",\"rendered\":null}";
        return out;
    }
    const jvalue* ikind = value_at(*input, "kind");
    if (!ikind || ikind->k != jvalue::kind::string)
        return fail(api_fail("invalid_render_input", "Missing field `kind` inside `.input`"));
    jvalue doc;
    if (ikind->s == "inlineDocument" || ikind->s == "inlineSearch")
    {
        const jvalue* in = value_at(*input, "inline");
        if (!in || in->k != jvalue::kind::object)
            return fail(api_fail("invalid_render_input", "Invalid value at `.input.inline`: expected an object"));
        doc = *in;
    }
    else if (ikind->s == "indexDocument")
    {
        const jvalue* u = value_at(*input, "indexUid");
        const jvalue* id = value_at(*input, "id");
        // The key's index patterns hold here as on the document routes: the index is named in the body, not the path.
        if (u && u->k == jvalue::kind::string)
            if (auto e = may_index(w, u->s, false))
                return fail(*e);
        api_index* ix = u && u->k == jvalue::kind::string ? find_index(u->s) : nullptr;
        if (!ix)
            return fail(api_fail("invalid_render_input", "Index `" + (u ? u->s : std::string()) + "` not found."));
        const std::string key = id ? key_text(*id) : std::string();
        const auto v = ix->view_of_key(key);
        const auto o = v->find_key(key);
        if (!o || !sees(w, *v, *o))
            return fail(api_fail("render_document_not_found", "Document with ID `" + key + "` not found."));
        // Cut to displayedAttributes, as a read of the document is: a template shows no field the index hides.
        if (!json::json_reader(retrieved(*v, v->doc(*o).text, {"*"}), json::json_policy{json::document_depth, true, false, false})
                 .document(doc))
            return fail(api_fail("render_document_not_found", "Document with ID `" + key + "` not found."));
    }
    else
        return fail(api_fail("invalid_render_input", "Unknown value `" + ikind->s + "` at `.input.kind`: expected one "
                                                                                    "of `indexDocument`, `inlineDocument`, `inlineSearch`"));
    std::vector<std::string> fields;
    for (const auto& [name, x] : doc.members)
        if (name != "_vectors")
            fields.push_back(name);
    std::string why;
    std::string rendered;
    if (fragment)
    {
        // A search fragment, or one rendered on a search, names q and media; an indexing one doc and fields.
        const bool search = k == "searchFragment" || ikind->s == "inlineSearch";
        const auto t = doc_template::parse_fragment(shown, search, why);
        if (!t)
            return fail(api_fail("template_rendering_error", "Error while rendering the template: " + why));
        rendered = t->render(doc, fields, 0);
    }
    else
    {
        const auto t = doc_template::parse(shown.s, why);
        if (!t)
            return fail(api_fail("template_rendering_error", "Error while rendering the template: " + why));
        json::quote_into(rendered, t->render(doc, fields, max_bytes));
    }
    out.body = "{\"template\":" + answer_template + ",\"rendered\":" + rendered + "}";
    return out;
}

}   // namespace socketley::search
