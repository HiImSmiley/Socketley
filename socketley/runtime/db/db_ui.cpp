// The database's page in a browser, /_ui: its collections with their access and indexes, each collection's documents
// in a grid with a filter, a sort and pages, and a document read, edited, made and deleted in a JSON editor. The page
// is the API's own client: it reads and writes through /c/... as whoever asks, the browser's account of --idp by its
// cookie, or a key of --keys typed into it and sent as Bearer, so it can do nothing the API would not let that asker
// do, and a key's secret never reaches the server in any other way. /_meta tells it what the asker reaches.
#include "db_run.h"

#include <openssl/sha.h>

#include <algorithm>
#include <map>

#include "db_instance.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/deflate.h"
#include "../storage/storage_ui_kit.h"

namespace socketley::db
{

namespace
{

#include "db_ui_page.inc"

struct built_page
{
    std::string html, gz, csp;
};

std::string sha256_of(std::string_view s)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(s.data()), s.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

// The page whole, once, the storage interface's stylesheet and helpers where it marks them.
const built_page& ui_built()
{
    static const built_page p = [] {
        built_page w;
        w.html = std::string(db_ui_page);
        for (const auto& [mark, text] :
             {std::pair<std::string_view, std::string>{"/*STYLE*/", std::string(socketley::storage::storage_ui_style())},
              {"/*KIT*/", socketley::storage::storage_ui_kit()}})
            if (const size_t at = w.html.find(mark); at != std::string::npos)
                w.html.replace(at, mark.size(), text);
        w.gz = socketley::gzip_of(w.html);
        const size_t from = w.html.find("<script>") + 8, to = w.html.find("</script>", from);
        // Its one script runs by its hash, and it reaches nothing but this origin.
        w.csp = "default-src 'none'; script-src 'sha256-" +
                socketley::base64::encode(sha256_of(std::string_view(w.html).substr(from, to - from))) +
                "'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self' data:; "
                "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        return w;
    }();
    return p;
}

// Who reaches a collection of access `a` beside a key, which reaches every one.
bool reaches(const principal& who, access a)
{
    if (who.kind == principal::key)
        return true;
    if (who.kind == principal::user)
        return a != access::priv;
    return a == access::open || a == access::catalog;
}

}   // namespace

void db_run::ui_page(const std::shared_ptr<conn>& c, const request& rq)
{
    const built_page& w = ui_built();
    const bool z = rq.gzip && !w.gz.empty();
    const std::string_view body = z ? std::string_view(w.gz) : std::string_view(w.html);
    answered(*c);
    put_head(c->out, *c, 200, "text/html; charset=utf-8", body.size(),
             "Referrer-Policy: same-origin\r\nX-Frame-Options: DENY\r\nVary: Accept-Encoding\r\nContent-Security-Policy: " +
                 w.csp + "\r\n" + (z ? "Content-Encoding: gzip\r\n" : ""),
             0);
    if (rq.method != "HEAD")
        c->out += body;
}

void db_run::meta(const std::shared_ptr<conn>& c, const request& rq, const principal& who, const std::string& allow)
{
    namespace js = socketley::json;
    std::string out = "{\"database\":";
    js::quote_into(out, m_owner.get_name());
    out += ",\"who\":{\"kind\":";
    js::quote_into(out, who.kind == principal::key ? "key" : who.kind == principal::user ? "user" : "anyone");
    if (who.kind == principal::key)
    {
        out += ",\"name\":";
        js::quote_into(out, who.sub);
    }
    else if (who.kind == principal::user)
    {
        // The account's name as the provider has it now, for the page to greet them by.
        socketley::idp::session_verifier::who w;
        out += ",\"sub\":";
        js::quote_into(out, who.sub);
        if (!rq.cookie.empty() && m_idp.check(rq.cookie, w))
        {
            out += ",\"username\":";
            js::quote_into(out, w.username);
        }
    }
    out += "},\"issuer\":";
    js::quote_into(out, m_idp.enabled() ? m_idp.issuer() : std::string());
    out += ",\"copy_of\":";
    js::quote_into(out, m_owner.get_replicate());
    // A key sees the whole database, its documents and bytes among it; an account the collections the schema opens to
    // it, and no count, which would say how many of others' documents an owner collection holds.
    if (who.kind == principal::key)
        out += ",\"documents\":" + std::to_string(m_store.documents()) + ",\"bytes\":" + std::to_string(m_store.bytes()) +
               ",\"disk_bytes\":" + std::to_string(m_store.disk_bytes());
    std::map<std::string, size_t> counts;
    for (auto& [name, n] : m_store.collection_counts())
        counts[name] = n;
    const schema& sc = m_store.get_schema();
    std::vector<std::string> names;
    for (const collection_def& d : sc.collections)
        names.push_back(d.name);
    if (who.kind == principal::key)
        for (const auto& [name, n] : counts)
            if (!sc.find(name))
                names.push_back(name);
    std::sort(names.begin(), names.end());
    out += ",\"collections\":[";
    bool first = true;
    for (const std::string& name : names)
    {
        const collection_def* d = sc.find(name);
        const access a = d ? d->acc : access::priv;
        if (!reaches(who, a))
            continue;
        out += first ? "{\"name\":" : ",{\"name\":";
        first = false;
        js::quote_into(out, name);
        out += ",\"access\":";
        js::quote_into(out, access_name(a));
        out += d ? ",\"declared\":true" : ",\"declared\":false";
        if (who.kind == principal::key)
        {
            const auto it = counts.find(name);
            out += ",\"count\":" + std::to_string(it == counts.end() ? 0 : it->second);
        }
        out += ",\"ttl\":";
        js::quote_into(out, d ? d->ttl : std::string());
        out += ",\"indexes\":[";
        if (d)
            for (size_t i = 0; i < d->indexes.size(); ++i)
            {
                out += i ? ",{\"field\":" : "{\"field\":";
                js::quote_into(out, d->indexes[i].field);
                out += d->indexes[i].unique ? ",\"unique\":true}" : ",\"unique\":false}";
            }
        out += "]}";
    }
    out += "]}";
    respond(c, 200, out, allow);
}

}   // namespace socketley::db
