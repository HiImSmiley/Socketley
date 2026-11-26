#include "dav_xml.h"

#include <algorithm>
#include <cstdio>
#include <ctime>

#include "conditional.h"
#include "../util/xml_doc.h"

namespace socketley::http::dav
{

void text_to(std::string& x, std::string_view prefix, std::string_view name, std::string_view v)
{
    x += '<';
    x += prefix;
    x += ':';
    x += name;
    x += '>';
    xml::escape_to(x, v);
    x += "</";
    x += prefix;
    x += ':';
    x += name;
    x += '>';
}

void response_open(std::string& x, std::string_view prefix, std::string_view href)
{
    const std::string p(prefix);
    x += "<" + p + ":response><" + p + ":href>";
    xml::escape_to(x, href);
    x += "</" + p + ":href><" + p + ":propstat><" + p + ":prop>";
}

void response_close_ok(std::string& x, std::string_view prefix)
{
    const std::string p(prefix);
    x += "</" + p + ":prop><" + p + ":status>HTTP/1.1 200 OK</" + p + ":status></" + p + ":propstat></" + p +
         ":response>";
}

void collection_response(std::string& x, std::string_view href, std::string_view name, int64_t mtime_ms,
                         std::string_view extra)
{
    response_open(x, "D", href);
    text_to(x, "D", "displayname", name);
    x += "<D:resourcetype><D:collection/></D:resourcetype>";
    if (mtime_ms > 0)
        text_to(x, "D", "getlastmodified", http_date_ms(mtime_ms));
    x += extra;
    response_close_ok(x, "D");
}

void file_response(std::string& x, std::string_view href, std::string_view name, uint64_t size,
                   std::string_view content_type, std::string_view etag, int64_t mtime_ms, std::string_view extra)
{
    response_open(x, "D", href);
    text_to(x, "D", "displayname", name);
    x += "<D:resourcetype/>";
    text_to(x, "D", "getcontentlength", std::to_string(size));
    text_to(x, "D", "getcontenttype", content_type.empty() ? std::string_view("application/octet-stream") : content_type);
    text_to(x, "D", "getetag", "\"" + std::string(etag) + "\"");
    text_to(x, "D", "getlastmodified", http_date_ms(mtime_ms));
    text_to(x, "D", "creationdate", iso8601_ms(mtime_ms));
    x += extra;
    response_close_ok(x, "D");
}

std::string element(std::string_view ns, std::string_view name, std::string_view inner, std::string_view prefix)
{
    const std::string q = prefix.empty() ? "x:" + std::string(name) : std::string(prefix) + ":" + std::string(name);
    const std::string decl = prefix.empty() ? " xmlns:x=\"" + xml::escape(ns) + "\"" : std::string();
    return inner.empty() ? "<" + q + decl + "/>" : "<" + q + decl + ">" + std::string(inner) + "</" + q + ">";
}

std::string href(std::string_view prefix, std::string_view path)
{
    const std::string p(prefix);
    return "<" + p + ":href>" + xml::escape(path) + "</" + p + ":href>";
}

std::string http_date_ms(int64_t ms)
{
    return http_date_of(ms >= 0 ? ms / 1000 : (ms - 999) / 1000);
}

std::string iso8601_ms(int64_t ms)
{
    const std::time_t t = static_cast<std::time_t>(ms >= 0 ? ms / 1000 : (ms - 999) / 1000);
    std::tm tm{};
    ::gmtime_r(&t, &tm);
    char buf[32];
    const int n = std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900,
                                tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec,
                                static_cast<int>(((ms % 1000) + 1000) % 1000));
    return std::string(buf, n > 0 ? static_cast<size_t>(n) : 0);
}

bool asked_props(const xml::node* parent, std::vector<prop_name>& out)
{
    out.clear();
    const xml::node* p = parent ? parent->child("prop", "DAV:") : nullptr;
    if (!p)
        return false;
    for (const auto& k : p->kids)
        if (out.size() < 64 &&
            std::none_of(out.begin(), out.end(), [&](const prop_name& n) { return n.ns == k.ns && n.name == k.name; }))
            out.push_back({k.ns, k.name});
    return true;
}

}   // namespace socketley::http::dav
