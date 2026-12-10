#include "dav_xml.h"

#include <algorithm>
#include <charconv>
#include <initializer_list>

#include "conditional.h"
#include "../util/civil_time.h"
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

// The pieces after `x`, each but the first after `prefix` and a colon: tags written in place, no string made for them.
static void tags(std::string& x, std::string_view prefix, std::initializer_list<std::string_view> pieces)
{
    bool first = true;
    for (const std::string_view s : pieces)
    {
        if (!first)
        {
            x += prefix;
            x += ':';
        }
        x += s;
        first = false;
    }
}

void response_open(std::string& x, std::string_view prefix, std::string_view href)
{
    tags(x, prefix, {"<", "response><", "href>"});
    xml::escape_to(x, href);
    tags(x, prefix, {"</", "href><", "propstat><", "prop>"});
}

void response_close_ok(std::string& x, std::string_view prefix)
{
    tags(x, prefix, {"</", "prop><", "status>HTTP/1.1 200 OK</", "status></", "propstat></", "response>"});
}

// 2006-01-02T15:04:05.000Z of a time in UTC ms, after `x`.
static void iso8601_append(std::string& x, int64_t ms)
{
    const civil::utc_fields f = civil::utc_of(ms);
    if (f.year < 0 || f.year > 9999)
    {
        x += civil::iso8601_of(ms);
        return;
    }
    char b[24];
    const auto two = [&b](int at, unsigned v)
    {
        b[at] = static_cast<char>('0' + v / 10);
        b[at + 1] = static_cast<char>('0' + v % 10);
    };
    const auto y = static_cast<unsigned>(f.year);
    two(0, y / 100);
    two(2, y % 100);
    b[4] = '-';
    two(5, f.month);
    b[7] = '-';
    two(8, f.day);
    b[10] = 'T';
    two(11, f.hour);
    b[13] = ':';
    two(14, f.minute);
    b[16] = ':';
    two(17, f.second);
    b[19] = '.';
    b[20] = static_cast<char>('0' + f.milli / 100);
    two(21, f.milli % 100);
    b[23] = 'Z';
    x.append(b, sizeof b);
}

void collection_response(std::string& x, std::string_view href, std::string_view name, int64_t mtime_ms,
                         std::string_view extra)
{
    response_open(x, "D", href);
    text_to(x, "D", "displayname", name);
    x += "<D:resourcetype><D:collection/></D:resourcetype>";
    if (mtime_ms > 0)
    {
        x += "<D:getlastmodified>";
        http_date_append(x, mtime_ms / 1000);
        x += "</D:getlastmodified>";
    }
    x += extra;
    response_close_ok(x, "D");
}

void file_response(std::string& x, std::string_view href, std::string_view name, uint64_t size,
                   std::string_view content_type, std::string_view etag, int64_t mtime_ms, std::string_view extra)
{
    response_open(x, "D", href);
    text_to(x, "D", "displayname", name);
    x += "<D:resourcetype/>";
    char digits[24];
    const auto len = std::to_chars(digits, digits + sizeof digits, size).ptr - digits;
    text_to(x, "D", "getcontentlength", std::string_view(digits, static_cast<size_t>(len)));
    text_to(x, "D", "getcontenttype", content_type.empty() ? std::string_view("application/octet-stream") : content_type);
    // The tag's quotes as references, as the text "\"etag\"" escaped writes them.
    x += "<D:getetag>&quot;";
    xml::escape_to(x, etag);
    x += "&quot;</D:getetag><D:getlastmodified>";
    http_date_append(x, mtime_ms >= 0 ? mtime_ms / 1000 : (mtime_ms - 999) / 1000);
    x += "</D:getlastmodified><D:creationdate>";
    iso8601_append(x, mtime_ms);
    x += "</D:creationdate>";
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
    std::string out;
    iso8601_append(out, ms);
    return out;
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
