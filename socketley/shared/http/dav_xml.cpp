#include "dav_xml.h"
#include "../util/string_fill.h"

#include <algorithm>
#include <charconv>
#include <cstring>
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

namespace
{

char* two(char* p, unsigned v)
{
    p[0] = static_cast<char>('0' + v / 10);
    p[1] = static_cast<char>('0' + v % 10);
    return p + 2;
}

char* put(char* p, std::string_view s)
{
    // An empty view may hold no pointer at all, and memcpy from null is undefined even for no bytes.
    if (!s.empty())
        std::memcpy(p, s.data(), s.size());
    return p + s.size();
}

// 2006-01-02T15:04:05.000Z, 24 bytes, of a year 0..9999.
constexpr size_t iso8601_len = 24;
char* iso8601_at(char* p, const civil::utc_fields& f)
{
    const auto y = static_cast<unsigned>(f.year);
    p = two(two(p, y / 100), y % 100);
    *p++ = '-';
    p = two(p, f.month);
    *p++ = '-';
    p = two(p, f.day);
    *p++ = 'T';
    p = two(p, f.hour);
    *p++ = ':';
    p = two(p, f.minute);
    *p++ = ':';
    p = two(p, f.second);
    *p++ = '.';
    *p++ = static_cast<char>('0' + f.milli / 100);
    p = two(p, f.milli % 100);
    *p++ = 'Z';
    return p;
}

// Mon, 02 Jan 2006 15:04:05 GMT, 29 bytes, of a year 0..9999: http_date_append's text from fields already made.
constexpr size_t http_date_len = 29;
char* http_date_at(char* p, const civil::utc_fields& f)
{
    static constexpr char days[] = "SunMonTueWedThuFriSat";
    static constexpr char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const auto y = static_cast<unsigned>(f.year);
    std::memcpy(p, days + 3 * f.weekday, 3);
    p[3] = ',';
    p[4] = ' ';
    p = two(p + 5, f.day);
    *p++ = ' ';
    std::memcpy(p, months + 3 * (f.month - 1), 3);
    p[3] = ' ';
    p = two(two(p + 4, y / 100), y % 100);
    *p++ = ' ';
    p = two(p, f.hour);
    *p++ = ':';
    p = two(p, f.minute);
    *p++ = ':';
    p = two(p, f.second);
    return put(p, " GMT");
}

bool four_digits(const civil::utc_fields& f)
{
    return f.year >= 0 && f.year <= 9999;
}

bool plain(std::string_view s)
{
    return xml::first_special(s.data(), s.size()) == s.size();
}

}   // namespace

// 2006-01-02T15:04:05.000Z of a time in UTC ms, after `x`.
static void iso8601_append(std::string& x, int64_t ms)
{
    const civil::utc_fields f = civil::utc_of(ms);
    if (!four_digits(f))
    {
        x += civil::iso8601_of(ms);
        return;
    }
    char b[iso8601_len];
    iso8601_at(b, f);
    x.append(b, sizeof b);
}

// The piecewise writers, for an entry with a byte to escape or a year outside 0..9999.
static void collection_response_slow(std::string& x, std::string_view href, std::string_view name, int64_t mtime_ms,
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

static void file_response_slow(std::string& x, std::string_view href, std::string_view name, std::string_view size,
                               std::string_view content_type, std::string_view etag, int64_t mtime_ms,
                               std::string_view extra)
{
    response_open(x, "D", href);
    text_to(x, "D", "displayname", name);
    x += "<D:resourcetype/>";
    text_to(x, "D", "getcontentlength", size);
    text_to(x, "D", "getcontenttype", content_type);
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

namespace
{
constexpr std::string_view r_open = "<D:response><D:href>", r_name = "</D:href><D:propstat><D:prop><D:displayname>",
                           r_close = "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                           c_type = "</D:displayname><D:resourcetype><D:collection/></D:resourcetype>",
                           c_mod = "<D:getlastmodified>", c_mod_end = "</D:getlastmodified>",
                           f_len = "</D:displayname><D:resourcetype/><D:getcontentlength>",
                           f_type = "</D:getcontentlength><D:getcontenttype>",
                           f_etag = "</D:getcontenttype><D:getetag>&quot;",
                           f_mod = "&quot;</D:getetag><D:getlastmodified>",
                           f_created = "</D:getlastmodified><D:creationdate>", f_end = "</D:creationdate>";
}   // namespace

// A PROPFIND lists hundreds of these: an entry whose texts need no escape is sized once and written through a pointer.
void collection_response(std::string& x, std::string_view href, std::string_view name, int64_t mtime_ms,
                         std::string_view extra)
{
    const civil::utc_fields f = civil::utc_of(mtime_ms > 0 ? mtime_ms : 0);
    if (!four_digits(f) || !plain(href) || !plain(name))
    {
        collection_response_slow(x, href, name, mtime_ms, extra);
        return;
    }
    const size_t dated = mtime_ms > 0 ? c_mod.size() + http_date_len + c_mod_end.size() : 0;
    const size_t n = r_open.size() + href.size() + r_name.size() + name.size() + c_type.size() + dated + extra.size() +
                     r_close.size();
    socketley::string_fill(x, x.size() + n, [&](char* b, size_t len)
    {
        char* p = put(put(put(put(b + len - n, r_open), href), r_name), name);
        p = put(p, c_type);
        if (mtime_ms > 0)
            p = put(http_date_at(put(p, c_mod), f), c_mod_end);
        put(put(p, extra), r_close);
        return len;
    });
}

void file_response(std::string& x, std::string_view href, std::string_view name, uint64_t size,
                   std::string_view content_type, std::string_view etag, int64_t mtime_ms, std::string_view extra)
{
    const std::string_view type = content_type.empty() ? std::string_view("application/octet-stream") : content_type;
    char digits[24];
    const std::string_view len(digits, static_cast<size_t>(std::to_chars(digits, digits + sizeof digits, size).ptr - digits));
    const civil::utc_fields f = civil::utc_of(mtime_ms);
    if (!four_digits(f) || !plain(href) || !plain(name) || !plain(type) || !plain(etag))
    {
        file_response_slow(x, href, name, len, type, etag, mtime_ms, extra);
        return;
    }
    const size_t n = r_open.size() + href.size() + r_name.size() + name.size() + f_len.size() + len.size() + f_type.size() +
                     type.size() + f_etag.size() + etag.size() + f_mod.size() + http_date_len + f_created.size() +
                     iso8601_len + f_end.size() + extra.size() + r_close.size();
    socketley::string_fill(x, x.size() + n, [&](char* b, size_t total)
    {
        char* p = put(put(put(put(b + total - n, r_open), href), r_name), name);
        p = put(put(put(put(put(put(p, f_len), len), f_type), type), f_etag), etag);
        p = iso8601_at(put(http_date_at(put(p, f_mod), f), f_created), f);
        put(put(put(p, f_end), extra), r_close);
        return total;
    });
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
