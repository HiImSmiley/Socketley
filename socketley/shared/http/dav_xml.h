#pragma once
// The XML WebDAV answers are written in (RFC 4918), for every runtime that speaks it: storage's /~dav/ and mail's
// CalDAV and CardDAV. A multistatus is a run of responses, each an href and a propstat of properties; a property is
// an element in its namespace, its text escaped. Prefixes are the caller's ("D" storage, "d" mail).
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::xml
{
struct node;
}

namespace socketley::http::dav
{

// <P:name>v</P:name> with `v` escaped, appended to `x`.
void text_to(std::string& x, std::string_view prefix, std::string_view name, std::string_view v);

// <P:response><P:href>href</P:href><P:propstat><P:prop>, the properties to follow; and what closes one whose
// properties were all found.
void response_open(std::string& x, std::string_view prefix, std::string_view href);
void response_close_ok(std::string& x, std::string_view prefix);

// A collection's and a file's usual properties in a response of their own (storage's PROPFIND); `extra` more
// properties as they are (a lock discovery, an owner).
void collection_response(std::string& x, std::string_view href, std::string_view name, int64_t mtime_ms,
                         std::string_view extra = {});
void file_response(std::string& x, std::string_view href, std::string_view name, uint64_t size,
                   std::string_view content_type, std::string_view etag, int64_t mtime_ms, std::string_view extra = {});

// An element `name` of namespace `ns`, written with `prefix` when the document declares one for it, else declaring
// `ns` itself; empty-element form when `inner` is empty.
std::string element(std::string_view ns, std::string_view name, std::string_view inner, std::string_view prefix);
// <P:href>path</P:href>, the path escaped as XML (percent-encode it first).
std::string href(std::string_view prefix, std::string_view path);

// A property a request names, by its namespace and name.
struct prop_name
{
    std::string ns, name;
};
// The properties `parent`'s DAV:prop asks for, each once and at most 64 (each is rendered for every response, and a
// hundred of them over a thousand hrefs made gigabytes of answer); false where it has none.
bool asked_props(const xml::node* parent, std::vector<prop_name>& out);

// The dates a property is written in: RFC 1123 (getlastmodified) and ISO 8601 (creationdate), from ms since 1970.
std::string http_date_ms(int64_t ms);
std::string iso8601_ms(int64_t ms);

}   // namespace socketley::http::dav
