#include "portmap_upnp.h"

#include <charconv>

#include "../util/text_list.h"
#include "../util/xml_doc.h"

namespace socketley::portmap::upnp
{

namespace
{

// Every element named `name` under `n`, whatever its namespace: routers differ in which they declare.
void each(const xml::node& n, std::string_view name, const auto& f)
{
    for (const xml::node& k : n.kids)
    {
        if (k.name == name)
            f(k);
        each(k, name, f);
    }
}

std::string_view text_of(const xml::node& n, std::string_view name)
{
    for (const xml::node& k : n.kids)
        if (k.name == name)
            return trim_blanks(k.text);
    return {};
}

int rank(std::string_view type)
{
    if (type == "urn:schemas-upnp-org:service:WANIPConnection:2")
        return 3;
    if (type == "urn:schemas-upnp-org:service:WANIPConnection:1")
        return 2;
    if (type == "urn:schemas-upnp-org:service:WANPPPConnection:1")
        return 1;
    return 0;
}

}   // namespace

bool find_service(std::string_view description, service& out)
{
    out = service{};
    if (description.size() > max_description)
        return false;
    xml::node root;
    if (!xml::reader(description).document(root))
        return false;
    out.url_base = std::string(text_of(root, "URLBase"));
    int best = 0;
    each(root, "service", [&](const xml::node& s) {
        const std::string_view type = text_of(s, "serviceType"), control = text_of(s, "controlURL");
        if (rank(type) > best && !control.empty())
        {
            best = rank(type);
            out.type = std::string(type);
            out.control = std::string(control);
        }
    });
    return best > 0;
}

std::string control_url(std::string_view description_url, const service& s)
{
    if (s.control.starts_with("http://"))
        return s.control;
    // Joined to the base's scheme and host: URLBase where the description gives one, else its own URL.
    std::string_view base = s.url_base.starts_with("http://") ? std::string_view(s.url_base) : description_url;
    const size_t host = base.find("://");
    if (host == std::string_view::npos)
        return {};
    const size_t path = base.find('/', host + 3);
    std::string out(base.substr(0, path));
    if (!s.control.starts_with("/"))
        out += '/';
    return out + s.control;
}

void call(std::string_view authority, std::string_view path, std::string_view service_type, std::string_view action,
          std::initializer_list<std::pair<std::string_view, std::string_view>> args, std::string& head, std::string& body)
{
    body = "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
           "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:" +
           std::string(action) + " xmlns:u=\"" + std::string(service_type) + "\">";
    for (const auto& [name, value] : args)
    {
        body += "<" + std::string(name) + ">";
        xml::escape_to(body, value);
        body += "</" + std::string(name) + ">";
    }
    body += "</u:" + std::string(action) + "></s:Body></s:Envelope>\r\n";
    head = "POST " + std::string(path) + " HTTP/1.1\r\nHost: " + std::string(authority) +
           "\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"" + std::string(service_type) + "#" +
           std::string(action) + "\"\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
}

bool answer_value(std::string_view body, std::string_view name, std::string& out)
{
    if (body.size() > max_answer)
        return false;
    xml::node root;
    if (!xml::reader(body).document(root))
        return false;
    bool found = false;
    each(root, name, [&](const xml::node& n) {
        if (!found)
        {
            out = std::string(trim_blanks(n.text));
            found = true;
        }
    });
    return found;
}

int fault_code(std::string_view body)
{
    std::string code;
    if (!answer_value(body, "errorCode", code))
        return 0;
    int n = 0;
    const auto [end, ec] = std::from_chars(code.data(), code.data() + code.size(), n);
    return ec == std::errc{} && end == code.data() + code.size() && n > 0 ? n : 0;
}

}   // namespace socketley::portmap::upnp
