#pragma once
// Which page of another site may call a runtime from a browser (--origins, a comma list where `*` is any page), and
// the CORS header lines that say so: the one decision the db, mcp and the stream's --web make alike.
#include <string>
#include <string_view>
#include <vector>

namespace socketley::http::cors
{

// --origins as a list, `*` among it allowing any page.
struct origins
{
    std::vector<std::string> named;
    bool any{false};

    static origins parse(std::string_view list)
    {
        origins out;
        while (!list.empty())
        {
            const size_t comma = list.find(',');
            std::string_view o = list.substr(0, comma);
            list = comma == std::string_view::npos ? std::string_view{} : list.substr(comma + 1);
            while (!o.empty() && o.front() == ' ')
                o.remove_prefix(1);
            while (!o.empty() && o.back() == ' ')
                o.remove_suffix(1);
            if (o == "*")
                out.any = true;
            else if (!o.empty())
                out.named.emplace_back(o);
        }
        return out;
    }
};

struct answer
{
    // A request with no Origin is no browser's, and is let in.
    bool allowed{true};
    std::string headers;
};

// A named origin is answered as itself, with the browser's credentials when `credentials`; `*` lets any page in, never
// with them; any other is refused, its answer varying by origin all the same. `expose` names response headers a page
// may read.
inline answer decide(const origins& o, std::string_view origin, bool credentials, std::string_view expose = {})
{
    answer a;
    if (origin.empty())
        return a;
    const std::string exposed = expose.empty() ? std::string() : "Access-Control-Expose-Headers: " + std::string(expose) + "\r\n";
    for (const auto& n : o.named)
        if (n == origin)
        {
            a.headers = "Access-Control-Allow-Origin: " + std::string(origin) + "\r\n" +
                        (credentials ? "Access-Control-Allow-Credentials: true\r\n" : "") + exposed + "Vary: Origin\r\n";
            return a;
        }
    if (o.any)
    {
        a.headers = "Access-Control-Allow-Origin: *\r\n" + exposed;
        return a;
    }
    a.allowed = false;
    a.headers = "Vary: Origin\r\n";
    return a;
}

// The answer to a preflight's OPTIONS: the methods and request headers allowed, cached ten minutes.
inline std::string preflight(std::string_view methods, std::string_view headers)
{
    return "Access-Control-Allow-Methods: " + std::string(methods) + "\r\nAccess-Control-Allow-Headers: " +
           std::string(headers) + "\r\nAccess-Control-Max-Age: 600\r\n";
}

}   // namespace socketley::http::cors
