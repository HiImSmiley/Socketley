#include "ssdp.h"

#include "../util/ascii.h"
#include "../util/text_list.h"

namespace socketley::ssdp
{

std::string search(std::string_view target, int mx)
{
    return "M-SEARCH * HTTP/1.1\r\nHOST: " + std::string(group) + ":" + std::to_string(port) +
           "\r\nMAN: \"ssdp:discover\"\r\nMX: " + std::to_string(mx) + "\r\nST: " + std::string(target) + "\r\n\r\n";
}

bool parse(std::string_view d, answer& out)
{
    out = answer{};
    if (d.size() > max_answer)
        return false;
    size_t eol = d.find("\r\n");
    if (eol == std::string_view::npos)
        return false;
    // "HTTP/1.1 200 OK"; a NOTIFY or an M-SEARCH of another host's is no answer.
    const std::string_view status = d.substr(0, eol);
    if (!status.starts_with("HTTP/1.") || status.size() < 12 || status.substr(8, 5) != " 200 ")
        return false;
    size_t at = eol + 2;
    while (at < d.size())
    {
        eol = d.find("\r\n", at);
        const std::string_view line = d.substr(at, eol == std::string_view::npos ? std::string_view::npos : eol - at);
        if (line.empty())
            break;
        if (const size_t colon = line.find(':'); colon != std::string_view::npos)
        {
            const std::string_view name = line.substr(0, colon), value = trim_blanks(line.substr(colon + 1));
            if (ascii::iequals(name, "location"))
                out.location = std::string(value);
            else if (ascii::iequals(name, "st"))
                out.st = std::string(value);
            else if (ascii::iequals(name, "usn"))
                out.usn = std::string(value);
        }
        if (eol == std::string_view::npos)
            break;
        at = eol + 2;
    }
    // Nothing a URL could not hold: a control byte or a blank in it is no place to fetch from.
    for (const char c : out.location)
        if (static_cast<unsigned char>(c) <= 0x20 || c == 0x7f)
            return false;
    return !out.location.empty();
}

}   // namespace socketley::ssdp
