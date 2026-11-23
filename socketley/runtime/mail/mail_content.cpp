#include "mail_content.h"

#include "mail_mime.h"
#include "../../shared/util/ascii.h"

namespace socketley::mail
{

namespace
{

bool listed(std::string_view list, std::string_view ext)
{
    if (list == "default")
        list = default_refused_attachments;
    for (std::string_view rest = list; !rest.empty();)
    {
        const size_t comma = rest.find(',');
        std::string_view one = rest.substr(0, comma);
        rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
        while (!one.empty() && (one.front() == ' ' || one.front() == '.'))
            one.remove_prefix(1);
        while (!one.empty() && one.back() == ' ')
            one.remove_suffix(1);
        if (!one.empty() && socketley::ascii::iequals(one, ext))
            return true;
    }
    return false;
}

std::string first_refused(const mime::part& p, std::string_view list, int depth)
{
    if (depth > 32)
        return {};
    for (const auto& c : p.children)
        if (std::string n = first_refused(c, list, depth + 1); !n.empty())
            return n;
    std::string name = mime::param(p.disposition_params, "filename");
    if (name.empty())
        name = mime::param(p.params, "name");
    name = mime::decode_words(name);
    while (!name.empty() && (name.back() == '.' || name.back() == ' '))
        name.pop_back();
    const size_t dot = name.rfind('.');
    if (dot == std::string::npos || dot + 1 == name.size())
        return {};
    return listed(list, std::string_view(name).substr(dot + 1)) ? name : std::string();
}

}   // namespace

std::string refused_attachment(std::string_view msg, std::string_view list)
{
    if (list.empty() || list == "none")
        return {};
    return first_refused(mime::parse(msg), list, 0);
}

}   // namespace socketley::mail
