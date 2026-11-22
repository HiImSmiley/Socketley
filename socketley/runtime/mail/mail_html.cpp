#include "mail_html.h"

#include <algorithm>
#include <utility>

#include "../../shared/util/ascii.h"
#include "../../shared/util/xml_doc.h"

namespace socketley::mail::html
{

bool reference(std::string_view h, size_t at, std::string& out, size_t& len)
{
    const size_t semi = h.find(';', at);
    if (at >= h.size() || h[at] != '&' || semi == std::string_view::npos || semi - at > 10)
        return false;
    const std::string_view ref = h.substr(at, semi - at + 1);
    // HTML's own names mail uses often, which XML lacks.
    static constexpr std::pair<std::string_view, std::string_view> names[] = {
        {"&nbsp;", " "}, {"&#39;", "'"}, {"&ndash;", "\xE2\x80\x93"}, {"&mdash;", "\xE2\x80\x94"},
        {"&hellip;", "\xE2\x80\xA6"}, {"&euro;", "\xE2\x82\xAC"}, {"&copy;", "\xC2\xA9"}, {"&reg;", "\xC2\xAE"},
        {"&laquo;", "\xC2\xAB"}, {"&raquo;", "\xC2\xBB"}, {"&lsquo;", "\xE2\x80\x98"}, {"&rsquo;", "\xE2\x80\x99"},
        {"&ldquo;", "\xE2\x80\x9C"}, {"&rdquo;", "\xE2\x80\x9D"}, {"&auml;", "\xC3\xA4"}, {"&ouml;", "\xC3\xB6"},
        {"&uuml;", "\xC3\xBC"}, {"&Auml;", "\xC3\x84"}, {"&Ouml;", "\xC3\x96"}, {"&Uuml;", "\xC3\x9C"},
        {"&szlig;", "\xC3\x9F"}, {"&eacute;", "\xC3\xA9"}, {"&egrave;", "\xC3\xA8"}};
    for (const auto& [n, t] : names)
        if (ref == n)
        {
            out.assign(t);
            len = ref.size();
            return true;
        }
    if (!socketley::xml::unescape(ref, out))
        return false;
    len = ref.size();
    return true;
}

std::string text(std::string_view h)
{
    std::string out;
    out.reserve(h.size());
    std::string ref;
    for (size_t i = 0; i < h.size();)
    {
        if (h[i] == '<')
        {
            const size_t close = h.find('>', i);
            if (close == std::string_view::npos)
                break;
            std::string tag(h.substr(i + 1, std::min<size_t>(close - i - 1, 7)));
            socketley::ascii::lower_in_place(tag);
            size_t next = close + 1;
            for (const std::string_view skip : {std::string_view("style"), std::string_view("script")})
                if (tag.starts_with(skip))
                {
                    // Its closing tag, in any case, found where it lies rather than in a lowered copy of the rest.
                    size_t end = h.find("</", close);
                    while (end != std::string_view::npos &&
                           !socketley::ascii::iequals(h.substr(end + 2, skip.size()), skip))
                        end = h.find("</", end + 2);
                    next = end == std::string_view::npos ? h.size() : end;
                }
            out += ' ';
            i = next;
            continue;
        }
        size_t len = 0;
        if (h[i] == '&' && reference(h, i, ref, len))
        {
            out += ref;
            i += len;
            continue;
        }
        out += h[i++];
    }
    return out;
}

}   // namespace socketley::mail::html
