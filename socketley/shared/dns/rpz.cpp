#include "rpz.h"

#include "wire.h"

#include <arpa/inet.h>
#include <sys/socket.h>

#include <map>

namespace socketley::dns::rpz
{

namespace
{

// The labels of a wire name joined by dots, no trailing dot.
std::string dotted(std::string_view wire)
{
    std::string t;
    for (size_t at = 0; at < wire.size() && wire[at];)
    {
        const uint8_t l = static_cast<uint8_t>(wire[at]);
        if (!t.empty())
            t += '.';
        t.append(wire.substr(at + 1, l));
        at += 1 + l;
    }
    return t;
}

bool ends_in_label(std::string_view text, std::string_view label)
{
    return text == label || (text.size() > label.size() && text.ends_with(label) &&
                             text[text.size() - label.size() - 1] == '.');
}

// Whether `name` is below `zone` (both wire), the cut on a label's start.
bool below(std::string_view name, std::string_view zone)
{
    if (name.size() <= zone.size() || !name.ends_with(zone))
        return false;
    for (size_t at = 0; at < name.size() && name[at];)
    {
        at += 1 + static_cast<uint8_t>(name[at]);
        if (name.size() - at == zone.size())
            return true;
    }
    return false;
}

struct owner_rules
{
    std::string action;            // the CNAME action's rule suffix, or empty
    bool allow{false};
    std::string a, aaaa;           // the first address of each family
    uint64_t extra{0};
};

}   // namespace

std::string to_list(std::string_view origin, const std::vector<xfr::record>& records, counts& c)
{
    // By owner, in the order first seen, so an owner's records make one decision.
    std::map<std::string, owner_rules> by;
    std::vector<std::string> order;
    for (const auto& r : records)
    {
        if (!below(r.owner, origin))
            continue;   // the apex (SOA, NS) and anything outside the zone
        const std::string rel = dotted(std::string_view(r.owner).substr(0, r.owner.size() - origin.size()));
        if (ends_in_label(rel, "rpz-ip") || ends_in_label(rel, "rpz-nsdname") || ends_in_label(rel, "rpz-nsip") ||
            ends_in_label(rel, "rpz-client-ip"))
        {
            ++c.unsupported;
            continue;
        }
        auto [it, fresh] = by.try_emplace(rel);
        if (fresh)
            order.push_back(rel);
        owner_rules& o = it->second;
        if (r.type == type::CNAME)
        {
            const std::string_view t = r.rdata;
            if (t == std::string_view("\0", 1))
                o.action = "$dnsrewrite=NXDOMAIN";
            else if (t == std::string_view("\x01*\0", 3))
                o.action = "$dnsrewrite=NOERROR";
            else if (t == std::string_view("\x0crpz-passthru\0", 14))
                o.allow = true;
            else if (t == std::string_view("\x08rpz-drop\0", 10))
                o.action = "$dnsrewrite=DROP";
            else if (t == std::string_view("\x0crpz-tcp-only\0", 14))
                o.action = "$dnsrewrite=TCP-ONLY";
            else
                ++c.unsupported;   // local data that names another name
        }
        else if (r.type == type::A && r.rdata.size() == 4)
        {
            char buf[INET_ADDRSTRLEN];
            if (o.a.empty() && ::inet_ntop(AF_INET, r.rdata.data(), buf, sizeof buf))
                o.a = buf;
            else
                ++o.extra;
        }
        else if (r.type == type::AAAA && r.rdata.size() == 16)
        {
            char buf[INET6_ADDRSTRLEN];
            if (o.aaaa.empty() && ::inet_ntop(AF_INET6, r.rdata.data(), buf, sizeof buf))
                o.aaaa = buf;
            else
                ++o.extra;
        }
        else
            ++c.unsupported;
    }
    std::string out;
    for (const std::string& rel : order)
    {
        const owner_rules& o = by[rel];
        // `*.name` is every name below it; a name alone is itself.
        const std::string pattern = rel.starts_with("*.") ? rel : "|" + rel + "^";
        c.unsupported += o.extra;
        if (o.allow)
        {
            out += "@@" + pattern + "\n";
            ++c.rules;
            continue;
        }
        if (!o.action.empty())
        {
            out += pattern + o.action + "\n";
            ++c.rules;
            continue;
        }
        if (o.a.empty() && o.aaaa.empty())
            continue;
        // Local data: the name answered with its addresses, and NODATA for every other type it holds none of.
        std::string others = "~";
        if (!o.a.empty())
        {
            out += pattern + "$dnstype=A,dnsrewrite=NOERROR;A;" + o.a + "\n";
            others += "A";
        }
        if (!o.aaaa.empty())
        {
            out += pattern + "$dnstype=AAAA,dnsrewrite=NOERROR;AAAA;" + o.aaaa + "\n";
            others += others.size() > 1 ? "|~AAAA" : "AAAA";
        }
        out += pattern + "$dnstype=" + others + ",dnsrewrite=NOERROR\n";
        c.rules += 2 + (!o.a.empty() && !o.aaaa.empty());
    }
    return out;
}

}   // namespace socketley::dns::rpz
