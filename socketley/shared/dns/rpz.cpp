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

// Whether every label of a wire name is letters, digits, '-' and '_', or the one sign of a wildcard.
bool plain_labels(std::string_view wire)
{
    for (size_t at = 0; at < wire.size() && wire[at];)
    {
        const uint8_t l = static_cast<uint8_t>(wire[at]);
        const std::string_view label = wire.substr(at + 1, l);
        if (label.size() != l)
            return false;
        if (label != "*")
            for (const char ch : label)
                if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'))
                    return false;
        at += 1 + l;
    }
    return true;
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

// An address trigger's owner, "<bits>.<the address's labels, last first>" (IPv6's "zz" for its run of zeros), as
// "address/bits"; empty when it does not read.
std::string address_of(std::string_view rel)
{
    std::vector<std::string_view> labels;
    for (std::string_view rest = rel; !rest.empty();)
    {
        const size_t dot = rest.find('.');
        labels.push_back(rest.substr(0, dot));
        rest = dot == std::string_view::npos ? std::string_view{} : rest.substr(dot + 1);
    }
    if (labels.size() < 2)
        return {};
    const std::string_view bits = labels[0];
    std::string addr;
    if (labels.size() == 5)
    {
        for (size_t i = labels.size() - 1; i >= 1; --i)
            addr += std::string(labels[i]) + (i > 1 ? "." : "");
    }
    else
    {
        for (size_t i = labels.size() - 1; i >= 1; --i)
            addr += (labels[i] == "zz" ? std::string() : std::string(labels[i])) + (i > 1 ? ":" : "");
        // "zz" stands for ::, a run the colons around it already give one of.
        if (const size_t z = addr.find(":::"); z != std::string::npos)
            addr.replace(z, 3, "::");
        if (addr.starts_with(":") && !addr.starts_with("::"))
            addr.insert(0, ":");
        if (addr.ends_with(":") && !addr.ends_with("::"))
            addr += ":";
    }
    return addr + "/" + std::string(bits);
}

// What a trigger owner is in a list's line: "@ip a/b", "@client a/b", "@nsip a/b", "@nsdname |name^" or a name's
// own pattern; empty for one that does not read.
std::string trigger_pattern(const std::string& rel)
{
    const auto strip = [&](std::string_view suffix) { return rel.substr(0, rel.size() - suffix.size() - 1); };
    if (ends_in_label(rel, "rpz-client-ip"))
        return address_of(strip("rpz-client-ip")).empty() ? std::string() : "@client " + address_of(strip("rpz-client-ip"));
    if (ends_in_label(rel, "rpz-nsip"))
        return address_of(strip("rpz-nsip")).empty() ? std::string() : "@nsip " + address_of(strip("rpz-nsip"));
    if (ends_in_label(rel, "rpz-ip"))
        return address_of(strip("rpz-ip")).empty() ? std::string() : "@ip " + address_of(strip("rpz-ip"));
    if (ends_in_label(rel, "rpz-nsdname"))
    {
        const std::string n = strip("rpz-nsdname");
        if (n.empty())
            return {};
        return "@nsdname " + (n.starts_with("*.") ? n : "|" + n + "^");
    }
    return rel.starts_with("*.") ? rel : "|" + rel + "^";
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
        const std::string_view rel_wire = std::string_view(r.owner).substr(0, r.owner.size() - origin.size());
        // The owner becomes a list's line: a label with a dot, a line end or a rule's own signs in it would be read
        // there as another name, another line or a modifier the feed never said.
        if (!plain_labels(rel_wire))
        {
            ++c.unsupported;
            continue;
        }
        const std::string rel = dotted(rel_wire);
        // An address or name-server trigger whose owner does not read is not taken.
        if ((ends_in_label(rel, "rpz-ip") || ends_in_label(rel, "rpz-client-ip") || ends_in_label(rel, "rpz-nsip") ||
             ends_in_label(rel, "rpz-nsdname")) &&
            trigger_pattern(rel).empty())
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
        // `*.name` is every name below it; a name alone is itself; a trigger of another kind its own line's head.
        const std::string pattern = trigger_pattern(rel);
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
