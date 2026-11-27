#include "nat_behavior.h"

#include <cstring>
#include <vector>

#include <netinet/in.h>

namespace socketley::nat
{

namespace
{

// The address alone, without the port, as bytes: four for IPv4, sixteen for IPv6.
std::string address_of(const sockaddr_storage& s)
{
    if (s.ss_family == AF_INET)
        return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(s).sin_addr), 4);
    if (s.ss_family == AF_INET6)
        return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6&>(s).sin6_addr), 16);
    return {};
}

uint16_t port_of(const sockaddr_storage& s)
{
    if (s.ss_family == AF_INET)
        return ntohs(reinterpret_cast<const sockaddr_in&>(s).sin_port);
    if (s.ss_family == AF_INET6)
        return ntohs(reinterpret_cast<const sockaddr_in6&>(s).sin6_port);
    return 0;
}

std::string endpoint_of(const sockaddr_storage& s)
{
    const uint16_t p = port_of(s);
    return address_of(s) + std::string(reinterpret_cast<const char*>(&p), 2);
}

}   // namespace

verdict classify(std::span<const observation> all, std::span<const sockaddr_storage> own)
{
    verdict v;
    // One family judged, IPv4 where there is any: a machine's IPv6 address is another address, not another mapping.
    std::vector<observation> seen;
    for (const int family : {AF_INET, AF_INET6})
        if (seen.empty())
            for (const observation& o : all)
                if (o.mapped.ss_family == family && o.server.ss_family == family)
                    seen.push_back(o);
    if (seen.empty())
    {
        v.why = "nothing asked yet";
        return v;
    }
    std::vector<std::string> servers;
    bool all_same = true, preserved = true, mine = false;
    const std::string first = endpoint_of(seen.front().mapped);
    v.family = seen.front().mapped.ss_family;
    for (const observation& o : seen)
    {
        const std::string a = address_of(o.server);
        bool known = false;
        for (const std::string& s : servers)
            known = known || s == a;
        if (!known)
            servers.push_back(a);
        all_same = all_same && endpoint_of(o.mapped) == first;
        preserved = preserved && port_of(o.mapped) == o.local_port;
        for (const sockaddr_storage& m : own)
            mine = mine || address_of(m) == address_of(o.mapped);
    }
    v.servers = static_cast<unsigned>(servers.size());
    v.port_preserved = preserved;
    if (mine && all_same)
    {
        v.map = mapping::none;
        v.why = "the address seen is this machine's own";
    }
    else if (!all_same)
    {
        // The same server address seeing two ports (to two of its ports) maps by port as well; else by address.
        bool by_port = false;
        for (size_t i = 0; i < seen.size(); ++i)
            for (size_t j = i + 1; j < seen.size(); ++j)
                if (address_of(seen[i].server) == address_of(seen[j].server) &&
                    endpoint_of(seen[i].mapped) != endpoint_of(seen[j].mapped))
                    by_port = true;
        v.map = by_port ? mapping::address_and_port_dependent : mapping::address_dependent;
        v.why = by_port ? "one server address saw two ports" : "two server addresses saw two different ports";
    }
    else if (servers.size() >= 2)
    {
        v.map = mapping::endpoint_independent;
        v.why = std::to_string(servers.size()) + " server addresses saw the same address and port";
    }
    else
        v.why = "one server address asked, which cannot tell a NAT that maps by address from one that does not";
    for (const observation& o : seen)
        if (o.filtering_asked)
            v.filter = o.other_address_and_port_answered ? filtering::endpoint_independent
                       : o.other_port_answered           ? filtering::address_dependent
                                                         : filtering::address_and_port_dependent;
    return v;
}

const char* name_of(mapping m)
{
    switch (m)
    {
        case mapping::none: return "none";
        case mapping::endpoint_independent: return "endpoint-independent";
        case mapping::address_dependent: return "address-dependent";
        case mapping::address_and_port_dependent: return "address-and-port-dependent";
        default: return "unknown";
    }
}

const char* name_of(filtering f)
{
    switch (f)
    {
        case filtering::endpoint_independent: return "endpoint-independent";
        case filtering::address_dependent: return "address-dependent";
        case filtering::address_and_port_dependent: return "address-and-port-dependent";
        default: return "unknown";
    }
}

}   // namespace socketley::nat
