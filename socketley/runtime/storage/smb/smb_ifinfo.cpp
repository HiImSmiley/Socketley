#include "smb_ifinfo.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>

#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <string_view>
#include <vector>

namespace socketley::storage::smb
{

namespace
{

void put32(std::string& o, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        o += static_cast<char>((v >> (8 * i)) & 0xff);
}

void put64(std::string& o, uint64_t v)
{
    put32(o, static_cast<uint32_t>(v));
    put32(o, static_cast<uint32_t>(v >> 32));
}

// The link's speed in bit/s, as /sys/class/net/<if>/speed says it in Mbit/s.
uint64_t speed_of(const char* ifname)
{
    char path[128];
    std::snprintf(path, sizeof path, "/sys/class/net/%s/speed", ifname);
    long mbit = 0;
    if (FILE* f = std::fopen(path, "r"))
    {
        if (std::fscanf(f, "%ld", &mbit) != 1)
            mbit = 0;
        std::fclose(f);
    }
    return static_cast<uint64_t>(mbit > 0 ? mbit : 1000) * 1000000ull;
}

// More than one receive queue: the interface spreads its packets over cores (RSS).
bool rss_of(const char* ifname)
{
    char path[128];
    std::snprintf(path, sizeof path, "/sys/class/net/%s/queues", ifname);
    DIR* d = ::opendir(path);
    if (!d)
        return false;
    int rx = 0;
    while (const dirent* e = ::readdir(d))
        if (std::string_view(e->d_name).starts_with("rx-"))
            ++rx;
    ::closedir(d);
    return rx > 1;
}

}   // namespace

std::string network_interface_info(const std::string& bound)
{
    ifaddrs* all = nullptr;
    if (::getifaddrs(&all) != 0)
        return {};
    // Every address for a listener on all of them; a named one alone, loopback too, since the operator chose it.
    const bool any = bound.empty() || bound == "0.0.0.0" || bound == "::";
    std::vector<std::string> entries;
    for (const ifaddrs* a = all; a; a = a->ifa_next)
    {
        if (!a->ifa_addr || !(a->ifa_flags & IFF_UP) || (any && (a->ifa_flags & IFF_LOOPBACK)))
            continue;
        const int family = a->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6)
            continue;
        char text[INET6_ADDRSTRLEN] = {};
        std::string sockaddr_storage(128, '\0');
        if (family == AF_INET)
        {
            const auto* in = reinterpret_cast<const sockaddr_in*>(a->ifa_addr);
            ::inet_ntop(AF_INET, &in->sin_addr, text, sizeof text);
            // SOCKADDR_IN: family, port 0, the address.
            sockaddr_storage[0] = static_cast<char>(AF_INET & 0xff);
            std::memcpy(sockaddr_storage.data() + 4, &in->sin_addr, 4);
        }
        else
        {
            const auto* in6 = reinterpret_cast<const sockaddr_in6*>(a->ifa_addr);
            if (IN6_IS_ADDR_LINKLOCAL(&in6->sin6_addr))
                continue;
            ::inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof text);
            // SOCKADDR_IN6: family 0x17 (Windows' AF_INET6), port, flow info, the address, scope.
            sockaddr_storage[0] = 0x17;
            std::memcpy(sockaddr_storage.data() + 8, &in6->sin6_addr, 16);
        }
        if (!any && bound != text)
            continue;
        std::string e;
        put32(e, 0);   // Next, set below
        put32(e, ::if_nametoindex(a->ifa_name));
        put32(e, rss_of(a->ifa_name) ? 1u : 0u);
        put32(e, 0);
        put64(e, speed_of(a->ifa_name));
        e += sockaddr_storage;
        entries.push_back(std::move(e));
    }
    ::freeifaddrs(all);
    std::string out;
    for (size_t i = 0; i < entries.size(); ++i)
    {
        std::string& e = entries[i];
        // Next: the size of an entry, except for the last.
        if (i + 1 < entries.size())
            e[0] = static_cast<char>(152);
        out += e;
    }
    return out;
}

}   // namespace socketley::storage::smb
