// Fuzz target: what the kernel answers over netlink as socketley reads it (socketley/shared/net/netlink_codec.h,
// rtnl.h, wg_netlink.h): a datagram of messages, each read as a link, an address, a route, the controller's family id,
// a WireGuard device's dump, and an error with its extended ACK.  The kernel is trusted, but a parser that walks past a
// length is a parser that walks past it for every answer of the next kernel too.
//
// The first input byte, when its low bit is set, reads every message into one device (a dump across messages);
// otherwise each message into a device of its own.
//
// Properties checked, beyond "did it crash":
//   * a message read is within the datagram, and the walk ends;
//   * every allowed address a device read holds has a family, a length within it and nothing past it;
//   * a dump read whole and read message by message into one device gives the same peers.
//
// WHAT THIS TARGET DOES NOT COVER: the requests built (test_netlink.cpp checks them against the kernel) and the socket.

#include "fuzz_common.h"
#include "shared/net/netlink_codec.h"
#include "shared/net/rtnl.h"
#include "shared/net/wg_netlink.h"

#include <string>
#include <vector>

namespace
{

namespace nl = socketley::netlink;
namespace wg = socketley::wg;
namespace rtnl = socketley::rtnl;

void check_device(const wg::device& d)
{
    for (const auto& p : d.peers)
        for (const auto& b : p.allowed)
            FUZZ_CHECK((b.family == AF_INET && b.bits <= 32) || (b.family == AF_INET6 && b.bits <= 128),
                       "an allowed address with no family or a length past it");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 256 * 1024)
        return 0;
    const bool one_device = data[0] & 1;
    const std::string_view all(reinterpret_cast<const char*>(data) + 1, size - 1);

    std::string_view d = all;
    nl::header h;
    bool bad = false;
    wg::device whole;
    bool whole_ok = true;
    std::vector<std::string_view> messages;
    size_t walked = 0;
    while (nl::next_message(d, h, bad))
    {
        FUZZ_CHECK(h.payload.data() >= all.data() && h.payload.data() + h.payload.size() <= all.data() + all.size(),
                   "a message read past its datagram");
        FUZZ_CHECK(++walked <= all.size() / sizeof(nlmsghdr) + 1, "the walk did not end");
        messages.push_back(h.payload);

        rtnl::link_info li;
        rtnl::address_info ai;
        rtnl::route_info ri;
        uint16_t id = 0;
        int err = 0;
        std::string text;
        (void)rtnl::parse_link(h, li);
        (void)rtnl::parse_address(h, ai);
        (void)rtnl::parse_route(h, ri);
        (void)wg::parse_family(h, id);
        (void)nl::error_of(h, err, text);
        if (one_device)
            whole_ok = wg::parse_device(h, whole) && whole_ok;
        else
        {
            wg::device own;
            if (wg::parse_device(h, own))
                check_device(own);
        }
    }
    if (one_device && whole_ok)
    {
        check_device(whole);
        // The same messages again, from a copy of each, give the same device.
        wg::device again;
        for (std::string_view p : messages)
        {
            nl::header x;
            x.payload = p;
            FUZZ_CHECK(wg::parse_device(x, again), "a message read once was refused the second time");
        }
        FUZZ_CHECK(again.peers.size() == whole.peers.size(), "the same dump gave another number of peers");
    }
    return 0;
}
