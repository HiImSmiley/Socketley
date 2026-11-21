#pragma once
// The kernel's WireGuard over generic netlink (family "wireguard"): the family's id asked of the controller, a
// device's state read from a GET_DEVICE dump, and the SET_DEVICE requests that make it what is wanted, a peer changed
// only when it differs and split over messages so a thousand peers fit.  Pure, as netlink_codec.h is.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "ip_block.h"
#include "netlink_codec.h"
#include "../crypto/noise_primitives.h"

namespace socketley::wg
{

struct peer
{
    noise::key pub{};
    // ss_family 0 for none.
    sockaddr_storage endpoint{};
    uint16_t keepalive{0};
    std::vector<ip_block> allowed;
};

struct peer_state : peer
{
    int64_t last_handshake_s{0};
    uint64_t rx{0};
    uint64_t tx{0};
};

// What a device is, as a dump says.
struct device
{
    std::string name;
    int index{0};
    bool has_private{false};
    noise::key priv{};
    noise::key pub{};
    uint16_t port{0};
    uint32_t fwmark{0};
    std::vector<peer_state> peers;
    ~device() { noise::wipe(priv.data(), priv.size()); }
};

// What a device is to be.
struct wanted
{
    noise::key priv{};
    uint16_t port{0};
    uint32_t fwmark{0};
    std::vector<peer> peers;
    ~wanted() { noise::wipe(priv.data(), priv.size()); }
};

// What a request may hold before the rest goes in another; the kernel takes far more, but a socket's send buffer is
// what a message must fit.
inline constexpr size_t max_request = 32 * 1024;
// The most allowed addresses one peer is given, so its nested attribute stays within its 16-bit length.
inline constexpr size_t max_allowed = 1024;

// The controller's question for the family's id.
netlink::message get_family();
// The id from the controller's answer.
bool parse_family(const netlink::header& h, uint16_t& id);

// A dump of the device of that name.
netlink::message get_device(uint16_t family, std::string_view name);
// One message of the dump folded into `out`: the kernel splits a device with many peers, and a peer with many allowed
// addresses, over several, the continuation of a peer naming its key again.  False for a message that is not one.
bool parse_device(const netlink::header& h, device& out);

// The requests that make the device of that name `want`, given what it `have`s (null: replaced whole): private key,
// port and mark set when they differ, a peer removed when it is not wanted, and a wanted one set whole when it is new or
// differs, with its allowed addresses replaced.  Empty when nothing differs.
std::vector<netlink::message> set_device(uint16_t family, std::string_view name, const wanted& want,
                                         const device* have);

// Whether two endpoints are the same address and port.
bool same_endpoint(const sockaddr_storage& a, const sockaddr_storage& b);

}   // namespace socketley::wg
