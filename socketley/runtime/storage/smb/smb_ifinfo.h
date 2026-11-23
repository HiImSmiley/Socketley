#pragma once
// FSCTL_QUERY_NETWORK_INTERFACE_INFO (MS-SMB2 2.2.32.5): this machine's addresses a multichannel client may open a
// second connection to -- each interface that is up and not the loopback, its IPv4 and IPv6 addresses (not link-local
// ones), the link's speed from sysfs (1 Gbit/s where it says none) and RSS where the interface has more than one
// receive queue.
#include <cstdint>
#include <string>

namespace socketley::storage::smb
{

// The NETWORK_INTERFACE_INFO entries, chained by their Next offsets; empty when there is none. `bound` the address the
// port listens on (empty for every one): only it is offered when one is named.
std::string network_interface_info(const std::string& bound);

}   // namespace socketley::storage::smb
