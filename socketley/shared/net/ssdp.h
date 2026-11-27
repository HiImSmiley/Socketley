#pragma once
// SSDP's search, the part of it that finds a UPnP device on the LAN: an M-SEARCH to 239.255.255.250:1900 that names
// what is looked for, and the answers read for where the device's description is.  Only the searching side; nothing
// is announced.  Pure, no socket; an answer is anyone's on the LAN to send, so it is read strictly and its length is
// bounded.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::ssdp
{

inline constexpr std::string_view group = "239.255.255.250";
inline constexpr uint16_t port = 1900;
inline constexpr size_t max_answer = 2048;

// The search for `target` (a device or service type), to be answered within `mx` seconds.
std::string search(std::string_view target, int mx = 2);

struct answer
{
    // Where the device's description is fetched, what it says it is, and its unique name.
    std::string location;
    std::string st;
    std::string usn;
};

// A device's answer to a search; false for a datagram that is not "HTTP/1.1 200 OK" with a LOCATION, or is too long.
bool parse(std::string_view datagram, answer& out);

}   // namespace socketley::ssdp
