#pragma once
// An Apple configuration profile (.mobileconfig) that sets a device's encrypted DNS: one payload of type
// com.apple.dnsSettings.managed, DoH (DNSProtocol HTTPS, ServerURL) or DoT (DNSProtocol TLS, ServerName), unsigned --
// iOS and macOS install it after a warning that it is not verified. A resolver hands one out per device as a link that
// works once (`socketley <dns> profile <device>`).
#include <string>
#include <string_view>

namespace socketley::dns::apple_profile
{

inline constexpr std::string_view media_type = "application/x-apple-aspen-config";

struct spec
{
    // The dns runtime's name and the device's, for the profile's names and identifiers.
    std::string runtime;
    std::string device;
    // DoH: the URL with the device's id in its path. DoT: the host name with the id as its first label.
    bool doh{true};
    std::string server;
};

// The profile's XML property list; two fresh UUIDs each call, so a profile installed twice replaces itself only by its
// PayloadIdentifier, which is the runtime's and the device's.
std::string make(const spec& s);

}   // namespace socketley::dns::apple_profile
