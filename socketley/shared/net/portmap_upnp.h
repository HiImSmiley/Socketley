#pragma once
// UPnP's Internet Gateway Device, the third way a host asks its router to map a port, for routers that speak neither
// PCP nor NAT-PMP: the router's description names the service that maps ports and where it is called, and a call is
// SOAP over HTTP -- AddPortMapping, DeletePortMapping, GetExternalIPAddress.  What is here is the reading and the
// writing; the socket work is portmap.cpp's.  Pure; a description and an answer are the LAN's to send, so each is read
// strictly and its length is bounded by the caller.
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>

namespace socketley::portmap::upnp
{

inline constexpr std::string_view igd1 = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
inline constexpr std::string_view igd2 = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";
// The most a description or an answer may be.
inline constexpr size_t max_description = 256u << 10;
inline constexpr size_t max_answer = 16u << 10;

// The errors a router answers AddPortMapping with that say how to ask again.
inline constexpr int only_permanent_leases = 725;
inline constexpr int conflict_in_mapping = 718;

struct service
{
    // WANIPConnection:2 or :1, or WANPPPConnection:1, as the description writes it; and where it is called, as
    // written: a path, or a whole URL.
    std::string type;
    std::string control;
    // The description's URLBase, where it has one.
    std::string url_base;
};

// The service of a gateway's description that maps ports, the newest it offers; false where it offers none, or the
// description does not read.
bool find_service(std::string_view description, service& out);

// The control URL made whole: as written when it is one, else joined to URLBase or to the description's own URL.
std::string control_url(std::string_view description_url, const service& s);

// A call of `action` on the service: the request's head for `authority` and `path`, and its body.
void call(std::string_view authority, std::string_view path, std::string_view service_type, std::string_view action,
          std::initializer_list<std::pair<std::string_view, std::string_view>> args, std::string& head, std::string& body);

// The value of `name` in an action's answer; false where the answer does not read or holds none.
bool answer_value(std::string_view body, std::string_view name, std::string& out);
// The UPnP error code of a fault; 0 where the body is none.
int fault_code(std::string_view body);

}   // namespace socketley::portmap::upnp
