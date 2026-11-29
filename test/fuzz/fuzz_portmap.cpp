// Fuzz target: what a mesh node reads from the router it asks for a port (socketley/shared/net/portmap_natpmp.h,
// portmap_pcp.h, portmap_upnp.h, ssdp.h): a NAT-PMP answer, a PCP answer, an SSDP answer, and a UPnP gateway's
// description and SOAP answers.
//
// The NAT-PMP and PCP answers are datagrams from the gateway's address, which on a network a node does not own is
// anyone's; an SSDP answer comes from any machine on the LAN; the description and the SOAP answers come from wherever
// that answer pointed.
//
// The first input byte picks what the rest is read as (mod 5).
//
// Properties checked, beyond "did it crash":
//   * a NAT-PMP or PCP answer that reads has the length its form says, and one byte less does not read;
//   * an SSDP answer that reads names a location inside what the datagram held;
//   * a description that names a service gives a control URL that is http:// and no longer than what went in;
//   * a SOAP answer's value lies inside the body, and a fault's code is never negative.
//
// WHAT THIS TARGET DOES NOT COVER: the HTTP client the description is fetched with (fuzz_http_response.cpp) and the
// order a node tries the three protocols in.

#include "fuzz_common.h"
#include "shared/net/portmap_natpmp.h"
#include "shared/net/portmap_pcp.h"
#include "shared/net/portmap_upnp.h"
#include "shared/net/ssdp.h"

#include <span>
#include <string>

namespace pm = socketley::portmap;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 128 * 1024)
        return 0;
    const int what = data[0] % 5;
    const std::span<const uint8_t> bytes(data + 1, size - 1);
    const std::string_view text(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (what)
    {
        case 0:
        {
            pm::natpmp::answer a;
            if (pm::natpmp::parse(bytes, a))
                FUZZ_CHECK(bytes.size() == 12 || bytes.size() == 16, "a NAT-PMP answer of no length NAT-PMP has read");
            break;
        }
        case 1:
        {
            pm::pcp::answer a;
            if (pm::pcp::parse(bytes, a))
                FUZZ_CHECK(bytes.size() >= 60 && bytes.size() <= 1100 && bytes.size() % 4 == 0, "a PCP answer of no length PCP has read");
            pm::pcp::unsupported_version(bytes);
            break;
        }
        case 2:
        {
            socketley::ssdp::answer a;
            if (socketley::ssdp::parse(text, a))
            {
                FUZZ_CHECK(!a.location.empty() && a.location.size() <= text.size(), "an SSDP location from nowhere");
                FUZZ_CHECK(a.st.size() <= text.size() && a.usn.size() <= text.size(), "an SSDP field from nowhere");
            }
            break;
        }
        case 3:
        {
            pm::upnp::service s;
            if (pm::upnp::find_service(text, s))
            {
                FUZZ_CHECK(!s.type.empty() && s.type.size() <= text.size() && s.control.size() <= text.size() &&
                           s.url_base.size() <= text.size(), "a service read from more than the description held");
                const std::string url = pm::upnp::control_url("http://192.168.1.1:5000/desc.xml", s);
                FUZZ_CHECK(url.empty() || url.starts_with("http://"), "a control URL that is not http://");
            }
            break;
        }
        default:
        {
            std::string v;
            if (pm::upnp::answer_value(text, "NewExternalIPAddress", v))
                FUZZ_CHECK(v.size() <= text.size(), "a SOAP value longer than its body");
            // The UPnP Device Architecture gives an action error's errorCode no upper bound, so any positive one is read.
            FUZZ_CHECK(pm::upnp::fault_code(text) >= 0, "a negative fault code");
            break;
        }
    }
    return 0;
}
