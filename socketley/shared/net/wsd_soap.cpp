// The WS-Discovery messages as text, read and made without a socket (wsd.h); the responder is wsd.cpp.
#include "wsd.h"

#include <cstring>

#include <openssl/rand.h>

namespace socketley::wsd
{

namespace
{

constexpr std::string_view ns_discovery = "http://schemas.xmlsoap.org/ws/2005/04/discovery";
constexpr std::string_view to_discovery = "urn:schemas-xmlsoap-org:ws:2005:04:discovery";
constexpr std::string_view anonymous = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";

std::string new_uuid()
{
    unsigned char b[16];
    if (RAND_bytes(b, sizeof b) != 1)
        std::memset(b, 0x5c, sizeof b);
    b[6] = static_cast<unsigned char>((b[6] & 0x0f) | 0x40);
    b[8] = static_cast<unsigned char>((b[8] & 0x3f) | 0x80);
    static constexpr char d[] = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 16; ++i)
    {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out += '-';
        out += d[b[i] >> 4];
        out += d[b[i] & 15];
    }
    return "urn:uuid:" + out;
}

std::string escape(std::string_view s)
{
    std::string o;
    for (const char c : s)
        switch (c)
        {
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '&': o += "&amp;"; break;
            case '"': o += "&quot;"; break;
            default:  o += c;
        }
    return o;
}

std::string envelope(std::string_view action, std::string_view to, std::string_view relates_to, uint64_t instance,
                     uint64_t number, std::string_view body, bool sequence)
{
    std::string s = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                    "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\""
                    " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
                    " xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
                    " xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\""
                    " xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\""
                    " xmlns:pnpx=\"http://schemas.microsoft.com/windows/pnpx/2005/10\""
                    " xmlns:pub=\"http://schemas.microsoft.com/windows/pub/2005/07\"><soap:Header>";
    s += "<wsa:To>" + std::string(to) + "</wsa:To><wsa:Action>" + std::string(action) + "</wsa:Action>";
    s += "<wsa:MessageID>" + new_uuid() + "</wsa:MessageID>";
    if (!relates_to.empty())
        s += "<wsa:RelatesTo>" + escape(relates_to) + "</wsa:RelatesTo>";
    if (sequence)
        s += "<wsd:AppSequence InstanceId=\"" + std::to_string(instance) + "\" MessageNumber=\"" + std::to_string(number) +
             "\"/>";
    s += "</soap:Header><soap:Body>";
    s += body;
    s += "</soap:Body></soap:Envelope>";
    return s;
}

std::string endpoint_ref(std::string_view uuid)
{
    return "<wsa:EndpointReference><wsa:Address>" + std::string(uuid) + "</wsa:Address></wsa:EndpointReference>";
}

// The text of the first element whose local name is `name` (any prefix), empty for none.
std::string element(std::string_view xml, std::string_view name)
{
    for (size_t at = 0; (at = xml.find(name, at)) != std::string_view::npos; at += name.size())
    {
        // "<prefix:name" or "<name", then '>' or a space.
        if (at == 0)
            continue;
        const char before = xml[at - 1];
        const size_t after = at + name.size();
        if ((before != '<' && before != ':') || after >= xml.size() || (xml[after] != '>' && xml[after] != ' '))
            continue;
        if (before == ':')
        {
            const size_t lt = xml.rfind('<', at);
            if (lt == std::string_view::npos || xml[lt + 1] == '/')
                continue;
        }
        const size_t gt = xml.find('>', after);
        if (gt == std::string_view::npos || xml[gt - 1] == '/')
            return {};
        const size_t end = xml.find('<', gt + 1);
        if (end == std::string_view::npos)
            return {};
        std::string_view v = xml.substr(gt + 1, end - gt - 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\n' || v.front() == '\r' || v.front() == '\t'))
            v.remove_prefix(1);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\n' || v.back() == '\r' || v.back() == '\t'))
            v.remove_suffix(1);
        return std::string(v);
    }
    return {};
}

}   // namespace

bool parse(std::string_view soap, asked& out)
{
    out = {};
    if (soap.size() > 65536)
        return false;
    const std::string action = element(soap, "Action");
    const size_t slash = action.rfind('/');
    if (action.empty() || slash == std::string::npos)
        return false;
    out.action = action.substr(slash + 1);
    // An action URI ending in '/' names none.
    if (out.action.empty())
        return false;
    out.message_id = element(soap, "MessageID");
    out.address = element(soap, "Address");
    out.types = element(soap, "Types");
    return !out.message_id.empty() && out.message_id.size() <= 256;
}

std::string hello(std::string_view endpoint, uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/Hello", to_discovery, {}, instance, number,
                    "<wsd:Hello>" + endpoint_ref(endpoint) +
                        "<wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:MetadataVersion>1</wsd:MetadataVersion>"
                        "</wsd:Hello>",
                    true);
}

std::string bye(std::string_view endpoint, uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/Bye", to_discovery, {}, instance, number,
                    "<wsd:Bye>" + endpoint_ref(endpoint) + "</wsd:Bye>", true);
}

std::string probe_matches(std::string_view endpoint, std::string_view relates_to, uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/ProbeMatches", anonymous, relates_to, instance, number,
                    "<wsd:ProbeMatches><wsd:ProbeMatch>" + endpoint_ref(endpoint) +
                        "<wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:MetadataVersion>1</wsd:MetadataVersion>"
                        "</wsd:ProbeMatch></wsd:ProbeMatches>",
                    true);
}

std::string resolve_matches(std::string_view endpoint, std::string_view relates_to, std::string_view xaddr,
                            uint64_t instance, uint64_t number)
{
    return envelope(std::string(ns_discovery) + "/ResolveMatches", anonymous, relates_to, instance, number,
                    "<wsd:ResolveMatches><wsd:ResolveMatch>" + endpoint_ref(endpoint) +
                        "<wsd:Types>wsdp:Device pub:Computer</wsd:Types><wsd:XAddrs>" + escape(xaddr) +
                        "</wsd:XAddrs><wsd:MetadataVersion>1</wsd:MetadataVersion></wsd:ResolveMatch>"
                        "</wsd:ResolveMatches>",
                    true);
}

std::string get_response(std::string_view endpoint, std::string_view relates_to, std::string_view computer,
                         std::string_view workgroup)
{
    const std::string dp = "http://schemas.xmlsoap.org/ws/2006/02/devprof";
    std::string b = "<wsx:Metadata>";
    b += "<wsx:MetadataSection Dialect=\"" + dp + "/ThisDevice\"><wsdp:ThisDevice><wsdp:FriendlyName>" +
         escape(computer) + "</wsdp:FriendlyName><wsdp:FirmwareVersion>1.0</wsdp:FirmwareVersion>"
         "<wsdp:SerialNumber>1</wsdp:SerialNumber></wsdp:ThisDevice></wsx:MetadataSection>";
    b += "<wsx:MetadataSection Dialect=\"" + dp + "/ThisModel\"><wsdp:ThisModel><wsdp:Manufacturer>socketley"
         "</wsdp:Manufacturer><wsdp:ModelName>socketley</wsdp:ModelName><pnpx:DeviceCategory>Computers"
         "</pnpx:DeviceCategory></wsdp:ThisModel></wsx:MetadataSection>";
    b += "<wsx:MetadataSection Dialect=\"" + dp + "/Relationship\"><wsdp:Relationship Type=\"" + dp +
         "/host\"><wsdp:Host>" + endpoint_ref(endpoint) + "<wsdp:Types>pub:Computer</wsdp:Types><wsdp:ServiceId>" +
         std::string(endpoint) + "</wsdp:ServiceId><pub:Computer>" + escape(computer) + "/Workgroup:" +
         escape(workgroup) + "</pub:Computer></wsdp:Host></wsdp:Relationship></wsx:MetadataSection>";
    b += "</wsx:Metadata>";
    return envelope("http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse", anonymous, relates_to, 0, 0, b, false);
}

}   // namespace socketley::wsd
