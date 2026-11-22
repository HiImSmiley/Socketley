#include "apple_profile.h"

#include "../util/random_id.h"

#include <cstdint>
#include <cstdio>

namespace socketley::dns::apple_profile
{

namespace
{

// A version 4 UUID in upper case, as Apple's own profiles write them.
std::string uuid()
{
    uint8_t b[16]{};
    if (!socketley::random_bytes(b, sizeof b))
        return "00000000-0000-4000-8000-000000000000";
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    char s[37];
    std::snprintf(s, sizeof s, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", b[0], b[1], b[2],
                  b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return s;
}

// Text as a plist <string> holds it.
std::string xml(std::string_view s)
{
    std::string o;
    for (const char c : s)
        switch (c)
        {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break;
            default:
                // A control byte has no place in a plist; the names here are the operator's words.
                if (static_cast<unsigned char>(c) >= 0x20)
                    o += c;
        }
    return o;
}

// A reverse-DNS identifier's part: letters, digits and '-', the rest '-'.
std::string ident(std::string_view s)
{
    std::string o;
    for (const char c : s)
        o += (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ? c : '-';
    return o.empty() ? std::string("x") : o;
}

void kv(std::string& o, std::string_view indent, std::string_view key, std::string_view value)
{
    o += indent;
    o += "<key>";
    o += key;
    o += "</key>\n";
    o += indent;
    o += "<string>";
    o += xml(value);
    o += "</string>\n";
}

}   // namespace

std::string make(const spec& s)
{
    const std::string id = "net.socketley.dns." + ident(s.runtime) + "." + ident(s.device);
    const std::string name = "Encrypted DNS (" + s.runtime + ", " + s.device + ")";
    std::string o;
    o += "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
         "<plist version=\"1.0\">\n<dict>\n"
         "\t<key>PayloadContent</key>\n\t<array>\n\t\t<dict>\n"
         "\t\t\t<key>DNSSettings</key>\n\t\t\t<dict>\n";
    kv(o, "\t\t\t\t", "DNSProtocol", s.doh ? "HTTPS" : "TLS");
    kv(o, "\t\t\t\t", s.doh ? "ServerURL" : "ServerName", s.server);
    o += "\t\t\t</dict>\n";
    kv(o, "\t\t\t", "PayloadDisplayName", name);
    kv(o, "\t\t\t", "PayloadIdentifier", "com.apple.dnsSettings.managed." + ident(s.runtime) + "." + ident(s.device));
    kv(o, "\t\t\t", "PayloadType", "com.apple.dnsSettings.managed");
    kv(o, "\t\t\t", "PayloadUUID", uuid());
    o += "\t\t\t<key>PayloadVersion</key>\n\t\t\t<integer>1</integer>\n"
         "\t\t</dict>\n\t</array>\n";
    kv(o, "\t", "PayloadDisplayName", name);
    kv(o, "\t", "PayloadIdentifier", id);
    o += "\t<key>PayloadRemovalDisallowed</key>\n\t<false/>\n";
    kv(o, "\t", "PayloadType", "Configuration");
    kv(o, "\t", "PayloadUUID", uuid());
    o += "\t<key>PayloadVersion</key>\n\t<integer>1</integer>\n"
         "</dict>\n</plist>\n";
    return o;
}

}   // namespace socketley::dns::apple_profile
