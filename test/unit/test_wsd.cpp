// WS-Discovery's messages (shared/net/wsd): what Windows 11 sends -- a Probe on UDP 3702, a Resolve of the endpoint,
// a SOAP Get on 5357 -- read by `parse`, and the answers made to them with the elements Windows looks for, each
// relating to the asker's MessageID, every value given escaped.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/net/wsd.h"

#include <string>

using namespace socketley;

namespace
{

// As Windows 11's Function Discovery sends them (wsdapi), the MessageIDs its own.
const std::string probe =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
    "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
    "xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\"><soap:Header>"
    "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
    "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>"
    "<wsa:MessageID>urn:uuid:b2d9b4d6-5e7c-4f4e-9b0d-0a4c6c1b0e11</wsa:MessageID></soap:Header>"
    "<soap:Body><wsd:Probe><wsd:Types>wsdp:Device</wsd:Types></wsd:Probe></soap:Body></soap:Envelope>";
const std::string resolve =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
    "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><soap:Header>"
    "<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>"
    "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Resolve</wsa:Action>"
    "<wsa:MessageID>urn:uuid:3c1f0b8e-4a6d-4d2a-8f0b-1d2e3f405162</wsa:MessageID></soap:Header>"
    "<soap:Body><wsd:Resolve><wsa:EndpointReference>\n  <wsa:Address>urn:uuid:7a1b2c3d-0000-4000-8000-0000000000aa"
    "</wsa:Address>\n</wsa:EndpointReference></wsd:Resolve></soap:Body></soap:Envelope>";
const std::string get =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
    "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\"><soap:Header>"
    "<wsa:To>urn:uuid:7a1b2c3d-0000-4000-8000-0000000000aa</wsa:To>"
    "<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</wsa:Action>"
    "<wsa:MessageID>urn:uuid:9f8e7d6c-5b4a-4321-8765-0123456789ab</wsa:MessageID>"
    "<wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address>"
    "</wsa:ReplyTo></soap:Header><soap:Body/></soap:Envelope>";
const std::string ep = "urn:uuid:7a1b2c3d-0000-4000-8000-0000000000aa";

bool has(const std::string& s, const std::string& part)
{
    return s.find(part) != std::string::npos;
}

}   // namespace

TEST_CASE("parse: a Probe, a Resolve and a Get as Windows sends them")
{
    wsd::asked q;
    REQUIRE(wsd::parse(probe, q));
    CHECK(q.action == "Probe");
    CHECK(q.message_id == "urn:uuid:b2d9b4d6-5e7c-4f4e-9b0d-0a4c6c1b0e11");
    CHECK(q.types == "wsdp:Device");
    REQUIRE(wsd::parse(resolve, q));
    CHECK(q.action == "Resolve");
    CHECK(q.address == ep);
    REQUIRE(wsd::parse(get, q));
    CHECK(q.action == "Get");
    CHECK(q.message_id == "urn:uuid:9f8e7d6c-5b4a-4321-8765-0123456789ab");
}

TEST_CASE("parse: refused without an action, a MessageID, or past its bounds")
{
    wsd::asked q;
    CHECK_FALSE(wsd::parse("", q));
    CHECK_FALSE(wsd::parse("<a:MessageID>m</a:MessageID>", q));
    CHECK_FALSE(wsd::parse("<a:Action>x/Probe</a:Action>", q));
    CHECK_FALSE(wsd::parse("<a:Action>Probe</a:Action><a:MessageID>m</a:MessageID>", q));
    CHECK_FALSE(wsd::parse("<a:Action>http://schemas.xmlsoap.org/ws/2005/</a:Action><a:MessageID>m</a:MessageID>", q));
    CHECK_FALSE(wsd::parse("<a:Action>x/Probe</a:Action><a:MessageID>" + std::string(257, 'm') + "</a:MessageID>", q));
    CHECK(wsd::parse("<a:Action>x/Probe</a:Action><a:MessageID>" + std::string(256, 'm') + "</a:MessageID>", q));
    CHECK_FALSE(wsd::parse(probe + std::string(65536, ' '), q));
    // A closing tag or a self-closing element is no value.
    CHECK_FALSE(wsd::parse("</a:Action>x/Probe<a:MessageID/>", q));
    // An element whose name only ends in the one asked for is not it.
    CHECK_FALSE(wsd::parse("<a:XAction>x/Probe</a:XAction><a:MessageID>m</a:MessageID>", q));
}

TEST_CASE("answers: ProbeMatches, ResolveMatches and GetResponse relate to the asker and say a computer")
{
    const std::string pm = wsd::probe_matches(ep, "urn:uuid:b2d9", 1700000000, 3);
    CHECK(has(pm, "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>"));
    CHECK(has(pm, "<wsa:RelatesTo>urn:uuid:b2d9</wsa:RelatesTo>"));
    CHECK(has(pm, "<wsa:Address>" + ep + "</wsa:Address>"));
    CHECK(has(pm, "<wsd:Types>wsdp:Device pub:Computer</wsd:Types>"));
    CHECK(has(pm, "InstanceId=\"1700000000\" MessageNumber=\"3\""));
    const std::string rm = wsd::resolve_matches(ep, "urn:uuid:3c1f", "http://192.168.1.5:5357/7a1b", 1, 4);
    CHECK(has(rm, "/ResolveMatches</wsa:Action>"));
    CHECK(has(rm, "<wsd:XAddrs>http://192.168.1.5:5357/7a1b</wsd:XAddrs>"));
    const std::string gr = wsd::get_response(ep, "urn:uuid:9f8e", "NAS", "WORKGROUP");
    CHECK(has(gr, "/transfer/GetResponse</wsa:Action>"));
    CHECK(has(gr, "<pub:Computer>NAS/Workgroup:WORKGROUP</pub:Computer>"));
    CHECK(has(gr, "<wsdp:FriendlyName>NAS</wsdp:FriendlyName>"));
    CHECK(has(gr, "<pnpx:DeviceCategory>Computers</pnpx:DeviceCategory>"));
    // Each answer is a message of its own, read back with its own id.
    wsd::asked back;
    REQUIRE(wsd::parse(pm, back));
    CHECK(back.action == "ProbeMatches");
    CHECK(back.message_id.rfind("urn:uuid:", 0) == 0);
    CHECK(back.message_id != "urn:uuid:b2d9");
    const std::string hello = wsd::hello(ep, 1, 1), bye = wsd::bye(ep, 1, 2);
    REQUIRE(wsd::parse(hello, back));
    CHECK(back.action == "Hello");
    REQUIRE(wsd::parse(bye, back));
    CHECK(back.action == "Bye");
}

TEST_CASE("answers: what an asker sent and the names given are escaped")
{
    const std::string evil = "x</wsa:RelatesTo><wsa:Action>a/Hello</wsa:Action>&\"";
    const std::string pm = wsd::probe_matches(ep, evil, 1, 1);
    CHECK_FALSE(has(pm, "<wsa:Action>a/Hello"));
    CHECK(has(pm, "x&lt;/wsa:RelatesTo&gt;&lt;wsa:Action&gt;a/Hello&lt;/wsa:Action&gt;&amp;&quot;"));
    const std::string gr = wsd::get_response(ep, "m", "<b>NAS</b>", "W&G");
    CHECK(has(gr, "<pub:Computer>&lt;b&gt;NAS&lt;/b&gt;/Workgroup:W&amp;G</pub:Computer>"));
}
