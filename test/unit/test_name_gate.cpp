// The name gate's verdicts (shared/net/name_gate.cpp): which server names and Host fields a runtime with names
// answers -- its names in any case and with a trailing dot, a wildcard's labels, a name without a dot under any zone,
// an IDN by its A-labels -- and that an address, no name, or another name is never one.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "../../socketley/shared/net/name_gate.h"

using socketley::net::name_gate;

TEST_CASE("a name, in any case and with a trailing dot")
{
    const name_gate g({"secret.example.org"});
    CHECK(g.admits("secret.example.org"));
    CHECK(g.admits("SECRET.Example.ORG"));
    CHECK(g.admits("secret.example.org."));
    CHECK_FALSE(g.admits("secret.example.org.."));
    CHECK_FALSE(g.admits("other.example.org"));
    CHECK_FALSE(g.admits("example.org"));
    CHECK_FALSE(g.admits("xsecret.example.org"));
    CHECK_FALSE(g.admits("a.secret.example.org"));
    CHECK_FALSE(g.admits(""));
    CHECK_FALSE(g.admits("."));
}

TEST_CASE("a wildcard covers one label or more, never its own name")
{
    const name_gate g({"*.wild.example.org"});
    CHECK(g.admits("a.wild.example.org"));
    CHECK(g.admits("a.b.wild.example.org"));
    CHECK(g.admits("A.WILD.example.org."));
    CHECK_FALSE(g.admits("wild.example.org"));
    CHECK_FALSE(g.admits(".wild.example.org"));
    CHECK_FALSE(g.admits("awild.example.org"));
}

TEST_CASE("a name without a dot covers itself under any zone")
{
    const name_gate g({"chat"});
    CHECK(g.admits("chat"));
    CHECK(g.admits("chat.example.com"));
    CHECK(g.admits("CHAT.example.com."));
    CHECK_FALSE(g.admits("chatter.example.com"));
    CHECK_FALSE(g.admits("x.chat.example.com"));
}

TEST_CASE("a wildcard over a name without a dot covers it under any zone, as a bucket under a storage's own name")
{
    const name_gate g({"ui", "*.ui"});
    CHECK(g.admits("photos.ui"));
    CHECK(g.admits("photos.ui.example.com"));
    CHECK(g.admits("a.b.UI.example.com."));
    CHECK(g.admits("ui.example.com"));
    CHECK_FALSE(g.admits("photos.uix.example.com"));
    CHECK_FALSE(g.admits("photos.example.com"));
    CHECK_FALSE(g.admits(".ui.example.com"));
}

TEST_CASE("an address is no name, whatever the runtime's names say")
{
    const name_gate g({"secret.example.org", "203.0.113.7"});
    CHECK_FALSE(g.admits("203.0.113.7"));
    CHECK_FALSE(g.admits("127.0.0.1"));
    CHECK_FALSE(g.admits("::1"));
    CHECK_FALSE(g.admits("2001:db8::1"));
    CHECK_FALSE(g.admits("[2001:db8::1]"));
    CHECK(name_gate::is_address("10.0.0.1"));
    CHECK(name_gate::is_address("fe80::1"));
    CHECK_FALSE(name_gate::is_address("1.example.org"));
    // Names that are all addresses leave the gate with nothing to check, so it answers everyone.
    const name_gate only_ip({"127.0.0.1"});
    CHECK_FALSE(only_ip.checking());
    CHECK(only_ip.admits(""));
}

TEST_CASE("an IDN by its A-labels, as a hello and a Host carry it")
{
    const name_gate g({"xn--mnchen-3ya.de"});
    CHECK(g.admits("xn--mnchen-3ya.de"));
    CHECK(g.admits("XN--MNCHEN-3YA.DE"));
    CHECK(g.admits("m\xc3\xbcnchen.de"));
    CHECK(g.admits("M\xc3\xbcnchen.DE."));
    CHECK_FALSE(g.admits("munchen.de"));
    // A configured name in Unicode is compared by its A-labels too.
    const name_gate u({"m\xc3\xbcnchen.de"});
    CHECK(u.admits("xn--mnchen-3ya.de"));
}

TEST_CASE("bytes no host name holds are no name")
{
    const name_gate g({"secret.example.org"});
    CHECK_FALSE(g.admits("secret.example.org/x"));
    CHECK_FALSE(g.admits("secret.example.org\r\n"));
    CHECK_FALSE(g.admits(std::string_view("secret.example.org\0x", 20)));
    CHECK_FALSE(g.admits("*.example.org"));
    CHECK_FALSE(g.admits(std::string(300, 'a')));
}

TEST_CASE("a Host field with its port, and a request head's one Host")
{
    const name_gate g({"secret.example.org"});
    CHECK(g.admits_host("secret.example.org"));
    CHECK(g.admits_host(" secret.example.org:8443 "));
    CHECK(g.admits_host("Secret.Example.Org.:80"));
    CHECK_FALSE(g.admits_host("203.0.113.7:80"));
    CHECK_FALSE(g.admits_host("[::1]:80"));
    CHECK_FALSE(g.admits_host("::1"));
    CHECK_FALSE(g.admits_host(""));
    // A port of anything but digits, which a fuzzer found carrying a bracket, makes no authority.
    CHECK_FALSE(g.admits_host("secret.example.org:3.0.[1z1313"));
    CHECK_FALSE(g.admits_host("secret.example.org:80x"));
    CHECK(g.admits_host("secret.example.org:"));
    CHECK(g.admits_head("GET / HTTP/1.1\r\nhost: secret.example.org\r\nAccept: */*\r\n\r\n"));
    CHECK(g.admits_head("GET / HTTP/1.1\r\nUser-Agent: x\r\nHOST: secret.example.org:80\r\n\r\n"));
    CHECK_FALSE(g.admits_head("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
    CHECK_FALSE(g.admits_head("GET / HTTP/1.0\r\n\r\n"));
    CHECK_FALSE(g.admits_head("GET / HTTP/1.1\r\nHost: secret.example.org\r\nHost: secret.example.org\r\n\r\n"));
    // A field after the blank line is the body's, not the head's.
    CHECK_FALSE(g.admits_head("GET / HTTP/1.1\r\n\r\nHost: secret.example.org\r\n"));
}

TEST_CASE("--no-name-check answers every client, and an entrance's table is asked beside the names")
{
    name_gate g({"secret.example.org"});
    g.set_checking(false);
    CHECK(g.admits(""));
    CHECK(g.admits("127.0.0.1"));
    CHECK(g.admits_head("GET / HTTP/1.0\r\n\r\n"));
    g.set_checking(true);
    CHECK_FALSE(g.admits(""));

    name_gate e({});
    CHECK_FALSE(e.checking());
    e.also([](std::string_view n) { return n == "routed.example.org"; });
    CHECK(e.checking());
    CHECK(e.admits("Routed.Example.org."));
    CHECK_FALSE(e.admits("other.example.org"));
    CHECK_FALSE(e.admits(""));
}
