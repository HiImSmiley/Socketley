#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/crypto/nacl_box.h"
#include "shared/net/derp_client.h"
#include "shared/net/derp_server.h"

#include <cstring>
#include <string>
#include <vector>

using namespace socketley;

namespace
{

struct server_side : derp::server_events
{
    bool admit{true};
    std::vector<std::pair<noise::key, std::string>> packets;
    bool derp_admit(derp::server_session&) override { return admit; }
    void derp_packet(derp::server_session&, const noise::key& to, std::string_view bytes) override
    {
        packets.emplace_back(to, std::string(bytes));
    }
};

struct client_side : derp::client_events
{
    std::vector<std::pair<noise::key, std::string>> got;
    std::vector<std::pair<noise::key, uint8_t>> gone;
    void derp_received(const noise::key& from, std::string_view bytes) override { got.emplace_back(from, std::string(bytes)); }
    void derp_peer_gone(const noise::key& peer, uint8_t why) override { gone.emplace_back(peer, why); }
};

noise::keypair pair()
{
    noise::keypair k;
    REQUIRE(noise::generate(k));
    return k;
}

// One byte at a time, as a slow connection would bring them.
bool drip(auto& session, const std::string& bytes, std::string& out)
{
    for (const char c : bytes)
        if (!session.feed(std::string_view(&c, 1), out))
            return false;
    return true;
}

}   // namespace

TEST_CASE("a client and a server greet each other, and a packet goes each way under its key")
{
    const noise::keypair sk = pair(), ck = pair(), other = pair();
    server_side se;
    client_side ce;
    derp::server_session s(sk, se);
    derp::client_session c(ck, ce);
    std::string to_client, to_server;
    s.begin(to_client);
    // The first frame is the server's key behind the magic: type 1, 40 bytes.
    REQUIRE(to_client.size() == derp::header_len + 40);
    CHECK(static_cast<uint8_t>(to_client[0]) == 0x01);
    CHECK(to_client.substr(derp::header_len, 8) == std::string(derp::magic));
    CHECK(std::memcmp(to_client.data() + derp::header_len + 8, sk.pub.data(), 32) == 0);
    REQUIRE(drip(c, to_client, to_server));
    CHECK(c.server() == sk.pub);
    CHECK_FALSE(c.ready());
    to_client.clear();
    REQUIRE(drip(s, to_server, to_client));
    CHECK(s.ready());
    CHECK(s.client() == ck.pub);
    CHECK(s.acks_pings());
    to_server.clear();
    REQUIRE(c.feed(to_client, to_server));
    CHECK(c.ready());

    REQUIRE(c.send(other.pub, "to the other", to_server));
    to_client.clear();
    REQUIRE(s.feed(to_server, to_client));
    REQUIRE(se.packets.size() == 1);
    CHECK(se.packets[0].first == other.pub);
    CHECK(se.packets[0].second == "to the other");

    to_client.clear();
    s.deliver(other.pub, "from the other", to_client);
    s.peer_gone(other.pub, derp::gone_not_here, to_client);
    s.keep_alive(to_client);
    to_server.clear();
    REQUIRE(drip(c, to_client, to_server));
    REQUIRE(ce.got.size() == 1);
    CHECK(ce.got[0].first == other.pub);
    CHECK(ce.got[0].second == "from the other");
    REQUIRE(ce.gone.size() == 1);
    CHECK(ce.gone[0].first == other.pub);
    CHECK(ce.gone[0].second == derp::gone_not_here);
}

TEST_CASE("a ping is answered with its eight bytes, and a client says which server is its home")
{
    const noise::keypair sk = pair(), ck = pair();
    server_side se;
    client_side ce;
    derp::server_session s(sk, se);
    derp::client_session c(ck, ce);
    std::string a, b;
    s.begin(a);
    REQUIRE(c.feed(a, b));
    a.clear();
    REQUIRE(s.feed(b, a));
    b.clear();
    REQUIRE(c.feed(a, b));
    b.clear();
    c.ping("12345678", b);
    derp::write_frame(b, derp::frame::note_preferred, std::string_view("\x01", 1));
    a.clear();
    REQUIRE(s.feed(b, a));
    CHECK(s.preferred());
    REQUIRE(a.size() == derp::header_len + 8);
    CHECK(static_cast<uint8_t>(a[0]) == 0x13);
    CHECK(a.substr(derp::header_len) == "12345678");
    b.clear();
    REQUIRE(c.feed(a, b));
    CHECK(c.pongs() == 1);
}

TEST_CASE("a client whose info is not sealed for this server, or that its owner refuses, is no client")
{
    const noise::keypair sk = pair(), wrong = pair(), ck = pair();
    {
        // Sealed for another server's key: the box does not open.
        server_side se, unused;
        client_side ce;
        derp::server_session s(sk, se);
        derp::server_session elsewhere(wrong, unused);
        derp::client_session c(ck, ce);
        std::string a, b;
        elsewhere.begin(a);
        REQUIRE(c.feed(a, b));
        a.clear();
        CHECK_FALSE(s.feed(b, a));
        CHECK_FALSE(s.ready());
        CHECK(a.empty());
    }
    {
        server_side se;
        se.admit = false;
        client_side ce;
        derp::server_session s(sk, se);
        derp::client_session c(ck, ce);
        std::string a, b;
        s.begin(a);
        REQUIRE(c.feed(a, b));
        a.clear();
        CHECK_FALSE(s.feed(b, a));
        CHECK_FALSE(s.ready());
    }
}

TEST_CASE("what is not the protocol ends the session: a packet before the greeting, a relay's frame, a giant length")
{
    const noise::keypair sk = pair(), ck = pair();
    server_side se;
    {
        derp::server_session s(sk, se);
        std::string in, out;
        derp::write_frame(in, derp::frame::send_packet, std::string(32, 'k'), "early");
        CHECK_FALSE(s.feed(in, out));
        CHECK(se.packets.empty());
    }
    {
        client_side ce;
        derp::server_session s(sk, se);
        derp::client_session c(ck, ce);
        std::string a, b;
        s.begin(a);
        REQUIRE(c.feed(a, b));
        a.clear();
        REQUIRE(s.feed(b, a));
        std::string in;
        derp::write_frame(in, derp::frame::watch_conns, {});
        CHECK_FALSE(s.feed(in, a));
        // A packet with no key before it is none.
        derp::server_session t(sk, se);
        std::string greet;
        t.begin(greet);
        derp::client_session d(ck, ce);
        b.clear();
        REQUIRE(d.feed(greet, b));
        a.clear();
        REQUIRE(t.feed(b, a));
        in.clear();
        derp::write_frame(in, derp::frame::send_packet, "short");
        CHECK_FALSE(t.feed(in, a));
    }
    {
        derp::frame_reader r;
        const std::string giant("\x04\x7f\xff\xff\xff", 5);
        CHECK(r.feed(giant));
        derp::frame t{};
        std::string_view p;
        CHECK_FALSE(r.next(t, p));
        CHECK(r.bad());
        CHECK_FALSE(r.feed("more"));
    }
    {
        // A server that does not begin with its key and magic is none to a client.
        client_side ce;
        derp::client_session c(ck, ce);
        std::string in, out;
        derp::write_frame(in, derp::frame::server_key, std::string(40, 'x'));
        CHECK_FALSE(c.feed(in, out));
    }
}

TEST_CASE("a frame of a later version is passed over, and many frames in one read are each taken")
{
    const noise::keypair sk = pair(), ck = pair(), other = pair();
    server_side se;
    client_side ce;
    derp::server_session s(sk, se);
    derp::client_session c(ck, ce);
    std::string a, b;
    s.begin(a);
    REQUIRE(c.feed(a, b));
    a.clear();
    REQUIRE(s.feed(b, a));
    b.clear();
    derp::write_frame(b, static_cast<derp::frame>(0x7e), "something new");
    for (int i = 0; i < 100; ++i)
        REQUIRE(c.send(other.pub, "packet " + std::to_string(i), b));
    a.clear();
    REQUIRE(s.feed(b, a));
    REQUIRE(se.packets.size() == 100);
    CHECK(se.packets[99].second == "packet 99");
}

TEST_CASE("a server session that refused a frame takes nothing after it")
{
    const noise::keypair server = pair();
    server_side ev;
    derp::server_session s(server, ev);
    std::string out;
    s.begin(out);
    // A frame of a type nothing knows before the client said who it is: refused, and so is what follows.
    const std::string unknown = std::string("c\0\0\0\x05", 5) + "later";
    CHECK_FALSE(s.feed(unknown, out));
    CHECK_FALSE(s.feed(unknown, out));
    CHECK_FALSE(s.feed({}, out));
    CHECK_FALSE(s.ready());
}
