// XDR (shared/util/xdr.h) and ONC RPC over a stream (shared/net/oncrpc): items padded to four bytes, a reader that
// stays failed once it fails and refuses counts the rest cannot hold; records joined from their fragments, too large
// ones ending the connection, half ones waiting; a CALL's header and AUTH_SYS read to their bounds; the replies laid
// out as RFC 5531 says, the RPC-over-TLS probe's with the STARTTLS verifier.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/net/oncrpc.h"
#include "shared/util/xdr.h"

#include <string>

using namespace socketley;

namespace
{

std::string be(std::initializer_list<uint32_t> words)
{
    xdr::writer w;
    for (const uint32_t v : words)
        w.u32(v);
    return w.take();
}

std::string call_record(uint32_t xid, uint32_t cred_flavor, const std::string& cred, const std::string& args)
{
    xdr::writer w;
    w.u32(xid);
    w.u32(0);
    w.u32(2);
    w.u32(100003);
    w.u32(4);
    w.u32(1);
    w.u32(cred_flavor);
    w.opaque(cred);
    w.u32(0);
    w.opaque("");
    w.raw(args);
    return w.take();
}

std::string auth_sys_body(const std::string& machine, size_t groups)
{
    xdr::writer w;
    w.u32(12345);
    w.opaque(machine);
    w.u32(1000);
    w.u32(100);
    w.u32(static_cast<uint32_t>(groups));
    for (size_t i = 0; i < groups; ++i)
        w.u32(static_cast<uint32_t>(i));
    return w.take();
}

}   // namespace

TEST_CASE("xdr: opaque and fixed data padded to four bytes, read back")
{
    xdr::writer w;
    w.opaque("abcde");
    w.fixed("xy");
    w.u64(0x0102030405060708ull);
    w.boolean(true);
    const size_t at = w.mark();
    w.patch(at, 42);
    const std::string out = w.take();
    CHECK(out.size() == 4 + 8 + 4 + 8 + 4 + 4);
    CHECK(out.substr(4, 8) == std::string("abcde\0\0\0", 8));
    xdr::reader r(out);
    CHECK(r.opaque(5) == "abcde");
    CHECK(r.fixed(2) == "xy");
    CHECK(r.u64() == 0x0102030405060708ull);
    CHECK(r.boolean());
    CHECK(r.u32() == 42);
    CHECK(r.done());
}

TEST_CASE("xdr: the reader fails at its bounds and stays failed")
{
    SUBCASE("an opaque longer than allowed")
    {
        xdr::writer w;
        w.opaque("abcdef");
        w.u32(7);
        xdr::reader r(w.out());
        CHECK(r.opaque(5).empty());
        CHECK_FALSE(r.ok());
        CHECK(r.u32() == 0);
        CHECK_FALSE(r.ok());
    }
    SUBCASE("an opaque whose padding is missing")
    {
        const std::string s = be({5}) + "abcde";
        xdr::reader r(s);
        CHECK(r.opaque(100).empty());
        CHECK_FALSE(r.ok());
    }
    SUBCASE("a boolean of 2")
    {
        const std::string s = be({2});
        xdr::reader r(s);
        r.boolean();
        CHECK_FALSE(r.ok());
    }
    SUBCASE("a count the rest cannot hold")
    {
        const std::string s = be({3, 1, 2});
        xdr::reader r(s);
        CHECK(r.count(10) == 0);
        CHECK_FALSE(r.ok());
        const std::string t = be({2, 1, 2});
        xdr::reader q(t);
        CHECK(q.count(10) == 2);
        CHECK(q.ok());
        xdr::reader m(t);
        CHECK(m.count(1) == 0);
    }
    SUBCASE("a length near 2^32 does not wrap")
    {
        const std::string s = be({0xFFFFFFFDu}) + "abcd";
        xdr::reader r(s);
        CHECK(r.opaque(0xFFFFFFFFu).empty());
        CHECK_FALSE(r.ok());
    }
}

TEST_CASE("oncrpc: records joined from their fragments")
{
    const std::string a = "first part ", b = "second";
    std::string stream = be({static_cast<uint32_t>(a.size())}) + a + be({0x80000000u | static_cast<uint32_t>(b.size())}) +
                         b + oncrpc::frame("next");
    size_t used = 0;
    std::string rec;
    bool bad = false;
    REQUIRE(oncrpc::take_record(stream, used, rec, bad));
    CHECK(rec == a + b);
    CHECK(used == 8 + a.size() + b.size());
    stream.erase(0, used);
    REQUIRE(oncrpc::take_record(stream, used, rec, bad));
    CHECK(rec == "next");
    CHECK(used == stream.size());

    // Half a record waits, and is taken once whole.
    const std::string whole = oncrpc::frame("0123456789");
    for (size_t cut = 0; cut < whole.size(); ++cut)
    {
        CHECK_FALSE(oncrpc::take_record(whole.substr(0, cut), used, rec, bad));
        CHECK_FALSE(bad);
    }
    // A fragment over 2 MiB, or fragments that add up to more, end the connection.
    CHECK_FALSE(oncrpc::take_record(be({0x80000000u | ((2u << 20) + 1)}), used, rec, bad));
    CHECK(bad);
    const std::string big((1u << 20) + 8, 'x');
    const std::string two = be({static_cast<uint32_t>(big.size())}) + big + be({0x80000000u | static_cast<uint32_t>(big.size())});
    CHECK_FALSE(oncrpc::take_record(two, used, rec, bad));
    CHECK(bad);
    CHECK(oncrpc::take_record(oncrpc::frame(std::string(2u << 20, 'y')), used, rec, bad));
    CHECK(rec.size() == oncrpc::max_record);
}

TEST_CASE("oncrpc: a CALL's header, AUTH_SYS to its bounds")
{
    const std::string cred = auth_sys_body("client.lan", 16);
    const std::string rec = call_record(0x11223344, oncrpc::auth_sys, cred, "ARGS");
    oncrpc::call c;
    REQUIRE(oncrpc::parse_call(rec, c));
    CHECK(c.xid == 0x11223344);
    CHECK(c.prog == 100003);
    CHECK(c.vers == 4);
    CHECK(c.proc == 1);
    CHECK(c.cred_flavor == oncrpc::auth_sys);
    CHECK(c.args == "ARGS");
    oncrpc::auth_sys_cred a;
    REQUIRE(oncrpc::parse_auth_sys(c.cred, a));
    CHECK(a.machine == "client.lan");
    CHECK(a.uid == 1000);
    CHECK(a.gid == 100);
    CHECK(a.gids.size() == 16);
    CHECK_FALSE(oncrpc::parse_auth_sys(auth_sys_body("client.lan", 17), a));
    CHECK_FALSE(oncrpc::parse_auth_sys(auth_sys_body(std::string(256, 'm'), 0), a));
    CHECK(oncrpc::parse_auth_sys(auth_sys_body(std::string(255, 'm'), 0), a));
    CHECK_FALSE(oncrpc::parse_auth_sys(auth_sys_body("c", 1) + "x", a));
    // A credential over 400 bytes, a REPLY, RPC version 3, a header cut short.
    CHECK_FALSE(oncrpc::parse_call(call_record(1, oncrpc::auth_sys, std::string(404, 'c'), ""), c));
    CHECK(oncrpc::parse_call(call_record(1, oncrpc::auth_sys, std::string(400, 'c'), ""), c));
    CHECK_FALSE(oncrpc::parse_call(be({1, 1, 0, 0, 0, 0}), c));
    CHECK_FALSE(oncrpc::parse_call(be({1, 0, 3, 100003, 4, 0, 0, 0, 0, 0}), c));
    CHECK_FALSE(oncrpc::parse_call(rec.substr(0, 20), c));
}

TEST_CASE("oncrpc: replies as RFC 5531 lays them out")
{
    CHECK(oncrpc::accepted(7, oncrpc::accept_success, "RES") == be({7, 1, 0, 0, 0, 0}) + "RES");
    CHECK(oncrpc::accepted(7, oncrpc::prog_mismatch, {}, 4, 4) == be({7, 1, 0, 0, 0, 2, 4, 4}));
    CHECK(oncrpc::accepted(7, oncrpc::garbage_args) == be({7, 1, 0, 0, 0, 4}));
    CHECK(oncrpc::rpc_mismatch(7) == be({7, 1, 1, 0, 2, 2}));
    CHECK(oncrpc::auth_error(7, oncrpc::auth_tooweak) == be({7, 1, 1, 1, 5}));
    // RFC 9289 4.1: the probe's answer is accepted, with an AUTH_NONE verifier of "STARTTLS".
    CHECK(oncrpc::tls_probe_reply(9) == be({9, 1, 0, 0, 8}) + "STARTTLS" + be({0}));
}
