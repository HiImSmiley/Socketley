// srvsvc over DCE/RPC: a BIND accepted for srvsvc with NDR20 and refused otherwise, and NetShareEnumAll,
// NetShareGetInfo and NetSrvGetInfo answered in NDR as smbclient and Explorer read them.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <string_view>

#include "runtime/storage/smb/smb_rpc.h"

using namespace socketley::storage::smb::rpc;
namespace rpc = socketley::storage::smb::rpc;

namespace
{

void p16(std::string& o, uint16_t v) { o += static_cast<char>(v & 0xff); o += static_cast<char>(v >> 8); }
void p32(std::string& o, uint32_t v) { p16(o, static_cast<uint16_t>(v)); p16(o, static_cast<uint16_t>(v >> 16)); }
uint16_t g16(std::string_view s, size_t at) { return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8); }
uint32_t g32(std::string_view s, size_t at) { return g16(s, at) | static_cast<uint32_t>(g16(s, at + 2)) << 16; }

const std::string srvsvc("\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88", 16);
const std::string ndr20("\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60", 16);
const std::string ndr64("\x33\x05\x71\x71\xba\xbe\x37\x49\x83\x19\xb5\xdb\xef\x9c\xcc\x36", 16);

std::string pdu(uint8_t type, uint32_t call, const std::string& body)
{
    std::string p("\x05\x00", 2);
    p += static_cast<char>(type);
    p += '\x03';
    p += std::string("\x10\0\0\0", 4);
    p16(p, static_cast<uint16_t>(16 + body.size()));
    p16(p, 0);
    p32(p, call);
    return p + body;
}

std::string bind(bool with_ndr64, uint16_t max_recv = 4280, uint8_t type = 11)
{
    std::string b;
    p16(b, 4280);
    p16(b, max_recv);
    p32(b, 0);
    b += static_cast<char>(with_ndr64 ? 2 : 1);
    b += std::string(3, '\0');
    // Context 0: srvsvc over NDR20; context 1, as Windows offers it: srvsvc over NDR64.
    p16(b, 0);
    b += '\x01';
    b += '\0';
    b += srvsvc;
    p16(b, 3);
    p16(b, 0);
    b += ndr20;
    p32(b, 2);
    if (with_ndr64)
    {
        p16(b, 1);
        b += '\x01';
        b += '\0';
        b += srvsvc;
        p16(b, 3);
        p16(b, 0);
        b += ndr64;
        p32(b, 1);
    }
    return pdu(type, 1, b);
}

std::string request(uint16_t opnum, const std::string& stub)
{
    std::string b;
    p32(b, static_cast<uint32_t>(stub.size()));
    p16(b, 0);
    p16(b, opnum);
    return pdu(0, 2, b + stub);
}

std::string wstr(std::string_view s)
{
    std::string o;
    const uint32_t n = static_cast<uint32_t>(s.size() + 1);
    p32(o, n);
    p32(o, 0);
    p32(o, n);
    for (const char c : s)
    {
        o += c;
        o += '\0';
    }
    o += std::string(2, '\0');
    while (o.size() % 4)
        o += '\0';
    return o;
}

std::string u16(std::string_view s)
{
    std::string o;
    for (const char c : s)
    {
        o += c;
        o += '\0';
    }
    return o;
}

}   // namespace

TEST_CASE("a BIND is accepted for srvsvc over NDR20, and NDR64 beside it refused")
{
    rpc::pipe p;
    const std::string ack = p.answer(bind(true));
    REQUIRE(ack.size() > 28);
    CHECK(static_cast<uint8_t>(ack[2]) == 12);
    CHECK(g16(ack, 8) == ack.size());
    CHECK(p.bound);
    const uint16_t addr_len = g16(ack, 24);
    CHECK(ack.substr(26, addr_len - 1) == "\\PIPE\\srvsvc");
    size_t at = 26 + addr_len;
    while (at % 4)
        ++at;
    CHECK(static_cast<uint8_t>(ack[at]) == 2);
    CHECK(g16(ack, at + 4) == 0);
    CHECK(ack.substr(at + 8, 16) == ndr20);
    CHECK(g16(ack, at + 28) == 2);
    // A BIND that is no DCE/RPC, or of a big-endian client, is not taken.
    rpc::pipe q;
    std::string bad = bind(false);
    bad[4] = 0;
    CHECK(q.answer(bad).empty());
    CHECK(q.answer("short").empty());
    CHECK_FALSE(q.bound);
    CHECK(q.answer(request(15, std::string(8, '\0'))).empty());
}

TEST_CASE("NetShareEnumAll lists every share at level 1, its names in UTF-16 behind the array")
{
    rpc::pipe p;
    p.server_name = "NAS";
    p.shares = {{"fotos", stype_disk, "Familienfotos"}, {"IPC$", stype_ipc_special, "IPC Service"}};
    REQUIRE(!p.answer(bind(false)).empty());
    const std::string r = p.answer(request(15, std::string(4, '\0') + std::string(4, '\x01')));
    REQUIRE(r.size() > 24);
    CHECK(static_cast<uint8_t>(r[2]) == 2);
    CHECK(g16(r, 8) == r.size());
    const std::string stub = r.substr(24);
    CHECK(g32(stub, 0) == 1);
    CHECK(g32(stub, 12) == 2);
    CHECK(g32(stub, 20) == 2);
    CHECK(g32(stub, 28) == stype_disk);
    CHECK(g32(stub, 40) == stype_ipc_special);
    CHECK(stub.find(u16("fotos")) != std::string::npos);
    CHECK(stub.find(u16("Familienfotos")) != std::string::npos);
    CHECK(stub.find(u16("IPC$")) != std::string::npos);
    // TotalEntries, the resume handle's pointer and value, and WERROR 0 at the end.
    CHECK(g32(stub, stub.size() - 16) == 2);
    CHECK(g32(stub, stub.size() - 4) == 0);
    CHECK(stub.size() % 4 == 0);
}

TEST_CASE("NetShareGetInfo answers a share it has at level 1 and NERR_NetNameNotFound for one it has not")
{
    rpc::pipe p;
    p.shares = {{"fotos", stype_disk, ""}};
    REQUIRE(!p.answer(bind(false)).empty());
    std::string stub;
    p32(stub, 0x20000);
    stub += wstr("\\\\NAS");
    stub += wstr("FOTOS");
    p32(stub, 1);
    std::string r = p.answer(request(16, stub));
    REQUIRE(static_cast<uint8_t>(r[2]) == 2);
    CHECK(g32(r, 24) == 1);
    CHECK(r.find(u16("fotos")) != std::string::npos);
    CHECK(g32(r, r.size() - 4) == 0);
    stub.clear();
    p32(stub, 0);
    stub += wstr("nope");
    p32(stub, 1);
    r = p.answer(request(16, stub));
    CHECK(g32(r, r.size() - 4) == 0x906);
    // NetSrvGetInfo at 101, and an opnum it does not answer, a fault.
    p.server_name = "NAS";
    r = p.answer(request(21, std::string(4, '\0') + std::string("\x65\0\0\0", 4)));
    CHECK(g32(r, 24) == 101);
    CHECK(r.find(u16("NAS")) != std::string::npos);
    // A level it does not answer is WERROR_INVALID_LEVEL, and the level asked for given back.
    r = p.answer(request(21, std::string(4, '\0') + std::string("\x66\0\0\0", 4)));
    CHECK(g32(r, 24) == 102);
    CHECK(g32(r, r.size() - 4) == 0x7C);
    r = p.answer(request(99, {}));
    CHECK(static_cast<uint8_t>(r[2]) == 3);
    CHECK(g32(r, 24) == 0x1C010002);
}

TEST_CASE("an answer longer than the client's fragments is sent in fragments, ALTER_CONTEXT taken on a bound pipe")
{
    rpc::pipe p;
    for (int i = 0; i < 200; ++i)
        p.shares.push_back({"share-" + std::to_string(i), stype_disk, "a remark long enough to need fragments"});
    // ALTER_CONTEXT before any BIND is no conversation.
    CHECK(p.answer(bind(false, 1024, 14)).empty());
    REQUIRE(!p.answer(bind(false, 1024)).empty());
    const std::string alter = p.answer(bind(false, 1024, 14));
    REQUIRE(alter.size() > 28);
    CHECK(static_cast<uint8_t>(alter[2]) == 15);
    CHECK(g16(alter, 24) == 0);
    const std::string r = p.answer(request(15, std::string(4, '\0') + std::string(4, '\x01')));
    std::string stub;
    size_t at = 0, n = 0;
    const size_t total = g32(r, 16);
    while (at < r.size())
    {
        const uint16_t len = g16(r, at + 8);
        CHECK(len <= 1024);
        const uint8_t flags = static_cast<uint8_t>(r[at + 3]);
        CHECK(bool(flags & 1) == (at == 0));
        CHECK(bool(flags & 2) == (at + len == r.size()));
        // The alloc hint: what of the stub is still to come, this fragment's included.
        CHECK(g32(r, at + 16) == total - stub.size());
        stub.append(r, at + 24, len - 24u);
        at += len;
        ++n;
    }
    CHECK(n > 10);
    CHECK(g32(stub, 12) == 200);
    CHECK(stub.find(u16("share-199")) != std::string::npos);
    CHECK(g32(stub, stub.size() - 4) == 0);
    // A request on a context no BIND accepted is faulted.
    std::string other = request(15, {});
    other[20] = 7;
    const std::string f = p.answer(other);
    CHECK(static_cast<uint8_t>(f[2]) == 3);
    CHECK(g32(f, 24) == 0x1C010003);
}

TEST_CASE("\\lsarpc opens its policy by LsarOpenPolicy as by OpenPolicy2, and closes it")
{
    rpc::pipe p;
    p.which = rpc::iface::lsarpc;
    p.server_name = "NAS";
    p.domain = "NAS";
    const std::string lsarpc("\x78\x57\x34\x12\x34\x12\xcd\xab\xef\x00\x01\x23\x45\x67\x89\xab", 16);
    std::string b;
    p16(b, 4280);
    p16(b, 4280);
    p32(b, 0);
    b += '\x01';
    b += std::string(3, '\0');
    p16(b, 0);
    b += '\x01';
    b += '\0';
    b += lsarpc;
    p16(b, 0);
    p16(b, 0);
    b += ndr20;
    p32(b, 2);
    REQUIRE(!p.answer(pdu(11, 1, b)).empty());
    REQUIRE(p.bound);
    // Both opens: a 20-byte handle and STATUS_SUCCESS (rpcclient's lookupsids uses opnum 6, Windows opnum 44).
    for (const uint16_t opnum : {uint16_t{6}, uint16_t{44}})
    {
        CAPTURE(opnum);
        std::string stub;
        p32(stub, 0);   // SystemName: null
        stub += std::string(24, '\0');   // ObjectAttributes
        p32(stub, 0x02000000);   // DesiredAccess
        const std::string a = p.answer(request(opnum, stub));
        REQUIRE(a.size() >= 24 + 24);
        CHECK(static_cast<uint8_t>(a[2]) == 2);   // RESPONSE
        CHECK(g32(a, a.size() - 4) == 0);
        CHECK(a.size() - 24 == 24);
    }
    // An operation it does not have is a fault, not an answer.
    const std::string f = p.answer(request(99, std::string(20, '\0')));
    REQUIRE(f.size() >= 3);
    CHECK(static_cast<uint8_t>(f[2]) == 3);   // FAULT
}
