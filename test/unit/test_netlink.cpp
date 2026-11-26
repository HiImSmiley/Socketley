#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/net/netlink_codec.h"
#include "shared/net/nft.h"
#include "shared/net/rtnl.h"
#include "shared/net/wg_netlink.h"

#include <cerrno>
#include <fcntl.h>
#include <sched.h>
#include <string>
#include <unistd.h>
#include <vector>

#include <arpa/inet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <linux/wireguard.h>
#include <sys/socket.h>

using namespace socketley;
namespace nl = socketley::netlink;

namespace
{

ip_block block(const char* text)
{
    ip_block b;
    REQUIRE(ip_block::parse(text, b));
    return b;
}

// ─── the kernel half: this process in a user and network namespace of its own, root there ───

bool write_file(const char* path, const std::string& text)
{
    const int fd = ::open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    const bool ok = ::write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size());
    ::close(fd);
    return ok;
}

// Once: false when this machine does not let an unprivileged process have namespaces.
bool in_namespace()
{
    static int state = -1;
    if (state >= 0)
        return state == 1;
    const uid_t uid = ::getuid();
    const gid_t gid = ::getgid();
    state = 0;
    if (::unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
        return false;
    if (!write_file("/proc/self/setgroups", "deny") ||
        !write_file("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") ||
        !write_file("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1"))
        return false;
    state = 1;
    return true;
}

struct answer
{
    int err{1};
    std::string text;
    std::vector<std::string> messages;   // whole messages, header and all
};

// One request, asked and read to its end on a blocking socket.
answer ask(int protocol, nl::message m)
{
    static uint32_t seq = 1;
    answer a;
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    REQUIRE(fd >= 0);
    const int one = 1;
    ::setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one);
    ::setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof one);
    m.set_seq(++seq);
    const std::string& bytes = m.bytes();
    nlmsghdr h{};
    std::memcpy(&h, bytes.data(), sizeof h);
    const bool dump = (h.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    std::string b = bytes;
    if (!dump)
    {
        h.nlmsg_flags |= NLM_F_ACK;
        std::memcpy(b.data(), &h, sizeof h);
    }
    sockaddr_nl k{};
    k.nl_family = AF_NETLINK;
    REQUIRE(::sendto(fd, b.data(), b.size(), 0, reinterpret_cast<sockaddr*>(&k), sizeof k) ==
            static_cast<ssize_t>(b.size()));
    std::vector<char> buf(1 << 16);
    while (a.err == 1)
    {
        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        REQUIRE(n > 0);
        std::string_view d(buf.data(), static_cast<size_t>(n));
        nl::header x;
        bool bad = false;
        while (nl::next_message(d, x, bad))
        {
            if (x.seq != seq)
                continue;
            if (x.type == NLMSG_ERROR)
            {
                REQUIRE(nl::error_of(x, a.err, a.text));
                break;
            }
            if (x.type == NLMSG_DONE)
            {
                a.err = 0;
                break;
            }
            const char* start = x.payload.data() - sizeof(nlmsghdr);
            a.messages.emplace_back(start, x.payload.size() + sizeof(nlmsghdr));
        }
        REQUIRE_FALSE(bad);
    }
    ::close(fd);
    return a;
}

nl::header header_of(const std::string& whole)
{
    std::string_view d = whole;
    nl::header h;
    bool bad = false;
    REQUIRE(nl::next_message(d, h, bad));
    return h;
}

int link_index(std::string_view name)
{
    const answer a = ask(NETLINK_ROUTE, rtnl::get_link(name));
    if (a.err != 0 || a.messages.empty())
        return 0;
    rtnl::link_info li;
    REQUIRE(rtnl::parse_link(header_of(a.messages[0]), li));
    return li.index;
}

uint16_t wg_family()
{
    const answer a = ask(NETLINK_GENERIC, wg::get_family());
    REQUIRE(a.err == 0);
    REQUIRE(a.messages.size() == 1);
    uint16_t id = 0;
    REQUIRE(wg::parse_family(header_of(a.messages[0]), id));
    return id;
}

wg::device dump(uint16_t family, std::string_view name)
{
    const answer a = ask(NETLINK_GENERIC, wg::get_device(family, name));
    REQUIRE(a.err == 0);
    wg::device d;
    for (const std::string& m : a.messages)
        REQUIRE(wg::parse_device(header_of(m), d));
    return d;
}

void apply(uint16_t family, std::string_view name, const wg::wanted& w, const wg::device* have, size_t* count = nullptr)
{
    const std::vector<nl::message> reqs = wg::set_device(family, name, w, have);
    if (count)
        *count = reqs.size();
    for (const nl::message& m : reqs)
    {
        const answer a = ask(NETLINK_GENERIC, m);
        INFO(a.text);
        REQUIRE(a.err == 0);
    }
}

wg::peer peer_with(const char* allowed, const char* endpoint = nullptr, uint16_t port = 0)
{
    noise::keypair kp;
    REQUIRE(noise::generate(kp));
    wg::peer p;
    p.pub = kp.pub;
    std::string bad;
    REQUIRE(ip_block::parse_list(allowed, p.allowed, bad));
    if (endpoint)
    {
        auto& in = reinterpret_cast<sockaddr_in&>(p.endpoint);
        in.sin_family = AF_INET;
        in.sin_port = htons(port);
        REQUIRE(::inet_pton(AF_INET, endpoint, &in.sin_addr) == 1);
    }
    return p;
}

#define NEED_NAMESPACE()                                                                                              \
    if (!in_namespace())                                                                                              \
    {                                                                                                                 \
        MESSAGE("SKIP: no unprivileged user and network namespace here");                                            \
        return;                                                                                                       \
    }

}   // namespace

// ─── the codec, no kernel ───

TEST_CASE("a message is built aligned: its length set, attributes padded to four, a nest's length covering it")
{
    nl::message m(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, 7);
    ifinfomsg i{};
    m.fixed(i);
    m.attr_str(IFLA_IFNAME, "sl-x");   // 5 bytes with its NUL, padded to 8
    const size_t nest = m.nest_begin(IFLA_LINKINFO);
    m.attr_str(IFLA_INFO_KIND, "wireguard");   // 10 bytes, padded to 12
    m.nest_end(nest);
    const std::string& b = m.bytes();
    CHECK(b.size() == sizeof(nlmsghdr) + sizeof(ifinfomsg) + (4 + 8) + 4 + (4 + 12));
    CHECK(b.size() % 4 == 0);
    nl::header h;
    bool bad = false;
    std::string_view d = b;
    REQUIRE(nl::next_message(d, h, bad));
    CHECK(h.type == RTM_NEWLINK);
    CHECK(h.seq == 7);
    CHECK(d.empty());
    nl::attributes as(nl::after_fixed(h.payload, sizeof(ifinfomsg)));
    nl::attribute a;
    REQUIRE(as.next(a));
    CHECK(a.type == IFLA_IFNAME);
    CHECK(a.text() == "sl-x");
    REQUIRE(as.next(a));
    CHECK(a.type == IFLA_LINKINFO);
    CHECK(a.nested);
    nl::attributes inner(a.value);
    nl::attribute k;
    REQUIRE(inner.next(k));
    CHECK(k.text() == "wireguard");
    CHECK_FALSE(inner.next(k));
    CHECK_FALSE(as.next(a));
    CHECK_FALSE(as.bad());
}

TEST_CASE("a neighbour entry read: its address and MAC, v4 and v6; one with no address is none, no MAC is unresolved")
{
    const auto neigh = [](uint8_t family, std::string_view dst, std::string_view lladdr) {
        nl::message m(RTM_NEWNEIGH, 0, 1);
        ndmsg n{};
        n.ndm_family = family;
        n.ndm_ifindex = 3;
        n.ndm_state = NUD_REACHABLE;
        m.fixed(n);
        if (!dst.empty())
            m.attr(NDA_DST, dst);
        if (!lladdr.empty())
            m.attr(NDA_LLADDR, lladdr);
        return m.bytes();
    };
    const std::string mac("\x3c\x22\xfb\x12\x34\x56", 6);
    rtnl::neigh_info ni;
    REQUIRE(rtnl::parse_neighbour(header_of(neigh(AF_INET, std::string("\xc0\xa8\x01\x28", 4), mac)), ni));
    CHECK(ni.index == 3);
    CHECK(ni.addr.family == AF_INET);
    CHECK(ni.addr.bits == 32);
    CHECK(std::memcmp(ni.addr.addr, "\xc0\xa8\x01\x28", 4) == 0);
    CHECK(ni.lladdr == mac);
    CHECK(ni.state == NUD_REACHABLE);
    std::string v6(16, '\0');
    v6[0] = static_cast<char>(0xfe);
    v6[1] = static_cast<char>(0x80);
    v6[15] = 1;
    REQUIRE(rtnl::parse_neighbour(header_of(neigh(AF_INET6, v6, mac)), ni));
    CHECK(ni.addr.family == AF_INET6);
    CHECK(ni.addr.bits == 128);
    // Unresolved: no MAC yet.
    REQUIRE(rtnl::parse_neighbour(header_of(neigh(AF_INET, std::string("\x0a\x00\x00\x05", 4), {})), ni));
    CHECK(ni.lladdr.empty());
    // No address, a wrong-sized one, another family: none.
    CHECK_FALSE(rtnl::parse_neighbour(header_of(neigh(AF_INET, {}, mac)), ni));
    CHECK_FALSE(rtnl::parse_neighbour(header_of(neigh(AF_INET, std::string("\x0a\x00", 2), mac)), ni));
    CHECK_FALSE(rtnl::parse_neighbour(header_of(neigh(AF_BRIDGE, std::string("\x0a\x00\x00\x05", 4), mac)), ni));
}

TEST_CASE("a datagram of several messages is read one by one, and a cut or lying one is bad")
{
    nl::message a(16, 0, 1), b(17, 0, 2);
    a.attr_u32(1, 5);
    std::string d = a.bytes() + b.bytes();
    std::string_view v = d;
    nl::header h;
    bool bad = false;
    REQUIRE(nl::next_message(v, h, bad));
    CHECK(h.seq == 1);
    REQUIRE(nl::next_message(v, h, bad));
    CHECK(h.seq == 2);
    CHECK_FALSE(nl::next_message(v, h, bad));
    CHECK_FALSE(bad);

    std::string cut = d.substr(0, d.size() - 1);
    v = cut;
    REQUIRE(nl::next_message(v, h, bad));
    CHECK_FALSE(nl::next_message(v, h, bad));
    CHECK(bad);

    std::string lying = a.bytes();
    const uint32_t len = 4;   // shorter than its own header
    std::memcpy(lying.data(), &len, sizeof len);
    v = lying;
    CHECK_FALSE(nl::next_message(v, h, bad));
    CHECK(bad);

    // An attribute whose length runs past the message.
    std::string attr = std::string("\x40\x00\x01\x00", 4) + "abcd";
    nl::attributes as(attr);
    nl::attribute x;
    CHECK_FALSE(as.next(x));
    CHECK(as.bad());
}

TEST_CASE("an error answer gives its errno and the extended ACK's text, capped or with the request echoed")
{
    // Capped: nlmsgerr, then the TLVs.
    nl::message echo(RTM_NEWLINK, NLM_F_REQUEST, 9);
    nlmsgerr e{};
    e.error = -EEXIST;
    e.msg.nlmsg_len = sizeof(nlmsghdr);
    e.msg.nlmsg_seq = 9;
    nl::message err(NLMSG_ERROR, NLM_F_CAPPED | NLM_F_ACK_TLVS, 9);
    err.fixed(e);
    err.attr_str(NLMSGERR_ATTR_MSG, "File exists");
    nl::header h = header_of(err.bytes());
    int code = 0;
    std::string text;
    REQUIRE(nl::error_of(h, code, text));
    CHECK(code == -EEXIST);
    CHECK(text == "File exists");

    // Uncapped: the request's header echoed (sizeof nlmsghdr here) after the error code, then the TLVs.
    nl::message err2(NLMSG_ERROR, NLM_F_ACK_TLVS, 9);
    err2.fixed(e);
    err2.attr_str(NLMSGERR_ATTR_MSG, "Unknown device type");
    h = header_of(err2.bytes());
    REQUIRE(nl::error_of(h, code, text));
    CHECK(text == "Unknown device type");

    // An ACK is error 0, and a message that is not an error is not read as one.
    nlmsgerr ok{};
    nl::message ack(NLMSG_ERROR, NLM_F_CAPPED, 9);
    ack.fixed(ok);
    REQUIRE(nl::error_of(header_of(ack.bytes()), code, text));
    CHECK(code == 0);
    CHECK(text.empty());
    CHECK_FALSE(nl::error_of(header_of(echo.bytes()), code, text));
    // An echoed length that runs past the message is not followed.
    nlmsgerr liar{};
    liar.error = -EINVAL;
    liar.msg.nlmsg_len = 4000;
    nl::message err3(NLMSG_ERROR, NLM_F_ACK_TLVS, 9);
    err3.fixed(liar);
    REQUIRE(nl::error_of(header_of(err3.bytes()), code, text));
    CHECK(code == -EINVAL);
    CHECK(text.empty());
}

TEST_CASE("set_device with no device sends every peer whole and replaces what the kernel has")
{
    wg::wanted w;
    w.port = 41641;
    w.peers.push_back(peer_with("100.71.0.2/32,fd7a:115c:a1e0:ab12::2/128", "192.0.2.1", 41641));
    const std::vector<nl::message> reqs = wg::set_device(30, "sl-t", w, nullptr);
    REQUIRE(reqs.size() == 1);
    nl::message m = reqs[0];
    nl::header h = header_of(m.bytes());
    CHECK(h.type == 30);
    nl::attributes as(nl::after_fixed(h.payload, GENL_HDRLEN));
    nl::attribute a;
    bool replace = false, peers = false;
    while (as.next(a))
    {
        uint32_t f = 0;
        if (a.type == WGDEVICE_A_FLAGS && a.as(f))
            replace = f & WGDEVICE_F_REPLACE_PEERS;
        if (a.type == WGDEVICE_A_PEERS)
            peers = true;
    }
    CHECK(replace);
    CHECK(peers);
}

// ─── the kernel, in a namespace of this process's own ───

// A kernel that refuses the link skips these only where it has no WireGuard at all: one that has it and refuses is
// misreading the request, the very thing these test.
static bool wireguard_here() { return ::access("/sys/module/wireguard", F_OK) == 0; }

TEST_CASE("kernel: a WireGuard link made, found by name, raised with its MTU, refused twice with the kernel's text")
{
    NEED_NAMESPACE();
    answer a = ask(NETLINK_ROUTE, rtnl::new_wireguard("sl-a", 1280));
    if ((a.err == -EOPNOTSUPP || a.err == -ENOTSUP) && !wireguard_here())
    {
        MESSAGE("SKIP: this kernel has no WireGuard module loaded: " << a.text);
        return;
    }
    INFO(a.text);
    REQUIRE(a.err == 0);
    a = ask(NETLINK_ROUTE, rtnl::new_wireguard("sl-a", 1280));
    CHECK(a.err == -EEXIST);
    const int idx = link_index("sl-a");
    REQUIRE(idx > 0);
    a = ask(NETLINK_ROUTE, rtnl::set_link(idx, true, 1300));
    REQUIRE(a.err == 0);
    a = ask(NETLINK_ROUTE, rtnl::get_link("sl-a"));
    REQUIRE(a.messages.size() == 1);
    rtnl::link_info li;
    REQUIRE(rtnl::parse_link(header_of(a.messages[0]), li));
    CHECK(li.kind == "wireguard");
    CHECK(li.mtu == 1300);
    CHECK(li.name == "sl-a");
    a = ask(NETLINK_ROUTE, rtnl::get_link("sl-none"));
    CHECK(a.err == -ENODEV);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::del_link(idx)).err == 0);
    CHECK(link_index("sl-a") == 0);
}

TEST_CASE("kernel: addresses on the link, a route in a table of its own and the rule that sends the range there")
{
    NEED_NAMESPACE();
    if (ask(NETLINK_ROUTE, rtnl::new_wireguard("sl-b", 1280)).err != 0)
    {
        REQUIRE_FALSE(wireguard_here());
        MESSAGE("SKIP: no WireGuard link could be made");
        return;
    }
    const int idx = link_index("sl-b");
    REQUIRE(ask(NETLINK_ROUTE, rtnl::set_link(idx, true, 0)).err == 0);
    const ip_block v4 = block("100.71.0.2/32"), v6 = block("fd7a:115c:a1e0:ab12::2/128");
    REQUIRE(ask(NETLINK_ROUTE, rtnl::add_address(idx, v4)).err == 0);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::add_address(idx, v6)).err == 0);
    // Replacing is not an error.
    REQUIRE(ask(NETLINK_ROUTE, rtnl::add_address(idx, v4)).err == 0);
    answer a = ask(NETLINK_ROUTE, rtnl::dump_addresses(AF_UNSPEC));
    REQUIRE(a.err == 0);
    int found = 0;
    for (const std::string& m : a.messages)
    {
        rtnl::address_info ai;
        if (rtnl::parse_address(header_of(m), ai) && ai.index == idx)
            found += (ai.addr.family == AF_INET && ai.addr.bits == 32) || (ai.addr.family == AF_INET6 && ai.addr.bits == 128);
    }
    CHECK(found == 2);

    const uint32_t table = 0x5301;
    const ip_block r4 = block("100.71.0.0/16"), r6 = block("fd7a:115c:a1e0:ab12::/64");
    a = ask(NETLINK_ROUTE, rtnl::add_route(table, r4, idx, v4));
    INFO(a.text);
    REQUIRE(a.err == 0);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::add_route(table, r6, idx, v6)).err == 0);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::add_rule(table, 5301, r4)).err == 0);
    CHECK(ask(NETLINK_ROUTE, rtnl::add_rule(table, 5301, r4)).err == -EEXIST);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::add_rule(table, 5301, r6)).err == 0);
    a = ask(NETLINK_ROUTE, rtnl::dump_routes(AF_INET));
    bool route = false;
    for (const std::string& m : a.messages)
    {
        rtnl::route_info ri;
        if (rtnl::parse_route(header_of(m), ri) && ri.table == table && ri.oif == idx && ri.dst.bits == 16)
            route = true;
    }
    CHECK(route);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::del_rule(table, 5301, r4)).err == 0);
    CHECK(ask(NETLINK_ROUTE, rtnl::del_rule(table, 5301, r4)).err == -ENOENT);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::del_route(table, r4, idx)).err == 0);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::del_link(idx)).err == 0);
}

TEST_CASE("kernel: a device set, read back the same, then only what changed is sent")
{
    NEED_NAMESPACE();
    if (ask(NETLINK_ROUTE, rtnl::new_wireguard("sl-c", 1280)).err != 0)
    {
        REQUIRE_FALSE(wireguard_here());
        MESSAGE("SKIP: no WireGuard link could be made");
        return;
    }
    const uint16_t fam = wg_family();
    noise::keypair me;
    REQUIRE(noise::generate(me));
    wg::wanted w;
    w.priv = me.priv;
    w.port = 41641;
    w.fwmark = 0x5301;
    w.peers.push_back(peer_with("100.71.0.3/32,fd7a:115c:a1e0:ab12::3/128", "192.0.2.3", 41641));
    w.peers.push_back(peer_with("100.71.0.4/32", "192.0.2.4", 51820));
    w.peers.back().keepalive = 25;
    w.peers.push_back(peer_with("100.71.0.5/32"));
    apply(fam, "sl-c", w, nullptr);

    wg::device d = dump(fam, "sl-c");
    CHECK(d.name == "sl-c");
    CHECK(d.port == 41641);
    CHECK(d.fwmark == 0x5301);
    CHECK(d.pub == me.pub);
    REQUIRE(d.peers.size() == 3);
    size_t n = 99;
    // The same state wanted again sends nothing.
    apply(fam, "sl-c", w, &d, &n);
    CHECK(n == 0);

    // One endpoint moved, one peer gone, one new: exactly those go, in one request.
    auto& ep = reinterpret_cast<sockaddr_in&>(w.peers[0].endpoint);
    ep.sin_port = htons(41642);
    w.peers.erase(w.peers.begin() + 1);
    w.peers.push_back(peer_with("100.71.0.6/32"));
    const std::vector<nl::message> diff = wg::set_device(fam, "sl-c", w, &d);
    REQUIRE(diff.size() == 1);
    apply(fam, "sl-c", w, &d);
    d = dump(fam, "sl-c");
    REQUIRE(d.peers.size() == 3);
    bool moved = false;
    for (const auto& p : d.peers)
        if (p.pub == w.peers[0].pub)
            moved = reinterpret_cast<const sockaddr_in&>(p.endpoint).sin_port == htons(41642);
    CHECK(moved);
    apply(fam, "sl-c", w, &d, &n);
    CHECK(n == 0);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::del_link(link_index("sl-c"))).err == 0);
}

TEST_CASE("kernel: 1500 peers go in several requests and come back whole from a dump of several messages")
{
    NEED_NAMESPACE();
    if (ask(NETLINK_ROUTE, rtnl::new_wireguard("sl-d", 1280)).err != 0)
    {
        REQUIRE_FALSE(wireguard_here());
        MESSAGE("SKIP: no WireGuard link could be made");
        return;
    }
    const uint16_t fam = wg_family();
    noise::keypair me;
    REQUIRE(noise::generate(me));
    wg::wanted w;
    w.priv = me.priv;
    w.port = 41700;
    for (int i = 0; i < 1500; ++i)
    {
        const std::string a = "100.72." + std::to_string(i / 250) + "." + std::to_string(i % 250 + 1) + "/32";
        w.peers.push_back(peer_with(a.c_str()));
    }
    // One peer with many allowed addresses, so the kernel cuts it across dump messages.
    std::string many;
    for (int i = 0; i < 600; ++i)
        many += (many.empty() ? "" : ",") + std::string("10.") + std::to_string(i / 250) + "." +
                std::to_string(i % 250) + ".0/24";
    w.peers.push_back(peer_with(many.c_str()));
    size_t n = 0;
    apply(fam, "sl-d", w, nullptr, &n);
    CHECK(n > 1);
    const answer a = ask(NETLINK_GENERIC, wg::get_device(fam, "sl-d"));
    CHECK(a.messages.size() > 1);
    wg::device d = dump(fam, "sl-d");
    REQUIRE(d.peers.size() == 1501);
    CHECK(d.peers.back().allowed.size() == 600);
    apply(fam, "sl-d", w, &d, &n);
    CHECK(n == 0);
    REQUIRE(ask(NETLINK_ROUTE, rtnl::del_link(link_index("sl-d"))).err == 0);
}

// One transaction asked and read to the answer of its acked part.
answer ask_batch(std::vector<nl::message> parts, size_t ack)
{
    static uint32_t seq = 100000;
    answer a;
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    REQUIRE(fd >= 0);
    const int one = 1;
    ::setsockopt(fd, SOL_NETLINK, NETLINK_EXT_ACK, &one, sizeof one);
    const uint32_t s = ++seq;
    std::string all;
    for (size_t i = 0; i < parts.size(); ++i)
    {
        parts[i].set_seq(s);
        std::string b = parts[i].bytes();
        if (i == ack)
        {
            nlmsghdr h{};
            std::memcpy(&h, b.data(), sizeof h);
            h.nlmsg_flags |= NLM_F_ACK;
            std::memcpy(b.data(), &h, sizeof h);
        }
        all += b;
    }
    sockaddr_nl k{};
    k.nl_family = AF_NETLINK;
    REQUIRE(::sendto(fd, all.data(), all.size(), 0, reinterpret_cast<sockaddr*>(&k), sizeof k) ==
            static_cast<ssize_t>(all.size()));
    std::vector<char> buf(1 << 16);
    while (a.err == 1)
    {
        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        REQUIRE(n > 0);
        std::string_view d(buf.data(), static_cast<size_t>(n));
        nl::header x;
        bool bad = false;
        while (nl::next_message(d, x, bad))
            if (x.seq == s && x.type == NLMSG_ERROR)
            {
                int err = 0;
                std::string text;
                nl::error_of(x, err, text);
                a.err = err;
                a.text = text;
                break;
            }
    }
    ::close(fd);
    return a;
}

std::string run(const std::string& cmd)
{
    std::string out;
    if (FILE* f = ::popen((cmd + " 2>&1").c_str(), "r"))
    {
        char b[4096];
        size_t n;
        while ((n = ::fread(b, 1, sizeof b, f)) > 0)
            out.append(b, n);
        ::pclose(f);
    }
    return out;
}

TEST_CASE("kernel: an nftables table replaced in one transaction, overlapping allowances made disjoint, then gone")
{
    NEED_NAMESPACE();
    std::vector<nft::allow> allow;
    const auto add = [&](const char* src, uint8_t proto, uint16_t lo, uint16_t hi) {
        nft::allow a;
        REQUIRE(ip_block::parse(src, a.src));
        a.proto = proto;
        a.lo = lo;
        a.hi = hi;
        allow.push_back(a);
    };
    add("100.71.0.2", 6, 443, 443);
    add("100.71.0.0/24", 6, 400, 500);       // holds the one above: it keeps only what the /24 does not give
    add("100.71.0.2", 6, 22, 22);
    add("100.71.0.2", 6, 22, 23);            // merged with the one above
    add("100.71.0.3", 1, 0, 65535);
    add("fd7a:115c:a1e0::2", 17, 53, 53);
    size_t ack = 0;
    std::vector<nl::message> parts = nft::replace_table("socketley_mesh_t", "sl-t", allow, ack);
    answer a = ask_batch(std::move(parts), ack);
    if (a.err == -EPROTONOSUPPORT || a.err == -ENOENT)
    {
        MESSAGE("SKIP: no nf_tables here: " << a.text);
        return;
    }
    INFO(a.text);
    REQUIRE(a.err == 0);
    const std::string listed = run("timeout 5 nft list table inet socketley_mesh_t");
    MESSAGE(listed);
    if (listed.find("not found") == std::string::npos && listed.find("table inet") != std::string::npos)
    {
        CHECK(listed.find("hook prerouting priority") != std::string::npos);
        CHECK(listed.find("allow4") != std::string::npos);
        CHECK(listed.find("allow6") != std::string::npos);
        CHECK(listed.find("drop") != std::string::npos);
    }
    // The chain as a dump of every chain tells it.
    bool found = false;
    {
        const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
        REQUIRE(fd >= 0);
        nl::message m = nft::dump_chains();
        m.set_seq(7);
        const std::string& b = m.bytes();
        sockaddr_nl k{};
        k.nl_family = AF_NETLINK;
        REQUIRE(::sendto(fd, b.data(), b.size(), 0, reinterpret_cast<sockaddr*>(&k), sizeof k) > 0);
        std::vector<char> buf(1 << 16);
        bool done = false;
        while (!done)
        {
            const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
            REQUIRE(n > 0);
            std::string_view d(buf.data(), static_cast<size_t>(n));
            nl::header x;
            bool bad = false;
            while (nl::next_message(d, x, bad))
            {
                if (x.type == NLMSG_DONE || x.type == NLMSG_ERROR)
                    done = true;
                nft::chain_info c;
                if (nft::parse_chain(x, c) && c.table == "socketley_mesh_t")
                {
                    found = true;
                    CHECK(c.name == "in");
                    CHECK(c.base);
                    CHECK(c.hook == 0);
                    CHECK(c.priority == -150);
                    CHECK(c.policy == 1);
                }
            }
        }
        ::close(fd);
    }
    CHECK(found);
    // Replaced whole by a smaller one, then removed, and a second removal is no error.
    allow.resize(1);
    parts = nft::replace_table("socketley_mesh_t", "sl-t", allow, ack);
    a = ask_batch(std::move(parts), ack);
    INFO(a.text);
    CHECK(a.err == 0);
    parts = nft::delete_table("socketley_mesh_t", ack);
    a = ask_batch(std::move(parts), ack);
    CHECK(a.err == 0);
    parts = nft::delete_table("socketley_mesh_t", ack);
    a = ask_batch(std::move(parts), ack);
    CHECK(a.err == 0);
    const std::string gone = run("timeout 5 nft list table inet socketley_mesh_t");
    CHECK(gone.find("hook prerouting") == std::string::npos);
}
