#include "nft.h"

#include <algorithm>

#include <algorithm>
#include <cstring>
#include <map>
#include <tuple>

#include <arpa/inet.h>
#include <endian.h>
#include <net/if.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_nat.h>

namespace socketley::nft
{

namespace
{

using netlink::message;

constexpr uint16_t type_of(uint16_t msg) { return static_cast<uint16_t>((NFNL_SUBSYS_NFTABLES << 8) | msg); }

void be32(message& m, uint16_t type, uint32_t v)
{
    const uint32_t b = htonl(v);
    m.attr(type, &b, sizeof b);
}

message command(uint16_t msg, uint16_t flags)
{
    message m(type_of(msg), static_cast<uint16_t>(NLM_F_REQUEST | flags));
    nfgenmsg g{};
    g.nfgen_family = NFPROTO_INET;
    g.version = NFNETLINK_V0;
    m.fixed(g);
    return m;
}

message batch(uint16_t which)
{
    message m(which, NLM_F_REQUEST);
    nfgenmsg g{};
    g.nfgen_family = AF_UNSPEC;
    g.version = NFNETLINK_V0;
    g.res_id = htons(NFNL_SUBSYS_NFTABLES);
    m.fixed(g);
    return m;
}

message table_msg(uint16_t msg, uint16_t flags, std::string_view table)
{
    message m = command(msg, flags);
    m.attr_str(NFTA_TABLE_NAME, table);
    return m;
}

// One expression of a rule: its name and what nest_data writes inside NFTA_EXPR_DATA.
template <class F>
void expr(message& m, const char* name, F&& nest_data)
{
    const size_t e = m.nest_begin(NFTA_LIST_ELEM);
    m.attr_str(NFTA_EXPR_NAME, name);
    const size_t d = m.nest_begin(NFTA_EXPR_DATA);
    nest_data();
    m.nest_end(d);
    m.nest_end(e);
}

void data_value(message& m, uint16_t type, const void* p, size_t n)
{
    const size_t d = m.nest_begin(type);
    m.attr(NFTA_DATA_VALUE, p, n);
    m.nest_end(d);
}

void meta(message& m, uint32_t key, uint32_t dreg)
{
    expr(m, "meta", [&] {
        be32(m, NFTA_META_KEY, key);
        be32(m, NFTA_META_DREG, dreg);
    });
}

void cmp(message& m, uint32_t sreg, uint32_t op, const void* p, size_t n)
{
    expr(m, "cmp", [&] {
        be32(m, NFTA_CMP_SREG, sreg);
        be32(m, NFTA_CMP_OP, op);
        data_value(m, NFTA_CMP_DATA, p, n);
    });
}

void payload(message& m, uint32_t base, uint32_t offset, uint32_t len, uint32_t dreg)
{
    expr(m, "payload", [&] {
        be32(m, NFTA_PAYLOAD_DREG, dreg);
        be32(m, NFTA_PAYLOAD_BASE, base);
        be32(m, NFTA_PAYLOAD_OFFSET, offset);
        be32(m, NFTA_PAYLOAD_LEN, len);
    });
}

void verdict(message& m, int32_t code)
{
    expr(m, "immediate", [&] {
        be32(m, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
        const size_t d = m.nest_begin(NFTA_IMMEDIATE_DATA);
        const size_t v = m.nest_begin(NFTA_DATA_VERDICT);
        be32(m, NFTA_VERDICT_CODE, static_cast<uint32_t>(code));
        m.nest_end(v);
        m.nest_end(d);
    });
}

// The rule's interface test: what is not from `ifname` is not this table's.
void from_interface(message& m, std::string_view ifname)
{
    char name[IFNAMSIZ]{};
    std::memcpy(name, ifname.data(), std::min<size_t>(ifname.size(), IFNAMSIZ - 1));
    meta(m, NFT_META_IIFNAME, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, name, sizeof name);
}

message rule_msg(std::string_view table)
{
    message m = command(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND);
    m.attr_str(NFTA_RULE_TABLE, table);
    m.attr_str(NFTA_RULE_CHAIN, "in");
    return m;
}

// Each set's key: the address, then the protocol and the port each in a register of their own, padded to four.
constexpr uint32_t key4 = 4 + 4 + 4, key6 = 16 + 4 + 4;
constexpr uint32_t set4_id = 1, set6_id = 2;

message set_msg(std::string_view table, const char* name, uint32_t id, bool v6)
{
    message m = command(NFT_MSG_NEWSET, NLM_F_CREATE);
    m.attr_str(NFTA_SET_TABLE, table);
    m.attr_str(NFTA_SET_NAME, name);
    be32(m, NFTA_SET_FLAGS, NFT_SET_INTERVAL | NFT_SET_CONCAT);
    // nft's datatype numbers, ipv4_addr (7) or ipv6_addr (8) . inet_proto (12) . inet_service (13), so `nft list` reads it.
    be32(m, NFTA_SET_KEY_TYPE, ((v6 ? 8u : 7u) << 12) | (12u << 6) | 13u);
    be32(m, NFTA_SET_KEY_LEN, v6 ? key6 : key4);
    be32(m, NFTA_SET_ID, id);
    const size_t desc = m.nest_begin(NFTA_SET_DESC);
    const size_t concat = m.nest_begin(NFTA_SET_DESC_CONCAT);
    for (const uint32_t len : {v6 ? 16u : 4u, 1u, 2u})
    {
        const size_t f = m.nest_begin(NFTA_LIST_ELEM);
        be32(m, NFTA_SET_FIELD_LEN, len);
        m.nest_end(f);
    }
    m.nest_end(concat);
    m.nest_end(desc);
    return m;
}

// The last address of a prefix: its bits past the length all set.
ip_block last_of(const ip_block& p)
{
    ip_block l = p;
    const int width = p.family == AF_INET ? 32 : 128;
    for (int bit = p.bits; bit < width; ++bit)
        l.addr[bit / 8] |= static_cast<uint8_t>(0x80 >> (bit % 8));
    return l;
}

ip_block first_of(const ip_block& p)
{
    ip_block f = p;
    const int width = p.family == AF_INET ? 32 : 128;
    for (int bit = p.bits; bit < width; ++bit)
        f.addr[bit / 8] &= static_cast<uint8_t>(~(0x80 >> (bit % 8)));
    return f;
}

bool covers(const ip_block& wide, const ip_block& narrow)
{
    if (wide.family != narrow.family || narrow.bits < wide.bits)
        return false;
    ip_block n = narrow;
    n.bits = wide.bits;
    return std::memcmp(first_of(wide).addr, first_of(n).addr, sizeof n.addr) == 0;
}

using ranges = std::vector<std::pair<uint16_t, uint16_t>>;

ranges merged(ranges r)
{
    std::sort(r.begin(), r.end());
    ranges out;
    for (const auto& [lo, hi] : r)
        if (!out.empty() && lo <= static_cast<uint32_t>(out.back().second) + 1)
            out.back().second = std::max(out.back().second, hi);
        else
            out.push_back({lo, hi});
    return out;
}

ranges minus(const ranges& a, const ranges& b)
{
    ranges out;
    for (auto [lo, hi] : a)
    {
        uint32_t at = lo;
        for (const auto& [blo, bhi] : b)
        {
            if (bhi < at || blo > hi)
                continue;
            if (blo > at)
                out.push_back({static_cast<uint16_t>(at), static_cast<uint16_t>(blo - 1)});
            at = static_cast<uint32_t>(bhi) + 1;
            if (at > hi)
                break;
        }
        if (at <= hi)
            out.push_back({static_cast<uint16_t>(at), hi});
    }
    return out;
}

struct element
{
    ip_block src;
    uint8_t proto;
    uint16_t lo, hi;
};

// The allowances as elements no two of which overlap, as a concatenated interval set requires: equal sources'
// ranges merged, and a source inside a wider one keeps only the ports the wider one does not already let in.
std::vector<element> disjoint(const std::vector<allow>& in, uint8_t family)
{
    std::map<std::tuple<uint8_t, uint8_t, std::string>, std::pair<ip_block, ranges>> by;
    for (const allow& a : in)
    {
        if (a.src.family != family)
            continue;
        ip_block p = first_of(a.src);
        const std::string key(reinterpret_cast<const char*>(p.addr), 16);
        auto& slot = by[{a.proto, p.bits, key}];
        slot.first = p;
        slot.second.push_back({a.lo, a.hi});
    }
    for (auto& [k, v] : by)
        v.second = merged(std::move(v.second));
    std::vector<element> out;
    for (const auto& [k, v] : by)
    {
        ranges r = v.second;
        for (const auto& [k2, w] : by)
            if (std::get<0>(k2) == std::get<0>(k) && std::get<1>(k2) < std::get<1>(k) && covers(w.first, v.first))
                r = minus(r, w.second);
        for (const auto& [lo, hi] : r)
            out.push_back({v.first, std::get<0>(k), lo, hi});
    }
    return out;
}

std::string key_bytes(const ip_block& addr, uint8_t proto, uint16_t port)
{
    std::string k(addr.family == AF_INET ? key4 : key6, '\0');
    const size_t a = addr.family == AF_INET ? 4 : 16;
    std::memcpy(k.data(), addr.addr, a);
    k[a] = static_cast<char>(proto);
    const uint16_t be = htons(port);
    std::memcpy(k.data() + a + 4, &be, 2);
    return k;
}

void elements(std::vector<message>& out, std::string_view table, const char* set, uint32_t id,
              const std::vector<element>& els)
{
    // A nested attribute's length is 16 bits, so the elements go in messages of a few hundred.
    for (size_t at = 0; at < els.size(); at += 400)
    {
        message m = command(NFT_MSG_NEWSETELEM, NLM_F_CREATE);
        m.attr_str(NFTA_SET_ELEM_LIST_TABLE, table);
        m.attr_str(NFTA_SET_ELEM_LIST_SET, set);
        be32(m, NFTA_SET_ELEM_LIST_SET_ID, id);
        const size_t list = m.nest_begin(NFTA_SET_ELEM_LIST_ELEMENTS);
        for (size_t i = at; i < std::min(els.size(), at + 400); ++i)
        {
            const element& e = els[i];
            const size_t one = m.nest_begin(NFTA_LIST_ELEM);
            const std::string lo = key_bytes(e.src, e.proto, e.lo), hi = key_bytes(last_of(e.src), e.proto, e.hi);
            data_value(m, NFTA_SET_ELEM_KEY, lo.data(), lo.size());
            data_value(m, NFTA_SET_ELEM_KEY_END, hi.data(), hi.size());
            m.nest_end(one);
        }
        m.nest_end(list);
        out.push_back(std::move(m));
    }
}

// The packet's family, and then its destination when `dst` is given, an address or a range: the tests a rule for one
// member or one range behind a router begins with.
void family_and_dst(message& m, bool v6, const ip_block* dst)
{
    const uint8_t family = v6 ? NFPROTO_IPV6 : NFPROTO_IPV4;
    meta(m, NFT_META_NFPROTO, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, &family, 1);
    if (!dst)
        return;
    const uint32_t n = v6 ? 16 : 4;
    // The range that is everything needs no test past the family.
    if (dst->bits == 0)
        return;
    payload(m, NFT_PAYLOAD_NETWORK_HEADER, v6 ? 24 : 16, n, NFT_REG_1);
    if (dst->bits < static_cast<int>(n * 8))
    {
        uint8_t mask[16] = {}, zero[16] = {};
        for (int b = 0; b < dst->bits; ++b)
            mask[b / 8] |= static_cast<uint8_t>(0x80 >> (b % 8));
        expr(m, "bitwise", [&] {
            be32(m, NFTA_BITWISE_SREG, NFT_REG_1);
            be32(m, NFTA_BITWISE_DREG, NFT_REG_1);
            be32(m, NFTA_BITWISE_LEN, n);
            data_value(m, NFTA_BITWISE_MASK, mask, n);
            data_value(m, NFTA_BITWISE_XOR, zero, n);
        });
        cmp(m, NFT_REG_1, NFT_CMP_EQ, first_of(*dst).addr, n);
        return;
    }
    cmp(m, NFT_REG_1, NFT_CMP_EQ, dst->addr, n);
}

void lookup_rule(std::vector<message>& out, std::string_view table, std::string_view ifname, bool v6,
                 const std::string& set, uint32_t set_id, const ip_block* dst = nullptr)
{
    message m = rule_msg(table);
    const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
    from_interface(m, ifname);
    family_and_dst(m, v6, dst);
    // The concatenation, each part in a register of its own from NFT_REG32_00 on.
    const uint32_t addr_words = v6 ? 4 : 1;
    payload(m, NFT_PAYLOAD_NETWORK_HEADER, v6 ? 8 : 12, v6 ? 16 : 4, NFT_REG32_00);
    meta(m, NFT_META_L4PROTO, NFT_REG32_00 + addr_words);
    payload(m, NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, NFT_REG32_00 + addr_words + 1);
    expr(m, "lookup", [&] {
        m.attr_str(NFTA_LOOKUP_SET, set);
        be32(m, NFTA_LOOKUP_SET_ID, set_id);
        be32(m, NFTA_LOOKUP_SREG, NFT_REG32_00);
    });
    verdict(m, NF_ACCEPT);
    m.nest_end(exprs);
    out.push_back(std::move(m));
}

// iifname "<if>" <family> daddr <dst> drop: what no set of the member's let through.
void drop_to(std::vector<message>& out, std::string_view table, std::string_view ifname, bool v6, const ip_block& dst)
{
    message m = rule_msg(table);
    const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
    from_interface(m, ifname);
    family_and_dst(m, v6, &dst);
    verdict(m, NF_DROP);
    m.nest_end(exprs);
    out.push_back(std::move(m));
}

// iifname "<if>" <family> saddr <member> daddr != <self> accept: a member's packets to another node, which holds its
// own rules; those to the hub itself fall to the hub's sets, before this.
void accept_from(std::vector<message>& out, std::string_view table, std::string_view ifname, bool v6,
                 const ip_block& member, const ip_block& self)
{
    message m = rule_msg(table);
    const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
    from_interface(m, ifname);
    family_and_dst(m, v6, nullptr);
    payload(m, NFT_PAYLOAD_NETWORK_HEADER, v6 ? 8 : 12, v6 ? 16 : 4, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, member.addr, v6 ? 16 : 4);
    payload(m, NFT_PAYLOAD_NETWORK_HEADER, v6 ? 24 : 16, v6 ? 16 : 4, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_NEQ, self.addr, v6 ? 16 : 4);
    verdict(m, NF_ACCEPT);
    m.nest_end(exprs);
    out.push_back(std::move(m));
}

}   // namespace

std::vector<message> replace_table(std::string_view table, std::string_view ifname, const std::vector<allow>& allowed,
                                   size_t& ack, const std::vector<forwarded>& members, const ip_block& self4,
                                   const ip_block& self6, const std::vector<routed>& routes)
{
    std::vector<message> out;
    out.push_back(batch(NFNL_MSG_BATCH_BEGIN));
    // Made if missing, so the deletion after it never fails, then made again empty.
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(table_msg(NFT_MSG_DELTABLE, 0, table));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    {
        message c = command(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
        c.attr_str(NFTA_CHAIN_TABLE, table);
        c.attr_str(NFTA_CHAIN_NAME, "in");
        const size_t hook = c.nest_begin(NFTA_CHAIN_HOOK);
        be32(c, NFTA_HOOK_HOOKNUM, NF_INET_PRE_ROUTING);
        be32(c, NFTA_HOOK_PRIORITY, static_cast<uint32_t>(chain_priority));
        c.nest_end(hook);
        c.attr_str(NFTA_CHAIN_TYPE, "filter");
        be32(c, NFTA_CHAIN_POLICY, NF_ACCEPT);
        out.push_back(std::move(c));
    }
    out.push_back(set_msg(table, "allow4", set4_id, false));
    out.push_back(set_msg(table, "allow6", set6_id, true));
    elements(out, table, "allow4", set4_id, disjoint(allowed, AF_INET));
    elements(out, table, "allow6", set6_id, disjoint(allowed, AF_INET6));
    // A pair of sets a member, named by its place: m0_4, m0_6, m1_4...
    for (size_t i = 0; i < members.size(); ++i)
    {
        const std::string n4 = "m" + std::to_string(i) + "_4", n6 = "m" + std::to_string(i) + "_6";
        const uint32_t id4 = static_cast<uint32_t>(3 + 2 * i), id6 = id4 + 1;
        out.push_back(set_msg(table, n4.c_str(), id4, false));
        out.push_back(set_msg(table, n6.c_str(), id6, true));
        elements(out, table, n4.c_str(), id4, disjoint(members[i].allowed, AF_INET));
        elements(out, table, n6.c_str(), id6, disjoint(members[i].allowed, AF_INET6));
    }
    // A set a range behind this node, named by its place: r0, r1...
    for (size_t i = 0; i < routes.size(); ++i)
    {
        const bool v6 = routes[i].prefix.family == AF_INET6;
        if (routes[i].prefix.family != AF_INET && !v6)
            continue;
        const std::string name = "r" + std::to_string(i);
        const uint32_t id = static_cast<uint32_t>(3 + 2 * members.size() + i);
        out.push_back(set_msg(table, name.c_str(), id, v6));
        elements(out, table, name.c_str(), id, disjoint(routes[i].allowed, routes[i].prefix.family));
    }
    {
        // iifname "<if>" ct state established,related accept
        message m = rule_msg(table);
        const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
        from_interface(m, ifname);
        expr(m, "ct", [&] {
            be32(m, NFTA_CT_KEY, NFT_CT_STATE);
            be32(m, NFTA_CT_DREG, NFT_REG_1);
        });
        const uint32_t mask = NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED), zero = 0;
        expr(m, "bitwise", [&] {
            be32(m, NFTA_BITWISE_SREG, NFT_REG_1);
            be32(m, NFTA_BITWISE_DREG, NFT_REG_1);
            be32(m, NFTA_BITWISE_LEN, 4);
            data_value(m, NFTA_BITWISE_MASK, &mask, 4);
            data_value(m, NFTA_BITWISE_XOR, &zero, 4);
        });
        cmp(m, NFT_REG_1, NFT_CMP_NEQ, &zero, 4);
        verdict(m, NF_ACCEPT);
        m.nest_end(exprs);
        out.push_back(std::move(m));
    }
    // What goes to a member: its sets, then nothing.
    for (size_t i = 0; i < members.size(); ++i)
    {
        const uint32_t id4 = static_cast<uint32_t>(3 + 2 * i);
        if (members[i].v4.family == AF_INET)
        {
            lookup_rule(out, table, ifname, false, "m" + std::to_string(i) + "_4", id4, &members[i].v4);
            drop_to(out, table, ifname, false, members[i].v4);
        }
        if (members[i].v6.family == AF_INET6)
        {
            lookup_rule(out, table, ifname, true, "m" + std::to_string(i) + "_6", id4 + 1, &members[i].v6);
            drop_to(out, table, ifname, true, members[i].v6);
        }
    }
    // The ranges behind this node, the narrowest first, so an address is asked of the range that names it most
    // closely; the range that is everything waits until the node's own sets and its members' have had their say.
    std::vector<size_t> order;
    for (size_t i = 0; i < routes.size(); ++i)
        if (routes[i].prefix.family == AF_INET || routes[i].prefix.family == AF_INET6)
            order.push_back(i);
    std::stable_sort(order.begin(), order.end(), [&](size_t x, size_t y) { return routes[x].prefix.bits > routes[y].prefix.bits; });
    const uint32_t first_route_id = static_cast<uint32_t>(3 + 2 * members.size());
    const auto route_rules = [&](bool everything) {
        for (const size_t i : order)
        {
            const routed& r = routes[i];
            if ((r.prefix.bits == 0) != everything)
                continue;
            const bool v6 = r.prefix.family == AF_INET6;
            lookup_rule(out, table, ifname, v6, "r" + std::to_string(i), first_route_id + static_cast<uint32_t>(i), &r.prefix);
            if (!everything)
                drop_to(out, table, ifname, v6, r.prefix);
        }
    };
    route_rules(false);
    // With ranges behind it, the node's own sets answer for its own addresses alone.
    const bool own_only = !order.empty() && self4.family == AF_INET;
    lookup_rule(out, table, ifname, false, "allow4", set4_id, own_only ? &self4 : nullptr);
    lookup_rule(out, table, ifname, true, "allow6", set6_id, own_only && self6.family == AF_INET6 ? &self6 : nullptr);
    for (const forwarded& f : members)
    {
        if (f.v4.family == AF_INET && self4.family == AF_INET)
            accept_from(out, table, ifname, false, f.v4, self4);
        if (f.v6.family == AF_INET6 && self6.family == AF_INET6)
            accept_from(out, table, ifname, true, f.v6, self6);
    }
    route_rules(true);
    {
        // iifname "<if>" drop
        message m = rule_msg(table);
        const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
        from_interface(m, ifname);
        verdict(m, NF_DROP);
        m.nest_end(exprs);
        out.push_back(std::move(m));
    }
    ack = out.size() - 1;
    out.push_back(batch(NFNL_MSG_BATCH_END));
    return out;
}

std::vector<message> replace_nat(std::string_view table, std::string_view ifname, size_t& ack)
{
    std::vector<message> out;
    out.push_back(batch(NFNL_MSG_BATCH_BEGIN));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(table_msg(NFT_MSG_DELTABLE, 0, table));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    {
        message c = command(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
        c.attr_str(NFTA_CHAIN_TABLE, table);
        c.attr_str(NFTA_CHAIN_NAME, "in");
        const size_t hook = c.nest_begin(NFTA_CHAIN_HOOK);
        be32(c, NFTA_HOOK_HOOKNUM, NF_INET_POST_ROUTING);
        // After the kernel's own source NAT priority, as nft's `srcnat` is.
        be32(c, NFTA_HOOK_PRIORITY, 100);
        c.nest_end(hook);
        c.attr_str(NFTA_CHAIN_TYPE, "nat");
        be32(c, NFTA_CHAIN_POLICY, NF_ACCEPT);
        out.push_back(std::move(c));
    }
    {
        // iifname "<if>" oifname != "<if>" masquerade
        message m = rule_msg(table);
        const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
        from_interface(m, ifname);
        char name[IFNAMSIZ]{};
        std::memcpy(name, ifname.data(), std::min<size_t>(ifname.size(), IFNAMSIZ - 1));
        meta(m, NFT_META_OIFNAME, NFT_REG_1);
        cmp(m, NFT_REG_1, NFT_CMP_NEQ, name, sizeof name);
        expr(m, "masq", [] {});
        m.nest_end(exprs);
        out.push_back(std::move(m));
    }
    ack = out.size() - 1;
    out.push_back(batch(NFNL_MSG_BATCH_END));
    return out;
}

namespace
{

message chain_msg(std::string_view table, const char* name, uint32_t hook, int32_t priority, const char* type)
{
    message c = command(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
    c.attr_str(NFTA_CHAIN_TABLE, table);
    c.attr_str(NFTA_CHAIN_NAME, name);
    const size_t h = c.nest_begin(NFTA_CHAIN_HOOK);
    be32(c, NFTA_HOOK_HOOKNUM, hook);
    be32(c, NFTA_HOOK_PRIORITY, static_cast<uint32_t>(priority));
    c.nest_end(h);
    c.attr_str(NFTA_CHAIN_TYPE, type);
    be32(c, NFTA_CHAIN_POLICY, NF_ACCEPT);
    return c;
}

message rule_in(std::string_view table, const char* chain)
{
    message m = command(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND);
    m.attr_str(NFTA_RULE_TABLE, table);
    m.attr_str(NFTA_RULE_CHAIN, chain);
    return m;
}

// IPv4 UDP whose `addr_at` (12 the source, 16 the destination) is `addr`, and whose ports are those given, 0 for any.
void udp4_match(message& m, uint32_t addr_at, const in_addr& addr, uint16_t sport, uint16_t dport)
{
    const uint8_t v4 = NFPROTO_IPV4, udp = IPPROTO_UDP;
    meta(m, NFT_META_NFPROTO, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, &v4, 1);
    meta(m, NFT_META_L4PROTO, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, &udp, 1);
    payload(m, NFT_PAYLOAD_NETWORK_HEADER, addr_at, 4, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, &addr, 4);
    if (sport)
    {
        const uint16_t be = htons(sport);
        payload(m, NFT_PAYLOAD_TRANSPORT_HEADER, 0, 2, NFT_REG_1);
        cmp(m, NFT_REG_1, NFT_CMP_EQ, &be, 2);
    }
    if (dport)
    {
        const uint16_t be = htons(dport);
        payload(m, NFT_PAYLOAD_TRANSPORT_HEADER, 2, 2, NFT_REG_1);
        cmp(m, NFT_REG_1, NFT_CMP_EQ, &be, 2);
    }
}

void port_into(message& m, uint16_t port)
{
    const uint16_t be = htons(port);
    expr(m, "immediate", [&] {
        be32(m, NFTA_IMMEDIATE_DREG, NFT_REG_1);
        data_value(m, NFTA_IMMEDIATE_DATA, &be, 2);
    });
}

}   // namespace

std::vector<message> replace_pins(std::string_view table, uint32_t mark, const std::vector<pin>& pins, size_t& ack)
{
    std::vector<message> out;
    out.push_back(batch(NFNL_MSG_BATCH_BEGIN));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(table_msg(NFT_MSG_DELTABLE, 0, table));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    // Before conntrack sees what is sent (raw, -300).
    out.push_back(chain_msg(table, "probes", NF_INET_LOCAL_OUT, -300, "filter"));
    out.push_back(chain_msg(table, "pin_out", NF_INET_POST_ROUTING, 100, "nat"));
    out.push_back(chain_msg(table, "pin_in", NF_INET_PRE_ROUTING, -100, "nat"));
    {
        // meta mark <mark> notrack
        message m = rule_in(table, "probes");
        const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
        meta(m, NFT_META_MARK, NFT_REG_1);
        cmp(m, NFT_REG_1, NFT_CMP_EQ, &mark, 4);
        expr(m, "notrack", [] {});
        m.nest_end(exprs);
        out.push_back(std::move(m));
    }
    for (const pin& p : pins)
    {
        {
            // ip daddr <peer> udp sport <wg> udp dport <peer port> snat to :<local>
            message m = rule_in(table, "pin_out");
            const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
            udp4_match(m, 16, p.peer.sin_addr, p.wg_port, ntohs(p.peer.sin_port));
            port_into(m, p.local_port);
            expr(m, "nat", [&] {
                be32(m, NFTA_NAT_TYPE, NFT_NAT_SNAT);
                be32(m, NFTA_NAT_FAMILY, NFPROTO_IPV4);
                be32(m, NFTA_NAT_REG_PROTO_MIN, NFT_REG_1);
                be32(m, NFTA_NAT_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
            });
            m.nest_end(exprs);
            out.push_back(std::move(m));
        }
        {
            // ip saddr <peer> udp sport <peer port> udp dport <local> redirect to :<wg>
            message m = rule_in(table, "pin_in");
            const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
            udp4_match(m, 12, p.peer.sin_addr, ntohs(p.peer.sin_port), p.local_port);
            port_into(m, p.wg_port);
            expr(m, "redir", [&] {
                be32(m, NFTA_REDIR_REG_PROTO_MIN, NFT_REG_1);
                be32(m, NFTA_REDIR_FLAGS, NF_NAT_RANGE_PROTO_SPECIFIED);
            });
            m.nest_end(exprs);
            out.push_back(std::move(m));
        }
    }
    ack = out.size() - 1;
    out.push_back(batch(NFNL_MSG_BATCH_END));
    return out;
}

namespace
{

// Both ends of a UDP flow over IPv4: source address and port, destination address and port.
void flow4_match(message& m, const in_addr& src, uint16_t sport, const in_addr& dst, uint16_t dport)
{
    udp4_match(m, 12, src, sport, dport);
    payload(m, NFT_PAYLOAD_NETWORK_HEADER, 16, 4, NFT_REG_1);
    cmp(m, NFT_REG_1, NFT_CMP_EQ, &dst, 4);
}

// An address into register 1 and a port into register 2, which a nat expression takes as where to.
void address_port_into(message& m, const in_addr& addr, uint16_t port)
{
    expr(m, "immediate", [&] {
        be32(m, NFTA_IMMEDIATE_DREG, NFT_REG_1);
        data_value(m, NFTA_IMMEDIATE_DATA, &addr, 4);
    });
    const uint16_t be = htons(port);
    expr(m, "immediate", [&] {
        be32(m, NFTA_IMMEDIATE_DREG, NFT_REG_2);
        data_value(m, NFTA_IMMEDIATE_DATA, &be, 2);
    });
}

void nat_to(message& m, uint32_t type)
{
    expr(m, "nat", [&] {
        be32(m, NFTA_NAT_TYPE, type);
        be32(m, NFTA_NAT_FAMILY, NFPROTO_IPV4);
        be32(m, NFTA_NAT_REG_ADDR_MIN, NFT_REG_1);
        be32(m, NFTA_NAT_REG_PROTO_MIN, NFT_REG_2);
        be32(m, NFTA_NAT_FLAGS, NF_NAT_RANGE_MAP_IPS | NF_NAT_RANGE_PROTO_SPECIFIED);
    });
}

}   // namespace

std::vector<message> replace_relays(std::string_view table, const std::vector<relay_flow>& flows, size_t& ack)
{
    std::vector<message> out;
    out.push_back(batch(NFNL_MSG_BATCH_BEGIN));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(table_msg(NFT_MSG_DELTABLE, 0, table));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(chain_msg(table, "relay_in", NF_INET_PRE_ROUTING, -100, "nat"));
    out.push_back(chain_msg(table, "relay_out", NF_INET_POST_ROUTING, 100, "nat"));
    out.push_back(chain_msg(table, "relay_count", NF_INET_FORWARD, 0, "filter"));
    for (const relay_flow& f : flows)
        for (const bool from_a : {true, false})
        {
            const sockaddr_in& src = from_a ? f.a : f.b;
            const sockaddr_in& dst = from_a ? f.b : f.a;
            const uint16_t in_port = from_a ? f.port_a : f.port_b, out_port = from_a ? f.port_b : f.port_a;
            const in_addr& in_local = from_a ? f.local_a : f.local_b;
            const in_addr& out_local = from_a ? f.local_b : f.local_a;
            {
                // ip saddr <src> udp sport <src port> ip daddr <relay> udp dport <its port> dnat to <dst>
                message m = rule_in(table, "relay_in");
                const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
                flow4_match(m, src.sin_addr, ntohs(src.sin_port), in_local, in_port);
                address_port_into(m, dst.sin_addr, ntohs(dst.sin_port));
                nat_to(m, NFT_NAT_DNAT);
                m.nest_end(exprs);
                out.push_back(std::move(m));
            }
            {
                // ip saddr <src> udp sport <src port> ip daddr <dst> udp dport <dst port> snat to <relay>:<other port>
                message m = rule_in(table, "relay_out");
                const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
                flow4_match(m, src.sin_addr, ntohs(src.sin_port), dst.sin_addr, ntohs(dst.sin_port));
                address_port_into(m, out_local, out_port);
                nat_to(m, NFT_NAT_SNAT);
                m.nest_end(exprs);
                out.push_back(std::move(m));
            }
            {
                // ip saddr <src> udp sport <src port> counter: the forwarding hook sees every packet, not the first only.
                message m = rule_in(table, "relay_count");
                const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
                udp4_match(m, 12, src.sin_addr, ntohs(src.sin_port), 0);
                expr(m, "counter", [] {});
                m.nest_end(exprs);
                out.push_back(std::move(m));
            }
        }
    ack = out.size() - 1;
    out.push_back(batch(NFNL_MSG_BATCH_END));
    return out;
}

message dump_rules(std::string_view table)
{
    message m(type_of(NFT_MSG_GETRULE), NLM_F_REQUEST | NLM_F_DUMP);
    nfgenmsg g{};
    g.nfgen_family = NFPROTO_INET;
    g.version = NFNETLINK_V0;
    m.fixed(g);
    m.attr_str(NFTA_RULE_TABLE, table);
    return m;
}

void add_counters(const netlink::header& h, uint64_t& packets, uint64_t& bytes)
{
    if (h.type != type_of(NFT_MSG_NEWRULE) || h.payload.size() < sizeof(nfgenmsg))
        return;
    netlink::attributes rule(h.payload.substr(netlink::align(sizeof(nfgenmsg))));
    netlink::attribute a;
    while (rule.next(a))
    {
        if (a.type != NFTA_RULE_EXPRESSIONS)
            continue;
        netlink::attributes list(a.value);
        netlink::attribute e;
        while (list.next(e))
        {
            netlink::attributes parts(e.value);
            netlink::attribute p;
            bool counter = false;
            while (parts.next(p))
                if (p.type == NFTA_EXPR_NAME)
                    counter = p.text() == "counter";
                else if (p.type == NFTA_EXPR_DATA && counter)
                {
                    netlink::attributes data(p.value);
                    netlink::attribute d;
                    while (data.next(d))
                    {
                        uint64_t v = 0;
                        if (!d.as(v))
                            continue;
                        if (d.type == NFTA_COUNTER_PACKETS)
                            packets += be64toh(v);
                        else if (d.type == NFTA_COUNTER_BYTES)
                            bytes += be64toh(v);
                    }
                }
        }
    }
}

std::vector<message> replace_tracking(std::string_view table, std::string_view ifname, size_t& ack)
{
    std::vector<message> out;
    out.push_back(batch(NFNL_MSG_BATCH_BEGIN));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(table_msg(NFT_MSG_DELTABLE, 0, table));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    {
        message c = command(NFT_MSG_NEWCHAIN, NLM_F_CREATE);
        c.attr_str(NFTA_CHAIN_TABLE, table);
        c.attr_str(NFTA_CHAIN_NAME, "in");
        const size_t hook = c.nest_begin(NFTA_CHAIN_HOOK);
        be32(c, NFTA_HOOK_HOOKNUM, NF_INET_PRE_ROUTING);
        be32(c, NFTA_HOOK_PRIORITY, 0);
        c.nest_end(hook);
        c.attr_str(NFTA_CHAIN_TYPE, "filter");
        be32(c, NFTA_CHAIN_POLICY, NF_ACCEPT);
        out.push_back(std::move(c));
    }
    {
        // iifname "<if>" ct state established,related accept
        message m = rule_msg(table);
        const size_t exprs = m.nest_begin(NFTA_RULE_EXPRESSIONS);
        from_interface(m, ifname);
        expr(m, "ct", [&] {
            be32(m, NFTA_CT_KEY, NFT_CT_STATE);
            be32(m, NFTA_CT_DREG, NFT_REG_1);
        });
        const uint32_t mask = NF_CT_STATE_BIT(IP_CT_ESTABLISHED) | NF_CT_STATE_BIT(IP_CT_RELATED), zero = 0;
        expr(m, "bitwise", [&] {
            be32(m, NFTA_BITWISE_SREG, NFT_REG_1);
            be32(m, NFTA_BITWISE_DREG, NFT_REG_1);
            be32(m, NFTA_BITWISE_LEN, 4);
            data_value(m, NFTA_BITWISE_MASK, &mask, 4);
            data_value(m, NFTA_BITWISE_XOR, &zero, 4);
        });
        cmp(m, NFT_REG_1, NFT_CMP_NEQ, &zero, 4);
        verdict(m, NF_ACCEPT);
        m.nest_end(exprs);
        out.push_back(std::move(m));
    }
    ack = out.size() - 1;
    out.push_back(batch(NFNL_MSG_BATCH_END));
    return out;
}

std::vector<message> delete_table(std::string_view table, size_t& ack)
{
    std::vector<message> out;
    out.push_back(batch(NFNL_MSG_BATCH_BEGIN));
    out.push_back(table_msg(NFT_MSG_NEWTABLE, NLM_F_CREATE, table));
    out.push_back(table_msg(NFT_MSG_DELTABLE, 0, table));
    ack = out.size() - 1;
    out.push_back(batch(NFNL_MSG_BATCH_END));
    return out;
}

message dump_chains()
{
    message m(type_of(NFT_MSG_GETCHAIN), NLM_F_REQUEST | NLM_F_DUMP);
    nfgenmsg g{};
    g.nfgen_family = NFPROTO_UNSPEC;
    g.version = NFNETLINK_V0;
    m.fixed(g);
    return m;
}

bool parse_chain(const netlink::header& h, chain_info& out)
{
    if (h.type != type_of(NFT_MSG_NEWCHAIN) || h.payload.size() < sizeof(nfgenmsg))
        return false;
    out = chain_info{};
    nfgenmsg g{};
    std::memcpy(&g, h.payload.data(), sizeof g);
    out.family = g.nfgen_family;
    netlink::attributes attrs(h.payload.substr(netlink::align(sizeof g)));
    netlink::attribute a;
    while (attrs.next(a))
    {
        uint32_t v = 0;
        switch (a.type)
        {
            case NFTA_CHAIN_TABLE: out.table = std::string(a.text()); break;
            case NFTA_CHAIN_NAME: out.name = std::string(a.text()); break;
            case NFTA_CHAIN_POLICY:
                if (a.as(v))
                    out.policy = ntohl(v);
                break;
            case NFTA_CHAIN_HOOK:
            {
                out.base = true;
                netlink::attributes hook(a.value);
                netlink::attribute x;
                while (hook.next(x))
                    if (x.type == NFTA_HOOK_HOOKNUM && x.as(v))
                        out.hook = ntohl(v);
                    else if (x.type == NFTA_HOOK_PRIORITY && x.as(v))
                        out.priority = static_cast<int32_t>(ntohl(v));
                break;
            }
            default: break;
        }
    }
    return !out.table.empty() && !out.name.empty();
}

}   // namespace socketley::nft
