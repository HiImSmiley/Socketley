#pragma once
// Netlink's messages built and read: the nlmsghdr, a generic netlink header, attributes aligned to four bytes and
// nested, a datagram of several messages, and the kernel's error answer with its extended ACK's text.  Pure: bytes in
// and out, no socket; rtnl.h, wg_netlink.h and fast_lo build their requests with it.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

#include <linux/genetlink.h>
#include <linux/netlink.h>

namespace socketley::netlink
{

inline constexpr size_t align(size_t n) { return (n + 3) & ~size_t{3}; }

// One request, built in place: the header first, then a family's own struct or genl header, then attributes.
class message
{
public:
    message(uint16_t type, uint16_t flags, uint32_t seq = 0)
    {
        nlmsghdr h{};
        h.nlmsg_type = type;
        h.nlmsg_flags = flags;
        h.nlmsg_seq = seq;
        raw(&h, sizeof h);
    }

    // The generic netlink header a family's command goes in.
    void genl(uint8_t cmd, uint8_t version)
    {
        genlmsghdr g{};
        g.cmd = cmd;
        g.version = version;
        raw(&g, sizeof g);
    }

    // A family's fixed struct (ifinfomsg, ifaddrmsg, rtmsg...), padded.
    template <class T>
    void fixed(const T& t)
    {
        raw(&t, sizeof t);
    }

    void attr(uint16_t type, const void* p, size_t n)
    {
        nlattr a{};
        a.nla_len = static_cast<uint16_t>(NLA_HDRLEN + n);
        a.nla_type = type;
        raw(&a, sizeof a);
        raw(p, n);
    }
    void attr(uint16_t type, std::string_view v) { attr(type, v.data(), v.size()); }
    // A NUL-terminated string, as the kernel's NLA_NUL_STRING and NLA_STRING attributes take one.
    void attr_str(uint16_t type, std::string_view v)
    {
        std::string s(v);
        attr(type, s.c_str(), s.size() + 1);
    }
    void attr_u8(uint16_t type, uint8_t v) { attr(type, &v, sizeof v); }
    void attr_u16(uint16_t type, uint16_t v) { attr(type, &v, sizeof v); }
    void attr_u32(uint16_t type, uint32_t v) { attr(type, &v, sizeof v); }
    void attr_u64(uint16_t type, uint64_t v) { attr(type, &v, sizeof v); }
    void flag(uint16_t type) { attr(type, nullptr, 0); }

    // A nested attribute's start, whose length nest_end() fills in once what it holds is written.
    size_t nest_begin(uint16_t type)
    {
        const size_t at = m_b.size();
        nlattr a{};
        a.nla_type = static_cast<uint16_t>(type | NLA_F_NESTED);
        raw(&a, sizeof a);
        return at;
    }
    void nest_end(size_t at)
    {
        const uint16_t len = static_cast<uint16_t>(m_b.size() - at);
        std::memcpy(m_b.data() + at, &len, sizeof len);
    }

    // The message with its length set, ready to send.
    const std::string& bytes()
    {
        const uint32_t len = static_cast<uint32_t>(m_b.size());
        std::memcpy(m_b.data(), &len, sizeof len);
        return m_b;
    }
    size_t size() const { return m_b.size(); }
    void set_seq(uint32_t seq) { std::memcpy(m_b.data() + offsetof(nlmsghdr, nlmsg_seq), &seq, sizeof seq); }

private:
    void raw(const void* p, size_t n)
    {
        if (n)
            m_b.append(static_cast<const char*>(p), n);
        m_b.append(align(n) - n, '\0');
    }
    std::string m_b;
};

// One message of a datagram the kernel sent.
struct header
{
    uint16_t type{0};
    uint16_t flags{0};
    uint32_t seq{0};
    uint32_t pid{0};
    // What follows the nlmsghdr, the family's struct first.
    std::string_view payload;
};

// The next message of `buf`, which is advanced past it; false at the end, and with `bad` set when what is left is not a
// whole message.
inline bool next_message(std::string_view& buf, header& out, bool& bad)
{
    bad = false;
    if (buf.empty())
        return false;
    nlmsghdr h{};
    if (buf.size() < sizeof h)
    {
        bad = true;
        return false;
    }
    std::memcpy(&h, buf.data(), sizeof h);
    if (h.nlmsg_len < sizeof h || h.nlmsg_len > buf.size())
    {
        bad = true;
        return false;
    }
    out.type = h.nlmsg_type;
    out.flags = h.nlmsg_flags;
    out.seq = h.nlmsg_seq;
    out.pid = h.nlmsg_pid;
    out.payload = buf.substr(sizeof h, h.nlmsg_len - sizeof h);
    buf.remove_prefix(std::min(buf.size(), align(h.nlmsg_len)));
    return true;
}

struct attribute
{
    uint16_t type{0};
    bool nested{false};
    std::string_view value;

    template <class T>
    bool as(T& v) const
    {
        if (value.size() != sizeof(T))
            return false;
        std::memcpy(&v, value.data(), sizeof(T));
        return true;
    }
    // A NUL-terminated string's text without its NUL.
    std::string_view text() const
    {
        const size_t nul = value.find('\0');
        return nul == std::string_view::npos ? value : value.substr(0, nul);
    }
};

// The attributes of a message or of a nested attribute, one after the other.
class attributes
{
public:
    explicit attributes(std::string_view s) : m_s(s) {}
    // The next one; false at the end, and with bad() when what is left is not a whole attribute.
    bool next(attribute& a)
    {
        if (m_s.empty())
            return false;
        nlattr h{};
        if (m_s.size() < sizeof h)
            return fail();
        std::memcpy(&h, m_s.data(), sizeof h);
        if (h.nla_len < sizeof h || h.nla_len > m_s.size())
            return fail();
        a.type = h.nla_type & NLA_TYPE_MASK;
        a.nested = (h.nla_type & NLA_F_NESTED) != 0;
        a.value = m_s.substr(sizeof h, h.nla_len - sizeof h);
        m_s.remove_prefix(std::min(m_s.size(), align(h.nla_len)));
        return true;
    }
    bool bad() const { return m_bad; }

private:
    bool fail()
    {
        m_bad = true;
        m_s = {};
        return false;
    }
    std::string_view m_s;
    bool m_bad{false};
};

// The payload past a family's fixed struct of `fixed` bytes, empty when the message is shorter than that.
inline std::string_view after_fixed(std::string_view payload, size_t fixed)
{
    return payload.size() < align(fixed) ? std::string_view{} : payload.substr(align(fixed));
}

// An NLMSG_ERROR's code (0 for an ACK, else a negative errno) and the extended ACK's text, which the kernel adds when
// the socket asked for NETLINK_EXT_ACK; false when the message is not one.
inline bool error_of(const header& h, int& err, std::string& text)
{
    text.clear();
    if (h.type != NLMSG_ERROR || h.payload.size() < sizeof(nlmsgerr))
        return false;
    nlmsgerr e{};
    std::memcpy(&e, h.payload.data(), sizeof e);
    err = e.error;
    // The request is echoed after the error unless the socket set NETLINK_CAP_ACK, and the TLVs follow either way.
    size_t at = sizeof e;
    if (!(h.flags & NLM_F_CAPPED))
        at = sizeof(int) + e.msg.nlmsg_len;
    if ((h.flags & NLM_F_ACK_TLVS) && align(at) <= h.payload.size())
    {
        attributes tlv(h.payload.substr(align(at)));
        attribute a;
        while (tlv.next(a))
            if (a.type == NLMSGERR_ATTR_MSG)
                text = std::string(a.text());
    }
    return true;
}

}   // namespace socketley::netlink
