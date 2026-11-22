#include "idp_kerberos.h"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>

#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>

#include "idp_accounts.h"
#include "../../shared/net/dns_feed.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/runtime/runtime_instance.h"
#include "../../shared/util/logging.h"
#include "../../shared/persist/paths.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::idp
{

namespace
{

constexpr int32_t etypes[] = {krb5::etype_aes256_sha1, krb5::etype_aes128_sha1, krb5::etype_aes256_sha384,
                              krb5::etype_aes128_sha256};
// A KDC message over TCP is no longer than this (a ticket with authorization data is a few KiB).
constexpr uint32_t tcp_max = 64 * 1024;

std::string hex(std::string_view s)
{
    static constexpr char d[] = "0123456789abcdef";
    std::string o;
    o.reserve(s.size() * 2);
    for (const char c : s)
    {
        o += d[static_cast<uint8_t>(c) >> 4];
        o += d[static_cast<uint8_t>(c) & 15];
    }
    return o;
}

bool unhex(std::string_view h, std::string& out)
{
    if (h.size() % 2)
        return false;
    out.clear();
    for (size_t i = 0; i < h.size(); i += 2)
    {
        unsigned v = 0;
        const auto [p, ec] = std::from_chars(h.data() + i, h.data() + i + 2, v, 16);
        if (ec != std::errc{} || p != h.data() + i + 2)
            return false;
        out += static_cast<char>(v);
    }
    return true;
}

std::string upper(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
    return o;
}

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + 32);
    return o;
}

std::vector<std::string> domains_of(std::string_view list)
{
    std::vector<std::string> out;
    for (size_t at = 0; at < list.size();)
    {
        const size_t comma = std::min(list.find(',', at), list.size());
        std::string_view d = list.substr(at, comma - at);
        while (!d.empty() && d.front() == ' ')
            d.remove_prefix(1);
        while (!d.empty() && d.back() == ' ')
            d.remove_suffix(1);
        if (!d.empty())
            out.push_back(lower(d));
        at = comma + 1;
    }
    return out;
}

// The Kerberos column of drive_keys lines: the sixth, tab-separated.
std::string_view kerberos_column(std::string_view line)
{
    for (int i = 0; i < 5; ++i)
    {
        const size_t tab = line.find('\t');
        if (tab == std::string_view::npos)
            return {};
        line.remove_prefix(tab + 1);
    }
    return line.substr(0, line.find('\t'));
}

}   // namespace

std::string realm_of(std::string_view domains)
{
    const std::vector<std::string> d = domains_of(domains);
    return d.empty() ? std::string() : upper(d.front());
}

std::string drive_kerberos_keys(std::string_view password, std::string_view realm, std::string_view user)
{
    if (realm.empty() || user.empty())
        return {};
    // The salt MIT and Windows use for a user principal: the realm, then the name.
    std::string salt(realm);
    salt += user;
    std::string out = hex(salt) + ";";
    bool first = true;
    for (const int32_t e : etypes)
    {
        krb5::key k;
        if (!krb5::string_to_key(e, password, salt, {}, k))
            continue;
        if (!first)
            out += ',';
        first = false;
        out += std::to_string(e) + ":" + hex(k.bytes);
    }
    return first ? std::string() : out;
}

std::string idp_krb5_keys_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".krb5")).string();
}

std::string idp_keytab_path(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "idp" / (std::string(runtime_name) + ".keytab")).string();
}

bool read_idp_keytab(std::string_view idp_name, std::vector<krb5::keytab_entry>& out)
{
    std::string bytes;
    if (!socketley::read_file(idp_keytab_path(idp_name), bytes, {.missing_ok = false, .max_bytes = 1u << 20}))
        return false;
    return krb5::decode_keytab(bytes, out) && !out.empty();
}

kdc_service::kdc_service(event_loop& loop, io_handler* owner, runtime_instance& rt, const account_store& accounts)
    : m_loop(loop), m_owner(owner), m_accounts(accounts), m_tcp(loop, owner, rt, *this, 256)
{
}

kdc_service::~kdc_service()
{
    stop();
}

bool kdc_service::load_or_make_keys(std::string_view runtime_name, std::string_view domains, std::string& why)
{
    // Lines "principal TAB kvno TAB etype TAB key hex", the services this realm has.
    const std::string path = idp_krb5_keys_path(runtime_name);
    std::string text;
    m_services.clear();
    if (socketley::read_file(path, text, {.missing_ok = true, .max_bytes = 1u << 20}, &why) && !text.empty())
        for (size_t at = 0; at < text.size();)
        {
            const size_t nl = std::min(text.find('\n', at), text.size());
            const std::string_view l = std::string_view(text).substr(at, nl - at);
            at = nl + 1;
            std::vector<std::string_view> f;
            for (size_t p = 0; p <= l.size();)
            {
                const size_t tab = std::min(l.find('\t', p), l.size());
                f.push_back(l.substr(p, tab - p));
                p = tab + 1;
            }
            service_key s;
            if (f.size() != 4)
                continue;
            s.name.assign(f[0]);
            std::from_chars(f[1].data(), f[1].data() + f[1].size(), s.kvno);
            std::from_chars(f[2].data(), f[2].data() + f[2].size(), s.k.etype);
            if (!unhex(f[3], s.k.bytes) || s.k.bytes.size() != krb5::key_bytes(s.k.etype))
                continue;
            m_services.push_back(std::move(s));
        }
    // Every service of every domain, each AES type: those missing are made (a domain added later gets its own).
    std::vector<std::string> names{"krbtgt/" + m_realm};
    for (const std::string& d : domains_of(domains))
        for (const char* svc : {"cifs", "host", "nfs"})
            names.push_back(std::string(svc) + "/" + d);
    bool made = false;
    for (const std::string& n : names)
        for (const int32_t e : etypes)
            if (std::none_of(m_services.begin(), m_services.end(),
                             [&](const service_key& s) { return s.name == n && s.k.etype == e; }))
            {
                service_key s;
                s.name = n;
                s.kvno = 1;
                s.k = krb5::random_key(e);
                if (s.k.bytes.empty())
                {
                    why = "no randomness for a Kerberos key";
                    return false;
                }
                m_services.push_back(std::move(s));
                made = true;
            }
    if (made)
    {
        std::string out;
        for (const service_key& s : m_services)
            out += s.name + "\t" + std::to_string(s.kvno) + "\t" + std::to_string(s.k.etype) + "\t" + hex(s.k.bytes) +
                   "\n";
        if (!socketley::replace_file(path, out, socketley::durability::data_and_dir, &why, 0600))
            return false;
    }
    // The keytab of the services a storage accepts tickets for: all but krbtgt.
    std::vector<krb5::keytab_entry> kt;
    const int64_t now = wall::now_sec();
    for (const service_key& s : m_services)
        if (!s.name.starts_with("krbtgt/"))
            kt.push_back({s.name, m_realm, s.kvno, s.k, now});
    return socketley::replace_file(idp_keytab_path(runtime_name), krb5::encode_keytab(kt),
                                             socketley::durability::data_and_dir, &why, 0600);
}

bool kdc_service::start(std::string_view runtime_name, std::string_view domains, std::string_view bind, uint16_t port,
                        std::string& why)
{
    m_realm = realm_of(domains);
    if (m_realm.empty())
    {
        why = "--kerberos needs the idp's --domain, whose first name in capitals is the realm";
        return false;
    }
    if (!load_or_make_keys(runtime_name, domains, why))
        return false;
    m_kdc = std::make_unique<krb5::kdc>(m_realm, *this, [](int64_t& s, int32_t& us)
    {
        const int64_t ms = wall::now_ms();
        s = ms / 1000;
        us = static_cast<int32_t>((ms % 1000) * 1000);
    });
    // UDP on the address --bind names (or every address, IPv4 and IPv6), TCP beside it.
    if (bind.empty())
    {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        if (!open_udp(AF_INET, reinterpret_cast<const sockaddr*>(&a), sizeof a, why))
            return false;
        sockaddr_in6 a6{};
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(port);
        std::string why6;
        if (!open_udp(AF_INET6, reinterpret_cast<const sockaddr*>(&a6), sizeof a6, why6))
            LOG_INFO(("idp: Kerberos over UDP on IPv4 only: " + why6).c_str());
    }
    else
    {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        sockaddr_in6 a6{};
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(port);
        const std::string b(bind);
        if (::inet_pton(AF_INET, b.c_str(), &a.sin_addr) == 1)
        {
            if (!open_udp(AF_INET, reinterpret_cast<const sockaddr*>(&a), sizeof a, why))
                return false;
        }
        else if (::inet_pton(AF_INET6, b.c_str(), &a6.sin6_addr) == 1)
        {
            if (!open_udp(AF_INET6, reinterpret_cast<const sockaddr*>(&a6), sizeof a6, why))
                return false;
        }
        else
        {
            why = "--bind " + b + " is no address";
            return false;
        }
    }
    if (!m_tcp.listen_tcp(bind, port, false, false, why))
        return false;
    m_tcp.start_accepting();
    for (auto& ep : m_udp)
        arm_udp(*ep);
    LOG_INFO(("idp: Kerberos KDC of the realm " + m_realm + " on port " + std::to_string(port)).c_str());
    // Where clients find it (RFC 4120 7.2.3.2 SRV, MIT's _kerberos TXT naming the realm), for a dns runtime whose
    // zones hold the domain; no kpasswd is run, so none is named.
    const std::vector<std::string> ds = domains_of(domains);
    if (!ds.empty())
    {
        const std::string& d = ds.front();
        const std::string p = std::to_string(port);
        std::string rec = "_kerberos._udp." + d + ". 3600 IN SRV 0 0 " + p + " " + d + ".\n" +
                          "_kerberos._tcp." + d + ". 3600 IN SRV 0 0 " + p + " " + d + ".\n" +
                          "_kerberos." + d + ". 3600 IN TXT \"" + m_realm + "\"\n";
        if (!dns_feed::write_records(runtime_name, rec))
            LOG_WARN(("idp: the KDC's DNS records could not be written for " + d).c_str());
    }
    return true;
}

bool kdc_service::open_udp(int family, const sockaddr* sa, socklen_t len, std::string& why)
{
    const int fd = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        why = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    const int one = 1;
    if (family == AF_INET6)
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    if (::bind(fd, sa, len) != 0)
    {
        why = "UDP port could not be bound: " + std::string(std::strerror(errno));
        ::close(fd);
        return false;
    }
    auto ep = std::make_unique<udp_ep>();
    ep->fd = fd;
    m_udp.push_back(std::move(ep));
    return true;
}

void kdc_service::arm_udp(udp_ep& ep)
{
    if (ep.rd_pending || ep.fd < 0 || m_stopped)
        return;
    ep.iov.iov_base = ep.buf;
    ep.iov.iov_len = sizeof ep.buf;
    ep.msg = msghdr{};
    ep.msg.msg_name = &ep.src;
    ep.msg.msg_namelen = sizeof ep.src;
    ep.msg.msg_iov = &ep.iov;
    ep.msg.msg_iovlen = 1;
    ep.rd = io_request{};
    ep.rd.owner = m_owner;
    ep.rd.type = op_recvmsg;
    ep.rd.fd = ep.fd;
    ep.rd_pending = m_loop.submit_recvmsg(ep.fd, &ep.msg, &ep.rd);
}

void kdc_service::udp_done(udp_ep& ep, int res)
{
    ep.rd_pending = false;
    if (m_stopped)
        return;
    if (res > 0 && m_kdc)
    {
        std::string reply = m_kdc->answer(std::string_view(ep.buf, static_cast<size_t>(res)));
        if (!reply.empty())
        {
            ++m_answered;
            // A datagram's answer is one datagram, sent at once: the socket never waits for room for so little.
            if (::sendto(ep.fd, reply.data(), reply.size(), MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&ep.src),
                         ep.msg.msg_namelen) < 0) {}
        }
        else
            ++m_refused;
    }
    arm_udp(ep);
}

bool kdc_service::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    for (auto& ep : m_udp)
        if (req == &ep->rd)
        {
            udp_done(*ep, cqe->res);
            return true;
        }
    return m_tcp.on_cqe(req, cqe);
}

void kdc_service::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    m_tcp.stop();
    for (auto& ep : m_udp)
        if (ep->fd >= 0)
        {
            // A recv in flight is cancelled by the close; its completion is then this service's no more.
            m_loop.close_fd(ep->fd);
            ep->fd = -1;
        }
}

bool kdc_service::drained() const
{
    return std::none_of(m_udp.begin(), m_udp.end(), [](const auto& ep) { return ep->rd_pending; });
}

std::shared_ptr<socketley::http::server_conn> kdc_service::make_conn()
{
    return std::make_shared<socketley::http::server_conn>();
}

void kdc_service::serve(const std::shared_ptr<socketley::http::server_conn>& c)
{
    // RFC 4120 7.2.2: each message behind its length, four bytes in network order, the top bit reserved.
    while (!c->dead && c->in.size() >= 4)
    {
        const std::string_view v = c->in.view();
        const uint32_t len = static_cast<uint32_t>(static_cast<uint8_t>(v[0])) << 24 |
                             static_cast<uint32_t>(static_cast<uint8_t>(v[1])) << 16 |
                             static_cast<uint32_t>(static_cast<uint8_t>(v[2])) << 8 | static_cast<uint8_t>(v[3]);
        if (len > tcp_max)
        {
            c->keep_alive = false;
            c->in.consume(c->in.size());
            m_tcp.flush(c);
            return;
        }
        if (c->in.size() < 4 + len)
            return;
        std::string reply = m_kdc ? m_kdc->answer(v.substr(4, len)) : std::string();
        c->in.consume(4 + len);
        if (reply.empty())
        {
            ++m_refused;
            c->keep_alive = false;
            m_tcp.flush(c);
            return;
        }
        ++m_answered;
        std::string out;
        out.reserve(4 + reply.size());
        for (int i = 3; i >= 0; --i)
            out += static_cast<char>((reply.size() >> (8 * i)) & 0xff);
        out += reply;
        c->queue_out(std::move(out));
        m_tcp.flush(c);
    }
}

std::string kdc_service::answer(std::string_view request)
{
    std::string reply = m_kdc ? m_kdc->answer(request) : std::string();
    ++(reply.empty() ? m_refused : m_answered);
    return reply;
}

std::string kdc_service::describe(uint16_t port, std::string_view runtime_name) const
{
    std::string out = "realm\t" + m_realm + "\nport\t" + std::to_string(port) + " (udp, tcp)\nkeytab\t" +
                      idp_keytab_path(runtime_name) + "\nanswered\t" + std::to_string(m_answered) + "\nrefused\t" +
                      std::to_string(m_refused) + "\n";
    std::vector<std::string> names;
    for (const service_key& s : m_services)
        if (std::find(names.begin(), names.end(), s.name) == names.end())
            names.push_back(s.name);
    for (const std::string& n : names)
    {
        out += "principal\t" + n + "@" + m_realm + "\tkvno ";
        int32_t kvno = 0;
        std::string types;
        for (const service_key& s : m_services)
            if (s.name == n)
            {
                kvno = std::max(kvno, s.kvno);
                types += (types.empty() ? "" : ",") + std::to_string(s.k.etype);
            }
        out += std::to_string(kvno) + "\tetypes " + types + "\n";
    }
    return out;
}

bool kdc_service::user(std::string_view name, krb5::user_keys& out)
{
    const account* a = m_accounts.by_name(name);
    if (!a)
        return false;
    out = {};
    out.disabled = a->disabled();
    for (std::string_view rest = a->field("drive_keys"); !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        const std::string_view col = kerberos_column(line);
        const size_t semi = col.find(';');
        if (semi == std::string_view::npos)
            continue;
        std::string salt;
        if (!unhex(col.substr(0, semi), salt))
            continue;
        if (out.salt.empty())
            out.salt = salt;
        // Keys made under another salt (a realm or a name since changed) cannot match what the client makes.
        if (salt != out.salt)
            continue;
        for (std::string_view ks = col.substr(semi + 1); !ks.empty();)
        {
            const size_t comma = ks.find(',');
            const std::string_view one = ks.substr(0, comma);
            ks = comma == std::string_view::npos ? std::string_view{} : ks.substr(comma + 1);
            const size_t colon = one.find(':');
            krb5::key k;
            if (colon == std::string_view::npos ||
                std::from_chars(one.data(), one.data() + colon, k.etype).ec != std::errc{} ||
                !unhex(one.substr(colon + 1), k.bytes) || k.bytes.size() != krb5::key_bytes(k.etype))
                continue;
            out.keys.push_back(std::move(k));
        }
    }
    return true;
}

bool kdc_service::service(std::string_view name, int32_t etype, krb5::key& out, int32_t& kvno)
{
    const service_key* best = nullptr;
    for (const service_key& s : m_services)
        if (s.k.etype == etype && lower(s.name) == lower(name) && (!best || s.kvno > best->kvno))
            best = &s;
    if (!best)
        return false;
    out = best->k;
    kvno = best->kvno;
    return true;
}

bool kdc_service::service_kvno(std::string_view name, int32_t etype, int32_t kvno, krb5::key& out)
{
    for (const service_key& s : m_services)
        if (s.k.etype == etype && lower(s.name) == lower(name) && (kvno < 0 || s.kvno == kvno))
        {
            out = s.k;
            return true;
        }
    return false;
}

void kdc_service::signed_in(std::string_view name, bool ok, std::string_view why)
{
    if (!ok)
        LOG_INFO(("idp: Kerberos sign-in of " + std::string(name) + " refused (" + std::string(why) + ")").c_str());
}

}   // namespace socketley::idp
