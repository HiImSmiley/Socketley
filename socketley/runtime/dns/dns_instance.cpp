#include "dns_instance.h"
#include "dns_answer.h"
#include "dns_resolve.h"
#include "dns_doh.h"
#include "../../shared/dns/doq.h"
#include "dns_sign.h"
#include "../../shared/net/bind_address.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/socket_tuning.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/dns/cache.h"
#include "../../shared/dns/wire.h"
#include "dns_zone.h"
#include "../../shared/crypto/jws.h"
#include "../../shared/dns/canonical.h"
#include "../../shared/dns/zone_probe.h"
#include "dns_update.h"
#include "../../shared/util/keyed_hash.h"
#include "../../shared/util/random_id.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <functional>
#include <sstream>
#include <memory>
#include <thread>
#include <unordered_map>

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/filter.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../shared/net/dns_feed.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/net/unix_listener.h"
#include "../../shared/ipc/worker_protocol.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/paths.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/ring_read.h"
#include "../../shared/loop/eventfd_wake.h"
#include "../../shared/net/ip_block.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/said_once.h"
#include "../../shared/util/wall_clock.h"
#include "../../shared/util/text_list.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/transparent_string.h"
#include "../../shared/util/invariants.h"

namespace socketley::dns
{

namespace
{

// Datagrams taken from a socket in one call, and replies sent in one; a burst of queries costs two system calls
// for each this many.
constexpr unsigned udp_batch = 64;
// A query is a few dozen bytes; one this large is no query, and is cut off.
constexpr size_t   udp_rx_buf = 4096;
constexpr size_t   reply_buf  = 4096;
// The socket buffers asked for, each way.
constexpr int      udp_sock_buf = 8 << 20;
// Batches taken in one turn before the loop is given back, so other work and the timer are not starved.
constexpr int      udp_rounds = 32;
// RFC 7766 6.2.3: a connection left quiet is closed after a few seconds; a transfer under way is not quiet.
constexpr int      tcp_idle_secs = 10;
// DoT's, unless --idle-timeout says otherwise: a phone's stub keeps one connection for many questions (RFC 7858 3.4).
constexpr int      dot_idle_secs = 30;
// A connection whose answers have not moved for this long has a peer that does not read them, and is closed.
constexpr int      tcp_stall_secs = 30;
// The TCP and DoT connections a shard keeps when --max-connections does not say: half the descriptors the process may
// open, at least 256 and at most 4096. A fixed 256 was passed by a thousand DoT clients, and the table then made room
// for every new one by closing the quietest, so each connected, handshook and was closed again -- 170 answers a
// second where 1,000 clients of Unbound, Knot or dnsdist were answered at 20,000 to 35,000.
uint32_t tcp_max_conns()
{
    rlimit nofile{};
    if (::getrlimit(RLIMIT_NOFILE, &nofile) != 0 || nofile.rlim_cur == RLIM_INFINITY)
        return 4096;
    return static_cast<uint32_t>(std::clamp<rlim_t>(nofile.rlim_cur / 2, 256, 4096));
}
// What a connection may have waiting to be written: a whole transfer of a large zone, and no more.
constexpr size_t   tcp_out_max = 256u << 20;
// Past this much unsent, a connection's queries are neither read nor answered until its peer has read some.
constexpr size_t   tcp_out_high = 64u << 10;
constexpr size_t   tcp_rbuf = 16384;
// A NOTIFY is sent again at these seconds after the first, until the secondary answers it (RFC 1996 3.6).
constexpr int      notify_backoff[] = {1, 3, 7, 15, 31};
// The client blocks the rate limit remembers, so a flood from forged sources cannot grow the table without end.
constexpr size_t   rrl_max_blocks = 1u << 18;

int64_t steady_sec()
{
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

// host[:port], [v6]:port or a bare v6 address, the port 53 when none is given.
bool parse_target(std::string_view s, sockaddr_storage& out, socklen_t& len)
{
    std::string host(s);
    uint16_t port = 53;
    if (!s.empty() && s.front() == '[')
    {
        const size_t close = s.find(']');
        if (close == std::string_view::npos)
            return false;
        host = std::string(s.substr(1, close - 1));
        std::string_view rest = s.substr(close + 1);
        if (!rest.empty())
        {
            if (rest.front() != ':')
                return false;
            rest.remove_prefix(1);
            const auto [e, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), port);
            if (ec != std::errc{} || e != rest.data() + rest.size() || port == 0)
                return false;
        }
    }
    else if (std::count(s.begin(), s.end(), ':') == 1)
    {
        const size_t colon = s.find(':');
        host = std::string(s.substr(0, colon));
        const std::string_view p = s.substr(colon + 1);
        const auto [e, ec] = std::from_chars(p.data(), p.data() + p.size(), port);
        if (ec != std::errc{} || e != p.data() + p.size() || port == 0)
            return false;
    }
    socketley::endpoint e;
    if (!socketley::literal_endpoint(host, port, e))
        return false;
    out = e.addr;
    len = e.len;
    return true;
}

std::vector<std::string> split_csv(std::string_view s)
{
    std::vector<std::string> out;
    while (!s.empty())
    {
        std::string_view item = take_item(s);
        while (!item.empty() && item.front() == ' ')
            item.remove_prefix(1);
        while (!item.empty() && item.back() == ' ')
            item.remove_suffix(1);
        if (!item.empty())
            out.emplace_back(item);
    }
    return out;
}

// What signs a zone as it is loaded where the runtime signs its zones; false with why.
using zone_signer = std::function<bool(zone&, std::string&)>;

// The zones a reload takes as they are, by their file, since neither the file nor what the feed gives them changed.
using zone_reuse = std::unordered_map<std::string, std::shared_ptr<const zone>, string_hash, string_equal>;

// Every zone of `paths`, read and checked, one apex each, and signed by `sign` where it is given, or taken from
// `reuse`; false with the reason.
bool load_all(const std::vector<std::string>& paths, zone_set& out, std::string& why,
              const extra_records* extra = nullptr, const zone_signer* sign = nullptr,
              const zone_reuse* reuse = nullptr)
{
    out.zones.clear();
    // The origins so far, for the check that none is served twice: a walk over the zones for each was quadratic.
    std::unordered_map<std::string_view, const zone*> seen;
    seen.reserve(paths.size());
    for (const auto& p : paths)
    {
        if (const auto it = reuse ? reuse->find(p) : zone_reuse::const_iterator{}; reuse && it != reuse->end())
        {
            if (const auto other = seen.find(it->second->origin); other != seen.end())
            {
                why = p + ": " + to_text(it->second->origin) + " is already served from " + other->second->path;
                return false;
            }
            seen.emplace(std::string_view(it->second->origin), it->second.get());
            out.zones.push_back(it->second);
            continue;
        }
        auto z = std::make_shared<zone>();
        if (!load_zone(p, {}, *z, why))
            return false;
        if (extra)
            add_extra(*z, *extra);
        if (sign && *sign && !(*sign)(*z, why))
        {
            why = p + ": " + why;
            return false;
        }
        if (const auto other = seen.find(z->origin); other != seen.end())
        {
            why = p + ": " + to_text(z->origin) + " is already served from " + other->second->path;
            return false;
        }
        seen.emplace(std::string_view(z->origin), z.get());
        out.zones.push_back(std::move(z));
    }
    out.index();
    return true;
}

// The addresses --publish names, each in wire form; false naming the one that is no address.
bool parse_publish(std::string_view csv, std::vector<std::string>& v4, std::vector<std::string>& v6, std::string& bad)
{
    for (const auto& a : split_csv(csv))
    {
        in_addr a4{};
        in6_addr a6{};
        if (::inet_pton(AF_INET, a.c_str(), &a4) == 1)
            v4.emplace_back(reinterpret_cast<const char*>(&a4), 4);
        else if (::inet_pton(AF_INET6, a.c_str(), &a6) == 1)
            v6.emplace_back(reinterpret_cast<const char*>(&a6), 16);
        else
        {
            bad = a;
            return false;
        }
    }
    return true;
}

// This machine's addresses the internet can reach, from its interfaces. A host behind NAT has none, and is given its
// address with --publish.
void public_addresses(std::vector<std::string>& v4, std::vector<std::string>& v6)
{
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) < 0)
        return;
    for (ifaddrs* i = list; i; i = i->ifa_next)
    {
        if (!i->ifa_addr || !(i->ifa_flags & IFF_UP) || (i->ifa_flags & IFF_LOOPBACK) || !is_public_address(i->ifa_addr))
            continue;
        if (i->ifa_addr->sa_family == AF_INET)
        {
            const auto* a = reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in*>(i->ifa_addr)->sin_addr);
            std::string w(a, 4);
            if (std::find(v4.begin(), v4.end(), w) == v4.end())
                v4.push_back(std::move(w));
        }
        else if (i->ifa_addr->sa_family == AF_INET6)
        {
            const auto* a = reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6*>(i->ifa_addr)->sin6_addr);
            std::string w(a, 16);
            if (std::find(v6.begin(), v6.end(), w) == v6.end())
                v6.push_back(std::move(w));
        }
    }
    ::freeifaddrs(list);
    std::sort(v4.begin(), v4.end());
    std::sort(v6.begin(), v6.end());
}

std::string peer_text(const sockaddr_storage& ss)
{
    char buf[INET6_ADDRSTRLEN] = "?";
    if (ss.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(&ss)->sin_addr, buf, sizeof buf);
    else if (ss.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_addr, buf, sizeof buf);
    return buf;
}

}   // namespace

// ─── The run ────────────────────────────────────────────────────────────────
// Everything that serves, made by setup() and let go of by teardown(), and kept until the ring owes it nothing.

class dns_run : public io_handler
{
public:
    struct counters
    {
        uint64_t udp_queries{0}, tcp_queries{0};
        uint64_t noerror{0}, nxdomain{0}, refused{0}, formerr{0}, notimp{0}, other_rcode{0};
        uint64_t truncated{0}, referrals{0}, dropped{0};
        uint64_t rrl_dropped{0}, rrl_slipped{0}, send_failed{0};
        uint64_t tcp_conns{0}, tcp_refused{0}, tcp_evicted{0};
        uint64_t dot_conns{0}, dot_queries{0}, dot_handshake_failed{0};
        uint64_t transfers{0}, transfers_refused{0};
        uint64_t notify_sent{0}, notify_acked{0}, notify_given_up{0};
        uint64_t reloads{0}, reload_failures{0};
        uint64_t updates{0};
    };

    dns_run(dns_instance& owner, event_loop& loop) : m_owner(owner), m_loop(loop)
    {
        // Not zeroed, so the pages a quiet server never fills are never resident.
        m_rx_bufs = std::make_unique_for_overwrite<uint8_t[]>(static_cast<size_t>(udp_batch) * udp_rx_buf);
        m_tx_bufs = std::make_unique_for_overwrite<uint8_t[]>(static_cast<size_t>(udp_batch) * reply_buf);
        // recvmmsg's headers point at the same buffers for good; a receive rewrites only the lengths and flags of the
        // ones it filled, which udp_done puts back before the next.
        for (unsigned i = 0; i < udp_batch; ++i)
        {
            m_rx_iov[i].iov_base = m_rx_bufs.get() + i * udp_rx_buf;
            m_rx_iov[i].iov_len = udp_rx_buf;
            msghdr& h = m_rx[i].msg_hdr;
            h.msg_name = &m_rx_src[i];
            h.msg_namelen = sizeof m_rx_src[i];
            h.msg_iov = &m_rx_iov[i];
            h.msg_iovlen = 1;
            h.msg_control = m_rx_cbuf[i];
            h.msg_controllen = sizeof m_rx_cbuf[i];
        }
    }
    ~dns_run() override
    {
        if (m_probe && m_probe->th.joinable())
            m_probe->th.detach();
        m_loop.deregister_owner(this);
    }

    bool start(std::string& why);
    void stop();
    bool drained() const { return m_loop.owner_drained(this); }
    void on_cqe(struct io_uring_cqe* cqe) override;

    const counters& stats() const { return m_c; }
    // Signatures made and taken from the cache, counted on the reload's thread and read on the loop's.
    uint64_t signatures_made() const { return m_sigs_made.load(std::memory_order_relaxed); }
    uint64_t signatures_kept() const { return m_sigs_kept.load(std::memory_order_relaxed); }
    size_t tcp_count() const { return m_conns.size(); }
    std::shared_ptr<const zone_set> zones() const { return m_zones; }
    // The zones' self-check (zone_probe.h), every 15 minutes on shard 0, and now for `check`: its last results.
    using zone_checks = std::vector<std::pair<std::string, std::vector<socketley::dns::zone_probe::check>>>;
    const zone_checks& checks() const { return m_checks; }
    void check_now(std::function<void(std::string)> done);
    const resolve_role* role() const { return m_role.get(); }
    const doh_server* doh() const { return m_doh.get(); }
    const doq_server* doq() const { return m_doq.get(); }
    void on_loop_turn()
    {
        if (m_doh)
            m_doh->on_loop_turn();
        if (m_doq)
            m_doq->flush();
        if (m_role)
            m_role->finish_jobs();
    }
    resolve_role* role_mut() { return m_role.get(); }

private:
    struct udp_ep
    {
        int fd{-1};
        bool pktinfo{false};
        io_request rd{};
        bool rd_pending{false};
        msghdr msg{};
        iovec iov{};
        sockaddr_storage src{};
        alignas(cmsghdr) char cbuf[128]{};
        uint8_t buf[udp_rx_buf]{};
    };
    struct tcp_listener
    {
        int fd{-1};
        io_request req{};
        bool pending{false};
        // --dot's: each connection speaks TLS before DNS.
        bool tls{false};
    };
    struct tcp_conn
    {
        uint64_t id{0};
        int fd{-1};
        sockaddr_storage peer{};
        socketley::ring_read rd;
        io_request wr{};
        bool wr_pending{false}, dead{false};
        // The peer wrote its last, and the connection closes once what it is owed has gone.
        bool eof_seen{false};
        // A query that spans reads; whole ones are answered from where the read put them.
        std::string in;
        std::string out;
        size_t out_off{0};
        // Answers made while a write through the ring still reads `out`, which must not move under it.
        std::string later;
        int64_t last{0};
        // What the kernel held unsent or unacknowledged at the last tick while a write waited on it.
        int queued{0};
        // Answers the resolver still owes this connection, which come in whatever order they are found (RFC 7766).
        uint32_t resolving{0};
        // Inside tcp_answer, where an answer that came at once is appended and flushed with the rest.
        bool in_answer{false};
        // The first label of the name a DoT client asked for, which may be a device's id (--policy).
        std::string device;
        // DoT: the session, and whether its handshake is done. `out` then holds what TLS made of the answers, and
        // answers wait in `later` until tcp_flush encrypts them, so a record half sent is never written into.
        SSL* ssl{nullptr};
        bool handshaken{false};

        // Where the next answer goes: `out` unless the ring is reading it, or TLS is to encrypt it first.
        std::string& tail() { return wr_pending || ssl ? later : out; }
        size_t waiting() const { return out.size() - out_off + later.size(); }
        bool held() const { return waiting() > tcp_out_high; }
        // What a read lands in: a standing multishot recv from the ring cost 5% more CPU a query under 128 pipelined
        // connections than the 0.39 submissions a query it saved.
        char rbuf[tcp_rbuf];
    };
    // A NOTIFY goes from a socket of its own, connected to the secondary, so its answer comes back to this shard:
    // from the shared port the kernel would hand it to any of them.
    struct notify_job
    {
        int fd{-1};
        std::string origin;
        // The origin in wire form, lower case: the question an answer must give back.
        std::string origin_wire;
        sockaddr_storage to{};
        socklen_t to_len{0};
        uint16_t id{0};
        int tries{0};
        int64_t next_at{0};
    };
    struct rrl_bucket
    {
        int64_t sec{0};
        uint32_t count{0};
        uint32_t slip{0};
    };

    bool open_udp(const sockaddr* a, socklen_t len);
    bool open_tcp(const sockaddr* a, socklen_t len, bool tls = false);
    // The port where plan_bind puts it, over UDP as well unless `tcp_only`; false with `why` when it cannot be had.
    bool open_port(uint16_t port, bool tcp_only, std::string& why);
    // DoT's listeners, once its certificate is there; false with why when they could not be opened.
    bool open_dot(std::string& why);
    // Whether the certificate is one the entrance has still to write, which is waited for.
    bool certificate_to_come() const;
    // The bytes a DoT connection brought, decrypted into `plain`; false when the connection is to close.
    bool tls_in(const std::shared_ptr<tcp_conn>& c, std::string_view raw, std::string& plain);
    void arm_udp(udp_ep& ep);
    void udp_done(udp_ep& ep, int res);
    // One datagram: answered into the next slot of the send batch, or dropped.
    void udp_query(udp_ep& ep, const uint8_t* q, size_t len, const sockaddr_storage& src, socklen_t srclen,
                   const msghdr& in_msg);
    void udp_flush(udp_ep& ep);
    // One answer into the next slot of the send batch, from the address the query came to.
    void udp_push(udp_ep& ep, size_t n, const sockaddr_storage& src, socklen_t srclen, const msghdr& in_msg);
    bool rrl_limited(const sockaddr_storage& src, bool& slip);
    // Whether a query names a name in one of this runtime's own zones, which only the authoritative path answers.
    bool own_name(const uint8_t* q, size_t len) const;
    void tcp_later(const std::weak_ptr<tcp_conn>& wc, const uint8_t* msg, size_t len);

    void arm_accept(tcp_listener& l);
    void accept_done(tcp_listener& l, struct io_uring_cqe* cqe);
    // RFC 7766 6.2.3: a full table makes room by closing the connection longest without a whole query or a write,
    // among those with nothing left to write.
    void evict_quietest();
    void arm_read(const std::shared_ptr<tcp_conn>& c);
    void read_done(const std::shared_ptr<tcp_conn>& c, struct io_uring_cqe* cqe);
    // Answers what `in` holds and flushes, over again while the socket takes the answers whole.
    void tcp_serve(const std::shared_ptr<tcp_conn>& c);
    size_t tcp_answer(const std::shared_ptr<tcp_conn>& c, std::string_view src);
    void tcp_flush(const std::shared_ptr<tcp_conn>& c);
    void write_done(const std::shared_ptr<tcp_conn>& c, int res);
    void close_conn(const std::shared_ptr<tcp_conn>& c);
    std::shared_ptr<tcp_conn> conn_of(io_request* req);

    void arm_tick();
    void tick();
    void check_zones();
    void reload_done();
    void arm_wake();
    void queue_notify(const zone& z);
    void send_notify(notify_job& j);
    // Whether the secondary has answered `j`, read without waiting.
    bool notify_answered(notify_job& j);
    void drop_notify(notify_job& j)
    {
        if (j.fd >= 0)
            ::close(j.fd);
        j.fd = -1;
    }
    void count(const answer_meta& m);
    // What the rest of socketley has asked to be published (dns_feed.h), as records for the zones.
    extra_records feed_extra();

    dns_instance& m_owner;
    event_loop&   m_loop;
    socketley::ring_reader m_reads{m_loop};
    counters      m_c;
    bool          m_stopped{false};

    std::shared_ptr<const zone_set> m_zones;
    std::vector<std::string> m_paths;
    struct probe_job
    {
        std::thread th;
        std::atomic<bool> done{false};
        std::vector<socketley::dns::zone_probe::zone_facts> facts;
        zone_checks results;
    };
    // Shared with its thread, which a stop leaves to finish on its own: a probe waits on the network for minutes.
    std::shared_ptr<probe_job> m_probe;
    zone_checks m_checks;
    int64_t m_probe_next{0};
    std::vector<std::function<void(std::string)>> m_check_waiters;
    void start_probe();
    void probe_done();
    // A client cookie answered with a server cookie (RFC 7873, RFC 9018's form: version 1, the time, SipHash-2-4 of the
    // client cookie, those and the client's address, under this process's key), so a client tells this server from a
    // forger, as the resolver's do.
    uint64_t m_cookie_k0{0}, m_cookie_k1{0};
    size_t with_cookie(uint8_t* out, size_t n, size_t cap, const answer_meta& meta, const sockaddr_storage& peer)
    {
        if (!meta.cookie || n == 0 || (m_cookie_k0 == 0 && m_cookie_k1 == 0))
            return n;
        const uint8_t* ip = nullptr;
        size_t ip_len = 0;
        if (peer.ss_family == AF_INET)
        {
            ip = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in&>(peer).sin_addr);
            ip_len = 4;
        }
        else if (peer.ss_family == AF_INET6)
        {
            ip = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6&>(peer).sin6_addr);
            ip_len = 16;
        }
        else
            return n;
        uint8_t data[24];
        std::memcpy(data, meta.client_cookie, 8);
        data[8] = 1;
        data[9] = data[10] = data[11] = 0;
        wr32(data + 12, static_cast<uint32_t>(wall::now_sec()));
        uint8_t in[8 + 8 + 16];
        std::memcpy(in, meta.client_cookie, 8);
        std::memcpy(in + 8, data + 8, 8);
        std::memcpy(in + 16, ip, ip_len);
        const uint64_t h = siphash24(sip_key{m_cookie_k0, m_cookie_k1},
                                     std::string_view(reinterpret_cast<const char*>(in), 16 + ip_len));
        for (int i = 0; i < 8; ++i)
            data[16 + i] = static_cast<uint8_t>(h >> (8 * i));
        return add_option(out, n, cap, meta, 10, data, sizeof data);
    }
    // An RFC 2136 UPDATE answered (dns_update.h), what it did said in the log.
    size_t take_update(const uint8_t* q, size_t len, uint8_t* out, size_t cap, const sockaddr_storage& from)
    {
        update_said said;
        const size_t n = socketley::dns::answer_update(*m_zones, m_owner.get_name(), m_update_keys,
                                                       m_owner.get_keys_path(), q, len, out, cap, said);
        ++m_c.updates;
        if (said.text.empty())
            return n;
        std::string line = "dns " + std::string(m_owner.get_name()) + ": " + said.text;
        // An UPDATE no key signed is anyone's to send, from any address it writes: its line once a minute an address.
        if (uint64_t since = 0; !said.proven)
        {
            const std::string peer = peer_text(from);
            if (!m_update_said.due(peer, wall::now_sec_coarse(), since))
                return n;
            line += ", from " + peer;
            if (since)
                line += ", and " + std::to_string(since) + " refused update(s) more since it was last said";
        }
        LOG_INFO(line.c_str());
        return n;
    }
    // The --keys an UPDATE is signed with, and what was last said of the unsigned ones.
    update_keys m_update_keys;
    socketley::said_once m_update_said{64};
    static std::string checks_text(const zone_checks& c);
    // The resolver role, with --recursion or --forward.
    std::unique_ptr<resolve_role> m_role;
    // The addresses runtimes' names are given (--publish), and when the feed was last read.
    std::vector<std::string> m_v4, m_v6;
    int64_t m_feed_stamp{-1};
    int64_t m_feed_changed{-1};
    std::chrono::steady_clock::time_point m_refusal_said{};
    bool m_auto_addresses{false};
    int64_t m_addresses_at{0};
    std::vector<ip_block> m_transfer;
    std::vector<std::pair<sockaddr_storage, socklen_t>> m_notify_to;
    std::vector<notify_job> m_notify;

    std::vector<std::unique_ptr<udp_ep>> m_udp;
    std::vector<std::unique_ptr<tcp_listener>> m_tcp;
    std::unique_ptr<tls_context> m_tls;
    // --doh's HTTP listener, the resolver's.
    std::unique_ptr<doh_server> m_doh;
    // --doq's endpoint on every shard's UDP port, kept until the run goes so its completions find it.
    std::unique_ptr<doq_server> m_doq;
    bool open_doq(std::string& why);
    void doq_ask(const doq_server::question& q, doq_server::answer_fn answer);
    // --dot with a certificate the entrance has not written yet: its listeners open when it is there.
    bool m_cert_wait{false};
    std::unordered_map<uint64_t, std::shared_ptr<tcp_conn>> m_conns;
    std::vector<std::shared_ptr<tcp_conn>> m_closing;
    uint64_t m_next_id{1};
    // The TCP and DoT connections kept when --max-connections does not say (tcp_max_conns).
    const uint32_t m_tcp_max{tcp_max_conns()};

    // recvmmsg's and sendmmsg's arrays, and the buffers behind them.
    mmsghdr m_rx[udp_batch]{};
    iovec   m_rx_iov[udp_batch]{};
    sockaddr_storage m_rx_src[udp_batch]{};
    alignas(cmsghdr) char m_rx_cbuf[udp_batch][128]{};
    std::unique_ptr<uint8_t[]> m_rx_bufs;
    // The headers at the front of m_rx the last recvmmsg filled, whose lengths it rewrote.
    unsigned m_rx_used{0};
    mmsghdr m_tx[udp_batch]{};
    iovec   m_tx_iov[udp_batch]{};
    sockaddr_storage m_tx_dst[udp_batch]{};
    alignas(cmsghdr) char m_tx_cbuf[udp_batch][64]{};
    std::unique_ptr<uint8_t[]> m_tx_bufs;
    unsigned m_tx_n{0};

    std::unordered_map<uint64_t, rrl_bucket> m_rrl;
    uint32_t m_rrl_limit{0};

    io_request m_tick{};
    __kernel_timespec m_tick_ts{1, 0};
    bool m_tick_armed{false};
    int64_t m_last_sweep{0};
    // With --dnssec, what signs each zone as it is loaded, and the key of each by its apex.
    zone_signer m_signer;
    std::unordered_map<std::string, zone_key, string_hash, string_equal> m_keys;
    std::unordered_map<std::string, signature_cache, string_hash, string_equal> m_sig_cache;
    std::atomic<uint64_t> m_sigs_made{0};
    std::atomic<uint64_t> m_sigs_kept{0};

    // A reload read, checked and signed off the loop, which answers from the zones before it meanwhile.
    struct reload_job
    {
        std::vector<std::string> paths;
        extra_records extra;
        zone_reuse reuse;
        std::shared_ptr<const zone_set> prior;
        std::shared_ptr<zone_set> next;
        // The zones of files that are no zone now, kept as they were, and how each file stood when it was read.
        std::vector<const zone*> kept;
        std::vector<std::pair<std::string, socketley::file_stamp>> broken;
        bool whole{false};
        std::string why;
        std::atomic<bool> done{false};
        std::thread th;
    };
    static void read_zones(reload_job& j, const zone_signer* sign);
    std::unique_ptr<reload_job> m_reload;
    // A file that is no zone, as it stood when read, so it is not read again until it changes.
    std::unordered_map<std::string, socketley::file_stamp, string_hash, string_equal> m_broken;
    // The zone sets a reload replaced, let go of off the loop.
    std::thread m_retire;
    int m_wake_fd{-1};
    io_request m_wake_req{};
    uint64_t m_wake_buf{0};
    bool m_wake_armed{false};
};

bool dns_run::start(std::string& why)
{
    // Questions come at any rate: the loop spins between them only while that pays (event_loop::set_spin_adaptive).
    m_loop.set_spin_adaptive(true);
    // The key of this process's server cookies; without randomness, none at all rather than guessable ones.
    if (uint64_t k[2]; socketley::random_bytes(k, sizeof k))
    {
        m_cookie_k0 = k[0];
        m_cookie_k1 = k[1] | 1;
    }
    m_paths = m_owner.zone_paths();
    if (m_owner.get_dnssec())
        m_signer = [this](zone& z, std::string& err) {
            auto it = m_keys.find(z.origin);
            if (it == m_keys.end())
            {
                zone_key k;
                if (!load_or_make_key(dns_dnssec_dir(m_owner.get_name()), z.origin, k, err))
                    return false;
                it = m_keys.emplace(z.origin, std::move(k)).first;
            }
            signature_cache& cache = m_sig_cache[z.origin];
            const uint64_t made = cache.made, kept = cache.kept;
            const bool ok = sign_zone(z, it->second, socketley::wall::now_sec(), &cache);
            m_sigs_made.fetch_add(cache.made - made, std::memory_order_relaxed);
            m_sigs_kept.fetch_add(cache.kept - kept, std::memory_order_relaxed);
            if (ok)
                return true;
            err = "its signatures could not be made";
            return false;
        };
    if (std::string bad; !parse_publish(m_owner.get_publish(), m_v4, m_v6, bad))
    {
        why = "--publish: '" + bad + "' is not an address";
        return false;
    }
    // Through an entrance and without addresses given, this machine's own are published, and looked at again now
    // and then, since a host's address can change.
    m_auto_addresses = !m_owner.get_proxy().empty() && m_v4.empty() && m_v6.empty();
    if (m_auto_addresses)
    {
        public_addresses(m_v4, m_v6);
        m_addresses_at = steady_sec();
        if (m_v4.empty() && m_v6.empty())
            LOG_WARN("dns: --proxy is set but this machine has no public address on its interfaces (behind NAT?); "
                     "no runtime's name is published until --publish names one");
    }
    // A zone named rather than given as a file, or a file since removed, is written first.
    if (!m_owner.ensure_zone_files(why))
        return false;
    auto zs = std::make_shared<zone_set>();
    const extra_records extra = feed_extra();
    if (!load_all(m_paths, *zs, why, &extra, &m_signer))
        return false;
    m_zones = zs;

    std::string bad;
    if (!m_owner.get_transfer().empty() && !ip_block::parse_list(m_owner.get_transfer(), m_transfer, bad))
    {
        why = "--transfer: '" + bad + "' is not an address or block";
        return false;
    }
    for (const auto& t : split_csv(m_owner.get_notify()))
    {
        sockaddr_storage ss{};
        socklen_t len = 0;
        if (!parse_target(t, ss, len))
        {
            why = "--notify: '" + t + "' is not an address, or address:port";
            return false;
        }
        m_notify_to.emplace_back(ss, len);
    }
    if (m_owner.resolves())
    {
        m_role = std::make_unique<resolve_role>(m_owner, m_loop, this);
        if (!m_role->start(why))
            return false;
    }
    // Each datagram goes to a shard drawn at random, so one network's queries reach every shard alike and each keeps
    // its share.
    const uint32_t shards = std::max<uint32_t>(m_owner.get_shards(), 1);
    m_rrl_limit = m_owner.get_rrl() == 0 ? 0 : std::max<uint32_t>(1, (m_owner.get_rrl() + shards - 1) / shards);

    if (!open_port(m_owner.effective_port(), false, why))
        return false;
    if (m_owner.get_dot_port())
    {
        if (certificate_to_come())
        {
            m_cert_wait = true;
            LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": waiting for its certificate, " +
                      std::string(m_owner.get_cert_path()) + "; --dot opens when it is there").c_str());
        }
        else if (!open_dot(why))
            return false;
    }
    if (m_owner.get_doq_port() && !m_cert_wait && !open_doq(why))
        return false;
    if (m_role)
        m_role->set_idle(tcp_idle_secs, m_owner.get_idle_timeout() ? m_owner.get_idle_timeout() : dot_idle_secs);
    // A unix socket is one listener, so shard 0 alone serves it; a port is every shard's.
    if (m_role && (m_owner.get_doh_port() || (m_owner.get_doh_unix() && m_owner.get_shard_index() == 0)))
    {
        m_doh = std::make_unique<doh_server>(m_owner, m_loop, this, *m_role);
        if (!m_doh->start(m_owner.get_doh_port(), shards, why))
            return false;
    }
    for (auto& ep : m_udp)
        arm_udp(*ep);
    for (auto& l : m_tcp)
        arm_accept(*l);
    arm_tick();
    // Without one a reload is read on the loop, as it is at start.
    m_wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    arm_wake();

    for (const auto& z : m_zones->zones)
    {
        LOG_INFO(("dns: serving " + to_text(z->origin) + " serial " + std::to_string(z->serial) + ", " +
                  std::to_string(z->records) + " records, from " + z->path).c_str());
        queue_notify(*z);
    }
    return true;
}

bool dns_run::open_udp(const sockaddr* at, socklen_t at_len)
{
    const int family = at->sa_family;
    const int fd = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    // Every shard binds the port; the kernel spreads the datagrams over them by their addresses.
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    // A burst of queries waits in the socket while a batch is answered, and the kernel's default holds a few hundred.
    socket_tuning::datagram_buffers(fd, udp_sock_buf, udp_sock_buf);
    bool pktinfo = false;
    // Bound to every address, a reply has to leave from the one the query came to, or the asker drops it.
    if (family == AF_INET)
    {
        if (reinterpret_cast<const sockaddr_in*>(at)->sin_addr.s_addr == htonl(INADDR_ANY))
            pktinfo = ::setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof one) == 0;
    }
    else
    {
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        if (IN6_IS_ADDR_UNSPECIFIED(&reinterpret_cast<const sockaddr_in6*>(at)->sin6_addr))
            pktinfo = ::setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) == 0;
    }
    m_owner.prepare_bind(fd);
    if (::bind(fd, at, at_len) < 0)
    {
        const int e = errno;
        ::close(fd);
        errno = e;
        return false;
    }
    // The shard a query goes to is drawn at random for each datagram, not taken from anything in it: the kernel's
    // hash of address and port sent all of one resolver's port to one shard, and the query's ID all of a client's
    // that sends one ID, held to that shard's share of --rrl.  Any shard answers any query, and past the shards the
    // group holds, as while one restarts, the kernel goes back to its hash.
    if (const uint32_t shards = m_owner.get_shards(); shards > 1)
    {
        sock_filter code[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(SKF_AD_OFF + SKF_AD_RANDOM)),
            BPF_STMT(BPF_ALU | BPF_MOD | BPF_K, shards),
            BPF_STMT(BPF_RET | BPF_A, 0),
        };
        sock_fprog prog{static_cast<unsigned short>(sizeof code / sizeof code[0]), code};
        if (::setsockopt(fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof prog) < 0)
            LOG_WARN((std::string("dns: queries are spread over the shards by address, not at random: ") +
                      std::strerror(errno)).c_str());
    }
    auto ep = std::make_unique<udp_ep>();
    ep->fd = fd;
    ep->pktinfo = pktinfo;
    m_udp.push_back(std::move(ep));
    return true;
}

bool dns_run::certificate_to_come() const
{
    // Only what socketley writes, beside the entrance's ACME, is waited for; a path the operator gave is there or wrong.
    const std::string acme = (socketley_paths::resolve().state_dir / ".acme").string() + "/";
    struct stat st{};
    for (const std::string_view p : {m_owner.get_cert_path(), m_owner.get_key_path()})
        if (std::string(p).starts_with(acme) && ::stat(std::string(p).c_str(), &st) != 0 && errno == ENOENT)
            return true;
    return false;
}

bool dns_run::open_doq(std::string& why)
{
    m_doq = std::make_unique<doq_server>(
        [this](const doq_server::question& q, doq_server::answer_fn answer) { doq_ask(q, std::move(answer)); });
    socketley::quic::options o;
    o.owner = this;
    o.port = m_owner.get_doq_port();
    o.shard = m_owner.get_shard_index();
    o.shards = std::max<uint32_t>(m_owner.get_shards(), 1);
    o.cert = std::string(m_owner.get_cert_path());
    o.key = std::string(m_owner.get_key_path());
    o.bind = std::string(m_owner.get_bind_address());
    o.who = "dns " + std::string(m_owner.get_name());
    o.what = "DNS over QUIC";
    o.max_uni_streams = 0;
    o.inbox_tag = "socketley-doq";
    o.names = m_owner.name_gate();
    if (!m_doq->open(o, m_loop, why))
    {
        why = "--doq: " + (why.empty() ? std::string("UDP port ") + std::to_string(o.port) + " could not be opened" : why);
        m_doq.reset();
        return false;
    }
    return true;
}

// A DoQ question as a DoT one is answered: the resolver's for a client it admits, the zones' for everyone.
void dns_run::doq_ask(const doq_server::question& q, doq_server::answer_fn answer)
{
    runtime_instance::stat_add(m_owner.m_stat_total_messages, 1);
    const sockaddr_storage peer = *q.peer;
    if (m_role && q.len >= header_len && !(q.msg[2] & 0x80) && !own_name(q.msg, q.len) && m_role->admits(peer, q.device))
    {
        // The thread's scratch, not a buffer of max_message made and cleared for each question.
        struct doq_answer_site;
        uint8_t* const out = thread_buffer<uint8_t, max_message, doq_answer_site>();
        size_t n = 0;
        const auto o = m_role->serve(q.msg, q.len, peer, transport::doq, out, max_message, n, q.device);
        if (o == resolve_role::outcome::miss)
        {
            m_role->resolve(
                q.msg, q.len, peer, transport::doq,
                [answer](const uint8_t* m, size_t len) { answer(m, len); }, q.device);
            return;
        }
        answer(out, o == resolve_role::outcome::answered ? n : 0);
        return;
    }
    struct doq_zone_site;
    uint8_t* const out = thread_buffer<uint8_t, max_message, doq_zone_site>();
    answer_meta meta;
    // No transfer over DoQ: --transfer's are TCP's.
    const size_t n = m_zones ? socketley::dns::answer(*m_zones, q.msg, q.len, out, max_message, /*tcp=*/true,
                                                      false, meta)
                             : 0;
    if (n)
        count(meta);
    answer(out, meta.xfr ? 0 : n);
}

bool dns_run::open_dot(std::string& why)
{
    auto tls = std::make_unique<tls_context>();
    if (!tls->init_server(m_owner.get_cert_path(), m_owner.get_key_path()))
    {
        why = "--dot: the certificate " + std::string(m_owner.get_cert_path()) + " or its key could not be loaded";
        return false;
    }
    tls->set_alpn({"dot"});
    tls->check_names(m_owner.name_gate());
    m_tls = std::move(tls);
    if (!open_port(m_owner.get_dot_port(), true, why))
        return why = "--dot: " + why, false;
    return true;
}

bool dns_run::open_port(uint16_t port, bool tcp_only, std::string& why)
{
    // IPv4 and IPv6 on every address when unset, a host without IPv6 served over IPv4 alone; --bind's one address.
    in6_addr mesh{};
    socketley::net::bind_plan plan;
    if (!socketley::net::plan_bind(m_owner.get_bind_address(), port, false, m_owner.bind_mesh_v6(mesh) ? &mesh : nullptr,
                                   plan))
        return why = "--bind " + std::string(m_owner.get_bind_address()) + " is no IP address", false;
    const auto refused = [&] {
        why = "port " + std::to_string(port) + (plan.v4 ? "" : " over IPv6") + " could not be bound: " +
              std::strerror(errno) +
              (port < 1024 && ::geteuid() != 0 ? " (a port below 1024 needs root or CAP_NET_BIND_SERVICE)" : "");
        return false;
    };
    const auto* a4 = reinterpret_cast<const sockaddr*>(&plan.a4);
    if (plan.v4 && ((!tcp_only && !open_udp(a4, sizeof plan.a4)) || !open_tcp(a4, sizeof plan.a4, tcp_only)))
        return refused();
    if (!plan.v6)
        return true;
    const auto* a6 = reinterpret_cast<const sockaddr*>(&plan.a6);
    if (!tcp_only && !open_udp(a6, sizeof plan.a6))
        return plan.v6_optional || refused();
    if (!open_tcp(a6, sizeof plan.a6, tcp_only))
    {
        if (!plan.v6_optional)
            return refused();
        LOG_WARN(tcp_only ? "dns: IPv6 DoT could not be bound; DoT is served over IPv4 only"
                          : "dns: IPv6 TCP could not be bound; IPv6 is served over UDP only");
    }
    return true;
}

bool dns_run::open_tcp(const sockaddr* at, socklen_t at_len, bool tls)
{
    const int family = at->sa_family;
    const int fd = ::socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    // Every accepted connection inherits nodelay and the keepalive that reaps a peer which vanished without a FIN.
    socket_tuning::tcp_listener_defaults(fd, 0, 0);
    if (family == AF_INET6)
        ::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    m_owner.prepare_bind(fd);
    if (::bind(fd, at, at_len) < 0 || ::listen(fd, socket_tuning::listen_backlog) < 0)
    {
        const int e = errno;
        ::close(fd);
        errno = e;
        return false;
    }
    auto l = std::make_unique<tcp_listener>();
    l->fd = fd;
    l->tls = tls;
    m_tcp.push_back(std::move(l));
    return true;
}

void dns_run::stop()
{
    // A probe still out finishes on its own thread, which holds what it uses.
    if (m_probe && m_probe->th.joinable())
        m_probe->th.detach();
    m_probe.reset();
    if (m_stopped)
        return;
    m_stopped = true;
    if (m_doh)
        m_doh->stop();
    if (m_doq)
        m_doq->stop();
    if (m_role)
        m_role->stop();
    for (auto& ep : m_udp)
        if (ep->fd >= 0)
        {
            m_loop.close_fd(ep->fd);
            ep->fd = -1;
        }
    for (auto& l : m_tcp)
        if (l->fd >= 0)
        {
            ::shutdown(l->fd, SHUT_RDWR);
            m_loop.close_fd(l->fd);
            l->fd = -1;
        }
    std::vector<std::shared_ptr<tcp_conn>> all;
    for (auto& [id, c] : m_conns)
        all.push_back(c);
    for (auto& c : all)
        close_conn(c);
    if (m_tick_armed && !m_loop.submit_timeout_remove(&m_tick)) {}
    if (m_reload && m_reload->th.joinable())
        m_reload->th.join();
    m_reload.reset();
    if (m_retire.joinable())
        m_retire.join();
    if (m_wake_fd >= 0)
    {
        m_loop.close_fd(m_wake_fd);
        m_wake_fd = -1;
    }
    for (auto& j : m_notify)
        drop_notify(j);
    m_notify.clear();
}

// ─── UDP ────────────────────────────────────────────────────────────────────

void dns_run::arm_udp(udp_ep& ep)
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
    ep.msg.msg_control = ep.cbuf;
    ep.msg.msg_controllen = sizeof ep.cbuf;
    ep.rd = io_request{};
    ep.rd.owner = this;
    ep.rd.type = op_recvmsg;
    ep.rd.fd = ep.fd;
    // Armed once recvmmsg has taken what was queued, so the kernel waits for the next datagram rather than first trying
    // a receive that is all but sure to say EAGAIN (one still queued makes the poll fire at once).
    ep.rd_pending = m_loop.submit_recvmsg(ep.fd, &ep.msg, &ep.rd, true);
}

void dns_run::udp_done(udp_ep& ep, int res)
{
    ep.rd_pending = false;
    if (m_stopped)
        return;
    if (res > 0 && !(ep.msg.msg_flags & MSG_TRUNC))
        udp_query(ep, ep.buf, static_cast<size_t>(res), ep.src, ep.msg.msg_namelen, ep.msg);
    // What else has come is taken now, many at a time, without the ring: a burst of queries costs a recvmmsg and a
    // sendmmsg for each batch of them rather than a completion each.
    for (int round = 0; res >= 0 && round < udp_rounds; ++round)
    {
        // Only what the last receive filled is put back: a batch of three costs three, not 64.
        for (unsigned i = 0; i < m_rx_used; ++i)
        {
            msghdr& h = m_rx[i].msg_hdr;
            h.msg_namelen = sizeof m_rx_src[i];
            h.msg_controllen = sizeof m_rx_cbuf[i];
            h.msg_flags = 0;
        }
        m_rx_used = 0;
        const int n = ::recvmmsg(ep.fd, m_rx, udp_batch, MSG_DONTWAIT, nullptr);
        if (n <= 0)
            break;
        m_rx_used = static_cast<unsigned>(n);
        for (int i = 0; i < n; ++i)
            if (!(m_rx[i].msg_hdr.msg_flags & MSG_TRUNC))
                udp_query(ep, m_rx_bufs.get() + static_cast<size_t>(i) * udp_rx_buf, m_rx[i].msg_len, m_rx_src[i],
                          m_rx[i].msg_hdr.msg_namelen, m_rx[i].msg_hdr);
        // A batch that came short says the queue is drained for now: its replies leave at once, and the next datagram
        // is the armed read's to bring rather than another recvmmsg's to find missing (a syscall a wakeup, which under
        // a steady load below saturation was what kept the core busier than Unbound's).
        if (static_cast<unsigned>(n) < udp_batch)
            break;
    }
    udp_flush(ep);
    arm_udp(ep);
}

bool dns_run::rrl_limited(const sockaddr_storage& src, bool& slip)
{
    slip = false;
    if (m_rrl_limit == 0)
        return false;
    // A /24 for IPv4 and a /56 for IPv6: one network, which is how a forger spreading his sources is still caught.
    uint64_t key = 0;
    if (src.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in*>(&src)->sin_addr);
        key = (1ull << 56) | uint64_t(a[0]) << 16 | uint64_t(a[1]) << 8 | a[2];
    }
    else
    {
        const auto* a = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6*>(&src)->sin6_addr);
        for (int i = 0; i < 7; ++i)
            key = key << 8 | a[i];
        key |= 2ull << 56;
    }
    if (m_rrl.size() >= rrl_max_blocks && !m_rrl.count(key))
        m_rrl.clear();
    rrl_bucket& b = m_rrl[key];
    const int64_t now = steady_sec();
    if (b.sec != now)
    {
        b.sec = now;
        b.count = 0;
    }
    if (++b.count <= m_rrl_limit)
        return false;
    // Every second one past the limit is answered truncated (BIND's slip of 2): a real resolver comes back over
    // TCP and is served, while a forged source gets a reply no larger than its query.
    slip = (++b.slip & 1) == 0;
    return true;
}

bool dns_run::own_name(const uint8_t* q, size_t len) const
{
    uint8_t name[max_name];
    size_t next = 0;
    const size_t n = read_name(q, len, header_len, name, next);
    // One that does not read is the authoritative path's to refuse.
    return n == 0 || m_zones->find(std::string_view(reinterpret_cast<const char*>(name), n)) != nullptr;
}

void dns_run::udp_query(udp_ep& ep, const uint8_t* q, size_t len, const sockaddr_storage& src, socklen_t srclen,
                        const msghdr& in_msg)
{
    runtime_instance::stat_add(m_owner.m_stat_total_messages, 1);
    runtime_instance::stat_add(m_owner.m_stat_bytes_in, len);
    if (m_tx_n == udp_batch)
        udp_flush(ep);
    const unsigned slot = m_tx_n;
    uint8_t* out = m_tx_bufs.get() + static_cast<size_t>(slot) * reply_buf;

    // A name outside the zones, from a client that may have it resolved: the resolver's, never the cache's own zones.
    if (m_role && len >= header_len && !(q[2] & 0x80) && !own_name(q, len) && m_role->admits(src))
    {
        ++m_c.udp_queries;
        size_t n = 0;
        switch (m_role->serve(q, len, src, transport::udp, out, reply_buf, n))
        {
            case resolve_role::outcome::answered:
                udp_push(ep, n, src, srclen, in_msg);
                return;
            case resolve_role::outcome::dropped:
                ++m_c.dropped;
                return;
            case resolve_role::outcome::miss:
                break;
        }
        // The answer goes from the address the query came to, when it comes.
        struct reply_to
        {
            sockaddr_storage to;
            socklen_t len;
            bool v4{false}, v6{false};
            in_pktinfo pi4{};
            in6_pktinfo pi6{};
        } r{src, srclen};
        if (ep.pktinfo)
            for (cmsghdr* cm = CMSG_FIRSTHDR(&in_msg); cm; cm = CMSG_NXTHDR(const_cast<msghdr*>(&in_msg), cm))
            {
                if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO)
                {
                    in_pktinfo pi{};
                    std::memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                    r.pi4.ipi_spec_dst = pi.ipi_addr;
                    r.v4 = true;
                }
                else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO)
                {
                    std::memcpy(&r.pi6, CMSG_DATA(cm), sizeof r.pi6);
                    r.v6 = true;
                }
            }
        udp_ep* e = &ep;
        m_role->resolve(q, len, src, transport::udp, [this, e, r](const uint8_t* m, size_t n) mutable {
            if (m_stopped || e->fd < 0 || n == 0)
                return;
            iovec iov{const_cast<uint8_t*>(m), n};
            msghdr h{};
            h.msg_name = &r.to;
            h.msg_namelen = r.len;
            h.msg_iov = &iov;
            h.msg_iovlen = 1;
            alignas(cmsghdr) char cbuf[64]{};
            if (r.v4 || r.v6)
            {
                h.msg_control = cbuf;
                h.msg_controllen = r.v4 ? CMSG_SPACE(sizeof r.pi4) : CMSG_SPACE(sizeof r.pi6);
                cmsghdr* oc = CMSG_FIRSTHDR(&h);
                oc->cmsg_level = r.v4 ? IPPROTO_IP : IPPROTO_IPV6;
                oc->cmsg_type = r.v4 ? IP_PKTINFO : IPV6_PKTINFO;
                oc->cmsg_len = r.v4 ? CMSG_LEN(sizeof r.pi4) : CMSG_LEN(sizeof r.pi6);
                if (r.v4)
                    std::memcpy(CMSG_DATA(oc), &r.pi4, sizeof r.pi4);
                else
                    std::memcpy(CMSG_DATA(oc), &r.pi6, sizeof r.pi6);
            }
            if (::sendmsg(e->fd, &h, MSG_DONTWAIT) < 0)
                ++m_c.send_failed;
            else
                runtime_instance::stat_add(m_owner.m_stat_bytes_out, n);
        });
        return;
    }

    answer_meta meta;
    const bool xfr = !m_transfer.empty() && ip_block::any_contains(m_transfer, reinterpret_cast<const sockaddr*>(&src));
    size_t n = is_update(q, len) ? take_update(q, len, out, reply_buf, src)
                                 : answer(*m_zones, q, len, out, reply_buf, /*tcp=*/false, xfr, meta);
    n = with_cookie(out, n, reply_buf, meta, src);
    if (meta.notify_ack)
        return;   // answers to our NOTIFYs come to their own sockets; one here is stray
    if (n == 0)
    {
        ++m_c.dropped;
        return;
    }
    ++m_c.udp_queries;
    count(meta);
    bool slip = false;
    if (rrl_limited(src, slip))
    {
        if (!slip)
        {
            ++m_c.rrl_dropped;
            return;
        }
        ++m_c.rrl_slipped;
        // The header and question alone, truncated: as large as the query and no larger.
        const size_t qend = meta.question_end;
        if (qend < header_len || qend > n)
            return;
        n = qend;
        out[2] |= 0x02;   // TC
        wr16(out + 6, 0);
        wr16(out + 8, 0);
        wr16(out + 10, 0);
    }
    udp_push(ep, n, src, srclen, in_msg);
}

void dns_run::udp_push(udp_ep& ep, size_t n, const sockaddr_storage& src, socklen_t srclen, const msghdr& in_msg)
{
    const unsigned slot = m_tx_n;
    uint8_t* out = m_tx_bufs.get() + static_cast<size_t>(slot) * reply_buf;
    m_tx_iov[slot].iov_base = out;
    m_tx_iov[slot].iov_len = n;
    std::memcpy(&m_tx_dst[slot], &src, srclen);
    msghdr& h = m_tx[slot].msg_hdr;
    h = msghdr{};
    h.msg_name = &m_tx_dst[slot];
    h.msg_namelen = srclen;
    h.msg_iov = &m_tx_iov[slot];
    h.msg_iovlen = 1;
    // The reply leaves from the address the query came to.
    if (ep.pktinfo)
        for (cmsghdr* cm = CMSG_FIRSTHDR(&in_msg); cm; cm = CMSG_NXTHDR(const_cast<msghdr*>(&in_msg), cm))
        {
            if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO)
            {
                in_pktinfo pi{};
                std::memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                in_pktinfo outpi{};
                outpi.ipi_spec_dst = pi.ipi_addr;
                h.msg_control = m_tx_cbuf[slot];
                h.msg_controllen = CMSG_SPACE(sizeof outpi);
                cmsghdr* oc = CMSG_FIRSTHDR(&h);
                oc->cmsg_level = IPPROTO_IP;
                oc->cmsg_type = IP_PKTINFO;
                oc->cmsg_len = CMSG_LEN(sizeof outpi);
                std::memcpy(CMSG_DATA(oc), &outpi, sizeof outpi);
                break;
            }
            if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO)
            {
                in6_pktinfo pi{};
                std::memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                h.msg_control = m_tx_cbuf[slot];
                h.msg_controllen = CMSG_SPACE(sizeof pi);
                cmsghdr* oc = CMSG_FIRSTHDR(&h);
                oc->cmsg_level = IPPROTO_IPV6;
                oc->cmsg_type = IPV6_PKTINFO;
                oc->cmsg_len = CMSG_LEN(sizeof pi);
                std::memcpy(CMSG_DATA(oc), &pi, sizeof pi);
                break;
            }
        }
    m_tx[slot].msg_len = 0;
    ++m_tx_n;
    runtime_instance::stat_add(m_owner.m_stat_bytes_out, n);
}

void dns_run::udp_flush(udp_ep& ep)
{
    // One reply with no source to name, as most are below a full load: sendto copies its address and its bytes, where
    // sendmmsg copies a header and an iovec from user memory first and writes the count back.
    if (m_tx_n == 1 && m_tx[0].msg_hdr.msg_controllen == 0)
    {
        const msghdr& h = m_tx[0].msg_hdr;
        ssize_t r;
        do
            r = ::sendto(ep.fd, h.msg_iov[0].iov_base, h.msg_iov[0].iov_len, MSG_DONTWAIT,
                         static_cast<const sockaddr*>(h.msg_name), h.msg_namelen);
        while (r < 0 && errno == EINTR);
        if (r < 0)
            ++m_c.send_failed;
        m_tx_n = 0;
        return;
    }
    unsigned sent = 0;
    while (sent < m_tx_n)
    {
        const int n = ::sendmmsg(ep.fd, m_tx + sent, m_tx_n - sent, MSG_DONTWAIT);
        if (n <= 0)
        {
            // A full send buffer drops what is left, as the network would; the asker tries again.
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
            {
                // One bad destination fails only itself.
                ++m_c.send_failed;
                ++sent;
                continue;
            }
            m_c.send_failed += m_tx_n - sent;
            break;
        }
        sent += static_cast<unsigned>(n);
    }
    m_tx_n = 0;
}

void dns_run::count(const answer_meta& m)
{
    switch (m.rcode)
    {
        case rcode::NOERROR:  ++m_c.noerror; break;
        case rcode::NXDOMAIN: ++m_c.nxdomain; break;
        case rcode::REFUSED:  ++m_c.refused; break;
        case rcode::FORMERR:  ++m_c.formerr; break;
        case rcode::NOTIMP:   ++m_c.notimp; break;
        default:              ++m_c.other_rcode; break;
    }
    if (m.truncated)
        ++m_c.truncated;
    if (m.referral)
        ++m_c.referrals;
}

// ─── TCP ────────────────────────────────────────────────────────────────────

void dns_run::arm_accept(tcp_listener& l)
{
    if (m_stopped || l.fd < 0 || l.pending)
        return;
    l.req = io_request{};
    l.req.owner = this;
    l.req.fd = l.fd;
    l.req.type = event_loop::supports_multishot_accept() ? op_multishot_accept : op_accept;
    l.pending = l.req.type == op_multishot_accept ? m_loop.submit_multishot_accept(l.fd, &l.req)
                                                  : m_loop.submit_accept(l.fd, nullptr, nullptr, &l.req);
}

void dns_run::accept_done(tcp_listener& l, struct io_uring_cqe* cqe)
{
    if (!(cqe->flags & IORING_CQE_F_MORE))
        l.pending = false;
    const int fd = cqe->res;
    if (fd >= 0)
    {
        // The flag's limit is the runtime's, the default this process's own.
        const uint32_t asked = m_owner.get_max_connections();
        const auto full = [&] { return asked ? m_owner.connections_full(m_conns.size(), asked) : m_conns.size() >= m_tcp_max; };
        if (!m_stopped && full())
            evict_quietest();
        if (m_stopped || full() || !m_owner.admit_connection(fd))
        {
            ++m_c.tcp_refused;
            m_loop.close_fd(fd);
        }
        else
        {
            // Default-initialised, so the read buffer is not zeroed before the first read fills it.
            auto c = std::make_shared_for_overwrite<tcp_conn>();
            c->id = m_next_id++;
            c->fd = fd;
            socklen_t len = sizeof c->peer;
            if (::getpeername(fd, reinterpret_cast<sockaddr*>(&c->peer), &len) < 0) {}
            c->last = steady_sec();
            if (l.tls)
            {
                c->ssl = m_tls ? m_tls->create_ssl_server() : nullptr;
                if (!c->ssl)
                {
                    ++m_c.dot_handshake_failed;
                    m_loop.close_fd(fd);
                    if (!l.pending && !m_stopped)
                        arm_accept(l);
                    return;
                }
                ++m_c.dot_conns;
            }
            m_conns.emplace(c->id, c);
            ++m_c.tcp_conns;
            runtime_instance::stat_add(m_owner.m_stat_total_connections, 1);
            m_owner.m_stat_active_connections.store(m_conns.size(), std::memory_order_relaxed);
            arm_read(c);
        }
    }
    // Out of descriptors or memory is left to tick(), which asks again a second later.
    const bool starved = fd == -EMFILE || fd == -ENFILE || fd == -ENOBUFS || fd == -ENOMEM;
    if (!l.pending && !m_stopped && fd != -ECANCELED && !starved)
        arm_accept(l);
}

void dns_run::evict_quietest()
{
    std::shared_ptr<tcp_conn> pick;
    for (const auto& [id, c] : m_conns)
        if (c->waiting() == 0 && (!pick || c->last < pick->last))
            pick = c;
    if (!pick)
        return;
    ++m_c.tcp_evicted;
    close_conn(pick);
}

std::shared_ptr<dns_run::tcp_conn> dns_run::conn_of(io_request* req)
{
    auto* raw = reinterpret_cast<tcp_conn*>(req->buffer);
    if (auto it = m_conns.find(raw->id); it != m_conns.end() && it->second.get() == raw)
        return it->second;
    for (const auto& c : m_closing)
        if (c.get() == raw)
            return c;
    return nullptr;
}

void dns_run::arm_read(const std::shared_ptr<tcp_conn>& c)
{
    if (c->dead || c->rd.pending || c->fd < 0)
        return;
    if (c->eof_seen)
    {
        if (c->waiting() == 0 && !c->wr_pending && c->resolving == 0)
            close_conn(c);
        return;
    }
    if (!m_reads.arm(c->rd, this, c.get(), c->fd, {.ring = false},
                     [&] { return std::pair<char*, uint32_t>{c->rbuf, static_cast<uint32_t>(sizeof c->rbuf)}; }))
        close_conn(c);
}

void dns_run::read_done(const std::shared_ptr<tcp_conn>& c, struct io_uring_cqe* cqe)
{
    using kind = socketley::ring_bytes::kind;
    auto got = m_reads.take(c->rd, cqe);
    if (c->dead)
    {
        got.give_back();
        if (!c->rd.pending && !c->wr_pending)
            std::erase(m_closing, c);
        return;
    }
    switch (got.what)
    {
        case kind::withdrawn:
        case kind::no_buffer:
            if (!c->held())
                arm_read(c);
            return;
        case kind::eof:
            // A peer that half-closed after its queries still reads their answers.
            c->eof_seen = true;
            arm_read(c);
            return;
        case kind::failed:
            close_conn(c);
            return;
        case kind::data:
            break;
    }
    runtime_instance::stat_add(m_owner.m_stat_bytes_in, got.size());
    if (c->ssl)
    {
        std::string plain;
        const bool ok = tls_in(c, got.view(), plain);
        got.give_back();
        if (!ok)
        {
            close_conn(c);
            return;
        }
        socketley::take_into(c->in, plain, [&](std::string_view v) { return tcp_answer(c, v); });
    }
    else
    {
        socketley::take_into(c->in, got.view(), [&](std::string_view v) { return tcp_answer(c, v); });
        got.give_back();
    }
    // What the answers made room for is answered after them, as tcp_serve() does after each flush.
    tcp_flush(c);
    if (!c->dead && !c->held())
        tcp_serve(c);
    // A peer that does not read its answers is not read from until it has.
    if (!c->dead && !c->held())
        arm_read(c);
}

bool dns_run::tls_in(const std::shared_ptr<tcp_conn>& c, std::string_view raw, std::string& plain)
{
    if (tls_context::bio_write_in(c->ssl, raw.data(), static_cast<int>(raw.size())) < 0)
        return false;
    if (!c->handshaken)
    {
        const int r = tls_context::do_handshake(c->ssl);
        if (r < 0)
        {
            // A hello turned away for its name is counted as that, and told so by its alert.
            if (tls_context::turned_away(c->ssl))
            {
                m_owner.report_unnamed(c->fd, tls_context::ja4(c->ssl));
                tls_context::send_refusal(c->ssl, c->fd);
            }
            else
                ++m_c.dot_handshake_failed;
            return false;
        }
        if (r == 0)
            return true;   // its next flight goes out with the flush after this read
        c->handshaken = true;
        if (const char* sni = tls_context::server_name(c->ssl))
        {
            const std::string_view name(sni);
            if (const size_t dot = name.find('.'); dot != std::string_view::npos && dot > 0)
                c->device = name.substr(0, dot);
        }
    }
    char buf[16384];
    for (;;)
    {
        const int r = tls_context::ssl_read(c->ssl, buf, sizeof buf);
        if (r > 0)
        {
            plain.append(buf, static_cast<size_t>(r));
            continue;
        }
        return r == 0;
    }
}

void dns_run::tcp_serve(const std::shared_ptr<tcp_conn>& c)
{
    for (;;)
    {
        const size_t took = tcp_answer(c, c->in);
        c->in.erase(0, took);
        if (c->dead)
            return;
        // A message can be no longer than 65535 bytes and its length; more than that waiting is no DNS client.
        if (!c->held() && c->in.size() > max_message + 2)
        {
            close_conn(c);
            return;
        }
        const size_t owed = c->waiting();
        tcp_flush(c);
        // A flush that made room is followed by the queries held back behind it, whether or not this pass answered
        // any: one entered while held answers nothing, and the flush after it is what lets the rest be answered.
        if (c->dead || c->held() || (took == 0 && c->waiting() == owed))
            return;
    }
}

// Every whole message the connection has brought, answered in order (RFC 7766 allows pipelining), until what waits
// to be written is past tcp_out_high; the bytes taken from `src`.
size_t dns_run::tcp_answer(const std::shared_ptr<tcp_conn>& c, std::string_view src)
{
    struct answering
    {
        tcp_conn& conn;
        explicit answering(tcp_conn& t) : conn(t) { conn.in_answer = true; }
        ~answering() { conn.in_answer = false; }
    } answering_now{*c};
    size_t off = 0;
    struct tcp_answer_site;
    uint8_t* const out = thread_buffer<uint8_t, max_message + 2, tcp_answer_site>();
    const bool xfr_ok = !m_transfer.empty() && ip_block::any_contains(m_transfer, reinterpret_cast<const sockaddr*>(&c->peer));
    while (!c->held() && src.size() - off >= 2)
    {
        const size_t len = rd16(reinterpret_cast<const uint8_t*>(src.data()) + off);
        if (src.size() - off - 2 < len)
            break;
        const auto* q = reinterpret_cast<const uint8_t*>(src.data()) + off + 2;
        off += 2 + len;
        runtime_instance::stat_add(m_owner.m_stat_total_messages, 1);
        if (m_role && len >= header_len && !(q[2] & 0x80) && !own_name(q, len) && m_role->admits(c->peer, c->device))
        {
            ++(c->ssl ? m_c.dot_queries : m_c.tcp_queries);
            size_t n = 0;
            const transport via = c->ssl ? transport::dot : transport::tcp;
            const auto o = m_role->serve(q, len, c->peer, via, out + 2, max_message, n, c->device);
            if (o == resolve_role::outcome::miss)
            {
                // Answered when found, after whatever is found sooner.
                ++c->resolving;
                std::weak_ptr<tcp_conn> wc = c;
                m_role->resolve(
                    q, len, c->peer, via, [this, wc](const uint8_t* m, size_t mlen) { tcp_later(wc, m, mlen); },
                    c->device);
                if (c->dead)
                    return 0;
                continue;
            }
            if (o == resolve_role::outcome::answered && n > 0)
            {
                wr16(out, static_cast<uint16_t>(n));
                c->tail().append(reinterpret_cast<const char*>(out), n + 2);
                if (c->waiting() > tcp_out_max)
                {
                    close_conn(c);
                    return 0;
                }
            }
            continue;
        }
        answer_meta meta;
        size_t n = is_update(q, len) ? take_update(q, len, out + 2, max_message, c->peer)
                                     : answer(*m_zones, q, len, out + 2, max_message, /*tcp=*/true, xfr_ok, meta);
        n = with_cookie(out + 2, n, max_message, meta, c->peer);
        if (meta.xfr)
        {
            // The zone as it stands now, whole; a reload meanwhile does not change what is already queued.
            ++m_c.transfers;
            ++m_c.tcp_queries;
            ++m_c.noerror;
            LOG_INFO(("dns: transfer of " + to_text(meta.xfr->origin) + " serial " + std::to_string(meta.xfr->serial) +
                      " to " + peer_text(c->peer)).c_str());
            transfer(*meta.xfr, q, meta.question_end, [&](const uint8_t* p, size_t n2)
                     {
                         uint8_t pre[2];
                         wr16(pre, static_cast<uint16_t>(n2));
                         c->tail().append(reinterpret_cast<const char*>(pre), 2);
                         c->tail().append(reinterpret_cast<const char*>(p), n2);
                     });
            if (c->waiting() > tcp_out_max)
            {
                close_conn(c);
                return 0;
            }
            continue;
        }
        if (n == 0)
        {
            ++m_c.dropped;
            continue;
        }
        if (meta.qtype == type::AXFR || meta.qtype == type::IXFR)
        {
            ++m_c.transfers_refused;
            // Said, at most once a second, so a secondary asking from an address --transfer does not name is found.
            if (const auto now = std::chrono::steady_clock::now(); now - m_refusal_said >= std::chrono::seconds(1))
            {
                m_refusal_said = now;
                LOG_WARN(("dns: a zone transfer was refused to " + peer_text(c->peer) +
                          ", which --transfer does not name").c_str());
            }
        }
        ++m_c.tcp_queries;
        count(meta);
        wr16(out, static_cast<uint16_t>(n));
        c->tail().append(reinterpret_cast<const char*>(out), n + 2);
        if (c->waiting() > tcp_out_max)
        {
            close_conn(c);
            return 0;
        }
    }
    // Only a whole query counts as activity, so a peer trickling bytes of one it never finishes is still quiet.
    if (off > 0)
        c->last = steady_sec();
    return off;
}

void dns_run::tcp_later(const std::weak_ptr<tcp_conn>& wc, const uint8_t* msg, size_t len)
{
    const auto c = wc.lock();
    if (!c || c->dead || m_stopped)
        return;
    if (c->resolving > 0)
        --c->resolving;
    if (len > 0 && len <= max_message)
    {
        uint8_t pre[2];
        wr16(pre, static_cast<uint16_t>(len));
        c->tail().append(reinterpret_cast<const char*>(pre), 2);
        c->tail().append(reinterpret_cast<const char*>(msg), len);
    }
    // Called from inside tcp_answer when the answer was at hand after all; the flush after its loop sends it.
    if (c->in_answer)
        return;
    tcp_flush(c);
    if (!c->dead && c->eof_seen && c->waiting() == 0 && !c->wr_pending && c->resolving == 0)
        close_conn(c);
}

void dns_run::tcp_flush(const std::shared_ptr<tcp_conn>& c)
{
    if (c->dead || c->wr_pending)
        return;
    if (c->ssl)
    {
        // What was sent of the last records is gone; the answers since are encrypted behind what is left of them.
        if (c->out_off >= c->out.size())
        {
            c->out.clear();
            c->out_off = 0;
        }
        if (c->handshaken && !c->later.empty())
        {
            size_t done = 0;
            while (done < c->later.size())
            {
                const int w = tls_context::ssl_write(c->ssl, c->later.data() + done,
                                                     static_cast<int>(std::min<size_t>(c->later.size() - done, 16384)));
                if (w <= 0)
                    break;
                done += static_cast<size_t>(w);
            }
            c->later.erase(0, done);
        }
        tls_context::take_out(c->ssl, c->out);
    }
    if (c->out_off >= c->out.size())
        return;
    // Straight to the socket first: an answer is small and the buffer is almost always empty.
    while (c->out_off < c->out.size())
    {
        const ssize_t n = ::send(c->fd, c->out.data() + c->out_off, c->out.size() - c->out_off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0)
        {
            c->out_off += static_cast<size_t>(n);
            runtime_instance::stat_add(m_owner.m_stat_bytes_out, static_cast<uint64_t>(n));
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            break;
        close_conn(c);
        return;
    }
    if (c->out_off >= c->out.size())
    {
        c->out.clear();
        c->out_off = 0;
        return;
    }
    // The rest when the socket takes it, through the ring.
    const size_t chunk = std::min<size_t>(c->out.size() - c->out_off, 1u << 20);
    c->wr = io_request{};
    c->wr.owner = this;
    c->wr.buffer = reinterpret_cast<char*>(c.get());
    c->wr.fd = c->fd;
    c->wr.type = op_write;
    c->wr_pending = m_loop.submit_write(c->fd, c->out.data() + c->out_off, static_cast<uint32_t>(chunk), &c->wr);
    if (!c->wr_pending)
        close_conn(c);
}

void dns_run::write_done(const std::shared_ptr<tcp_conn>& c, int res)
{
    c->wr_pending = false;
    if (c->dead)
    {
        if (!c->rd.pending)
            std::erase(m_closing, c);
        return;
    }
    if (res <= 0)
    {
        close_conn(c);
        return;
    }
    c->out_off += static_cast<size_t>(res);
    c->last = steady_sec();
    runtime_instance::stat_add(m_owner.m_stat_bytes_out, static_cast<uint64_t>(res));
    // Nothing reads `out` now, so what waited beside it joins it; under TLS it is encrypted behind it by the flush.
    if (!c->ssl && !c->later.empty())
    {
        c->out.append(c->later);
        c->later.clear();
    }
    // The queries held back while the peer was not reading are answered, and reading starts again, once it has.
    tcp_serve(c);
    if (!c->dead && !c->held())
        arm_read(c);
}

void dns_run::close_conn(const std::shared_ptr<tcp_conn>& c)
{
    if (c->dead)
        return;
    c->dead = true;
    // Not shut down here: with our FIN out and the read side shut, a byte the client still sends resets the
    // connection and throws away what the kernel has not delivered of the answer, which orderly_close keeps.
    if (c->fd >= 0)
    {
        m_loop.close_fd_orderly(c->fd);
        c->fd = -1;
    }
    if (c->ssl)
    {
        tls_context::free_ssl(c->ssl);
        c->ssl = nullptr;
    }
    m_conns.erase(c->id);
    m_owner.m_stat_active_connections.store(m_conns.size(), std::memory_order_relaxed);
    // Kept while the ring may still write into its buffer.
    if (c->rd.pending || c->wr_pending)
        m_closing.push_back(c);
}

// ─── Once a second ──────────────────────────────────────────────────────────

void dns_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick = io_request{};
    m_tick.owner = this;
    m_tick.type = op_timeout;
    m_tick_ts = {1, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick);
}

void dns_run::tick()
{
    const int64_t now = steady_sec();
    // The zones checked from outside, by shard 0, a minute after start and every 15 minutes after.
    if (m_probe && m_probe->done.load(std::memory_order_acquire))
        probe_done();
    if (!m_probe && m_owner.get_shard_index() == 0 && m_zones && !m_zones->zones.empty())
    {
        if (m_probe_next == 0)
            m_probe_next = now + 60;
        else if (now >= m_probe_next)
            start_probe();
    }
    // A read or accept the ring had no room for when it was last asked is asked again here, or the socket would be
    // deaf for good.
    for (auto& ep : m_udp)
        arm_udp(*ep);
    for (auto& l : m_tcp)
        arm_accept(*l);
    if (m_role)
        m_role->tick();
    if (m_doh)
        m_doh->tick(now);
    // The certificate the entrance was to write is there: DoT opens.
    if (m_cert_wait && !certificate_to_come())
    {
        std::string why;
        if (open_dot(why) && (!m_owner.get_doq_port() || open_doq(why)))
        {
            m_cert_wait = false;
            for (auto& l : m_tcp)
                if (l->tls)
                    arm_accept(*l);
            LOG_INFO(("dns " + std::string(m_owner.get_name()) + ": its certificate is there; DoT is served").c_str());
        }
        else
            LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + why).c_str());
    }
    // Connections quiet for too long with nothing left to write, and those whose peer has stopped reading.
    std::vector<std::shared_ptr<tcp_conn>> idle;
    for (auto& [id, c] : m_conns)
    {
        // A slow reader drains the kernel's queue long before the write waiting behind it wakes, and that is movement.
        if (int q = 0; c->wr_pending && ::ioctl(c->fd, SIOCOUTQ, &q) == 0)
        {
            if (q < c->queued)
                c->last = now;
            c->queued = q;
        }
        // One the resolver still owes an answer is waiting on us, not idle.
        const int64_t quiet = c->ssl ? (m_owner.get_idle_timeout() ? m_owner.get_idle_timeout() : dot_idle_secs)
                                     : tcp_idle_secs;
        if ((now - c->last > quiet && c->waiting() == 0 && c->resolving == 0) ||
            now - c->last > std::max<int64_t>(tcp_stall_secs, quiet))
            idle.push_back(c);
    }
    for (auto& c : idle)
        close_conn(c);
    // The rate limit's blocks of seconds gone by.
    if (now - m_last_sweep >= 10)
    {
        m_last_sweep = now;
        std::erase_if(m_rrl, [now](const auto& kv) { return now - kv.second.sec > 5; });
    }
    // Answers read before a reload may replace the NOTIFYs they answer.
    std::erase_if(m_notify, [this](notify_job& j)
                  {
                      if (!notify_answered(j))
                          return false;
                      ++m_c.notify_acked;
                      drop_notify(j);
                      return true;
                  });
    check_zones();
    for (auto it = m_notify.begin(); it != m_notify.end();)
    {
        if (it->next_at > now)
        {
            ++it;
            continue;
        }
        if (it->tries >= static_cast<int>(std::size(notify_backoff)))
        {
            ++m_c.notify_given_up;
            LOG_WARN(("dns: " + peer_text(it->to) + " never answered the NOTIFY for " + it->origin).c_str());
            drop_notify(*it);
            it = m_notify.erase(it);
            continue;
        }
        send_notify(*it);
        ++it;
    }
}

// A zone file changed on disk is read again; the new zone is served once it has been read whole and checked, and the
// old one kept, with the reason logged, when it is not a zone.
extra_records dns_run::feed_extra()
{
    extra_records x;
    dns_feed::snapshot s = dns_feed::read();
    m_feed_stamp = s.stamp_ns;
    m_feed_changed = s.changed_ns;
    // Names are published only where there are addresses to give them; DNS-01 answers always.
    if (!m_v4.empty() || !m_v6.empty())
        x.names = std::move(s.names);
    x.v4 = m_v4;
    x.v6 = m_v6;
    x.challenges = std::move(s.challenges);
    x.records = std::move(s.records);
    // Seconds since November 2023 that the feed last changed: it only grows, so the serial a secondary sees grows
    // whenever the feed or the file changes, and is the same in every shard and after every restart.
    constexpr int64_t base = 1700000000;
    if (s.stamp_ns > 0)
        x.serial_add = static_cast<uint32_t>(std::max<int64_t>(0, s.stamp_ns / 1000000000 - base));
    // Each zone the latest second of the names within it, where the feed says them.
    for (const auto& [name, sec] : s.reached)
    {
        std::string w;
        if (name != "." && !name_from_text(name, {}, w))
            continue;
        x.reached.emplace_back(std::move(w), static_cast<uint32_t>(std::max<int64_t>(0, sec - base)));
    }
    return x;
}

// Every zone of a reload read and checked; where one is not a zone each file is taken on its own, a sound one as it now
// is and a broken one as it was served.
void dns_run::read_zones(reload_job& j, const zone_signer* sign)
{
    j.next = std::make_shared<zone_set>();
    // The zones taken as they were are no reload of them: not logged, counted or told to the secondaries.
    const auto note_reused = [&j]
    {
        for (const auto& z : j.next->zones)
            if (const auto it = j.reuse.find(z->path); it != j.reuse.end() && it->second == z)
                j.kept.push_back(z.get());
    };
    j.whole = load_all(j.paths, *j.next, j.why, &j.extra, sign, &j.reuse);
    if (j.whole)
    {
        note_reused();
        return;
    }
    j.next->zones.clear();
    // The origins taken so far, and the prior set's by origin with its path, for the checks that no zone is served
    // twice: walks over every zone for each were quadratic.
    std::unordered_map<std::string_view, bool> taken;
    std::unordered_map<std::string_view, const std::string*> prior;
    taken.reserve(j.paths.size());
    for (const auto& o : j.prior->zones)
        prior.emplace(std::string_view(o->origin), &o->path);
    for (const auto& p : j.paths)
    {
        if (const auto it = j.reuse.find(p); it != j.reuse.end())
        {
            taken.emplace(std::string_view(it->second->origin), true);
            j.next->zones.push_back(it->second);
            continue;
        }
        auto z = std::make_shared<zone>();
        std::string ignored;
        bool sound = load_zone(p, {}, *z, ignored);
        if (sound)
        {
            add_extra(*z, j.extra);
            if (sign && *sign && !(*sign)(*z, ignored))
                sound = false;
            if (taken.contains(z->origin))
                sound = false;
            if (const auto o = prior.find(z->origin); o != prior.end() && *o->second != p)
                sound = false;
        }
        if (sound)
        {
            taken.emplace(std::string_view(z->origin), true);
            j.next->zones.push_back(std::move(z));
            continue;
        }
        for (const auto& o : j.prior->zones)
            if (o->path == p)
            {
                j.kept.push_back(o.get());
                j.next->zones.push_back(o);
                if (const socketley::file_stamp now = socketley::file_stamp::of(p); now.exists())
                    j.broken.emplace_back(p, now);
            }
    }
    j.next->index();
    note_reused();
}

void dns_run::check_zones()
{
    // A reload under way is looked at again once it has been served.
    if (m_reload)
        return;
    bool feed = dns_feed::stamp_ns() != m_feed_stamp || dns_feed::changed_stamp_ns() != m_feed_changed;
    // This machine's addresses, looked at once a minute when they are what is published.
    if (m_auto_addresses && steady_sec() - m_addresses_at >= 60)
    {
        m_addresses_at = steady_sec();
        std::vector<std::string> v4, v6;
        public_addresses(v4, v6);
        if (v4 != m_v4 || v6 != m_v6)
        {
            LOG_INFO("dns: this machine's public addresses changed; the names published are given the new ones");
            m_v4 = std::move(v4);
            m_v6 = std::move(v6);
            feed = true;
        }
    }
    // A signed zone is signed again as a new week begins, its serial raised for the secondaries; and a file changed
    // is read again. A file gone for a moment is no change; it is read again once it is back.
    const int64_t epoch = sign_epoch(socketley::wall::now_sec());
    const auto own_change = [&](const zone& z)
    {
        const socketley::file_stamp now = socketley::file_stamp::of(z.path);
        const auto seen = m_broken.find(z.path);
        return (z.dnssec && z.sign_epoch != epoch) ||
               (now.exists() && now != z.stamp && (seen == m_broken.end() || seen->second != now));
    };
    if (!feed && std::none_of(m_zones->zones.begin(), m_zones->zones.end(),
                              [&](const auto& z) { return own_change(*z); }))
        return;
    // Only the zones whose file, week or share of the feed changed are read and signed again; every other one is
    // served on as it is, its signatures and serial with it.
    extra_records extra = feed_extra();
    zone_reuse reuse;
    for (const auto& z : m_zones->zones)
        if (!own_change(*z) && extra_within(*z, extra) == z->feed)
            reuse.emplace(z->path, z);
    if (reuse.size() == m_zones->zones.size())
        return;
    auto job = std::make_unique<reload_job>();
    job->paths = m_paths;
    job->extra = std::move(extra);
    job->reuse = std::move(reuse);
    job->prior = m_zones;
    reload_job* raw = job.get();
    const zone_signer* sign = &m_signer;
    m_reload = std::move(job);
    if (m_wake_fd < 0)
    {
        read_zones(*raw, sign);
        raw->done = true;
        reload_done();
        return;
    }
    const int wake = m_wake_fd;
    raw->th = std::thread([raw, sign, wake] {
        read_zones(*raw, sign);
        raw->done.store(true, std::memory_order_release);
        socketley::eventfd_bump(wake);
    });
}

void dns_run::arm_wake()
{
    if (m_wake_armed || m_wake_fd < 0 || m_stopped)
        return;
    // Polled, not read: the ring's read is a socket's recv, which an eventfd answers at once with ENOTSOCK.
    m_wake_req = io_request{};
    m_wake_req.owner = this;
    m_wake_req.fd = m_wake_fd;
    m_wake_req.type = op_poll;
    m_wake_armed = m_loop.submit_poll_add(m_wake_fd, POLLIN, &m_wake_req);
}

void dns_run::reload_done()
{
    if (!m_reload || !m_reload->done.load(std::memory_order_acquire))
        return;
    if (m_reload->th.joinable())
        m_reload->th.join();
    const std::unique_ptr<reload_job> j = std::move(m_reload);
    if (!j->whole)
    {
        ++m_c.reload_failures;
        LOG_ERROR(("dns: zone not reloaded, still serving the one before: " + j->why).c_str());
    }
    m_broken.clear();
    for (auto& [p, st] : j->broken)
        m_broken[p] = st;
    const std::vector<const zone*>& kept = j->kept;
    const std::shared_ptr<zone_set> next = j->next;
    if (kept.size() < next->zones.size())
        ++m_c.reloads;
    std::shared_ptr<const zone_set> prior = std::move(m_zones);
    m_zones = next;
    j->prior.reset();
    for (const auto& z : next->zones)
    {
        if (std::find(kept.begin(), kept.end(), z.get()) != kept.end())
            continue;
        const zone* before = prior->find(z->origin);
        const bool newer = !before || before->origin != z->origin || before->serial != z->serial;
        LOG_INFO(("dns: reloaded " + to_text(z->origin) + " serial " + std::to_string(z->serial) + ", " +
                  std::to_string(z->records) + " records").c_str());
        if (before && before->origin == z->origin && before->serial == z->serial && before->records != z->records)
            LOG_WARN(("dns: " + to_text(z->origin) + " changed but its serial did not; secondaries will not see the "
                      "change until it is raised").c_str());
        if (newer)
            queue_notify(*z);
    }
    // A large zone takes milliseconds to free, which the queries behind it would wait.
    if (m_retire.joinable())
        m_retire.join();
    m_retire = std::thread([old = std::move(prior)]() mutable { old.reset(); });
}

void dns_run::queue_notify(const zone& z)
{
    // One shard tells the secondaries; the others serve the same files.
    if (m_owner.get_shard_index() != 0)
        return;
    const std::string origin = to_text(z.origin);
    std::erase_if(m_notify, [&](notify_job& j)
                  {
                      if (j.origin != origin)
                          return false;
                      // The serial before was told, if the answer has come meanwhile.
                      if (notify_answered(j))
                          ++m_c.notify_acked;
                      drop_notify(j);
                      return true;
                  });
    for (const auto& [to, len] : m_notify_to)
    {
        notify_job j;
        j.origin = origin;
        j.origin_wire = z.origin;
        j.to = to;
        j.to_len = len;
        // Drawn afresh for each, so an ID seen or guessed says nothing of the next (RFC 5452 9.2).
        j.id = static_cast<uint16_t>(random_u64());
        j.next_at = 0;
        m_notify.push_back(j);
    }
    for (auto& j : m_notify)
        if (j.tries == 0)
            send_notify(j);
}

void dns_run::send_notify(notify_job& j)
{
    const zone* z = nullptr;
    for (const auto& zz : m_zones->zones)
        if (to_text(zz->origin) == j.origin)
            z = zz.get();
    j.next_at = steady_sec() + notify_backoff[std::min<size_t>(j.tries, std::size(notify_backoff) - 1)];
    ++j.tries;
    if (!z)
        return;
    if (j.fd < 0)
    {
        j.fd = ::socket(j.to.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (j.fd >= 0 && ::connect(j.fd, reinterpret_cast<const sockaddr*>(&j.to), j.to_len) < 0)
            drop_notify(j);
        if (j.fd < 0)
            return;
    }
    uint8_t buf[512];
    const size_t n = make_notify(*z, j.id, buf, sizeof buf);
    if (n && ::send(j.fd, buf, n, MSG_DONTWAIT) > 0)
        ++m_c.notify_sent;
}

bool dns_run::notify_answered(notify_job& j)
{
    if (j.fd < 0)
        return false;
    uint8_t buf[512];
    for (;;)
    {
        const ssize_t n = ::recv(j.fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < static_cast<ssize_t>(header_len))
            return false;
        // A response to this NOTIFY: its ID, and the question it asked given back. The socket, connected, takes
        // datagrams from the secondary's address and port alone, to a port the kernel drew.
        if (is_notify_answer(buf, static_cast<size_t>(n), j.id, j.origin_wire))
            return true;
    }
}

// ─── Completions ────────────────────────────────────────────────────────────

void dns_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_wake_req)
    {
        m_wake_armed = false;
        if (m_stopped)
            return;
        if (::read(m_wake_fd, &m_wake_buf, sizeof m_wake_buf) < 0) {}
        reload_done();
        arm_wake();
        return;
    }
    if (req == &m_tick)
    {
        if (cqe->res == -ECANCELED)
        {
            m_tick_armed = false;
            return;
        }
        m_tick_armed = false;
        if (!m_stopped)
        {
            tick();
            arm_tick();
        }
        return;
    }
    for (auto& ep : m_udp)
        if (req == &ep->rd)
        {
            udp_done(*ep, cqe->res);
            return;
        }
    for (auto& l : m_tcp)
        if (req == &l->req)
        {
            accept_done(*l, cqe);
            return;
        }
    if (m_doq && m_doq->owns(req))
    {
        m_doq->completion(req, cqe->res);
        return;
    }
    // The runtime's own requests first, as conn_server asks: it takes a poll for one of its connections and reads
    // the request's buffer as one, and the wake's poll above has none.
    if (m_role && m_role->on_cqe(req, cqe))
        return;
    if (m_doh && m_doh->on_cqe(req, cqe))
        return;
    const auto c = conn_of(req);
    if (!c)
    {
        // A buffer the ring lent a connection no longer here goes back, or the group loses it for good.
        if (is_read_op(req->type) && (cqe->flags & IORING_CQE_F_BUFFER))
            m_loop.return_cqe_buf(cqe, req);
        return;
    }
    if (req == &c->rd.req)
        read_done(c, cqe);
    else if (req == &c->wr)
        write_done(c, cqe->res);
#ifdef SOCKETLEY_INVARIANTS
    // Invariant (1) for a TCP or DoT connection, which is its own pair: one still here must be owed a completion --
    // its read, its write -- or answers the resolver owes it (`resolving`), which arrive through the resolver's own
    // sockets and are what this oracle cannot see (AGENTS.md, what_the_invariants_cannot_see).
    if (const auto it = m_conns.find(c->id); it != m_conns.end() && !c->dead)
    {
        skl_inv::half h{};
        h.present = true;
        h.in_flight = c->rd.pending || c->wr_pending || c->resolving > 0;
        h.queued = c->waiting() > 0;
        h.closing = c->eof_seen;
        h.fd = c->fd;
        SKL_INV_PAIR("dns::on_cqe", h, skl_inv::half{});
    }
#endif
}

}   // namespace socketley::dns

// ─── The runtime ────────────────────────────────────────────────────────────

using socketley::dns::dns_run;

dns_instance::dns_instance(std::string_view name) : runtime_instance(runtime_dns, name) {}

dns_instance::~dns_instance() = default;

size_t dns_instance::shared_region_size() const
{
    return resolves() ? socketley::dns::cache::region_size(std::max<size_t>(m_max_memory, 1u << 20)) : 0;
}

bool dns_instance::format_shared_region(void* base, size_t len) const
{
    return socketley::dns::cache::format(base, len);
}

bool dns_instance::adopt_shared_region(void* base, size_t len)
{
    if (!resolves() || m_shared_cache.base())
        return false;
    m_shared_cache = memfd_region::mapping(base, len);
    return true;
}

std::string dns_dnssec_dir(std::string_view runtime_name)
{
    return (socketley_paths::resolve().state_dir / "dns" / (std::string(runtime_name) + ".dnssec")).string();
}

std::string dns_instance::ds_records(std::string& why) const
{
    socketley::dns::zone_set zs;
    if (!socketley::dns::load_all(zone_paths(), zs, why))
        return {};
    std::string out;
    for (const auto& z : zs.zones)
    {
        socketley::dns::zone_key k;
        if (!socketley::dns::load_or_make_key(dns_dnssec_dir(get_name()), z->origin, k, why))
            return {};
        out += socketley::dns::ds_text(z->origin, k) + "\n";
        out += socketley::dns::to_text(z->origin) + " IN DNSKEY 257 3 13 " +
               socketley::base64::encode(std::string_view(k.dnskey).substr(4)) + "\n";
    }
    return out;
}

void dns_forget_cache(std::string_view runtime_name)
{
    const std::filesystem::path dir =
        socketley_paths::resolve().state_dir / "dns" / (std::string(runtime_name) + ".resolver");
    std::error_code ec;
    for (const auto& e : std::filesystem::directory_iterator(dir, ec))
    {
        const std::string f = e.path().filename().string();
        std::string_view rest(f);
        if (!rest.starts_with("cache"))
            continue;
        rest.remove_prefix(5);
        // "-<n>" of an older build's shard, then ".snap", then a write's ".<pid>.<k>.tmp".
        if (rest.starts_with('-'))
        {
            const size_t digits = rest.find_first_not_of("0123456789", 1);
            if (digits == 1 || digits == std::string_view::npos)
                continue;
            rest.remove_prefix(digits);
        }
        if (!rest.starts_with(".snap") || !(rest.size() == 5 || (rest[5] == '.' && rest.ends_with(".tmp"))))
            continue;
        std::error_code gone;
        std::filesystem::remove(e.path(), gone);
    }
}

std::string dns_instance::doh_socket(std::string_view runtime_name)
{
    return socketley::unix_sock::companion_path(socketley_paths::resolve().socket_path.string(),
                                                std::string(runtime_name) + ".doh");
}

std::vector<std::string> dns_instance::zone_paths() const
{
    auto paths = socketley::dns::split_csv(m_zones);
    for (auto& p : paths)
        if (p.find('/') == std::string::npos)
            p = managed_zone_path(p);
    return paths;
}

std::string dns_instance::managed_zone_path(std::string_view zone)
{
    std::string n;
    for (char c : zone)
        n += (c >= 'A' && c <= 'Z') ? static_cast<char>(c | 0x20) : c;
    while (!n.empty() && n.back() == '.')
        n.pop_back();
    return (socketley_paths::resolve().state_dir / "zones" / (n + ".zone")).string();
}

bool dns_instance::ensure_zone_files(std::string& why) const
{
    for (const auto& entry : socketley::dns::split_csv(m_zones))
    {
        const bool named = entry.find('/') == std::string::npos;
        const std::string path = named ? managed_zone_path(entry) : entry;
        struct stat st{};
        if (::stat(path.c_str(), &st) == 0)
            continue;
        // A file this process may not look at is not missing, and is not written over.
        if (errno != ENOENT)
        {
            why = "--zone: " + path + " cannot be read: " + std::strerror(errno);
            return false;
        }
        // The zone a missing file is for: the name given, or the file's own name less ".zone".
        std::string origin = named ? entry : std::filesystem::path(path).filename().string();
        if (!named && origin.ends_with(".zone"))
            origin.resize(origin.size() - 5);
        while (!origin.empty() && origin.back() == '.')
            origin.pop_back();
        if (std::string bad; (!named && !path.ends_with(".zone")) || origin.find('.') == std::string::npos ||
                             !dns_feed::valid_name(origin, bad) || origin.starts_with("*."))
        {
            why = named ? "--zone: '" + entry + "' is neither a zone's name such as example.com nor a file's path"
                        : "--zone: " + path + " does not exist, and its name says no zone to write it for (name it "
                                              "<zone>.zone, or give the zone's name instead of a path)";
            return false;
        }
        for (char& c : origin)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c | 0x20);

        // Its servers' addresses: --publish's, or this machine's public ones.
        std::vector<std::string> v4, v6;
        if (std::string bad; !socketley::dns::parse_publish(m_publish, v4, v6, bad))
        {
            why = "--publish takes IPv4 and IPv6 addresses, not '" + bad + "'";
            return false;
        }
        if (v4.empty() && v6.empty())
            socketley::dns::public_addresses(v4, v6);
        if (v4.empty() && v6.empty())
        {
            why = "--zone: writing the zone " + origin + " needs the address its name servers answer on, and this "
                  "machine has no public one on its interfaces (behind NAT?); give it with --publish";
            return false;
        }

        const std::time_t now = std::time(nullptr);
        std::tm tm{};
        ::gmtime_r(&now, &tm);
        char serial[48];
        std::snprintf(serial, sizeof serial, "%04d%02d%02d01", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
        std::string text = "; The zone " + origin + ", written by socketley for dns runtime '" + std::string(get_name()) +
                           "'. Yours to edit: it is read again within a second.\n"
                           "; The names of runtimes (--domain) need no line here; the runtime adds them itself.\n"
                           "; The registrar is told ns1." + origin + " and ns2." + origin +
                           " as the name servers, with the addresses below as their glue.\n"
                           "$ORIGIN " + origin + ".\n"
                           "$TTL 3600\n"
                           "@    SOA  ns1 hostmaster " + serial + " 1h 15m 1w 300\n"
                           "     NS   ns1\n"
                           "     NS   ns2\n";
        // The zone's own name too, which the entrance answers for as it does the names beneath it.
        for (const char* ns : {"@  ", "ns1", "ns2"})
        {
            char buf[INET6_ADDRSTRLEN];
            for (const auto& a : v4)
                if (::inet_ntop(AF_INET, a.data(), buf, sizeof buf))
                    text += std::string(ns) + "  A    " + buf + "\n";
            for (const auto& a : v6)
                if (::inet_ntop(AF_INET6, a.data(), buf, sizeof buf))
                    text += std::string(ns) + "  AAAA " + buf + "\n";
        }

        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
        // Made once: two shards writing at once leave one whole file, and neither is overwritten.
        if (std::string err; !socketley::create_file_once(path, text, &err, 0644))
        {
            why = "--zone: " + path + " could not be written: " + err;
            return false;
        }
    }
    return true;
}

uint16_t dns_instance::effective_port() const
{
    return get_port() ? get_port() : dns_default_port;
}

void dns_instance::listen_addresses(std::vector<std::string>& out) const
{
    out.push_back("udp:" + std::to_string(effective_port()));
    out.push_back("tcp:" + std::to_string(effective_port()));
    if (m_doq_port)
        out.push_back("udp:" + std::to_string(m_doq_port));
}

size_t dns_instance::get_connection_count() const
{
    return m_run ? m_run->tcp_count() : 0;
}

std::string dns_instance::config_refusal() const
{
    const auto paths = zone_paths();
    if (paths.empty() && !resolves())
        return "dns: --zone is required: the zone's name, such as example.com, or a zone file; or --recursion or "
               "--forward for a resolver\n";
    if (!get_listen_path().empty())
        return "dns: --listen unix: is not served; DNS is asked over UDP and TCP\n";
    // TLS is DoT's, on a port of its own; port 53 never speaks it.
    if (get_tls() && !m_dot_port && !m_doq_port && !(m_doh_port && !m_doh_unix))
        return "dns: --tls secures --dot, --doq, or --doh on a port (its own TLS without --proxy, or the connections "
               "the entrance hands over with it); port 53 never speaks TLS\n";
    if (m_doq_port && !get_tls())
        return "dns: --doq requires --tls, with --cert and --key or the certificate of its entrance (--proxy)\n";
    if (m_doq_port && (m_doq_port == m_doh_port))
        return "dns: --doq needs a port of its own; " + std::to_string(m_doq_port) + " is --doh's\n";
    if (m_dot_port && !get_tls())
        return "dns: --dot requires --tls, with --cert and --key or the certificate of its entrance (--proxy)\n";
    if (serves_doh() && !resolves())
        return "dns: --doh answers what it resolves, and without --recursion or --forward it resolves nothing\n";
    if (m_doh_unix && doh_socket(get_name()).empty())
        return "dns: --doh unix puts its socket beside the daemon's, and the daemon's socket path leaves no room for it\n";
    if (m_doh_port && (m_doh_port == effective_port() || m_doh_port == m_dot_port))
        return "dns: --doh needs a port of its own; " + std::to_string(m_doh_port) + " is taken by another of its own\n";
    if (!get_domains().empty() && !serves_doh())
        return "dns: --domain names what the entrance reaches over HTTP, and a dns runtime speaks it only with --doh\n";
    if (m_dot_port && m_dot_port == effective_port())
        return "dns: --dot needs a port of its own; " + std::to_string(m_dot_port) + " is the runtime's port\n";
    socketley::dns::recursion_access access;
    if (std::string why; !m_recursion.empty() && !socketley::dns::parse_recursion(m_recursion, access, why))
        return "dns: " + why + "\n";
    std::vector<socketley::dns::forward_rule> forwards;
    if (std::string why; !m_forward.empty() && !socketley::dns::parse_forward(m_forward, 53, forwards, why))
        return "dns: " + why + "\n";
    if (socketley::dns::block_answer b; !socketley::dns::parse_block_answer(m_block_answer, b))
        return "dns: --block-answer takes null, nxdomain, nodata, refused or an address, not '" + m_block_answer +
               "'\n";
    if ((!m_blocklist.empty() || !m_allowlist.empty()) && !resolves())
        return "dns: --blocklist and --allowlist filter what it resolves, and without --recursion or --forward it "
               "resolves nothing\n";
    // Zones the world asks and a resolver for some networks on one public listener: one wrong rule opens the
    // resolver to everyone, so the two are two runtimes there.
    if (!paths.empty() && resolves())
    {
        bool public_bind = false;
        if (get_bind_address().empty())
        {
            std::vector<std::string> v4, v6;
            socketley::dns::public_addresses(v4, v6);
            public_bind = !v4.empty() || !v6.empty();
        }
        else if (socketley::endpoint e; socketley::literal_endpoint(std::string(get_bind_address()), 0, e))
            public_bind = socketley::is_public_address(reinterpret_cast<const sockaddr*>(&e.addr));
        if (public_bind)
            return "dns: --zone with --recursion or --forward is served only on a private address, and this one "
                   "listens on a public one; make one dns runtime for the zones and another, with --bind on a "
                   "private address, for resolving\n";
    }
    std::vector<socketley::ip_block> blocks;
    if (std::string bad; !m_transfer.empty() && !socketley::ip_block::parse_list(m_transfer, blocks, bad))
        return "dns: --transfer takes addresses or blocks such as 192.0.2.7 or 2001:db8::/32, not '" + bad + "'\n";
    for (const auto& t : socketley::dns::split_csv(m_notify))
    {
        sockaddr_storage ss{};
        socklen_t len = 0;
        if (!socketley::dns::parse_target(t, ss, len))
            return "dns: --notify takes addresses, with a port if not 53, not '" + t + "'\n";
    }
    std::vector<std::string> v4, v6;
    if (std::string bad; !socketley::dns::parse_publish(m_publish, v4, v6, bad))
        return "dns: --publish takes IPv4 and IPv6 addresses, not '" + bad + "'\n";
    if (std::string why; !ensure_zone_files(why))
        return "dns: " + why + "\n";
    socketley::dns::zone_set zs;
    if (std::string why; !socketley::dns::load_all(paths, zs, why))
        return "dns: " + why + "\n";
    return {};
}

void dns_instance::on_cqe(struct io_uring_cqe*)
{
    // Every completion belongs to a run, which is its own owner; nothing lands here.
}

bool dns_instance::setup(event_loop& loop)
{
    m_graveyard.reap();
    auto run = std::make_unique<dns_run>(*this, loop);
    std::string why;
    if (!run->start(why))
    {
        LOG_ERROR(("dns: " + why).c_str());
        m_graveyard.retire(std::move(run));
        return false;
    }
    m_run = std::move(run);
    return true;
}

void dns_instance::teardown(event_loop&)
{
    m_graveyard.retire(std::move(m_run));
}

bool dns_instance::runs_drained()
{
    return m_graveyard.drain();
}

void dns_instance::on_loop_turn()
{
    m_graveyard.reap();
    if (m_run)
        m_run->on_loop_turn();
}

void dns_run::start_probe()
{
    auto job = std::make_shared<probe_job>();
    for (const auto& z : m_zones->zones)
    {
        socketley::dns::zone_probe::zone_facts f;
        f.origin = to_text(z->origin);
        if (!f.origin.empty() && f.origin.back() == '.')
            f.origin.pop_back();
        f.serial = z->serial;
        if (const node* apex = z->find(z->origin))
        {
            if (const rrset* ns = apex->find(type::NS))
                for (const auto& rd : ns->rdata)
                {
                    std::string n = to_text(rd);
                    if (!n.empty() && n.back() == '.')
                        n.pop_back();
                    f.ns.push_back(std::move(n));
                }
            // The DS of each SEP key, digest SHA-256, as the parent should hold it.
            if (const rrset* keys = z->dnssec ? apex->find(type::DNSKEY) : nullptr)
                for (const auto& k : keys->rdata)
                    if (k.size() >= 4 && (static_cast<uint8_t>(k[1]) & 0x01))
                    {
                        std::string ds;
                        bytes::append_be16(ds, socketley::dns::key_tag(k));
                        ds += k[3];
                        ds += static_cast<char>(2);
                        ds += socketley::jws::sha256(z->origin + k);
                        f.ds.push_back(std::move(ds));
                    }
        }
        for (const auto& a : m_v4)
            if (char buf[INET_ADDRSTRLEN]; a.size() == 4 && ::inet_ntop(AF_INET, a.data(), buf, sizeof buf))
                f.publish.emplace_back(buf);
        for (const auto& a : m_v6)
            if (char buf[INET6_ADDRSTRLEN]; a.size() == 16 && ::inet_ntop(AF_INET6, a.data(), buf, sizeof buf))
                f.publish.emplace_back(buf);
        f.sig_expires_s = z->dnssec ? z->sig_expires_s : 0;
        job->facts.push_back(std::move(f));
    }
    probe_job* j = job.get();
    j->th = std::thread([j, keep = job] {
        const int64_t now = wall::now_sec();
        for (const auto& f : j->facts)
            j->results.emplace_back(f.origin, socketley::dns::zone_probe::probe(f, now));
        j->done.store(true, std::memory_order_release);
    });
    m_probe = std::move(job);
}

void dns_run::probe_done()
{
    m_probe->th.join();
    m_checks = std::move(m_probe->results);
    m_probe.reset();
    m_probe_next = steady_sec() + 900;
    for (const auto& [zone, cs] : m_checks)
        for (const auto& c : cs)
            if (!c.ok)
                LOG_WARN(("dns " + std::string(m_owner.get_name()) + ": " + zone + " " + c.name + ": " + c.detail).c_str());
    const std::string text = checks_text(m_checks);
    for (auto& w : std::exchange(m_check_waiters, {}))
        w(text);
    // Each zone's checks for daemon.events, retained under dns/<name>/zones/<zone>.
    for (const auto& [zone, cs] : m_checks)
    {
        std::string j = "{\"zone\":" + socketley::json::quote(zone) + ",\"checks\":{";
        bool all = true;
        for (size_t i = 0; i < cs.size(); ++i)
        {
            all = all && cs[i].ok;
            j += std::string(i ? "," : "") + socketley::json::quote(cs[i].name) + ":{\"ok\":" +
                 (cs[i].ok ? "true" : "false") + ",\"detail\":" + socketley::json::quote(cs[i].detail) + "}";
        }
        j += std::string("},\"ok\":") + (all ? "true" : "false") + "}";
        if (!m_owner.send_to_daemon(worker_proto::frame(
                worker_proto::frame_type::alert_note,
                worker_proto::encode_alert_note(4 /* metrics::notify_events */,
                                                "dns/" + std::string(m_owner.get_name()) + "/zones/" + zone, j, {}))))
        {
        }
    }
}

std::string dns_run::checks_text(const zone_checks& c)
{
    std::string out;
    for (const auto& [zone, cs] : c)
        for (const auto& x : cs)
            out += zone + "\t" + x.name + "\t" + (x.ok ? "ok" : "FAIL") + "\t" + x.detail + "\n";
    return out.empty() ? std::string("no zone to check\n") : out;
}

void dns_run::check_now(std::function<void(std::string)> done)
{
    if (!m_zones || m_zones->zones.empty())
        return done("no zone to check\n");
    m_check_waiters.push_back(std::move(done));
    if (!m_probe)
        start_probe();
}

bool dns_instance::run_verb(uint64_t ticket, const worker_proto::verb_call& call)
{
    // The zones checked from outside, now: shard 0's to do, the other shards' share empty.
    if (call.words[0] == "check")
    {
        if (call.pass == worker_proto::verb_pass::join)
            answer_verb(ticket, worker_proto::join_parts(call));
        else if (call.pass == worker_proto::verb_pass::part && get_shard_index() != 0)
            answer_verb(ticket, {});
        else if (!m_run)
            answer_verb(ticket, "error: " + std::string(get_name()) + " is not running\n");
        else
            m_run->check_now([this, ticket](std::string text) { answer_verb(ticket, text); });
        return true;
    }
    auto* role = m_run ? m_run->role_mut() : nullptr;
    if (role)
        return role->run_verb(call, [this, ticket](std::string text) { answer_verb(ticket, text); });
    // An authoritative runtime alone has none of a resolver's to say, and says why.
    static constexpr std::string_view resolver_verbs[] = {"lookup", "flush", "top",    "lists",  "log",
                                                          "block",  "allow", "pause",  "resume", "group",
                                                          "client", "record", "device"};
    if (std::find(std::begin(resolver_verbs), std::end(resolver_verbs), call.words[0]) == std::end(resolver_verbs))
        return false;
    answer_verb(ticket, "error: " + std::string(get_name()) +
                            " resolves for nobody; edit it with --recursion or --forward to give it " + call.words[0]);
    return true;
}

std::string dns_instance::stats_lines() const
{
    if (!m_run)
        return {};
    const auto& c = m_run->stats();
    std::ostringstream out;
    // Each zone's self-check, 1 good and 0 failing, for socketley_dns_zone_check_<check>{zone}.
    for (const auto& [zone, cs] : m_run->checks())
        for (const auto& x : cs)
            out << "zone_check_" << x.name << "_" << zone << ":" << (x.ok ? 1 : 0) << "\n";
    size_t records = 0, zones = 0;
    if (const auto zs = m_run->zones())
        for (const auto& z : zs->zones)
        {
            ++zones;
            records += z->records;
        }
    out << "zones:" << zones << "\n"
        << "records:" << records << "\n"
        << "udp_queries:" << c.udp_queries << "\n"
        << "tcp_queries:" << c.tcp_queries << "\n"
        << "noerror:" << c.noerror << "\n"
        << "nxdomain:" << c.nxdomain << "\n"
        << "refused:" << c.refused << "\n"
        << "formerr:" << c.formerr << "\n"
        << "notimp:" << c.notimp << "\n"
        << "other_rcode:" << c.other_rcode << "\n"
        << "truncated:" << c.truncated << "\n"
        << "referrals:" << c.referrals << "\n"
        << "dropped:" << c.dropped << "\n"
        << "rrl_dropped:" << c.rrl_dropped << "\n"
        << "rrl_slipped:" << c.rrl_slipped << "\n"
        << "send_failed:" << c.send_failed << "\n"
        << "tcp_conns:" << c.tcp_conns << "\n"
        << "tcp_refused:" << c.tcp_refused << "\n"
        << "tcp_evicted:" << c.tcp_evicted << "\n"
        << "dot_conns:" << c.dot_conns << "\n"
        << "dot_queries:" << c.dot_queries << "\n"
        << "dot_handshake_failed:" << c.dot_handshake_failed << "\n"
        << "doq_conns:" << (m_run->doq() ? m_run->doq()->counted().conns : 0) << "\n"
        << "doq_queries:" << (m_run->doq() ? m_run->doq()->counted().queries : 0) << "\n"
        << "doq_protocol_errors:" << (m_run->doq() ? m_run->doq()->counted().protocol_errors : 0) << "\n"
        // Every QUIC endpoint of the runtime's, its --doq and the forwarders it dials, as one runtime's figures.
        << [&] {
               socketley::quic::counters q;
               if (m_run->doq())
                   q.add(m_run->doq()->quic_counted());
               if (const auto* role = m_run->role())
                   q.add(role->quic_counted());
               std::string s;
               if (m_run->doq() || q.connections)
                   socketley::quic::put_stats(s, q);
               return s;
           }()
        << "transfers:" << c.transfers << "\n"
        << "transfers_refused:" << c.transfers_refused << "\n"
        << "updates:" << c.updates << "\n"
        << "notify_sent:" << c.notify_sent << "\n"
        << "notify_acked:" << c.notify_acked << "\n"
        << "notify_given_up:" << c.notify_given_up << "\n"
        << "zone_reloads:" << c.reloads << "\n"
        << "zone_reload_failures:" << c.reload_failures << "\n";
    if (get_dnssec())
        out << "signatures_made:" << m_run->signatures_made() << "\n"
            << "signatures_kept:" << m_run->signatures_kept() << "\n";
    if (const auto* role = m_run->role())
        out << role->stats_lines();
    if (const auto* doh = m_run->doh())
    {
        const auto& d = doh->counted();
        out << "doh_requests:" << d.requests << "\n"
            << "doh_get:" << d.get << "\n"
            << "doh_post:" << d.post << "\n"
            << "doh_refused:" << d.refused << "\n"
            << "doh_forbidden:" << d.forbidden << "\n"
            << "doh_direct:" << d.direct << "\n"
            << "doh_handed:" << d.handed << "\n"
            << "doh_h2_streams:" << d.h2_streams << "\n"
            << "doh_handed_refused:" << d.handed_refused << "\n"
            << "doh_json:" << d.json << "\n"
            << "doh_profiles:" << d.profiles << "\n";
    }
    return out.str();
}
