// QUIC on the ring for an application of its ALPN: see quic_endpoint.h. What was HTTP/3's here is
// shared/http/h3_endpoint.cpp's now, and reaches this file through quic::app alone.
#include "quic_endpoint.h"

#if SOCKETLEY_HTTP3

#include "quic_conn.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include "../loop/event_loop.h"
#include "socket_tuning.h"
#include "../util/logging.h"
#include "../crypto/tls_context.h"
#include "../util/settings.h"
#include "../util/transparent_string.h"

namespace socketley::quic
{

namespace
{

constexpr size_t   scid_len        = 18;
// The ECN bits of a datagram read, from the TOS byte IP_RECVTOS gives or the traffic class IPV6_RECVTCLASS gives.
uint8_t ecn_of(msghdr& m)
{
    for (cmsghdr* cm = CMSG_FIRSTHDR(&m); cm; cm = CMSG_NXTHDR(&m, cm))
    {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_TOS && cm->cmsg_len >= CMSG_LEN(1))
            return *CMSG_DATA(cm) & 0x3;
        if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_TCLASS && cm->cmsg_len >= CMSG_LEN(sizeof(int)))
        {
            int tc = 0;
            std::memcpy(&tc, CMSG_DATA(cm), sizeof tc);
            return static_cast<uint8_t>(tc & 0x3);
        }
    }
    return 0;
}

// The ECN bits a datagram is sent with, as a control message: IP_TOS or IPV6_TCLASS, an int either way.
size_t put_ecn(cmsghdr* cm, bool v6, uint8_t ecn)
{
    if (!cm)
        return 0;
    cm->cmsg_level = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
    cm->cmsg_type = v6 ? IPV6_TCLASS : IP_TOS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    const int v = ecn & 0x3;
    std::memcpy(CMSG_DATA(cm), &v, sizeof v);
    return CMSG_SPACE(sizeof(int));
}

// The versions this side speaks, in its order of preference: QUIC v2 (RFC 9369), then v1.
constexpr uint32_t versions_spoken[] = {NGTCP2_PROTO_VER_V2, NGTCP2_PROTO_VER_V1};
// What a stream and the connection may be sent before this side gives the window back; ngtcp2 grows them toward the
// maxima as the round trip asks.
constexpr uint64_t stream_window   = 1u << 20;
constexpr uint64_t conn_window     = 4u << 20;
constexpr uint64_t stream_window_max = 16u << 20;
constexpr uint64_t conn_window_max = 64u << 20;
// The request streams a connection may have open at once and the connections the endpoint holds are the host's
// options.max_streams and options.max_conns: a host for which a stream costs more than a struct -- the entrance's is a
// client connection of its own with a descriptor and a backend connection -- bounds them lower than a web server does.
// The most connections one client address holds is a sixteenth of them, so that one address cannot take the table
// whole: sixteen at least always find room.  Counted once the address is proven (conn::counted), so a forged source
// fills no one's share; handshakes never finished are held down by retry_after and the handshake timeout instead.
size_t per_address_cap(size_t conns) { return std::max<size_t>(conns / 16, 1); }
constexpr size_t   rx_buf          = 64 * 1024;
// Packets written at once and sent in one sendmsg by UDP GSO: as many of ngtcp2's largest (its default
// max_tx_udp_payload_size) as fit the 64 KiB a UDP datagram, and so a GSO send, may carry.
constexpr size_t   max_udp_payload = NGTCP2_MAX_PMTUD_UDP_PAYLOAD_SIZE;
constexpr size_t   gso_burst       = 65000 / max_udp_payload;
constexpr uint64_t idle_timeout_ns = 30ull * NGTCP2_SECONDS;
// A handshake not done by then is dropped, so an Initial from an address that never answers holds nothing for long.
constexpr uint64_t handshake_timeout_ns = 10ull * NGTCP2_SECONDS;
// How long a Retry's token proves the address it was sent to.
constexpr uint64_t retry_token_timeout_ns = 10ull * NGTCP2_SECONDS;

std::string cid_key(const uint8_t* p, size_t n)
{
    return std::string(reinterpret_cast<const char*>(p), n);
}

void rand_cb(uint8_t* dest, size_t len, const ngtcp2_rand_ctx*)
{
    if (RAND_bytes(dest, static_cast<int>(len)) != 1) {}
}

}   // namespace

uint64_t now_ns()
{
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

void random(uint8_t* dest, size_t len)
{
    if (RAND_bytes(dest, static_cast<int>(len)) != 1) {}
}

conn::~conn()
{
    // The application's state first: nghttp3's connection reads ngtcp2's as it goes.
    app.reset();
    if (q)
        ngtcp2_conn_del(q);
    if (octx)
        ngtcp2_crypto_ossl_ctx_del(octx);
    if (ssl)
        SSL_free(ssl);
}

struct endpoint
{
    // The application told about the connections, the ring every operation goes through, the owner a completion is
    // dispatched by, and whether this endpoint has been stopped.
    app*        a{nullptr};
    event_loop* loop{nullptr};
    io_handler* owner{nullptr};
    bool        stopped{false};
    options     o{};

    ~endpoint()
    {
        if (cctx)
            SSL_CTX_free(cctx);
    }
    // A socket a family, IPv4's and IPv6's, each read on its own.
    struct sock
    {
        int fd{-1};
        int family{AF_INET};
        io_request rd{};
        bool rd_pending{false};
        msghdr msg{};
        iovec iov{};
        sockaddr_storage src{};
        alignas(cmsghdr) char cbuf[256]{};
        std::vector<uint8_t> rbuf = std::vector<uint8_t>(rx_buf);
        // A client connection's own socket, connected to its server: the connection it reads for.
        std::weak_ptr<conn> who;
    };
    sock        socks[2];
    // The client role's: its TLS context, and a socket a connection dialled, kept until its last read is answered.
    SSL_CTX*    cctx{nullptr};
    std::vector<std::unique_ptr<sock>> csocks;
    uint16_t    port{0};
    // The certificate's context, watched for a renewed one and asking for a client's when --ca says so, as TCP's;
    // `ctx` is its OpenSSL context, set up for QUIC.
    std::unique_ptr<tls_context> tls;
    SSL_CTX*    ctx{nullptr};
    uint8_t     secret[32]{};
    std::vector<uint8_t> txbuf = std::vector<uint8_t>(gso_burst * max_udp_payload);
    std::unordered_map<std::string, std::shared_ptr<conn>, string_hash, string_equal> by_cid;
    std::vector<std::shared_ptr<conn>> conns;
    // The connections each client address holds, kept where conns is.
    std::unordered_map<std::string, size_t, string_hash, string_equal> per_address;
    // One timeout for every connection's earliest expiry; two timespecs, so one waiting to be submitted is never
    // written over by the next.
    io_request  tm{};
    __kernel_timespec ts[2]{};
    int         ts_at{0};
    bool        tm_armed{false};
    uint64_t    tm_deadline{0};
    std::vector<std::weak_ptr<conn>> dirty;
    // Inside ngtcp2_conn_read_pkt: its callbacks, nghttp3's within them, and whatever a host does from those.  A
    // flush asked for there writes nothing, since ngtcp2 and nghttp3 are not to be written from inside their own read
    // callbacks; the connection stays dirty and is written by the flush that follows the read.
    int         reading{0};
    // Handshakes under way past which a new client is asked to prove its address with a Retry first (RFC 9000
    // 8.1.2), so datagrams with forged sources cannot fill the table: SOCKETLEY_STORAGE_HTTP3_RETRY_AFTER, 0 always.
    size_t      retry_after{64};
    // The congestion controller, SOCKETLEY_STORAGE_HTTP3_CC=bbr|cubic|reno. BBR by default: it paces by the path's
    // measured rate and round trip rather than backing off at every loss, so a link that loses a packet in a hundred
    // at 50 ms -- Wi-Fi, mobile -- carried a download ten to twenty times faster than with CUBIC, and as fast without
    // loss.
    ngtcp2_cc_algo cc{NGTCP2_CC_ALGO_BBR};
    // Shards share the UDP port, and the kernel picks one by the client's address: a client that moves may reach
    // another. The shard is the first byte of every connection ID this side gives, and a packet for another shard's
    // is handed to it through that shard's inbox, a datagram socket of its own, which answers it from the same port.
    uint32_t    shard{0}, shards{1};
    // The socketley_quic_* figures of the connections ended, and those counted as they happen.
    counters    totals;
    int         inbox{-1};
    io_request  in_rd{};
    bool        in_pending{false};
    std::vector<uint8_t> inbuf = std::vector<uint8_t>(rx_buf + 64);
    // Read with the sender's credentials, which the kernel vouches for: only this user's processes -- the shards --
    // are listened to, since an abstract name is anyone's to send to.
    msghdr      in_msg{};
    iovec       in_iov{};
    alignas(cmsghdr) char in_cbuf[CMSG_SPACE(sizeof(ucred))]{};
    // Every step between a datagram and a stream's bytes; the application is reached only through `a`.
    // SOCKETLEY_QUIC_CC and SOCKETLEY_QUIC_RETRY_AFTER, over what the runtime asked for.
    void take_settings();
    bool open(uint16_t port, uint32_t shard, uint32_t shards, const std::string& cert, const std::string& key,
              const std::string& ca);
    void arm_inbox();
    void forward(uint32_t owner, const sockaddr_storage& local, socklen_t local_len,
                             const sockaddr_storage& remote, socklen_t remote_len, const uint8_t* data, size_t len);
    bool open_socket(sock& k, int family, const sockaddr_storage& at, socklen_t at_len);
    void arm_read(sock& k);
    bool owns(io_request* req) const;
    void cqe(io_request* req, int res);
    void datagram(sock& k, size_t res);
    // A datagram for `hc`, read into its QUIC connection.
    void read_into(const std::shared_ptr<conn>& hc, const sockaddr_storage& local, socklen_t local_len,
                   const sockaddr_storage& remote, socklen_t remote_len, const uint8_t* data, size_t len,
                   uint8_t ecn = 0);
    std::shared_ptr<conn> dial(const sockaddr_storage& to, socklen_t to_len, const std::string& name, std::string& why,
                               bool unauthenticated = false);
    void packet(const sockaddr_storage& local, socklen_t local_len, const sockaddr_storage& remote,
                            socklen_t remote_len, const uint8_t* data, size_t len, bool forwarded, uint8_t ecn = 0);
    void retry(const ngtcp2_pkt_hd& hd, const sockaddr_storage& local, socklen_t local_len,
                          const sockaddr_storage& remote, socklen_t remote_len);
    std::shared_ptr<conn> new_conn(const ngtcp2_pkt_hd& hd, const ngtcp2_cid* odcid,
                                                  const sockaddr_storage& local, socklen_t local_len,
                                                  const sockaddr_storage& remote, socklen_t remote_len);
    bool proven(conn& hc);
    void mark_dirty(const std::shared_ptr<conn>& hc);
    void dirty_raw(conn& hc);
    void flush_dirty();
    void send(const sockaddr_storage& local, socklen_t, const sockaddr_storage& remote, socklen_t remote_len,
                          const uint8_t* data, size_t len, size_t gso, const conn* via = nullptr, uint8_t ecn = 0);
    void write(const std::shared_ptr<conn>& hc);
    void arm_timer(uint64_t soonest);
    void expire();
    void close(const std::shared_ptr<conn>& hc);
    void drop(const std::shared_ptr<conn>& hc);
    size_t open_conns() const;
    void stop();
};


namespace
{

// The first ALPN a client offers that this endpoint's application speaks, or a fatal alert.
int alpn_select(SSL* ssl, const unsigned char** out, unsigned char* outlen, const unsigned char* in, unsigned int inlen,
                void* arg)
{
    (void)ssl;
    const app* a = static_cast<const app*>(arg);
    for (unsigned int p = 0; p < inlen;)
    {
        const unsigned int n = in[p];
        if (n == 0 || p + 1 + n > inlen)
            break;
        if (a->speaks(std::string_view(reinterpret_cast<const char*>(in + p + 1), n)))
        {
            *out = in + p + 1;
            *outlen = static_cast<unsigned char>(n);
            return SSL_TLSEXT_ERR_OK;
        }
        p += 1 + n;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

// The inbox of shard `n` of the runtime on `port`: an abstract unix name, gone with the socket.
socklen_t inbox_addr(const std::string& tag, uint16_t port, uint32_t n, sockaddr_un& out)
{
    out = sockaddr_un{};
    out.sun_family = AF_UNIX;
    const std::string name = tag + "/" + std::to_string(port) + "/" + std::to_string(n);
    std::memcpy(out.sun_path + 1, name.data(), name.size());
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + name.size());
}

// An address ngtcp2 names, as the sockaddr_storage this side keeps.
void path_addr(const ngtcp2_addr& a, sockaddr_storage& out, socklen_t& len)
{
    len = static_cast<socklen_t>(std::min<size_t>(a.addrlen, sizeof out));
    std::memcpy(&out, a.addr, len);
}

std::string peer_text(const sockaddr_storage& remote)
{
    char host[INET6_ADDRSTRLEN] = {};
    if (remote.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&remote);
        ::inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof host);
        return "[" + std::string(host) + "]:" + std::to_string(ntohs(a->sin6_port));
    }
    const auto* a = reinterpret_cast<const sockaddr_in*>(&remote);
    ::inet_ntop(AF_INET, &a->sin_addr, host, sizeof host);
    return std::string(host) + ":" + std::to_string(ntohs(a->sin_port));
}

ngtcp2_conn* get_conn(ngtcp2_crypto_conn_ref* ref)
{
    return static_cast<conn*>(ref->user_data)->q;
}

// Half the idle timeout the two sides agreed on, the shorter of this side's and the client's (RFC 9000 10.1), which
// is how often a connection with a request open says it is still there.
uint64_t keep_alive_of(const conn& hc)
{
    uint64_t idle = idle_timeout_ns;
    if (const ngtcp2_transport_params* p = ngtcp2_conn_get_remote_transport_params(hc.q); p && p->max_idle_timeout)
        idle = std::min<uint64_t>(idle, p->max_idle_timeout);
    return std::max<uint64_t>(idle / 2, 100 * NGTCP2_MILLISECONDS);
}

}   // namespace

// The key a client address is counted under: an IPv4 address, or an IPv6 /64, which is what one client holds of
// IPv6 as address_key's other users count it.
std::string address_key(const sockaddr_storage& a)
{
    if (a.ss_family == AF_INET6)
        return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in6&>(a).sin6_addr), 8);
    return std::string(reinterpret_cast<const char*>(&reinterpret_cast<const sockaddr_in&>(a).sin_addr), 4);
}

// ─── The endpoint ───────────────────────────────────────────────────────────


void endpoint::take_settings()
{
    // The storage runtime's names, from before QUIC served more than its HTTP/3, still read when the new are not set.
    const char* cc = settings::text("SOCKETLEY_QUIC_CC");
    if (!cc || !*cc)
        cc = settings::text("SOCKETLEY_STORAGE_HTTP3_CC");
    if (cc && *cc)
    {
        const std::string_view v(cc);
        if (v == "bbr")
            this->cc = NGTCP2_CC_ALGO_BBR;
        else if (v == "reno")
            this->cc = NGTCP2_CC_ALGO_RENO;
        else if (v == "cubic")
            this->cc = NGTCP2_CC_ALGO_CUBIC;
        else
            LOG_WARN((this->o.who + ": SOCKETLEY_QUIC_CC is none of bbr, cubic, reno; bbr is used").c_str());
    }
    if (const auto v = settings::number<size_t>("SOCKETLEY_QUIC_RETRY_AFTER"))
        this->retry_after = *v;
    else if (const auto old = settings::number<size_t>("SOCKETLEY_STORAGE_HTTP3_RETRY_AFTER"))
        this->retry_after = *old;
}

bool endpoint::open(uint16_t port, uint32_t shard, uint32_t shards, const std::string& cert, const std::string& key,
                    const std::string& ca)
{
    if (ngtcp2_crypto_ossl_init() != 0)
        return false;
    tls = std::make_unique<tls_context>();
    if (!tls->init_server(cert, key, ca))
    {
        LOG_WARN((o.who + ": " + o.what + " not offered -- the certificate or key could not be loaded for QUIC").c_str());
        return false;
    }
    ctx = tls->native();
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(ctx, (SSL_OP_ALL & ~SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS) | SSL_OP_SINGLE_ECDH_USE |
                                     SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_ANTI_REPLAY);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select, a);
    // Every packet is sealed on its own, so the cipher is most of a transfer's CPU: AES-128-GCM, a quarter fewer
    // rounds than AES-256 and what browsers ask for first, is chosen when the client offers it.
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1)
        ERR_clear_error();
    if (RAND_bytes(secret, sizeof secret) != 1)
        return false;

    this->port = port;
    this->shards = std::max<uint32_t>(shards, 1);
    // --bind's family alone, or both; IPv6 on a socket of its own (V6ONLY), so an IPv4 client is never a mapped address.
    sockaddr_storage at4{}, at6{};
    auto* a4 = reinterpret_cast<sockaddr_in*>(&at4);
    auto* a6 = reinterpret_cast<sockaddr_in6*>(&at6);
    a4->sin_family = AF_INET;
    a4->sin_port = htons(port);
    a6->sin6_family = AF_INET6;
    a6->sin6_port = htons(port);
    a6->sin6_addr = in6addr_any;
    bool want4 = true, want6 = true;
    if (!o.bind.empty() && o.bind != "0.0.0.0" && o.bind != "::")
    {
        want4 = ::inet_pton(AF_INET, o.bind.c_str(), &a4->sin_addr) == 1;
        want6 = !want4 && ::inet_pton(AF_INET6, o.bind.c_str(), &a6->sin6_addr) == 1;
        if (!want4 && !want6)
        {
            LOG_WARN((o.who + ": " + o.what + " not offered -- " + o.bind + " is no address to bind").c_str());
            return false;
        }
    }
    else if (o.bind == "0.0.0.0")
        want6 = false;
    if (want4 && !open_socket(socks[0], AF_INET, at4, sizeof(sockaddr_in)))
        return false;
    // Where a machine has no IPv6 at all, the endpoint still serves IPv4; one bound to an IPv6 address needs it.
    if (want6 && !open_socket(socks[1], AF_INET6, at6, sizeof(sockaddr_in6)) && !want4)
        return false;

    take_settings();
    this->shard = shard;
    if (shards > 1)
    {
        // Without its inbox a shard still serves; only a client that moved to it from another is lost.
        sockaddr_un un{};
        const socklen_t ul = inbox_addr(o.inbox_tag, port, shard, un);
        inbox = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (inbox >= 0 && ::bind(inbox, reinterpret_cast<sockaddr*>(&un), ul) != 0)
        {
            LOG_WARN((o.who + ": " + o.what + " shard inbox could not be bound; a client that changes address may be lost").c_str());
            ::close(inbox);
            this->inbox = -1;
        }
        else if (inbox >= 0)
        {
            int on = 1;
            socket_tuning::datagram_buffers(this->inbox, 4 << 20, 0);
            setsockopt(this->inbox, SOL_SOCKET, SO_PASSCRED, &on, sizeof on);
        }
    }
    this->tm.owner = owner;
    this->in_rd.owner = owner;
    for (sock& k : socks)
        arm_read(k);
    arm_inbox();
    return true;
}

bool endpoint::open_socket(sock& k, int family, const sockaddr_storage& at, socklen_t at_len)
{
    const int fd = ::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (shards > 1)
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
    // The address a datagram came to, so the answer leaves from it; several datagrams a read, and the buffers a
    // stream of them needs.
    if (family == AF_INET6)
    {
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one);
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);
    }
    else
    {
        setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
        // The ECN bits of each datagram, which ngtcp2 counts for the peer and validates the path's marking by (RFC 9000
        // 13.4).
        setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
    }
    setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof one);
    socket_tuning::datagram_buffers(fd, 4 << 20, 4 << 20);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&at), at_len) < 0)
    {
        LOG_WARN((o.who + ": " + o.what + (family == AF_INET6 ? " over IPv6" : "") + " not offered -- UDP port " +
                  std::to_string(port) + " could not be bound: " + std::strerror(errno)).c_str());
        ::close(fd);
        return false;
    }
    k.fd = fd;
    k.family = family;
    return true;
}

void endpoint::arm_inbox()
{
    if (in_pending || inbox < 0 || stopped)
        return;
    in_rd = io_request{};
    in_rd.owner = owner;
    in_iov.iov_base = inbuf.data();
    in_iov.iov_len = inbuf.size();
    in_msg = msghdr{};
    in_msg.msg_iov = &in_iov;
    in_msg.msg_iovlen = 1;
    in_msg.msg_control = in_cbuf;
    in_msg.msg_controllen = sizeof in_cbuf;
    in_pending = loop->submit_recvmsg(inbox, &in_msg, &in_rd);
}

// A packet for a connection another shard holds, with the addresses it came by, to that shard's inbox.
void endpoint::forward(uint32_t owner, const sockaddr_storage& local, socklen_t local_len,
                             const sockaddr_storage& remote, socklen_t remote_len, const uint8_t* data, size_t len)
{
    if (inbox < 0 || local_len > 255 || remote_len > 255)
        return;
    // The datagram in its five parts, gathered by the kernel rather than copied into one buffer here.
    uint8_t rl = static_cast<uint8_t>(remote_len), ll = static_cast<uint8_t>(local_len);
    iovec parts[5] = {{&rl, 1}, {const_cast<sockaddr_storage*>(&remote), remote_len}, {&ll, 1},
                      {const_cast<sockaddr_storage*>(&local), local_len}, {const_cast<uint8_t*>(data), len}};
    sockaddr_un un{};
    msghdr m{};
    m.msg_name = &un;
    m.msg_namelen = inbox_addr(o.inbox_tag, port, owner, un);
    m.msg_iov = parts;
    m.msg_iovlen = 5;
    // A shard that is not there, or whose inbox is full, loses the packet as the path would; QUIC sends it again.
    if (::sendmsg(inbox, &m, MSG_DONTWAIT) > 0)
        a->forwarded();
}

void endpoint::arm_read(sock& k)
{
    if (k.rd_pending || k.fd < 0 || stopped)
        return;
    k.iov.iov_base = k.rbuf.data();
    k.iov.iov_len = k.rbuf.size();
    k.msg = msghdr{};
    k.msg.msg_name = &k.src;
    k.msg.msg_namelen = sizeof k.src;
    k.msg.msg_iov = &k.iov;
    k.msg.msg_iovlen = 1;
    k.msg.msg_control = k.cbuf;
    k.msg.msg_controllen = sizeof k.cbuf;
    k.rd = io_request{};
    k.rd.owner = owner;
    k.rd_pending = loop->submit_recvmsg(k.fd, &k.msg, &k.rd);
}

bool endpoint::owns(io_request* req) const
{
    if (req == &socks[0].rd || req == &socks[1].rd || req == &tm || req == &in_rd)
        return true;
    for (const auto& k : csocks)
        if (req == &k->rd)
            return true;
    return false;
}

void endpoint::cqe(io_request* req, int res)
{
    if (req == &in_rd)
    {
        in_pending = false;
        if (stopped)
            return;
        // Another shard's packet: the addresses it came by, then the datagram, taken as if it had come here --
        // from a process of this user's only, and whole.
        bool mine = false;
        for (cmsghdr* cm = CMSG_FIRSTHDR(&in_msg); cm; cm = CMSG_NXTHDR(&in_msg, cm))
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_CREDENTIALS)
            {
                ucred cr{};
                std::memcpy(&cr, CMSG_DATA(cm), sizeof cr);
                mine = cr.uid == ::geteuid();
            }
        const size_t n = res > 0 && mine && !(in_msg.msg_flags & MSG_TRUNC) ? static_cast<size_t>(res) : 0;
        const uint8_t* p = inbuf.data();
        if (n > 2 && p[0] <= sizeof(sockaddr_storage) && 1u + p[0] + 1u < n)
        {
            sockaddr_storage remote{}, local{};
            const socklen_t rl = p[0];
            std::memcpy(&remote, p + 1, rl);
            const socklen_t ll = p[1 + rl];
            if (ll <= sizeof(sockaddr_storage) && 2u + rl + ll <= n)
            {
                std::memcpy(&local, p + 2 + rl, ll);
                packet(local, ll, remote, rl, p + 2 + rl + ll, n - 2 - rl - ll, true);
                flush_dirty();
            }
        }
        arm_inbox();
        return;
    }
    if (req == &tm)
    {
        // Taken back: by a re-arm, which armed another, or by the stop, after which none is armed.
        if (res == -ECANCELED)
        {
            if (stopped)
                tm_armed = false;
            return;
        }
        tm_armed = false;
        if (!stopped)
            expire();
        return;
    }
    for (size_t i = 0; i < csocks.size(); ++i)
        if (req == &csocks[i]->rd)
        {
            sock& k = *csocks[i];
            k.rd_pending = false;
            const auto hc = k.who.lock();
            if (res > 0 && hc && !hc->dead && !stopped)
                datagram(k, static_cast<size_t>(res));
            if (hc && !hc->dead && !stopped && k.fd >= 0)
            {
                flush_dirty();
                arm_read(k);
                return;
            }
            // Its connection went: the socket goes with the read the ring owed it.
            if (k.fd >= 0)
                loop->close_fd(k.fd);
            csocks.erase(csocks.begin() + static_cast<long>(i));
            return;
        }
    sock& k = req == &socks[1].rd ? socks[1] : socks[0];
    k.rd_pending = false;
    if (stopped)
        return;
    if (res > 0)
        datagram(k, static_cast<size_t>(res));
    // What else has come is read now, without the ring: a burst of a client's packets is taken in one turn, and
    // what they call for -- acknowledgements, answers -- leaves in one write per connection rather than one each.
    for (int more = 0; res > 0 && more < 256; ++more)
    {
        k.iov.iov_base = k.rbuf.data();
        k.iov.iov_len = k.rbuf.size();
        k.msg.msg_name = &k.src;
        k.msg.msg_namelen = sizeof k.src;
        k.msg.msg_controllen = sizeof k.cbuf;
        k.msg.msg_flags = 0;
        const ssize_t n = ::recvmsg(k.fd, &k.msg, MSG_DONTWAIT);
        if (n <= 0)
            break;
        datagram(k, static_cast<size_t>(n));
    }
    flush_dirty();
    arm_read(k);
}

// A datagram a socket's msg holds, of `res` bytes: the local address from IP_PKTINFO or IPV6_PKTINFO, and the size
// each packet was when GRO joined several.
void endpoint::datagram(sock& k, size_t res)
{
    // A connected client socket's datagrams are its connection's, from its server, to the address it was given.
    if (const auto hc = k.who.lock())
    {
        size_t seg = res;
        for (cmsghdr* cm = CMSG_FIRSTHDR(&k.msg); cm; cm = CMSG_NXTHDR(&k.msg, cm))
            if (cm->cmsg_level == IPPROTO_UDP && cm->cmsg_type == UDP_GRO)
            {
                int g = 0;
                std::memcpy(&g, CMSG_DATA(cm), sizeof g);
                if (g > 0)
                    seg = static_cast<size_t>(g);
            }
        const uint8_t ecn = ecn_of(k.msg);
        for (size_t off = 0; off < res && !hc->dead; off += seg)
            read_into(hc, hc->local, hc->local_len, hc->remote, hc->remote_len, k.rbuf.data() + off,
                      std::min(seg, res - off), ecn);
        return;
    }
    sockaddr_storage local{};
    socklen_t local_len = sizeof(sockaddr_in);
    if (k.family == AF_INET6)
    {
        auto* l6 = reinterpret_cast<sockaddr_in6*>(&local);
        l6->sin6_family = AF_INET6;
        l6->sin6_port = htons(port);
        local_len = sizeof(sockaddr_in6);
    }
    else
    {
        auto* l4 = reinterpret_cast<sockaddr_in*>(&local);
        l4->sin_family = AF_INET;
        l4->sin_port = htons(port);
    }
    size_t seg = res;
    for (cmsghdr* cm = CMSG_FIRSTHDR(&k.msg); cm; cm = CMSG_NXTHDR(&k.msg, cm))
    {
        if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO)
        {
            in_pktinfo pi{};
            std::memcpy(&pi, CMSG_DATA(cm), sizeof pi);
            reinterpret_cast<sockaddr_in*>(&local)->sin_addr = pi.ipi_addr;
        }
        else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO)
        {
            in6_pktinfo pi{};
            std::memcpy(&pi, CMSG_DATA(cm), sizeof pi);
            reinterpret_cast<sockaddr_in6*>(&local)->sin6_addr = pi.ipi6_addr;
        }
        else if (cm->cmsg_level == IPPROTO_UDP && cm->cmsg_type == UDP_GRO)
        {
            int g = 0;
            std::memcpy(&g, CMSG_DATA(cm), sizeof g);
            if (g > 0)
                seg = static_cast<size_t>(g);
        }
    }
    const uint8_t ecn = ecn_of(k.msg);
    for (size_t off = 0; off < res; off += seg)
        packet(local, local_len, k.src, k.msg.msg_namelen, k.rbuf.data() + off, std::min(seg, res - off), false, ecn);
}

// ─── A datagram in ──────────────────────────────────────────────────────────

void endpoint::packet(const sockaddr_storage& local, socklen_t local_len, const sockaddr_storage& remote,
                            socklen_t remote_len, const uint8_t* data, size_t len, bool forwarded, uint8_t ecn)
{
    ngtcp2_version_cid vc{};
    const int rv = ngtcp2_pkt_decode_version_cid(&vc, data, len, scid_len);
    if (rv == NGTCP2_ERR_VERSION_NEGOTIATION)
    {
        // A version this side does not speak: the ones it does, so the client can choose again.
        uint8_t out[256];
        uint8_t unused = 0;
        random(&unused, 1);
        const ngtcp2_ssize n = ngtcp2_pkt_write_version_negotiation(out, sizeof out, unused, vc.scid, vc.scidlen,
                                                                     vc.dcid, vc.dcidlen, versions_spoken,
                                                                     std::size(versions_spoken));
        if (n > 0)
            send(local, local_len, remote, remote_len, out, static_cast<size_t>(n), 0);
        return;
    }
    if (rv != 0)
        return;
    std::shared_ptr<conn> hc;
    if (auto it = by_cid.find(cid_key(vc.dcid, vc.dcidlen)); it != by_cid.end())
        hc = it->second;
    if (!hc && !forwarded && shards > 1 && vc.dcidlen == scid_len)
    {
        // A connection ID of another shard's, on anything but a client's first packet: that shard's connection.
        const bool initial = (data[0] & 0x80) && ((data[0] & 0x30) >> 4) == 0;
        const uint32_t owner = vc.dcid[0];
        if (!initial && owner < shards && owner != shard)
        {
            forward(owner, local, local_len, remote, remote_len, data, len);
            return;
        }
    }
    if (!hc)
    {
        ngtcp2_pkt_hd hd{};
        if (ngtcp2_accept(&hd, data, len) != 0 || conns.size() >= o.max_conns)
            return;
        if (const auto it = per_address.find(address_key(remote)); it != per_address.end() && it->second >= per_address_cap(o.max_conns))
            return;
        // A client that has not proven its address is sent a Retry while many handshakes are under way; one that
        // comes back with the token is let in as the client the first Initial named.
        ngtcp2_cid odcid{};
        bool retried = false;
        if (hd.type == NGTCP2_PKT_INITIAL && hd.tokenlen > 0 && hd.token[0] == NGTCP2_CRYPTO_TOKEN_MAGIC_RETRY2)
        {
            if (ngtcp2_crypto_verify_retry_token2(&odcid, hd.token, hd.tokenlen, secret, sizeof secret,
                                                  hd.version, reinterpret_cast<const sockaddr*>(&remote), remote_len,
                                                  &hd.dcid, retry_token_timeout_ns, now_ns()) != 0)
            {
                // A token this side did not give, or one too old: the client is told so and starts again.
                uint8_t out[256];
                const ngtcp2_ssize n = ngtcp2_crypto_write_connection_close(out, sizeof out, hd.version, &hd.scid,
                                                                            &hd.dcid, NGTCP2_INVALID_TOKEN, nullptr, 0);
                if (n > 0)
                    send(local, local_len, remote, remote_len, out, static_cast<size_t>(n), 0);
                return;
            }
            retried = true;
        }
        else if (hd.type == NGTCP2_PKT_INITIAL)
        {
            // Counted only as far as the bound, so a flood of handshakes, the case the bound is for, stops the scan early.
            size_t shaking = 0;
            for (const auto& other : conns)
                if ((shaking += !other->dead && !ngtcp2_conn_get_handshake_completed(other->q)) >= retry_after)
                    break;
            if (shaking >= retry_after)
            {
                retry(hd, local, local_len, remote, remote_len);
                return;
            }
        }
        hc = new_conn(hd, retried ? &odcid : nullptr, local, local_len, remote, remote_len);
        if (!hc)
            return;
    }
    read_into(hc, local, local_len, remote, remote_len, data, len, ecn);
}

void endpoint::read_into(const std::shared_ptr<conn>& hc, const sockaddr_storage& local, socklen_t local_len,
                         const sockaddr_storage& remote, socklen_t remote_len, const uint8_t* data, size_t len,
                         uint8_t ecn)
{
    if (hc->dead)
        return;
    ngtcp2_path path{};
    path.local.addr = reinterpret_cast<sockaddr*>(const_cast<sockaddr_storage*>(&local));
    path.local.addrlen = local_len;
    path.remote.addr = reinterpret_cast<sockaddr*>(const_cast<sockaddr_storage*>(&remote));
    path.remote.addrlen = remote_len;
    ngtcp2_pkt_info pi{};
    pi.ecn = ecn;
    ++reading;
    const int r = ngtcp2_conn_read_pkt(hc->q, &path, &pi, data, len, now_ns());
    --reading;
    if (r != 0)
    {
        if (r == NGTCP2_ERR_DRAINING || r == NGTCP2_ERR_DROP_CONN)
        {
            drop(hc);
            return;
        }
        if (r == NGTCP2_ERR_CRYPTO)
            ngtcp2_ccerr_set_tls_alert(&hc->err, ngtcp2_conn_get_tls_alert(hc->q), nullptr, 0);
        else if (hc->err.error_code == 0)
            ngtcp2_ccerr_set_liberr(&hc->err, r, nullptr, 0);
        close(hc);
        return;
    }
    if (hc->closing)
    {
        close(hc);
        return;
    }
    // The client moved -- a NAT that rebound it, or another network: once ngtcp2 takes the new path, what is sent goes
    // there, and the requests that follow are judged by the address they now come from.
    const ngtcp2_path* now = ngtcp2_conn_get_path(hc->q);
    if (now->remote.addrlen != hc->remote_len || std::memcmp(now->remote.addr, &hc->remote, hc->remote_len) != 0 ||
        now->local.addrlen != hc->local_len || std::memcmp(now->local.addr, &hc->local, hc->local_len) != 0)
    {
        path_addr(now->remote, hc->remote, hc->remote_len);
        path_addr(now->local, hc->local, hc->local_len);
        hc->peer = peer_text(hc->remote);
    }
    mark_dirty(hc);
}

void endpoint::retry(const ngtcp2_pkt_hd& hd, const sockaddr_storage& local, socklen_t local_len,
                          const sockaddr_storage& remote, socklen_t remote_len)
{
    ngtcp2_cid scid{};
    scid.datalen = scid_len;
    random(scid.data, scid.datalen);
    uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2];
    const ngtcp2_ssize tl = ngtcp2_crypto_generate_retry_token2(token, secret, sizeof secret, hd.version,
                                                                reinterpret_cast<const sockaddr*>(&remote), remote_len,
                                                                &scid, &hd.dcid, now_ns());
    if (tl < 0)
        return;
    uint8_t out[1200];
    const ngtcp2_ssize n = ngtcp2_crypto_write_retry(out, sizeof out, hd.version, &hd.scid, &scid, &hd.dcid, token,
                                                     static_cast<size_t>(tl));
    if (n > 0)
    {
        send(local, local_len, remote, remote_len, out, static_cast<size_t>(n), 0);
        ++totals.retries;
        a->retry_sent();
    }
}

// What ngtcp2 calls back into, the same for both roles but for how a handshake begins and ends.
static ngtcp2_callbacks callbacks(bool client)
{
    ngtcp2_callbacks c{};
    if (client)
    {
        c.client_initial = ngtcp2_crypto_client_initial_cb;
        c.recv_retry = ngtcp2_crypto_recv_retry_cb;
    }
    else
        c.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    c.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    c.encrypt = ngtcp2_crypto_encrypt_cb;
    c.decrypt = ngtcp2_crypto_decrypt_cb;
    c.hp_mask = ngtcp2_crypto_hp_mask_cb;
    c.update_key = ngtcp2_crypto_update_key_cb;
    c.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    c.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    c.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    c.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    c.rand = rand_cb;
    c.recv_stream_data = [](ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t, const uint8_t* data, size_t len,
                            void* ud, void*) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        const int64_t n = hc->ep->a->data(*hc, sid, data, len, flags & NGTCP2_STREAM_DATA_FLAG_FIN);
        if (n < 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        ngtcp2_conn_extend_max_stream_offset(hc->q, sid, static_cast<uint64_t>(n));
        ngtcp2_conn_extend_max_offset(hc->q, static_cast<uint64_t>(n));
        return 0;
    };
    c.acked_stream_data_offset = [](ngtcp2_conn*, int64_t sid, uint64_t, uint64_t len, void* ud, void*) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        return hc->ep->a->acked(*hc, sid, len);
    };
    c.stream_close2 = [](ngtcp2_conn*, uint32_t flags, int64_t sid, uint64_t rx, uint64_t tx, void* ud, void*) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        return hc->ep->a->closed(*hc, sid, flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET, rx,
                                 flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET, tx);
    };
    c.stream_reset = [](ngtcp2_conn*, int64_t sid, uint64_t, uint64_t, void* ud, void*) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        return hc->ep->a->stopped(*hc, sid);
    };
    c.stream_stop_sending = [](ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        return hc->ep->a->stopped(*hc, sid);
    };
    c.extend_max_remote_streams_bidi = [](ngtcp2_conn*, uint64_t max, void* ud) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        hc->ep->a->more_streams(*hc, max);
        return 0;
    };
    // A client may open more streams of its own; a server's application hears only of the client's (above), since
    // HTTP/3 takes what it is told as the client's limit and nghttp3 aborts on one lower than it had.
    if (client)
        c.extend_max_local_streams_bidi = [](ngtcp2_conn*, uint64_t max, void* ud) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            hc->ep->a->more_streams(*hc, max);
            return 0;
        };
    c.extend_max_stream_data = [](ngtcp2_conn*, int64_t sid, uint64_t, void* ud, void*) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        return hc->ep->a->unblocked(*hc, sid);
    };
    c.get_new_connection_id2 = [](ngtcp2_conn*, ngtcp2_cid* cid, ngtcp2_stateless_reset_token* token, size_t cidlen,
                                  void* ud) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        random(cid->data, cidlen);
        cid->datalen = cidlen;
        endpoint& ep = *hc->ep;
        if (cidlen > 0)
            cid->data[0] = static_cast<uint8_t>(ep.shard);
        if (ngtcp2_crypto_generate_stateless_reset_token(token->data, ep.secret, sizeof ep.secret, cid) != 0)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        const std::string k = cid_key(cid->data, cid->datalen);
        hc->cids.push_back(k);
        ep.by_cid[k] = hc->shared_from_this();
        return 0;
    };
    c.remove_connection_id = [](ngtcp2_conn*, const ngtcp2_cid* cid, void* ud) -> int
    {
        auto* hc = static_cast<conn*>(ud);
        const std::string k = cid_key(cid->data, cid->datalen);
        hc->ep->by_cid.erase(k);
        std::erase(hc->cids, k);
        return 0;
    };
    // A server's application is ready with its 1-RTT keys; a client's once the handshake is done, since only then are
    // the server's transport parameters, and so the streams it may open, known.
    if (!client)
        c.recv_tx_key = [](ngtcp2_conn*, ngtcp2_encryption_level level, void* ud) -> int
        {
            if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT)
                return 0;
            auto* hc = static_cast<conn*>(ud);
            return hc->ep->a->ready(*hc) ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
        };
    else
        c.handshake_completed = [](ngtcp2_conn*, void* ud) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            ++hc->ep->totals.handshakes;
            return hc->ep->a->ready(*hc) ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
        };
    // The client's Finished came, so it read this side's handshake: its address is its own.
    if (!client)
        c.handshake_completed = [](ngtcp2_conn*, void* ud) -> int
        {
            auto* hc = static_cast<conn*>(ud);
            ++hc->ep->totals.handshakes;
            return hc->ep->proven(*hc) ? 0 : NGTCP2_ERR_CALLBACK_FAILURE;
        };
    return c;
}

std::shared_ptr<conn> endpoint::new_conn(const ngtcp2_pkt_hd& hd, const ngtcp2_cid* odcid,
                                                  const sockaddr_storage& local, socklen_t local_len,
                                                  const sockaddr_storage& remote, socklen_t remote_len)
{
    auto hc = std::make_shared<conn>();
    hc->ep = this;
    hc->local = local;
    hc->local_len = local_len;
    hc->remote = remote;
    hc->remote_len = remote_len;
    hc->ref.get_conn = get_conn;
    hc->ref.user_data = hc.get();
    hc->peer = peer_text(remote);

    ngtcp2_cid scid{};
    scid.datalen = scid_len;
    random(scid.data, scid.datalen);
    scid.data[0] = static_cast<uint8_t>(shard);

    static const ngtcp2_callbacks cb = callbacks(false);

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns();
    settings.max_window = conn_window_max;
    settings.max_stream_window = stream_window_max;
    settings.cc_algo = cc;
    settings.handshake_timeout = handshake_timeout_ns;
    // QUIC v2 (RFC 9369) for a client that offers it, without a round trip more (RFC 9368), v1 for one that does not.
    settings.preferred_versions = versions_spoken;
    settings.preferred_versionslen = std::size(versions_spoken);
    if (odcid)
    {
        // The address is proven: the amplification limit no longer holds this connection back.
        settings.token = hd.token;
        settings.tokenlen = hd.tokenlen;
        settings.token_type = NGTCP2_TOKEN_TYPE_RETRY;
    }
    uint32_t pn = 0;
    random(reinterpret_cast<uint8_t*>(&pn), sizeof pn);
    settings.initial_pkt_num = pn & 0x7fffffff;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = stream_window;
    params.initial_max_stream_data_bidi_remote = stream_window;
    params.initial_max_stream_data_uni = stream_window;
    params.initial_max_data = conn_window;
    params.initial_max_streams_bidi = o.max_streams;
    params.initial_max_streams_uni = o.max_uni_streams;
    params.max_idle_timeout = idle_timeout_ns;
    params.active_connection_id_limit = 7;
    params.stateless_reset_token_present = 1;
    params.original_dcid = odcid ? *odcid : hd.dcid;
    params.original_dcid_present = 1;
    if (odcid)
    {
        params.retry_scid = hd.dcid;
        params.retry_scid_present = 1;
    }
    if (ngtcp2_crypto_generate_stateless_reset_token(params.stateless_reset_token, secret, sizeof secret,
                                                     &scid) != 0)
        return nullptr;

    ngtcp2_path path{};
    path.local.addr = reinterpret_cast<sockaddr*>(&hc->local);
    path.local.addrlen = hc->local_len;
    path.remote.addr = reinterpret_cast<sockaddr*>(&hc->remote);
    path.remote.addrlen = hc->remote_len;
    if (ngtcp2_conn_server_new(&hc->q, &hd.scid, &scid, &path, hd.version, &cb, &settings, &params, nullptr, hc.get()) != 0)
        return nullptr;

    hc->ssl = SSL_new(ctx);
    if (!hc->ssl || ngtcp2_crypto_ossl_ctx_new(&hc->octx, nullptr) != 0)
        return nullptr;
    ngtcp2_crypto_ossl_ctx_set_ssl(hc->octx, hc->ssl);
    if (ngtcp2_crypto_ossl_configure_server_session(hc->ssl) != 0)
        return nullptr;
    SSL_set_app_data(hc->ssl, &hc->ref);
    SSL_set_accept_state(hc->ssl);
    ngtcp2_conn_set_tls_native_handle(hc->q, hc->octx);

    for (const ngtcp2_cid* id : std::initializer_list<const ngtcp2_cid*>{&hd.dcid, &scid})
    {
        const std::string k = cid_key(id->data, id->datalen);
        hc->cids.push_back(k);
        by_cid[k] = hc;
    }
    conns.push_back(hc);
    ++totals.connections;
    hc->addr = address_key(remote);
    // A Retry's token proves the address now; any other connection is counted when its handshake finishes.
    if (odcid)
    {
        ++per_address[hc->addr];
        hc->counted = true;
    }
    a->opened();
    return hc;
}

// A connection whose address is now proven is counted under it, unless the address already holds its share: the
// connections counted there are all proven, so they are that client's own, and this one is refused.
bool endpoint::proven(conn& hc)
{
    if (hc.counted)
        return true;
    size_t& n = per_address[hc.addr];
    if (n >= per_address_cap(o.max_conns))
    {
        ngtcp2_ccerr_set_transport_error(&hc.err, NGTCP2_CONNECTION_REFUSED, nullptr, 0);
        return false;
    }
    ++n;
    hc.counted = true;
    return true;
}

// ─── Packets out, timers, ends ──────────────────────────────────────────────

void endpoint::mark_dirty(const std::shared_ptr<conn>& hc)
{
    if (hc->dirty)
        return;
    hc->dirty = true;
    dirty.push_back(hc);
}

void endpoint::dirty_raw(conn& hc)
{
    if (!hc.dirty && !hc.dead)
        mark_dirty(hc.shared_from_this());
}

void endpoint::flush_dirty()
{
    // Not from inside ngtcp2's read: the read's own flush writes what was asked.
    if (reading)
        return;
    std::vector<std::weak_ptr<conn>> due;
    due.swap(dirty);
    // Only a connection written to can have moved its expiry earlier, so only those are looked at: one whose expiry
    // moved later leaves the timer early, and h3_expire, finding nothing due, sets it again.
    uint64_t soonest = UINT64_MAX;
    for (auto& w : due)
        if (auto hc = w.lock())
        {
            hc->dirty = false;
            if (!hc->dead)
                write(hc);
            if (!hc->dead)
                soonest = std::min<uint64_t>(soonest, ngtcp2_conn_get_expiry2(hc->q));
        }
    arm_timer(soonest);
}

void endpoint::send(const sockaddr_storage& local, socklen_t, const sockaddr_storage& remote, socklen_t remote_len,
                          const uint8_t* data, size_t len, size_t gso, const conn* via, uint8_t ecn)
{
    // A client connection's socket is connected: no address, no source of its own to name.
    if (via && via->fd >= 0)
    {
        iovec ci{const_cast<uint8_t*>(data), len};
        msghdr cm{};
        cm.msg_iov = &ci;
        cm.msg_iovlen = 1;
        alignas(cmsghdr) char gbuf[CMSG_SPACE(sizeof(uint16_t)) + CMSG_SPACE(sizeof(int))]{};
        cm.msg_control = gbuf;
        cm.msg_controllen = sizeof gbuf;
        size_t used = 0;
        cmsghdr* g = CMSG_FIRSTHDR(&cm);
        if (gso && len > gso)
        {
            g->cmsg_level = IPPROTO_UDP;
            g->cmsg_type = UDP_SEGMENT;
            g->cmsg_len = CMSG_LEN(sizeof(uint16_t));
            const uint16_t gs = static_cast<uint16_t>(gso);
            std::memcpy(CMSG_DATA(g), &gs, sizeof gs);
            used += CMSG_SPACE(sizeof(uint16_t));
            g = CMSG_NXTHDR(&cm, g);
        }
        if (ecn)
            used += put_ecn(g, via->remote.ss_family == AF_INET6, ecn);
        cm.msg_controllen = used;
        if (!used)
            cm.msg_control = nullptr;
        if (const ssize_t n = ::sendmsg(via->fd, &cm, MSG_DONTWAIT); n > 0)
            a->sent(static_cast<size_t>(n));
        return;
    }
    iovec iov{const_cast<uint8_t*>(data), len};
    msghdr msg{};
    msg.msg_name = const_cast<sockaddr_storage*>(&remote);
    msg.msg_namelen = remote_len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    const bool v6 = remote.ss_family == AF_INET6;
    const int fd = socks[v6 ? 1 : 0].fd;
    if (fd < 0)
        return;
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(in6_pktinfo)) + CMSG_SPACE(sizeof(uint16_t)) + CMSG_SPACE(sizeof(int))]{};
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    size_t used = 0;
    if (v6)
    {
        cm->cmsg_level = IPPROTO_IPV6;
        cm->cmsg_type = IPV6_PKTINFO;
        cm->cmsg_len = CMSG_LEN(sizeof(in6_pktinfo));
        in6_pktinfo pi{};
        pi.ipi6_addr = reinterpret_cast<const sockaddr_in6*>(&local)->sin6_addr;
        std::memcpy(CMSG_DATA(cm), &pi, sizeof pi);
        used = CMSG_SPACE(sizeof(in6_pktinfo));
    }
    else
    {
        cm->cmsg_level = IPPROTO_IP;
        cm->cmsg_type = IP_PKTINFO;
        cm->cmsg_len = CMSG_LEN(sizeof(in_pktinfo));
        in_pktinfo pi{};
        pi.ipi_spec_dst = reinterpret_cast<const sockaddr_in*>(&local)->sin_addr;
        std::memcpy(CMSG_DATA(cm), &pi, sizeof pi);
        used = CMSG_SPACE(sizeof(in_pktinfo));
    }
    if (gso && len > gso)
    {
        cm = CMSG_NXTHDR(&msg, cm);
        cm->cmsg_level = IPPROTO_UDP;
        cm->cmsg_type = UDP_SEGMENT;
        cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
        const uint16_t g = static_cast<uint16_t>(gso);
        std::memcpy(CMSG_DATA(cm), &g, sizeof g);
        used += CMSG_SPACE(sizeof(uint16_t));
    }
    if (ecn)
    {
        msg.msg_controllen = used + CMSG_SPACE(sizeof(int));
        used += put_ecn(CMSG_NXTHDR(&msg, cm), v6, ecn);
    }
    msg.msg_controllen = used;
    // A datagram that does not fit the socket's buffer is lost, as one is on the way; QUIC sends it again.
    const ssize_t n = ::sendmsg(fd, &msg, MSG_DONTWAIT);
    if (n < 0) {}
    else
    {
        a->sent(static_cast<size_t>(n));
    }
}

void endpoint::write(const std::shared_ptr<conn>& hc)
{
    static const ngtcp2_write_pkt write_pkt = [](ngtcp2_conn* q, ngtcp2_path* path, ngtcp2_pkt_info* pi, uint8_t* dest,
                                                 size_t destlen, ngtcp2_tstamp ts, void* ud) -> ngtcp2_ssize
    {
        auto* hc = static_cast<conn*>(ud);
        app& ap = *hc->ep->a;
        for (;;)
        {
            int64_t sid = -1;
            bool fin = false;
            vec v[16];
            int64_t cnt = 0;
            if (ngtcp2_conn_get_max_data_left2(q))
            {
                cnt = ap.next(*hc, sid, fin, v, 16);
                if (cnt < 0)
                    return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            ngtcp2_ssize ndatalen = 0;
            uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_MORE | NGTCP2_WRITE_STREAM_FLAG_PADDING;
            if (fin)
                flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
            const ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(q, path, pi, dest, destlen, &ndatalen, flags, sid,
                                                                  reinterpret_cast<const ngtcp2_vec*>(v),
                                                                  static_cast<size_t>(cnt), ts);
            if (nwrite < 0)
            {
                switch (nwrite)
                {
                    case NGTCP2_ERR_STREAM_DATA_BLOCKED:
                        ap.blocked(*hc, sid);
                        continue;
                    case NGTCP2_ERR_STREAM_SHUT_WR:
                        ap.shut_write(*hc, sid);
                        continue;
                    case NGTCP2_ERR_WRITE_MORE:
                        if (ap.wrote(*hc, sid, static_cast<uint64_t>(ndatalen)) != 0)
                            return NGTCP2_ERR_CALLBACK_FAILURE;
                        continue;
                    default:
                        ngtcp2_ccerr_set_liberr(&hc->err, static_cast<int>(nwrite), nullptr, 0);
                        return NGTCP2_ERR_CALLBACK_FAILURE;
                }
            }
            if (ndatalen >= 0 && sid >= 0 && ap.wrote(*hc, sid, static_cast<uint64_t>(ndatalen)) != 0)
                return NGTCP2_ERR_CALLBACK_FAILURE;
            return nwrite;
        }
    };
    // A connection with a request open is the host's to time, not QUIC's: a body paused for longer than the idle
    // timeout -- this side's 30 s, or less if the client asked for less -- is one the host's own bounds may still
    // allow (the entrance's --idle-timeout and --backend-timeout, storage's 60 s body stall), and QUIC ended it
    // without a word at that timeout while HTTP/1.1 waited.  So while a stream is open this side sends a PING at
    // half the idle timeout the two agreed on, which the client acknowledges; a client that has gone answers none,
    // and the connection still ends one idle timeout after the last packet it sent.  With none open, nothing is
    // sent and an idle connection goes as before.
    ngtcp2_conn_set_keep_alive_timeout(hc->q, a->open_streams(*hc) ? keep_alive_of(*hc) : UINT64_MAX);
    // Bursts while ngtcp2 has packets to give and its pacing lets them go; it says when the next may.
    for (int round = 0; round < 64 && !hc->dead; ++round)
    {
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_pkt_info pi{};
        size_t gso = 0;
        const uint64_t ts = now_ns();
        const ngtcp2_ssize n = ngtcp2_conn_write_aggregate_pkt2(hc->q, &ps.path, &pi, txbuf.data(), txbuf.size(),
                                                                &gso, write_pkt, gso_burst, ts);
        if (n < 0)
        {
            close(hc);
            return;
        }
        ngtcp2_conn_update_pkt_tx_time(hc->q, ts);
        if (n == 0)
            break;
        // Each burst on the path ngtcp2 wrote it for: the current one, or a path being validated.
        sockaddr_storage to{}, from{};
        socklen_t to_len = 0, from_len = 0;
        path_addr(ps.path.remote, to, to_len);
        path_addr(ps.path.local, from, from_len);
        send(from, from_len, to, to_len, txbuf.data(), static_cast<size_t>(n), gso, hc.get(), pi.ecn);
    }
    if (!hc->dead)
        a->written(*hc);
}

void endpoint::arm_timer(uint64_t soonest)
{
    // An endpoint with no ring (fuzz_quic_endpoint's) times nothing.
    if (soonest == UINT64_MAX || !loop)
        return;
    if (tm_armed && tm_deadline <= soonest)
        return;
    if (tm_armed && !loop->submit_timeout_remove(&tm)) {}
    const uint64_t now = now_ns();
    const uint64_t wait = soonest > now ? soonest - now : 0;
    __kernel_timespec& slot = ts[ts_at ^= 1];
    slot.tv_sec = static_cast<long long>(wait / 1000000000ull);
    slot.tv_nsec = static_cast<long long>(wait % 1000000000ull);
    tm = io_request{};
    tm.owner = owner;
    tm_armed = loop->submit_timeout(&slot, &tm);
    tm_deadline = soonest;
}

void endpoint::expire()
{
    const uint64_t now = now_ns();
    std::vector<std::shared_ptr<conn>> due;
    for (auto& hc : conns)
        if (!hc->dead && ngtcp2_conn_get_expiry2(hc->q) <= now)
            due.push_back(hc);
    for (auto& hc : due)
    {
        const int r = ngtcp2_conn_handle_expiry(hc->q, now);
        if (r != 0)
        {
            // Idle past its timeout, or its handshake never finished: it is gone without a word.
            drop(hc);
            continue;
        }
        mark_dirty(hc);
    }
    flush_dirty();
    // The timer that fired is spent: it is set again by every connection's expiry, those not due included.
    uint64_t soonest = UINT64_MAX;
    for (auto& hc : conns)
        if (!hc->dead)
            soonest = std::min<uint64_t>(soonest, ngtcp2_conn_get_expiry2(hc->q));
    arm_timer(soonest);
}

void endpoint::close(const std::shared_ptr<conn>& hc)
{
    if (hc->dead)
        return;
    if (!ngtcp2_conn_in_closing_period2(hc->q) && !ngtcp2_conn_in_draining_period2(hc->q))
    {
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_pkt_info pi{};
        uint8_t buf[1500];
        const ngtcp2_ssize n = ngtcp2_conn_write_connection_close(hc->q, &ps.path, &pi, buf, sizeof buf, &hc->err,
                                                                  now_ns());
        if (n > 0)
        {
            sockaddr_storage to{}, from{};
            socklen_t to_len = 0, from_len = 0;
            path_addr(ps.path.remote, to, to_len);
            path_addr(ps.path.local, from, from_len);
            send(from, from_len, to, to_len, buf, static_cast<size_t>(n), 0, hc.get(), pi.ecn);
        }
    }
    drop(hc);
}

void endpoint::drop(const std::shared_ptr<conn>& hc)
{
    if (hc->dead)
        return;
    hc->dead = true;
    // What the connection carried, kept in the endpoint's figures past it.
    if (hc->q)
    {
        ngtcp2_conn_info ci;
        ngtcp2_conn_get_conn_info(hc->q, &ci);
        totals.packets_lost += ci.pkt_lost;
        totals.bytes_received += ci.bytes_recv;
        totals.bytes_sent += ci.bytes_sent;
        if (ngtcp2_conn_get_handshake_completed(hc->q))
            totals.rtt.observe_ns(ci.smoothed_rtt);
    }
    // The application lets go of the connection's streams first; what it does may ask for the connection again.
    a->gone(*hc);
    // A dialled connection's socket: its read taken back, and the socket closed when the ring answers it.
    if (hc->fd >= 0)
        for (auto& k : csocks)
            if (k->fd == hc->fd && k->rd_pending && !loop->submit_cancel_request(&k->rd)) {}
    for (const std::string& k : hc->cids)
        if (auto it = by_cid.find(k); it != by_cid.end() && it->second == hc)
            by_cid.erase(it);
    // Once, however many times the connection is dropped, and only if it was counted.
    if (hc->counted && std::find(conns.begin(), conns.end(), hc) != conns.end())
    {
        hc->counted = false;
        if (const auto it = per_address.find(hc->addr); it != per_address.end() && --it->second == 0)
            per_address.erase(it);
    }
    std::erase(conns, hc);
}

size_t endpoint::open_conns() const
{
    return conns.size();
}

void endpoint::stop()
{
    // Before anything else, so no completion still on its way reads a packet or arms another read.
    stopped = true;
    // Every client is told the connection ends, as HTTP/2's GOAWAY tells it.
    auto all = conns;
    for (auto& hc : all)
    {
        ngtcp2_ccerr_set_application_error(&hc->err, a->no_error_of(*hc), nullptr, 0);
        close(hc);
    }
    if (tm_armed && !loop->submit_timeout_remove(&tm)) {}
    for (sock& k : socks)
        if (k.fd >= 0)
        {
            loop->close_fd(k.fd);
            k.fd = -1;
        }
    if (inbox >= 0)
    {
        loop->close_fd(inbox);
        inbox = -1;
    }
}




// ─── The endpoint a runtime holds ───────────────────────────────────────────

namespace
{
// Endpoints let go of with a completion still owed, one list per loop, as every endpoint is its loop's alone; what
// is still on it when its thread ends is freed then, as no completion is read after.
struct retired_list
{
    std::vector<endpoint*> v;
    ~retired_list()
    {
        for (endpoint* e : v)
            delete e;
    }
};
thread_local retired_list retired;
bool busy(const endpoint& e)
{
    return e.socks[0].rd_pending || e.socks[1].rd_pending || e.in_pending || e.tm_armed ||
           std::any_of(e.csocks.begin(), e.csocks.end(), [](const auto& k) { return k->rd_pending; });
}
}

void endpoint_free::operator()(endpoint* e) const
{
    if (!e)
        return;
    if (!e->stopped)
        e->stop();
    // A read or a timer the ring still holds names this object, which is freed once it has answered.
    if (busy(*e))
    {
        retired.v.push_back(e);
        return;
    }
    delete e;
}

bool owns_retired(const io_request* req)
{
    return std::any_of(retired.v.begin(), retired.v.end(), [req](const endpoint* e) { return owns(*e, req); });
}

void completion_retired(io_request* req, int res)
{
    const auto it = std::find_if(retired.v.begin(), retired.v.end(), [req](const endpoint* e) { return owns(*e, req); });
    if (it == retired.v.end())
        return;
    endpoint* e = *it;
    e->cqe(req, res);
    if (!busy(*e))
    {
        retired.v.erase(it);
        delete e;
    }
}

endpoint_ptr open(const options& o, app& a, event_loop& loop, std::string& err)
{
    auto e = endpoint_ptr(new endpoint);
    e->a = &a;
    e->loop = &loop;
    e->owner = o.owner;
    e->o = o;
    e->o.max_streams = std::max<uint64_t>(o.max_streams, 1);
    e->o.max_conns = std::max<size_t>(o.max_conns, 1);
    e->retry_after = o.retry_after;
    if (o.cc == "reno")
        e->cc = NGTCP2_CC_ALGO_RENO;
    else if (o.cc == "cubic")
        e->cc = NGTCP2_CC_ALGO_CUBIC;
    if (!e->open(o.port, o.shard, o.shards, o.cert, o.key, o.ca))
    {
        err = "the UDP socket or the certificate for QUIC could not be opened";
        return {};
    }
    return e;
}

// ─── The client role ────────────────────────────────────────────────────────

std::shared_ptr<conn> endpoint::dial(const sockaddr_storage& to, socklen_t to_len, const std::string& name,
                                     std::string& why, bool unauthenticated)
{
    if (!cctx || stopped)
    {
        why = "no client endpoint";
        return nullptr;
    }
    // A socket of its own, connected, so what comes back is this server's and the kernel names the source.
    const int fd = ::socket(to.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        why = std::string("no socket: ") + std::strerror(errno);
        return nullptr;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof one);
    if (to.ss_family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);
    else
        setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
    socket_tuning::datagram_buffers(fd, 1 << 20, 1 << 20);
    auto hc = std::make_shared<conn>();
    hc->ep = this;
    hc->fd = fd;
    hc->remote = to;
    hc->remote_len = to_len;
    hc->local_len = sizeof hc->local;
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&to), to_len) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&hc->local), &hc->local_len) != 0)
    {
        why = std::string("no route: ") + std::strerror(errno);
        ::close(fd);
        hc->fd = -1;
        return nullptr;
    }
    hc->ref.get_conn = get_conn;
    hc->ref.user_data = hc.get();
    hc->peer = peer_text(to);
    static const ngtcp2_callbacks cb = callbacks(true);
    ngtcp2_cid dcid{}, scid{};
    dcid.datalen = scid_len;
    random(dcid.data, dcid.datalen);
    scid.datalen = scid_len;
    random(scid.data, scid.datalen);
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now_ns();
    settings.max_window = conn_window_max;
    settings.max_stream_window = stream_window_max;
    settings.cc_algo = cc;
    settings.handshake_timeout = handshake_timeout_ns;
    // Begun in v1, which every server speaks, with v2 offered first, so a server that takes the client's order moves the
    // connection to it, as ngtcp2's and aioquic's do (RFC 9368).
    settings.preferred_versions = versions_spoken;
    settings.preferred_versionslen = std::size(versions_spoken);
    settings.available_versions = versions_spoken;
    settings.available_versionslen = std::size(versions_spoken);
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = stream_window;
    params.initial_max_stream_data_bidi_remote = stream_window;
    params.initial_max_stream_data_uni = stream_window;
    params.initial_max_data = conn_window;
    params.initial_max_streams_bidi = o.max_streams;
    params.initial_max_streams_uni = o.max_uni_streams;
    params.max_idle_timeout = idle_timeout_ns;
    params.active_connection_id_limit = 7;
    ngtcp2_path path{};
    path.local.addr = reinterpret_cast<sockaddr*>(&hc->local);
    path.local.addrlen = hc->local_len;
    path.remote.addr = reinterpret_cast<sockaddr*>(&hc->remote);
    path.remote.addrlen = hc->remote_len;
    if (ngtcp2_conn_client_new(&hc->q, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &cb, &settings, &params, nullptr,
                               hc.get()) != 0)
    {
        why = "the QUIC connection could not be made";
        ::close(fd);
        hc->fd = -1;
        return nullptr;
    }
    hc->ssl = SSL_new(cctx);
    if (!hc->ssl || ngtcp2_crypto_ossl_ctx_new(&hc->octx, nullptr) != 0)
    {
        why = "no TLS session";
        ::close(fd);
        hc->fd = -1;
        return nullptr;
    }
    ngtcp2_crypto_ossl_ctx_set_ssl(hc->octx, hc->ssl);
    if (ngtcp2_crypto_ossl_configure_client_session(hc->ssl) != 0)
    {
        why = "no TLS session";
        ::close(fd);
        hc->fd = -1;
        return nullptr;
    }
    SSL_set_app_data(hc->ssl, &hc->ref);
    SSL_set_connect_state(hc->ssl);
    // The server's certificate is checked against the name the target gives, which is also what SNI says -- unless
    // the dial asked for none (RFC 9539's opportunistic privacy to an authoritative server, whose name the address
    // does not carry): then no certificate is checked and no name sent.
    if (unauthenticated)
        SSL_set_verify(hc->ssl, SSL_VERIFY_NONE, nullptr);
    else
    {
        SSL_set_tlsext_host_name(hc->ssl, name.c_str());
        SSL_set1_host(hc->ssl, name.c_str());
    }
    const std::string_view proto = a->alpn();
    std::string wire(1, static_cast<char>(proto.size()));
    wire += proto;
    SSL_set_alpn_protos(hc->ssl, reinterpret_cast<const unsigned char*>(wire.data()), static_cast<unsigned>(wire.size()));
    ngtcp2_conn_set_tls_native_handle(hc->q, hc->octx);
    auto k = std::make_unique<sock>();
    k->fd = fd;
    k->family = to.ss_family;
    k->who = hc;
    sock& kr = *k;
    csocks.push_back(std::move(k));
    conns.push_back(hc);
    ++totals.connections;
    arm_read(kr);
    a->opened();
    // Its Initial goes at the end of the turn, as any connection's packets do.
    mark_dirty(hc);
    return hc;
}

endpoint_ptr open_client(const options& o, app& a, event_loop& loop, std::string& err)
{
    auto e = endpoint_ptr(new endpoint);
    e->a = &a;
    e->loop = &loop;
    e->owner = o.owner;
    e->o = o;
    e->tm.owner = o.owner;
    if (o.cc == "reno")
        e->cc = NGTCP2_CC_ALGO_RENO;
    else if (o.cc == "cubic")
        e->cc = NGTCP2_CC_ALGO_CUBIC;
    e->take_settings();
    if (ngtcp2_crypto_ossl_init() != 0 || !(e->cctx = SSL_CTX_new(TLS_client_method())))
    {
        err = "no TLS context for QUIC";
        return {};
    }
    SSL_CTX_set_min_proto_version(e->cctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(e->cctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(e->cctx, SSL_VERIFY_PEER, nullptr);
    if (o.ca.empty() ? SSL_CTX_set_default_verify_paths(e->cctx) != 1
                     : SSL_CTX_load_verify_locations(e->cctx, o.ca.c_str(), nullptr) != 1)
    {
        err = "the CA " + (o.ca.empty() ? std::string("of the system") : o.ca) + " could not be loaded";
        return {};
    }
    return e;
}

std::shared_ptr<conn> dial(endpoint& e, const sockaddr_storage& to, socklen_t to_len, const std::string& name,
                           std::string& why)
{
    return e.dial(to, to_len, name, why);
}

std::shared_ptr<conn> dial_unauthenticated(endpoint& e, const sockaddr_storage& to, socklen_t to_len,
                                           std::string& why)
{
    return e.dial(to, to_len, {}, why, true);
}

bool owns(const endpoint& e, const io_request* req)
{
    return e.owns(const_cast<io_request*>(req));
}

void completion(endpoint& e, io_request* req, int res) { e.cqe(req, res); }
void flush(endpoint& e)
{
    // A connection closed inside another one's read, which its own read did not come round to close.
    std::vector<std::shared_ptr<conn>> due;
    for (const auto& hc : e.conns)
        if (hc && hc->closing && !hc->dead)
            due.push_back(hc);
    for (const auto& hc : due)
        e.close(hc);
    e.flush_dirty();
}
size_t open_conns(const endpoint& e) { return e.open_conns(); }

counters counted(const endpoint& e)
{
    counters c = e.totals;
    for (const auto& hc : e.conns)
        if (hc && hc->q && !hc->dead)
        {
            ngtcp2_conn_info ci;
            ngtcp2_conn_get_conn_info(hc->q, &ci);
            c.packets_lost += ci.pkt_lost;
            c.bytes_received += ci.bytes_recv;
            c.bytes_sent += ci.bytes_sent;
        }
    return c;
}
uint16_t port_of(const endpoint& e) { return e.port; }
void stop(endpoint& e) { e.stop(); }

void touch(conn& c)
{
    if (c.ep)
        c.ep->dirty_raw(c);
}

int fail(conn& c, uint64_t code)
{
    if (c.err.error_code == 0)
        ngtcp2_ccerr_set_application_error(&c.err, code, nullptr, 0);
    return NGTCP2_ERR_CALLBACK_FAILURE;
}

app& app_of(const conn& c) { return *c.ep->a; }

void close(conn& c, uint64_t code)
{
    if (c.dead || !c.ep)
        return;
    ngtcp2_ccerr_set_application_error(&c.err, code, nullptr, 0);
    if (c.ep->reading > 0)
    {
        c.closing = true;
        return;
    }
    c.ep->close(c.shared_from_this());
}
size_t max_head_of(const conn& c) { return c.ep->o.max_head; }

}   // namespace socketley::quic

#else

namespace socketley::quic
{

// What a runtime holds of QUIC whether or not it is built in: an endpoint never opened.
void endpoint_free::operator()(endpoint*) const {}
bool owns_retired(const io_request*) { return false; }
void completion_retired(io_request*, int) {}

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
