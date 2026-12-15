// Fuzz target: the QUIC endpoint's reading of datagrams from strangers (socketley/shared/net/quic_endpoint.cpp).
//
// The input is datagrams, each [source][length u16][bytes], handed to the endpoint as if they had come to its port
// from one of 256 addresses: version negotiation, a Retry under a flood of handshakes, a Retry token that is no
// token, a connection ID of no connection, an Initial that begins a handshake under a real TLS context, and whatever
// follows on that connection. Nothing is sent anywhere (the endpoint has no socket) and no timer is armed (it has no
// ring). Properties: no crash, no read past a datagram; the endpoint holds no more connections than it is allowed,
// none past one client address's share; every connection ID it keeps names a connection it holds.
#include "fuzz_common.h"
// Without QUIC's libraries (scripts/build-thirdparty.sh http3) there is no endpoint to read datagrams: the target
// builds, and takes every input as read.
#if SOCKETLEY_HTTP3
#include "shared/net/quic_endpoint.cpp"

#include <openssl/evp.h>
#include <openssl/x509.h>

namespace q = socketley::quic;

// What quic_endpoint.cpp reaches of tls_context, which open() alone uses and this target does not call.
tls_context::tls_context() {}
tls_context::~tls_context() {}
bool tls_context::init_server(std::string_view, std::string_view, std::string_view) { return false; }
// And what a refused hello reports, which a target with no names to refuse never reaches.
bool tls_context::turned_away(SSL*) { return false; }
std::string_view tls_context::ja4(SSL*) { return {}; }
// And of the ring, which an endpoint without one (loop null) never calls.
void event_loop::close_fd(int) {}
bool event_loop::submit_recvmsg(int, struct msghdr*, io_request*, bool) { return false; }
bool event_loop::submit_timeout(struct __kernel_timespec*, io_request*) { return false; }
bool event_loop::submit_timeout_remove(io_request*) { return false; }
bool event_loop::submit_cancel_request(const io_request*) { return false; }

namespace
{

struct null_app final : q::app
{
    std::string_view alpn() const override { return "doq"; }
    bool ready(q::conn&) override { return true; }
    int64_t data(q::conn&, int64_t, const uint8_t*, size_t n, bool) override { return static_cast<int64_t>(n); }
    int acked(q::conn&, int64_t, uint64_t) override { return 0; }
    int closed(q::conn&, int64_t, bool, uint64_t, bool, uint64_t) override { return 0; }
    int stopped(q::conn&, int64_t) override { return 0; }
    int unblocked(q::conn&, int64_t) override { return 0; }
    int64_t next(q::conn&, int64_t& sid, bool&, q::vec*, size_t) override
    {
        sid = -1;
        return 0;
    }
    void blocked(q::conn&, int64_t) override {}
    void shut_write(q::conn&, int64_t) override {}
    int wrote(q::conn&, int64_t, uint64_t) override { return 0; }
    bool open_streams(const q::conn&) const override { return false; }
    void gone(q::conn&) override {}
    uint64_t no_error() const override { return 0; }
};

// A TLS 1.3 context with a key and a certificate of its own, made once.
SSL_CTX* server_ctx(null_app& a)
{
    static SSL_CTX* ctx = [&] {
        if (ngtcp2_crypto_ossl_init() != 0)
            abort();
        SSL_CTX* c = SSL_CTX_new(TLS_server_method());
        EVP_PKEY* k = EVP_EC_gen("P-256");
        X509* x = X509_new();
        X509_set_version(x, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
        X509_gmtime_adj(X509_getm_notBefore(x), 0);
        X509_gmtime_adj(X509_getm_notAfter(x), 86400);
        X509_set_pubkey(x, k);
        X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("fuzz"), -1, -1, 0);
        X509_set_issuer_name(x, X509_get_subject_name(x));
        X509_sign(x, k, EVP_sha256());
        if (!c || SSL_CTX_use_certificate(c, x) != 1 || SSL_CTX_use_PrivateKey(c, k) != 1)
            abort();
        SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION);
        SSL_CTX_set_alpn_select_cb(c, q::alpn_select, &a);
        return c;
    }();
    return ctx;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size > 1 << 16)
        return 0;
    static null_app app;
    auto* e = new q::endpoint;
    e->a = &app;
    e->o.max_conns = 8;
    e->o.max_streams = 4;
    e->o.max_uni_streams = 0;
    // A small bound, so a flood of Initials meets the Retry the fuzzer is to reach.
    e->retry_after = 2;
    e->port = 853;
    e->ctx = server_ctx(app);
    for (size_t i = 0; i < sizeof e->secret; ++i)
        e->secret[i] = static_cast<uint8_t>(i * 7);
    sockaddr_storage local{};
    auto* l4 = reinterpret_cast<sockaddr_in*>(&local);
    l4->sin_family = AF_INET;
    l4->sin_port = htons(853);
    l4->sin_addr.s_addr = htonl(0x7f000001);
    for (size_t at = 0; at + 3 <= size;)
    {
        const uint8_t who = data[at];
        const size_t len = std::min<size_t>((size_t(data[at + 1]) << 8) | data[at + 2], size - at - 3);
        at += 3;
        sockaddr_storage remote{};
        auto* r4 = reinterpret_cast<sockaddr_in*>(&remote);
        r4->sin_family = AF_INET;
        r4->sin_port = htons(static_cast<uint16_t>(40000 + who));
        r4->sin_addr.s_addr = htonl(0x0a000000u | (who & 0x0f));
        // A copy of exactly the datagram's bytes, so a read past it is a read past an allocation.
        std::vector<uint8_t> d(data + at, data + at + len);
        e->packet(local, sizeof(sockaddr_in), remote, sizeof(sockaddr_in), d.data(), d.size(), false);
        e->flush_dirty();
        at += len;
        FUZZ_CHECK(e->conns.size() <= e->o.max_conns, "no more connections than allowed");
        for (const auto& [addr, n] : e->per_address)
            FUZZ_CHECK(n <= q::per_address_cap(e->o.max_conns), "no address past its share");
        for (const auto& [cid, hc] : e->by_cid)
            FUZZ_CHECK(hc && std::find(e->conns.begin(), e->conns.end(), hc) != e->conns.end(),
                       "a connection ID names a connection held");
    }
    e->stop();
    delete e;
    return 0;
}
#else
extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }
#endif   // SOCKETLEY_HTTP3
