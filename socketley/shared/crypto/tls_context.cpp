#include "tls_context.h"

#include <sys/socket.h>

#include <unistd.h>

// Conditionally compile TLS support only if OpenSSL is available
#if __has_include(<openssl/ssl.h>)
#define SOCKETLEY_HAS_TLS 1
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <arpa/inet.h>
#else
#define SOCKETLEY_HAS_TLS 0
#endif

// The kernel's TLS layer, which OpenSSL hands a key to when it is built with it and the socket is one a runtime lends.
#if SOCKETLEY_HAS_TLS && !defined(OPENSSL_NO_KTLS) && defined(__linux__)
#define SOCKETLEY_KTLS 1
#include <deque>
#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#else
#define SOCKETLEY_KTLS 0
#endif

#include <algorithm>
#include <cerrno>
#include <climits>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <atomic>
#include <mutex>
#include <new>
#include <vector>

#include "cert_keeper.h"
#include "ja4.h"
#include "mac.h"
#include "ticket_keys.h"
#include "../persist/file_stamp.h"
#include "../net/name_gate.h"
#include "../util/spare_buffers.h"
#include "../util/logging.h"
#include "../loop/coarse_clock.h"
#include "../util/number_parse.h"
#include "../util/settings.h"

#if SOCKETLEY_HAS_TLS
namespace
{

// Every connection's write side: the records SSL writes, kept in one string that take_out hands over whole, where a
// memory BIO copied them in, zeroed its growth and copied them out again in pieces.
// A server's first bytes go in records one segment long, so a client decrypts what the first round trip brings rather
// than waiting a second one for the end of a 16 KiB record; full records follow once the window has grown.
constexpr int    ramp_record = 1369;
constexpr int    full_record = 16384;
constexpr size_t ramp_bytes  = 64 * 1024;
// A connection quiet this long has had its congestion window shrunk again by the kernel, and ramps again.
constexpr auto   ramp_idle   = std::chrono::seconds(1);

struct out_bio
{
    std::string buf;
    size_t      off = 0;
    // Plaintext still to go in small records on a server connection, 0 once its records are full again; and when its
    // last write was.
    size_t      ramp_left = 0;
    bool        ramps = false;
    std::chrono::steady_clock::time_point last_write{};
    // What of the bytes waiting here no ssl_write asked for, at most: records the peer made this side write.
    size_t      unasked = 0;
    bool        asking = false;
    // Called wherever bytes leave: no more of them can be unasked than are left.
    void left_now() { unasked = std::min(unasked, buf.size() - off); }
#if SOCKETLEY_KTLS
    // A socket lent for kernel TLS, and the stream counted in bytes ever written and ever taken, so marks outlive take_out.
    int      fd = -1;
    uint64_t written = 0;
    uint64_t taken = 0;
    bool     ulp = false;
    bool     kernel = false;
    // The socket has no TLS layer to give, or the kernel refused a key: nothing goes to it again.
    bool     refused = false;
    bool     broken = false;
    // A key OpenSSL handed over, put on the socket once every byte before `at` has gone: those it encrypted itself.
    struct key_at
    {
        uint64_t    at;
        std::string info;
    };
    std::deque<key_at> keys;
    // A record of a type of its own -- a ticket, an alert, a key update -- which only a sendmsg with its type carries.
    struct typed_at
    {
        uint64_t      at;
        uint64_t      len;
        unsigned char type;
    };
    std::deque<typed_at> typed;
    int next_type = -1;

    // The first mark at or after what was taken, which take_out stops at.
    uint64_t next_mark() const
    {
        uint64_t m = UINT64_MAX;
        if (!keys.empty())
            m = keys.front().at;
        if (!typed.empty())
            m = std::min(m, typed.front().at);
        return m;
    }
    ~out_bio()
    {
        for (auto& k : keys)
            OPENSSL_cleanse(k.info.data(), k.info.size());
    }
#endif
};

int out_write(BIO* b, const char* data, size_t len, size_t* written)
{
    BIO_clear_retry_flags(b);
    auto* o = static_cast<out_bio*>(BIO_get_data(b));
#if SOCKETLEY_KTLS
    if (o->next_type >= 0)
    {
        o->typed.push_back({o->written, len, static_cast<unsigned char>(o->next_type)});
        o->next_type = -1;
    }
    o->written += len;
#endif
    if (!o->asking)
        o->unasked += len;
    o->buf.append(data, len);
    *written = len;
    return 1;
}

int out_read(BIO* b, char* data, size_t len, size_t* read)
{
    BIO_clear_retry_flags(b);
    auto* o = static_cast<out_bio*>(BIO_get_data(b));
    const size_t n = std::min(len, o->buf.size() - o->off);
    *read = n;
    if (n == 0)
    {
        // Empty is "ask again", as a memory BIO with an EOF return of -1 says it.
        BIO_set_retry_read(b);
        return 0;
    }
    std::memcpy(data, o->buf.data() + o->off, n);
    o->off += n;
#if SOCKETLEY_KTLS
    o->taken += n;
#endif
    if (o->off == o->buf.size())
    {
        o->buf.clear();
        o->off = 0;
    }
    o->left_now();
    return 1;
}

#if SOCKETLEY_KTLS
// OpenSSL's own numbers for these, which its public header names in a comment only.
constexpr int ctrl_set_ktls = 72;
constexpr int ctrl_set_ktls_type = 74;
constexpr int ctrl_clear_ktls_type = 75;

// Takes the key OpenSSL configured for the kernel, to put on the socket at the point the stream has reached.
bool out_take_key(out_bio* o, const void* info)
{
    size_t len = 0;
    switch (static_cast<const tls_crypto_info*>(info)->cipher_type)
    {
        case TLS_CIPHER_AES_GCM_128:       len = sizeof(tls12_crypto_info_aes_gcm_128); break;
        case TLS_CIPHER_AES_GCM_256:       len = sizeof(tls12_crypto_info_aes_gcm_256); break;
        case TLS_CIPHER_AES_CCM_128:       len = sizeof(tls12_crypto_info_aes_ccm_128); break;
        case TLS_CIPHER_CHACHA20_POLY1305: len = sizeof(tls12_crypto_info_chacha20_poly1305); break;
        default: return false;
    }
    // The first key needs the socket's TLS layer: a kernel without it refuses here, while OpenSSL can still go on alone.
    if (!o->ulp)
    {
        if (::setsockopt(o->fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls")) != 0)
        {
            o->refused = true;
            return false;
        }
        o->ulp = true;
    }
    o->keys.push_back({o->written, std::string(static_cast<const char*>(info), len)});
    return true;
}
#endif

long out_ctrl(BIO* b, int cmd, long num, void* ptr)
{
    auto* o = static_cast<out_bio*>(BIO_get_data(b));
    switch (cmd)
    {
        case BIO_CTRL_PENDING: return static_cast<long>(o->buf.size() - o->off);
        case BIO_CTRL_FLUSH:   return 1;
#if SOCKETLEY_KTLS
        // The send direction only, on a lent socket; once a key went to the kernel every later one must, since OpenSSL
        // refused here goes on encrypting itself, and the kernel would encrypt that again.
        case ctrl_set_ktls:
            return o->fd >= 0 && num == 1 && out_take_key(o, ptr) ? 1 : 0;
        case BIO_CTRL_GET_KTLS_SEND:  return o->kernel || !o->keys.empty() ? 1 : 0;
        case ctrl_set_ktls_type:      o->next_type = static_cast<int>(num); return 1;
        case ctrl_clear_ktls_type:    o->next_type = -1; return 1;
#else
        (void)num;
        (void)ptr;
#endif
        default:               return 0;
    }
}

int out_create(BIO* b)
{
    auto* o = new (std::nothrow) out_bio;
    BIO_set_data(b, o);
    BIO_set_init(b, o != nullptr);
    return o != nullptr;
}

int out_destroy(BIO* b)
{
    delete static_cast<out_bio*>(BIO_get_data(b));
    BIO_set_data(b, nullptr);
    return 1;
}

int out_type()
{
    static const int type = BIO_get_new_index() | BIO_TYPE_SOURCE_SINK;
    return type;
}

const BIO_METHOD* out_method()
{
    static BIO_METHOD* const m = []
    {
        BIO_METHOD* x = BIO_meth_new(out_type(), "socketley records");
        if (x && (!BIO_meth_set_write_ex(x, out_write) || !BIO_meth_set_read_ex(x, out_read) ||
                  !BIO_meth_set_ctrl(x, out_ctrl) || !BIO_meth_set_create(x, out_create) ||
                  !BIO_meth_set_destroy(x, out_destroy)))
        {
            BIO_meth_free(x);
            x = nullptr;
        }
        return x;
    }();
    return m;
}

out_bio* out_of(const SSL* ssl)
{
    BIO* wbio = ssl ? SSL_get_wbio(ssl) : nullptr;
    return wbio && BIO_method_type(wbio) == out_type() ? static_cast<out_bio*>(BIO_get_data(wbio)) : nullptr;
}

// The read side of an SSL whose ciphertext is lent for the length of a feed rather than copied in: the record layer
// reads it where it lies, and only what it leaves is kept, behind which the next lend is read.
struct in_bio
{
    std::string held;
    size_t held_off = 0;
    const char* lent = nullptr;
    size_t lent_len = 0;
    size_t lent_off = 0;

    size_t pending() const { return held.size() - held_off + lent_len - lent_off; }
#if SOCKETLEY_KTLS
    // A connection whose receive key may go to the kernel: the client's traffic secret, and the records read under it,
    // counted from the first read after the handshake, which is the record sequence the kernel must go on from.
    const SSL*    ssl = nullptr;
    bool          counting = false;
    bool          marked = false;
    uint64_t      records = 0;
    unsigned char head[5]{};
    size_t        head_got = 0;
    size_t        body_left = 0;
    unsigned char secret[EVP_MAX_MD_SIZE]{};
    size_t        secret_len = 0;

    bool at_boundary() const { return head_got == 0; }
    void count(const unsigned char* p, size_t n)
    {
        while (n > 0)
        {
            if (head_got < sizeof head)
            {
                head[head_got++] = *p++;
                --n;
                if (head_got == sizeof head)
                    body_left = static_cast<size_t>(head[3]) << 8 | head[4];
            }
            else
            {
                const size_t k = std::min(n, body_left);
                body_left -= k;
                p += k;
                n -= k;
            }
            if (head_got == sizeof head && body_left == 0)
            {
                // TLS 1.3's compatibility ChangeCipherSpec is the one record outside the sequence.
                if (marked && head[0] != 20)
                    ++records;
                head_got = 0;
            }
        }
    }
    ~in_bio() { OPENSSL_cleanse(secret, sizeof secret); }
#endif
};

int in_read(BIO* b, char* data, size_t len, size_t* read)
{
    BIO_clear_retry_flags(b);
    auto* in = static_cast<in_bio*>(BIO_get_data(b));
#if SOCKETLEY_KTLS
    // OpenSSL reads a record only once it is done with the one before, so the first read after the handshake is the
    // first record under the client's application key.
    if (in->counting && !in->marked && in->at_boundary() && SSL_is_init_finished(in->ssl))
        in->marked = true;
#endif
    size_t n = std::min(len, in->held.size() - in->held_off);
    if (n > 0)
    {
        std::memcpy(data, in->held.data() + in->held_off, n);
        in->held_off += n;
        if (in->held_off == in->held.size())
        {
            in->held.clear();
            in->held_off = 0;
        }
    }
    const size_t k = std::min(len - n, in->lent_len - in->lent_off);
    if (k > 0)
    {
        std::memcpy(data + n, in->lent + in->lent_off, k);
        in->lent_off += k;
        n += k;
    }
    *read = n;
    if (n == 0)
    {
        // Empty is "ask again", as a memory BIO with an EOF return of -1 says it.
        BIO_set_retry_read(b);
        return 0;
    }
#if SOCKETLEY_KTLS
    if (in->counting)
        in->count(reinterpret_cast<const unsigned char*>(data), n);
#endif
    return 1;
}

// bio_write_in's copy, refused while bytes are lent, since it would be read ahead of the lent ones before it.
int in_write(BIO* b, const char* data, size_t len, size_t* written)
{
    BIO_clear_retry_flags(b);
    auto* in = static_cast<in_bio*>(BIO_get_data(b));
    if (in->lent)
        return 0;
    in->held.append(data, len);
    *written = len;
    return 1;
}

long in_ctrl(BIO* b, int cmd, long, void*)
{
    switch (cmd)
    {
        case BIO_CTRL_PENDING: return static_cast<long>(static_cast<in_bio*>(BIO_get_data(b))->pending());
        case BIO_CTRL_FLUSH:   return 1;
        default:               return 0;
    }
}

int in_create(BIO* b)
{
    auto* in = new (std::nothrow) in_bio;
    BIO_set_data(b, in);
    BIO_set_init(b, in != nullptr);
    return in != nullptr;
}

int in_destroy(BIO* b)
{
    delete static_cast<in_bio*>(BIO_get_data(b));
    BIO_set_data(b, nullptr);
    return 1;
}

int in_type()
{
    static const int type = BIO_get_new_index() | BIO_TYPE_SOURCE_SINK;
    return type;
}

const BIO_METHOD* in_method()
{
    static BIO_METHOD* const m = []
    {
        BIO_METHOD* x = BIO_meth_new(in_type(), "socketley lent records");
        if (x && (!BIO_meth_set_write_ex(x, in_write) || !BIO_meth_set_read_ex(x, in_read) ||
                  !BIO_meth_set_ctrl(x, in_ctrl) || !BIO_meth_set_create(x, in_create) ||
                  !BIO_meth_set_destroy(x, in_destroy)))
        {
            BIO_meth_free(x);
            x = nullptr;
        }
        return x;
    }();
    return m;
}

in_bio* in_of(const SSL* ssl)
{
    BIO* rbio = ssl ? SSL_get_rbio(ssl) : nullptr;
    return rbio && BIO_method_type(rbio) == in_type() ? static_cast<in_bio*>(BIO_get_data(rbio)) : nullptr;
}

#if SOCKETLEY_KTLS
// The key log line of a server's receive secret, the client's first application traffic secret, kept on its read side.
void keep_receive_secret(const SSL* ssl, const char* line)
{
    constexpr std::string_view label = "CLIENT_TRAFFIC_SECRET_0 ";
    in_bio* in = in_of(ssl);
    const std::string_view l(line);
    if (!in || !SSL_is_server(ssl) || !l.starts_with(label))
        return;
    const size_t sp = l.find(' ', label.size());
    if (sp == std::string_view::npos)
        return;
    const std::string_view hex = l.substr(sp + 1);
    if (hex.size() % 2 != 0 || hex.size() / 2 > sizeof in->secret)
        return;
    const auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    for (size_t i = 0; i < hex.size() / 2; ++i)
        in->secret[i] = static_cast<unsigned char>(nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]));
    in->secret_len = hex.size() / 2;
}

// HKDF-Expand-Label of RFC 8446 7.1 with an empty context.
bool expand_label(const EVP_MD* md, std::string_view secret, std::string_view label, uint8_t* out, size_t n)
{
    std::string info;
    info.push_back(static_cast<char>(n >> 8));
    info.push_back(static_cast<char>(n & 0xff));
    info.push_back(static_cast<char>(6 + label.size()));
    info.append("tls13 ").append(label);
    info.push_back('\0');
    return socketley::crypto::hkdf_expand(md, secret, info, out, n);
}
#endif

}   // namespace
#endif

// The TLS configuration gate, next to the OpenSSL wrapper because whoever
// wires up the next role will be reading this file.

std::string tls_not_implemented_error(std::string_view option)
{
    std::string msg(option);
    msg += ": TLS transport is not implemented for this runtime -- a server "
           "runtime's own listener, a cache runtime's own listener, a client "
           "runtime's outbound socket and a proxy runtime (both legs) perform "
           "a handshake, and nothing else does, so this would run in cleartext "
           "on an endpoint reported as encrypted\n";
    return msg;
}

std::string tls_config_refusal(runtime_type type,
                               bool tls,
                               bool udp,
                               std::string_view cert_path,
                               std::string_view key_path,
                               std::string_view ca_path,
                               std::string_view mesh_client_ca,
                               std::string_view mesh_client_cert,
                               std::string_view mesh_client_key,
                               std::string_view cache_replicate_target)
{
    const bool anything_asked = tls || !cert_path.empty() || !key_path.empty() ||
                                !ca_path.empty() || !mesh_client_ca.empty() ||
                                !mesh_client_cert.empty() || !mesh_client_key.empty();
    if (!anything_asked)
        return {};   // no TLS asked for, nothing to refuse

    // A datagram socket has no handshake to put TLS on, asked once here rather
    // than in each setup(), which a placeholder never runs -- so the same
    // configuration was refused in the daemon and accepted out of process.
    if (tls && udp)
        return "--tls on a UDP socket would need DTLS, which is not implemented\n"
               "  drop --udp to dial over TLS, or drop --tls to send datagrams\n";

    if (!tls_role_has_handshake(type))
    {
        // Order matters only for the message: name the flag the operator most
        // likely typed.
        if (tls)                        return tls_not_implemented_error("--tls");
        if (!cert_path.empty())         return tls_not_implemented_error("--cert");
        if (!key_path.empty())          return tls_not_implemented_error("--key");
        if (!ca_path.empty())           return tls_not_implemented_error("--ca");
        if (!mesh_client_ca.empty())    return tls_not_implemented_error("--client-ca");
        if (!mesh_client_cert.empty())  return tls_not_implemented_error("--client-cert");
        return tls_not_implemented_error("--client-key");
    }

#if !SOCKETLEY_HAS_TLS
    return "--tls: this binary was built without the OpenSSL development "
           "headers, so it has no record layer to speak TLS with\n";
#else
    // A client runtime is handled before the listener rules because it has no
    // listener, and --tls alone is complete: create_ssl_client pins the host
    // from -t and verifies against the system store.
    if (type == runtime_client)
    {
        // The mesh options configure a proxy, and the certificate a client
        // presents is --cert/--key below.
        if (!mesh_client_ca.empty())
            return "--client-ca: verifies the certificates clients present, and a "
                   "client runtime has no listener for one to arrive on -- it "
                   "would be stored and reported and authenticate nobody\n";
        if (!mesh_client_cert.empty() || !mesh_client_key.empty())
        {
            std::string msg(!mesh_client_cert.empty() ? "--client-cert" : "--client-key");
            msg += ": configures a proxy's backend leg, and a client runtime has "
                   "only its own -- use --cert and --key, which are the "
                   "certificate this client presents when the peer asks for one\n";
            return msg;
        }

        // A certificate or a trust store with no --tls is an operator who
        // believes the dial is encrypted and has not turned it on: it would be
        // stored, reported, and used to verify a handshake that never happens.
        if (!tls)
        {
            std::string msg(!cert_path.empty() ? "--cert"
                          : !key_path.empty()  ? "--key"
                                               : "--ca");
            msg += ": needs --tls as well -- on its own it configures a "
                   "certificate for a connection that would still be dialled in "
                   "cleartext\n";
            return msg;
        }

        // The certificate this client presents is a pair, and half of one
        // loads nothing, so the dial would present nothing after the flags
        // said it was configured.
        if (cert_path.empty() != key_path.empty())
            return cert_path.empty()
                ? std::string("--key: needs --cert <file> as well -- a key with no "
                              "certificate presents nothing\n")
                : std::string("--cert: needs --key <file> as well -- a certificate "
                              "with no key presents nothing\n");

        return {};
    }

    // The mesh client-certificate options describe a backend leg, which
    // neither a server nor a cache has, so this catches a state file or an
    // imported document that carries them.
    if ((type == runtime_server || type == runtime_cache || type == runtime_storage) &&
        (!mesh_client_ca.empty() || !mesh_client_cert.empty() || !mesh_client_key.empty()))
    {
        std::string msg(!mesh_client_ca.empty()   ? "--client-ca"
                      : !mesh_client_cert.empty() ? "--client-cert"
                                                  : "--client-key");
        msg += ": configures a proxy's backend leg, and a ";
        msg += type == runtime_server ? "server" : type == runtime_cache ? "cache" : "storage";
        msg += " runtime has none -- it would be stored and reported and dial "
               "nothing\n";
        return msg;
    }

    // Half a listener configuration is refused rather than half-honoured in
    // both directions, with --ca the exception on a proxy, where it is the
    // backend leg's trust store.
    const bool ca_is_listener_option = (type != runtime_proxy);
    if (!tls && (!cert_path.empty() || !key_path.empty() ||
                 (ca_is_listener_option && !ca_path.empty())))
    {
        std::string msg(!cert_path.empty() ? "--cert"
                      : !key_path.empty()  ? "--key"
                                           : "--ca");
        msg += ": needs --tls as well -- on its own it configures a "
               "certificate for a listener that would still accept cleartext\n";
        return msg;
    }
    if (tls && cert_path.empty())
        return "--tls: a TLS listener needs --cert <file> and --key <file>\n";
    if (tls && key_path.empty())
        return "--tls: a TLS listener needs --key <file> to go with --cert\n";

    // A cache that encrypts its port and replicates out of it puts the
    // identical data on the wire in the clear, so the configuration is refused
    // here and the leader half at handle_replicate_request().
    if (type == runtime_cache && tls && !cache_replicate_target.empty())
        return "--replicate: a cache's replication link is not encrypted -- it "
               "dials its leader in cleartext and would stream this cache's "
               "whole dataset off a port --tls says is encrypted.  Refusing "
               "rather than encrypting one half: drop --replicate, drop "
               "--tls and be honestly cleartext, or name the leader by its "
               "address in a mesh a node of this machine runs, which encrypts "
               "the link itself\n";

    if (type != runtime_proxy)
        return {};

    // --client-ca verifies certificates presented by clients, which only a
    // listener that speaks TLS can ask for.
    if (!mesh_client_ca.empty() && !tls)
        return "--client-ca: verifies the certificates clients present, which "
               "needs --tls --cert --key on this proxy's own listener -- on a "
               "cleartext port it would authenticate nobody\n";

    // A client certificate is a pair, and half of one leaves the backend leg
    // presenting nothing after the flags said it was configured.
    if (mesh_client_cert.empty() != mesh_client_key.empty())
        return mesh_client_cert.empty()
            ? std::string("--client-key: needs --client-cert <file> as well -- a "
                          "key with no certificate presents nothing\n")
            : std::string("--client-cert: needs --client-key <file> as well -- a "
                          "certificate with no key presents nothing\n");

    return {};
#endif
}

tls_context::tls_context() = default;

tls_context::~tls_context()
{
    cert_keeper::unwatch(this);
#if SOCKETLEY_HAS_TLS
    if (m_saved_session)
        SSL_SESSION_free(m_saved_session);
    if (m_ctx)
        SSL_CTX_free(m_ctx);
#endif
}

#if SOCKETLEY_HAS_TLS
static const char* ssl_error_name(int err)
{
    switch (err)
    {
        case SSL_ERROR_NONE:             return "SSL_ERROR_NONE";
        case SSL_ERROR_ZERO_RETURN:      return "SSL_ERROR_ZERO_RETURN";
        case SSL_ERROR_WANT_READ:        return "SSL_ERROR_WANT_READ";
        case SSL_ERROR_WANT_WRITE:       return "SSL_ERROR_WANT_WRITE";
        case SSL_ERROR_WANT_X509_LOOKUP: return "SSL_ERROR_WANT_X509_LOOKUP";
        case SSL_ERROR_SYSCALL:          return "SSL_ERROR_SYSCALL";
        case SSL_ERROR_SSL:              return "SSL_ERROR_SSL";
        default:                         return "SSL_ERROR_(unknown)";
    }
}

// What OpenSSL queued, the queue emptied, because it is per-thread and persistent and an entry left behind is
// reported as the cause of an unrelated failure: every error in full, and the first one's reason alone.
struct ssl_failure
{
    std::string detail, brief;
};
static ssl_failure take_ssl_failure(int ssl_err = SSL_ERROR_NONE)
{
    ssl_failure f;
    char buf[256];
    for (unsigned long e = ERR_get_error(); e != 0; e = ERR_get_error())
    {
        if (f.brief.empty())
        {
            const char* r = ERR_reason_error_string(e);
            f.brief = r ? r : "unknown";
        }
        ERR_error_string_n(e, buf, sizeof(buf));
        if (!f.detail.empty())
            f.detail += "; ";
        f.detail += buf;
    }
    if (!f.detail.empty())
        return f;
    // An empty queue is itself information: SSL_ERROR_SYSCALL with nothing queued means the transport broke under
    // OpenSSL rather than the protocol.
    f.detail = "no OpenSSL error queued";
    if (ssl_err != SSL_ERROR_NONE)
        f.detail += std::string(" (") + ssl_error_name(ssl_err) + ")";
    if (ssl_err == SSL_ERROR_SYSCALL)
        f.detail += std::string(" (transport: ") + std::strerror(errno) + ")";
    f.brief = ssl_err == SSL_ERROR_SYSCALL ? "closed before the handshake finished" : f.detail;
    return f;
}

static void log_ssl_errors(const char* what, int ssl_err = SSL_ERROR_NONE)
{
    LOG_ERROR((std::string("tls: ") + what + ": " + take_ssl_failure(ssl_err).detail).c_str());
}

namespace
{
// Handshakes strangers failed, counted by reason and told once a minute, since anyone may open a port and most who
// fail are scanners; each one in full only at debug.
struct inbound_failures
{
    std::mutex mu;
    std::map<std::string, uint64_t> by_reason;
    uint64_t total{0};
    std::chrono::steady_clock::time_point since{};
    // Whether total is above zero, read without the lock by the report every loop turn runs.
    std::atomic<bool> any{false};
};
inbound_failures& inbound()
{
    static inbound_failures f;
    return f;
}
// A minute, or SOCKETLEY_TLS_FAILURE_REPORT_SECS for a test that cannot wait one.
std::chrono::seconds inbound_report_every()
{
    static const std::chrono::seconds every = []
    {
        return std::chrono::seconds(socketley::settings::number<long>("SOCKETLEY_TLS_FAILURE_REPORT_SECS").value_or(60));
    }();
    return every;
}
constexpr size_t inbound_reasons_max = 16;

void note_inbound_failure(const std::string& brief)
{
    {
        auto& f = inbound();
        std::lock_guard<std::mutex> lk(f.mu);
        if (f.total == 0)
            f.since = std::chrono::steady_clock::now();
        ++f.total;
        f.any.store(true, std::memory_order_relaxed);
        if (f.by_reason.size() < inbound_reasons_max || f.by_reason.count(brief))
            ++f.by_reason[brief];
        else
            ++f.by_reason["other"];
    }
    tls_context::report_inbound_failures();
}
}   // namespace

// Apply SSL_CTX options common to server and client, once, which every
// per-connection SSL object inherits.
static void apply_ctx_performance_options(SSL_CTX* ctx)
{

    // Session tickets for stateless resumption, with SSL_OP_NO_TICKET cleared
    // explicitly although it is off by default; init_server seals them with ticket_keys.
    long opts = SSL_CTX_get_options(ctx);
    opts &= ~SSL_OP_NO_TICKET;

    // No kernel TLS here, because KTLS needs a socket BIO and this wrapper
    // gives every connection a memory BIO pair so OpenSSL is a codec and
    // io_uring moves every byte.

    // Prefer server cipher order for better security/performance control
    opts |= SSL_OP_CIPHER_SERVER_PREFERENCE;

    // Disable renegotiation to prevent mid-connection handshakes (perf + security)
#if defined(SSL_OP_NO_RENEGOTIATION)
    opts |= SSL_OP_NO_RENEGOTIATION;
#endif

    SSL_CTX_set_options(ctx, opts);

    // SSL_MODE_RELEASE_BUFFERS frees read buffers between reads, and
    // ACCEPT_MOVING_WRITE_BUFFER allows the retry io_uring's short writes
    // require.
    long mode = SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;

    // SSL_MODE_AUTO_RETRY: retry internal reads/writes automatically on
    // renegotiation, simplifying the caller's error handling loop.
    mode |= SSL_MODE_AUTO_RETRY;

    SSL_CTX_set_mode(ctx, mode);

    // 16 KB records, the TLS maximum, which amortises the record header and
    // still splits automatically on partial writes.
    SSL_CTX_set_max_send_fragment(ctx, 16384);

    // TLS 1.3's suites with AES-128-GCM first, as quic_endpoint offers them: OpenSSL's default puts AES-256 first.
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") != 1)
        ERR_clear_error();
    // One ticket a handshake, not OpenSSL's two: a client resumes with one, and each costs a seal and a record.
    if (SSL_CTX_set_num_tickets(ctx, 1) != 1) {}
}
#endif

#if SOCKETLEY_HAS_TLS
namespace
{

// The protocol name a CA's TLS-ALPN-01 validation offers, length-prefixed as ALPN carries it.
constexpr unsigned char acme_tls_alpn[] = {10, 'a', 'c', 'm', 'e', '-', 't', 'l', 's', '/', '1'};

int acme_ex_index()
{
    static const int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return idx;
}

// The gate a server context checks every client's server name against, kept by the context.
int gate_ex_index()
{
    static const int idx = SSL_CTX_get_ex_new_index(
        0, nullptr, nullptr, nullptr, [](void*, void* p, CRYPTO_EX_DATA*, int, long, void*) {
            delete static_cast<std::shared_ptr<const socketley::net::name_gate>*>(p);
        });
    return idx;
}

// Set on a connection the gate turned away, so its failed handshake is counted as that and not as a failure.
int turned_away_ex_index()
{
    static const int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return idx;
}

// Set on a connection the gate leaves alone, whose context checks the names of its others.
int unchecked_ex_index()
{
    static const int idx = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return idx;
}

// The hello's JA4 fingerprint, kept by the connection from its ClientHello on.
int ja4_ex_index()
{
    static const int idx = SSL_get_ex_new_index(
        0, nullptr, nullptr, nullptr, [](void*, void* p, CRYPTO_EX_DATA*, int, long, void*) {
            delete static_cast<std::string*>(p);
        });
    return idx;
}

std::string_view hello_ext(SSL* ssl, unsigned int type)
{
    const unsigned char* p = nullptr;
    size_t n = 0;
    if (SSL_client_hello_get0_ext(ssl, type, &p, &n) != 1 || !p)
        return {};
    return {reinterpret_cast<const char*>(p), n};
}

void keep_ja4(SSL* ssl)
{
    if (SSL_get_ex_data(ssl, ja4_ex_index()))
        return;
    socketley::tls::hello_view h;
    int* types = nullptr;
    size_t count = 0;
    if (SSL_client_hello_get1_extensions_present(ssl, &types, &count) != 1)
        return;
    h.extensions.reserve(count);
    for (size_t i = 0; i < count; ++i)
    {
        h.extensions.push_back(static_cast<uint16_t>(types[i]));
        // A QUIC client's hello carries its transport parameters in an extension no TCP one sends.
        if (types[i] == 0x39)
            h.quic = true;
        if (types[i] == TLSEXT_TYPE_server_name)
            h.server_name = true;
    }
    OPENSSL_free(types);
    const unsigned char* c = nullptr;
    const size_t cn = SSL_client_hello_get0_ciphers(ssl, &c);
    h.ciphers = {reinterpret_cast<const char*>(c), c ? cn : 0};
    h.legacy_version = static_cast<uint16_t>(SSL_client_hello_get0_legacy_version(ssl));
    h.supported_versions = hello_ext(ssl, 43);
    h.signature_algorithms = hello_ext(ssl, TLSEXT_TYPE_signature_algorithms);
    h.alpn = hello_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation);
    std::string fp = socketley::tls::ja4(h);
    if (fp.empty())
        return;
    auto* kept = new std::string(std::move(fp));
    if (SSL_set_ex_data(ssl, ja4_ex_index(), kept) != 1)
        delete kept;
}

// The host_name of a ClientHello's server_name extension, empty when it has none.
std::string_view hello_server_name(SSL* ssl)
{
    const unsigned char* sni = nullptr;
    size_t sni_len = 0;
    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &sni, &sni_len) != 1 || sni_len < 5)
        return {};
    // server_name_list: a two-byte length, then a type byte and a two-byte length before the name.
    const size_t name_len = (size_t(sni[3]) << 8) | sni[4];
    if (sni[2] != 0 || 5 + name_len > sni_len)
        return {};
    return {reinterpret_cast<const char*>(sni + 5), name_len};
}

// A CA asking for acme-tls/1 by a name whose challenge certificate is on disk is shown that one, on that handshake;
// any other client whose server name the context's gate does not admit is turned away before a certificate is sent.
int server_client_hello(SSL* ssl, int* alert, void* /*arg*/)
{
    keep_ja4(ssl);
    const std::string_view name = hello_server_name(ssl);
    const unsigned char* alpn = nullptr;
    size_t alpn_len = 0;
    if (!name.empty() &&
        SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &alpn, &alpn_len) == 1 &&
        alpn_len >= 2)
    {
        bool offered = false;
        for (size_t p = 2; p < alpn_len && !offered;)
        {
            const size_t n = alpn[p];
            offered = n == sizeof acme_tls_alpn - 1 && p + 1 + n <= alpn_len &&
                      std::memcmp(alpn + p, acme_tls_alpn, sizeof acme_tls_alpn) == 0;
            p += 1 + n;
        }
        if (const std::string pem = offered ? cert_keeper::tls_alpn_answer(std::string(name)) : std::string();
            !pem.empty())
        {
            BIO* b = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
            X509* x = b ? PEM_read_bio_X509(b, nullptr, nullptr, nullptr) : nullptr;
            EVP_PKEY* k = b ? PEM_read_bio_PrivateKey(b, nullptr, nullptr, nullptr) : nullptr;
            const bool shown = x && k && SSL_use_cert_and_key(ssl, x, k, nullptr, 1) == 1;
            if (shown)
                SSL_set_ex_data(ssl, acme_ex_index(), reinterpret_cast<void*>(1));
            if (x) X509_free(x);
            if (k) EVP_PKEY_free(k);
            if (b) BIO_free(b);
            ERR_clear_error();
            if (shown)
                return SSL_CLIENT_HELLO_SUCCESS;
        }
    }
    const auto* gate = static_cast<const std::shared_ptr<const socketley::net::name_gate>*>(
        SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), gate_ex_index()));
    if (gate && *gate && !SSL_get_ex_data(ssl, unchecked_ex_index()) && !(*gate)->admits(name))
    {
        socketley::net::name_gate::count_turned_away();
        SSL_set_ex_data(ssl, turned_away_ex_index(), reinterpret_cast<void*>(1));
        *alert = SSL_AD_UNRECOGNIZED_NAME;
        return SSL_CLIENT_HELLO_ERROR;
    }
    return SSL_CLIENT_HELLO_SUCCESS;
}

// The protocols a server context negotiates by ALPN, in its order of preference, and whether a client that lists
// others is refused rather than served with none.
struct alpn_choice
{
    std::vector<std::string> protocols;
    bool require{false};
};

int alpn_ex_index()
{
    static const int idx = SSL_CTX_get_ex_new_index(
        0, nullptr, nullptr, nullptr,
        [](void*, void* p, CRYPTO_EX_DATA*, int, long, void*) { delete static_cast<alpn_choice*>(p); });
    return idx;
}

// Whether the client's wire-form list names `want`; the list is walked here rather than by SSL_select_next_proto,
// whose overread (CVE-2024-5535) the OpenSSL in use may still have.
const unsigned char* listed(const unsigned char* in, unsigned int inlen, std::string_view want)
{
    for (unsigned int p = 0; p < inlen;)
    {
        const unsigned int n = in[p];
        if (n == 0 || p + 1 + n > inlen)
            break;
        if (n == want.size() && std::memcmp(in + p + 1, want.data(), n) == 0)
            return in + p + 1;
        p += 1 + n;
    }
    return nullptr;
}

// A handshake given the challenge certificate speaks acme-tls/1. Every other one negotiates the first of the
// context's protocols the client lists, and no protocol otherwise, unless the context requires one.
int acme_alpn_select(SSL* ssl, const unsigned char** out, unsigned char* outlen, const unsigned char* in,
                     unsigned int inlen, void*)
{
    if (SSL_get_ex_data(ssl, acme_ex_index()))
    {
        *out = acme_tls_alpn + 1;
        *outlen = sizeof acme_tls_alpn - 1;
        return SSL_TLSEXT_ERR_OK;
    }
    // RPC-over-TLS (RFC 9289 4.1) negotiates "sunrpc", which no HTTP or DNS client lists, on any context that is asked.
    if (const unsigned char* at = listed(in, inlen, "sunrpc"))
    {
        *out = at;
        *outlen = 6;
        return SSL_TLSEXT_ERR_OK;
    }
    const auto* choice = static_cast<const alpn_choice*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), alpn_ex_index()));
    if (!choice)
        return SSL_TLSEXT_ERR_NOACK;
    for (const std::string& want : choice->protocols)
        if (const unsigned char* at = listed(in, inlen, want))
        {
            *out = at;
            *outlen = static_cast<unsigned char>(want.size());
            return SSL_TLSEXT_ERR_OK;
        }
    // RFC 7301 3.2: a server that supports none of the client's protocols sends no_application_protocol.
    return choice->require ? SSL_TLSEXT_ERR_ALERT_FATAL : SSL_TLSEXT_ERR_NOACK;
}

}   // namespace
#endif

bool tls_context::init_server(std::string_view cert_path, std::string_view key_path,
                              std::string_view client_ca)
{
#if SOCKETLEY_HAS_TLS
    m_ctx = SSL_CTX_new(TLS_server_method());
    if (!m_ctx)
    {
        LOG_ERROR("tls: failed to create SSL context");
        log_ssl_errors("SSL_CTX_new");
        return false;
    }
    SSL_CTX_set_min_proto_version(m_ctx, TLS1_2_VERSION);

    // Server-side session cache, so a returning client resumes without the key
    // exchange.
    SSL_CTX_set_session_cache_mode(m_ctx, SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_cache_size(m_ctx, 20480);

    // Session timeout: 5 minutes. Balances memory vs resumption hit rate.
    SSL_CTX_set_timeout(m_ctx, 300);

    // Apply common performance options (tickets, modes, fragment size)
    apply_ctx_performance_options(m_ctx);
    // TLS 1.2 is offered with Mozilla's intermediate suites alone, ECDHE and AEAD; TLS 1.3's are all of that already.
    SSL_CTX_set_cipher_list(m_ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                                   "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
                                   "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305");
    // Tickets sealed with the keys every shard of the runtime shares, so a client resumes on whichever shard the
    // port hands it, and rotated, so a key learned opens two periods of sessions and not every one ever sealed.
    if (!ticket_keys::install(m_ctx))
        SSL_CTX_set_options(m_ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_client_hello_cb(m_ctx, server_client_hello, nullptr);
    SSL_CTX_set_alpn_select_cb(m_ctx, acme_alpn_select, nullptr);

    // The chain, so a client is sent the intermediates a CA's certificate needs as well as the leaf.
    if (SSL_CTX_use_certificate_chain_file(m_ctx, std::string(cert_path).c_str()) <= 0)
    {
        LOG_ERROR((std::string("tls: failed to load certificate: ") + std::string(cert_path)).c_str());
        log_ssl_errors("certificate load");
        SSL_CTX_free(m_ctx);
        m_ctx = nullptr;
        return false;
    }

    if (SSL_CTX_use_PrivateKey_file(m_ctx, std::string(key_path).c_str(), SSL_FILETYPE_PEM) <= 0)
    {
        LOG_ERROR((std::string("tls: failed to load private key: ") + std::string(key_path)).c_str());
        log_ssl_errors("private key load");
        SSL_CTX_free(m_ctx);
        m_ctx = nullptr;
        return false;
    }

    if (!SSL_CTX_check_private_key(m_ctx))
    {
        LOG_ERROR("tls: private key does not match certificate");
        log_ssl_errors("private key check");
        SSL_CTX_free(m_ctx);
        m_ctx = nullptr;
        return false;
    }

    // mTLS: require client certificates if CA file is provided
    if (!client_ca.empty())
    {
        if (SSL_CTX_load_verify_locations(m_ctx, std::string(client_ca).c_str(), nullptr) <= 0)
        {
            LOG_ERROR((std::string("tls: failed to load client CA: ") + std::string(client_ca)).c_str());
            log_ssl_errors("client CA load");
            SSL_CTX_free(m_ctx);
            m_ctx = nullptr;
            return false;
        }
        SSL_CTX_set_verify(m_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }
    // A session is resumed only by a context of the same certificate and the same client CA: without a name of its
    // own a context that asks for client certificates answers every returning client with an internal error.
    {
        unsigned char sid[SHA256_DIGEST_LENGTH];
        std::string named("socketley tls sessions");
        named += '\0';
        named += cert_path;
        named += '\0';
        named += client_ca;
        SHA256(reinterpret_cast<const unsigned char*>(named.data()), named.size(), sid);
        SSL_CTX_set_session_id_context(m_ctx, sid, SSL_MAX_SID_CTX_LENGTH);
    }

    cert_keeper::watch(this, cert_path, key_path);
    return true;
#else
    LOG_ERROR("tls: OpenSSL not available -- rebuild with OpenSSL development headers");
    return false;
#endif
}

void tls_context::check_names(std::shared_ptr<const socketley::net::name_gate> gate)
{
#if SOCKETLEY_HAS_TLS
    if (!m_ctx)
        return;
    auto* old = static_cast<std::shared_ptr<const socketley::net::name_gate>*>(SSL_CTX_get_ex_data(m_ctx, gate_ex_index()));
    SSL_CTX_set_ex_data(m_ctx, gate_ex_index(),
                        gate ? new std::shared_ptr<const socketley::net::name_gate>(std::move(gate)) : nullptr);
    delete old;
#else
    (void)gate;
#endif
}

bool tls_context::reload_cert(std::string_view cert_path, std::string_view key_path)
{
#if SOCKETLEY_HAS_TLS
    if (!m_ctx)
        return false;
    // Read whole and checked against each other before the context is touched, so a file half written is no change.
    BIO* cb = BIO_new_file(std::string(cert_path).c_str(), "r");
    BIO* kb = BIO_new_file(std::string(key_path).c_str(), "r");
    X509* leaf = cb ? PEM_read_bio_X509(cb, nullptr, nullptr, nullptr) : nullptr;
    STACK_OF(X509)* chain = sk_X509_new_null();
    while (leaf && chain)
    {
        X509* more = PEM_read_bio_X509(cb, nullptr, nullptr, nullptr);
        if (!more)
            break;
        sk_X509_push(chain, more);
    }
    ERR_clear_error();
    EVP_PKEY* key = kb ? PEM_read_bio_PrivateKey(kb, nullptr, nullptr, nullptr) : nullptr;
    // A handshake already begun keeps what it was given; SSL_new copies the context's certificate.
    const bool ok = leaf && key && chain && X509_check_private_key(leaf, key) == 1 &&
                    SSL_CTX_use_cert_and_key(m_ctx, leaf, key, chain, 1) == 1;
    ERR_clear_error();
    if (cb) BIO_free(cb);
    if (kb) BIO_free(kb);
    if (leaf) X509_free(leaf);
    if (key) EVP_PKEY_free(key);
    if (chain) sk_X509_pop_free(chain, X509_free);
    return ok;
#else
    (void)cert_path;
    (void)key_path;
    return false;
#endif
}

bool tls_context::init_client(std::string_view ca_path,
                              std::string_view client_cert,
                              std::string_view client_key)
{
#if SOCKETLEY_HAS_TLS
    std::string why;
    m_ctx = make_client_ctx(ca_path, why);
    if (!m_ctx)
    {
        LOG_ERROR(("tls: " + why).c_str());
        log_ssl_errors("client context");
        return false;
    }

    // No internal cache on a client, because OpenSSL never reads one: a
    // ClientHello offers the session the application put on the SSL and
    // nothing else, so SSL_SESS_CACHE_CLIENT only filed sessions where no
    // lookup ever went.  Resumption is remember_session() and the
    // SSL_set_session() in create_ssl_client(), which are that lookup.
    SSL_CTX_set_session_cache_mode(m_ctx, SSL_SESS_CACHE_OFF);

    // Apply common performance options (tickets, modes, fragment size)
    apply_ctx_performance_options(m_ctx);

    // mTLS client certificate (for connecting to backends that require client auth)
    if (!client_cert.empty() && !client_key.empty())
    {
        if (SSL_CTX_use_certificate_file(m_ctx, std::string(client_cert).c_str(), SSL_FILETYPE_PEM) <= 0)
        {
            LOG_ERROR((std::string("tls: failed to load client certificate: ") + std::string(client_cert)).c_str());
            log_ssl_errors("client certificate load");
            SSL_CTX_free(m_ctx);
            m_ctx = nullptr;
            return false;
        }
        if (SSL_CTX_use_PrivateKey_file(m_ctx, std::string(client_key).c_str(), SSL_FILETYPE_PEM) <= 0)
        {
            LOG_ERROR((std::string("tls: failed to load client key: ") + std::string(client_key)).c_str());
            log_ssl_errors("client key load");
            SSL_CTX_free(m_ctx);
            m_ctx = nullptr;
            return false;
        }
    }

    return true;
#else
    LOG_ERROR("tls: OpenSSL not available -- rebuild with OpenSSL development headers");
    return false;
#endif
}

SSL* tls_context::create_ssl() const
{
#if SOCKETLEY_HAS_TLS
    if (!m_ctx)
        return nullptr;

    SSL* ssl = SSL_new(m_ctx);
    if (!ssl)
    {
        log_ssl_errors("SSL_new");
        return nullptr;
    }

    // Memory BIO pair and not a socket BIO, so OpenSSL only encodes and
    // decodes and every byte on the wire is carried by an io_uring submission.
    const BIO_METHOD* records = out_method();
    const BIO_METHOD* counted = m_receive_keys ? in_method() : nullptr;
    BIO* rbio = counted ? BIO_new(counted) : BIO_new(BIO_s_mem());
    BIO* wbio = records ? BIO_new(records) : nullptr;
    if (!rbio || !wbio)
    {
        // Never hand SSL_set_bio a half-allocated pair, because which side it
        // takes ownership of when the other is NULL has changed between
        // OpenSSL releases.
        if (rbio) BIO_free(rbio);
        if (wbio) BIO_free(wbio);
        SSL_free(ssl);
        log_ssl_errors("BIO allocation");
        return nullptr;
    }

    BIO_set_nbio(rbio, 1);

    // SSL_free() frees both BIOs from here on; do not free them separately.
    SSL_set_bio(ssl, rbio, wbio);
#if SOCKETLEY_KTLS
    if (counted)
    {
        auto* in = static_cast<in_bio*>(BIO_get_data(rbio));
        in->ssl = ssl;
        in->counting = true;
    }
#endif

    // What BIO_read returns from an empty memory BIO: -1 with the retry flag
    // means ask again, where 0 would be read as a closed connection.
    BIO_set_mem_eof_return(rbio, -1);

    return ssl;
#else
    return nullptr;
#endif
}

SSL* tls_context::create_ssl_server() const
{
#if SOCKETLEY_HAS_TLS
    SSL* ssl = create_ssl();
    if (ssl)
    {
        SSL_set_accept_state(ssl);
        if (out_bio* o = out_of(ssl))
        {
            o->ramps = true;
            o->ramp_left = ramp_bytes;
            SSL_set_max_send_fragment(ssl, ramp_record);
        }
    }
    return ssl;
#else
    return nullptr;
#endif
}

SSL* tls_context::create_ssl_client(std::string_view expected_hostname) const
{
#if SOCKETLEY_HAS_TLS
    // SSL_VERIFY_PEER proves only that some trusted CA signed the chain, so
    // the name is pinned per connection before the handshake and arrives as an
    // argument rather than a skippable setter.
    if (expected_hostname.empty())
    {
        LOG_ERROR("tls: refusing client connection: no expected peer name given");
        return nullptr;
    }

    SSL* ssl = create_ssl();
    if (!ssl)
        return nullptr;

    const std::string name(expected_hostname);
    if (!pin_peer_name(ssl, name))
    {
        // Fail rather than return a connection that would verify the chain and
        // not the name: a half-verified SSL here is the exact outcome this
        // function exists to prevent, and it would look identical to a good one.
        LOG_ERROR((std::string("tls: failed to pin expected peer name: ") + std::string(name)).c_str());
        log_ssl_errors("peer name setup");
        SSL_free(ssl);   // frees both memory BIOs with it
        return nullptr;
    }

    // The session kept from the last connection to this same peer, offered
    // only on a name match: what the server answers decides whether it is
    // honoured, and a full handshake is the cost of a miss.
    if (m_saved_session && m_saved_peer == name)
    {
        ERR_clear_error();
        if (SSL_set_session(ssl, m_saved_session) != 1)
            log_ssl_errors("session resumption");   // dials on, one handshake dearer
    }

    SSL_set_connect_state(ssl);
    return ssl;
#else
    (void)expected_hostname;
    return nullptr;
#endif
}

SSL* tls_context::create_ssl_unauthenticated() const
{
#if SOCKETLEY_HAS_TLS
    SSL* ssl = create_ssl();
    if (!ssl)
        return nullptr;
    SSL_set_verify(ssl, SSL_VERIFY_NONE, nullptr);
    SSL_set_connect_state(ssl);
    return ssl;
#else
    return nullptr;
#endif
}

void tls_context::remember_session(std::string_view peer_name, SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    // A handshake that never finished verified nobody, so its session is not offered again.
    if (!ssl || peer_name.empty() || !SSL_is_init_finished(ssl))
        return;

    // A COPY and not a reference to the live one: freeing an SSL whose peer
    // never exchanged close_notify marks that session not_resumable, and the
    // next dial would then send a ClientHello with no PSK in it and say
    // nothing about why.
    SSL_SESSION* live = SSL_get0_session(ssl);
    if (!live)
        return;
    SSL_SESSION* sess = SSL_SESSION_dup(live);
    if (!sess)
    {
        log_ssl_errors("session copy");
        return;
    }

    // What OpenSSL has already marked unusable is not worth keeping.  This is
    // not a check that the TLS 1.3 ticket has arrived -- a session id alone
    // makes it answer true -- and a session without one costs exactly the full
    // handshake it would have cost anyway.
    if (!SSL_SESSION_is_resumable(sess))
    {
        SSL_SESSION_free(sess);
        return;
    }

    if (m_saved_session)
        SSL_SESSION_free(m_saved_session);
    m_saved_session = sess;
    m_saved_peer.assign(peer_name);
#else
    (void)peer_name;
    (void)ssl;
#endif
}

void tls_context::report_inbound_failures()
{
#if SOCKETLEY_HAS_TLS
    std::string line;
    {
        auto& f = inbound();
        if (!f.any.load(std::memory_order_relaxed))
            return;
        std::lock_guard<std::mutex> lk(f.mu);
        const auto now = std::chrono::steady_clock::now();
        if (f.total == 0 || now - f.since < inbound_report_every())
            return;
        std::vector<std::pair<std::string, uint64_t>> top(f.by_reason.begin(), f.by_reason.end());
        std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
        const auto secs = std::chrono::duration_cast<std::chrono::seconds>(now - f.since).count();
        line = "tls: " + std::to_string(f.total) + (f.total == 1 ? " inbound handshake" : " inbound handshakes") +
               " failed in the last " + std::to_string(secs) + " s, a client that does not speak TLS here or a " +
               "scanner most often:";
        for (size_t i = 0; i < top.size() && i < 3; ++i)
            line += (i ? ", " : " ") + top[i].first + " (" + std::to_string(top[i].second) + ")";
        f.by_reason.clear();
        f.total = 0;
        f.any.store(false, std::memory_order_relaxed);
    }
    LOG_INFO(line.c_str());
#endif
}

int tls_context::do_handshake(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    ERR_clear_error();   // so whatever we drain below belongs to this call
    int ret = SSL_do_handshake(ssl);
    if (ret == 1)
        return 1;

    int err = SSL_get_error(ssl, ret);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;

    // A rejected certificate reaches here as a generic protocol error, so the
    // verify result is reported too or an operator is left guessing.
    const long verify = SSL_get_verify_result(ssl);
    const std::string rejected = verify != X509_V_OK
        ? std::string("peer certificate rejected: ") + X509_verify_cert_error_string(verify) + "; " : std::string();
    const ssl_failure f = take_ssl_failure(err);
    // One a stranger failed against a listener of ours is counted; one this side began is ours to fix and said now.
    if (SSL_is_server(ssl))
    {
        // Turned away for its name, which is counted where it was decided and is no failure of the handshake.
        if (SSL_get_ex_data(ssl, turned_away_ex_index()))
            return -1;
        LOG_DEBUG(("tls: inbound handshake failed: " + rejected + f.detail).c_str());
        note_inbound_failure(verify != X509_V_OK ? std::string("client certificate rejected") : f.brief);
        return -1;
    }
    LOG_WARN(("tls: handshake failed: " + rejected + f.detail).c_str());
    return -1;
#else
    return -1;
#endif
}

#if SOCKETLEY_HAS_TLS
// A record call that returned nothing because its BIO has no more, or takes no more, wants that: asked of the record
// layer before SSL_get_error, which reads the thread's error queue first and would take an entry another call left
// there for a failure of this connection. Every failure drains the queue (take_ssl_failure), so no record call needs it
// emptied before it.
static inline bool record_layer_waits(SSL* ssl)
{
    return SSL_want_read(ssl) || SSL_want_write(ssl);
}
#endif

int tls_context::ssl_read(SSL* ssl, char* buf, int len)
{
#if SOCKETLEY_HAS_TLS
    int ret = SSL_read(ssl, buf, len);
    if (ret > 0)
        return ret;

    const bool waits = record_layer_waits(ssl);
    int err = waits ? SSL_ERROR_WANT_READ : SSL_get_error(ssl, ret);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
    {
        // A peer that asks for key updates and takes none of the answers is ended at 64 KiB of them, asked once a
        // feed, where its records have all been read.
        if (const out_bio* o = out_of(ssl); o && o->unasked > max_unasked_out)
        {
            LOG_WARN("tls: the peer had this side write 64 KiB of records it does not take -- dropping connection");
            return -1;
        }
        return 0;
    }

    if (err == SSL_ERROR_ZERO_RETURN)
    {
        // close_notify is an orderly shutdown and not a failure, but the queue
        // is still emptied so a leftover entry is not blamed on the next
        // connection.
        ERR_clear_error();
        return -1;
    }

    // A peer that went away mid-record is the peer's business on a listener, and ours on a connection we made.
    const ssl_failure f = take_ssl_failure(err);
    if (SSL_is_server(ssl))
        LOG_DEBUG(("tls: read failed: " + f.detail).c_str());
    else
        LOG_WARN(("tls: read failed: " + f.detail).c_str());
    return -1;
#else
    return -1;
#endif
}

#if SOCKETLEY_HAS_TLS
namespace
{

// One SSL_write: the bytes written, 0 for a retry of the same buffer, -1 for a failure.
int write_once(SSL* ssl, const char* buf, int len)
{
    const int ret = SSL_write(ssl, buf, len);
    if (ret > 0)
        return ret;
    if (record_layer_waits(ssl))
        return 0;
    const int err = SSL_get_error(ssl, ret);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
        return 0;
    const ssl_failure f = take_ssl_failure(err);
    if (SSL_is_server(ssl))
        LOG_DEBUG(("tls: write failed: " + f.detail).c_str());
    else
        LOG_WARN(("tls: write failed: " + f.detail).c_str());
    return -1;
}

}   // namespace
#endif

int tls_context::ssl_write(SSL* ssl, const char* buf, int len)
{
#if SOCKETLEY_HAS_TLS
    // Outbound half of the buffer cap, reported as 0 rather than an error
    // because the contract for 0 is that the caller retries the same buffer
    // once it has flushed.
    BIO* wbio = SSL_get_wbio(ssl);
    if (wbio && BIO_ctrl_pending(wbio) >= max_bio_buffered)
        return 0;

    out_bio* o = out_of(ssl);
    if (!o)
        return write_once(ssl, buf, len);
    // What this call writes was asked for, whichever way it returns.
    struct asking_scope
    {
        out_bio* o;
        explicit asking_scope(out_bio* b) : o(b) { o->asking = true; }
        ~asking_scope() { o->asking = false; }
    } scope{o};
    if (!o->ramps)
        return write_once(ssl, buf, len);
    const auto now = socketley::coarse_now();
    if (o->ramp_left == 0 && now - o->last_write >= ramp_idle)
    {
        o->ramp_left = ramp_bytes;
        SSL_set_max_send_fragment(ssl, ramp_record);
    }
    o->last_write = now;
    if (o->ramp_left == 0)
        return write_once(ssl, buf, len);

    // What is left of the ramp goes in small records and the rest of this write in full ones, written whole either
    // way, since the record layer writes into a buffer that refuses nothing and callers take a write as all or none.
    const int small = static_cast<int>(std::min<size_t>(o->ramp_left, static_cast<size_t>(len)));
    const int a = write_once(ssl, buf, small);
    if (a <= 0)
        return a;
    o->ramp_left -= static_cast<size_t>(a);
    if (o->ramp_left > 0)
        return a;
    // Lowering the fragment lowered the split one with it, which raising it again does not.
    if (SSL_set_max_send_fragment(ssl, full_record) == 1 && SSL_set_split_send_fragment(ssl, full_record) != 1) {}
    if (a == len)
        return a;
    const int rest = write_once(ssl, buf + a, len - a);
    return rest > 0 ? a + rest : -1;
#else
    return -1;
#endif
}

int tls_context::bio_read_out(SSL* ssl, char* buf, int len)
{
#if SOCKETLEY_HAS_TLS
#if SOCKETLEY_KTLS
    // On a lent socket the bytes stop at each mark, as take_out's do, and the caller has written what came before
    // when it asks again: the key goes on the socket then, and a typed record is sent here.
    if (out_bio* o = out_of(ssl); o && o->fd >= 0 && len > 0)
    {
        for (;;)
        {
            size_t n = std::min(static_cast<size_t>(len), o->buf.size() - o->off);
            const uint64_t mark = o->next_mark();
            if (mark != UINT64_MAX)
                n = static_cast<size_t>(std::min<uint64_t>(n, mark - o->taken));
            if (n > 0)
            {
                std::memcpy(buf, o->buf.data() + o->off, n);
                o->off += n;
                o->taken += n;
                if (o->off == o->buf.size())
                {
                    o->buf.clear();
                    o->off = 0;
                }
                o->left_now();
                return static_cast<int>(n);
            }
            if (o->off == o->buf.size())
                return 0;
            const auto step = kernel_step(ssl);
            if (step != kernel_step_result::progressed)
                return step == kernel_step_result::failed ? -1 : 0;
        }
    }
#endif
    BIO* wbio = SSL_get_wbio(ssl);
    if (!wbio)
        return -1;

    int ret = BIO_read(wbio, buf, len);
    if (ret > 0)
        return ret;
    if (BIO_should_retry(wbio))
        return 0;
    return -1;
#else
    return -1;
#endif
}

int tls_context::bio_write_in(SSL* ssl, const char* buf, int len)
{
#if SOCKETLEY_HAS_TLS
    BIO* rbio = SSL_get_rbio(ssl);
    if (!rbio)
        return -1;
    if (len <= 0)
        return 0;

    // Inbound buffer cap, because SSL consumes a record only once it is whole
    // and a peer that never finishes one would allocate without limit; 512 KB
    // is far above any legitimate need, so this is fatal rather than
    // backpressure.
    const long buffered = static_cast<long>(BIO_ctrl_pending(rbio));
    if (buffered + static_cast<long>(len) > max_bio_buffered)
    {
        LOG_WARN(("tls: inbound buffer limit exceeded (" + std::to_string(buffered) + " + " + std::to_string(len) +
                  " > " + std::to_string(max_bio_buffered) + " bytes unconsumed) -- dropping connection").c_str());
        return -1;
    }

    int ret = BIO_write(rbio, buf, len);
    if (ret > 0)
        return ret;
    if (BIO_should_retry(rbio))
        return 0;
    return -1;
#else
    return -1;
#endif
}

bool tls_context::read_lent(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    if (!ssl || in_of(ssl))
        return ssl != nullptr;
    // Only before the first byte is read, because the memory BIO it replaces would take what it holds with it.
    BIO* old = SSL_get_rbio(ssl);
    if (old && BIO_ctrl_pending(old) > 0)
        return false;
    const BIO_METHOD* m = in_method();
    BIO* rbio = m ? BIO_new(m) : nullptr;
    if (!rbio)
        return false;
    SSL_set0_rbio(ssl, rbio);
    return true;
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::lend_in(SSL* ssl, const char* data, size_t len)
{
#if SOCKETLEY_HAS_TLS
    in_bio* in = in_of(ssl);
    if (!in)
    {
        for (size_t off = 0; off < len;)
        {
            const int n = bio_write_in(ssl, data + off, static_cast<int>(std::min<size_t>(len - off, INT_MAX)));
            if (n <= 0)
                return false;
            off += static_cast<size_t>(n);
        }
        return true;
    }
    in->lent = data;
    in->lent_len = len;
    in->lent_off = 0;
    return true;
#else
    (void)ssl; (void)data; (void)len;
    return false;
#endif
}

bool tls_context::lend_end(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    in_bio* in = in_of(ssl);
    if (!in || !in->lent)
        return true;
    const size_t left = in->lent_len - in->lent_off;
    if (left > 0)
    {
        if (in->held_off > 0)
        {
            in->held.erase(0, in->held_off);
            in->held_off = 0;
        }
        in->held.append(in->lent + in->lent_off, left);
    }
    in->lent = nullptr;
    in->lent_len = in->lent_off = 0;
    // The bound bio_write_in puts on the memory BIO, for the same reason: a record never finished is held for ever.
    if (in->held.size() > static_cast<size_t>(max_bio_buffered))
    {
        LOG_WARN(("tls: inbound buffer limit exceeded (" + std::to_string(in->held.size()) + " > " +
                  std::to_string(max_bio_buffered) + " bytes unconsumed) -- dropping connection").c_str());
        return false;
    }
    return true;
#else
    (void)ssl;
    return true;
#endif
}

int tls_context::load_system_roots(SSL_CTX* ctx)
{
#if SOCKETLEY_HAS_TLS
    int ok = SSL_CTX_set_default_verify_paths(ctx) == 1 ? 1 : 0;
    // Debian and Ubuntu, Fedora and RHEL, openSUSE, Alpine and Arch: SSL_CERT_FILE and SSL_CERT_DIR still win, since
    // the default above reads them first.
    static const char* const bundles[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                                          "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"};
    for (const char* f : bundles)
        if (::access(f, R_OK) == 0 && SSL_CTX_load_verify_locations(ctx, f, nullptr) == 1)
        {
            ok = 1;
            break;
        }
    ERR_clear_error();
    return ok;
#else
    (void)ctx;
    return 0;
#endif
}

SSL_CTX* tls_context::make_client_ctx(std::string_view ca_file, std::string& why)
{
#if SOCKETLEY_HAS_TLS
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1)
    {
        if (ctx)
            SSL_CTX_free(ctx);
        why = "no TLS client context could be made";
        return nullptr;
    }
    const bool rooted = !ca_file.empty()
                            ? SSL_CTX_load_verify_locations(ctx, std::string(ca_file).c_str(), nullptr) == 1
                            : load_system_roots(ctx) == 1;
    if (!rooted)
    {
        SSL_CTX_free(ctx);
        why = ca_file.empty() ? std::string("the system's trusted roots could not be loaded")
                              : "the CA file " + std::string(ca_file) + " could not be loaded";
        return nullptr;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    return ctx;
#else
    (void)ca_file;
    why = "this build has no TLS";
    return nullptr;
#endif
}

SSL_CTX* tls_context::shared_client_ctx(std::string_view ca_file, std::string& why)
{
#if SOCKETLEY_HAS_TLS
    // The files the roots come from, whose change makes the context again: the CA file, or SSL_CERT_FILE and the
    // bundle load_system_roots reads beside it.
    socketley::file_stamp now[2];
    if (!ca_file.empty())
        now[0] = socketley::file_stamp::of(std::string(ca_file));
    else
    {
        if (const char* env = std::getenv("SSL_CERT_FILE"); env && *env)
            now[0] = socketley::file_stamp::of(env);
        static const char* const bundles[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                                              "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"};
        for (const char* f : bundles)
            if (::access(f, R_OK) == 0)
            {
                now[1] = socketley::file_stamp::of(f);
                break;
            }
    }
    struct made
    {
        std::string ca;
        socketley::file_stamp stamp[2];
        SSL_CTX* ctx;
    };
    static std::mutex lock;
    // Never destroyed, so the contexts stay reachable to the very end and none reads as leaked.
    static auto* const kept = new std::vector<made>;
    std::lock_guard<std::mutex> hold(lock);
    for (auto& m : *kept)
        if (m.ca == ca_file)
        {
            if (m.stamp[0] == now[0] && m.stamp[1] == now[1])
            {
                SSL_CTX_up_ref(m.ctx);
                return m.ctx;
            }
            SSL_CTX* fresh = make_client_ctx(ca_file, why);
            if (!fresh)
                return nullptr;
            SSL_CTX_free(m.ctx);
            m.ctx = fresh;
            m.stamp[0] = now[0];
            m.stamp[1] = now[1];
            SSL_CTX_up_ref(fresh);
            return fresh;
        }
    SSL_CTX* fresh = make_client_ctx(ca_file, why);
    if (!fresh)
        return nullptr;
    kept->push_back({std::string(ca_file), {now[0], now[1]}, fresh});
    SSL_CTX_up_ref(fresh);
    return fresh;
#else
    (void)ca_file;
    why = "this build has no TLS";
    return nullptr;
#endif
}

bool tls_context::pin_peer_name(SSL* ssl, std::string_view name)
{
#if SOCKETLEY_HAS_TLS
    if (!ssl || name.empty())
        return false;
    const std::string n(name);
    // Probed with inet_pton, so no failed parse leaves a reason on the error queue.
    unsigned char ip_probe[16];
    if (inet_pton(AF_INET, n.c_str(), ip_probe) == 1 || inet_pton(AF_INET6, n.c_str(), ip_probe) == 1)
        return X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), n.c_str()) == 1;
    // "w*.example.com" is still issuable and never what an operator writing an address meant.
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    return SSL_set1_host(ssl, n.c_str()) == 1 && SSL_set_tlsext_host_name(ssl, n.c_str()) == 1;
#else
    (void)ssl;
    (void)name;
    return false;
#endif
}

bool tls_context::set_alpn(std::vector<std::string> protocols, bool require)
{
#if SOCKETLEY_HAS_TLS
    if (!m_ctx)
        return false;
    for (const std::string& p : protocols)
        if (p.empty() || p.size() > 255)
            return false;
    auto* old = static_cast<alpn_choice*>(SSL_CTX_get_ex_data(m_ctx, alpn_ex_index()));
    alpn_choice* now = protocols.empty() ? nullptr : new alpn_choice{std::move(protocols), require};
    if (SSL_CTX_set_ex_data(m_ctx, alpn_ex_index(), now) != 1)
    {
        delete now;
        return false;
    }
    delete old;
    return true;
#else
    (void)protocols;
    (void)require;
    return false;
#endif
}

bool tls_context::offer_alpn(SSL* ssl, std::string_view wire_list)
{
#if SOCKETLEY_HAS_TLS
    return SSL_set_alpn_protos(ssl, reinterpret_cast<const unsigned char*>(wire_list.data()),
                               static_cast<unsigned int>(wire_list.size())) == 0;
#else
    (void)ssl;
    (void)wire_list;
    return false;
#endif
}

std::string_view tls_context::negotiated_alpn(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    const unsigned char* p = nullptr;
    unsigned int n = 0;
    SSL_get0_alpn_selected(ssl, &p, &n);
    return p ? std::string_view(reinterpret_cast<const char*>(p), n) : std::string_view{};
#else
    (void)ssl;
    return {};
#endif
}

bool tls_context::negotiated_h2(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    const unsigned char* p = nullptr;
    unsigned int n = 0;
    SSL_get0_alpn_selected(ssl, &p, &n);
    return n == 2 && p[0] == 'h' && p[1] == '2';
#else
    (void)ssl;
    return false;
#endif
}

size_t tls_context::take_out(SSL* ssl, std::string& out, size_t max)
{
#if SOCKETLEY_HAS_TLS
    out_bio* o = out_of(ssl);
    if (!o)
        return 0;
    size_t n = std::min(max, o->buf.size() - o->off);
#if SOCKETLEY_KTLS
    // Up to the next key change or typed record, which kernel_step sends, and nothing past it.
    const uint64_t mark = o->next_mark();
    if (mark != UINT64_MAX)
        n = static_cast<size_t>(std::min<uint64_t>(n, mark - o->taken));
    o->taken += n;
#endif
    if (n == 0)
        return 0;
    if (out.empty() && o->off == 0 && n == o->buf.size())
    {
        // The whole of it, by the string itself; the BIO keeps the empty one it was given.
        out.swap(o->buf);
        o->buf.clear();
        o->unasked = 0;
        return n;
    }
    out.append(o->buf, o->off, n);
    o->off += n;
    if (o->off == o->buf.size())
    {
        o->buf.clear();
        o->off = 0;
    }
    o->left_now();
    return n;
#else
    (void)ssl;
    (void)out;
    (void)max;
    return 0;
#endif
}

void tls_context::reserve_out(SSL* ssl, size_t n)
{
#if SOCKETLEY_HAS_TLS
    if (out_bio* o = out_of(ssl))
    {
        socketley::spare::take(o->buf, n);
        o->buf.reserve(o->buf.size() + n);
    }
#else
    (void)ssl;
    (void)n;
#endif
}

std::shared_ptr<std::string> tls_context::out_buffer()
{
    return socketley::spare::buffer();
}

bool tls_context::allow_kernel_tls(SSL* ssl, int fd)
{
#if SOCKETLEY_KTLS
    out_bio* o = out_of(ssl);
    if (!o || fd < 0)
        return false;
    o->fd = fd;
    return true;
#else
    (void)ssl;
    (void)fd;
    return false;
#endif
}

tls_context::kernel_switch tls_context::start_kernel_tls(SSL* ssl)
{
#if SOCKETLEY_KTLS
    out_bio* o = out_of(ssl);
    if (!o || o->fd < 0 || o->broken)
        return kernel_switch::no;
    if (o->kernel || !o->keys.empty())
        return kernel_switch::on;
    if (o->refused || SSL_version(ssl) != TLS1_3_VERSION || !SSL_is_init_finished(ssl))
        return kernel_switch::no;
    // OpenSSL gives the kernel a key only for full records, so a connection moving there ends its ramp now.
    if (o->ramps)
    {
        o->ramps = false;
        o->ramp_left = 0;
        if (SSL_set_max_send_fragment(ssl, full_record) == 1 && SSL_set_split_send_fragment(ssl, full_record) != 1) {}
    }
    // A new send key, which OpenSSL now hands to the kernel: TLS 1.3 changes keys at any record, so a connection
    // pays for kernel TLS from the first answer it is worth it for, and one that never asks for one never does.
    SSL_set_options(ssl, SSL_OP_ENABLE_KTLS);
    if (SSL_key_update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED) != 1 || SSL_do_handshake(ssl) != 1)
    {
        ERR_clear_error();
        o->broken = true;
        return kernel_switch::failed;
    }
    if (!o->keys.empty())
        return kernel_switch::on;
    // Refused, and the new key is OpenSSL's to use, as every key after it.
    SSL_clear_options(ssl, SSL_OP_ENABLE_KTLS);
    return o->refused ? kernel_switch::unavailable : kernel_switch::no;
#else
    (void)ssl;
    return kernel_switch::no;
#endif
}

#if SOCKETLEY_KTLS
namespace
{
// Puts on the socket the key whose mark the stream has reached; false when the kernel refused it.
bool apply_due_key(out_bio* o)
{
    auto& k = o->keys.front();
    const int r = ::setsockopt(o->fd, SOL_TLS, TLS_TX, k.info.data(), static_cast<socklen_t>(k.info.size()));
    OPENSSL_cleanse(k.info.data(), k.info.size());
    o->keys.pop_front();
    if (r != 0)
    {
        o->broken = true;
        return false;
    }
    o->kernel = true;
    return true;
}
}   // namespace
#endif

tls_context::kernel_step_result tls_context::kernel_step(SSL* ssl)
{
#if SOCKETLEY_KTLS
    out_bio* o = out_of(ssl);
    if (!o)
        return kernel_step_result::idle;
    if (o->broken)
        return kernel_step_result::failed;
    // A later key the kernel cannot take leaves nothing that could be sent correctly, so the connection ends.
    if (!o->keys.empty() && o->keys.front().at == o->taken)
        return apply_due_key(o) ? kernel_step_result::progressed : kernel_step_result::failed;
    if (!o->typed.empty() && o->typed.front().at == o->taken)
    {
        auto& t = o->typed.front();
        alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(unsigned char))]{};
        iovec v{o->buf.data() + o->off, static_cast<size_t>(t.len)};
        msghdr m{};
        m.msg_iov = &v;
        m.msg_iovlen = 1;
        m.msg_control = ctl;
        m.msg_controllen = sizeof ctl;
        cmsghdr* c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_TLS;
        c->cmsg_type = TLS_SET_RECORD_TYPE;
        c->cmsg_len = CMSG_LEN(sizeof(unsigned char));
        *CMSG_DATA(c) = t.type;
        const ssize_t n = ::sendmsg(o->fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0)
            return errno == EAGAIN || errno == EWOULDBLOCK ? kernel_step_result::wait : kernel_step_result::failed;
        const auto took = static_cast<uint64_t>(n);
        o->off += static_cast<size_t>(took);
        o->taken += took;
        t.at += took;
        t.len -= took;
        if (t.len == 0)
            o->typed.pop_front();
        if (o->off == o->buf.size())
        {
            o->buf.clear();
            o->off = 0;
        }
        o->left_now();
        return kernel_step_result::progressed;
    }
    return kernel_step_result::idle;
#else
    (void)ssl;
    return kernel_step_result::idle;
#endif
}

tls_context::kernel_switch tls_context::switch_to_kernel(SSL* ssl, bool& enabled, std::string_view warning)
{
    if (!enabled)
        return kernel_switch::no;
    const kernel_switch k = start_kernel_tls(ssl);
    if (k == kernel_switch::unavailable)
    {
        enabled = false;
        LOG_WARN(std::string(warning).c_str());
    }
    return k;
}

bool tls_context::keep_receive_keys()
{
#if SOCKETLEY_KTLS
    if (!m_ctx)
        return false;
    SSL_CTX_set_keylog_callback(m_ctx, keep_receive_secret);
    m_receive_keys = true;
    return true;
#else
    return false;
#endif
}

#if SOCKETLEY_KTLS
namespace
{
struct receive_cipher
{
    const EVP_MD* md;
    uint16_t      type;
    size_t        key;
};

bool receive_cipher_of(SSL* ssl, receive_cipher& rc)
{
    const SSL_CIPHER* c = SSL_get_current_cipher(ssl);
    switch (c ? SSL_CIPHER_get_id(c) & 0xffff : 0)
    {
        case 0x1301: rc = {EVP_sha256(), TLS_CIPHER_AES_GCM_128, 16}; return true;
        case 0x1302: rc = {EVP_sha384(), TLS_CIPHER_AES_GCM_256, 32}; return true;
        case 0x1303: rc = {EVP_sha256(), TLS_CIPHER_CHACHA20_POLY1305, 32}; return true;
        default:     return false;
    }
}

// The kernel's record for one cipher: key, the IV's salt and rest, and the sequence it goes on from.
template <typename Info>
void fill_receive(Info& info, uint16_t type, const uint8_t* key, const uint8_t* iv, uint64_t seq)
{
    info.info.version = TLS_1_3_VERSION;
    info.info.cipher_type = type;
    std::memcpy(info.key, key, sizeof info.key);
    std::memcpy(info.salt, iv, sizeof info.salt);
    std::memcpy(info.iv, iv + sizeof info.salt, sizeof info.iv);
    for (size_t i = 0; i < sizeof info.rec_seq; ++i)
        info.rec_seq[i] = static_cast<unsigned char>(seq >> (8 * (sizeof info.rec_seq - 1 - i)));
}
}   // namespace
#endif

bool tls_context::kernel_can_receive(SSL* ssl)
{
#if SOCKETLEY_KTLS
    const in_bio* in = in_of(ssl);
    const out_bio* o = out_of(ssl);
    receive_cipher rc{};
    // A key update of the client's would leave the secret kept here behind: none is taken before the handover.
    return in && o && o->fd >= 0 && !o->refused && !o->broken && in->marked && in->secret_len > 0 &&
           in->pending() == 0 && in->at_boundary() && SSL_version(ssl) == TLS1_3_VERSION && SSL_pending(ssl) == 0 &&
           receive_cipher_of(ssl, rc);
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::kernel_receives(SSL* ssl)
{
#if SOCKETLEY_KTLS
    in_bio* in = in_of(ssl);
    const out_bio* o = out_of(ssl);
    receive_cipher rc{};
    if (!kernel_can_receive(ssl) || !o->kernel || !receive_cipher_of(ssl, rc))
        return false;
    const std::string_view secret(reinterpret_cast<const char*>(in->secret), in->secret_len);
    uint8_t key[32]{}, iv[12]{};
    union
    {
        tls12_crypto_info_aes_gcm_128      g128;
        tls12_crypto_info_aes_gcm_256      g256;
        tls12_crypto_info_chacha20_poly1305 cc;
    } info{};
    socklen_t len = 0;
    bool ok = expand_label(rc.md, secret, "key", key, rc.key) && expand_label(rc.md, secret, "iv", iv, sizeof iv);
    if (ok)
        switch (rc.type)
        {
            case TLS_CIPHER_AES_GCM_128:
                fill_receive(info.g128, rc.type, key, iv, in->records);
                len = sizeof info.g128;
                break;
            case TLS_CIPHER_AES_GCM_256:
                fill_receive(info.g256, rc.type, key, iv, in->records);
                len = sizeof info.g256;
                break;
            default:
                fill_receive(info.cc, rc.type, key, iv, in->records);
                len = sizeof info.cc;
                break;
        }
    ok = ok && ::setsockopt(o->fd, SOL_TLS, TLS_RX, &info, len) == 0;
    OPENSSL_cleanse(key, sizeof key);
    OPENSSL_cleanse(iv, sizeof iv);
    OPENSSL_cleanse(&info, sizeof info);
    return ok;
#else
    (void)ssl;
    return false;
#endif
}

tls_context::kernel_drain tls_context::drain_to_kernel(SSL* ssl, std::string& out, size_t max)
{
    for (;;)
    {
        if (take_out(ssl, out, max) > 0)
            return kernel_drain::cipher;
        if (!has_pending_out(ssl))
            return kernel_drain::clear;
        switch (kernel_step(ssl))
        {
            case kernel_step_result::progressed: continue;
            case kernel_step_result::idle: return kernel_drain::clear;
            case kernel_step_result::wait: return kernel_drain::wait;
            case kernel_step_result::failed: return kernel_drain::failed;
        }
    }
}

bool tls_context::kernel_sends(SSL* ssl)
{
#if SOCKETLEY_KTLS
    const out_bio* o = out_of(ssl);
    return o && !o->broken && (o->kernel || !o->keys.empty());
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::kernel_ready(SSL* ssl)
{
#if SOCKETLEY_KTLS
    out_bio* o = out_of(ssl);
    if (!o || o->broken)
        return false;
    // A key handed over with nothing written after it is put on the socket here, before what is about to be written.
    while (!o->keys.empty() && o->keys.front().at == o->taken)
        if (!apply_due_key(o))
            return false;
    if (!o->kernel)
        return false;
    // Records of their own type may wait, since TLS takes them between any two; application data may not be overtaken.
    uint64_t typed = 0;
    for (const auto& t : o->typed)
        typed += t.len;
    return o->written - o->taken == typed;
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::has_pending_out(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    BIO* wbio = SSL_get_wbio(ssl);
    return wbio && BIO_ctrl_pending(wbio) > 0;
#else
    return false;
#endif
}

bool tls_context::close_notify(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    // A handshake that never finished, or one that failed since, has no orderly end to announce.
    if (!ssl || !SSL_is_init_finished(ssl) || (SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN) != 0)
        return false;
    ERR_clear_error();
    const int r = SSL_shutdown(ssl);
    ERR_clear_error();
    return r >= 0 && has_pending_out(ssl);
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::close_notify_queued(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    return ssl && !SSL_get_quiet_shutdown(ssl) && (SSL_get_shutdown(ssl) & SSL_SENT_SHUTDOWN) != 0;
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::peer_closed(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    return ssl && (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
#else
    (void)ssl;
    return false;
#endif
}

bool tls_context::turned_away(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    return ssl && SSL_get_ex_data(ssl, turned_away_ex_index()) != nullptr;
#else
    (void)ssl;
    return false;
#endif
}

std::string_view tls_context::ja4(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    const auto* fp = ssl ? static_cast<const std::string*>(SSL_get_ex_data(ssl, ja4_ex_index())) : nullptr;
    return fp ? std::string_view(*fp) : std::string_view();
#else
    (void)ssl;
    return {};
#endif
}

void tls_context::send_refusal(SSL* ssl, int fd)
{
#if SOCKETLEY_HAS_TLS
    std::string alert;
    if (!turned_away(ssl) || take_out(ssl, alert) == 0)
        return;
    [[maybe_unused]] const ssize_t n = ::send(fd, alert.data(), alert.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
#else
    (void)ssl;
    (void)fd;
#endif
}

void tls_context::leave_names(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    if (ssl)
        SSL_set_ex_data(ssl, unchecked_ex_index(), reinterpret_cast<void*>(1));
#else
    (void)ssl;
#endif
}

void tls_context::withhold_close_notify(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    if (ssl)
        SSL_set_quiet_shutdown(ssl, 1);
#else
    (void)ssl;
#endif
}

std::string tls_context::peer_principal(SSL* ssl)
{
    X509* cert = SSL_get1_peer_certificate(ssl);
    if (!cert)
        return {};
    std::string out;
    // Only a certificate the chain was verified for names anyone.
    if (SSL_get_verify_result(ssl) == X509_V_OK)
    {
        char cn[256] = {};
        if (X509_NAME_get_text_by_NID(X509_get_subject_name(cert), NID_commonName, cn, sizeof cn) > 0)
            out = cn;
    }
    X509_free(cert);
    return out;
}

std::string tls_context::peer_dn(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    X509* cert = ssl ? SSL_get1_peer_certificate(ssl) : nullptr;
    if (!cert)
        return {};
    std::string out;
    if (SSL_get_verify_result(ssl) == X509_V_OK)
        if (BIO* b = BIO_new(BIO_s_mem()))
        {
            if (X509_NAME_print_ex(b, X509_get_subject_name(cert), 0, XN_FLAG_RFC2253) >= 0)
            {
                char* p = nullptr;
                const long n = BIO_get_mem_data(b, &p);
                if (n > 0 && p)
                    out.assign(p, static_cast<size_t>(n));
            }
            BIO_free(b);
        }
    X509_free(cert);
    return out;
#else
    (void)ssl;
    return {};
#endif
}

bool tls_context::peer_names_user(SSL* ssl, std::string_view user)
{
#if SOCKETLEY_HAS_TLS
    if (!ssl || user.empty() || SSL_get_verify_result(ssl) != X509_V_OK)
        return false;
    X509* cert = SSL_get1_peer_certificate(ssl);
    if (!cert)
        return false;
    bool named = false;
    const int at = X509_NAME_get_index_by_NID(X509_get_subject_name(cert), NID_commonName, -1);
    if (at >= 0)
    {
        const ASN1_STRING* cn = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(X509_get_subject_name(cert), at));
        named = cn && std::string_view(reinterpret_cast<const char*>(ASN1_STRING_get0_data(cn)),
                                       static_cast<size_t>(ASN1_STRING_length(cn))) == user;
    }
    if (!named)
        if (auto* names = static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr)))
        {
            for (int i = 0; !named && i < sk_GENERAL_NAME_num(names); ++i)
            {
                const GENERAL_NAME* g = sk_GENERAL_NAME_value(names, i);
                const ASN1_IA5STRING* v = g->type == GEN_DNS ? g->d.dNSName
                                        : g->type == GEN_EMAIL ? g->d.rfc822Name
                                        : g->type == GEN_URI ? g->d.uniformResourceIdentifier : nullptr;
                named = v && std::string_view(reinterpret_cast<const char*>(ASN1_STRING_get0_data(v)),
                                              static_cast<size_t>(ASN1_STRING_length(v))) == user;
            }
            GENERAL_NAMES_free(names);
        }
    X509_free(cert);
    return named;
#else
    (void)ssl;
    (void)user;
    return false;
#endif
}

#if SOCKETLEY_HAS_TLS
namespace
{
std::string end_point_hash(X509* cert)
{
    int md_nid = NID_undef;
    if (!cert || !X509_get_signature_info(cert, &md_nid, nullptr, nullptr, nullptr))
        return {};
    // RFC 5929 4.1: a certificate signed over MD5 or SHA-1 is hashed with SHA-256.
    const EVP_MD* md = md_nid == NID_md5 || md_nid == NID_sha1 ? EVP_sha256() : EVP_get_digestbynid(md_nid);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!md || !X509_digest(cert, md, out, &n))
        return {};
    return std::string(reinterpret_cast<const char*>(out), n);
}
}   // namespace
#endif

std::string tls_context::server_end_point_hash(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    return ssl ? end_point_hash(SSL_get_certificate(ssl)) : std::string{};
#else
    (void)ssl;
    return {};
#endif
}

std::string tls_context::peer_end_point_hash(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    X509* cert = ssl ? SSL_get1_peer_certificate(ssl) : nullptr;
    std::string out = end_point_hash(cert);
    X509_free(cert);
    return out;
#else
    (void)ssl;
    return {};
#endif
}

void tls_context::client_cert_optional(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    if (ssl && (SSL_get_verify_mode(ssl) & SSL_VERIFY_FAIL_IF_NO_PEER_CERT))
        SSL_set_verify(ssl, SSL_VERIFY_PEER, SSL_get_verify_callback(ssl));
#else
    (void)ssl;
#endif
}

bool tls_context::peer_name_matches(SSL* ssl, std::string_view name)
{
#if SOCKETLEY_HAS_TLS
    if (!ssl || name.empty() || SSL_get_verify_result(ssl) != X509_V_OK)
        return false;
    X509* cert = SSL_get1_peer_certificate(ssl);
    if (!cert)
        return false;
    const std::string n(name);
    unsigned char ip_probe[16];
    const bool is_ip = inet_pton(AF_INET,  n.c_str(), ip_probe) == 1 ||
                       inet_pton(AF_INET6, n.c_str(), ip_probe) == 1;
    const bool ok = is_ip ? X509_check_ip_asc(cert, n.c_str(), 0) == 1
                          : X509_check_host(cert, n.c_str(), n.size(),
                                            X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, nullptr) == 1;
    X509_free(cert);
    return ok;
#else
    (void)ssl;
    (void)name;
    return false;
#endif
}

bool tls_context::certificate_names(std::string_view name) const
{
#if SOCKETLEY_HAS_TLS
    if (!m_ctx || name.empty() || name.size() > 253)
        return false;
    X509* cert = SSL_CTX_get0_certificate(m_ctx);
    if (!cert)
        return false;
    return X509_check_host(cert, name.data(), name.size(), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, nullptr) == 1;
#else
    (void)name;
    return false;
#endif
}

const char* tls_context::server_name(const SSL* ssl)
{
    return ssl ? SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name) : nullptr;
}

void tls_context::free_ssl(SSL* ssl)
{
#if SOCKETLEY_HAS_TLS
    if (!ssl)
        return;
    // SSL_free() takes a session out of the server's cache unless close_notify went both ways, which a connection the
    // peer ended first or never answered has not, so a returning client never resumed; one that ended on an alert was
    // taken out when the alert went.
    if (SSL_is_init_finished(ssl))
        SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    SSL_free(ssl);
#endif
}
