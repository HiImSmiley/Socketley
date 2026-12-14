#pragma once
#include <memory>
#include <string>
#include <vector>
#include <string_view>
#include <cstdint>

#include "../runtime/runtime_definitions.h"

// Forward declare OpenSSL types to avoid pulling in headers everywhere
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct ssl_session_st SSL_SESSION;
namespace socketley::net { class name_gate; }

// There is deliberately no way back to tls_conn_none: "give up and carry on in
// cleartext" is the one outcome a TLS transport must never produce.
enum tls_conn_state : uint8_t {
    tls_conn_none      = 0,  // plaintext connection, ssl == nullptr
    tls_conn_handshake = 1,  // records crossing, no application data yet
    tls_conn_ready     = 2   // handshake complete, application data flowing
};

// How long a peer may sit in tls_conn_handshake before the runtime stops
// counting it as a client.  It is not the idle timeout and does not wait for
// one: a quiet connection that DID handshake is legitimate on a daemon built
// for long-living ones, while a peer that has sent nothing the record layer
// accepts has not become a client at all.
//
// Measured before it was written.  A server with --max-connections 2 and two
// TCP connections that send zero bytes refused every real client -- control arm
// ok, loaded arm refused, ok again once the two were gone -- and nothing in the
// tree reclaimed the slots, because the idle sweep is not armed unless
// --idle-timeout is set.
//
// Half a minute rather than seconds, because it is also the sweep's tick and a
// deadline shorter than the tick cannot be honoured anyway.
inline constexpr uint32_t tls_handshake_deadline_secs = 30;

// The one question every place a TLS configuration takes effect asks,
// including the refusal of a TLS cache with --replicate, whose replication
// writes raw bytes around the record layer.
std::string tls_config_refusal(runtime_type type,
                               bool tls,
                               bool udp,
                               std::string_view cert_path,
                               std::string_view key_path,
                               std::string_view ca_path,
                               std::string_view mesh_client_ca = {},
                               std::string_view mesh_client_cert = {},
                               std::string_view mesh_client_key = {},
                               std::string_view cache_replicate_target = {});

// Kept although every type now has a handshake: the next role added to the enum
// starts out without one, and would otherwise silently store flags it cannot honour.
std::string tls_not_implemented_error(std::string_view option);

// The single place that knows, so the flag handler and the start gate cannot
// drift; a function rather than `true` because a fifth type starts out false.
inline bool tls_role_has_handshake(runtime_type type)
{
    return type == runtime_server || type == runtime_proxy ||
           type == runtime_client || type == runtime_cache ||
           type == runtime_storage || type == runtime_mqtt || type == runtime_mail || type == runtime_stream ||
           type == runtime_dns || type == runtime_mesh || type == runtime_sql || type == runtime_metrics ||
           type == runtime_shield;
}

// TLS context wrapper for server/client runtimes
// Uses OpenSSL BIO memory pairs for non-blocking integration with io_uring
class tls_context
{
public:
    tls_context();
    ~tls_context();

    // Initialize as server (accept connections)
    // If client_ca is non-empty, enables mTLS (mutual TLS): clients must present a valid cert
    bool init_server(std::string_view cert_path, std::string_view key_path,
                     std::string_view client_ca = {});

    // A server context answers a client whose server name `gate` admits and no other: one that names none, an
    // address, or a name not the runtime's is sent unrecognized_name before any certificate (a CA's TLS-ALPN-01 for a
    // name whose challenge is held aside). Null, or a gate not checking, answers every client as before.
    void check_names(std::shared_ptr<const socketley::net::name_gate> gate);

    // Initialize as client (connect to server)
    // If client_cert/client_key are non-empty, presents a client certificate (for mTLS)
    bool init_client(std::string_view ca_path = {},
                     std::string_view client_cert = {},
                     std::string_view client_key = {});

    // Create SSL in server mode (calls SSL_set_accept_state)
    SSL* create_ssl_server() const;

    // `expected_hostname` is required rather than a setter, because
    // SSL_VERIFY_PEER proves only that some trusted CA signed it.  It is also
    // what decides whether the session kept by remember_session is offered.
    SSL* create_ssl_client(std::string_view expected_hostname) const;

    // A client SSL that checks no certificate at all: only for opportunistic privacy (RFC 9539, DNS over TLS to an
    // authoritative server whose name the address asked does not carry), where the alternative is cleartext and a
    // failed handshake falls back to it. Never offers a kept session. Anything that must know its peer uses
    // create_ssl_client.
    SSL* create_ssl_unauthenticated() const;

    // Keep this connection's session so the next dial to the same peer resumes
    // it.  Called where the connection ends rather than where it is
    // established, because under TLS 1.3 the ticket that makes a session
    // resumable arrives after the handshake.
    void remember_session(std::string_view peer_name, SSL* ssl);

    // Accept a TLS handshake on an SSL object
    // Returns: 1 = complete, 0 = want more data, -1 = error
    static int do_handshake(SSL* ssl);

    // The inbound handshakes that failed since the last report, told once a minute is past; cheap when it is not.
    static void report_inbound_failures();

    // Read decrypted data from SSL
    // Returns bytes read, 0 = want more data, -1 = error/closed
    static int ssl_read(SSL* ssl, char* buf, int len);

    // Write data to SSL (encrypts)
    // Returns bytes written, 0 = want more data, -1 = error
    static int ssl_write(SSL* ssl, const char* buf, int len);

    // Read encrypted data from SSL's output BIO (to send via io_uring)
    // Returns bytes read, 0 = nothing pending, -1 = error
    static int bio_read_out(SSL* ssl, char* buf, int len);
    // Moves up to `max` bytes of the records waiting to be sent onto the end of `out`, and says how many: all of them
    // into an empty `out` without a copy.
    static size_t take_out(SSL* ssl, std::string& out, size_t max = SIZE_MAX);
    // Room for `n` more bytes of records, so a large write grows the buffer once rather than by doubling; a buffer
    // an out_buffer was done with is taken for it when one is large enough.
    static void reserve_out(SSL* ssl, size_t n);
    // An empty string to take records into, whose storage is kept for the next records once its last owner lets go.
    static std::shared_ptr<std::string> out_buffer();

    // Returns bytes written, 0 nothing to do, -1 fatal -- including the peer
    // exceeding max_bio_buffered, where the caller must close rather than retry.
    static int bio_write_in(SSL* ssl, const char* buf, int len);

    // The SSL reads its records from bytes lent for one feed rather than from copies taken into a memory BIO, for a
    // runtime whose read buffer stays put until the feed is over; false leaves it copying, which lend_in still serves.
    static bool read_lent(SSL* ssl);
    // [data, data + len) readable by the record layer until lend_end, behind whatever an earlier feed left; false when
    // a copying SSL refused the bytes, which is fatal as bio_write_in's refusal is.
    static bool lend_in(SSL* ssl, const char* data, size_t len);
    // What the record layer did not take is copied and kept, so the buffer can go; false when that is over
    // max_bio_buffered, where the caller must close.
    static bool lend_end(SSL* ssl);

    // Check if SSL needs to write (has pending encrypted output)
    static bool has_pending_out(SSL* ssl);

    // This side's close_notify, put behind every record already written, once and without waiting for the peer's:
    // true when one was queued, for the caller to send through its own write path before its FIN.  Under kernel TLS
    // it is a record of its own type, which kernel_step sends.
    static bool close_notify(SSL* ssl);
    // The connection ends cut short, which a close_notify would vouch for as whole: none is sent from here on.
    static void withhold_close_notify(SSL* ssl);
    // Whether close_notify() queued this side's alert, sent by now or not.
    static bool close_notify_queued(SSL* ssl);
    // Whether the peer's close_notify was read, which ends its side in order behind the records before it.
    static bool peer_closed(SSL* ssl);
    // Whether the ClientHello was turned away for a server name this side does not serve, its alert still queued.
    static bool turned_away(SSL* ssl);
    // The JA4 fingerprint of the connection's ClientHello, empty for a client connection or a hello not read yet.
    static std::string_view ja4(SSL* ssl);
    // A hello turned away for its name: its queued alert is sent on fd at once, before the caller closes it.
    static void send_refusal(SSL* ssl, int fd);
    // A connection whose client may name no server, as on a port it upgrades by STARTTLS, is not checked by the gate.
    static void leave_names(SSL* ssl);

    // ─── Kernel TLS, on a socket a runtime lends ────────────────────────────
    // start_kernel_tls changes a TLS 1.3 connection's send key and OpenSSL hands the new one to the kernel, which
    // encrypts all that is written to the socket from that point -- sendfile included -- while OpenSSL writes
    // plaintext.  The point is a mark in the stream: take_out stops at it and at every record of a type of its own,
    // and kernel_step sends what is there.  allow_kernel_tls is false when this build cannot.
    static bool allow_kernel_tls(SSL* ssl, int fd);
    // on: the kernel has the key or will at its mark; unavailable: the socket has no TLS layer, nor will any other.
    enum class kernel_switch { no, on, unavailable, failed };
    static kernel_switch start_kernel_tls(SSL* ssl);
    enum class kernel_step_result { idle, progressed, wait, failed };
    // What take_out stopped at: the key put on the socket, or a typed record sent; wait means the socket is full.
    static kernel_step_result kernel_step(SSL* ssl);
    // The kernel encrypts and no application data of OpenSSL's is waiting, so the socket may be written to directly.
    static bool kernel_ready(SSL* ssl);
    // The kernel holds this connection's send key, or will at a mark already written.
    static bool kernel_sends(SSL* ssl);
    // A runtime's switch of one connection: off for good, with `warning` said once, when the kernel has no TLS layer.
    static kernel_switch switch_to_kernel(SSL* ssl, bool& enabled, std::string_view warning);
    // What a connection whose key goes to the kernel does next, the one decision every runtime's write path asks:
    // send `out`, the records OpenSSL made before a mark (at most `max` taken); wait for room on the socket; go on,
    // nothing of OpenSSL's waiting; or end.  How the caller writes and waits stays its own.
    enum class kernel_drain { cipher, clear, wait, failed };
    static kernel_drain drain_to_kernel(SSL* ssl, std::string& out, size_t max = SIZE_MAX);
    // Connections of this server context keep what their receive key can be put on the socket by, so a runtime can
    // hand one's descriptor to another process with TLS on in the kernel both ways; false when this build cannot.
    bool keep_receive_keys();
    // The receive side could go to the kernel now: TLS 1.3, a cipher it takes, nothing read and not yet taken.
    static bool kernel_can_receive(SSL* ssl);
    // The receive key on the socket, after kernel_ready, from which the socket reads plaintext; false leaves it as it was.
    static bool kernel_receives(SSL* ssl);
    // The protocols this server context negotiates by ALPN, in its order of preference ({"h2"} for HTTP/2, {"dot"}
    // for DoT, {"postgresql"} for Postgres' direct TLS); none when empty, as a new context has. A client that lists
    // none of them is served with no protocol, or with `require` refused by the no_application_protocol alert; one
    // that lists no ALPN at all is the caller's to judge from negotiated_alpn(). False for a name ALPN cannot carry.
    bool set_alpn(std::vector<std::string> protocols, bool require = false);
    // A client's ALPN offer, in the wire's form (each protocol after its length byte), and what the server chose.
    static bool offer_alpn(SSL* ssl, std::string_view wire_list);
    static std::string_view negotiated_alpn(SSL* ssl);
    static bool negotiated_h2(SSL* ssl);
    // The system's trusted roots: OpenSSL's own default, which is where the
    // build's OPENSSLDIR says, and the bundle each common distribution keeps,
    // since a statically linked OpenSSL knows only the one it was built for.
    // 1 when any was loaded, as SSL_CTX_set_default_verify_paths answers.
    static int load_system_roots(SSL_CTX* ctx);

    // A TLS 1.2+ client context that verifies every peer against `ca_file`, or the system's roots when it is empty;
    // null with `why` naming what could not be loaded, since a context with no roots verifies nobody.
    static SSL_CTX* make_client_ctx(std::string_view ca_file, std::string& why);
    // The same, made once per CA file and made again when that file changes: a reference the caller frees, to a context
    // never changed once made, so threads share it.
    static SSL_CTX* shared_client_ctx(std::string_view ca_file, std::string& why);

    // Pins the name the peer's certificate must carry: an address literal as an iPAddress SAN and never as SNI, a
    // host name with SNI and no partial-label wildcard; false leaves `ssl` unusable, never half-verified.
    static bool pin_peer_name(SSL* ssl, std::string_view name);

    // Free an SSL connection
    static void free_ssl(SSL* ssl);
    // The name the client asked for in its handshake (SNI), or nullptr.
    static const char* server_name(const SSL* ssl);

    // Whether the certificate the peer presented names `name` (a DNS name or an
    // IP address), for a server that learns whom to expect only from what the
    // peer says after the handshake.
    static bool peer_name_matches(SSL* ssl, std::string_view name);
    // Whether this side's own certificate names the DNS name `name` (wildcards whole labels only): a server handed a
    // connection asks it of the name the ClientHello asked for before it answers for that name.
    bool certificate_names(std::string_view name) const;
    // The common name of a client certificate the handshake verified, empty without one: who an mTLS client is.
    static std::string peer_principal(SSL* ssl);
    // The verified client certificate's subject in RFC 2253's form (CN=…,OU=…,O=…), empty when there is none.
    static std::string peer_dn(SSL* ssl);
    // Whether the verified client certificate names `user`, as Postgres' cert method asks: its common name, or one
    // of its subjectAltName entries (DNS, email, URI), equal byte for byte.
    static bool peer_names_user(SSL* ssl, std::string_view user);
    // RFC 5929's tls-server-end-point, SCRAM-*-PLUS's channel binding: the hash of this side's own certificate (a
    // server's) under the hash its signature uses, SHA-256 for MD5 and SHA-1; empty for a certificate whose signature
    // names no hash (Ed25519), which so offers no binding, as Postgres and libpq have it.
    static std::string server_end_point_hash(SSL* ssl);
    // The same of the peer's certificate, what a client binds to.
    static std::string peer_end_point_hash(SSL* ssl);
    // A context with --ca requires every client's certificate; on this connection one is asked for, and checked when
    // given, but a client without one is let through as no one (a protocol that names its clients otherwise too).
    static void client_cert_optional(SSL* ssl);

    bool is_initialized() const { return m_ctx != nullptr; }
    // The context itself, for a server whose transport is not this wrapper's -- QUIC, which takes OpenSSL's own
    // and still wants the certificate kept current and the client CA asked for, as init_server sets them up.
    SSL_CTX* native() const { return m_ctx; }

    // A server context's certificate chain and key taken again from their files, for handshakes from now on; false,
    // and the old ones kept, when they do not load or do not match.
    bool reload_cert(std::string_view cert_path, std::string_view key_path);

    // OpenSSL bounds a memory BIO nowhere, so without this a peer that never
    // completes a handshake is an unmetered allocator.
    static constexpr long max_bio_buffered = 512 * 1024;
    // Records the peer made this side write (key updates, alerts) that may wait unsent before the connection ends.
    static constexpr size_t max_unasked_out = 64 * 1024;

private:
    // Not public: an SSL built here has no expected peer name attached, which
    // is precisely the mistake create_ssl_client exists to make impossible.
    SSL* create_ssl() const;

    SSL_CTX* m_ctx = nullptr;
    bool     m_receive_keys = false;

    // One session and the name it was taken from.  A resumed handshake carries
    // no certificate, so nothing re-checks the name create_ssl_client pins --
    // which makes the name the key, and a session from any other peer one this
    // context must never offer.
    SSL_SESSION* m_saved_session = nullptr;
    std::string  m_saved_peer;
};
