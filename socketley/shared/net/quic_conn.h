#pragma once
// A QUIC connection as an application on it sees one (quic_endpoint.h): ngtcp2's connection, its TLS session, the
// path its packets come by, and the slot an application keeps its own state of the connection in. The packets, the
// timers and the connection IDs are the endpoint's, and an application never reaches them; what it decides -- the
// bytes of a stream, its end, its reset -- goes through ngtcp2's stream calls on `q` and through touch().
#if SOCKETLEY_HTTP3

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <sys/socket.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>

struct ssl_st;

namespace socketley::quic
{

struct endpoint;

// What an application keeps of one connection: freed before the connection's own QUIC and TLS state.
struct app_conn
{
    virtual ~app_conn() = default;
};

struct conn : std::enable_shared_from_this<conn>
{
    endpoint*      ep{nullptr};
    ngtcp2_conn*   q{nullptr};
    ngtcp2_crypto_ossl_ctx* octx{nullptr};
    ssl_st*        ssl{nullptr};
    ngtcp2_crypto_conn_ref ref{};
    sockaddr_storage local{}, remote{};
    socklen_t      local_len{0}, remote_len{0};
    std::vector<std::string> cids;
    ngtcp2_ccerr   err{};
    bool           dead{false};
    bool           dirty{false};
    // Closed by its application inside ngtcp2's read, and closed once the read returns: ngtcp2 processes the 1-RTT
    // packets it held back before it lets go of the handshake's keys, and a close written then went in a Handshake
    // packet too, as a transport APPLICATION_ERROR a client may read first.
    bool           closing{false};
    // The peer as text, for a log; its address itself stays in `remote`.
    std::string    peer;
    // The client address it is counted under, as it opened -- and whether it is counted there yet.  Only from the
    // moment that address is proven: a Retry token this side gave to it, or a handshake that finished, which needs
    // this side's answers to have reached it.  An Initial costs nothing to send with someone else's address, and one
    // counted as it came let a forger fill a victim's share with handshakes he never meant to finish.
    std::string    addr;
    bool           counted{false};
    // A connection this side dialled: its own socket, connected to the server.
    int            fd{-1};
    // The application's state of this connection, made when its keys are in (app::ready).
    std::unique_ptr<app_conn> app;

    ~conn();
};

// A vector of bytes as ngtcp2 and nghttp3 both lay one out.
struct vec
{
    uint8_t* base;
    size_t   len;
};

// What an application of an endpoint answers for its connections: a stream's bytes in, the bytes of its streams out,
// and the stream events between. A callback's int is 0, or an ngtcp2 error that ends the connection, an application's
// code set in `err` first (fail()).
class app
{
public:
    virtual ~app() = default;
    // The ALPN the application is spoken under, as TLS's wire form spells one protocol: "h3", "doq".
    virtual std::string_view alpn() const = 0;
    // Whether a client's offer of `proto` is taken: alpn() alone, unless the application is several (quic_mux.h).
    virtual bool speaks(std::string_view proto) const { return proto == alpn(); }
    // The keys for application data are in; false ends the connection.
    virtual bool ready(conn& c) = 0;
    // A stream's bytes, `fin` with its last; how many of them the windows are given back now, or -1 to end the
    // connection.
    virtual int64_t data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin) = 0;
    virtual int acked(conn& c, int64_t sid, uint64_t n) = 0;
    // The stream is over in both directions, with the application codes each side gave when `*_set`.
    virtual int closed(conn& c, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx) = 0;
    // The peer reset the stream or asked this side to stop sending on it.
    virtual int stopped(conn& c, int64_t sid) = 0;
    virtual void more_streams(conn& c, uint64_t max_bidi) { (void)c; (void)max_bidi; }
    // A stream's flow control lets more of it go.
    virtual int unblocked(conn& c, int64_t sid) = 0;
    // The bytes for the next packet: how many vectors of `v` it filled, its stream in `sid` (-1 for none) and `fin`
    // for its end; -1 to end the connection.
    virtual int64_t next(conn& c, int64_t& sid, bool& fin, vec* v, size_t n) = 0;
    // What QUIC said of what next() gave: the stream's flow control is full, its write side is shut, or `n` bytes went.
    virtual void blocked(conn& c, int64_t sid) = 0;
    virtual void shut_write(conn& c, int64_t sid) = 0;
    virtual int wrote(conn& c, int64_t sid, uint64_t n) = 0;
    // A write of the connection is done, for what an application does once its bytes have all been taken.
    virtual void written(conn& c) { (void)c; }
    // Whether a stream is open, which keeps the connection alive past the idle timeout with PINGs.
    virtual bool open_streams(const conn& c) const = 0;
    // The connection is going, its streams with it: the application lets go of what it kept of them.
    virtual void gone(conn& c) = 0;
    // The application's code for "no error", which a stop closes every connection with.
    virtual uint64_t no_error() const = 0;
    // The code a stop closes this connection with: no_error(), unless the application is several.
    virtual uint64_t no_error_of(const conn& c) const { (void)c; return no_error(); }

    // The runtime's counters, which differ in name and place per runtime.
    virtual void opened() {}
    virtual void retry_sent() {}
    virtual void forwarded() {}
    virtual void sent(size_t n) { (void)n; }
};

// The connection has something to write: it is written at the end of the turn, or of the read under way.
void touch(conn& c);
// The connection ends with the application's `code`, the callback that says so answering NGTCP2_ERR_CALLBACK_FAILURE.
int fail(conn& c, uint64_t code);
// The endpoint's application.
app& app_of(const conn& c);
// The connection ended with the application's `code`, its peer told.
void close(conn& c, uint64_t code);
// The bound of a request head this endpoint was opened with (options::max_head).
size_t max_head_of(const conn& c);
// The longest an application asks for a monotonic time ngtcp2 and nghttp3 take, in nanoseconds.
uint64_t now_ns();
// Random bytes for an application's own calls, of the generator its keys come from.
void random(uint8_t* dest, size_t len);

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
