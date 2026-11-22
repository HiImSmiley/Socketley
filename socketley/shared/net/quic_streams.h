#pragma once
// Raw QUIC streams for an application that speaks bytes rather than HTTP/3 or DoQ (resolver_P90 6.19, share_P76 5.3):
// SMB over QUIC, a relay, anything framed on a stream as it is on TCP. quic::streams is the quic::app (quic_conn.h)
// that keeps the streams' books -- what was written and is not acknowledged yet (QUIC sends a lost packet's bytes
// again from it), what the flow control holds back, the FIN after the last byte, the window given back as the user
// takes the bytes -- and tells a stream_user what happens in a few plain calls.
//
//   - read: data() hands a stream's bytes; what the user returns is given back to the peer's window at once, the rest
//     stays owed until give() -- so a user that cannot take more holds the peer as a TCP reader does.
//   - write: write() queues bytes on a stream; full() past `high_water` unacknowledged bytes, writable() once they are
//     back under half of it, drained() when every byte written is acknowledged -- backpressure per stream.
//   - finish() ends a stream after what was queued, reset() ends it both ways with the application's code, open()
//     opens one of this side's, quic::close() (quic_conn.h) ends the connection.
//   - which of the peer's streams are taken: those both ways, at most `max_peer_bidi` open at once (0: the
//     endpoint's bound), one way only with `peer_uni`; any other is stopped with `refuse_code`.
//
// The user keeps its own state of a connection with set_state()/state_of(), freed before the connection's QUIC state.
// 0-RTT is the endpoint's to refuse; an application on raw streams never sees early data.
#if SOCKETLEY_HTTP3

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <string>

#include "quic_conn.h"

namespace socketley::quic
{

class stream_user
{
public:
    virtual ~stream_user() = default;
    // A connection whose keys are in; false closes it.
    virtual bool opened(conn& c) = 0;
    // Bytes of `sid`, `fin` with its last: how many bytes the windows get back now (these and any owed before); the
    // rest is owed until give().
    virtual size_t data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin) = 0;
    // The peer reset `sid` or asked this side to stop sending on it; nothing more is written there.
    virtual void reset(conn& c, int64_t sid) { (void)c; (void)sid; }
    // What was written on `sid` is back under half of high_water: more may be written.
    virtual void writable(conn& c, int64_t sid) { (void)c; (void)sid; }
    // Every byte written on `sid` is acknowledged.
    virtual void drained(conn& c, int64_t sid) { (void)c; (void)sid; }
    // `sid` is over both ways.
    virtual void stream_closed(conn& c, int64_t sid) { (void)c; (void)sid; }
    // This side may open more streams (a client's limit went up).
    virtual void more_streams(conn& c) { (void)c; }
    // The connection goes and its streams with it; the user's state of it is freed after this.
    virtual void closed(conn& c) = 0;
};

struct stream_options
{
    std::string alpn;
    // The peer's streams both ways taken at once; 0 for as many as the endpoint allows (options::max_streams).
    size_t max_peer_bidi{0};
    // Whether the peer's one-way streams are taken.
    bool peer_uni{false};
    // The code a stream not taken is stopped with, and the one a stop closes every connection with.
    uint64_t refuse_code{1};
    uint64_t no_error{0};
    // Bytes written on a stream and not acknowledged past which full() holds.
    size_t high_water{4u << 20};
};

class streams final : public app
{
public:
    streams(stream_user& u, stream_options o);

    // Writing. False when the stream is not one of the connection's or its write side is over (finished, reset, or
    // shut by the peer); the bytes are then not taken.
    bool write(conn& c, int64_t sid, std::string bytes);
    // Whether `sid` holds high_water or more unacknowledged, and how much it holds.
    bool full(const conn& c, int64_t sid) const;
    size_t unacked(const conn& c, int64_t sid) const;
    // The FIN after what was queued.
    void finish(conn& c, int64_t sid);
    // Both ways ended with `code` (RESET_STREAM and STOP_SENDING).
    void reset(conn& c, int64_t sid, uint64_t code);
    // `n` bytes of `sid` data() kept owed, given back to the peer's windows.
    void give(conn& c, int64_t sid, size_t n);
    // A stream both ways of this side's; -1 when the peer allows none more now (more_streams() says when).
    int64_t open(conn& c);
    // The streams the connection has open.
    size_t open_count(const conn& c) const;

    // The user's state of a connection.
    static void set_state(conn& c, std::unique_ptr<app_conn> s);
    static app_conn* state_of(const conn& c);

    // quic::app
    std::string_view alpn() const override { return m_o.alpn; }
    bool ready(conn& c) override;
    int64_t data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin) override;
    int acked(conn& c, int64_t sid, uint64_t n) override;
    int closed(conn& c, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx) override;
    int stopped(conn& c, int64_t sid) override;
    void more_streams(conn& c, uint64_t max_bidi) override;
    int unblocked(conn& c, int64_t sid) override;
    int64_t next(conn& c, int64_t& sid, bool& fin, vec* v, size_t n) override;
    void blocked(conn& c, int64_t sid) override;
    void shut_write(conn& c, int64_t sid) override;
    int wrote(conn& c, int64_t sid, uint64_t n) override;
    bool open_streams(const conn& c) const override;
    void gone(conn& c) override;
    uint64_t no_error() const override { return m_o.no_error; }

    struct counters
    {
        uint64_t conns{0}, streams{0}, refused{0}, resets{0}, bytes_in{0}, bytes_out{0};
    };
    const counters& counted() const { return m_c; }

private:
    struct stream
    {
        // Written bytes, whole writes: `given` of them handed to QUIC, `acked` of the front one acknowledged.
        std::deque<std::string> tx;
        uint64_t queued{0}, given{0}, acked{0};
        bool fin_queued{false}, fin_sent{false};
        bool blocked{false}, shut{false}, stopped{false};
        bool peer{false};
        bool was_full{false};
    };
    struct sconn;

    static sconn* of(const conn& c);
    stream* find(const conn& c, int64_t sid) const;
    // Whether `sid` is a stream the peer opened, and one both ways.
    static bool peer_stream(const conn& c, int64_t sid);

    stream_user& m_u;
    stream_options m_o;
    counters m_c;
};

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
