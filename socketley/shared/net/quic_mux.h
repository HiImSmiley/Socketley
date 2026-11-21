#pragma once
// Two applications on one QUIC endpoint, each by its own ALPN: storage's HTTP/3 and its SMB (share_P76 5.3 point 2)
// share a UDP port and a certificate. TLS picks the ALPN of a connection from the client's offer, and every event of
// that connection goes to the application of that ALPN; a connection with none chosen yet is the first's.
#if SOCKETLEY_HTTP3

#include "quic_conn.h"

namespace socketley::quic
{

class mux final : public app
{
public:
    // `first` is the one the endpoint's counters and bytes are told to, as an endpoint of its own would.
    mux(app& first, app& second) : m_first(first), m_second(second) {}

    std::string_view alpn() const override { return m_first.alpn(); }
    bool speaks(std::string_view proto) const override { return m_first.speaks(proto) || m_second.speaks(proto); }

    bool ready(conn& c) override { return of(c).ready(c); }
    int64_t data(conn& c, int64_t sid, const uint8_t* d, size_t n, bool fin) override
    {
        return of(c).data(c, sid, d, n, fin);
    }
    int acked(conn& c, int64_t sid, uint64_t n) override { return of(c).acked(c, sid, n); }
    int closed(conn& c, int64_t sid, bool rx_set, uint64_t rx, bool tx_set, uint64_t tx) override
    {
        return of(c).closed(c, sid, rx_set, rx, tx_set, tx);
    }
    int stopped(conn& c, int64_t sid) override { return of(c).stopped(c, sid); }
    void more_streams(conn& c, uint64_t max_bidi) override { of(c).more_streams(c, max_bidi); }
    int unblocked(conn& c, int64_t sid) override { return of(c).unblocked(c, sid); }
    int64_t next(conn& c, int64_t& sid, bool& fin, vec* v, size_t n) override { return of(c).next(c, sid, fin, v, n); }
    void blocked(conn& c, int64_t sid) override { of(c).blocked(c, sid); }
    void shut_write(conn& c, int64_t sid) override { of(c).shut_write(c, sid); }
    int wrote(conn& c, int64_t sid, uint64_t n) override { return of(c).wrote(c, sid, n); }
    void written(conn& c) override { of(c).written(c); }
    bool open_streams(const conn& c) const override { return of(c).open_streams(c); }
    void gone(conn& c) override { of(c).gone(c); }
    uint64_t no_error() const override { return m_first.no_error(); }
    uint64_t no_error_of(const conn& c) const override { return of(c).no_error_of(c); }

    void opened() override { m_first.opened(); }
    void retry_sent() override { m_first.retry_sent(); }
    void forwarded() override { m_first.forwarded(); }
    void sent(size_t n) override { m_first.sent(n); }

private:
    app& m_first;
    app& m_second;
    // The application of the ALPN TLS chose for `c`.
    app& of(const conn& c) const;
};

}   // namespace socketley::quic

#endif   // SOCKETLEY_HTTP3
