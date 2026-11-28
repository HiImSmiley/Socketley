// Fuzz target: DNS over QUIC's reading of a client's streams (socketley/shared/dns/doq.cpp).
//
// The input is a client's stream events, each [stream id low byte][flags][length][bytes]: the bytes arrive on that
// stream (bit 0 of flags its end, bit 1 a stream the server would never see opened by a client, bit 2 the peer's
// reset). Every question complete is answered at once with an answer as long as it, and what the server has to send
// is taken a few bytes at a time as QUIC would. Properties: no crash, no read past what arrived; what goes out on a
// stream is a two-byte length and that many bytes with ID 0; a protocol error ends the connection with code 2 and
// nothing is read after it.
#include "fuzz_common.h"
// Without QUIC's libraries (scripts/build-thirdparty.sh http3) doq.cpp is its stub, with no connection to read
// streams on: the target builds, and takes every input as read.
#if SOCKETLEY_HTTP3
#include "shared/dns/doq.cpp"

#include <cstring>

namespace q = socketley::quic;

// What doq.cpp reaches of the QUIC endpoint and of TLS, as the endpoint would answer, without sockets or keys.
namespace socketley::quic
{
conn::~conn() { app.reset(); }
void touch(conn&) {}
int fail(conn& c, uint64_t code)
{
    if (c.err.error_code == 0)
        c.err.error_code = code;
    c.dead = true;
    return NGTCP2_ERR_CALLBACK_FAILURE;
}
endpoint_ptr open(const options&, app&, event_loop&, std::string&) { return {}; }
bool owns(const endpoint&, const io_request*) { return false; }
void completion(endpoint&, io_request*, int) {}
void flush(endpoint&) {}
void stop(endpoint&) {}
size_t open_conns(const endpoint&) { return 0; }
counters counted(const endpoint&) { return {}; }
void endpoint_free::operator()(endpoint*) const {}
endpoint_ptr open_client(const options&, app&, event_loop&, std::string&) { return {}; }
std::shared_ptr<conn> dial(endpoint&, const sockaddr_storage&, socklen_t, const std::string&, std::string&) { return {}; }
std::shared_ptr<conn> dial_unauthenticated(endpoint&, const sockaddr_storage&, socklen_t, std::string&) { return {}; }
// As the endpoint's inside ngtcp2's read: the code kept and the connection marked closing, closed once the read is over.
void close(conn& c, uint64_t code)
{
    c.err.error_code = code;
    c.closing = true;
}
uint64_t now_ns() { return 0; }
}   // namespace socketley::quic
const char* tls_context::server_name(const SSL*) { return "k7m2q9x4w8r3t6y5u1i0o2p4a6.resolver.lab"; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size > 65536 * 3)
        return 0;
    size_t answered = 0;
    socketley::dns::doq_server srv([&](const socketley::dns::doq_server::question& qn,
                                       socketley::dns::doq_server::answer_fn answer) {
        FUZZ_CHECK(qn.len >= 12 && qn.msg[0] == 0 && qn.msg[1] == 0, "a question is whole and its ID 0");
        FUZZ_CHECK(qn.device == "k7m2q9x4w8r3t6y5u1i0o2p4a6", "the device is SNI's first label");
        ++answered;
        std::string a(reinterpret_cast<const char*>(qn.msg), qn.len);
        answer(reinterpret_cast<const uint8_t*>(a.data()), a.size());
    });
    auto& app = *srv.m;
    q::conn qc;
    // Any session: server_name() above answers for it, and the destructor above frees none.
    qc.ssl = reinterpret_cast<ssl_st*>(&qc);
    FUZZ_CHECK(app.ready(qc), "a connection's keys make its state");
    for (size_t at = 0; at + 3 <= size && !qc.dead && !qc.closing;)
    {
        const uint8_t id = data[at], flags = data[at + 1];
        const size_t len = std::min<size_t>(data[at + 2] * 16u + 1, size - at - 3);
        at += 3;
        const int64_t sid = (flags & 2) ? int64_t(id) * 4 + 2 : int64_t(id) * 4;
        if (flags & 4)
        {
            app.stopped(qc, sid);
            continue;
        }
        const int64_t took = app.data(qc, sid, data + at, len, flags & 1);
        at += len;
        // A protocol error closes the connection with DOQ_PROTOCOL_ERROR (2) and takes nothing of it.
        FUZZ_CHECK(qc.closing ? took == 0 && qc.err.error_code == 2 : took == int64_t(len),
                   "a stream's bytes taken whole, or the connection closed for a protocol error");
        // QUIC takes what the server has to send a few bytes at a time, and the stream ends with its last.
        for (int round = 0; round < 64 && !qc.dead; ++round)
        {
            int64_t s = -1;
            bool fin = false;
            q::vec v[4];
            const int64_t n = app.next(qc, s, fin, v, 4);
            if (s < 0)
                break;
            FUZZ_CHECK(n >= 0 && n <= 1, "one vector a stream");
            auto* d = static_cast<socketley::dns::dconn*>(qc.app.get());
            const auto it = d->streams.find(s);
            FUZZ_CHECK(it != d->streams.end() && it->second.out.size() >= 14, "what goes out is a stream's answer");
            const std::string& out = it->second.out;
            FUZZ_CHECK(size_t((uint8_t(out[0]) << 8) | uint8_t(out[1])) + 2 == out.size() && out[2] == 0 && out[3] == 0,
                       "an answer is its length, then a message with ID 0");
            const uint64_t take = n ? std::min<uint64_t>(v[0].len, 7) : 0;
            app.wrote(qc, s, take);
        }
    }
    (void)answered;
    return 0;
}
#else
extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t) { return 0; }
#endif   // SOCKETLEY_HTTP3
