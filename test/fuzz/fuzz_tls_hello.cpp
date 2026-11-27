// Fuzz target: what an entrance reads of a connection before any TLS library has: a ClientHello cut over records and
// reads, gathered whole (socketley/shared/net/tls_hello.h, gather and read), for the name it passes the connection on
// by. Any client on the internet sends these bytes.
//
// The first input byte is how the rest is cut into reads (0 whole); the rest is the connection's first bytes.
//
// Properties checked, beyond "did it crash":
//   * a hello gathered whole is one record read() takes, of at most the cap and five bytes;
//   * gathering a prefix never says whole where the whole input says no, and once whole every longer prefix is whole
//     with the same hello;
//   * a hello read() takes as it came is gathered whole to the same name and protocols.
//
// WHAT THIS TARGET DOES NOT COVER: the TLS handshake that follows (OpenSSL's) and the proxy's passthrough itself.

#include "fuzz_common.h"
#include "shared/net/tls_hello.h"

#include <string>

namespace th = socketley::tls_hello;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    const size_t step = data[0];
    const uint8_t* d = data + 1;
    const size_t n = size - 1;
    constexpr size_t cap = 16384;
    std::string one, first;
    const th::gathered all = th::gather(d, n, cap, one);
    th::hello h, again;
    if (all == th::gathered::whole)
    {
        FUZZ_CHECK(one.size() <= cap + 5, "a hello gathered past its cap");
    }
    // A record read() takes, of a size a record may have, holding a hello within the cap.
    const size_t rec = n >= 5 ? (size_t{d[3]} << 8) | d[4] : 0;
    const size_t len = n >= 9 ? (size_t{d[6]} << 16) | (size_t{d[7]} << 8) | d[8] : 0;
    if (th::read(d, n, h) && rec <= 16384 && len + 4 <= cap)
    {
        FUZZ_CHECK(all == th::gathered::whole, "a hello read() takes not gathered whole");
        if (all == th::gathered::whole)
        {
            FUZZ_CHECK(th::read(reinterpret_cast<const uint8_t*>(one.data()), one.size(), again), "gathered not read");
            FUZZ_CHECK(again.sni == h.sni && again.h2 == h.h2 && again.acme == h.acme, "gathered to another hello");
        }
    }
    // The connection's bytes arriving a piece at a time: the answer only moves from more to one of the others.
    if (step)
    {
        bool was_whole = false;
        for (size_t got = step; got < n + step; got += step)
        {
            const size_t k = got < n ? got : n;
            const th::gathered g = th::gather(d, k, cap, first);
            if (was_whole)
                FUZZ_CHECK(g == th::gathered::whole && first == one, "a hello gathered whole changed as more came");
            if (g == th::gathered::whole)
            {
                FUZZ_CHECK(all == th::gathered::whole, "a prefix whole where the whole input is not");
                was_whole = true;
            }
            if (g == th::gathered::no)
                FUZZ_CHECK(all == th::gathered::no, "a prefix refused where the whole input is not");
        }
    }
    return 0;
}
