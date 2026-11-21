// Fuzz target: what a mesh coordination and its nodes read of each other inside socketley-mesh/1
// (socketley/runtime/mesh/mesh_wire.h): a node's hello, the coordination's welcome, a netmap and a report, as TLV, and
// the stream messages they arrive in.  A node reads a netmap from the coordination it pinned; the coordination reads a
// hello and reports from any node of its network, so these are the bytes a member's machine controls.
//
// The first input byte picks what the rest is read as (mod 5), the second how the stream is cut (0 whole).
//
// Properties checked, beyond "did it crash":
//   * a message read is written again to bytes that read back to the same message;
//   * the stream reader gives the same messages whole, cut, or a byte at a time, and holds at most one message;
//   * every address read has the family and the length its field says.
//
// WHAT THIS TARGET DOES NOT COVER: the Noise records the messages are sealed in (fuzz_noise.cpp) and the frames of the
// multiplexed link (fuzz_tunnel_mux.cpp).

#include "fuzz_common.h"
#include "runtime/mesh/mesh_wire.h"

#include <string>
#include <utility>
#include <vector>

namespace ms = socketley::mesh;

namespace
{

template <class M>
void round_trip(std::string_view b, const char* what)
{
    M m;
    if (!ms::decode(b, m))
        return;
    const std::string once = ms::encode(m);
    M again;
    FUZZ_CHECK(ms::decode(once, again), what);
    FUZZ_CHECK(ms::encode(again) == once, what);
}

std::vector<std::pair<int, std::string>> read_stream(std::string_view b, size_t piece, bool& ok)
{
    ms::message_reader r;
    std::vector<std::pair<int, std::string>> out;
    ok = true;
    const auto drain = [&] {
        ms::kind k{};
        std::string body;
        while (r.next(k, body))
            out.emplace_back(static_cast<int>(k), body);
    };
    if (piece == 0)
    {
        ok = r.feed(b);
        drain();
    }
    else
        for (size_t at = 0; at < b.size() && ok; at += piece)
        {
            ok = r.feed(b.substr(at, piece));
            drain();
            FUZZ_CHECK(r.buffered() <= 4 + ms::max_message + piece, "the reader holds more than one message");
        }
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 2 || size > 512 * 1024)
        return 0;
    const int what = data[0] % 5;
    const size_t piece = data[1];
    const std::string_view b(reinterpret_cast<const char*>(data) + 2, size - 2);
    switch (what)
    {
        case 0: round_trip<ms::hello>(b, "a hello written again read otherwise"); break;
        case 1: round_trip<ms::welcome>(b, "a welcome written again read otherwise"); break;
        case 2:
        {
            round_trip<ms::netmap>(b, "a netmap written again read otherwise");
            ms::netmap m;
            if (ms::decode(b, m))
                for (const auto& p : m.peers)
                    for (const auto& r : p.routes)
                        FUZZ_CHECK((r.family == AF_INET && r.bits <= 32) || (r.family == AF_INET6 && r.bits <= 128),
                                   "a route with no family or a length past it");
            break;
        }
        case 3: round_trip<ms::report>(b, "a report written again read otherwise"); break;
        default:
        {
            bool ok_whole = false, ok_cut = false;
            const auto whole = read_stream(b, 0, ok_whole);
            const auto cut = read_stream(b, piece, ok_cut);
            // A length past the limit stops either reader as soon as it is whole, after the same messages.
            FUZZ_CHECK(whole == cut || !ok_whole || !ok_cut, "the same stream gave other messages when cut");
            if (b.size() <= 4096)
            {
                bool ok_one = false;
                const auto one = read_stream(b, 1, ok_one);
                FUZZ_CHECK(one == whole || !ok_whole || !ok_one, "fed a byte at a time the stream gave other messages");
            }
            break;
        }
    }
    return 0;
}
