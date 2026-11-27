// Fuzz target: what a DERP client's bytes meet at a mesh relay's DERP front (socketley/shared/net/derp_server.h) and
// what a disco packet's bytes meet at a node (socketley/runtime/mesh/mesh_disco.h).
//
// A relay's DERP front is reached by anyone who can open a connection to it: every frame before the client has
// proved a key is a stranger's. A disco packet arrives on a node's WireGuard port from any address.
//
// The first input byte picks what the rest is read as (mod 3), the second how a stream is cut (0 whole).
//
//   mode 0  a DERP client's stream at a server session
//   mode 1  a disco packet: who it says it is from, and opened with a key the fuzzer does not hold
//   mode 2  a disco message's plaintext
//
// Properties checked, beyond "did it crash":
//   * a session is ready only once its client was admitted, takes a packet only once ready, and what it does is the
//     same whole or cut;
//   * a session that broke the protocol takes nothing after;
//   * no packet the fuzzer wrote opens under a key it does not hold;
//   * a disco plaintext that reads is written again to one that reads the same.
//
// WHAT THIS TARGET DOES NOT COVER: the box a client's info is sealed in beyond its refusal (fuzz_noise.cpp reads the
// primitives), and the relay's forwarding between sessions.

#include "fuzz_common.h"
#include "runtime/mesh/mesh_disco.h"
#include "shared/net/derp_server.h"

#include <string>
#include <vector>

namespace derp = socketley::derp;
namespace disco = socketley::mesh::disco;
namespace noise = socketley::noise;

namespace
{

noise::keypair pair_of(uint8_t seed)
{
    noise::keypair k;
    for (size_t i = 0; i < k.priv.size(); ++i)
        k.priv[i] = static_cast<uint8_t>(seed + i);
    noise::public_of(k.priv, k.pub);
    return k;
}

struct tally final : derp::server_events
{
    size_t admitted{0}, packets{0}, bytes{0};
    bool packet_before_ready{false};
    const derp::server_session* s{nullptr};
    bool derp_admit(derp::server_session&) override
    {
        ++admitted;
        return true;
    }
    void derp_packet(derp::server_session& from, const noise::key&, std::string_view b) override
    {
        if (!from.ready())
            packet_before_ready = true;
        ++packets;
        bytes += b.size();
    }
};

struct run
{
    bool ok{true};
    bool ready{false};
    size_t admitted{0}, packets{0}, bytes{0};
    std::string out;
};

run drive(const noise::keypair& server, std::string_view b, size_t piece)
{
    tally t;
    derp::server_session s(server, t);
    run r;
    s.begin(r.out);
    for (size_t at = 0; at < b.size() && r.ok; at += piece ? piece : b.size())
    {
        r.ok = s.feed(b.substr(at, piece ? piece : b.size()), r.out);
        FUZZ_CHECK(!t.packet_before_ready, "a packet was taken from a client that proved no key");
        FUZZ_CHECK(!s.ready() || t.admitted == 1, "a session is ready that nobody admitted");
    }
    if (!r.ok)
    {
        const size_t before = t.packets;
        std::string more;
        FUZZ_CHECK(!s.feed(b, more) && t.packets == before, "a session that broke the protocol went on");
    }
    r.ready = s.ready();
    r.admitted = t.admitted;
    r.packets = t.packets;
    r.bytes = t.bytes;
    return r;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 2 || size > 256 * 1024)
        return 0;
    static const noise::keypair mine = pair_of(3);
    const int what = data[0] % 3;
    const size_t piece = data[1];
    const std::string_view b(reinterpret_cast<const char*>(data) + 2, size - 2);
    switch (what)
    {
        case 0:
        {
            const run whole = drive(mine, b, 0), cut = drive(mine, b, piece);
            FUZZ_CHECK(whole.ok == cut.ok && whole.ready == cut.ready, "a DERP stream read otherwise when cut");
            // What it answers holds a nonce of its own each time, so the answers are not compared.
            FUZZ_CHECK(!whole.ok || (whole.packets == cut.packets && whole.bytes == cut.bytes),
                       "a DERP stream gave other packets when cut");
            break;
        }
        case 1:
        {
            noise::key sender{};
            disco::message m;
            const bool named = disco::sender_of(b, sender);
            FUZZ_CHECK(!named || b.size() >= disco::header_bytes, "a sender read from a packet too short to name one");
            FUZZ_CHECK(!disco::open(mine, b, sender, m), "a disco packet nobody sealed for this key opened");
            std::array<uint8_t, 8> session{};
            FUZZ_CHECK(!disco::open_bind(mine, b, sender, session), "a bind nobody sealed for this key opened");
            break;
        }
        default:
        {
            disco::message m;
            if (!disco::parse(b, m))
                break;
            const std::string once = disco::payload(m);
            disco::message again;
            FUZZ_CHECK(disco::parse(once, again), "a disco message written again does not read");
            FUZZ_CHECK(disco::payload(again) == once, "a disco message written again read otherwise");
            break;
        }
    }
    return 0;
}
