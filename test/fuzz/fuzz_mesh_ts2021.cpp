// Fuzz target: what a Tailscale client's bytes meet at a mesh coordination (socketley/runtime/mesh/mesh_tailscale.h):
// the first handshake message of POST /ts2021, the records after it, and the JSON of /machine/register and
// /machine/map.
//
// The handshake message is anyone's who can reach the coordination; the records and the JSON are a machine's that
// proved a key, which is any machine with a key of the network, or none: a registration is read before it is admitted.
//
// The first input byte picks what the rest is read as (mod 4), the second how records are cut (0 whole).
//
//   mode 0  a handshake's first message
//   mode 1  records, opened with no key set, so the framing is what is read
//   mode 2  a registration
//   mode 3  a map request, and a map written for a node that carries what the request said of itself
//
// Properties checked, beyond "did it crash":
//   * a handshake nobody holding the client's key made is never taken;
//   * records give the same plaintext whole or cut, never more plaintext than bytes came, and nothing after one that
//     is not a record;
//   * what a registration or a map request gives is within the bounds its fields are held to;
//   * a map that carries a name and endpoints a client chose is JSON that reads, with that name in it once.
//
// WHAT THIS TARGET DOES NOT COVER: the HTTP/2 inside the records (fuzz_doh.cpp reads the same driver), the admission a
// registration goes through, and Noise itself (fuzz_noise.cpp).

#include "fuzz_common.h"
#include "runtime/mesh/mesh_tailscale.h"
#include "shared/json/json_doc.h"

#include <string>
#include <vector>

namespace ts = socketley::mesh::ts;
namespace noise = socketley::noise;

namespace
{

noise::keypair control_pair()
{
    noise::keypair k;
    for (size_t i = 0; i < k.priv.size(); ++i)
        k.priv[i] = static_cast<uint8_t>(i + 1);
    noise::public_of(k.priv, k.pub);
    return k;
}

bool open_cut(std::string_view b, size_t piece, std::string& plain)
{
    ts::records r;
    if (piece == 0)
        return r.open(b, plain);
    for (size_t at = 0; at < b.size(); at += piece)
        if (!r.open(b.substr(at, piece), plain))
            return false;
    return true;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 2 || size > 256 * 1024)
        return 0;
    const int what = data[0] % 4;
    const size_t piece = data[1];
    const std::string_view b(reinterpret_cast<const char*>(data) + 2, size - 2);
    switch (what)
    {
        case 0:
        {
            static const noise::keypair control = control_pair();
            ts::accepted a;
            // The fuzzer holds no private key whose public half the message seals, so none it writes is taken.
            FUZZ_CHECK(!ts::accept(control, b, a), "a handshake nobody made was taken");
            break;
        }
        case 1:
        {
            std::string whole, cut;
            const bool ok_whole = open_cut(b, 0, whole);
            const bool ok_cut = open_cut(b, piece, cut);
            FUZZ_CHECK(ok_whole == ok_cut, "records read otherwise when cut");
            FUZZ_CHECK(!ok_whole || whole == cut, "records gave other plaintext when cut");
            FUZZ_CHECK(whole.size() <= b.size() && cut.size() <= b.size(), "more plaintext than bytes");
            break;
        }
        case 2:
        {
            ts::register_request r;
            if (!ts::parse(b, r))
                break;
            FUZZ_CHECK(r.auth_key.size() <= 512 && r.followup.size() <= 512, "a credential longer than it is held to");
            FUZZ_CHECK(r.hostname.size() <= 255 && r.os.size() <= 64, "a name longer than it is held to");
            FUZZ_CHECK(r.tags.size() <= 32 && r.routes.size() <= 64, "more tags or routes than are held");
            for (const std::string& t : r.tags)
                FUZZ_CHECK(t.size() <= 64, "a tag longer than it is held to");
            break;
        }
        default:
        {
            ts::map_request m;
            if (!ts::parse(b, m))
                break;
            FUZZ_CHECK(m.endpoints.size() <= 32 && m.routes.size() <= 64, "more endpoints or routes than are held");
            for (const std::string& e : m.endpoints)
                FUZZ_CHECK(e.size() <= 64, "an endpoint longer than it is held to");
            // What the client said of itself goes into the map its peers are sent: it must stay one JSON document.
            ts::map_answer a;
            a.domain = "home";
            a.self.id = 1;
            a.self.name = m.hostname;
            a.self.user = m.hostname;
            a.self.endpoints = m.endpoints;
            a.self.routes = m.routes;
            a.self.key = m.node_key;
            a.self.disco = m.disco_key;
            a.peers.push_back(a.self);
            const std::string text = ts::encode(a);
            socketley::json::jvalue d;
            FUZZ_CHECK(socketley::json::json_reader(text, {.max_depth = 12, .check_utf8 = false}).document(d),
                       "a map with a client's own words in it is not JSON");
            const socketley::json::jvalue* peers = socketley::json::member(d, "Peers");
            FUZZ_CHECK(peers && peers->items.size() == 1, "a client's words made a peer more or less");
            std::string framed;
            ts::frame_map(framed, text, m.zstd);
            FUZZ_CHECK(framed.size() >= 4 + text.size(), "a framed map shorter than the map");
            break;
        }
    }
    return 0;
}
