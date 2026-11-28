// Fuzz target: the notes a mesh relay takes from its sibling shards and from the other relays of its region
// (socketley/runtime/mesh/mesh_relay_note.h): 'H', what one holds, and 'P', a packet for a node or DERP client.
// A relay of the network sends these, so one that misbehaves or is taken over can send any bytes.
//
// Properties checked, beyond "did it crash":
//   * an 'H' note never yields more ids or keys than its bytes hold, each key 32 bytes, and written again it reads
//     the same;
//   * a 'P' note's keys are 32 bytes each and its packet is what is left, all inside the note, and written again it
//     is the note itself.
//
// WHAT THIS TARGET DOES NOT COVER: what the relay does with a note (delivery to a link or a DERP client).

#include "fuzz_common.h"
#include "runtime/mesh/mesh_relay_note.h"

#include <string>

namespace rn = socketley::mesh::relay_note;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 1 << 20)
        return 0;
    const std::string_view note(reinterpret_cast<const char*>(data), size);
    rn::holdings h;
    if (rn::read(note, h))
    {
        FUZZ_CHECK(size >= 9, "an 'H' note read without its shard and count");
        FUZZ_CHECK(h.links.size() * 4 + h.derp.size() * rn::key_bytes + 9 <= size, "an 'H' note gave more than its bytes hold");
        for (const auto& k : h.derp)
            FUZZ_CHECK(k.size() == rn::key_bytes, "a DERP key that is not 32 bytes");
        rn::holdings again;
        FUZZ_CHECK(rn::read(rn::write(h), again) && again.shard == h.shard && again.links == h.links &&
                       again.derp == h.derp,
                   "an 'H' note written again read otherwise");
    }
    rn::packet p;
    if (rn::read(note, p))
    {
        FUZZ_CHECK(p.to_key.size() == rn::key_bytes && p.from_key.size() == rn::key_bytes, "a key that is not 32 bytes");
        FUZZ_CHECK(p.bytes.data() >= note.data() && p.bytes.data() + p.bytes.size() == note.data() + note.size(),
                   "a packet that is not the rest of its note");
        FUZZ_CHECK(rn::write(p.to_id, p.to_key, p.from_id, p.from_key, p.bytes) == note, "a 'P' note written again otherwise");
    }
    return 0;
}
