// Fuzz target: WS-Discovery (shared/net/wsd) as anyone on the LAN speaks to it -- a datagram on UDP 3702 or the body
// of a SOAP POST on 5357, read by `parse`, and the answers made of what it read.
//
// Properties checked, beyond "did it crash":
//   * what parse reads is bounded: an action with no '/', a MessageID of 1 to 256 bytes, nothing longer than the input;
//   * an answer echoes the asker's MessageID (RelatesTo), its address and the names given escaped: the answer has as
//     many elements as one made of plain values, so no value adds markup;
//   * every answer reads back with its own action and a MessageID of its own (urn:uuid:), not the asker's.

#include "fuzz_common.h"
#include "shared/net/wsd.h"

#include <algorithm>
#include <string>
#include <string_view>

using namespace socketley;

namespace
{

size_t tags(std::string_view s)
{
    return static_cast<size_t>(std::count(s.begin(), s.end(), '<'));
}

void answer_reads_back(const std::string& reply, std::string_view action, const std::string& plain)
{
    wsd::asked back;
    FUZZ_CHECK(wsd::parse(reply, back), "an answer of ours does not parse");
    FUZZ_CHECK(back.action == action, "an answer of ours reads back as another action");
    FUZZ_CHECK(back.message_id.rfind("urn:uuid:", 0) == 0, "an answer's MessageID is not its own");
    FUZZ_CHECK(tags(reply) == tags(plain), "a value echoed into an answer added markup");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 70000)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    wsd::asked q;
    if (!wsd::parse(in, q))
        return 0;
    FUZZ_CHECK(!q.action.empty() && q.action.find('/') == std::string::npos, "an action read with a '/' in it");
    FUZZ_CHECK(!q.message_id.empty() && q.message_id.size() <= 256, "a MessageID past its bounds");
    FUZZ_CHECK(q.action.size() <= size && q.address.size() <= size && q.types.size() <= size,
               "something read longer than the input");
    const std::string ep = "urn:uuid:00000000-0000-0000-0000-000000000001";
    // The names an operator gives and the asker's id, each where the responder puts them.
    answer_reads_back(wsd::probe_matches(ep, q.message_id, 1, 2), "ProbeMatches", wsd::probe_matches(ep, "x", 1, 2));
    answer_reads_back(wsd::resolve_matches(ep, q.message_id, q.address, 1, 2), "ResolveMatches",
                      wsd::resolve_matches(ep, "x", "x", 1, 2));
    answer_reads_back(wsd::get_response(ep, q.message_id, q.types, q.address), "GetResponse",
                      wsd::get_response(ep, "x", "x", "x"));
    return 0;
}
