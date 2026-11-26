// Fuzz target: multicast DNS (socketley/shared/net/mdns.cpp) over packets from the link, which anyone on it may send.
//
//   mode 0  the rest is a question to the responder: reply() over it, as a multicast and as a legacy (one-shot) querier
//   mode 1  the rest is an answer a one-shot querier is handed: take_answer() for a .local name and for ANY
//
// What must hold beside no report from the sanitizers: a reply reads back whole (header counts and records, as
// record_reader walks it), a legacy reply carries the question's ID, a multicast one ID 0; and every record
// take_answer() keeps is of the name asked, with a TTL of 10 s at most and data that reads without its packet.

#include <cstring>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "shared/dns/wire.h"
#include "shared/net/mdns.h"

namespace
{

namespace dn = socketley::dns;
namespace md = socketley::mdns;

md::responder& responder()
{
    static md::responder* r = [] {
        auto* x = new md::responder();
        x->set_identity("nas", {{2, 0x0132fa0a}});
        md::service s;
        s.instance = "files on nas";
        s.type = "_webdav._tcp";
        s.port = 8080;
        s.txt = {"path=/"};
        md::service t = s;
        t.instance = "broker on nas";
        t.type = "_mqtt._tcp";
        t.port = 1883;
        t.txt = {};
        x->set_services({s, t});
        return x;
    }();
    return *r;
}

void check_reply(const std::string& m, const uint8_t* q, bool legacy)
{
    if (m.empty())
        return;
    FUZZ_CHECK(m.size() >= dn::header_len, "a reply shorter than a header");
    const auto* b = reinterpret_cast<const uint8_t*>(m.data());
    FUZZ_CHECK((b[2] & 0x84) == 0x84, "a reply that is no authoritative answer");
    FUZZ_CHECK(legacy ? dn::rd16(b) == dn::rd16(q) : dn::rd16(b) == 0, "a reply under the wrong ID");
    dn::record_reader rr(b, m.size());
    FUZZ_CHECK(rr.ok(), "a reply whose questions do not read");
    dn::record_view v;
    uint16_t n = 0;
    while (rr.next(v))
        ++n;
    FUZZ_CHECK(!rr.cut(), "a reply cut inside a record");
    FUZZ_CHECK(n == dn::rd16(b + 6), "a reply whose answer count is not its records");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::current_data() = data;
    if (size < 1)
        return 0;
    const uint8_t mode = data[0] % 2;
    std::vector<uint8_t> rest(data + 1, data + size);   // its own buffer, so a read past it is the sanitizer's
    if (mode == 0)
    {
        for (const bool legacy : {false, true})
        {
            bool unicast = false;
            const std::string m = responder().reply(rest.data(), rest.size(), legacy, unicast);
            if (legacy)
                FUZZ_CHECK(unicast || m.empty(), "a legacy querier answered by multicast");
            check_reply(m, rest.data(), legacy);
        }
        return 0;
    }
    static const std::string name = std::string("\x07printer\x05local\x00", 15);
    for (const uint16_t qtype : {dn::type::A, dn::type::ANY})
    {
        std::vector<md::record> out;
        md::take_answer(rest.data(), rest.size(), name, qtype, out);
        for (const auto& r : out)
        {
            FUZZ_CHECK(r.owner == name, "a record of another name kept");
            FUZZ_CHECK(r.ttl <= 10, "a TTL past 10 s kept");
            FUZZ_CHECK(qtype == dn::type::ANY || r.type == qtype, "a record of another type kept");
            // Its data stands alone: no pointer into the packet it came in, which the client's answer is not.
            std::string again;
            const auto* d = reinterpret_cast<const uint8_t*>(r.rdata.data());
            FUZZ_CHECK(r.rdata.size() <= 0xFFFF &&
                           dn::expand_rdata(d, r.rdata.size(), r.type, 0, static_cast<uint16_t>(r.rdata.size()), again) &&
                           again == r.rdata,
                       "a record kept whose data does not read alone");
        }
    }
    return 0;
}
