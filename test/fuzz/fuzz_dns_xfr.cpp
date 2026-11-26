// Fuzz target: a zone transfer's answer as an RPZ feed's primary sends it (socketley/shared/dns/xfr_client.cpp taker,
// socketley/shared/dns/tsig.cpp verifier), which the primary -- or whoever is on the path -- writes.
//
// The input after its first byte is messages, each behind a two-byte length, handed to one taker in turn:
//
//   mode 0  unsigned: no key, every message taken as it is
//   mode 1  keyed: each message as it is, so its TSIG (if any) is the input's own
//   mode 2  keyed: the first message signed here after the request's MAC (sign_response over its bytes), so the walk
//           behind a verified MAC is reached, unless the length's top bit says not; the later ones as they are
//
// What must hold beside no report from the sanitizers: nothing is taken after done or failed; the records never pass
// the limit; done when keyed means the last message was signed; every record kept is of class and owner read whole.

#include <cstring>
#include <string>
#include <vector>

#include "fuzz_common.h"
#include "shared/dns/tsig.h"
#include "shared/dns/wire.h"
#include "shared/dns/xfr_client.h"

namespace
{

namespace dn = socketley::dns;

const dn::tsig::key& test_key()
{
    static const dn::tsig::key k = [] {
        dn::tsig::key x;
        x.name = std::string("\x04" "feed\x00", 6);
        x.secret = "0123456789abcdef0123456789abcdef";
        return x;
    }();
    return k;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::current_data() = data;
    if (size < 1)
        return 0;
    const uint8_t mode = data[0] % 3;
    const std::string zone("\x03rpz\x03lab\x00", 9);
    const uint16_t id = 0x5151;
    const int64_t now = 1700000000;
    std::string request_mac(32, '\x11');
    dn::xfr::limits lim;
    lim.max_records = 64;
    lim.max_bytes = 1 << 20;
    std::vector<dn::xfr::record> out;
    dn::xfr::taker t(zone, id, mode == 0 ? nullptr : &test_key(), request_mac, lim, out);
    bool over = false;
    bool last_signed = false;
    bool first = true;
    for (size_t at = 1; at + 2 <= size;)
    {
        const uint16_t head = static_cast<uint16_t>((data[at] << 8) | data[at + 1]);
        at += 2;
        const size_t n = std::min<size_t>(head & 0x7FFF, size - at);
        std::string msg(reinterpret_cast<const char*>(data + at), n);
        at += n;
        if (mode == 2 && msg.size() >= dn::header_len)
        {
            // The ID and QR the taker wants, the rest the input's; signed unless the length's top bit says not.
            msg[0] = static_cast<char>(id >> 8);
            msg[1] = static_cast<char>(id & 0xFF);
            msg[2] = static_cast<char>(msg[2] | 0x80);
            msg[3] = static_cast<char>(msg[3] & 0xF0);
            msg[10] = msg[11] = 0;
            last_signed = first && !(head & 0x8000) && dn::tsig::sign_response(msg, test_key(), request_mac, now);
        }
        else
            last_signed = false;
        first = false;
        std::string why;
        FUZZ_CHECK(!over, "a message taken after the transfer ended");
        const auto st = t.take(reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), now, why);
        FUZZ_CHECK(out.size() <= lim.max_records, "records past the limit");
        if (st == dn::xfr::taker::state::done)
        {
            if (mode == 2)
                FUZZ_CHECK(last_signed, "a keyed transfer done on an unsigned last message");
            over = true;
            break;
        }
        if (st == dn::xfr::taker::state::failed)
        {
            FUZZ_CHECK(!why.empty(), "a failure without its reason");
            over = true;
            break;
        }
    }
    for (const auto& r : out)
    {
        FUZZ_CHECK(!r.owner.empty() && r.owner.size() <= dn::max_name, "a record whose owner is no name");
        // Its data stands alone: no pointer into the message it came in.
        std::string again;
        const auto* d = reinterpret_cast<const uint8_t*>(r.rdata.data());
        FUZZ_CHECK(r.rdata.size() <= 0xFFFF &&
                       dn::expand_rdata(d, r.rdata.size(), r.type, 0, static_cast<uint16_t>(r.rdata.size()), again) &&
                       again == r.rdata,
                   "a record kept whose data does not read alone");
    }
    return 0;
}
