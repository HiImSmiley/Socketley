// Fuzz target: what an NFS client sends before NFS reads a byte of it -- ONC RPC's record marks (shared/net/oncrpc),
// the CALL header and AUTH_SYS's credential, over the XDR reader of shared/util/xdr.h.
//
// Properties checked, beyond "did it crash":
//   * a record taken consumes no more than it was given, holds at most max_record bytes, and framed again is taken
//     back whole, as the same record, consuming the frame;
//   * the stream taken in two pieces at any split gives the records it gives whole, in order;
//   * a call's credential, verifier and arguments lie inside the record and at most 400 bytes each;
//   * an AUTH_SYS credential read holds a machine name of at most 255 bytes and at most 16 groups;
//   * the XDR reader driven by the input never reads past its end, and fails for good once it fails; what a writer
//     writes of the values read reads back the same.

#include "fuzz_common.h"
#include "shared/net/oncrpc.h"
#include "shared/util/xdr.h"

#include <string>
#include <string_view>
#include <vector>

using namespace socketley;

namespace
{

bool inside(std::string_view part, std::string_view whole)
{
    return part.empty() || (part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size());
}

// Every record of `in`, as take_record gives them one after another; `bad` when the stream ends the connection.
std::vector<std::string> records(std::string_view in, bool& bad)
{
    std::vector<std::string> out;
    std::string rec;
    size_t used = 0;
    while (oncrpc::take_record(in, used, rec, bad))
    {
        FUZZ_CHECK(used >= 4 && used <= in.size(), "a record consumed more than it was given");
        FUZZ_CHECK(rec.size() <= oncrpc::max_record, "a record over max_record");
        out.push_back(rec);
        in.remove_prefix(used);
    }
    return out;
}

void check_call(const std::string& rec)
{
    oncrpc::call c;
    if (!oncrpc::parse_call(rec, c))
        return;
    FUZZ_CHECK(inside(c.cred, rec) && inside(c.verf, rec) && inside(c.args, rec), "a call's part outside its record");
    FUZZ_CHECK(c.cred.size() <= 400 && c.verf.size() <= 400, "a credential or verifier over 400 bytes");
    oncrpc::auth_sys_cred a;
    if (oncrpc::parse_auth_sys(c.cred, a))
        FUZZ_CHECK(a.machine.size() <= 255 && a.gids.size() <= 16, "an AUTH_SYS credential past its bounds");
    // The replies made to it are records of their own that read back as no call.
    const std::string reply = oncrpc::accepted(c.xid, oncrpc::accept_success, c.args);
    oncrpc::call back;
    FUZZ_CHECK(!oncrpc::parse_call(reply, back), "a reply reads as a call");
}

// The XDR reader as an interpreter of the input: each byte picks a read, the values read are written again and must
// read back the same.
void drive_xdr(std::string_view in)
{
    if (in.empty())
        return;
    const std::string_view ops = in.substr(0, std::min<size_t>(in.size(), 16));
    const std::string_view body = in.substr(ops.size());
    xdr::reader r(body);
    xdr::writer w;
    std::vector<int> kinds;
    std::vector<uint64_t> nums;
    std::vector<std::string> blobs;
    bool failed = false;
    for (const char op : ops)
    {
        const size_t before = r.rest().size();
        switch (static_cast<uint8_t>(op) % 6)
        {
        case 0: { const uint32_t v = r.u32(); if (r.ok()) { w.u32(v); kinds.push_back(0); nums.push_back(v); } break; }
        case 1: { const uint64_t v = r.u64(); if (r.ok()) { w.u64(v); kinds.push_back(1); nums.push_back(v); } break; }
        case 2: { const bool v = r.boolean(); if (r.ok()) { w.boolean(v); kinds.push_back(2); nums.push_back(v); } break; }
        case 3:
        {
            const std::string_view v = r.opaque(static_cast<uint8_t>(op) * 4u);
            if (r.ok())
            {
                FUZZ_CHECK(inside(v, body), "an opaque outside the input");
                w.opaque(v);
                kinds.push_back(3);
                blobs.emplace_back(v);
            }
            break;
        }
        case 4:
        {
            const std::string_view v = r.fixed(static_cast<uint8_t>(op) % 13);
            if (r.ok())
            {
                FUZZ_CHECK(inside(v, body), "a fixed opaque outside the input");
                w.fixed(v);
                kinds.push_back(4);
                blobs.emplace_back(v);
            }
            break;
        }
        default:
        {
            const uint32_t n = r.count(1000, 8);
            if (r.ok())
                FUZZ_CHECK(n <= r.rest().size() / 8, "a count the rest cannot hold");
            break;
        }
        }
        FUZZ_CHECK(r.rest().size() <= before, "the reader went backwards");
        if (failed)
            FUZZ_CHECK(!r.ok(), "a failed reader read again");
        failed = !r.ok();
    }
    const std::string again = w.take();
    xdr::reader b(again);
    size_t ni = 0, bi = 0;
    for (const int k : kinds)
    {
        switch (k)
        {
        case 0: FUZZ_CHECK(b.u32() == nums[ni++], "a u32 written reads back otherwise"); break;
        case 1: FUZZ_CHECK(b.u64() == nums[ni++], "a u64 written reads back otherwise"); break;
        case 2: FUZZ_CHECK(b.boolean() == (nums[ni++] != 0), "a bool written reads back otherwise"); break;
        case 3: FUZZ_CHECK(b.opaque(1u << 20) == blobs[bi++], "an opaque written reads back otherwise"); break;
        default:
        {
            const std::string& want = blobs[bi++];
            FUZZ_CHECK(b.fixed(want.size()) == want, "a fixed opaque written reads back otherwise");
        }
        }
    }
    FUZZ_CHECK(b.done(), "what was written is not read whole");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 4u << 20)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    bool bad = false;
    const std::vector<std::string> whole = records(in, bad);
    for (const std::string& rec : whole)
    {
        const std::string framed = oncrpc::frame(rec);
        std::string back;
        size_t used = 0;
        bool b2 = false;
        FUZZ_CHECK(oncrpc::take_record(framed, used, back, b2) && used == framed.size() && back == rec,
                   "a record framed again is not taken back as itself");
        check_call(rec);
    }
    // Split at a point the input picks: what arrives in two reads is the same stream.
    if (size >= 2 && !bad)
    {
        const size_t split = (static_cast<size_t>(data[0]) << 8 | data[1]) % (size + 1);
        std::string buf(in.substr(0, split));
        std::vector<std::string> got;
        std::string rec;
        size_t used = 0;
        bool b = false;
        while (oncrpc::take_record(buf, used, rec, b))
        {
            got.push_back(rec);
            buf.erase(0, used);
        }
        FUZZ_CHECK(!b, "a prefix of a good stream is bad");
        buf.append(in.substr(split));
        while (oncrpc::take_record(buf, used, rec, b))
        {
            got.push_back(rec);
            buf.erase(0, used);
        }
        FUZZ_CHECK(got == whole, "the stream in two pieces gives other records than whole");
    }
    drive_xdr(in);
    return 0;
}
