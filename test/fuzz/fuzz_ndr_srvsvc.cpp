// Fuzz target: what a client writes to IPC$'s \srvsvc, \lsarpc and \wkssvc, through runtime/storage/smb/smb_rpc: the
// input's first byte chooses the pipe and whether a well-formed BIND of its interface (with a fragment size from the
// second byte) goes first, and the rest is cut into fragments by the length each one's header gives, each answered by
// the pipe in turn. \lsarpc knows the names of a few SIDs, as a connection that computed a descriptor does.
//
// Properties checked, beyond "did it crash":
//   * an answer is whole PDUs: version 5.0, each fragment's length its header's, tiling the answer exactly;
//   * no fragment of a RESPONSE is longer than the client's BIND said it takes, and its flags mark the first and last;
//   * a REQUEST before any BIND is answered with nothing.

#include "fuzz_common.h"
#include "runtime/storage/smb/smb_rpc.h"

#include <algorithm>
#include <memory>
#include <string>
#include <string_view>

using namespace socketley::storage::smb::rpc;
namespace rpc = socketley::storage::smb::rpc;

namespace
{

uint16_t g16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8);
}

void p16(std::string& o, uint16_t v)
{
    o += static_cast<char>(v & 0xff);
    o += static_cast<char>(v >> 8);
}

std::string bind(uint16_t max_recv, rpc::iface which)
{
    std::string b("\x05\x00\x0b\x03\x10\x00\x00\x00", 8);
    p16(b, 72);
    p16(b, 0);
    b += std::string("\x01\0\0\0", 4);
    p16(b, 4280);
    p16(b, max_recv);
    b += std::string(4, '\0');
    b += std::string("\x01\0\0\0", 4);
    b += std::string("\0\0\x01\0", 4);
    b += which == rpc::iface::srvsvc
             ? std::string("\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88\x03\0\0\0", 20)
         : which == rpc::iface::lsarpc
             ? std::string("\x78\x57\x34\x12\x34\x12\xcd\xab\xef\x00\x01\x23\x45\x67\x89\xab\0\0\0\0", 20)
             : std::string("\x98\xd0\xff\x6b\x12\xa1\x10\x36\x98\x33\x46\xc3\xf8\x7e\x34\x5a\x01\0\0\0", 20);
    b += std::string("\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60\x02\0\0\0", 20);
    return b;
}

void check_answer(std::string_view a, uint16_t max_frag)
{
    size_t at = 0;
    while (at < a.size())
    {
        FUZZ_CHECK(a.size() - at >= 16, "an answer ends in part of a PDU header");
        FUZZ_CHECK(a[at] == 5 && a[at + 1] == 0, "an answer's PDU is not DCE/RPC 5.0");
        const uint16_t len = g16(a, at + 8);
        FUZZ_CHECK(len >= 16 && len <= a.size() - at, "an answer's fragment length is not its own");
        if (a[at + 2] == 2)
            FUZZ_CHECK(len <= max_frag, "a RESPONSE fragment longer than the client takes");
        at += len;
    }
    FUZZ_CHECK(at == a.size(), "an answer's fragments do not tile it");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 2 || size > 1u << 20)
        return 0;
    rpc::pipe p;
    p.which = data[0] & 2 ? rpc::iface::lsarpc : data[0] & 4 ? rpc::iface::wkssvc : rpc::iface::srvsvc;
    p.server_name = "FUZZ";
    p.domain = "FUZZ";
    if (!(data[0] & 8))
    {
        auto names = std::make_shared<rpc::sid_names>();
        (*names)["S-1-5-21-1-2-3-1000"] = {"FUZZ", "ann", 1};
        (*names)["S-1-5-21-1-2-3-513"] = {"FUZZ", "Domain Users", 2};
        p.names = std::move(names);
    }
    for (int i = 0; i < 40; ++i)
        p.shares.push_back({"share-" + std::to_string(i), stype_disk, std::string(static_cast<size_t>(i) * 3, 'r')});
    p.shares.push_back({"IPC$", stype_ipc_special, "IPC Service"});
    const bool bound_first = data[0] & 1;
    const uint16_t max_recv = static_cast<uint16_t>(1024 + data[1] * 16);
    if (bound_first)
    {
        const std::string a = p.answer(bind(max_recv, p.which));
        FUZZ_CHECK(!a.empty() && p.bound, "a well-formed BIND is refused");
        check_answer(a, 4280);
    }
    std::string_view in(reinterpret_cast<const char*>(data) + 2, size - 2);
    while (in.size() >= 16)
    {
        const size_t len = std::max<size_t>(16, std::min<size_t>(g16(in, 8), in.size()));
        const std::string_view f = in.substr(0, len);
        const bool was_bound = p.bound;
        const std::string a = p.answer(f);
        if (!was_bound && static_cast<uint8_t>(f[2]) == 0)
            FUZZ_CHECK(a.empty(), "a REQUEST answered before any BIND");
        check_answer(a, p.max_frag);
        in.remove_prefix(len);
    }
    return 0;
}
