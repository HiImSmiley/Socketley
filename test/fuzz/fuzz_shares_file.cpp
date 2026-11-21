// Fuzz target: the share file of --shares (runtime/storage/fs_shares), which an operator writes and every shard reads
// again whenever it changes, through parse_shares.
//
// Properties checked, beyond "did it crash":
//   * a file taken has every share named once in any case, a name SMB can hold, a bucket S3 can hold, a prefix that
//     is a folder (ends in /, does not begin with it), some protocol, and only private blocks in `from`;
//   * a file refused names a line of it ("line N: ..." with N from 1 to its line count);
//   * the same text is taken or refused the same way twice;
//   * a guest (no user) is granted nothing by any share, whatever its rights say.

#include "fuzz_common.h"
#include "runtime/storage/fs_shares.h"
#include "runtime/storage/s3_names.h"

#include <algorithm>
#include <cstring>
#include <set>
#include <string>
#include <string_view>

using namespace socketley;
using namespace socketley::storage;

namespace
{

std::string lower(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 64 * 1024)
        return 0;
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    share_set s;
    std::string why;
    const bool taken = parse_shares(text, s, why);
    {
        share_set again;
        std::string why2;
        FUZZ_CHECK(parse_shares(text, again, why2) == taken && why2 == why && again.shares.size() == s.shares.size(),
                   "the same text read two ways");
    }
    if (!taken)
    {
        const size_t lines = static_cast<size_t>(std::count(text.begin(), text.end(), '\n')) + 1;
        size_t n = 0;
        FUZZ_CHECK(why.starts_with("line ") && std::sscanf(why.c_str(), "line %zu:", &n) == 1 && n >= 1 && n <= lines,
                   "a refusal that names no line of the file");
        return 0;
    }
    std::set<std::string> names;
    for (const share_rule& r : s.shares)
    {
        FUZZ_CHECK(names.insert(lower(r.name)).second, "a share named twice");
        FUZZ_CHECK(!r.name.empty() && r.name.size() <= 80 && lower(r.name) != "ipc$", "a share name SMB cannot hold");
        for (const char c : r.name)
            FUZZ_CHECK(static_cast<unsigned char>(c) >= 0x20 && !std::strchr("\\/:*?\"<>|[]", c),
                       "a share name with a character SMB keeps out");
        FUZZ_CHECK(valid_bucket_name(r.bucket), "a share of a bucket S3 cannot name");
        FUZZ_CHECK(r.prefix.empty() || (r.prefix.back() == '/' && r.prefix.front() != '/'), "a prefix that is no folder");
        FUZZ_CHECK(r.protocols != 0, "a share offered over no protocol");
        for (const ip_block& b : r.from)
        {
            // Every block lies in one SMB is served to, so its first address is no public one.
            FUZZ_CHECK(b.family == AF_INET || b.family == AF_INET6, "a block of no family");
            const bool v4_private = b.family == AF_INET &&
                                    (b.addr[0] == 10 || b.addr[0] == 127 || (b.addr[0] == 172 && (b.addr[1] & 0xF0) == 16) ||
                                     (b.addr[0] == 192 && b.addr[1] == 168) || (b.addr[0] == 100 && (b.addr[1] & 0xC0) == 64) ||
                                     (b.addr[0] == 169 && b.addr[1] == 254));
            const bool v6_private = b.family == AF_INET6 &&
                                    ((b.addr[0] & 0xFE) == 0xFC || (b.addr[0] == 0xFE && (b.addr[1] & 0xC0) == 0x80) ||
                                     (b.bits == 128 && std::all_of(b.addr, b.addr + 15, [](uint8_t x) { return x == 0; }) &&
                                      b.addr[15] == 1));
            FUZZ_CHECK(v4_private || v6_private, "a block of the internet in from");
        }
        FUZZ_CHECK(grants_of(r, "") == 0, "a guest given a right");
    }
    return 0;
}
