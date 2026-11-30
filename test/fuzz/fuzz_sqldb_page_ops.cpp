// Fuzz target: a database page as read from the disk (socketley/runtime/sql/db_pages.h).
//
// The first byte picks the mode: odd, the rest becomes a page whose CRC is made right, so the structural check is
// what stands between the bytes and the reader; even, the bytes go in as they are and the CRC decides.  The rest is
// the page, cut or padded with zeros to 8 KiB; the last 32 bytes of the input also serve as keys to look up.
//
// Properties checked, beyond "did it crash" (ASan in the pair):
//   * a page that check() refuses says why, and nothing reads it further;
//   * a page that check() passes is read whole -- every key, row and child, lower_bound and child_for of keys from
//     the input -- inside its 8 KiB, and its keys come out in strictly ascending order;
//   * a passed page copied (compacted) at a new number and sealed passes again with the same cells.
//
// WHAT THIS TARGET DOES NOT COVER: trees of pages (fuzz of db_btree), overflow chains across pages, the WAL.

#include "fuzz_common.h"
#include "runtime/sql/db_pages.h"
#include "shared/util/crc.h"

#include <cstring>
#include <string>
#include <string_view>

namespace db = socketley::sql::db;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;
    fuzz::set_current(data, size);
    alignas(64) static char page[db::page_size];
    alignas(64) static char twin[db::page_size];
    std::memset(page, 0, sizeof page);
    std::memcpy(page, data + 1, std::min(size - 1, db::page_size));
    if (data[0] & 1)
    {
        const uint32_t crc = socketley::crc::crc32c(page + 4, db::page_size - 4);
        std::memcpy(page, &crc, 4);
    }
    const db::page_view v(page);
    std::string why;
    if (!v.check(why))
    {
        FUZZ_CHECK(!why.empty(), "a refused page says why");
        return 0;
    }
    if (v.kind() != db::page_kind::leaf && v.kind() != db::page_kind::inner)
        return 0;
    std::string prev;
    for (uint16_t i = 0; i < v.cells(); ++i)
    {
        const std::string_view k = v.key(i);
        FUZZ_CHECK(k.data() >= page && k.data() + k.size() <= page + db::page_size, "a key outside the page");
        FUZZ_CHECK(i == 0 || std::string_view(prev) < k, "keys not ascending on a checked page");
        prev.assign(k);
        if (v.kind() == db::page_kind::leaf)
        {
            const db::leaf_row r = v.row(i);
            FUZZ_CHECK(r.inline_bytes.data() >= page && r.inline_bytes.data() + r.inline_bytes.size() <= page + db::page_size,
                       "a row outside the page");
        }
        else
            (void)v.child(i);
    }
    const std::string_view probe(reinterpret_cast<const char*>(data) + (size > 33 ? size - 32 : 1),
                                 size > 33 ? 32 : size - 1);
    for (size_t n = 0; n <= probe.size(); n += 8)
    {
        bool exact = false;
        const uint16_t at = v.lower_bound(probe.substr(0, n), exact);
        FUZZ_CHECK(at <= v.cells(), "lower_bound past the cells");
        if (v.kind() == db::page_kind::inner)
            (void)v.child_for(probe.substr(0, n));
    }
    db::page_builder b(twin);
    b.copy(v, v.number() + 1);
    b.seal(v.lsn());
    const db::page_view t(twin);
    FUZZ_CHECK(t.check(why), "a checked page copied and sealed fails its check");
    FUZZ_CHECK(t.cells() == v.cells(), "the copy lost cells");
    for (uint16_t i = 0; i < v.cells(); ++i)
        FUZZ_CHECK(t.key(i) == v.key(i), "the copy changed a key");
    return 0;
}
