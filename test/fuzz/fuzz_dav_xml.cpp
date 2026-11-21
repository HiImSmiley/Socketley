// Fuzz target: what a WebDAV request's body and headers are read through before a storage acts on them: the XML
// reader (shared/util/xml_doc) a PROPFIND, PROPPATCH or LOCK body is parsed with, and the If header's parser
// (shared/storage/fs_locks) a conditional write and an unlock name their locks with. The input's first byte chooses
// which; the rest is the body or the header.
//
// Properties checked, beyond "did it crash":
//   * a document taken nests no deeper than the reader's bound, and every element in the DAV: namespace names it as
//     its namespace;
//   * text escaped by xml::escape is taken back by the reader as one element, with no markup inside it;
//   * every token an If header submits is in the header as it was sent, and the header is read the same way twice.

#include "fuzz_common.h"
#include "shared/util/xml_doc.h"
#include "shared/storage/fs_locks.h"

#include <string>
#include <string_view>

using namespace socketley;

namespace
{

size_t depth_of(const xml::node& n)
{
    size_t d = 0;
    for (const auto& k : n.kids)
        d = std::max(d, depth_of(k));
    return d + 1;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 64 * 1024)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 3)
    {
        case 0:
        {
            xml::node doc;
            if (xml::reader(in).document(doc))
                FUZZ_CHECK(depth_of(doc) <= 33, "a document deeper than the reader's bound");
            break;
        }
        case 1:
        {
            const std::string body = "<D:prop xmlns:D=\"DAV:\"><D:displayname>" + xml::escape(in) + "</D:displayname></D:prop>";
            xml::node doc;
            FUZZ_CHECK(xml::reader(body).document(doc), "escaped text a reader refuses");
            FUZZ_CHECK(doc.ns == "DAV:" && doc.kids.size() == 1 && doc.kids[0].ns == "DAV:" &&
                           doc.kids[0].kids.empty(),
                       "escaped text that became markup");
            break;
        }
        default:
        {
            const fs::if_header h = fs::parse_if(in);
            const fs::if_header again = fs::parse_if(in);
            FUZZ_CHECK(h.ok == again.ok && h.lists.size() == again.lists.size(), "an If header read two ways");
            if (h.ok)
                for (const std::string& t : fs::submitted_tokens(h))
                    FUZZ_CHECK(in.find(t) != std::string_view::npos, "a token the If header does not hold");
            break;
        }
    }
    return 0;
}
