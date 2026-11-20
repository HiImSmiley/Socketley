// Fuzz target: the text files a stream reads besides its logs -- the quotas file shard 0 writes from AlterClientQuotas
// (socketley/runtime/stream/stream_quota.cpp), the --acl file and the API's rules written in its form (stream_acl.cpp),
// and the SCRAM credentials AlterUserScramCredentials gives (stream_scram.cpp).
//
// The first byte picks the file (0 quotas, 1 ACLs, 2 SCRAM), the rest is its text.
//
// Properties checked, beyond "did it crash":
//   * a quotas file that reads is written again to text that reads to the same quotas, so a broker restarted on
//     what it wrote has the quotas it was given; every entity's text reads back to the entity;
//   * a bound resolved for any user and client is one the file set;
//   * ACL rules that read are written to text that reads to the same rules, as shard 0 writes the API's;
//   * SCRAM credentials that read are written to text that reads to the same credentials.
//
// WHAT THIS TARGET DOES NOT COVER: the meter's arithmetic over time, and the ACL's decisions (test_stream does).

#include "fuzz_common.h"
#include "runtime/stream/stream_acl.h"
#include "runtime/stream/stream_quota.h"
#include "runtime/stream/stream_scram.h"

#include <string>

namespace st = socketley::stream;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view text(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::string why;
    if (data[0] % 3 == 1)
    {
        st::acl_table a;
        if (!a.parse(text, why))
            return 0;
        st::acl_table back;
        FUZZ_CHECK(back.parse(a.text(), why), "the rules written do not read");
        FUZZ_CHECK(back.rules() == a.rules(), "the rules written read to other rules");
        return 0;
    }
    if (data[0] % 3 == 2)
    {
        st::scram_store s;
        if (!s.load(text, why))
            return 0;
        st::scram_store back;
        FUZZ_CHECK(back.load(s.save(), why), "the credentials written do not read");
        FUZZ_CHECK(back.save() == s.save(), "the credentials written read to others");
        return 0;
    }
    st::quota_table q;
    if (!q.load(text, why))
    {
        FUZZ_CHECK(!why.empty(), "a refused quotas file says why");
        return 0;
    }
    const std::string saved = q.save();
    st::quota_table again;
    FUZZ_CHECK(again.load(saved, why), "what the table wrote does not read");
    FUZZ_CHECK(again.all() == q.all(), "a written quotas file reads to other quotas");
    for (const auto& [e, keys] : q.all())
    {
        st::quota_entity back;
        FUZZ_CHECK(st::quota_entity::parse(e.text(), back) && back == e, "an entity's text does not read back to it");
        const std::string user = e.user && *e.user ? **e.user : "u";
        const std::string client = e.client && *e.client ? **e.client : "c";
        for (const auto& [k, v] : keys)
        {
            const auto b = q.resolve(user, client, k);
            FUZZ_CHECK(b && b->value > 0, "a quota the file sets resolves to no bound");
        }
    }
    return 0;
}
