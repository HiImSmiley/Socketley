// Fuzz target: a share-partition's state (socketley/runtime/stream/stream_share.cpp) -- as __share_group_state holds
// it, read by the partition's next leader, and as the acquire, acknowledge, expire, release and advance steps change
// it under any sequence of a group's members.
//
// The first byte picks: 0 the snapshot reader, else a run of steps the rest of the bytes name.
//
// Properties checked, beyond "did it crash":
//   * a snapshot that reads is written again to bytes that read to a state whose snapshot is the same;
//   * no record in flight lies below the start, no record is held by a member without a lock, deliveries never pass
//     the limit, and what is acquired at once is never more than asked or than max_inflight allows.

#include "fuzz_common.h"
#include "runtime/stream/stream_share.h"

#include <string>

namespace sh = socketley::stream::share;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    if (data[0] % 4 == 0)
    {
        sh::partition_state s;
        if (!sh::load(std::string_view(reinterpret_cast<const char*>(data) + 1, size - 1), s))
            return 0;
        const std::string snap = sh::snapshot(s);
        sh::partition_state back;
        FUZZ_CHECK(sh::load(snap, back), "a snapshot written does not read");
        FUZZ_CHECK(sh::snapshot(back) == snap, "a snapshot written reads to another state");
        return 0;
    }
    sh::partition_state s;
    s.start = 0;
    s.seen_end = 0;
    sh::limits l;
    l.lock_ms = 1000;
    l.delivery_limit = 3;
    l.max_inflight = 64;
    const std::string members[] = {"a", "b", "c"};
    int64_t now = 1000;
    int64_t log_end = 0;
    std::vector<int64_t> archived;
    for (size_t i = 1; i + 2 < size; i += 3)
    {
        const uint8_t op = data[i] % 6, arg = data[i + 1], arg2 = data[i + 2];
        const std::string& m = members[arg % 3];
        now += arg2 % 2000;
        switch (op)
        {
            case 0:
            {
                // New records in the log: a batch of 1-8 records, a control batch now and then.
                const int64_t n = 1 + arg2 % 8;
                std::vector<sh::batch_span> batches;
                if (s.seen_end <= log_end)
                    batches.push_back({log_end, log_end + n - 1, (arg2 & 0x80) != 0});
                log_end += n;
                const int32_t want = 1 + arg % 16;
                const auto got = sh::acquire(s, batches, m, now, l, want);
                int64_t count = 0;
                for (const auto& a : got)
                {
                    FUZZ_CHECK(a.last >= a.first, "an acquired range ends before it begins");
                    FUZZ_CHECK(a.deliveries >= 1 && a.deliveries <= l.delivery_limit, "deliveries past the limit");
                    count += a.last - a.first + 1;
                }
                FUZZ_CHECK(count <= want, "more acquired than asked");
                break;
            }
            case 1:
            {
                const int64_t first = s.start + arg % 16, last = first + arg2 % 8;
                (void)sh::acknowledge(s, m, first, last, {static_cast<int8_t>(1 + arg2 % 4)}, now, l, archived);
                break;
            }
            case 2: (void)sh::expire(s, now, l, archived); break;
            case 3: (void)sh::release_member(s, m, l, archived); break;
            case 4: sh::advance(s, s.start + arg % 4); break;
            default:
            {
                sh::partition_state back;
                FUZZ_CHECK(sh::load(sh::snapshot(s), back), "a state written does not read");
                break;
            }
        }
        FUZZ_CHECK(s.inflight.size() <= l.max_inflight + 16, "more in flight than max_inflight allows");
        for (const auto& [off, e] : s.inflight)
        {
            FUZZ_CHECK(off >= s.start, "a record in flight below the start");
            FUZZ_CHECK(e.deliveries <= l.delivery_limit, "deliveries past the limit");
            if (e.state == sh::rec_state::acquired)
                FUZZ_CHECK(!e.member.empty() && e.lock_until > 0, "a record held without a member or a lock");
        }
    }
    return 0;
}
