// Fuzz target: the metrics runtime's reader of systemd journal files (socketley/runtime/metrics/metrics_journal), which
// reads files journald writes as they lie on disk, a file another container's journald wrote among them.
//
// The first byte chooses how the file is read: bit 0 sets the header's arena to the bytes there are, so a mutation
// reaches the objects instead of the header's bounds; bits 1-2 the window the second reader is given at a time (64
// bytes, 4 KiB, 64 KiB, the file); bits 3-4 the entries a step may take (1, 3, 64, 4096). The rest is the file.
//
// Properties checked, beyond "did it crash":
//   * a reader handed the whole file and one handed windows of it, as the collector reads it, some forgotten between
//     reads, see the same entries, the same fields, and stop at the same place for the same reason;
//   * a reader never asks again for bytes it was just given, so the collector's read loop always ends;
//   * a step that runs out of budget took every entry it was allowed, and none past the header's count;
//   * a field's value is no longer than the bounds a stream's label or a line is kept under.
#include "fuzz_common.h"
#include "runtime/metrics/metrics_journal.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace j = socketley::metrics::journal;

namespace {

struct seen
{
    uint64_t seqnum, realtime;
    std::string f[j::f_count];
    bool operator==(const seen&) const = default;
};

// The whole file, read after every entry was written.
struct whole_source : j::bytes_source
{
    std::string_view file;
    const char* get(uint64_t off, size_t len, uint64_t) override
    {
        return off <= file.size() && len <= file.size() - off ? file.data() + off : nullptr;
    }
};

// Windows of the file, as the collector holds them: at most four, the oldest forgotten for a fifth.
struct window_source : j::bytes_source
{
    std::string_view file;
    size_t window{4096};
    struct win
    {
        uint64_t off;
        std::string data;
    };
    std::vector<win> wins;
    const char* get(uint64_t off, size_t len, uint64_t) override
    {
        for (const auto& w : wins)
            if (off >= w.off && off + len <= w.off + w.data.size())
                return w.data.data() + (off - w.off);
        return nullptr;
    }
    // The read the collector makes for a need: false where the file ends first, which the collector takes as a fault.
    bool fill(uint64_t off, size_t len)
    {
        if (off > file.size() || len > file.size() - off)
            return false;
        std::erase_if(wins, [&](const win& w) { return off >= w.off && off < w.off + w.data.size(); });
        if (wins.size() >= 4)
            wins.erase(wins.begin());
        const uint64_t start = off & ~uint64_t{63};
        const size_t n = std::min<size_t>(file.size() - start, std::max<size_t>(window, off + len - start));
        wins.push_back({start, std::string(file.substr(start, n))});
        return true;
    }
};

enum class ended : uint8_t { caught_up, failed, short_file, too_long };

struct run
{
    std::vector<seen> entries;
    ended how{ended::too_long};
    uint64_t next{0}, corrupt{0}, unopened{0};
};

template <class source>
run read_all(const j::header& h, source& src, size_t budget)
{
    run out;
    j::file_reader r;
    r.set_header(h);
    const auto got = [&](const j::entry& e) {
        seen s{e.seqnum, e.realtime, {}};
        for (size_t i = 0; i < j::f_count; ++i)
        {
            FUZZ_CHECK(e.f[i].text.size() <= (1u << 20), "a field's value past an entry's bound");
            s.f[i].assign(e.f[i].text);
        }
        out.entries.push_back(std::move(s));
    };
    uint64_t last_off = ~uint64_t{0};
    size_t last_len = 0;
    for (size_t steps = 0; steps < 20000 && out.entries.size() < 50000; ++steps)
    {
        const uint64_t before = r.next();
        const auto st = r.step(src, got, budget);
        FUZZ_CHECK(r.next() >= before && r.next() <= std::max(h.n_entries, before), "the reader went back or past the end");
        if (st == j::file_reader::status::budget)
        {
            FUZZ_CHECK(r.next() - before >= budget || r.next() == h.n_entries, "a step stopped short of its budget");
            continue;
        }
        if (st == j::file_reader::status::caught_up)
        {
            out.how = ended::caught_up;
            break;
        }
        if (st == j::file_reader::status::failed)
        {
            FUZZ_CHECK(!r.error.empty(), "a failure without a reason");
            out.how = ended::failed;
            break;
        }
        if constexpr (std::is_same_v<source, window_source>)
        {
            FUZZ_CHECK(!(r.need_off == last_off && r.need_len == last_len), "the reader asked again for the bytes it was given");
            last_off = r.need_off;
            last_len = r.need_len;
            if (!src.fill(r.need_off, r.need_len))
            {
                out.how = ended::short_file;
                break;
            }
        }
        else
        {
            out.how = ended::short_file;
            break;
        }
    }
    out.next = r.next();
    out.corrupt = r.corrupt;
    out.unopened = r.unopened;
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 2)
        return 0;
    const uint8_t knobs = data[0];
    std::string file(reinterpret_cast<const char*>(data) + 1, size - 1);
    if ((knobs & 1) && file.size() >= j::header_bytes)
    {
        uint64_t header_size = 0;
        std::memcpy(&header_size, file.data() + 88, 8);
        if (header_size <= file.size())
        {
            const uint64_t arena = file.size() - header_size;
            std::memcpy(file.data() + 96, &arena, 8);
        }
    }
    j::header h;
    std::string why;
    if (!j::read_header(std::string_view(file).substr(0, std::min(file.size(), j::header_bytes)), h, why))
    {
        FUZZ_CHECK(!why.empty(), "a header refused without a reason");
        return 0;
    }
    FUZZ_CHECK(j::file_id_hex(h).size() == 32, "a file id not 32 digits");
    static constexpr size_t windows[] = {64, 4096, 65536, size_t{1} << 30};
    static constexpr size_t budgets[] = {1, 3, 64, 4096};
    const size_t budget = budgets[(knobs >> 3) & 3];

    whole_source a;
    a.file = file;
    const run whole = read_all(h, a, budget);
    window_source b;
    b.file = file;
    b.window = windows[(knobs >> 1) & 3];
    const run windowed = read_all(h, b, budget);

    // A reader stopped by its own step bound may stop at another entry than the other: compare what both read.
    if (whole.how == ended::too_long || windowed.how == ended::too_long)
        return 0;
    FUZZ_CHECK(whole.how == windowed.how, "the two readers stop for different reasons");
    FUZZ_CHECK(whole.next == windowed.next, "the two readers stop at different entries");
    FUZZ_CHECK(whole.entries.size() == windowed.entries.size(), "the two readers see different numbers of entries");
    for (size_t i = 0; i < whole.entries.size(); ++i)
        FUZZ_CHECK(whole.entries[i] == windowed.entries[i], "the two readers see an entry differently");
    FUZZ_CHECK(whole.corrupt == windowed.corrupt && whole.unopened == windowed.unopened,
               "the two readers count different faults");
    return 0;
}
