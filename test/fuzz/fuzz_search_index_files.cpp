// Fuzz target: the files of a search index beside its segments, as a start reads them: a journal record
// (shared/search/index_journal.h decode_journal_batch), a journal generation file replayed as index_journal::open
// replays it (mutation_journal's head and frames, each record decoded), and the MANIFEST that index::open reads before
// the segments it names.  The first byte picks the form:
//   0  one journal record's bytes
//   1  a journal file's bytes as they came
//   2  journal batches made from the input, written as a journal file and then damaged where the input says
//   3  a MANIFEST beside the segment files of a small index on disk: the input's bytes (the second byte odd), or
//      the index's own manifest damaged where the input says
//
// Properties: a record that decodes encodes to a record that decodes to the same; a damaged journal replays a prefix of
// the batches written (a frame's CRC stops it at the first damage, never a changed batch), an undamaged one all of
// them; a MANIFEST that does not describe the index refuses it with a reason, and an index it opens answers a search
// with live documents, the process alive either way.
//
// WHAT THIS TARGET DOES NOT COVER: the segment files themselves (fuzz_search_segment), the journal's appends and syncs
// through the ring (durable_journal).

#include "fuzz_common.h"
#include "shared/persist/mutation_journal.h"
#include "shared/persist/record_frames.h"
#include "shared/search/index.h"
#include "shared/search/index_journal.h"
#include "shared/search/search.h"
#include "shared/util/byte_codec.h"

#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace
{

using namespace socketley::search;

struct bytes
{
    const uint8_t* d;
    size_t n, at{0};
    uint8_t next() { return at < n ? d[at++] : 0; }
};

// A directory of this process, gone when it exits.
const std::string& work_dir()
{
    static const std::string dir = [] {
        char tmpl[] = "/tmp/fuzz-search-index-XXXXXX";
        const char* d = ::mkdtemp(tmpl);
        FUZZ_CHECK(d != nullptr, "a work directory is made");
        static std::string keep(d);
        std::atexit([] { if (std::system(("rm -rf '" + keep + "'").c_str()) != 0) {} });
        return std::string(d);
    }();
    return dir;
}

bool write_file(const std::string& path, std::string_view data)
{
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return false;
    const bool ok = ::write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size());
    ::close(fd);
    return ok;
}

constexpr std::string_view owner = "socketley-search-journal";

std::string journal_head()
{
    std::string h(::mutation_journal::magic, sizeof(::mutation_journal::magic));
    char len4[4];
    socketley::bytes::store32(len4, static_cast<uint32_t>(owner.size()));
    h.append(len4, 4);
    h.append(owner);
    return h;
}

// The batches of a journal file, as index_journal::open replays a generation; false where a record does not decode.
bool replay(const std::string& path, std::vector<std::string>& encoded)
{
    std::string who;
    const auto probe = ::mutation_journal::probe(path, who);
    if (probe != ::mutation_journal::probe_result::has_records || who != owner)
        return true;
    bool bad = false;
    ::mutation_journal::replay_stats st;
    ::mutation_journal::replay(path, [&](std::string_view rec) {
        journal_batch b;
        if (!decode_journal_batch(rec, b))
        {
            bad = true;
            return;
        }
        encoded.push_back(encode_journal_batch(b));
    }, st);
    return !bad;
}

journal_batch made_batch(bytes& b)
{
    journal_batch out;
    if (b.next() & 1)
        out.pk = std::string("id");
    out.force_pk = b.next() & 1;
    const size_t n = b.next() % 5;
    for (size_t i = 0; i < n; ++i)
    {
        write_op op;
        if (b.next() % 3 == 0)
        {
            op.k = write_op::kind::remove;
            op.key = std::to_string(b.next());
        }
        else
        {
            const std::string doc = "{\"id\":" + std::to_string(b.next()) + ",\"t\":\"w" + std::to_string(b.next()) + "\"}";
            socketley::json::json_reader(doc, socketley::json::json_policy{8, true, false, false}).document(op.doc);
        }
        out.ops.push_back(std::move(op));
    }
    return out;
}

// A small index on disk, built once: its segment files stay, its MANIFEST is what each input writes.
const std::string& index_dir()
{
    static const std::string dir = [] {
        const std::string d = work_dir() + "/ix";
        index::options o;
        o.dir = d;
        o.sync = false;
        std::string why;
        auto ix = index::create(o, std::string("id"), why);
        FUZZ_CHECK(ix != nullptr, "an index on disk is made");
        for (int batch = 0; batch < 2; ++batch)
        {
            std::vector<write_op> ops;
            for (int i = 0; i < 6; ++i)
            {
                write_op op;
                const std::string doc = "{\"id\":" + std::to_string(batch * 6 + i) + ",\"title\":\"word" + std::to_string(i) +
                                        " common\"}";
                socketley::json::json_reader(doc, socketley::json::json_policy{8, true, false, false}).document(op.doc);
                ops.push_back(std::move(op));
            }
            staged_batch st = ix->stage(ops, std::nullopt);
            built_batch bt = ix->build(st);
            ix->publish(st, bt);
        }
        return d;
    }();
    return dir;
}

// The manifest the index wrote, which damaged inputs start from.
const std::string& own_manifest()
{
    static const std::string text = [] {
        const std::string path = index_dir() + "/MANIFEST";
        std::string t;
        if (FILE* f = std::fopen(path.c_str(), "rb"))
        {
            char buf[4096];
            for (size_t n; (n = std::fread(buf, 1, sizeof buf, f)) > 0;)
                t.append(buf, n);
            std::fclose(f);
        }
        FUZZ_CHECK(!t.empty(), "the index wrote its manifest");
        return t;
    }();
    return text;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const uint8_t mode = data[0] % 4;
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    bytes b{data + 1, size - 1};
    if (mode == 0)
    {
        journal_batch one;
        if (decode_journal_batch(rest, one))
        {
            const std::string again = encode_journal_batch(one);
            journal_batch two;
            FUZZ_CHECK(decode_journal_batch(again, two), "a record encoded again decodes");
            FUZZ_CHECK(encode_journal_batch(two) == again, "and is the same record");
        }
        return 0;
    }
    const std::string path = work_dir() + "/journal.1";
    if (mode == 1)
    {
        FUZZ_CHECK(write_file(path, rest), "the journal file is written");
        std::vector<std::string> got;
        replay(path, got);
        return 0;
    }
    if (mode == 2)
    {
        std::vector<std::string> written;
        std::string file = journal_head();
        const size_t batches = 1 + b.next() % 6;
        for (size_t i = 0; i < batches; ++i)
        {
            written.push_back(encode_journal_batch(made_batch(b)));
            socketley::persist::append_frame(file, socketley::persist::frame_crc::crc32, written.back());
        }
        const size_t damages = b.next() % 3;
        for (size_t i = 0; i < damages; ++i)
        {
            const size_t at = (static_cast<size_t>(b.next()) << 8 | b.next()) % file.size();
            file[at] = static_cast<char>(file[at] ^ (1 + b.next() % 255));
        }
        if (damages && (b.next() & 1))
            file.resize(file.size() - (b.next() % (file.size() + 1)));
        FUZZ_CHECK(write_file(path, file), "the journal file is written");
        std::vector<std::string> got;
        const bool decoded = replay(path, got);
        FUZZ_CHECK(got.size() <= written.size(), "no more batches than were written");
        for (size_t i = 0; i < got.size(); ++i)
            FUZZ_CHECK(got[i] == written[i], "a replayed batch is the one written there, never a changed one");
        if (damages == 0)
            FUZZ_CHECK(decoded && got.size() == written.size(), "an undamaged journal replays every batch");
        return 0;
    }
    // A MANIFEST beside the segments.
    const std::string dir = index_dir();
    // Read before any input's manifest is written over it.
    const std::string& own = own_manifest();
    std::string manifest;
    if (b.next() & 1)
        manifest = std::string(rest.substr(1));
    else
    {
        manifest = own;
        const size_t damages = b.next() % 4;
        for (size_t i = 0; i < damages; ++i)
        {
            const size_t at = (static_cast<size_t>(b.next()) << 8 | b.next()) % manifest.size();
            manifest[at] = static_cast<char>(b.next());
        }
    }
    FUZZ_CHECK(write_file(dir + "/MANIFEST", manifest), "the manifest is written");
    index::options o;
    o.dir = dir;
    o.sync = false;
    o.reader = true;
    std::string why;
    auto ix = index::open(o, why);
    if (!ix)
    {
        FUZZ_CHECK(!why.empty(), "an index refused says why");
        return 0;
    }
    const auto v = ix->current();
    search_request r;
    r.q = std::string("common");
    r.limit = 20;
    search_result res;
    search_error err;
    if (run_search(*v, r, res, err, "f"))
        for (const auto& h : res.hits)
            FUZZ_CHECK(v->live.contains(h.o), "a hit is a live document");
    return 0;
}
