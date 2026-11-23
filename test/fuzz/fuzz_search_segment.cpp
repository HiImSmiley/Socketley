// Fuzz target: a segment file as the search library reads it from disk (socketley/shared/search/segment.h).
//
// Properties: bytes that are not a whole segment are refused; a segment that is read holds indexes that stay inside
// its arrays (every word's entries, every entry's positions, every document's fields), and written again it reads back
// to the same documents and words. An input that starts with 'D' is instead documents, one JSON object a line, built
// into a segment as an index builds one: written and read it holds every array it was built with, and merged alone it
// keeps every word, entry and position. An input that starts with 'V' is a segment's vectors file (seg-N.v): one that
// reads holds graphs whose every search answers ids it holds, no more than asked, and that read again once written.
//
// WHAT THIS TARGET DOES NOT COVER: the manifest (JSON, read by json_reader).

#include "fuzz_common.h"
#include "shared/search/segment.h"
#include "shared/util/byte_codec.h"
#include "shared/util/crc.h"
#include "shared/json/json_doc.h"

#include <string>

namespace
{

void check(std::string_view in)
{
    using namespace socketley::search;
    segment s;
    if (!segment::read(in, s))
        return;
    FUZZ_CHECK(s.word_post.size() == s.words.size() + 1, "a word table per word");
    for (size_t w = 0; w + 1 < s.word_post.size(); ++w)
        FUZZ_CHECK(s.word_post[w] <= s.word_post[w + 1] && s.word_post[w + 1] <= s.post_doc.mem.size(), "entries in range");
    for (size_t e = 0; e + 1 < s.post_pos.mem.size(); ++e)
        FUZZ_CHECK(s.post_pos.mem[e] <= s.post_pos.mem[e + 1] && s.post_pos.mem[e + 1] <= s.positions.mem.size(), "positions in range");
    for (size_t d = 0; d + 1 < s.doc_fields.mem.size(); ++d)
        FUZZ_CHECK(s.doc_fields.mem[d + 1] <= s.field_words.mem.size(), "fields in range");
    FUZZ_CHECK(s.keys.size() == s.ordinals.size() && s.docs.size() == s.ordinals.size(), "a key and a document each");
    std::string again;
    s.write(again);
    segment back;
    FUZZ_CHECK(segment::read(again, back), "a segment written again reads again");
    FUZZ_CHECK(back.ordinals == s.ordinals && back.words == s.words && back.post_doc.mem == s.post_doc.mem &&
                   back.positions.mem == s.positions.mem && back.docs == s.docs,
               "and holds the same documents and words");
}

// Every array a segment is made of, equal in `a` and `b`.
bool same(const socketley::search::segment& a, const socketley::search::segment& b)
{
    return a.ordinals == b.ordinals && a.keys == b.keys && a.docs == b.docs && a.tombstones == b.tombstones &&
           a.words == b.words && a.word_post == b.word_post && a.post_doc.mem == b.post_doc.mem && a.post_pos.mem == b.post_pos.mem &&
           a.positions.mem == b.positions.mem && a.doc_fields.mem == b.doc_fields.mem && a.field_words.mem == b.field_words.mem;
}

void built(std::string_view in)
{
    using namespace socketley::search;
    std::vector<staged_doc> docs;
    size_t from = 0;
    while (from <= in.size() && docs.size() < 64)
    {
        size_t nl = in.find('\n', from);
        if (nl == std::string_view::npos)
            nl = in.size();
        staged_doc d;
        if (socketley::json::json_reader(in.substr(from, nl - from), socketley::json::json_policy{32, true, false, false})
                .document(d.doc))
        {
            d.o = static_cast<ordinal>(docs.size());
            d.key = "k" + std::to_string(docs.size());
            docs.push_back(std::move(d));
        }
        from = nl + 1;
    }
    field_map fields;
    const text_cutter cutter;
    const auto seg = build_segment(docs, {}, fields, cutter);
    FUZZ_CHECK(seg != nullptr, "documents always make a segment");
    std::string bytes;
    seg->write(bytes);
    segment back;
    FUZZ_CHECK(segment::read(bytes, back), "a segment built reads back");
    FUZZ_CHECK(same(*seg, back), "with every array it was built with");
    const auto merged = merge_segments({seg}, {bitmap()}, true);
    FUZZ_CHECK(merged && merged->words == seg->words && merged->post_doc.mem == seg->post_doc.mem &&
                   merged->positions.mem == seg->positions.mem && merged->ordinals == seg->ordinals,
               "merged alone it keeps every word, entry and position");
}

void vectors(std::string_view in)
{
    using namespace socketley::search;
    segment s;
    if (!segment::read_vectors(in, s))
        return;
    for (const auto& [name, g] : s.vectors)
    {
        FUZZ_CHECK(g->ids().size() == g->size(), "an id per node");
        const std::vector<float> q(g->dim(), 0.5f);
        for (const auto& found : {g->search(q, 5, 32), g->search_exact(q, 5)})
        {
            FUZZ_CHECK(found.size() <= 5, "no more than asked");
            for (const auto& [id, sim] : found)
                FUZZ_CHECK(g->node_of(id) < g->size(), "only ids the graph holds");
        }
        std::string again;
        g->write(again);
        hnsw back;
        FUZZ_CHECK(back.read(again), "a graph written again reads again");
        FUZZ_CHECK(back.size() == g->size() && back.dim() == g->dim() && back.quant() == g->quant(),
                   "and holds as many vectors, as long, kept the same way");
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    using namespace socketley::search;
    fuzz::set_current(data, size);
    const std::string_view raw(reinterpret_cast<const char*>(fuzz::never_null(data)), size);
    if (!raw.empty() && raw[0] == 'D')
    {
        built(raw.substr(1));
        return 0;
    }
    if (!raw.empty() && raw[0] == 'V')
    {
        // As it is, then with its checksum made right so a mutation reaches the graphs' own checks.
        std::string v(raw.substr(1));
        if (v.size() >= 12)
            socketley::bytes::store32(v.data() + v.size() - 4,
                                      socketley::crc::crc32c(std::string_view(v).substr(8, v.size() - 12)));
        vectors(raw.substr(1));
        vectors(v);
        return 0;
    }
    // The input as it is, then with its checksum made right, so a mutation reaches the body's own checks.
    std::string fixed(raw);
    if (fixed.size() >= 12)
    {
        const uint32_t c = socketley::crc::crc32c(std::string_view(fixed).substr(8, fixed.size() - 12));
        socketley::bytes::store32(fixed.data() + fixed.size() - 4, c);
    }
    for (const std::string_view in : {raw, std::string_view(fixed)})
        check(in);
    return 0;
}


