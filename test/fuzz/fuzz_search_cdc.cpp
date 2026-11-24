// Fuzz target: what a search runtime makes of a source's change feed -- the answer to its `{"cdc":{...}}` call
// (runtime/search/search_source_reply.h) and each event of it taken by stream::cdc_reader, as a db's, an idp's, a
// mail or a storage runtime's feed sends them.  The first byte picks the input's form: the answer's text as it came,
// or one made from the bytes (events of the names a feed sends, ids, data of this collection or another, live
// values), so mutations reach the reader past the JSON.
//
// Properties: the answer is read whatever it is, a page's events in its order; the reader's change number never goes
// back, a synced ends a copy, `since=` is a number; each change is the event's number and kind, and its document is
// JSON that reads back to itself; a usable live event names a field and, for every document, no id.
//
// WHAT THIS TARGET DOES NOT COVER: the feeds' own side (their answers are made from their runtimes' state), and what
// the index does with the changes (apply_source: tasks, deletions at a copy's end).

#include "fuzz_common.h"
#include "runtime/search/search_source_reply.h"
#include "runtime/stream/stream_cdc.h"
#include "shared/json/json_doc.h"
#include "shared/json/json_escape.h"

#include <charconv>
#include <string>

namespace
{

using socketley::search::read_source_reply;
using socketley::search::source_reply;

struct bytes
{
    const uint8_t* d;
    size_t n, at{0};
    uint8_t next() { return at < n ? d[at++] : 0; }
    bool done() const { return at >= n; }
};

// A reply made of the bytes: events a feed sends, some of another collection, some with data that is not JSON.
std::string made_reply(bytes& b)
{
    static constexpr const char* names[] = {"put", "delete", "reset", "synced", "live", "put", "other", ""};
    static constexpr const char* ids[] = {"a", "b", "1", "\\u00e9", "", "x\\\"y", "42", "long-id-0123456789"};
    std::string out = "{\"status\":200,\"body\":{";
    if (b.next() & 1)
        out += "\"shards\":" + std::to_string(b.next()) + ",";
    out += "\"events\":[";
    const size_t count = b.next() % 24;
    uint64_t seq = b.next();
    for (size_t i = 0; i < count && !b.done(); ++i)
    {
        const uint8_t op = b.next();
        const std::string name = names[op & 7];
        // Numbers mostly rising, now and then the same or lower, or no number at all.
        const uint8_t step = b.next();
        seq = step < 200 ? seq + step % 7 : step < 230 ? seq - std::min<uint64_t>(seq, step % 5) : seq;
        out += i ? "," : "";
        out += "{\"id\":\"" + (step == 255 ? std::string("x") : std::to_string(seq)) + "\",\"event\":\"" + name + "\"";
        const uint8_t shape = b.next();
        if (name == "live")
        {
            out += ",\"data\":{";
            out += (shape & 1) ? "\"all\":true," : "\"id\":\"" + std::string(ids[shape >> 5]) + "\",";
            out += (shape & 2) ? "\"snapshot\":true," : "";
            out += (shape & 4) ? "\"field\":\"online\"" : "\"field\":7";
            out += (shape & 8) ? ",\"value\":\"busy\"" : (shape & 16) ? ",\"value\":true" : ",\"value\":null";
            out += "}";
        }
        else if (shape & 1)
        {
            out += ",\"data\":{\"collection\":\"" + std::string((shape & 2) ? "c" : "other") + "\",\"id\":\"" +
                   ids[shape >> 5] + "\"";
            if (shape & 4)
                out += ",\"owner\":\"u" + std::to_string(shape & 3) + "\"";
            if (shape & 8)
                out += ",\"version\":" + std::to_string(b.next());
            if (shape & 16)
                out += ",\"doc\":{\"t\":\"" + std::string(ids[b.next() & 7]) + "\",\"n\":[1,2.5e3,-0],\"o\":{\"k\":null}}";
            out += "}";
        }
        else if (shape & 2)
            out += ",\"data\":\"not an object\"";
        out += "}";
    }
    out += "]";
    const uint8_t next = b.next();
    if (next & 1)
        out += ",\"next\":{\"after\":\"" + std::string(ids[next >> 5]) + "\",\"at\":" + std::to_string(next) +
               ((next & 2) ? ",\"more\":true" : "") + "}";
    return out + "}}";
}

bool reads_back(const std::string& doc)
{
    socketley::json::jvalue v;
    socketley::json::json_policy p;
    p.max_depth = 128;
    p.object_root = false;
    if (!socketley::json::json_reader(doc, p).document(v))
        return false;
    return socketley::json::written(v) == doc;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    const uint8_t mode = fuzz::byte_at(data, size, 0);
    bytes b{fuzz::never_null(data) + (size ? 1 : 0), size ? size - 1 : 0};
    const std::string reply = mode < 96 ? std::string(reinterpret_cast<const char*>(b.d), b.n) : made_reply(b);
    source_reply page;
    read_source_reply(reply, page);
    if (page.k != source_reply::kind::page)
        return 0;
    FUZZ_CHECK(!page.shards || (*page.shards >= 1 && *page.shards <= 256), "a source's shards are 1 to 256");
    // From a number, or with none from a copy of everything (Debezium's initial).
    std::optional<uint64_t> since;
    if (mode & 1)
        since = mode >> 1;
    socketley::stream::cdc_reader reader("c", since);
    uint64_t last = reader.since();
    for (const auto& e : page.events)
    {
        if (e.live)
        {
            FUZZ_CHECK(e.ev.name == "live", "a live event is one named live");
            if (e.usable && e.every)
                FUZZ_CHECK(e.id.empty(), "a live value of every document names none");
            continue;
        }
        std::vector<socketley::stream::db_change> got;
        reader.take(e.ev, got);
        FUZZ_CHECK(reader.since() >= last, "the change number a reader stands at never goes back");
        last = reader.since();
        if (e.ev.name == "synced")
            FUZZ_CHECK(!reader.in_snapshot(), "a synced ends the copy");
        uint64_t id = 0;
        std::from_chars(e.ev.id.data(), e.ev.id.data() + e.ev.id.size(), id);
        for (const auto& c : got)
        {
            if (c.synced)
            {
                FUZZ_CHECK(c.doc.empty() && c.id.empty(), "the end of a copy carries no document");
                continue;
            }
            FUZZ_CHECK(e.ev.name == "put" || e.ev.name == "delete", "only a put or a delete changes a document");
            FUZZ_CHECK(c.seq == id, "a change is numbered as its event");
            FUZZ_CHECK(c.del == (e.ev.name == "delete"), "a delete is a deletion, a put is not");
            FUZZ_CHECK(c.doc.empty() || reads_back(c.doc), "a change's document is JSON that reads back to itself");
        }
        const std::string q = reader.since_query();
        FUZZ_CHECK(!q.empty() && q.find_first_not_of("0123456789") == std::string::npos, "since= is a number");
    }
    return 0;
}
