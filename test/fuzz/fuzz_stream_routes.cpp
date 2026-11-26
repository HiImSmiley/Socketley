// Fuzz target: what a stream's --routes and its db-fed topics read -- the routes file (stream_routes.cpp), the JSON a
// rule writes of a record, and a db's /_replicate server-sent events as a CDC topic's follower reads them in pieces
// (shared/http/sse.h, cdc_reader and debezium_record in stream_cdc_events.cpp).
//
// The first byte picks what the rest is: 0 a routes file, 1 a record's bytes, 2 a stream of events, cut where the
// second byte says.
//
// Properties checked, beyond "did it crash":
//   * a routes file that reads has every rule's own line read to the same rule, and a refused one says why;
//   * a prefix rule matches a topic its prefix begins, and any record makes a request of every rule;
//   * a record's JSON and any bytes' JSON read as JSON;
//   * the events read the same whole as in pieces;
//   * a follower's change number never goes back, and does not move during a snapshot;
//   * every change it gives is of the collection it follows, a snapshot's marked as one, and a synced mark ends the
//     snapshot;
//   * every change makes a Debezium envelope that reads as JSON, its op r, c, u or d and its key {"id": ...}.
//
// WHAT THIS TARGET DOES NOT COVER: the connection to the db, and the records written (test_stream_cdc and
// test_stream_routes do).

#include "fuzz_common.h"
#include "runtime/stream/stream_cdc.h"
#include "runtime/stream/stream_routes.h"
#include "shared/json/json_doc.h"

#include <string>
#include <vector>

namespace st = socketley::stream;
namespace json = socketley::json;
namespace sse = socketley::http::sse;

namespace
{

// Any JSON value, a string or a number as well as an object.
bool reads_as_json(std::string_view s)
{
    json::jvalue v;
    json::json_policy any;
    any.object_root = false;
    return json::json_reader(s, any).document(v);
}

void routes(std::string_view text)
{
    std::vector<st::stream_route> rules;
    std::string why;
    if (!st::parse_routes(text, rules, why))
    {
        FUZZ_CHECK(!why.empty(), "a refused routes file says why");
        return;
    }
    st::route_record rec;
    rec.topic = "orders";
    rec.key = std::string(text.substr(0, text.size() / 2));
    rec.key_null = rec.key.empty();
    rec.value = std::string(text.substr(text.size() / 2));
    rec.headers.emplace_back("h", rec.key);
    for (const auto& r : rules)
    {
        std::vector<st::stream_route> again;
        FUZZ_CHECK(st::parse_routes(r.text, again, why) && again.size() == 1, "a rule's own line does not read");
        FUZZ_CHECK(again[0].pattern == r.pattern && again[0].prefix == r.prefix && again[0].attempts == r.attempts &&
                       again[0].secret == r.secret && again[0].from_earliest == r.from_earliest,
                   "a rule's own line reads to another rule");
        if (r.prefix)
            FUZZ_CHECK(r.matches(r.pattern + "x"), "a prefix rule misses a topic its prefix begins");
        (void)st::route_request(r, rec);
    }
}

void record(std::string_view text)
{
    FUZZ_CHECK(reads_as_json(st::bytes_json(text)), "bytes' JSON does not read");
    st::route_record rec;
    rec.topic = "t";
    rec.key = std::string(text.substr(0, text.size() / 3));
    rec.key_null = text.size() % 2;
    rec.value = std::string(text.substr(text.size() / 3));
    rec.headers.emplace_back(std::string(text.substr(0, 3)), std::string(text.substr(text.size() / 2)));
    FUZZ_CHECK(reads_as_json(st::record_json(rec)), "a record's JSON does not read");
}

void events(uint8_t cut, std::string_view text)
{
    // The same bytes read whole and in pieces of `cut` bytes give the same events.
    std::vector<sse::received> whole, pieces;
    std::string buf(text);
    sse::read(buf, [&](const sse::received& ev) { whole.push_back(ev); });
    const size_t step = cut % 17 + 1;
    buf.clear();
    for (size_t at = 0; at < text.size(); at += step)
    {
        buf.append(text.substr(at, step));
        sse::read(buf, [&](const sse::received& ev) { pieces.push_back(ev); });
    }
    FUZZ_CHECK(whole.size() == pieces.size(), "events read in pieces are not the events read whole");
    for (size_t i = 0; i < whole.size(); ++i)
        FUZZ_CHECK(whole[i].id == pieces[i].id && whole[i].name == pieces[i].name && whole[i].data == pieces[i].data,
                   "an event read in pieces differs from it read whole");

    st::cdc_reader reader("orders", cut & 1 ? std::optional<uint64_t>(cut) : std::nullopt);
    for (const auto& ev : whole)
    {
        const uint64_t before = reader.since();
        const bool was_snapshot = reader.in_snapshot();
        std::vector<st::db_change> got;
        reader.take(ev, got);
        FUZZ_CHECK(reader.since() >= before, "the change number went back");
        bool mark = false;
        for (const auto& c : got)
        {
            if (c.synced)
            {
                mark = true;
                continue;
            }
            FUZZ_CHECK(c.snapshot == reader.in_snapshot(), "a change not marked as the snapshot it is part of");
            json::jvalue v;
            FUZZ_CHECK(json::json_reader(ev.data).document(v) && json::string_of(v, "collection") == "orders",
                       "a change of another collection given");
            std::string key, value;
            st::debezium_record(c, "http://db", "", "orders", 1, false, key, value);
            json::jvalue k, e;
            FUZZ_CHECK(json::json_reader(key).document(k) && json::string_of(k, "id") == c.id,
                       "an envelope's key is not {\"id\": ...}");
            FUZZ_CHECK(json::json_reader(value).document(e), "an envelope does not read as JSON");
            const std::string_view op = json::string_of(e, "op");
            FUZZ_CHECK(op == "r" || op == "c" || op == "u" || op == "d", "an envelope's op is not Debezium's");
            // With source.schemas: {"schema","payload"} for key and value, the payload the same envelope with its
            // documents as strings of JSON that read back as the documents.
            std::string skey, svalue;
            st::debezium_record(c, "http://db", "", "orders", 1, true, skey, svalue);
            json::jvalue sk, sv;
            std::string id_json;
            json::quote_into(id_json, c.id);
            FUZZ_CHECK(json::json_reader(skey).document(sk) && json::member(sk, "schema") && json::member(sk, "payload") &&
                           json::string_of(*json::member(sk, "payload"), "id") == id_json,
                       "a schema'd key is not {\"schema\", \"payload\": {\"id\": the id as JSON text}}");
            FUZZ_CHECK(json::json_reader(svalue).document(sv), "a schema'd envelope does not read as JSON");
            const json::jvalue* pay = json::member(sv, "payload");
            const json::jvalue* sch = json::member(sv, "schema");
            FUZZ_CHECK(pay && sch && json::string_of(*sch, "name") == "db.orders.Envelope" &&
                           json::string_of(*pay, "op") == op,
                       "a schema'd envelope lacks its schema's name or its payload's op");
            if (!c.del && !c.doc.empty())
            {
                // The document's JSON as the db sent it: an object from a db runtime, whatever JSON from another.
                const std::string after(json::string_of(*pay, "after"));
                FUZZ_CHECK(reads_as_json(after), "a schema'd after is not the document's JSON");
            }
            // With source.name the db's logical name names the schemas and the envelope's source, not its address.
            std::string nkey, nvalue;
            st::debezium_record(c, "http://db", "shop-prod", "orders", 1, true, nkey, nvalue);
            json::jvalue nv;
            FUZZ_CHECK(json::json_reader(nvalue).document(nv), "a named envelope does not read as JSON");
            const json::jvalue* npay = json::member(nv, "payload");
            const json::jvalue* nsch = json::member(nv, "schema");
            const json::jvalue* nsrc = npay ? json::member(*npay, "source") : nullptr;
            FUZZ_CHECK(nsch && nsrc && json::string_of(*nsch, "name") == "shop-prod.orders.Envelope" &&
                           json::string_of(*nsrc, "name") == "shop-prod" && json::string_of(*nsrc, "db") == "http://db",
                       "source.name does not name the schemas and the source, the db its address");
        }
        if (mark)
            FUZZ_CHECK(!reader.in_snapshot(), "a synced mark left the snapshot going");
        if (was_snapshot && reader.in_snapshot())
            FUZZ_CHECK(reader.since() == before, "the change number moved during a snapshot");
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 2)
        return 0;
    const std::string_view text(reinterpret_cast<const char*>(data) + 2, size - 2);
    switch (data[0] % 3)
    {
        case 0: routes(text); break;
        case 1: record(text); break;
        default: events(data[1], text); break;
    }
    return 0;
}
