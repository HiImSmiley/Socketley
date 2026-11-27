#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdlib>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <unistd.h>

#include "runtime/stream/kafka/kafka_errors.h"
#include "runtime/stream/kafka/kafka_messages.h"
#include "runtime/stream/stream_disk.h"
#include "runtime/stream/stream_groups.h"
#include "runtime/stream/stream_partitioner.h"
#include "runtime/stream/stream_quota.h"
#include "runtime/stream/stream_topics.h"
#include "runtime/stream/stream_txn.h"
#include "shared/ipc/stream_command.h"
#include "shared/persist/segment_log_batch.h"

namespace k = socketley::kafka;
namespace st = socketley::stream;
namespace sl = socketley::seglog;

// ─── partitioner ────────────────────────────────────────────────────────────

TEST_CASE("murmur2 is the Java client's, so a keyed record lands in the partition a Java producer picks")
{
    // org.apache.kafka.common.utils.UtilsTest#testMurmur2
    CHECK(st::murmur2("21") == -973932308);
    CHECK(st::murmur2("foobar") == -790332482);
    CHECK(st::murmur2("a-little-bit-long-string") == -985981536);
    CHECK(st::murmur2("a-little-bit-longer-string") == -1486304829);
    CHECK(st::murmur2("lkjh234lh9fiuh90y23oiuhsafujhadof229phr9h19h89h8") == -58897971);
    CHECK(st::murmur2("abc") == 479470107);
    // The sign bit cleared before the modulo, as Utils.toPositive does.
    CHECK(st::partition_for_key("21", 6) == static_cast<uint32_t>((-973932308 & 0x7fffffff) % 6));
}

// ─── codecs ─────────────────────────────────────────────────────────────────

namespace
{
std::string encode_produce(int16_t v, const std::string& batch)
{
    k::ProduceRequest q;
    q.acks = -1;
    q.timeout_ms = 30000;
    auto& t = q.topic_data.emplace_back();
    t.name = "orders";
    auto& p = t.partition_data.emplace_back();
    p.index = 3;
    p.records.mem = batch;
    k::writer w;
    q.encode(w, v);
    return w.out();
}
}   // namespace

TEST_CASE("a produce request comes back field for field in every version, flexible or not")
{
    const std::string batch(100, 'x');
    for (int16_t v = k::ProduceRequest::min_version; v <= 12; ++v)
    {
        const std::string bytes = encode_produce(v, batch);
        k::reader r(bytes);
        k::ProduceRequest q;
        REQUIRE(q.decode(r, v));
        CHECK(r.left() == 0);
        CHECK(q.transactional_id_null);
        CHECK(q.acks == -1);
        CHECK(q.timeout_ms == 30000);
        REQUIRE(q.topic_data.size() == 1);
        CHECK(q.topic_data[0].name == "orders");
        REQUIRE(q.topic_data[0].partition_data.size() == 1);
        CHECK(q.topic_data[0].partition_data[0].index == 3);
        CHECK(q.topic_data[0].partition_data[0].records.mem == batch);
        // Cut anywhere, it does not decode, and nothing past the bytes is read.
        for (size_t cut = 0; cut < bytes.size(); ++cut)
        {
            k::reader rc(std::string_view(bytes.data(), cut));
            k::ProduceRequest qc;
            CHECK_FALSE(qc.decode(rc, v));
        }
    }
    // Flexible from v9: compact strings, so the request is shorter than v8's.
    CHECK(encode_produce(9, batch).size() < encode_produce(8, batch).size());
}

TEST_CASE("an unknown tagged field is passed over and a known one is read")
{
    k::ApiVersionsResponse plain;
    plain.api_keys.push_back({18, 0, 4});
    k::writer w2;
    plain.encode(w2, 3);
    std::string b2 = w2.out();
    REQUIRE(static_cast<uint8_t>(b2.back()) == 0);
    b2.back() = 1;
    b2 += static_cast<char>(99);
    b2 += static_cast<char>(2);
    b2 += "zz";
    k::reader r2(b2);
    k::ApiVersionsResponse back2;
    REQUIRE(back2.decode(r2, 3));
    CHECK(r2.left() == 0);
    REQUIRE(back2.api_keys.size() == 1);
    CHECK(back2.api_keys[0].api_key == 18);
    CHECK(back2.api_keys[0].max_version == 4);
}

TEST_CASE("a records field that names a file span counts its bytes and leaves them out of the buffer")
{
    k::FetchResponse resp;
    auto& t = resp.responses.emplace_back();
    t.topic = "orders";
    auto& p = t.partitions.emplace_back();
    p.high_watermark = 10;
    p.records.fd = 7;
    p.records.pos = 4096;
    p.records.len = 5000;
    k::writer w;
    resp.encode(w, 12);
    REQUIRE(w.splices().size() == 1);
    CHECK(w.splices()[0].fd == 7);
    CHECK(w.splices()[0].len == 5000);
    CHECK(w.size() == w.out().size() + 5000);
}

TEST_CASE("an array that claims more elements than bytes are left is refused before anything is made")
{
    // Metadata v1 topics: an int32 count of 0x7fffffff with nothing after it.
    const std::string bytes("\x7f\xff\xff\xff", 4);
    k::reader r(bytes);
    k::MetadataRequest q;
    CHECK_FALSE(q.decode(r, 1));
    CHECK(q.topics.capacity() < 1024 * 1024);
}

// ─── batches ────────────────────────────────────────────────────────────────

TEST_CASE("a batch built from records parses, carries its CRC, and gives its records back")
{
    sl::batch_builder b(1700000000000);
    b.add(1700000000000, "k1", false, "v1", false, {{"h", "x"}});
    b.add(1700000000005, {}, true, "v2", false);
    std::string batch = b.finish();
    sl::batch_view v;
    const char* why = nullptr;
    REQUIRE(sl::batch_view::parse(batch.data(), batch.size(), v, why));
    CHECK(v.size() == batch.size());
    CHECK(v.record_count == 2);
    CHECK(v.last_offset_delta == 1);
    CHECK(v.max_ts == 1700000000005);
    CHECK(v.crc_ok(batch.data()));
    std::vector<sl::record_view> got;
    REQUIRE(sl::for_each_record(batch.data(), v, [&](const sl::record_view& r) { got.push_back(r); }));
    REQUIRE(got.size() == 2);
    CHECK(got[0].key == "k1");
    CHECK(got[0].value == "v1");
    REQUIRE(got[0].headers.size() == 1);
    CHECK(got[0].headers[0].key == "h");
    CHECK(got[1].key_null);
    CHECK(got[1].offset == 1);
    CHECK(got[1].timestamp == 1700000000005);

    // The offset and the epoch lie before the CRC; anything after it is covered.
    sl::store_be64(batch.data(), 42);
    CHECK(v.crc_ok(batch.data()));
    for (size_t i = 21; i < batch.size(); ++i)
    {
        batch[i] ^= 1;
        CHECK_FALSE(v.crc_ok(batch.data()));
        batch[i] ^= 1;
    }
    // A batch whose length runs past what was sent is no batch.
    CHECK_FALSE(sl::batch_view::parse(batch.data(), batch.size() - 1, v, why));
}

// ─── groups ─────────────────────────────────────────────────────────────────

namespace
{
st::join_request member(const std::string& group, const std::string& id)
{
    st::join_request r;
    r.group = group;
    r.member_id = id;
    r.client_id = "c";
    r.protocol_type = "consumer";
    r.protocols = {{"range", "md-" + id}};
    return r;
}
}   // namespace

TEST_CASE("two members join, the leader is given both and its assignment reaches the other")
{
    st::group_coordinator g;
    g.initial_delay_ms = 0;
    // A first join without an id is told the one to come back with (KIP-394).
    st::join_request first = member("g", "");
    first.require_known_member = true;
    st::join_reply told;
    g.join(0, first, [&](const st::join_reply& r) { told = r; });
    CHECK(told.error == socketley::kafka::err::member_id_required);
    REQUIRE(!told.member_id.empty());

    st::join_reply a, b;
    bool a_done = false, b_done = false;
    g.join(0, member("g", told.member_id), [&](const st::join_reply& r) { a = r; a_done = true; });
    // Alone in a new group with no delay, it is a generation at once.
    REQUIRE(a_done);
    CHECK(a.error == 0);
    CHECK(a.generation == 1);
    CHECK(a.leader == told.member_id);

    // A second member makes a rebalance, which waits for the first to join again.
    st::join_request second = member("g", "");
    g.join(10, second, [&](const st::join_reply& r) { b = r; b_done = true; });
    CHECK_FALSE(b_done);
    CHECK(g.heartbeat(20, "g", 1, told.member_id) == socketley::kafka::err::rebalance_in_progress);
    a_done = false;
    g.join(30, member("g", told.member_id), [&](const st::join_reply& r) { a = r; a_done = true; });
    REQUIRE(a_done);
    REQUIRE(b_done);
    CHECK(a.generation == 2);
    CHECK(b.generation == 2);
    CHECK(a.leader == b.leader);
    const bool a_leads = a.leader == a.member_id;
    CHECK((a_leads ? a.members.size() : b.members.size()) == 2);
    CHECK((a_leads ? b.members.size() : a.members.size()) == 0);

    // The follower's sync waits for the leader's, which brings its assignment.
    const st::join_reply& lead = a_leads ? a : b;
    const st::join_reply& follow = a_leads ? b : a;
    st::sync_reply fr, lr;
    bool f_done = false;
    g.sync(40, "g", 2, follow.member_id, "consumer", "range", {}, [&](const st::sync_reply& r) { fr = r; f_done = true; });
    CHECK_FALSE(f_done);
    g.sync(41, "g", 2, lead.member_id, "consumer", "range",
           {{lead.member_id, "for-leader"}, {follow.member_id, "for-follower"}}, [&](const st::sync_reply& r) { lr = r; });
    REQUIRE(f_done);
    CHECK(fr.error == 0);
    CHECK(fr.assignment == "for-follower");
    CHECK(lr.assignment == "for-leader");
    CHECK(g.find("g")->state == st::group_state::stable);
    CHECK(g.heartbeat(50, "g", 2, follow.member_id) == 0);
    CHECK(g.heartbeat(50, "g", 1, follow.member_id) == socketley::kafka::err::illegal_generation);

    // A commit from the current generation is taken, one from an old one is not.
    CHECK(g.may_commit("g", 2, follow.member_id) == 0);
    CHECK(g.may_commit("g", 1, follow.member_id) == socketley::kafka::err::illegal_generation);
    CHECK(g.may_commit("g", -1, "") == socketley::kafka::err::unknown_member_id);

    // The follower leaves; the leader is told to rebalance at its next heartbeat.
    const auto errs = g.leave(60, "g", {follow.member_id}, {});
    REQUIRE(errs.size() == 1);
    CHECK(errs[0] == 0);
    CHECK(g.heartbeat(61, "g", 2, lead.member_id) == socketley::kafka::err::rebalance_in_progress);
}

TEST_CASE("a member that stops heartbeating is out of the group after its session")
{
    st::group_coordinator g;
    g.initial_delay_ms = 0;
    st::join_request r = member("g", "");
    r.session_timeout_ms = 10000;
    st::join_reply a;
    g.join(0, r, [&](const st::join_reply& x) { a = x; });
    REQUIRE(a.error == 0);
    st::sync_reply s;
    g.sync(1, "g", a.generation, a.member_id, "", "", {{a.member_id, "x"}}, [&](const st::sync_reply& x) { s = x; });
    CHECK(s.assignment == "x");
    g.tick(9000);
    CHECK(g.find("g")->members.size() == 1);
    g.tick(10002);
    CHECK(g.find("g")->members.empty());
    CHECK(g.find("g")->state == st::group_state::empty);
    // An empty group takes a simple consumer's commit again.
    CHECK(g.may_commit("g", -1, "") == 0);
}

TEST_CASE("a join whose protocols no member shares is refused, and so is a session out of bounds")
{
    st::group_coordinator g;
    g.initial_delay_ms = 0;
    st::join_reply a, b, c;
    g.join(0, member("g", ""), [&](const st::join_reply& x) { a = x; });
    REQUIRE(a.error == 0);
    st::join_request other = member("g", "");
    other.protocols = {{"sticky", ""}};
    g.join(0, other, [&](const st::join_reply& x) { b = x; });
    CHECK(b.error == socketley::kafka::err::inconsistent_group_protocol);
    st::join_request quick = member("h", "");
    quick.session_timeout_ms = 100;
    g.join(0, quick, [&](const st::join_reply& x) { c = x; });
    CHECK(c.error == socketley::kafka::err::invalid_session_timeout);
}

namespace
{
// The group's protocol counts against a count made now from its members.
bool counts_hold(const st::group& g)
{
    std::map<std::string, uint32_t> want;
    for (const auto& [id, m] : g.members)
    {
        std::set<std::string> once;
        for (const auto& p : m.protocols)
            if (once.insert(p.name).second)
                ++want[p.name];
    }
    return std::map<std::string, uint32_t>(g.speakers.begin(), g.speakers.end()) == want;
}
}   // namespace

TEST_CASE("a join is checked against counts of the members' protocols, kept as members come, change and go")
{
    st::group_coordinator g;
    g.initial_delay_ms = 0;
    auto with = [](st::join_request r, std::vector<std::string> names) {
        r.protocols.clear();
        for (auto& n : names)
            r.protocols.push_back({n, ""});
        return r;
    };
    st::join_reply a, b, c, d;
    g.join(0, with(member("g", ""), {"range", "sticky", "range"}), [&](const st::join_reply& x) { a = x; });
    REQUIRE(a.error == 0);
    g.join(1, with(member("g", ""), {"sticky"}), [&](const st::join_reply& x) { b = x; });
    CHECK(b.error == 0);
    const st::group& gr = *g.find("g");
    CHECK(gr.speakers.at("range") == 1);
    CHECK(gr.speakers.at("sticky") == 2);
    CHECK(counts_hold(gr));
    // The second member speaks no range, so a member that speaks only range is refused.
    g.join(2, with(member("g", ""), {"range"}), [&](const st::join_reply& x) { c = x; });
    CHECK(c.error == socketley::kafka::err::inconsistent_group_protocol);
    CHECK(counts_hold(gr));

    // The first member comes back speaking only sticky; its range is no longer counted.
    g.join(3, with(member("g", a.member_id), {"sticky"}), [&](const st::join_reply& x) { a = x; });
    REQUIRE(a.generation == 2);
    REQUIRE(b.generation == 2);
    for (const auto* r : {a.leader == a.member_id ? &b : &a, a.leader == a.member_id ? &a : &b})
        g.sync(3, "g", 2, r->member_id, "consumer", "sticky", {}, [](const st::sync_reply&) {});
    REQUIRE(g.find("g")->state == st::group_state::stable);
    CHECK(gr.speakers.count("range") == 0);
    CHECK(gr.speakers.at("sticky") == 2);
    CHECK(counts_hold(gr));
    // A member asking to change what it speaks is checked against the others, not against itself.
    st::join_reply again;
    g.join(4, with(member("g", b.member_id), {"range"}), [&](const st::join_reply& x) { again = x; });
    CHECK(again.error == socketley::kafka::err::inconsistent_group_protocol);
    CHECK(counts_hold(gr));

    // A member that leaves is no longer counted, and the range-only member is let in alone with the first.
    REQUIRE(g.leave(5, "g", {b.member_id}, {}).at(0) == 0);
    CHECK(gr.speakers.at("sticky") == 1);
    CHECK(counts_hold(gr));
    g.join(6, with(member("g", a.member_id), {"sticky", "range"}), [&](const st::join_reply& x) { a = x; });
    g.join(7, with(member("g", ""), {"range"}), [&](const st::join_reply& x) { d = x; });
    CHECK(d.error != socketley::kafka::err::inconsistent_group_protocol);
    CHECK(gr.speakers.at("range") == 2);
    CHECK(counts_hold(gr));

    // A static member's replacement takes its place and its count.
    st::join_request s1 = with(member("g", ""), {"range"});
    s1.instance_id = "i";
    st::join_reply e, f;
    g.join(8, s1, [&](const st::join_reply& x) { e = x; });
    const size_t before = gr.members.size();
    g.join(9, s1, [&](const st::join_reply& x) { f = x; });
    CHECK(gr.members.size() == before);
    CHECK(counts_hold(gr));

    // Members gone at the rebalance deadline, or silent past their session, leave no count behind.
    g.tick(1000000);
    g.tick(2000000);
    CHECK(gr.members.empty());
    CHECK(gr.speakers.empty());
}

TEST_CASE("a thousand members join one group, each checked once against the counts")
{
    st::group_coordinator g;
    g.initial_delay_ms = 0;
    size_t refused = 0;
    for (int i = 0; i < 1000; ++i)
        g.join(i, member("g", ""), [&](const st::join_reply& x) { refused += x.error == socketley::kafka::err::inconsistent_group_protocol; });
    CHECK(refused == 0);
    CHECK(g.find("g")->members.size() == 1000);
    CHECK(g.find("g")->speakers.at("range") == 1000);
}

// ─── KIP-848 groups ─────────────────────────────────────────────────────────

namespace
{
namespace e = socketley::kafka::err;

struct cg_fixture
{
    st::group_coordinator g;
    std::map<std::string, st::topic_meta> topics;
    std::function<bool(std::string_view)> any = [](std::string_view) { return true; };

    void topic(const std::string& name, int parts, uint8_t idbyte)
    {
        st::topic_meta t;
        t.name = name;
        t.id[0] = idbyte;
        t.owners.assign(static_cast<size_t>(parts), 0);
        topics[name] = t;
    }
    k::uuid id(const std::string& name) { return topics[name].id; }
    st::consumer_answer join(int64_t now, const std::string& member, std::vector<std::string> subs,
                             std::optional<std::string> assignor = std::nullopt)
    {
        st::consumer_beat b;
        b.group = "g";
        b.member_id = member;
        b.epoch = 0;
        b.rebalance_timeout_ms = 30000;
        b.topics = std::move(subs);
        b.assignor = std::move(assignor);
        b.owned = st::tp_set{};
        return g.consumer_heartbeat(now, b, topics, any);
    }
    st::consumer_answer beat(int64_t now, const std::string& member, int32_t epoch,
                             std::optional<st::tp_set> owned = std::nullopt)
    {
        st::consumer_beat b;
        b.group = "g";
        b.member_id = member;
        b.epoch = epoch;
        b.owned = std::move(owned);
        return g.consumer_heartbeat(now, b, topics, any);
    }
};

size_t count(const st::tp_set& s)
{
    size_t n = 0;
    for (const auto& [t, ps] : s)
        n += ps.size();
    return n;
}

bool disjoint(const st::tp_set& a, const st::tp_set& b)
{
    for (const auto& [t, ps] : a)
        if (auto it = b.find(t); it != b.end())
            for (const int32_t p : ps)
                if (it->second.contains(p))
                    return false;
    return true;
}
}   // namespace

TEST_CASE("KIP-848: a second member gets its share only after the first gave it up, and no partition is held twice")
{
    cg_fixture f;
    f.topic("t", 4, 1);
    auto a = f.join(0, "A", {"t"});
    REQUIRE(a.error == 0);
    CHECK(a.epoch == 1);
    REQUIRE(a.assignment);
    CHECK(count(*a.assignment) == 4);
    CHECK(a.interval_ms == f.g.heartbeat_ms);
    st::tp_set a_has = *a.assignment;
    CHECK(f.beat(10, "A", 1, a_has).assignment == std::nullopt);

    // B joins: the target splits, but A still holds everything, so B is told an empty share and to beat again soon.
    auto b = f.join(20, "B", {"t"});
    REQUIRE(b.error == 0);
    CHECK(b.epoch == 2);
    REQUIRE(b.assignment);
    CHECK(count(*b.assignment) == 0);
    CHECK(b.interval_ms == st::group_coordinator::reconciling_heartbeat_ms);
    CHECK(std::string(st::consumer_state_name(*f.g.find("g")->cg)) == "Reconciling");

    // A is told to keep two; its epoch stays until it says it gave the other two up.
    auto a2 = f.beat(30, "A", 1, a_has);
    REQUIRE(a2.error == 0);
    CHECK(a2.epoch == 1);
    REQUIRE(a2.assignment);
    CHECK(count(*a2.assignment) == 2);
    // Still holding them, B gets nothing yet.
    auto b2 = f.beat(40, "B", 2, st::tp_set{});
    CHECK(b2.assignment == std::nullopt);
    a_has = *a2.assignment;
    auto a3 = f.beat(50, "A", 1, a_has);
    REQUIRE(a3.error == 0);
    CHECK(a3.epoch == 2);
    auto b3 = f.beat(60, "B", 2, st::tp_set{});
    REQUIRE(b3.assignment);
    CHECK(count(*b3.assignment) == 2);
    CHECK(disjoint(a_has, *b3.assignment));
    CHECK(b3.interval_ms == f.g.heartbeat_ms);
    CHECK(std::string(st::consumer_state_name(*f.g.find("g")->cg)) == "Stable");

    // A commit with the member's epoch is taken; an old epoch, the classic OffsetCommit version, or no member are not.
    CHECK(f.g.may_commit("g", 2, "A", 9) == e::none);
    CHECK(f.g.may_commit("g", 1, "A", 9) == e::none);
    CHECK(f.g.may_commit("g", 0, "A", 9) == e::stale_member_epoch);
    CHECK(f.g.may_commit("g", 2, "A", 8) == e::unsupported_version);
    CHECK(f.g.may_commit("g", -1, "", 9) == e::unknown_member_id);
    CHECK(f.g.may_fetch("g", "B", 2) == e::none);
    CHECK(f.g.may_fetch("g", "C", 2) == e::unknown_member_id);
}

TEST_CASE("KIP-848: an epoch ahead or behind is fenced, the one before with nothing new is not")
{
    cg_fixture f;
    f.topic("t", 2, 1);
    auto a = f.join(0, "A", {"t"});
    REQUIRE(a.epoch == 1);
    CHECK(f.beat(1, "A", 7).error == e::fenced_member_epoch);
    CHECK(f.beat(1, "Z", 1).error == e::unknown_member_id);
    // A second member raises A to epoch 2 once A gave its half up.
    f.join(2, "B", {"t"});
    const st::tp_set all = *a.assignment;
    auto a2 = f.beat(3, "A", 1, all);
    REQUIRE(a2.assignment);
    auto a3 = f.beat(4, "A", 1, *a2.assignment);
    REQUIRE(a3.epoch == 2);
    // The answer was lost: epoch 1 again, holding a subset of what it has, is taken; holding more is fenced.
    CHECK(f.beat(5, "A", 1, *a2.assignment).error == e::none);
    CHECK(f.beat(6, "A", 1, all).error == e::fenced_member_epoch);
    // Fenced, it joins again with epoch 0 and the same id, and is given a share again.
    auto again = f.join(7, "A", {"t"});
    CHECK(again.error == e::none);
    CHECK(again.epoch > 2);
}

TEST_CASE("KIP-848: a member silent past its session is removed and its partitions go to the others")
{
    cg_fixture f;
    f.topic("t", 4, 1);
    auto a = f.join(0, "A", {"t"});
    auto b = f.join(0, "B", {"t"});
    auto a2 = f.beat(1, "A", 1, *a.assignment);
    REQUIRE(a2.assignment);
    CHECK(f.beat(2, "A", 1, *a2.assignment).epoch == 2);
    auto b2 = f.beat(4, "B", b.epoch, st::tp_set{});
    REQUIRE(b2.assignment);
    CHECK(count(*b2.assignment) == 2);
    f.g.tick(f.g.consumer_session_ms - 100);
    CHECK(f.g.find("g")->cg->members.size() == 2);
    // A keeps beating; B goes silent.
    f.beat(f.g.consumer_session_ms - 50, "A", f.g.find("g")->cg->members["A"].epoch);
    f.g.tick(f.g.consumer_session_ms + 10);
    REQUIRE(f.g.find("g")->cg->members.size() == 1);
    auto a3 = f.beat(f.g.consumer_session_ms + 20, "A", f.g.find("g")->cg->members["A"].epoch);
    REQUIRE(a3.assignment);
    CHECK(count(*a3.assignment) == 4);
}

TEST_CASE("KIP-848: range shares each topic in ranges, uniform balances unequal subscriptions")
{
    cg_fixture f;
    f.topic("a", 3, 1);
    f.topic("b", 3, 2);
    f.join(0, "m1", {"a", "b"}, "range");
    f.join(0, "m2", {"a", "b"}, "range");
    const auto& cg = *f.g.find("g")->cg;
    CHECK(cg.assignor == "range");
    // Co-partitioned: m1 has partitions 0 and 1 of both topics, m2 partition 2 of both.
    CHECK(cg.target.at("m1").at(f.id("a")) == std::set<int32_t>{0, 1});
    CHECK(cg.target.at("m1").at(f.id("b")) == std::set<int32_t>{0, 1});
    CHECK(cg.target.at("m2").at(f.id("a")) == std::set<int32_t>{2});

    cg_fixture u;
    u.topic("a", 6, 1);
    u.topic("b", 2, 2);
    u.join(0, "x", {"a", "b"});
    u.join(0, "y", {"a"});
    u.join(0, "z", {"a"});
    const auto& t = u.g.find("g")->cg->target;
    // Eight partitions over three members; only x can take b's two.
    CHECK(count(t.at("x")) + count(t.at("y")) + count(t.at("z")) == 8);
    CHECK(t.at("x").contains(u.id("b")));
    CHECK(t.at("x").at(u.id("b")).size() == 2);
    for (const auto& m : {"x", "y", "z"})
    {
        CHECK(count(t.at(m)) >= 2);
        CHECK(count(t.at(m)) <= 3);
    }
    CHECK(u.join(0, "w", {"a"}, "cooperative-sticky").error == e::unsupported_assignor);
}

TEST_CASE("KIP-848: a regex reaches the topics that match it, one made later too, and never an internal one")
{
    cg_fixture f;
    f.topic("orders.eu", 1, 1);
    f.topic("payments", 1, 2);
    f.topic("__consumer_offsets", 1, 3);
    f.topics["__consumer_offsets"].internal = true;
    st::consumer_beat b;
    b.group = "g";
    b.member_id = "A";
    b.rebalance_timeout_ms = 1000;
    b.regex = "orders\\..*|__.*";
    b.owned = st::tp_set{};
    auto a = f.g.consumer_heartbeat(0, b, f.topics, f.any);
    REQUIRE(a.error == 0);
    REQUIRE(a.assignment);
    CHECK(a.assignment->size() == 1);
    CHECK(a.assignment->contains(f.id("orders.eu")));
    f.topic("orders.us", 2, 4);
    auto a2 = f.beat(1, "A", a.epoch, *a.assignment);
    REQUIRE(a2.assignment);
    CHECK(count(*a2.assignment) == 3);
    b.regex = "orders(";
    b.member_id = "B";
    CHECK(f.g.consumer_heartbeat(2, b, f.topics, f.any).error == e::invalid_regular_expression);
    // A named topic the member may not describe is refused rather than quietly left out.
    auto none = [](std::string_view t) { return t != "payments"; };
    st::consumer_beat c;
    c.group = "g";
    c.member_id = "C";
    c.rebalance_timeout_ms = 1000;
    c.topics = std::vector<std::string>{"payments"};
    c.owned = st::tp_set{};
    CHECK(f.g.consumer_heartbeat(3, c, f.topics, none).error == e::topic_authorization_failed);
}

TEST_CASE("KIP-848: a static member that leaves with -2 keeps its partitions for the one that comes back")
{
    cg_fixture f;
    f.topic("t", 2, 1);
    st::consumer_beat b;
    b.group = "g";
    b.member_id = "A1";
    b.instance_id = "host-a";
    b.rebalance_timeout_ms = 1000;
    b.topics = std::vector<std::string>{"t"};
    b.owned = st::tp_set{};
    auto a = f.g.consumer_heartbeat(0, b, f.topics, f.any);
    REQUIRE(a.assignment);
    const int32_t epoch = a.epoch;
    // Another process with the same instance id while the first is still in is refused.
    b.member_id = "A2";
    CHECK(f.g.consumer_heartbeat(1, b, f.topics, f.any).error == e::unreleased_instance_id);
    st::consumer_beat leave;
    leave.group = "g";
    leave.member_id = "A1";
    leave.instance_id = "host-a";
    leave.epoch = -2;
    CHECK(f.g.consumer_heartbeat(2, leave, f.topics, f.any).epoch == -2);
    auto back = f.g.consumer_heartbeat(3, b, f.topics, f.any);
    REQUIRE(back.error == 0);
    CHECK(back.member_id == "A2");
    CHECK(back.epoch == epoch);
    REQUIRE(back.assignment);
    CHECK(*back.assignment == *a.assignment);
    CHECK(f.g.find("g")->cg->members.size() == 1);
}

TEST_CASE("KIP-848: a classic group with members is not taken over, an empty one is, offsets and all")
{
    cg_fixture f;
    f.topic("t", 1, 1);
    f.g.initial_delay_ms = 0;
    st::join_reply jr;
    f.g.join(0, member("g", ""), [&](const st::join_reply& r) { jr = r; });
    REQUIRE(jr.error == 0);
    CHECK(f.join(1, "A", {"t"}).error == e::group_id_not_found);
    f.g.leave(2, "g", {jr.member_id}, {});
    f.g.apply_commit("g", "t", 0, st::committed{42, -1, "", 0});
    auto a = f.join(3, "A", {"t"});
    REQUIRE(a.error == 0);
    const st::group* g = f.g.find("g");
    CHECK(g->kind == st::group_kind::consumer);
    CHECK(g->offsets.at("t").at(0).offset == 42);
    // And back: a classic join is refused while the KIP-848 member is in, and taken once it left.
    st::join_reply refused;
    f.g.join(4, member("g", ""), [&](const st::join_reply& r) { refused = r; });
    CHECK(refused.error == e::inconsistent_group_protocol);
    CHECK(f.beat(5, "A", -1).epoch == -1);
    st::join_reply ok;
    f.g.join(6, member("g", ""), [&](const st::join_reply& r) { ok = r; });
    CHECK(ok.error == 0);
    CHECK(f.g.find("g")->kind == st::group_kind::classic);
}

// ─── quotas ─────────────────────────────────────────────────────────────────

TEST_CASE("a quota is taken by Kafka's precedence, and a default meters each user or client on its own")
{
    st::quota_table q;
    std::string why;
    REQUIRE(q.load("# quotas\n"
                   "user=alice client-id=app producer_byte_rate=100\n"
                   "user=alice client-id=<default> producer_byte_rate=200\n"
                   "user=alice producer_byte_rate=300 consumer_byte_rate=301\n"
                   "user=<default> client-id=app producer_byte_rate=400\n"
                   "user=<default> producer_byte_rate=600 request_percentage=50\n"
                   "client-id=app producer_byte_rate=700\n"
                   "client-id=<default> producer_byte_rate=800\n",
                   why));
    const auto bound = [&](std::string_view u, std::string_view c, st::quota_kind k) {
        auto b = q.resolve(u, c, k);
        return b ? b->value : -1.0;
    };
    using qk = st::quota_kind;
    CHECK(bound("alice", "app", qk::produce) == 100);
    CHECK(bound("alice", "other", qk::produce) == 200);
    // The user's own consumer quota though a client entity sets only produce.
    CHECK(bound("alice", "app", qk::fetch) == 301);
    CHECK(bound("bob", "app", qk::produce) == 400);
    CHECK(bound("bob", "other", qk::produce) == 600);
    CHECK(bound("bob", "other", qk::request) == 50);
    CHECK(bound("bob", "other", qk::fetch) == -1);
    // A default user's bound is each user's: alice's and bob's under user=<default> are metered apart.
    CHECK(q.resolve("bob", "x", qk::request)->bucket != q.resolve("carol", "x", qk::request)->bucket);
    // user=alice without a client is one bucket whatever client she uses.
    CHECK(q.resolve("alice", "a1", qk::fetch)->bucket == q.resolve("alice", "a2", qk::fetch)->bucket);

    st::quota_table again;
    REQUIRE(again.load(q.save(), why));
    CHECK(again.all() == q.all());
    CHECK_FALSE(again.load("user=alice\n", why));
    CHECK_FALSE(again.load("user=alice producer_byte_rate=-1\n", why));
    CHECK_FALSE(again.load("user=alice fetch_rate=1\n", why));
    CHECK_FALSE(again.load("host=x producer_byte_rate=1\n", why));
    CHECK(why.find("line 1") != std::string::npos);
    // A name with a space, an equals sign or a percent is kept whole.
    st::quota_entity odd{std::optional<std::string>{"a b=c%"}, std::nullopt};
    st::quota_entity back;
    REQUIRE(st::quota_entity::parse(odd.text(), back));
    CHECK(back == odd);
}

TEST_CASE("the throttle is the rate's excess over the bound times the windows it spans, eleven seconds at most")
{
    st::quota_meter m;
    // Five thousand bytes in the first second against a thousand a second: four seconds' wait.
    CHECK(m.record("b", 5000, 1000, 10'000) == 4000);
    // Within the bound nothing is asked.
    CHECK(m.record("c", 500, 1000, 10'000) == 0);
    // A second later the six thousand span two seconds: (3000 - 1000) / 1000 * 2 s.
    CHECK(m.record("b", 1000, 1000, 11'000) == 4000);
    // Far over, the wait is held to the eleven seconds the windows cover.
    CHECK(m.record("d", 1e9, 1, 10'000) == 11000);
    // Past the windows the old bytes no longer count.
    CHECK(m.record("b", 10, 1000, 30'000) == 0);
    m.sweep(200'000);
    CHECK(m.size() == 0);
}

TEST_CASE("a new client id past the meter's bound shares one bucket with the others, still metered")
{
    st::quota_meter m;
    // As many client ids as the meter keeps, each a bucket of its own, within the bound.
    int64_t within = 0;
    for (size_t i = 0; i < st::quota_meter::max_buckets; ++i)
        within += m.record("client-" + std::to_string(i), 1, 1000, 10'000);
    CHECK(within == 0);
    REQUIRE(m.size() == st::quota_meter::max_buckets);
    // A thousand more add one bucket between them, not a thousand, and their bytes together are over the bound.
    int64_t asked = 0;
    for (int i = 0; i < 1000; ++i)
        asked = m.record("more-" + std::to_string(i), 10, 1000, 10'000);
    CHECK(m.size() == st::quota_meter::max_buckets + 1);
    CHECK(asked > 0);
}

// ─── topics and offsets ─────────────────────────────────────────────────────

TEST_CASE("a committed offset is written as Kafka's __consumer_offsets records and read back")
{
    const std::string key = st::offset_key("billing", "orders", 5);
    // Version 1, group, topic, partition, all big-endian with int16 string lengths.
    CHECK(key == std::string("\x00\x01\x00\x07" "billing" "\x00\x06" "orders" "\x00\x00\x00\x05", 4 + 7 + 2 + 6 + 4));
    std::string g, t;
    int32_t p = 0;
    REQUIRE(st::parse_offset_key(key, g, t, p));
    CHECK(g == "billing");
    CHECK(t == "orders");
    CHECK(p == 5);
    const std::string value = st::offset_value(1234, 3, "meta", 99);
    int64_t off = 0, at = 0;
    int32_t epoch = 0;
    std::string md;
    REQUIRE(st::parse_offset_value(value, off, epoch, md, at));
    CHECK(off == 1234);
    CHECK(epoch == 3);
    CHECK(md == "meta");
    CHECK(at == 99);
    CHECK_FALSE(st::parse_offset_value(value.substr(0, value.size() - 1), off, epoch, md, at));
}

TEST_CASE("the topics file keeps names, ids, owners and settings, escaped, across a save and a load")
{
    const std::string dir = std::filesystem::temp_directory_path() / ("test_stream_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    st::topic_store s;
    std::string why;
    REQUIRE(s.load(dir + "/topics", why));
    CHECK(s.all().empty());
    st::topic_meta t;
    t.name = "orders.eu";
    t.id = st::topic_store::new_id();
    t.owners = {0, 1, 0};
    t.configs["retention.ms"] = "86400000";
    t.configs["message.timestamp.type"] = "Log Append=%Time";
    s.put(t);
    REQUIRE(s.save(why));
    st::topic_store back;
    REQUIRE(back.load(dir + "/topics", why));
    const st::topic_meta* r = back.find("orders.eu");
    REQUIRE(r);
    CHECK(r->id == t.id);
    CHECK(r->owners == t.owners);
    CHECK(r->configs == t.configs);
    CHECK(back.find(t.id) == r);
    // A store loaded afresh and moved over the live one, as a shard does when another made a topic, never carries a
    // generation the live one had: a member's regex is matched again against the new set (R12-S15).
    const uint64_t before = back.generation();
    st::topic_store fresh;
    REQUIRE(fresh.load(dir + "/topics", why));
    back = std::move(fresh);
    CHECK(back.generation() > before);
    std::filesystem::remove_all(dir);

    CHECK(st::topic_store::name_refusal("a/b") != "");
    CHECK(st::topic_store::name_refusal("..") != "");
    CHECK(st::topic_store::name_refusal(std::string(250, 'a')) != "");
    CHECK(st::topic_store::name_refusal("orders_2026-11.eu") == "");
    CHECK(st::topic_store::id_base64(k::uuid{}) == "AAAAAAAAAAAAAAAAAAAAAA");
}

TEST_CASE("a topic setting is checked against its kind, and retention follows the broker's default unless set")
{
    const st::config_key* ms = st::find_config_key("retention.ms");
    REQUIRE(ms);
    CHECK(st::config_value_refusal(*ms, "1d") != "");
    CHECK(st::config_value_refusal(*ms, "-1") == "");
    CHECK(st::config_value_refusal(*st::find_config_key("cleanup.policy"), "compact,delete") == "");
    CHECK(st::config_value_refusal(*st::find_config_key("cleanup.policy"), "purge") != "");
    CHECK_FALSE(st::find_config_key("no.such.setting"));
    st::topic_meta t;
    st::broker_defaults d;
    d.retention_ms = 3600000;
    CHECK(st::config_value(t, d, *ms) == "3600000");
    CHECK(st::log_options(t, d).retention_ms == 3600000);
    t.configs["retention.ms"] = "-1";
    CHECK(st::log_options(t, d).retention_ms == -1);
    t.configs["cleanup.policy"] = "compact";
    t.configs["retention.ms"] = "1000";
    // A topic that only compacts deletes nothing by age.
    CHECK(st::log_options(t, d).retention_ms == -1);
}

// ─── access rules ───────────────────────────────────────────────────────────

#include "runtime/stream/stream_acl.h"
#include <netinet/in.h>

TEST_CASE("an ACL allows what a rule grants and what it implies, and a deny beats every allow")
{
    st::acl_table a;
    std::string why;
    REQUIRE(a.parse("allow User:shop write topic:orders\n"
                    "allow User:billing read topic:orders\n"
                    "allow User:billing read group:billing\n"
                    "allow User:kunde-a all topic:kunde-a.*   # a tenant's own topics\n"
                    "deny  User:*     delete topic:audit\n"
                    "allow User:ops   all    topic:*\n"
                    "allow User:lan   read   topic:metrics 10.0.0.0/8\n",
                    why));
    const auto may = [&](const char* who, st::acl_op op, st::acl_resource r, const char* name, const sockaddr* peer = nullptr) {
        return a.allows(who, op, r, name, peer);
    };
    using op = st::acl_op;
    using res = st::acl_resource;
    CHECK(may("User:shop", op::write, res::topic, "orders"));
    CHECK(may("User:shop", op::describe, res::topic, "orders"));
    CHECK_FALSE(may("User:shop", op::read, res::topic, "orders"));
    CHECK_FALSE(may("User:shop", op::write, res::topic, "orders2"));
    CHECK(may("User:billing", op::read, res::group, "billing"));
    CHECK_FALSE(may("User:billing", op::read, res::group, "other"));
    CHECK(may("User:kunde-a", op::del, res::topic, "kunde-a.invoices"));
    CHECK_FALSE(may("User:kunde-a", op::read, res::topic, "kunde-b.invoices"));
    // The deny of User:* takes delete away from ops, who may do all else to every topic.
    CHECK(may("User:ops", op::alter_configs, res::topic, "audit"));
    CHECK_FALSE(may("User:ops", op::del, res::topic, "audit"));
    CHECK(may("User:ops", op::del, res::topic, "orders"));
    CHECK_FALSE(may("User:nobody", op::describe, res::topic, "orders"));
    sockaddr_in in{};
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = htonl(0x0a010203);
    CHECK(may("User:lan", op::read, res::topic, "metrics", reinterpret_cast<const sockaddr*>(&in)));
    in.sin_addr.s_addr = htonl(0xc0a80001);
    CHECK_FALSE(may("User:lan", op::read, res::topic, "metrics", reinterpret_cast<const sockaddr*>(&in)));
    CHECK_FALSE(may("User:lan", op::read, res::topic, "metrics"));

    st::acl_table b;
    CHECK_FALSE(b.parse("allow shop write topic:x\n", why));
    CHECK(why.find("line 1") != std::string::npos);
    CHECK_FALSE(b.parse("allow User:x scribble topic:x\n", why));
    CHECK_FALSE(b.parse("allow User:x read queue:x\n", why));
    CHECK_FALSE(b.parse("allow User:x read topic:x 300.1.1.1\n", why));
    // A failed parse keeps the rules it had.
    CHECK(a.allows("User:shop", op::write, res::topic, "orders", nullptr));
    CHECK(st::acl_table::kafka_op(op::read) == 3);
    CHECK(st::acl_table::kafka_resource(res::group) == 3);
}

TEST_CASE("the API's ACL rules are written in the file's form and read back the same, and Kafka's numbers map back")
{
    st::acl_table a;
    std::string why;
    REQUIRE(a.parse("allow User:shop write topic:orders\n"
                    "deny User:* delete topic:audit 10.0.0.0/8\n"
                    "allow User:client:svc all topic:svc.*\n"
                    "allow User:ops describe-configs cluster\n"
                    "allow User:x read group:*\n",
                    why));
    st::acl_table back;
    REQUIRE(back.parse(a.text(), why));
    CHECK(back.rules() == a.rules());
    CHECK(a.text().find("allow User:client:svc all topic:svc.*\n") != std::string::npos);
    st::acl_op op{};
    st::acl_resource res{};
    CHECK(st::acl_table::from_kafka_op(st::acl_table::kafka_op(st::acl_op::idempotent_write), op));
    CHECK(op == st::acl_op::idempotent_write);
    CHECK_FALSE(st::acl_table::from_kafka_op(1, op));
    CHECK(st::acl_table::from_kafka_resource(4, res));
    CHECK(res == st::acl_resource::cluster);
    CHECK_FALSE(st::acl_table::from_kafka_resource(1, res));
}

TEST_CASE("a request may decode no more array elements in all than its budget, whatever bytes it brings")
{
    // DeleteGroups v0: an array of group names, each two bytes of an empty string.
    const int32_t n = static_cast<int32_t>(k::reader::element_budget) + 1;
    std::string body;
    body += static_cast<char>(n >> 24);
    body += static_cast<char>(n >> 16);
    body += static_cast<char>(n >> 8);
    body += static_cast<char>(n);
    body.append(static_cast<size_t>(n) * 2, '\0');
    k::reader r(body);
    k::DeleteGroupsRequest q;
    CHECK_FALSE(q.decode(r, 0));
    CHECK(q.groups_names.empty());
    // One element fewer is taken.
    const int32_t m = n - 1;
    std::string ok_body;
    ok_body += static_cast<char>(m >> 24);
    ok_body += static_cast<char>(m >> 16);
    ok_body += static_cast<char>(m >> 8);
    ok_body += static_cast<char>(m);
    ok_body.append(static_cast<size_t>(m) * 2, '\0');
    k::reader r2(ok_body);
    k::DeleteGroupsRequest q2;
    CHECK(q2.decode(r2, 0));
    CHECK(q2.groups_names.size() == static_cast<size_t>(m));
}

TEST_CASE("the disk guard takes a filesystem that reports no size for one it knows nothing of, not for a full one")
{
    namespace ss = socketley::stream;
    struct statvfs fs{};
    // A FUSE filesystem without a statfs of its own (LazyFS): all zeros.
    CHECK_FALSE(ss::disk_sized(fs));
    CHECK_FALSE(ss::disk_low(fs, 256u << 20));
    // A disk of 4 KiB blocks with 40 KiB free: low.
    fs.f_blocks = 1000;
    fs.f_frsize = 4096;
    fs.f_bavail = 10;
    CHECK(ss::disk_low(fs, 256u << 20));
    // With 1 GiB free: not low.
    fs.f_bavail = (1u << 30) / 4096;
    CHECK_FALSE(ss::disk_low(fs, 256u << 20));
}

TEST_CASE("a stream's internal verbs are taken from its own shards and nodes and the daemon alone (B.90)")
{
    namespace ss = socketley::stream;
    using ss::verb;
    // Every internal verb: refused to another runtime, taken from the stream itself and from the daemon (empty).
    const verb internal[] = {verb::topics_changed, verb::cluster_isr, verb::producer_ids, verb::partition_release,
                             verb::shard_load, verb::lease, verb::relay, verb::txn_allow, verb::txn_marker,
                             verb::txn_group_marker, verb::txn_topic, verb::internal_topic, verb::share_state_read,
                             verb::share_state_write, verb::share_reset, verb::txn_add, verb::replica_sizes,
                             verb::node_sizes, verb::streams_purge};
    for (const verb v : internal)
    {
        CAPTURE(static_cast<int>(v));
        CHECK(ss::internal_verb(v));
        CHECK_FALSE(ss::may_send(v, "w", "s"));
        CHECK_FALSE(ss::may_send(v, "s2", "s"));
        CHECK(ss::may_send(v, "s", "s"));
        CHECK(ss::may_send(v, "", "s"));
    }
    // Every other verb of the 255 is a public one any runtime may send (its own checks, the ACL, still apply).
    size_t public_verbs = 0;
    for (int i = 1; i < 256; ++i)
    {
        const auto v = static_cast<verb>(i);
        if (ss::internal_verb(v))
            continue;
        ++public_verbs;
        CHECK(ss::may_send(v, "w", "s"));
    }
    CHECK(public_verbs == 255 - std::size(internal));
    CHECK(ss::may_send(verb::topics, "w", "s"));
    CHECK(ss::may_send(verb::topic_create, "w", "s"));
}

// ─── transactions under transaction.version 2 (KIP-890 part 2) ──────────────

namespace
{
namespace tx = socketley::stream::txn;
namespace kerr = socketley::kafka::err;
tx::meta txn_at(tx::status s, int64_t pid, int16_t epoch)
{
    tx::meta m;
    m.id = "t1";
    m.producer_id = pid;
    m.epoch = epoch;
    m.state = s;
    m.client_tv = 2;
    return m;
}
int16_t end_v2(const tx::meta& m, bool commit, int64_t pid, int16_t epoch, bool& prepare)
{
    prepare = true;   // set by the decision either way
    return tx::decide_end_v2(m, commit, pid, epoch, prepare);
}
}   // namespace

TEST_CASE("KIP-890 v2: the transaction's own producer ends it; an end asked again by the epoch it raised from is answered")
{
    bool prepare = false;
    // Ongoing at epoch 5: the producer's own end prepares it, commit or abort.
    const tx::meta open = txn_at(tx::status::ongoing, 7, 5);
    CHECK(end_v2(open, true, 7, 5, prepare) == kerr::none);
    CHECK(prepare);
    CHECK(end_v2(open, false, 7, 5, prepare) == kerr::none);
    CHECK(prepare);
    // The end raised the epoch to 6. Its retry names 5: answered as the end it repeats, nothing prepared again.
    const tx::meta committed = txn_at(tx::status::complete_commit, 7, 6);
    CHECK(end_v2(committed, true, 7, 5, prepare) == kerr::none);
    CHECK_FALSE(prepare);
    CHECK(end_v2(committed, false, 7, 5, prepare) == kerr::invalid_txn_state);
    const tx::meta aborted = txn_at(tx::status::complete_abort, 7, 6);
    CHECK(end_v2(aborted, false, 7, 5, prepare) == kerr::none);
    CHECK_FALSE(prepare);
    CHECK(end_v2(aborted, true, 7, 5, prepare) == kerr::invalid_txn_state);
    // Asked again while its markers are still being written: the same end waits, the other is refused.
    const tx::meta preparing = txn_at(tx::status::prepare_commit, 7, 6);
    CHECK(end_v2(preparing, true, 7, 5, prepare) == kerr::concurrent_transactions);
    CHECK(end_v2(preparing, false, 7, 5, prepare) == kerr::invalid_txn_state);
    // A retry of an end that never reached completion or preparation is no retry: fenced.
    CHECK(end_v2(txn_at(tx::status::ongoing, 7, 6), true, 7, 5, prepare) == kerr::producer_fenced);
    // The producer's own epoch while the markers are written: not yet.
    CHECK(end_v2(preparing, true, 7, 6, prepare) == kerr::concurrent_transactions);
}

TEST_CASE("KIP-890 v2: an abort of nothing begun raises the epoch, a commit of nothing is refused, others are fenced")
{
    bool prepare = false;
    for (const tx::status s : {tx::status::empty, tx::status::complete_commit, tx::status::complete_abort})
    {
        CAPTURE(static_cast<int>(s));
        const tx::meta m = txn_at(s, 7, 6);
        CHECK(end_v2(m, false, 7, 6, prepare) == kerr::none);
        CHECK(prepare);
        CHECK(end_v2(m, true, 7, 6, prepare) == kerr::invalid_txn_state);
        CHECK_FALSE(prepare);
    }
    const tx::meta open = txn_at(tx::status::ongoing, 7, 6);
    // Two epochs behind (a zombie of the end before the last) and one ahead: fenced; another id: not this one's.
    CHECK(end_v2(open, true, 7, 4, prepare) == kerr::producer_fenced);
    CHECK_FALSE(prepare);
    CHECK(end_v2(open, true, 7, 7, prepare) == kerr::producer_fenced);
    CHECK(end_v2(open, true, 8, 6, prepare) == kerr::invalid_producer_id_mapping);
}

TEST_CASE("KIP-890 v2: an end past the last epoch moves to the next producer id, and a retry by the old id is answered")
{
    bool prepare = false;
    // Before the end: epoch at the limit, the next id chosen; the client goes on with it at epoch 0.
    tx::meta m = txn_at(tx::status::ongoing, 7, INT16_MAX);
    m.next_producer_id = 9;
    CHECK(tx::after_end(m) == std::pair<int64_t, int16_t>{9, 0});
    // Completed: the id moved to 9 at 0, the one it moved from kept for the retry.
    m.state = tx::status::complete_commit;
    m.producer_id = 9;
    m.epoch = 0;
    m.next_producer_id = -1;
    m.prev_producer_id = 7;
    CHECK(tx::after_end(m) == std::pair<int64_t, int16_t>{9, 0});
    CHECK(end_v2(m, true, 7, INT16_MAX, prepare) == kerr::none);
    CHECK_FALSE(prepare);
    CHECK(end_v2(m, false, 7, INT16_MAX, prepare) == kerr::invalid_txn_state);
    // Once the new id has begun a transaction, the old one is no retry any more.
    m.state = tx::status::ongoing;
    CHECK(end_v2(m, true, 7, INT16_MAX, prepare) == kerr::invalid_producer_id_mapping);
    // Without a roll the producer goes on with its own id at the raised epoch.
    CHECK(tx::after_end(txn_at(tx::status::complete_abort, 7, 6)) == std::pair<int64_t, int16_t>{7, 6});
}

TEST_CASE("KIP-890 v2: the client's version and both producer ids live through __transaction_state, an older value reads without them")
{
    tx::meta m = txn_at(tx::status::complete_commit, 7, 6);
    m.partitions = {{"orders", 0}, {"orders", 3}, {"audit", 1}};
    m.groups = {"g1"};
    m.next_producer_id = 11;
    m.prev_producer_id = 5;
    m.started_ms = 1000;
    m.updated_ms = 2000;
    const std::string v = tx::log_value(m);
    tx::meta back;
    REQUIRE(tx::parse_log_value(v, back));
    CHECK(back.producer_id == 7);
    CHECK(back.epoch == 6);
    CHECK(back.state == tx::status::complete_commit);
    CHECK(back.partitions == m.partitions);
    CHECK(back.groups == m.groups);
    CHECK(back.client_tv == 2);
    CHECK(back.next_producer_id == 11);
    CHECK(back.prev_producer_id == 5);
    // A value written before part 2 ends after the groups: transaction.version 1's, no ids to move to or from.
    tx::meta old;
    REQUIRE(tx::parse_log_value(std::string_view(v).substr(0, v.size() - 18), old));
    CHECK(old.groups == m.groups);
    CHECK(old.client_tv == 0);
    CHECK(old.next_producer_id == -1);
    CHECK(old.prev_producer_id == -1);
}
