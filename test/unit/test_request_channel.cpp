#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "../../socketley/shared/ipc/request_channel.h"
#include "../../socketley/shared/ipc/shard_mesh.h"
#include "../../socketley/shared/ipc/shard_ring.h"
#include "../../socketley/shared/loop/event_loop.h"
#include "../../socketley/shared/ipc/worker_protocol.h"

#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

// A request that cannot be answered on this thread.
//
// The channel has always been able to serve a target in this process: the sink
// reads its own memory and fills the reply before it returns.  A target on the
// other side of a socket cannot, and the only ways to pretend otherwise are to
// block the event loop or to make the answer up.  So a sink may now say it
// cannot answer inline; the channel parks the request against a ticket and the
// sink completes it later.
//
// What these tests hold down is that the asking side cannot tell the two apart.
// An origin posts, and on some later turn its on_request_reply() runs with the
// cookie it posted — whichever path the request took.

namespace {

struct recording_origin : request_origin
{
    struct reply { uint64_t cookie; request_status st; std::string payload; };
    std::vector<reply> replies;

    void on_request_reply(uint64_t cookie, request_status st,
                          std::string_view payload) override
    {
        replies.push_back({cookie, st, std::string(payload)});
    }
};

// Answers immediately, as every sink in the tree does today.
struct inline_sink : request_sink
{
    std::string answer{"+PONG\r\n"};
    int calls{0};
    void serve_request(std::string_view, std::string& out) override
    {
        ++calls;
        out += answer;
    }
};

// Takes the request and answers on a later turn — the shape a socket-backed
// sink has.
struct deferred_sink : request_sink
{
    bool accept{true};
    std::vector<uint64_t>    tickets;
    std::vector<std::string> payloads;
    std::vector<std::string> targets;

    void serve_request(std::string_view, std::string& out) override
    {
        // Never reached for this sink; if the channel ever calls it, the reply
        // is wrong in a way the assertions below will see.
        out += "INLINE-WAS-CALLED";
    }
    bool serves_inline() const override { return false; }
    bool serve_deferred(uint64_t ticket, std::string_view target,
                        std::string_view payload) override
    {
        if (!accept)
            return false;
        tickets.push_back(ticket);
        targets.emplace_back(target);
        payloads.emplace_back(payload);
        return true;
    }
};

// Drive the loop until the channel's wakeup has been delivered and the drain
// has run.  The drain is private and reached only through the ring, which is
// deliberate — this exercises the same path the daemon takes.
void pump(event_loop& loop, int rounds = 8)
{
    for (int i = 0; i < rounds; i++)
        loop.poll_completions(1);
}

}   // namespace

TEST_CASE("a sink that answers inline is unchanged")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    inline_sink sink;
    recording_origin origin;
    ch.register_sink("cache", &sink);

    REQUIRE(ch.post(&origin, 7, "cache", "PING", request_class::client));
    pump(loop);

    REQUIRE(origin.replies.size() == 1);
    CHECK(origin.replies[0].cookie == 7);
    CHECK(origin.replies[0].st == request_status::ok);
    CHECK(origin.replies[0].payload == "+PONG\r\n");
    CHECK(sink.calls == 1);
    CHECK(ch.parked_count() == 0);

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("a deferred sink answers nothing until it says so")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    REQUIRE(ch.post(&origin, 42, "remote", "GET k", request_class::client));
    pump(loop);

    // The half that matters: the drain has run, the sink has the request, and
    // the origin has heard nothing.  Without the parking this would either be
    // an answer the sink never gave or a stalled loop.
    REQUIRE(sink.tickets.size() == 1);
    CHECK(sink.payloads[0] == "GET k");
    CHECK(sink.targets[0] == "remote");   // the name reaches the sink, not just the bytes
    CHECK(origin.replies.empty());
    CHECK(ch.parked_count() == 1);

    ch.complete_deferred(sink.tickets[0], request_status::ok, "$1\r\nv\r\n");

    REQUIRE(origin.replies.size() == 1);
    CHECK(origin.replies[0].cookie == 42);          // the cookie it posted with
    CHECK(origin.replies[0].st == request_status::ok);
    CHECK(origin.replies[0].payload == "$1\r\nv\r\n");
    CHECK(ch.parked_count() == 0);

    // Answering the same ticket twice is absorbed, not doubled.
    ch.complete_deferred(sink.tickets[0], request_status::ok, "again");
    CHECK(origin.replies.size() == 1);

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("order is kept across the deferred path")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    for (uint64_t i = 0; i < 4; i++)
        REQUIRE(ch.post(&origin, i, "remote", "q" + std::to_string(i),
                        request_class::client));
    pump(loop);
    REQUIRE(sink.tickets.size() == 4);

    // Completed in the order the sink was given them, which is the order they
    // were posted — the channel promises replies to one origin come back in
    // posting order, and the deferred path must not be the exception.
    for (size_t i = 0; i < 4; i++)
        ch.complete_deferred(sink.tickets[i], request_status::ok,
                             "r" + std::to_string(i));

    REQUIRE(origin.replies.size() == 4);
    for (size_t i = 0; i < 4; i++)
    {
        CHECK(origin.replies[i].cookie == i);
        CHECK(origin.replies[i].payload == "r" + std::to_string(i));
    }

    ch.detach();
    loop.shutdown_ring();
}

namespace {
// An origin that is a runtime, which the channel names on what it asks.
struct named_origin : recording_origin
{
    std::string_view request_from() const override { return "srv"; }
};

// Records who the channel says asks, while it is being given the request.
struct stamp_sink : inline_sink
{
    bool takes{false};
    std::vector<request_stamp> seen;
    bool takes_relayed() const override { return takes; }
    void serve_request(std::string_view p, std::string& out) override
    {
        seen.push_back(request_channel::serving());
        inline_sink::serve_request(p, out);
    }
};
}   // namespace

TEST_CASE("a sink is told who asks, and a client's bytes passed on reach only a sink that takes them (R12-S11)")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    stamp_sink stream_like, cache_like;
    cache_like.takes = true;
    named_origin origin;
    ch.register_sink("ev", &stream_like);
    ch.register_sink("kv", &cache_like);

    REQUIRE(ch.post(&origin, 1, "ev", "asked", request_class::client));
    REQUIRE(ch.post(&origin, 2, "ev", "relayed", request_class::client, true));
    REQUIRE(ch.post(&origin, 3, "kv", "relayed", request_class::client, true));
    pump(loop);

    REQUIRE(origin.replies.size() == 3);
    // The runtime that asked is named, whatever the payload says.
    REQUIRE(stream_like.seen.size() == 1);
    CHECK(stream_like.seen[0].from == "srv");
    CHECK_FALSE(stream_like.seen[0].relayed);
    CHECK(origin.replies[0].st == request_status::ok);
    // A client's bytes never reach a sink that does not serve clients' commands.
    CHECK(origin.replies[1].st == request_status::no_target);
    CHECK(ch.stat_relayed_refused() == 1);
    // A cache takes them, told they are a client's.
    REQUIRE(cache_like.seen.size() == 1);
    CHECK(cache_like.seen[0].relayed);
    CHECK(origin.replies[2].st == request_status::ok);
    // Outside a sink's call nobody is asking.
    CHECK(request_channel::serving().from.empty());

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("a sink that will not take the request answers no_target")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    sink.accept = false;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    REQUIRE(ch.post(&origin, 5, "remote", "GET k", request_class::client));
    pump(loop);

    // Refused outright: nothing is parked, because nothing is ever going to
    // complete it, and the origin is told so rather than left waiting.
    REQUIRE(origin.replies.size() == 1);
    CHECK(origin.replies[0].st == request_status::no_target);
    CHECK(ch.parked_count() == 0);

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("an origin that goes away takes its parked requests with it")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    REQUIRE(ch.post(&origin, 9, "remote", "GET k", request_class::client));
    pump(loop);
    REQUIRE(ch.parked_count() == 1);

    // The runtime that asked is removed while the answer is in flight.  This is
    // the case that decides whether the parked table can grow without bound:
    // the ticket must go with the origin, and a late answer must not reach into
    // storage the manager has retired.
    ch.drop_origin(&origin);
    CHECK(ch.parked_count() == 0);

    ch.complete_deferred(sink.tickets[0], request_status::ok, "too late");
    CHECK(origin.replies.empty());

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("background work cannot fill the parked table a client's request needs")
{
    // A sharded db's shard 0 parked a nudge per sync to each reader, background, in the same table as the writes
    // the readers forwarded to it; a full table answered those writes no_target, and the client saw a 503.
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    for (uint64_t i = 0; i < request_channel::MAX_PARKED; ++i)
        REQUIRE(ch.post(&origin, i, "remote", "nudge", request_class::background));
    pump(loop, 64);

    CHECK(ch.parked_count() == request_channel::MAX_PARKED_BACKGROUND);
    CHECK(origin.replies.size() == request_channel::MAX_PARKED - request_channel::MAX_PARKED_BACKGROUND);
    for (const auto& r : origin.replies)
        CHECK(r.st == request_status::overloaded);

    // Both ways a client's request parks: queued here, and handed in from outside as a worker's mesh does.
    const size_t answered = origin.replies.size();
    REQUIRE(ch.post(&origin, 1u << 20, "remote", "PUT", request_class::client));
    pump(loop);
    CHECK(origin.replies.size() == answered);
    CHECK(ch.park(&origin, 2u << 20, &sink) != 0);
    CHECK(ch.parked_count() == request_channel::MAX_PARKED_BACKGROUND + 2);

    // And a background park from outside stops at the same line.
    CHECK(ch.park(&origin, 3u << 20, &sink, request_class::background) == 0);

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("requests served for another process and a worker's own each keep room the other cannot take")
{
    // A storage shard 0 answered its peers' closes by telling every peer, while each peer's table held its own
    // closes waiting on shard 0: one table for both, full of either, left the other's answer no room until the
    // 30 s deadline.
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    // Served ones stop at three quarters of the bound, whatever the worker's own hold.
    uint64_t served = 0, first = 0;
    for (uint64_t t; (t = ch.park_served(&origin, served, &sink)) != 0; ++served)
        first = first ? first : t;
    CHECK(served == request_channel::MAX_PARKED * 3 / 4);

    // The worker's own still park, up to the whole bound of their own.
    for (uint64_t i = 0; i < request_channel::MAX_PARKED; ++i)
        REQUIRE(ch.post(&origin, 1'000'000 + i, "remote", "GET", request_class::client));
    pump(loop, 64);
    CHECK(origin.replies.empty());
    CHECK(ch.parked_count() == served + request_channel::MAX_PARKED);
    CHECK(ch.park(&origin, 2'000'000, &sink) == 0);

    // A served one answered makes room for the next, though the table is past the whole bound.
    CHECK(ch.park_served(&origin, 3'000'000, &sink) == 0);
    ch.complete_deferred(first, request_status::ok, "x");
    CHECK(ch.park_served(&origin, 3'000'001, &sink) != 0);

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("every request answered overloaded is counted at the bound that refused it")
{
    // A mail runtime's burst was answered overloaded by its own parked table with nothing in stats to say so, and the
    // operator was left to guess which of five bounds it was.
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink sink;
    recording_origin origin;
    ch.register_sink("remote", &sink);

    const std::string before = ch.bound_stats();
    CHECK(before.find("requests_overloaded_parked:0\n") != std::string::npos);
    CHECK(before.find("requests_overloaded_way:0\n") != std::string::npos);
    CHECK(before.find("requests_parked_most:0\n") != std::string::npos);

    const uint64_t extra = 5;
    for (uint64_t i = 0; i < request_channel::MAX_PARKED_BACKGROUND + extra; ++i)
        REQUIRE(ch.post(&origin, i, "remote", "put", request_class::background));
    pump(loop, 64);
    CHECK(ch.stat_overloaded(overload_bound::parked) == extra);
    CHECK(ch.stat_overloaded(overload_bound::way) == 0);
    CHECK(ch.bound_stats().find("requests_parked_most:" + std::to_string(request_channel::MAX_PARKED_BACKGROUND) +
                                "\n") != std::string::npos);

    // A sink that would not take it while its way is there is the way being full.
    struct full_way : deferred_sink
    {
        request_status refusal(std::string_view, size_t) const override { return request_status::overloaded; }
    } full;
    full.accept = false;
    ch.register_sink("full", &full);
    REQUIRE(ch.post(&origin, 1u << 20, "full", "put", request_class::client));
    pump(loop);
    CHECK(ch.stat_overloaded(overload_bound::way) == 1);

    const std::string after = ch.bound_stats();
    CHECK(after.find("requests_overloaded_parked:" + std::to_string(extra) + "\n") != std::string::npos);
    CHECK(after.find("requests_overloaded_way:1\n") != std::string::npos);

    ch.detach();
    loop.shutdown_ring();
}

// ─── the fallback, and why a worker needs one ───────────────────────────────
//
// The daemon holds every runtime, so a name it does not know does not exist.
// A worker holds one, so a name it does not know is the ordinary case: the
// whole rest of the daemon.  Without a fallback `server --cache c` inside a
// worker resolved to nothing on every request — and not to an error, because
// the runtime never even reached the channel.  The client simply waited.

TEST_CASE("an unknown name goes to the default sink, with the name")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink fallback;
    recording_origin origin;
    ch.set_default_sink(&fallback);          // and nothing registered by name

    REQUIRE(ch.post(&origin, 3, "somewhere-else", "GET k", request_class::client));
    pump(loop);

    // The name has to survive: the fallback is registered under no name at all
    // and forwards for every one of them, so it cannot infer which it is
    // holding.  This is what the sink signature carries the target for.
    REQUIRE(fallback.tickets.size() == 1);
    CHECK(fallback.targets[0] == "somewhere-else");
    CHECK(fallback.payloads[0] == "GET k");
    CHECK(origin.replies.empty());

    ch.complete_deferred(fallback.tickets[0], request_status::ok, "v");
    REQUIRE(origin.replies.size() == 1);
    CHECK(origin.replies[0].cookie == 3);
    CHECK(origin.replies[0].payload == "v");

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("a registered name is served here rather than sent to the fallback")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    inline_sink      mine;
    deferred_sink    fallback;
    recording_origin origin;
    ch.register_sink("mine", &mine);
    ch.set_default_sink(&fallback);

    REQUIRE(ch.post(&origin, 1, "mine", "PING", request_class::client));
    pump(loop);

    // Not a preference — a termination condition.  In a worker the fallback is
    // the control socket to the daemon, and the daemon's sink for this worker's
    // own name is the supervisor that would put the request straight back on
    // that socket.  The table entry is what stops the two processes handing one
    // request to each other for ever.
    CHECK(mine.calls == 1);
    CHECK(fallback.tickets.empty());
    REQUIRE(origin.replies.size() == 1);
    CHECK(origin.replies[0].payload == "+PONG\r\n");

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("dropping a sink drops it as the fallback too")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink    fallback;
    recording_origin origin;
    ch.set_default_sink(&fallback);
    REQUIRE(ch.default_sink() == &fallback);

    // Otherwise every unknown name would keep pointing at storage the caller
    // has just withdrawn, which is worse than the no_target it replaces.
    ch.drop_sink(&fallback);
    CHECK(ch.default_sink() == nullptr);

    REQUIRE(ch.post(&origin, 1, "gone", "GET k", request_class::client));
    pump(loop);
    REQUIRE(origin.replies.size() == 1);
    CHECK(origin.replies[0].st == request_status::no_target);
    CHECK(fallback.tickets.empty());

    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("a sink whose process died has its parked requests answered, and stays in the table")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    deferred_sink    dead, other;
    recording_origin origin;
    ch.register_sink("dead", &dead);
    ch.register_sink("other", &other);
    REQUIRE(ch.post(&origin, 1, "dead", "GET a", request_class::client));
    REQUIRE(ch.post(&origin, 2, "dead", "GET b", request_class::client));
    REQUIRE(ch.post(&origin, 3, "other", "GET c", request_class::client));
    pump(loop);
    REQUIRE(ch.parked_count() == 3);
    CHECK(ch.parked(dead.tickets[0]));

    // A restarted worker never saw them, so they are answered once, now, and the late answer is ignored.
    CHECK(ch.drop_parked_for(&dead) == 2);
    CHECK_FALSE(ch.parked(dead.tickets[0]));
    CHECK(ch.parked(other.tickets[0]));
    REQUIRE(origin.replies.size() == 2);
    CHECK(origin.replies[0].st == request_status::dropped);
    ch.complete_deferred(dead.tickets[1], request_status::ok, "late");
    CHECK(origin.replies.size() == 2);

    // The name still reaches it, for the process that replaces the dead one.
    REQUIRE(ch.post(&origin, 4, "dead", "GET d", request_class::client));
    pump(loop);
    CHECK(dead.tickets.size() == 3);

    ch.detach();
    loop.shutdown_ring();
}

// ─── a sibling's link replaced ──────────────────────────────────────────────
//
// A shard whose sibling restarted relays to it until the new link is switched in.  A crossing over the link would
// overtake one relayed just ahead of it, so the sink keeps new crossings until every relayed one is answered and
// then sends them over the link first, in the order they came.

namespace {

// The chan_req frames a link wrote, by ticket, in the order they are on the wire.
std::vector<uint64_t> tickets_on(int fd)
{
    std::string in;
    char buf[65536];
    for (;;)
    {
        const ssize_t n = ::recv(fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n <= 0)
            break;
        in.append(buf, static_cast<size_t>(n));
    }
    std::vector<uint64_t> out;
    size_t off = 0;
    worker_proto::frame_type type{};
    uint16_t ver = 0;
    std::string_view view;
    bool fatal = false;
    while (worker_proto::peek_frame(in, off, type, ver, view, fatal))
    {
        worker_proto::chan_request_view q;
        if (type == worker_proto::frame_type::chan_req && worker_proto::decode_chan_request(view, q))
            out.push_back(q.ticket);
    }
    return out;
}

}   // namespace

TEST_CASE("a new link takes a sibling's crossings only once the relayed ones are answered, the kept ones first")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    int sv[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    shard_link     fresh(sv[0], 1, &ch, nullptr, nullptr);
    deferred_sink  daemon;
    recording_origin origin;
    mesh_sink sink(nullptr, &daemon, &ch, 1);
    ch.register_sink("c#1", &sink);

    REQUIRE(ch.post(&origin, 1, "c#1", "SET k 1", request_class::client));
    pump(loop);
    REQUIRE(daemon.tickets.size() == 1);
    CHECK(sink.stat_relayed() == 1);

    sink.hold_for(&fresh);
    REQUIRE(ch.post(&origin, 2, "c#1", "GET k", request_class::client));
    REQUIRE(ch.post(&origin, 3, "c#1", "SET k 2", request_class::client));
    pump(loop);
    CHECK(daemon.tickets.size() == 1);
    CHECK(sink.relays_owed());
    CHECK(tickets_on(sv[1]).empty());

    ch.complete_deferred(daemon.tickets[0], request_status::ok, "+OK\r\n");
    CHECK_FALSE(sink.relays_owed());
    sink.switch_to(&fresh);
    REQUIRE(ch.post(&origin, 4, "c#1", "GET k", request_class::client));
    pump(loop);
    fresh.pump();

    // Every crossing went one way or the other, once: the first relayed, the rest over the link in order.
    const std::vector<uint64_t> wire = tickets_on(sv[1]);
    REQUIRE(wire.size() == 3);
    CHECK(wire[0] < wire[1]);
    CHECK(wire[1] < wire[2]);
    CHECK(sink.stat_direct() == 3);
    CHECK(sink.stat_relayed() == 1);
    CHECK(sink.link() == &fresh);

    ::close(sv[1]);
    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("a new link that ends before it is switched in sends what was kept the long way")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    int sv[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    shard_link     fresh(sv[0], 1, &ch, nullptr, nullptr);
    deferred_sink  daemon;
    recording_origin origin;
    mesh_sink sink(nullptr, &daemon, &ch, 1);
    ch.register_sink("c#1", &sink);

    sink.hold_for(&fresh);
    REQUIRE(ch.post(&origin, 1, "c#1", "SET k 1", request_class::client));
    REQUIRE(ch.post(&origin, 2, "c#1", "GET k", request_class::client));
    pump(loop);
    CHECK(daemon.tickets.empty());

    fresh.die("test", /*expected=*/true);
    sink.give_up_hold();
    REQUIRE(daemon.tickets.size() == 2);
    CHECK(daemon.tickets[0] < daemon.tickets[1]);
    CHECK(daemon.payloads[0] == "SET k 1");
    CHECK(sink.stat_relayed() == 2);
    CHECK(origin.replies.empty());

    ::close(sv[1]);
    ch.detach();
    loop.shutdown_ring();
}

namespace {

// Who the link said asks, at each request it handed over.
mesh_verdict record_stamp(void* ctx, shard_link*, uint64_t, std::string_view, std::string_view, std::string& reply)
{
    static_cast<std::vector<request_stamp>*>(ctx)->push_back(request_channel::serving());
    reply = "ok";
    return mesh_verdict::served;
}

// A chan_req as a sibling's worker writes it, naming whom that worker is serving at the time.
void send_chan_req(int fd, uint64_t ticket, std::string_view from)
{
    const std::string f = worker_proto::frame(worker_proto::frame_type::chan_req,
                                              worker_proto::encode_chan_request(ticket, "s", "asked", from, false));
    REQUIRE(::send(fd, f.data(), f.size(), 0) == static_cast<ssize_t>(f.size()));
}

}   // namespace

TEST_CASE("a request over a link to another runtime is served as that runtime, whatever its frame names")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    // A link to runtime c, as the daemon's introduction makes it, and one to a sibling shard.
    int sv[2], sib[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sib) == 0);
    std::vector<request_stamp> seen, seen_sib;
    shard_link to_c(sv[0], 0, &ch, record_stamp, &seen, "runtime c");
    to_c.set_peer_runtime("c");
    shard_link to_shard(sib[0], 1, &ch, record_stamp, &seen_sib);
    REQUIRE(to_c.attach(loop));
    REQUIRE(to_shard.attach(loop));

    // c's worker names whom it serves: nobody for its own script's request (the daemon's stamp), and s while it
    // serves a request s made of it. Neither is who asks.
    send_chan_req(sv[1], 1, "");
    send_chan_req(sv[1], 2, "s");
    // A sibling shard's worker names the runtime its request came from, which it is.
    send_chan_req(sib[1], 3, "w");
    pump(loop);
    to_c.pump();
    to_shard.pump();

    REQUIRE(seen.size() == 2);
    CHECK(seen[0].from == "c");
    CHECK(seen[1].from == "c");
    REQUIRE(seen_sib.size() == 1);
    CHECK(seen_sib[0].from == "w");
    CHECK(request_channel::serving().from.empty());

    ::close(sv[1]);
    ::close(sib[1]);
    ch.detach();
    loop.shutdown_ring();
}

TEST_CASE("an answer from another process completes only a request its sink or its link was given")
{
    event_loop loop;
    REQUIRE(loop.init());
    request_channel ch;
    ch.attach(loop);

    // Two runtimes in workers of their own, as the daemon holds them, and a request for each.
    deferred_sink cache, other;
    recording_origin origin;
    ch.register_sink("cache", &cache);
    ch.register_sink("other", &other);
    REQUIRE(ch.post(&origin, 1, "cache", "GET secret", request_class::client));
    REQUIRE(ch.post(&origin, 2, "other", "PING", request_class::client));
    pump(loop);
    REQUIRE(cache.tickets.size() == 1);
    REQUIRE(other.tickets.size() == 1);

    // The other runtime's worker answers the cache's ticket, which it can count its way to.
    CHECK_FALSE(ch.complete_deferred_from(&other, cache.tickets[0], request_status::ok, "$6\r\nforged\r\n"));
    CHECK(origin.replies.empty());
    CHECK(ch.parked(cache.tickets[0]));
    // Its own is taken, and the cache's answer still reaches the asker.
    CHECK(ch.complete_deferred_from(&other, other.tickets[0], request_status::ok, "+PONG\r\n"));
    CHECK(ch.complete_deferred_from(&cache, cache.tickets[0], request_status::ok, "$1\r\nv\r\n"));
    REQUIRE(origin.replies.size() == 2);
    CHECK(origin.replies[0].cookie == 2);
    CHECK(origin.replies[1].cookie == 1);
    CHECK(origin.replies[1].payload == "$1\r\nv\r\n");

    // The same over a link to another runtime's worker: an answer naming a ticket the link never carried is dropped.
    REQUIRE(ch.post(&origin, 3, "cache", "GET secret", request_class::client));
    pump(loop);
    REQUIRE(cache.tickets.size() == 2);
    int sv[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    shard_link to_c(sv[0], 0, &ch, nullptr, nullptr, "runtime c");
    to_c.set_peer_runtime("c");
    REQUIRE(to_c.attach(loop));
    const std::string f = worker_proto::frame(
        worker_proto::frame_type::chan_rep,
        worker_proto::encode_chan_reply(cache.tickets[1], static_cast<uint8_t>(request_status::ok), "$6\r\nforged\r\n"));
    REQUIRE(::send(sv[1], f.data(), f.size(), 0) == static_cast<ssize_t>(f.size()));
    pump(loop);
    to_c.pump();
    pump(loop);
    CHECK(origin.replies.size() == 2);
    CHECK(ch.parked(cache.tickets[1]));
    ch.complete_deferred(cache.tickets[1], request_status::ok, "$1\r\nv\r\n");
    REQUIRE(origin.replies.size() == 3);
    CHECK(origin.replies[2].payload == "$1\r\nv\r\n");

    ::close(sv[1]);
    ch.detach();
    loop.shutdown_ring();
}

// ─── the wire a socket-backed sink would use ────────────────────────────────
//
// Deliberately not the target's own client protocol.  The cache's text replies
// are not self-delimiting — ten commands answer over several lines ending in
// `end\n` — so a client could only find the end of one by knowing which command
// produced it.  RESP would be self-delimiting but cannot be produced faithfully:
// process_command() splits positionally and `SET k hello world` stores
// "hello world", so building arrays needs an arity table per command.  A
// length-prefixed frame needs neither: the payload passes through untouched and
// the ticket pairs answer with question.

TEST_CASE("a channel request survives the frame")
{
    using namespace worker_proto;
    const std::string payload = "GET k\nSET a hello world\n";
    auto f = encode_chan_request(4242, "cachename", payload);

    chan_request_wire q;
    REQUIRE(decode_chan_request(f, q));
    CHECK(q.ticket == 4242);
    CHECK(q.target == "cachename");
    // Verbatim, spaces and newlines intact: nothing on this wire parses cache
    // commands, which is the entire reason it was chosen.
    CHECK(q.payload == payload);
}

TEST_CASE("a channel request carries who asks and whether it is a client's bytes; an older frame reads as the daemon's")
{
    using namespace worker_proto;
    auto f = encode_chan_request(9, "ev", "PAYLOAD", "srv", true);
    chan_request_wire q;
    REQUIRE(decode_chan_request(f, q));
    CHECK(q.payload == "PAYLOAD");
    CHECK(q.from == "srv");
    CHECK(q.relayed);
    chan_request_view v;
    REQUIRE(decode_chan_request(f, v));
    CHECK(v.from == "srv");
    CHECK(v.relayed);

    // A frame of a build before the stamp ends after the payload: it is read, as the daemon's own request.
    std::string old;
    socketley::bytes::append64(old, 9);
    put_str(old, "ev");
    put_str(old, "PAYLOAD");
    chan_request_wire o;
    REQUIRE(decode_chan_request(old, o));
    CHECK(o.payload == "PAYLOAD");
    CHECK(o.from.empty());
    CHECK_FALSE(o.relayed);

    // The frame built straight into a writer's queue says the same, and its size is what it writes.
    std::string w;
    append_chan_request_frame(w, 9, "ev", "PAYLOAD", "srv", true);
    CHECK(w.size() == chan_request_frame_size("ev", "PAYLOAD", "srv"));
    chan_request_view wv;
    REQUIRE(decode_chan_request(std::string_view(w).substr(header_size), wv));
    CHECK(wv.from == "srv");
    CHECK(wv.relayed);
}

TEST_CASE("a channel reply survives the frame")
{
    using namespace worker_proto;
    auto g = encode_chan_reply(4242, static_cast<uint8_t>(request_status::ok),
                               "$5\r\nhello\r\n");
    chan_reply_wire p;
    REQUIRE(decode_chan_reply(g, p));
    CHECK(p.ticket == 4242);
    CHECK(p.status == static_cast<uint8_t>(request_status::ok));
    CHECK(p.payload == "$5\r\nhello\r\n");
}

TEST_CASE("a truncated frame is refused rather than read past")
{
    using namespace worker_proto;
    auto f = encode_chan_request(1, "cache", "GET k");
    for (size_t cut : {size_t(0), size_t(3), size_t(7), f.size() - 1})
    {
        chan_request_wire q;
        CHECK_FALSE(decode_chan_request(std::string_view(f).substr(0, cut), q));
    }
}

namespace {

struct handed
{
    std::vector<std::string> payloads;
    std::vector<int>         fds;
};

void record_handoff(void* ctx, shard_link*, worker_proto::frame_type type, std::string_view payload, int fd)
{
    if (type != worker_proto::frame_type::conn_handoff)
        return;
    auto* h = static_cast<handed*>(ctx);
    h->payloads.emplace_back(payload);
    h->fds.push_back(fd);
}

ino_t inode_of(int fd)
{
    struct stat st{};
    return ::fstat(fd, &st) == 0 ? st.st_ino : 0;
}

}   // namespace

TEST_CASE("a descriptor handed off behind a busy link rides on its next send, each with its own frame")
{
    event_loop loop;
    REQUIRE(loop.init());
    int sv[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    handed got;
    shard_link from(sv[0], 1, nullptr, nullptr, nullptr);
    shard_link to(sv[1], 0, nullptr, nullptr, &got);
    to.enable_fd_passing(record_handoff);
    REQUIRE(from.attach(loop));
    REQUIRE(to.attach(loop));
    // The hello each end says first goes out, so the link is idle.
    for (int i = 0; i < 4; i++)
    {
        from.pump();
        to.pump();
        loop.poll_completions(1);
    }

    int p1[2], p2[2];
    REQUIRE(::pipe(p1) == 0);
    REQUIRE(::pipe(p2) == 0);

    // An idle link sends frame and descriptor at once; a note queued after it leaves the link owing.
    CHECK(from.send_with_fd(worker_proto::frame_type::conn_handoff, "one", p1[0]) == shard_link::fd_send::sent);
    REQUIRE(from.send_note(worker_proto::frame_type::shard_note, "busy"));
    CHECK(from.send_with_fd(worker_proto::frame_type::conn_handoff, "two", p2[0]) == shard_link::fd_send::sent);
    // A second while one still waits is turned away, since the far end would hand it to the wrong frame.
    CHECK(from.send_with_fd(worker_proto::frame_type::conn_handoff, "three", p2[1]) == shard_link::fd_send::busy);

    for (int i = 0; i < 32 && got.fds.size() < 2; i++)
    {
        from.pump();
        to.pump();
        loop.poll_completions(1);
    }
    REQUIRE(got.payloads.size() == 2);
    CHECK(got.payloads[0] == "one");
    CHECK(got.payloads[1] == "two");
    REQUIRE(got.fds[0] >= 0);
    REQUIRE(got.fds[1] >= 0);
    CHECK(inode_of(got.fds[0]) == inode_of(p1[0]));
    CHECK(inode_of(got.fds[1]) == inode_of(p2[0]));

    for (int fd : got.fds)
        ::close(fd);
    for (int fd : { p1[0], p1[1], p2[0], p2[1] })
        ::close(fd);
    loop.shutdown_ring();
}

// ─── The ring between two shards ────────────────────────────────────────────

namespace {

// A ring mapped twice in one process, its producer on one mapping and its consumer on the other, as two shards map it.
struct ring_pair
{
    shard_ring::region made, taken;
    std::optional<shard_ring::producer> tx;
    std::optional<shard_ring::consumer> rx;
    explicit ring_pair(size_t cap)
    {
        REQUIRE(made.create(cap));
        const int fd = made.release_fd();
        REQUIRE(taken.adopt(::dup(fd)));
        ::close(fd);
        tx.emplace(taken);
        rx.emplace(made);
    }
    bool push(std::string_view f)
    {
        char* at = tx->reserve(f.size());
        if (!at)
            return false;
        std::memcpy(at, f.data(), f.size());
        tx->commit();
        return true;
    }
    std::vector<std::string> drain()
    {
        std::vector<std::string> got;
        rx->drain([&](std::string_view f) { got.emplace_back(f); return true; });
        return got;
    }
};

std::string numbered(size_t i, size_t len)
{
    std::string s = std::to_string(i) + ":";
    s.resize(std::max(len, s.size()), static_cast<char>('a' + i % 26));
    return s;
}

// What a link hands on, notes and connections alike, in the order it handed them.
struct arrivals
{
    std::vector<std::string> seen;
    std::vector<int> fds;
};

void arrival_note(void* ctx, worker_proto::frame_type, std::string_view payload)
{
    static_cast<arrivals*>(ctx)->seen.emplace_back(payload);
}

void arrival_handoff(void* ctx, shard_link*, worker_proto::frame_type type, std::string_view payload, int fd)
{
    if (type != worker_proto::frame_type::conn_handoff)
        return;
    auto* a = static_cast<arrivals*>(ctx);
    a->seen.push_back("fd:" + std::string(payload));
    a->fds.push_back(fd);
}

void turn(event_loop& loop, shard_link& a, shard_link& b, int rounds = 1)
{
    for (int i = 0; i < rounds; i++)
    {
        a.pump();
        b.pump();
        loop.poll_completions(1);
    }
}

}   // namespace

TEST_CASE("a ring hands every frame over in order across its end, and refuses what does not fit")
{
    ring_pair r(4096);
    CHECK(r.tx->max_frame() == 4096 / 4 - shard_ring::record_header);
    CHECK_FALSE(r.push(std::string(r.tx->max_frame() + 1, 'x')));

    // Sizes that do not divide the ring, so records meet its end at every offset and some wrap.
    std::vector<std::string> sent, got;
    size_t next = 0;
    for (int round = 0; round < 200; round++)
    {
        for (int k = 0; k < 3; k++)
        {
            std::string f = numbered(next, 1 + (next * 37) % 700);
            if (!r.push(f))
                break;
            sent.push_back(std::move(f));
            ++next;
        }
        r.tx->publish();
        for (auto& f : r.drain())
            got.push_back(std::move(f));
    }
    CHECK(next > 300);
    CHECK(got == sent);

    // Full: nothing more until the consumer releases what it read, then all of it again.
    size_t taken = 0;
    while (r.push(std::string(500, 'f')))
        ++taken;
    CHECK(taken >= 6);
    CHECK(taken <= 8);
    r.tx->publish();
    CHECK(r.drain().size() == taken);
    CHECK(r.push(std::string(500, 'g')));
}

TEST_CASE("a ring's consumer is woken only when it said it sleeps, and does not sleep past a frame")
{
    ring_pair r(4096);
    // Awake: a publish asks for no wake.
    REQUIRE(r.push("one"));
    CHECK_FALSE(r.tx->publish());
    // A frame is waiting, so the consumer may not sleep.
    CHECK(r.rx->ready());
    CHECK_FALSE(r.rx->sleep());
    CHECK(r.drain().size() == 1);
    // Nothing waiting: it sleeps, and the next publish says to wake it, once.
    CHECK(r.rx->sleep());
    REQUIRE(r.push("two"));
    CHECK(r.tx->publish());
    REQUIRE(r.push("three"));
    CHECK_FALSE(r.tx->publish());
    r.rx->woke();
    CHECK(r.drain().size() == 2);
}

TEST_CASE("two linked shards set up rings and send through them, the socket keeping the order for what does not fit")
{
    event_loop loop;
    REQUIRE(loop.init());
    int sv[2];
    REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    mesh_waker wa, wb;
    REQUIRE(wa.open());
    REQUIRE(wb.open());
    arrivals got, back;
    shard_link a(sv[0], 1, nullptr, nullptr, &back);
    shard_link b(sv[1], 0, nullptr, nullptr, &got);
    a.set_noter(arrival_note);
    b.set_noter(arrival_note);
    b.enable_fd_passing(arrival_handoff);
    a.enable_ring(&wa, 65536);
    b.enable_ring(&wb, 65536);
    REQUIRE(a.attach(loop));
    REQUIRE(b.attach(loop));
    wa.attach(loop);
    wb.attach(loop);
    for (int i = 0; i < 32 && !(a.ring_up() && b.ring_up()); i++)
        turn(loop, a, b);
    REQUIRE(a.ring_up());
    REQUIRE(b.ring_up());
    CHECK(a.peer_level() == worker_proto::mesh_level);

    // Small notes go by the ring.
    std::vector<std::string> want;
    for (int i = 0; i < 50; i++)
    {
        want.push_back("n" + std::to_string(i));
        REQUIRE(a.send_note(worker_proto::frame_type::shard_note, want.back()));
    }
    turn(loop, a, b, 4);
    CHECK(got.seen == want);
    CHECK(a.ring_frames() == 50);

    // One too long for the ring, a connection, and enough notes to fill it while the far end does not read: each
    // goes by the socket or the ring as it can, and the far end sees them in the order they were sent.
    got.seen.clear();
    want.clear();
    int p[2];
    REQUIRE(::pipe(p) == 0);
    const uint64_t before = a.ring_frames();
    for (int i = 0; i < 400; i++)
    {
        std::string n = numbered(static_cast<size_t>(i), i == 300 ? 40000 : 300);
        if (i == 120)
        {
            want.push_back("fd:x");
            REQUIRE(a.send_with_fd(worker_proto::frame_type::conn_handoff, "x", p[0]) != shard_link::fd_send::gone);
        }
        want.push_back(n);
        REQUIRE(a.send_note(worker_proto::frame_type::shard_note, n));
    }
    // The far end reads its socket before it looks at its ring, as a worker's turn does: the connection, the first
    // frame on the socket, still comes after the notes the ring took before it.
    for (int i = 0; i < 4; i++)
    {
        a.pump();
        loop.poll_completions(1);
    }
    for (int i = 0; i < 64 && got.seen.size() < want.size(); i++)
        turn(loop, a, b);
    CHECK(got.seen.size() == want.size());
    CHECK(got.seen == want);
    const uint64_t by_ring = a.ring_frames() - before;
    CHECK(by_ring > 0);
    CHECK(by_ring < 400);
    REQUIRE(got.fds.size() == 1);
    CHECK(inode_of(got.fds[0]) == inode_of(p[0]));
    ::close(got.fds[0]);

    // The far end said it sleeps: a frame goes by the socket, whose read wakes it, and no eventfd is written.
    turn(loop, a, b, 2);
    uint64_t wakes = wb.wakes();
    REQUIRE(b.ring_sleep());
    got.seen.clear();
    const uint64_t frames = a.ring_frames();
    REQUIRE(a.send_note(worker_proto::frame_type::shard_note, "asleep"));
    CHECK(a.ring_frames() == frames);
    a.pump();
    for (int i = 0; i < 8 && got.seen.empty(); i++)
        loop.poll_completions(1);
    b.ring_woke();
    CHECK(got.seen == std::vector<std::string>{"asleep"});
    CHECK(wb.wakes() == wakes);

    // A frame put into the ring before the far end said it sleeps wakes it through its eventfd once published.
    turn(loop, a, b, 2);
    wakes = wb.wakes();
    got.seen.clear();
    REQUIRE(a.send_note(worker_proto::frame_type::shard_note, "wake"));
    CHECK(a.ring_frames() == frames + 1);
    REQUIRE(b.ring_sleep());
    a.pump();
    for (int i = 0; i < 8 && wb.wakes() == wakes; i++)
        loop.poll_completions(1);
    CHECK(wb.wakes() == wakes + 1);
    b.ring_woke();
    b.pump();
    CHECK(got.seen == std::vector<std::string>{"wake"});

    // And the other way.
    REQUIRE(b.send_note(worker_proto::frame_type::shard_note, "back"));
    turn(loop, a, b, 4);
    CHECK(back.seen == std::vector<std::string>{"back"});

    ::close(p[0]);
    ::close(p[1]);
    loop.shutdown_ring();
}
