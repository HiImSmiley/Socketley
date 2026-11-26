// The one grammar of target URLs, what a target's answer means, the delivery queue and its pause.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/ipc/delivery_queue.h"
#include "shared/ipc/runtime_target.h"

using namespace socketley;

namespace
{
constexpr uint32_t all_kinds = 0x1ff;
constexpr target_rules plain{all_kinds, false, 0};

runtime_target parsed(std::string_view url, const target_rules& r = plain)
{
    runtime_target t;
    std::string why;
    REQUIRE_MESSAGE(parse_runtime_target(url, r, t, why), url, ": ", why);
    return t;
}

std::string refused(std::string_view url, const target_rules& r = plain)
{
    runtime_target t;
    std::string why;
    CHECK_MESSAGE(!parse_runtime_target(url, r, t, why), url);
    return why;
}
}   // namespace

TEST_CASE("each kind reads into its runtime and fields")
{
    auto t = parsed("cache://c1/stream/events");
    CHECK((t.kind == target_kind::cache_stream && t.runtime == "c1" && t.name == "events"));
    t = parsed("cache://c1/channel/alarms");
    CHECK((t.kind == target_kind::cache_channel && t.name == "alarms"));
    t = parsed("db://fleet/devices/abc");
    CHECK((t.kind == target_kind::db && t.name == "devices" && t.detail == "abc"));
    t = parsed("storage://raw/logs/mqtt");
    CHECK((t.kind == target_kind::storage && t.name == "logs" && t.detail == "mqtt/"));
    t = parsed("server://chat");
    CHECK((t.kind == target_kind::server && t.runtime == "chat" && t.name.empty()));
    t = parsed("mqtt://b/alerts/disk");
    CHECK((t.kind == target_kind::mqtt && t.name == "alerts/disk"));
    t = parsed("stream://ev/orders?key=id");
    CHECK((t.kind == target_kind::stream && t.name == "orders" && t.detail == "id" && t.keyed));
    t = parsed("stream://ev/orders");
    CHECK((!t.keyed && t.detail.empty()));
    t = parsed("mail://m/ops@example.com,dev@example.com");
    CHECK((t.kind == target_kind::mail && t.name == "ops@example.com,dev@example.com"));
    t = parsed("https://hooks.example.com:8443/in");
    CHECK((t.kind == target_kind::webhook && t.http.tls && t.http.port == 8443 && t.http.path == "/in"));
}

TEST_CASE("a malformed target says the form of its kind")
{
    CHECK(refused("cache://c1/stack/x").starts_with("a cache target is"));
    CHECK(refused("cache://c1/stream/").find("runtime target") != std::string::npos);
    CHECK(refused("cache:///stream/x").find("runtime target") != std::string::npos);
    CHECK(refused("server://s/more").starts_with("a server target is"));
    CHECK(refused("db://f/devices/a/b").starts_with("a db target is"));
    CHECK(refused("mail://m/nobody").starts_with("a mail target is"));
    CHECK(refused("stream://ev/a/b").starts_with("a stream target is"));
    CHECK(refused("stream://ev/a?id=1").starts_with("a stream target is"));
    CHECK(refused("c1/stream/x").find("is not") != std::string::npos);
    CHECK(refused("bad name://x").find("is not") != std::string::npos);
}

TEST_CASE("a broker's topic is checked here only where no placeholder fills it in")
{
    CHECK(refused("mqtt://b/a/+/c").starts_with("an mqtt target is"));
    CHECK(refused("mqtt://b/$SYS/x").starts_with("an mqtt target is"));
    CHECK(refused("mqtt://b/a\xff").starts_with("an mqtt target is"));
    const target_rules rule{all_kinds, true, 1};
    CHECK(parsed("mqtt://b/copy/%1", rule).name == "copy/%1");
}

TEST_CASE("placeholders follow the rule's filter, and a time only a storage prefix")
{
    const target_rules one_plus{all_kinds, true, 1};
    CHECK(parsed("db://f/devices/%1", one_plus).detail == "%1");
    CHECK(refused("db://f/devices/%2", one_plus).find("%2") != std::string::npos);
    CHECK(refused("db://f/dev%c", one_plus).find("%c") != std::string::npos);
    CHECK(parsed("storage://raw/logs/%Y/%m/", one_plus).detail == "%Y/%m/");
    CHECK(refused("cache://c/stream/%Y", one_plus).find("time") != std::string::npos);
    CHECK(refused("db://f/devices/%t", one_plus).find("%t") != std::string::npos);
    // Without placeholders a '%' is only a character.
    CHECK(parsed("cache://c/stream/%2").name == "%2");
}

TEST_CASE("a caller takes only its kinds")
{
    const target_rules notifier{kind_bit(target_kind::webhook) | kind_bit(target_kind::mqtt), false, 0};
    CHECK(refused("db://f/x", notifier).find("is not") != std::string::npos);
    CHECK(refused("http://h/x", {kind_bit(target_kind::mqtt), false, 0}).find("is not mqtt://") != std::string::npos);
    CHECK(parsed("mqtt://b/t", notifier).kind == target_kind::mqtt);
}

TEST_CASE("an answer is delivered, refused or tried again, by its kind")
{
    std::string why;
    CHECK(judge_reply(target_kind::cache_stream, "1700000000000-0", why) == reply_verdict::delivered);
    CHECK(judge_reply(target_kind::cache_stream, "ERR wrong type", why) == reply_verdict::refused);
    CHECK(judge_reply(target_kind::mqtt, "ok", why) == reply_verdict::delivered);
    CHECK(judge_reply(target_kind::stream, "error: partition offline", why) == reply_verdict::retry);
    CHECK(judge_reply(target_kind::stream, "error: the shard leading the partition did not answer", why) ==
          reply_verdict::retry);
    CHECK(judge_reply(target_kind::stream, "error: no topic named x", why) == reply_verdict::refused);
    CHECK(judge_reply(target_kind::mail, "error: no such address", why) == reply_verdict::refused);
    CHECK(judge_reply(target_kind::webhook, "503", why) == reply_verdict::retry);
    CHECK(judge_reply(target_kind::webhook, "400", why) == reply_verdict::refused);
    CHECK(judge_reply(target_kind::webhook, "204", why) == reply_verdict::delivered);
}

TEST_CASE("the queue drops its oldest past the limit and puts a request back in its place")
{
    delivery_queue q;
    for (int i = 0; i < 5; ++i)
        q.push("r" + std::to_string(i), 3, "full", "dropped");
    CHECK(q.queue.size() == 3);
    CHECK(q.dropped == 2);
    CHECK(q.queue.front().bytes == "r2");
    queued_request a = std::move(q.queue.front());
    q.queue.pop_front();
    queued_request b = std::move(q.queue.front());
    q.queue.pop_front();
    // The older first, so a request put back at the front rather than in its place would come out of order.
    q.put_back(std::move(a));
    q.put_back(std::move(b));
    REQUIRE(q.queue.size() == 3);
    CHECK((q.queue[0].bytes == "r2" && q.queue[1].bytes == "r3" && q.queue[2].bytes == "r4"));
    CHECK(q.ready(0, 64));
    CHECK(!q.ready(0, 0));
}

TEST_CASE("the pause doubles from its first step up to its cap, and starts again after a delivery")
{
    delivery_queue q;
    q.back_off(1000);
    CHECK(q.retry_at_ms == 1200);
    q.back_off(1000);
    CHECK(q.retry_at_ms == 1400);
    for (int i = 0; i < 10; ++i)
        q.back_off(0);
    CHECK(q.retry_at_ms == 5000);
    CHECK(!q.ready(4999, 64));
    q.took();
    q.back_off(0);
    CHECK(q.retry_at_ms == 200);
    reconnect_policy notifier{250, 8000};
    CHECK(notifier.next() == 250);
    CHECK(notifier.next() == 500);
    for (int i = 0; i < 20; ++i)
        notifier.next();
    CHECK(notifier.next() == 8000);
}

TEST_CASE("the steps of the client, the server and the tunnel agent, each with its jitter and never past it")
{
    // client and server: 1, 2, 4, 8 and then 16 s, plus less than half a second.
    const reconnect_policy dial{1000, 16000, 500};
    const int64_t steps[] = {1000, 2000, 4000, 8000, 16000, 16000, 16000};
    bool varied = false;
    for (uint32_t n = 1; n <= 7; ++n)
        for (int k = 0; k < 50; ++k)
        {
            const int64_t p = dial.pause_after(n);
            CHECK(p >= steps[n - 1]);
            CHECK(p < steps[n - 1] + 500);
            varied |= p != steps[n - 1];
        }
    CHECK(varied);
    // The tunnel agent: 1 s doubled to 30, plus up to a second, counted in whole seconds.
    reconnect_policy agent{1000, 30000, 2000};
    for (int64_t want : {1, 2, 4, 8, 16, 30, 30})
    {
        const int64_t s = agent.next() / 1000;
        CHECK(s >= want);
        CHECK(s <= want + 1);
    }
    agent.reset();
    CHECK(agent.next() / 1000 <= 2);
}
