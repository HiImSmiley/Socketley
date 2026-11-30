// runtime/sql/db_notify: notifications held to the commit, folded within a transaction, delivered in commit order to
// the sessions listening; listen changes effective at the commit.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <vector>

#include "runtime/sql/db_notify.h"

namespace db = socketley::sql::db;

TEST_CASE("notifications reach the listeners at the commit, once per channel and payload, in order")
{
    db::notify_hub hub;
    std::vector<std::string> a_got, b_got;
    const uint64_t a = hub.attach(100, [&](const db::notification& n) {
        a_got.push_back(std::to_string(n.sender_pid) + ":" + n.channel + ":" + n.payload);
    });
    const uint64_t b = hub.attach(200, [&](const db::notification& n) {
        b_got.push_back(std::to_string(n.sender_pid) + ":" + n.channel + ":" + n.payload);
    });
    db::notify_pending pa;
    pa.listen("jobs");
    // Not yet listening: the LISTEN takes effect at the commit.
    CHECK(hub.channels(a).empty());
    hub.commit(a, pa);
    CHECK(hub.channels(a) == std::vector<std::string>{"jobs"});
    db::notify_pending pb;
    db::db_error err;
    REQUIRE(pb.notify("jobs", "1", err));
    REQUIRE(pb.notify("jobs", "1", err));   // folded
    REQUIRE(pb.notify("jobs", "2", err));
    REQUIRE(pb.notify("other", "x", err));
    CHECK(a_got.empty());
    hub.commit(b, pb);
    CHECK(a_got == std::vector<std::string>{"200:jobs:1", "200:jobs:2"});
    CHECK(b_got.empty());
    // A transaction rolled back is its pending dropped: nothing reaches anyone.
    db::notify_pending rolled;
    REQUIRE(rolled.notify("jobs", "lost", err));
    rolled = db::notify_pending{};
    hub.commit(b, rolled);
    CHECK(a_got.size() == 2);
    // The sender hears itself when it listens; UNLISTEN * ends all.
    db::notify_pending self;
    self.listen("me");
    REQUIRE(self.notify("me", "hi", err));
    hub.commit(a, self);
    CHECK(a_got.back() == "100:me:hi");
    db::notify_pending off;
    off.unlisten("*");
    hub.commit(a, off);
    CHECK(hub.channels(a).empty());
    hub.detach(b);
    CHECK(hub.sessions() == 1);
}

TEST_CASE("NOTIFY refuses what Postgres refuses")
{
    db::notify_pending p;
    db::db_error err;
    CHECK_FALSE(p.notify("", "x", err));
    CHECK(err.sqlstate == "22023");
    CHECK_FALSE(p.notify(std::string(64, 'c'), "x", err));
    CHECK(p.notify(std::string(63, 'c'), std::string(7999, 'p'), err));
    CHECK_FALSE(p.notify("c", std::string(8000, 'p'), err));
    CHECK(err.message == "payload string too long");
}
