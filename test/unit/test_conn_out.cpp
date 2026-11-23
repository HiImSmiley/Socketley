// server_conn's answers queued whole (queue_out): each in the order it was answered, a large one moved rather than
// copied behind what is queued, and every byte counted as owed until it is taken.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "../../socketley/shared/http/conn_server.h"
#include "../../socketley/shared/util/spare_buffers.h"

using socketley::http::server_conn;

namespace
{

// What a flush sends, in order: `out` taken whole each time, as conn_server::flush swaps it into `sending`.
std::string drain(server_conn& c)
{
    std::string sent;
    for (;;)
    {
        c.take_queued();
        if (c.out.empty())
            return sent;
        sent += c.out;
        c.out.clear();
    }
}

}   // namespace

TEST_CASE("answers go out in the order they were answered, small ones after a large one too")
{
    server_conn c;
    const std::string big(server_conn::queue_whole_from, 'B');
    c.queue_out("a");
    c.queue_out("b");
    c.queue_out(big);
    c.queue_out("c");
    c.queue_out(big + "2");
    c.queue_out("d");
    CHECK(c.out == "ab");
    CHECK(c.out_more.size() == 4);
    CHECK(drain(c) == "ab" + big + "c" + big + "2" + "d");
    CHECK(c.out_more.empty());
    CHECK(c.out_more_bytes == 0);
}

TEST_CASE("a large answer behind another is moved into out whole, its buffer not copied")
{
    server_conn c;
    std::string first(server_conn::queue_whole_from, 'x');
    std::string second(server_conn::queue_whole_from * 2, 'y');
    const char* where = second.data();
    c.queue_out(std::move(first));
    c.queue_out(std::move(second));
    CHECK(c.out.size() == server_conn::queue_whole_from);
    c.out.clear();
    c.take_queued();
    CHECK(c.out.data() == where);
}

TEST_CASE("what is queued counts as owed, so reading stops behind it as behind out")
{
    server_conn c;
    c.queue_out(std::string(100, 'a'));
    c.queue_out(std::string(server_conn::queue_whole_from, 'b'));
    c.queue_out(std::string(10, 'c'));
    CHECK(c.unsent() == 100 + server_conn::queue_whole_from + 10);
    c.out.clear();
    c.take_queued();
    CHECK(c.unsent() == server_conn::queue_whole_from + 10);
}

TEST_CASE("an answer's buffer, once sent and replaced by the next one, is kept for the next answer of its size")
{
    namespace spare = socketley::spare;
    server_conn c;
    std::string first(1u << 20, 'x');
    std::string second(1u << 20, 'y');
    c.queue_out(std::move(first));
    c.queue_out(std::move(second));
    // `out` holds the first; once it is sent (flush empties it, its storage kept), the second replaces it and the
    // first's storage is kept for the next answer.
    const char* sent = c.out.data();
    c.out.clear();
    c.take_queued();
    REQUIRE(c.out.size() == (1u << 20));
    std::string next;
    spare::take(next, 1u << 20);
    CHECK(next.capacity() >= (1u << 20));
    CHECK(next.data() == sent);
    CHECK(next.empty());
}

TEST_CASE("spare buffers keep 64 KiB to 8 MiB + 64 KiB, at most 32 of them and 32 MiB")
{
    namespace spare = socketley::spare;
    const auto kept = [](size_t n)
    {
        std::string s;
        s.reserve(n);
        spare::give_back(std::move(s));
        std::string t;
        spare::take(t, n);
        return t.capacity() >= n;
    };
    CHECK_FALSE(kept(32u << 10));
    CHECK(kept(64u << 10));
    CHECK(kept(8u << 20));
    CHECK_FALSE(kept(9u << 20));
    // What other tests left kept is taken first, so the pool is empty.
    for (int i = 0; i < 64; ++i)
    {
        std::string t;
        spare::take(t, 64u << 10);
    }
    // 33 buffers of 1 MiB given back: 32 are kept.
    for (int i = 0; i < 33; ++i)
    {
        std::string s;
        s.reserve(1u << 20);
        spare::give_back(std::move(s));
    }
    int got = 0;
    for (int i = 0; i < 40; ++i)
    {
        std::string t;
        spare::take(t, 1u << 20);
        got += t.capacity() >= (1u << 20);
    }
    CHECK(got == 32);
    // A buffer asked of a string that has room already is not swapped.
    std::string full;
    full.reserve(2u << 20);
    const char* own = full.data();
    spare::take(full, 1u << 20);
    CHECK(full.data() == own);
}
