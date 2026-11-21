// server_conn's answers queued whole (queue_out): each in the order it was answered, a large one moved rather than
// copied behind what is queued, and every byte counted as owed until it is taken.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "../../socketley/shared/http/conn_server.h"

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
