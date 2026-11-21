#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <random>
#include <string>

#include "shared/loop/in_buffer.h"

using socketley::in_buffer;

TEST_CASE("what is read is what is left, taken off the front")
{
    in_buffer b;
    CHECK(b.empty());
    b.append("GET /a\r\n\r\nGET /b\r\n\r\n");
    CHECK(b.size() == 20);
    CHECK(b.find("\r\n\r\n") == 6);
    b.consume(10);
    CHECK(b.view() == "GET /b\r\n\r\n");
    CHECK(b.find("\r\n\r\n") == 6);
    CHECK(b.find('/') == 4);
    CHECK(b[0] == 'G');
    CHECK(b.starts_with("GET /b"));
    CHECK(b.view(4, 2) == "/b");
    CHECK(std::string_view(b) == "GET /b\r\n\r\n");
    b.consume(10);
    CHECK(b.empty());
    CHECK(b.size() == 0);
}

TEST_CASE("taking requests moves nothing: the rest stays where it was read")
{
    in_buffer b;
    std::string reqs;
    for (int i = 0; i < 1000; i++)
        reqs += "0123456789";
    b.append(reqs);
    for (int i = 0; i < 999; i++)
    {
        const char* rest = b.data() + 10;
        b.consume(10);
        REQUIRE(b.data() == rest);
        REQUIRE(b.view() == std::string_view(reqs).substr(10 * (i + 1)));
    }
    b.consume(10);
    CHECK(b.empty());
}

TEST_CASE("an append that fits keeps the taken front, one that would grow gives it back first")
{
    in_buffer b;
    b.reserve(64);
    const size_t cap = b.capacity();
    b.append(std::string(40, 'a'));
    b.consume(30);
    const char* rest = b.data();
    b.append(std::string(cap - 40, 'b'));
    CHECK(b.data() == rest);
    CHECK(b.capacity() == cap);
    // One more byte would grow the allocation, so the ten left are moved down first and it still fits.
    b.append("c", 1);
    CHECK(b.capacity() == cap);
    CHECK(b.size() == 10 + (cap - 40) + 1);
    CHECK(b.view(0, 10) == std::string(10, 'a'));
    CHECK(b.view(10, cap - 40) == std::string(cap - 40, 'b'));
    CHECK(b.view(cap - 30) == "c");
}

TEST_CASE("a buffer read to its end starts again at the front")
{
    in_buffer b;
    b.append("abc");
    b.consume(3);
    b.append("de");
    CHECK(b.view() == "de");
    b.consume(5);
    CHECK(b.empty());
}

TEST_CASE("what is left is cut and rewritten in place")
{
    in_buffer b;
    b.append("xxGET / HTTP/1.1\r\n\r\nbody");
    b.consume(2);
    b.replace(0, 5, "GET /long/path");
    CHECK(b.view() == "GET /long/path HTTP/1.1\r\n\r\nbody");
    b.resize(14);
    CHECK(b.view() == "GET /long/path");
}

TEST_CASE("handed out, assigned, moved and released")
{
    in_buffer b;
    b.append("xxhello");
    b.consume(2);
    CHECK(b.take() == "hello");
    CHECK(b.empty());
    b.append("xxworld");
    b.consume(2);
    size_t front = 9;
    const std::string whole = b.take_whole(front);
    CHECK(front == 2);
    CHECK(std::string_view(whole).substr(front) == "world");
    CHECK(b.empty());
    b.assign("again");
    CHECK(b.view() == "again");
    b = std::string("swapped");
    CHECK(b.view() == "swapped");
    b.consume(4);
    in_buffer c(std::move(b));
    CHECK(c.view() == "ped");
    CHECK(b.empty());
    in_buffer d;
    d = std::move(c);
    CHECK(d.view() == "ped");
    in_buffer e(d);
    CHECK(e.view() == "ped");
    d.consume(3);
    d.release();
    CHECK(d.empty());
    CHECK(d.capacity() < 64);
}

TEST_CASE("any mix of appends and takes leaves exactly what a string would")
{
    std::mt19937 rng(7);
    in_buffer b;
    std::string model;
    for (int i = 0; i < 20000; i++)
    {
        if (rng() % 2)
        {
            std::string s(rng() % 300, static_cast<char>('a' + rng() % 26));
            b.append(s);
            model += s;
        }
        else if (!model.empty())
        {
            const size_t n = rng() % (model.size() + 1);
            b.consume(n);
            model.erase(0, n);
        }
        REQUIRE(b.size() == model.size());
        REQUIRE(b.view() == model);
    }
}
