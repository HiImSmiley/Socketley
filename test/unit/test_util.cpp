#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include <functional>
#include <algorithm>
#include <deque>

#include "shared/http/cookie.h"
#include "shared/net/failure_bar.h"
#include "shared/util/ascii.h"
#include "shared/util/number_parse.h"
#include "shared/util/settings.h"
#include "shared/util/ring_queue.h"
#include "shared/util/proc_stat.h"
#include "shared/util/byte_codec.h"
#include "shared/util/civil_time.h"
#include "shared/net/ip_block.h"
#include "shared/net/rate_bucket.h"
#include "shared/runtime/stats_text.h"
#include "shared/loop/line_framing.h"
#include "shared/util/logging.h"

#include <chrono>
#include <random>
#include <string>
#include <vector>

#include <cstdio>
#include <cstdlib>

#include <arpa/inet.h>
#include <sys/wait.h>
#include <unistd.h>

// The small helpers in shared/util that every runtime leans on.

TEST_CASE("a log line longer than stdio's staging buffer stays whole when processes share stderr")
{
    char path[] = "/tmp/socketley-test-util-log-XXXXXX";
    const int fd = ::mkstemp(path);
    REQUIRE(fd >= 0);
    ::unlink(path);
    constexpr int writers = 4, lines = 400;
    const std::string body(300, 'x');
    for (int w = 0; w < writers; ++w)
    {
        const pid_t pid = ::fork();
        REQUIRE(pid >= 0);
        if (pid == 0)
        {
            ::dup2(fd, STDERR_FILENO);
            logger::g_prefix = "writer " + std::to_string(w) + ": ";
            for (int i = 0; i < lines; ++i)
                LOG_INFO(body.c_str());
            ::_exit(0);
        }
    }
    for (int w = 0; w < writers; ++w)
    {
        int status = 0;
        CHECK(::wait(&status) > 0);
    }
    std::string all;
    char buf[65536];
    for (ssize_t n; (n = ::pread(fd, buf, sizeof buf, static_cast<off_t>(all.size()))) > 0;)
        all.append(buf, static_cast<size_t>(n));
    ::close(fd);
    // Every line is a header, one writer's prefix and the whole body, and there is one per call.
    const std::string tail = ": " + body;
    int whole = 0, cut = 0;
    for (size_t pos = 0; pos < all.size();)
    {
        size_t nl = all.find('\n', pos);
        if (nl == std::string::npos)
            nl = all.size();
        const std::string_view line(all.data() + pos, nl - pos);
        pos = nl + 1;
        const auto at = line.find("] writer ");
        if (at != std::string_view::npos && line.size() == at + 10 + tail.size() && line.ends_with(tail))
            ++whole;
        else
            ++cut;
    }
    CHECK(cut == 0);
    CHECK(whole == writers * lines);
}

TEST_CASE("ASCII case folds A to Z and nothing else")
{
    std::string s = "HgEtAlL";
    socketley::ascii::lower_in_place(s);
    CHECK(s == "hgetall");
    // A byte past ASCII is no letter here, whatever a locale would make of it.
    std::string latin = "\xC4\xD6@[`{";
    socketley::ascii::lower_in_place(latin);
    CHECK(latin == "\xC4\xD6@[`{");
    CHECK(socketley::ascii::iequals("MaxLen", "MAXLEN"));
    CHECK_FALSE(socketley::ascii::iequals("maxlen", "maxle"));
    CHECK_FALSE(socketley::ascii::iequals("@", "`"));
    CHECK(socketley::ascii::upper('z') == 'Z');
}

TEST_CASE("a process's /proc stat line is read from after its name, and a gone one reads as nothing")
{
    socketley::proc_stat st;
    REQUIRE(socketley::read_proc_stat(::getpid(), st));
    CHECK(st.state == 'R');
    CHECK(st.rss_pages > 0);
    // Burning a little CPU moves the ticks, which is what a wedge check measures.
    const uint64_t before = st.utime + st.stime;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    volatile uint64_t spin = 0;
    while (st.utime + st.stime == before && std::chrono::steady_clock::now() < until)
    {
        for (uint64_t i = 0; i < 1000000; ++i)
            spin = spin + i;
        REQUIRE(socketley::read_proc_stat(::getpid(), st));
    }
    CHECK(st.utime + st.stime > before);
    socketley::proc_stat gone{'x', 1, 2, 3};
    CHECK_FALSE(socketley::read_proc_stat(0x7ffffff0, gone));
    CHECK(gone.state == 'x');
}

TEST_CASE("every cookie of a name is visited in order until one is taken")
{
    const std::string_view h = "a=1; skl=first;skl=second; \tskl=third; skl2=no; xskl=no";
    std::string seen;
    CHECK_FALSE(socketley::http::for_each_cookie(h, "skl", [&](std::string_view v) {
        seen += std::string(v) + ",";
        return false;
    }));
    CHECK(seen == "first,second,third,");
    CHECK(socketley::http::for_each_cookie(h, "skl", [](std::string_view v) { return v == "second"; }));
    CHECK(socketley::http::cookie_value(h, "skl") == "first");
    CHECK(socketley::http::cookie_value(h, "a") == "1");
    CHECK(socketley::http::cookie_value(h, "missing").empty());
    CHECK(socketley::http::cookie_value("skl=", "skl").empty());
}

TEST_CASE("the cookies a proxy took are left out of what it forwards, every other one kept")
{
    CHECK(socketley::http::without_cookies(" a=1; skl=x;skl_known=y; \tb=2;skl =z; skl2=3", {"skl", "skl_known"}) ==
          "a=1; b=2; skl2=3");
    CHECK(socketley::http::without_cookies("skl=x; skl=y", {"skl"}).empty());
    CHECK(socketley::http::without_cookies("theme=dark", {"skl"}) == "theme=dark");
    CHECK(socketley::http::without_cookies("", {"skl"}).empty());
}

TEST_CASE("a number in the environment is read whole or not at all")
{
    const auto read = [](const char* v) {
        ::setenv("SOCKETLEY_TEST_NUMBER", v, 1);
        return socketley::getenv_whole<uint32_t>("SOCKETLEY_TEST_NUMBER", 1, 4096);
    };
    CHECK(read("512") == 512u);
    // A typo is the default, never the number read off its front.
    CHECK_FALSE(read("512x"));
    CHECK_FALSE(read(" 512"));
    CHECK_FALSE(read("+512"));
    CHECK_FALSE(read(""));
    CHECK_FALSE(read("-1"));
    CHECK_FALSE(read("0"));
    CHECK_FALSE(read("4097"));
    CHECK_FALSE(read("99999999999"));
    ::unsetenv("SOCKETLEY_TEST_NUMBER");
    CHECK_FALSE(socketley::getenv_whole<uint32_t>("SOCKETLEY_TEST_NUMBER"));
}

TEST_CASE("an address that keeps failing is barred until its window ends, and the remembered ones are bounded")
{
    using namespace std::chrono_literals;
    socketley::failure_bar bar(3, 15min, 64);
    const auto t0 = socketley::failure_bar::clock::now();
    for (int i = 0; i < 2; ++i)
        bar.missed("a", t0);
    CHECK(bar.barred_for("a", t0) == 0);
    bar.missed("a", t0 + 1s);
    CHECK(bar.barred_for("a", t0 + 1s) == 15 * 60 - 1);
    CHECK(bar.barred_for("a", t0 + 15min - 500ms) == 1);
    CHECK(bar.barred_for("b", t0 + 1s) == 0);
    // The window is counted from the first failure, so it ends whole and counting starts again.
    CHECK(bar.barred_for("a", t0 + 15min) == 0);
    bar.missed("a", t0 + 15min);
    CHECK(bar.barred_for("a", t0 + 15min) == 0);
    // A flood of new addresses past the bound keeps the newest and forgets the oldest.
    for (int i = 0; i < 1000; ++i)
        for (int k = 0; k < 3; ++k)
            bar.missed("flood" + std::to_string(i), t0 + std::chrono::seconds(i));
    CHECK(bar.barred_for("flood999", t0 + 999s) > 0);
    CHECK(bar.barred_for("flood0", t0 + 1s) == 0);
}

TEST_CASE("a setting is read through its table entry: its range, its flag rule and its name in the file")
{
    namespace st = socketley::settings;
    ::setenv("SOCKETLEY_STORAGE_HASH_THREADS", "4", 1);
    CHECK(st::number<unsigned>("SOCKETLEY_STORAGE_HASH_THREADS") == 4u);
    // Past the table's range, or no whole number, is the default and never a guess.
    ::setenv("SOCKETLEY_STORAGE_HASH_THREADS", "17", 1);
    CHECK_FALSE(st::number<unsigned>("SOCKETLEY_STORAGE_HASH_THREADS"));
    ::setenv("SOCKETLEY_STORAGE_HASH_THREADS", "4x", 1);
    CHECK_FALSE(st::number<unsigned>("SOCKETLEY_STORAGE_HASH_THREADS"));
    ::unsetenv("SOCKETLEY_STORAGE_HASH_THREADS");
    CHECK_FALSE(st::number<unsigned>("SOCKETLEY_STORAGE_HASH_THREADS"));
    // A table range wider than the type asked for is still bounded by the type.
    ::setenv("SOCKETLEY_STORAGE_HOT_BYTES", "70000", 1);
    CHECK_FALSE(st::number<uint16_t>("SOCKETLEY_STORAGE_HOT_BYTES"));
    CHECK(st::number<uint64_t>("SOCKETLEY_STORAGE_HOT_BYTES") == 70000u);
    ::unsetenv("SOCKETLEY_STORAGE_HOT_BYTES");

    ::unsetenv("SOCKETLEY_PROXY_SPLICE");
    CHECK_FALSE(st::flag("SOCKETLEY_PROXY_SPLICE", false));
    ::setenv("SOCKETLEY_PROXY_SPLICE", "1", 1);
    CHECK(st::flag("SOCKETLEY_PROXY_SPLICE", false));
    ::setenv("SOCKETLEY_PROXY_SPLICE", "0", 1);
    CHECK_FALSE(st::flag("SOCKETLEY_PROXY_SPLICE", true));
    ::setenv("SOCKETLEY_PROXY_SPLICE", "", 1);
    CHECK(st::flag("SOCKETLEY_PROXY_SPLICE", true));
    ::unsetenv("SOCKETLEY_PROXY_SPLICE");

    const st::setting* s = st::by_config_name("storage_hash_threads");
    REQUIRE(s);
    CHECK(s->name == "SOCKETLEY_STORAGE_HASH_THREADS");
    CHECK(st::refusal(*s, "4").empty());
    CHECK(st::refusal(*s, "99") == "storage_hash_threads is 99, not a whole number from 0 to 16");
    CHECK_FALSE(st::by_config_name("SOCKETLEY_STORAGE_HASH_THREADS"));
    CHECK_FALSE(st::by_config_name("no_such_thing"));
    // Every name is the program's own, and the file's spelling of each leads back to it.
    for (const st::setting& e : st::table)
    {
        CHECK(e.name.starts_with("SOCKETLEY_"));
        CHECK(st::by_config_name(st::config_name(e)) == &e);
        CHECK_FALSE(e.meaning.empty());
    }
}

TEST_CASE("a frame opens with its marker, and a flag is one byte that is 0 or 1")
{
    socketley::bytes::writer w("cross:");
    w.flag(true);
    w.flag(false);
    const std::string frame = w.take();
    CHECK(frame == std::string("cross:\x01\x00", 8));

    socketley::bytes::reader r(frame);
    bool a = false, b = true;
    CHECK_FALSE(socketley::bytes::reader(frame).marker("other:"));
    CHECK(r.marker("cross:"));
    CHECK(r.flag(a));
    CHECK(r.flag(b));
    CHECK(a);
    CHECK_FALSE(b);
    CHECK(r.left() == 0);

    bool c = false;
    CHECK_FALSE(socketley::bytes::reader(std::string_view("\x02", 1)).flag(c));
}

TEST_CASE("a stats text is read field by field, the last line too without a newline")
{
    const std::string_view text = "name:a\nnot a field\nbytes:10\nbytes:20\nlast_error:disk: full";
    std::vector<std::pair<std::string, std::string>> seen;
    socketley::stats_text::for_each_field(text, [&](std::string_view k, std::string_view v) {
        seen.emplace_back(k, v);
    });
    REQUIRE(seen.size() == 4);
    CHECK(seen[3] == std::pair<std::string, std::string>{"last_error", "disk: full"});
    CHECK(socketley::stats_text::field(text, "bytes") == "10");
    CHECK(socketley::stats_text::field(text, "last_error") == "disk: full");
    CHECK(socketley::stats_text::field(text, "byte").empty());
    CHECK(socketley::stats_text::field("", "name").empty());

    size_t calls = 0;
    socketley::stats_text::for_each_field(text, [&](std::string_view, std::string_view) { return ++calls < 2; });
    CHECK(calls == 2);
}

TEST_CASE("the line index finds every newline and counts the lines on_message is handed, long lines too")
{
    // Lines short and long around the 64 bytes past which the index hands its search to memchr, some empty or
    // ending in '\r', in buffers of every length mod 16.
    std::mt19937 rng(7);
    socketley::line_ends ends;
    for (int round = 0; round < 400; ++round)
    {
        std::string data;
        const size_t want = 1 + rng() % 9000;
        while (data.size() < want)
        {
            const unsigned kind = rng() % 6;
            const size_t n = kind == 0 ? 0 : kind < 3 ? rng() % 20 : kind < 5 ? 40 + rng() % 60 : 100 + rng() % 5000;
            data.append(n, 'x');
            if (rng() % 4 == 0)
                data += '\r';
            data += '\n';
        }
        if (rng() % 2)
            data.append(rng() % 40, 'y');
        std::vector<uint32_t> at;
        size_t lines = 0, start = 0;
        for (size_t i = 0; i < data.size(); ++i)
        {
            if (data[i] != '\n')
                continue;
            at.push_back(static_cast<uint32_t>(i));
            lines += i != start && !(i == start + 1 && data[start] == '\r');
            start = i + 1;
        }
        const size_t got = socketley::index_lines(data.data(), data.size(), ends);
        REQUIRE(ends.size == at.size());
        CHECK(std::equal(at.begin(), at.end(), ends.at.get()));
        CHECK(got == lines);
        CHECK(got == socketley::count_lines(data.data(), data.size()));
    }
}

TEST_CASE("little-endian 16 bits: the least significant byte first, read back at every value")
{
    namespace b = socketley::bytes;
    unsigned char buf[3]{0x55, 0x55, 0x55};
    b::store16(buf, 0x1234);
    CHECK((buf[0] == 0x34 && buf[1] == 0x12 && buf[2] == 0x55));
    CHECK(b::load16(buf) == 0x1234);
    std::string out;
    for (uint32_t v = 0; v <= 0xFFFF; ++v)
        b::append16(out, static_cast<uint16_t>(v));
    REQUIRE(out.size() == 2u * 65536);
    bool all = true;
    for (uint32_t v = 0; v <= 0xFFFF; ++v)
        all = all && b::load16(out.data() + 2 * v) == v;
    CHECK(all);
    CHECK(out.substr(2 * 0xABCD, 2) == "\xCD\xAB");
}

TEST_CASE("big-endian loads and stores put the most significant byte first, at every width")
{
    namespace b = socketley::bytes;
    unsigned char buf[8]{};
    b::store_be16(buf, 0x1234);
    CHECK((buf[0] == 0x12 && buf[1] == 0x34));
    CHECK(b::load_be16(buf) == 0x1234);
    b::store_be24(buf, 0xABCDEF);
    CHECK((buf[0] == 0xAB && buf[1] == 0xCD && buf[2] == 0xEF));
    CHECK(b::load_be24(buf) == 0xABCDEFu);
    b::store_be32(buf, 0xDEADBEEF);
    CHECK((buf[0] == 0xDE && buf[3] == 0xEF));
    CHECK(b::load_be32(buf) == 0xDEADBEEFu);
    b::store_be64(buf, 0x0102030405060708ull);
    for (int i = 0; i < 8; ++i)
        CHECK(buf[i] == i + 1);
    CHECK(b::load_be64(buf) == 0x0102030405060708ull);
    // A width's top bits beyond it are not written.
    unsigned char guard[4]{0x55, 0x55, 0x55, 0x55};
    b::store_be24(guard, 0xFF112233);
    CHECK((guard[0] == 0x11 && guard[2] == 0x33 && guard[3] == 0x55));

    std::string out;
    b::append_be16(out, 0x0102);
    b::append_be24(out, 0x030405);
    b::append_be32(out, 0x06070809);
    b::append_be64(out, 0x0A0B0C0D0E0F1011ull);
    REQUIRE(out.size() == 17);
    for (size_t i = 0; i < out.size(); ++i)
        CHECK(static_cast<size_t>(static_cast<unsigned char>(out[i])) == i + 1);

    // Bounds: a field that runs past the end is refused and leaves its target as it was.
    uint16_t v16 = 7;
    uint32_t v32 = 7;
    uint64_t v64 = 7;
    CHECK(b::load_be16(out, 0, v16));
    CHECK(v16 == 0x0102);
    CHECK(b::load_be24(out, 2, v32));
    CHECK(v32 == 0x030405u);
    CHECK(b::load_be64(out, 9, v64));
    CHECK(v64 == 0x0A0B0C0D0E0F1011ull);
    v16 = 7;
    CHECK_FALSE(b::load_be16(out, 16, v16));
    CHECK(v16 == 7);
    CHECK_FALSE(b::load_be32(out, 14, v32));
    CHECK_FALSE(b::load_be64(out, 10, v64));
    CHECK_FALSE(b::load_be16(out, 100, v16));
    CHECK(b::load_be16(std::string_view(out).substr(0, 2), 0, v16));
}

TEST_CASE("rate_bucket: full at the start, refilled by time, never past its burst, and a refusal takes nothing")
{
    socketley::rate_bucket b;
    CHECK_FALSE(b.limited());
    b.start(2.0, 3.0, 1000);
    CHECK(b.limited());
    CHECK(b.take(1000));
    CHECK(b.take(1000));
    CHECK(b.take(1000));
    CHECK_FALSE(b.take(1000));
    CHECK(b.tokens == doctest::Approx(0.0));
    // Half a second at two a second is one token.
    CHECK(b.take(1500));
    CHECK_FALSE(b.take(1500));
    // A clock that went back refills nothing and takes nothing away.
    CHECK_FALSE(b.take(1200));
    CHECK(b.tokens == doctest::Approx(0.0));
    // A long quiet gives the burst and no more.
    CHECK(b.take(100000));
    CHECK(b.tokens == doctest::Approx(2.0));
    b.give_back(5);
    CHECK(b.tokens == doctest::Approx(3.0));
    b.stop();
    CHECK_FALSE(b.limited());
    CHECK(b.tokens == 0.0);
}

TEST_CASE("rate_table: a client is its IPv4 address or its IPv6 /64, and a full table forgets the idle first")
{
    const auto addr = [](const char* text) {
        sockaddr_storage ss{};
        if (::inet_pton(AF_INET, text, &reinterpret_cast<sockaddr_in&>(ss).sin_addr) == 1)
            ss.ss_family = AF_INET;
        else if (::inet_pton(AF_INET6, text, &reinterpret_cast<sockaddr_in6&>(ss).sin6_addr) == 1)
            ss.ss_family = AF_INET6;
        return socketley::client_key::of(ss);
    };
    CHECK(addr("2001:db8:1:2::1") == addr("2001:db8:1:2:ffff::9"));
    CHECK_FALSE(addr("2001:db8:1:2::1") == addr("2001:db8:1:3::1"));
    CHECK(addr("::ffff:192.0.2.7") == addr("192.0.2.7"));
    CHECK_FALSE(addr("192.0.2.7") == addr("192.0.2.8"));
    // An IPv4 address whose bytes equal an IPv6 /64's first four is another client.
    CHECK_FALSE(addr("32.1.13.184") == addr("2001:db8::"));

    socketley::rate_table t(2);
    const auto a = addr("192.0.2.1"), b = addr("192.0.2.2"), c = addr("192.0.2.3");
    CHECK(t.take(a, 1, 1, 1000));
    CHECK_FALSE(t.take(a, 1, 1, 1000));
    CHECK(t.take(b, 1, 1, 1001));
    // Full, with both buckets empty: nothing is idle to forget, so the one asked least lately, a, goes and c is let in.
    CHECK(t.take(c, 1, 1, 1002));
    CHECK(t.size() == 2);
    // b is still limited, where a table that started over forgot it too.
    CHECK_FALSE(t.take(b, 1, 1, 1002));
    // Later every bucket is full again, so they are what a newcomer pushes out, and the newcomer is limited as anyone.
    CHECK(t.take(a, 1, 1, 3500));
    CHECK(t.size() == 1);
    CHECK_FALSE(t.take(a, 1, 1, 3500));
}

TEST_CASE("ip_block: an IPv4 address written as IPv6 is the IPv4 block, its prefix less the 96 bits")
{
    // Read from the struct's own bytes, at an offset no in6_addr may be read from (UBSan's misaligned load before).
    socketley::ip_block b;
    REQUIRE(socketley::ip_block::parse("::ffff:192.0.2.0/120", b));
    CHECK(b.family == AF_INET);
    CHECK(b.bits == 24);
    CHECK(b.addr[0] == 192);
    CHECK(b.addr[2] == 2);
    REQUIRE(socketley::ip_block::parse("::ffff:192.0.2.7", b));
    CHECK(b.family == AF_INET);
    CHECK(b.bits == 32);
    // Below 96 bits it stays an IPv6 block, and a block that is not mapped is IPv6 whatever its prefix.
    REQUIRE(socketley::ip_block::parse("::ffff:0:0/80", b));
    CHECK(b.family == AF_INET6);
    REQUIRE(socketley::ip_block::parse("2001:db8::/112", b));
    CHECK(b.family == AF_INET6);
    CHECK(b.bits == 112);
}

TEST_CASE("rate_table: a client with a /48 of /64s does not reset another client's limit")
{
    const auto v6 = [](uint64_t prefix) {
        sockaddr_storage ss{};
        ss.ss_family = AF_INET6;
        auto& a = reinterpret_cast<sockaddr_in6&>(ss).sin6_addr;
        a.s6_addr[0] = 0x20;
        a.s6_addr[1] = 0x01;
        for (int i = 0; i < 6; ++i)
            a.s6_addr[2 + i] = static_cast<uint8_t>(prefix >> (8 * (5 - i)));
        return socketley::client_key::of(ss);
    };
    socketley::rate_table t(64);
    const auto limited = v6(0xABCDEF);
    // One token, and almost none a second: once taken, refused for the rest of the test.
    REQUIRE(t.take(limited, 0.001, 1, 1000));
    size_t let_in = 0;
    for (uint64_t i = 0; i < 1000; ++i)
    {
        // A new /64 a millisecond, each taking its one token, so none is full again and the table fills over and over.
        CHECK(t.take(v6(0x100000 + i), 0.001, 1, 1001 + static_cast<int64_t>(i)));
        let_in += t.take(limited, 0.001, 1, 1001 + static_cast<int64_t>(i)) ? 1 : 0;
        CHECK(t.size() <= 64);
    }
    CHECK(let_in == 0);
}

TEST_CASE("a varint is the shortest LEB128, and one that runs out or overflows its width is refused")
{
    using namespace socketley::bytes;
    const uint64_t values[] = {0, 1, 127, 128, 300, 16383, 16384, 0xFFFFFFFFull, 0x7FFFFFFFFFFFFFFFull, UINT64_MAX};
    for (const uint64_t v : values)
    {
        std::string s;
        append_uvarint(s, v);
        CHECK(s.size() == uvarint_size(v));
        size_t pos = 0;
        uint64_t back = 1;
        CHECK(load_uvarint(s.data(), s.size(), pos, back));
        CHECK(back == v);
        CHECK(pos == s.size());
        // Cut short by a byte, it is no varint at all.
        pos = 0;
        CHECK_FALSE(load_uvarint(s.data(), s.size() - 1, pos, back));
        // In this process's own memory, read back without a bound, ending where it ends.
        char own[16];
        char* end = store_uvarint(own, v);
        const char* at = own;
        CHECK(take_uvarint(at) == v);
        CHECK(at == end);
    }
    std::string s;
    append_uvarint(s, 300);
    CHECK(s == std::string("\xac\x02", 2));

    // A tenth byte carrying more than the 64th bit, or an eleventh byte, overflows.
    const std::string over = std::string(9, '\xff') + '\x02';
    size_t pos = 0;
    uint64_t v = 0;
    CHECK_FALSE(load_uvarint(over.data(), over.size(), pos, v));
    const std::string longer = std::string(10, '\x80') + '\x00';
    pos = 0;
    CHECK_FALSE(load_uvarint(longer.data(), longer.size(), pos, v));

    // Five bytes hold a 32-bit value, and a fifth that carries a 33rd bit overflows it.
    std::string w32;
    append_uvarint(w32, 0xFFFFFFFFull);
    pos = 0;
    CHECK(load_uvarint(w32.data(), w32.size(), pos, v, 5));
    CHECK(v == 0xFFFFFFFFull);
    std::string w33;
    append_uvarint(w33, 0x1FFFFFFFFull);
    pos = 0;
    CHECK_FALSE(load_uvarint(w33.data(), w33.size(), pos, v, 5));

    for (const int64_t z : {int64_t{0}, int64_t{-1}, int64_t{1}, int64_t{-64}, INT64_MIN, INT64_MAX})
        CHECK(unzigzag(zigzag(z)) == z);
    CHECK(zigzag(-1) == 1u);
    CHECK(zigzag(1) == 2u);

    writer wr;
    wr.uvarint(150);
    const std::string frame = wr.take();
    reader r(frame);
    CHECK(r.uvarint(v));
    CHECK(v == 150u);
    CHECK(r.left() == 0);
}

#include "shared/util/nh_hash.h"
#include "shared/crypto/service_keys.h"

TEST_CASE("nh_hash128 is two independent keyed halves, the first of them nh_hash")
{
    const std::string_view inputs[] = {"", "a", "orders-4711", std::string_view("\0\0\0", 3), "x"};
    for (const auto s : inputs)
    {
        const socketley::nh128 h = socketley::nh_hash128(s);
        CHECK(h.lo == socketley::nh_hash(s));
        CHECK(h == socketley::nh_hash128(s));
        CHECK(h.lo != h.hi);
    }
    const std::string long_a(1000, 'a');
    std::string long_b = long_a;
    long_b[999] = 'b';
    CHECK_FALSE(socketley::nh_hash128(long_a) == socketley::nh_hash128(long_b));
    CHECK_FALSE(socketley::nh_hash128("ab") == socketley::nh_hash128("ba"));
    CHECK(&socketley::process_nh_key() != &socketley::process_nh_key2());
}

TEST_CASE("service_keys: a --keys file's lines, name secret [admin], and the line refused named")
{
    std::vector<socketley::service_key> k;
    std::string why;
    REQUIRE(socketley::parse_service_keys("# keys\nbackend  0123456789abcdef\n\nops 0123456789abcdef admin  # the operator\n",
                                          16, k, why));
    REQUIRE(k.size() == 2);
    CHECK((k[0].name == "backend" && k[0].secret == "0123456789abcdef" && !k[0].admin));
    CHECK((k[1].name == "ops" && k[1].admin));
    CHECK(!socketley::parse_service_keys("a 0123456789abcdef\nshort tooshort\n", 16, k, why));
    CHECK(why.starts_with("line 2: "));
    CHECK(!socketley::parse_service_keys("x 0123456789abcdef root\n", 16, k, why));
    CHECK(!socketley::parse_service_keys("x 0123456789abcdef admin extra\n", 16, k, why));
    // The same name twice is refused, and a '#' inside a secret is the secret's.
    CHECK(!socketley::parse_service_keys("a 0123456789abcdef\na 0123456789abcdef\n", 16, k, why));
    CHECK(why.starts_with("line 2: "));
    REQUIRE(socketley::parse_service_keys("a 0123456789#bcdef\n", 16, k, why));
    CHECK(k[0].secret == "0123456789#bcdef");
    CHECK(socketley::parse_service_keys("", 16, k, why));
    CHECK(k.empty());
}

TEST_CASE("parse_when: each form a person types for a time, and the refusals")
{
    using socketley::civil::parse_when;
    using socketley::civil::days_from_civil;
    // 2026-11-23T00:01:00Z
    const int64_t now = days_from_civil(2026, 11, 23) * 86400000 + 60000;
    const int64_t day = days_from_civil(2026, 11, 23) * 86400000;
    int64_t t = 0;
    REQUIRE(parse_when("2026-11-01", now, t));
    CHECK(t == days_from_civil(2026, 11, 1) * 86400000);
    REQUIRE(parse_when("2026-11-01T03:00", now, t));
    CHECK(t == days_from_civil(2026, 11, 1) * 86400000 + 3 * 3600000);
    REQUIRE(parse_when("2026-11-01T03:00Z", now, t));
    CHECK(t == days_from_civil(2026, 11, 1) * 86400000 + 3 * 3600000);
    REQUIRE(parse_when("2026-11-01T03:00+01:00", now, t));
    CHECK(t == days_from_civil(2026, 11, 1) * 86400000 + 2 * 3600000);
    REQUIRE(parse_when("2026-11-01T03:00:15-02:30", now, t));
    CHECK(t == days_from_civil(2026, 11, 1) * 86400000 + 5 * 3600000 + 30 * 60000 + 15000);
    REQUIRE(parse_when("2028-02-29T12:00Z", now, t));
    CHECK(t == days_from_civil(2028, 2, 29) * 86400000 + 12 * 3600000);
    // A time of today, or yesterday's when today's is still ahead.
    REQUIRE(parse_when("00:00", now, t));
    CHECK(t == day);
    REQUIRE(parse_when("23:59", now, t));
    CHECK(t == day - 60000);
    REQUIRE(parse_when("00:00:30", now, t));
    CHECK(t == day + 30000);
    REQUIRE(parse_when("-1h", now, t));
    CHECK(t == now - 3600000);
    REQUIRE(parse_when("90s ago", now, t));
    CHECK(t == now - 90000);
    REQUIRE(parse_when("1795408982635", now, t));
    CHECK(t == 1795408982635);
    for (const char* bad : {"", "garbage", "2026-13-01", "2026-11-01T25:00", "24:00", "12:60", "-", "1 h ago",
                            "2026-11-01T03:00+1", "2026-11-01T03:00Q"})
        CHECK_MESSAGE(!parse_when(bad, now, t), bad);
}

#include "shared/util/substr_find.h"
#include <sys/mman.h>

TEST_CASE("substr_finder finds what string_view::find finds, also at a page's end and in a haystack's last places")
{
    // Two pages, the second not readable, so a load past the first page's end faults.
    char* const map = static_cast<char*>(mmap(nullptr, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    REQUIRE(map != MAP_FAILED);
    REQUIRE(mprotect(map + 4096, 4096, PROT_NONE) == 0);
    std::mt19937 rng(7);
    const char alphabet[] = "ab-z9";
    int found = 0;
    for (int round = 0; round < 20000; ++round)
    {
        const size_t h = rng() % 70, m = 1 + rng() % 20;
        std::string needle, hay;
        for (size_t i = 0; i < m; ++i)
            needle += alphabet[rng() % 3];
        for (size_t i = 0; i < h; ++i)
            hay += alphabet[rng() % (round % 2 ? 3 : 5)];
        if (h >= m && rng() % 3 == 0)
            hay.replace(rng() % (h - m + 1), m, needle);
        // The haystack at the very end of the readable page and at the start of the mapping.
        char* const at_end = map + 4096 - h;
        std::memcpy(at_end, hay.data(), h);
        const socketley::substr_finder f(needle);
        const bool want = hay.find(needle) != std::string::npos;
        found += want;
        CHECK_MESSAGE(f.in(std::string_view(at_end, h)) == want, hay << " / " << needle);
        std::memcpy(map, hay.data(), h);
        CHECK_MESSAGE(f.in(std::string_view(map, h)) == want, hay << " / " << needle);
    }
    CHECK(found > 2000);
    CHECK(socketley::substr_finder("").in(""));
    CHECK(!socketley::substr_finder("ab").in("a"));
    munmap(map, 8192);
}

#include "shared/util/string_fill.h"

#include <cstring>

TEST_CASE("string_fill hands its operation the size asked for, past a growth that libstdc++ 12 doubles too")
{
    std::string s(100, 'a');
    s.shrink_to_fit();
    // Grown by less than twice its capacity, where libstdc++ 12 allocates twice and hands that over.
    const size_t want = s.capacity() + 9;
    size_t seen = 0;
    socketley::string_fill(s, want, [&](char* p, size_t n) {
        seen = n;
        std::memset(p + 100, 'b', n - 100);
        return n;
    });
    CHECK(seen == want);
    CHECK(s.size() == want);
    CHECK(s.find_first_not_of('a') == 100);
    CHECK(s.find_first_not_of('b', 100) == std::string::npos);

    // An operation may keep less than it was given.
    socketley::string_fill(s, s.capacity() + 9, [](char*, size_t) { return size_t{50}; });
    CHECK(s.size() == 50);
    CHECK(s == std::string(50, 'a'));

    const size_t room = s.capacity() + 9;
    socketley::string_room(s, room);
    CHECK(s.size() == room);
    CHECK(s.compare(0, 50, std::string(50, 'a')) == 0);
}

TEST_CASE("ring_queue: pushes, pops and wraps as a deque does, its room kept")
{
    socketley::ring_queue<std::string> q;
    std::deque<std::string> model;
    std::mt19937 rng(7);
    size_t room_after_warm = 0;
    for (int step = 0; step < 20000; ++step)
    {
        const unsigned r = rng() % 10;
        if (r < 5 || model.empty())
        {
            // Long enough to live outside the string's own bytes, so a slot moved or destroyed twice shows.
            std::string v = "value-" + std::to_string(step) + std::string(step % 40, 'x');
            q.push_back(v);
            model.push_back(v);
        }
        else
        {
            REQUIRE(q.front() == model.front());
            q.pop_front();
            model.pop_front();
        }
        REQUIRE(q.size() == model.size());
        if (!model.empty())
        {
            CHECK(q.front() == model.front());
            CHECK(q.back() == model.back());
            const size_t i = rng() % model.size();
            CHECK(q[i] == model[i]);
        }
        if (step == 10000)
            room_after_warm = q.capacity();
    }
    CHECK(std::equal(q.begin(), q.end(), model.begin(), model.end()));
    // The queue held about as many at its peak after the warm half as before it, so it did not grow again.
    CHECK(q.capacity() <= room_after_warm * 2);
    const size_t room = q.capacity();
    q.clear();
    CHECK(q.empty());
    CHECK(q.capacity() == room);
}

TEST_CASE("ring_queue: erase_if keeps the rest in order across the wrap, and the iterators are random access")
{
    socketley::ring_queue<std::pair<int64_t, uint64_t>> q;
    for (int i = 0; i < 6; ++i)
        q.emplace_back(i, 0);
    for (int i = 0; i < 5; ++i)
        q.pop_front();
    for (int i = 6; i < 14; ++i)
        q.emplace_back(i, static_cast<uint64_t>(i) * 10);
    // Head near the end of the slots, so the elements wrap.
    REQUIRE(q.size() == 9);
    CHECK(q.erase_if([](const auto& v) { return v.first % 3 == 0; }) == 3);
    std::vector<int64_t> got;
    for (const auto& v : q)
        got.push_back(v.first);
    CHECK(got == std::vector<int64_t>{5, 7, 8, 10, 11, 13});

    // upper_bound and prev over the queue, as segment_log looks a batch's end up.
    const auto it = std::upper_bound(q.begin(), q.end(), int64_t{9},
                                     [](int64_t x, const auto& v) { return x < v.first; });
    REQUIRE(it != q.begin());
    CHECK(std::prev(it)->first == 8);
    CHECK(it->first == 10);
    CHECK(it - q.begin() == 3);
    const socketley::ring_queue<std::pair<int64_t, uint64_t>>& cq = q;
    CHECK((cq.end() - cq.begin()) == 6);

    // Moved whole, the source left empty and usable.
    auto taken = std::move(q);
    CHECK(taken.size() == 6);
    CHECK(q.empty());
    q.emplace_back(1, 1);
    CHECK(q.front().first == 1);

    // Callbacks a queue holds run and are destroyed exactly once each.
    int runs = 0;
    {
        socketley::ring_queue<std::function<void()>> fns;
        auto counter = std::make_shared<int>(0);
        for (int i = 0; i < 50; ++i)
            fns.emplace_back([&runs, counter] { ++runs; });
        CHECK(counter.use_count() == 51);
        fns.erase_if([](auto& f) { f(); return true; });
        CHECK(counter.use_count() == 1);
    }
    CHECK(runs == 50);
}

#include "shared/util/string_fill.h"

#include <cstring>

TEST_CASE("string_fill hands its operation the size asked for, past a growth that libstdc++ 12 doubles too")
{
    std::string s(100, 'a');
    s.shrink_to_fit();
    // Grown by less than twice its capacity, where libstdc++ 12 allocates twice and hands that over.
    const size_t want = s.capacity() + 9;
    size_t seen = 0;
    socketley::string_fill(s, want, [&](char* p, size_t n) {
        seen = n;
        std::memset(p + 100, 'b', n - 100);
        return n;
    });
    CHECK(seen == want);
    CHECK(s.size() == want);
    CHECK(s.find_first_not_of('a') == 100);
    CHECK(s.find_first_not_of('b', 100) == std::string::npos);

    // An operation may keep less than it was given.
    socketley::string_fill(s, s.capacity() + 9, [](char*, size_t) { return size_t{50}; });
    CHECK(s.size() == 50);
    CHECK(s == std::string(50, 'a'));

    const size_t room = s.capacity() + 9;
    socketley::string_room(s, room);
    CHECK(s.size() == room);
    CHECK(s.compare(0, 50, std::string(50, 'a')) == 0);
}
