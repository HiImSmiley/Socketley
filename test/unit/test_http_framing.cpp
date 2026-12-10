// The header-name comparisons every HTTP path frames a message by: a letter matches in either case, and every other
// byte only as itself, so no control byte stands in for the hyphen of Content-Length or Transfer-Encoding.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string_view>

#include "shared/http/http_framing.h"
#include "shared/http/request_head.h"
#include "shared/http/cors.h"
#include "shared/http/sse.h"

#include <string>
#include <utility>
#include <vector>
#include <algorithm>
#include <cstdint>

TEST_CASE("a field name matches a literal in any letter case")
{
    CHECK(header_name_equals("Content-Length: 5", "content-length", 14));
    CHECK(header_name_equals("CONTENT-LENGTH:5", "content-length", 14));
    CHECK(http_token_equals("Transfer-Encoding", "transfer-encoding", 17));
    CHECK(http_token_equals("CHUNKED", "chunked", 7));
}

TEST_CASE("a byte that is not a letter matches only itself")
{
    CHECK_FALSE(header_name_equals(std::string_view("Content\rLength: 5", 17), "content-length", 14));
    CHECK_FALSE(http_token_equals(std::string_view("transfer\rencoding", 17), "transfer-encoding", 17));
    CHECK_FALSE(http_token_equals(std::string_view("x\x11", 2), "x1", 2));
    CHECK_FALSE(http_token_equals("x\x7f", "x_", 2));
    CHECK(http_list_has_token("keep-alive, Upgrade", "upgrade", 7));
    CHECK_FALSE(http_list_has_token(std::string_view("keep\ralive", 10), "keep-alive", 10));
}

TEST_CASE("a request whose Content-Length is spelled with a CR for its hyphen is not framed by it")
{
    const http_request_framing_scan s = http_scan_request_headers(std::string_view("Content\rLength: 5\r\n\r\n", 21));
    CHECK_FALSE(s.has_content_length);
    const http_request_framing_scan t = http_scan_request_headers("Content-Length: 5\r\n\r\n");
    CHECK(t.has_content_length);
    CHECK(t.content_length == 5);
}

TEST_CASE("a request field name that is not a token is refused, so no backend's trimmed reading of it frames the body")
{
    CHECK_FALSE(http_scan_request_headers("Host: x\r\nTransfer-Encoding\x0b: chunked\r\nContent-Length: 5").ok);
    CHECK_FALSE(http_scan_request_headers("Host: x\r\nContent-Length\x0c: 5").ok);
    CHECK_FALSE(http_scan_request_headers("Host: x\r\n\x0b" "Transfer-Encoding: chunked").ok);
    CHECK_FALSE(http_scan_request_headers(std::string_view("Host: x\r\nX-A\0: 1", 16)).ok);
    CHECK_FALSE(http_scan_request_headers("Host: x\r\nX-A\x7f: 1").ok);
    CHECK_FALSE(http_scan_request_headers("Host: x\r\nX-Forwarded-User\x0b: admin").ok);
    CHECK_FALSE(http_scan_request_headers("Host: x\r\nContent-Length : 5").ok);
    const http_request_framing_scan s = http_scan_request_headers("Host: x\r\nX_Odd.Name~2!: 1\r\nContent-Length: 5");
    CHECK(s.ok);
    CHECK(s.content_length == 5);
}

TEST_CASE("a response field name that is not a token leaves its length unknown, so the socket is never pooled")
{
    for (const std::string_view head : {std::string_view("HTTP/1.1 200 OK\r\nContent-Length\x0b: 5\r\n\r\nhello"),
                                        std::string_view("HTTP/1.1 200 OK\r\nTransfer-Encoding\x0c: chunked\r\n"
                                                         "Content-Length: 5\r\n\r\nhello"),
                                        std::string_view("HTTP/1.1 200 OK\r\nX-A\0: 1\r\nContent-Length: 5\r\n\r\nhello",
                                                         52)})
    {
        http_response_framing st;
        http_response_scan_chunk(st, head);
        CHECK(st.unknown);
    }
    http_response_framing ok;
    http_response_scan_chunk(ok, "HTTP/1.1 200 OK\r\nX_Odd.Name~2!: 1\r\nContent-Length: 5\r\n\r\nhello");
    CHECK_FALSE(ok.unknown);
    CHECK(http_response_frame_complete(ok));
}

TEST_CASE("a head checked a byte at a time from where the last check stopped is judged as it is whole")
{
    const char* const heads[] = {
        "GET / HTTP/1.1\r\nHost: h\r\n\r\n", "GET / HTTP/1.1\r\nHost: h\n\r\n", "GET / HTTP/1.1\rHost: h\r\n",
        "GET / HTTP/1.1\r\n\nHost: h\r\n", "\nGET /", "GET /\r", "GET /\r\r\n", "\r\n\r\n"};
    for (const std::string_view whole : heads)
        for (const bool complete : {false, true})
        {
            size_t passed = 0;
            bool ok = true;
            for (size_t n = 1; n <= whole.size() && ok; ++n)
            {
                ok = http_eol_framing_ok(whole.substr(0, n), complete && n == whole.size(), passed);
                passed = n;
            }
            CHECK(ok == http_eol_framing_ok(whole, complete));
        }
}

// Every placement of CR and LF, the scalar rule beside the 16-byte blocks: lengths across several blocks, a check
// started from each offset, and a buffer ending in CR complete and not.
TEST_CASE("CRLF framing is judged byte for byte alike at every length, start and end")
{
    const auto rule = [](std::string_view b, bool complete, size_t from) {
        for (size_t i = from > 0 ? std::min(from, b.size()) - 1 : 0; i < b.size(); ++i)
        {
            if (b[i] == '\n' && (i == 0 || b[i - 1] != '\r'))
                return false;
            if (b[i] == '\r' && (i + 1 < b.size() ? b[i + 1] != '\n' : complete))
                return false;
        }
        return true;
    };
    uint32_t x = 12345;
    const auto next = [&] { x ^= x << 13; x ^= x >> 17; x ^= x << 5; return x; };
    size_t checked = 0, refused = 0;
    for (int round = 0; round < 20000; ++round)
    {
        std::string b;
        const size_t len = next() % 70;
        for (size_t i = 0; i < len; ++i)
        {
            const uint32_t r = next() % 40;
            // Mostly well-framed lines, so the blocks with an end in them are the usual case and not only refusals.
            if (r == 0) b += '\r';
            else if (r == 1) b += '\n';
            else if (r < 5) b += "\r\n";
            else b += static_cast<char>('a' + r % 26);
        }
        const size_t from = next() % (b.size() + 2);
        for (const bool complete : {false, true})
        {
            const bool want = rule(b, complete, from);
            CHECK(http_eol_framing_ok(b, complete, from) == want);
            ++checked;
            refused += !want;
        }
    }
    CHECK(refused > checked / 10);
    CHECK(refused < checked * 9 / 10);
}

TEST_CASE("an Authorization scheme is matched in any case and its credentials trimmed")
{
    std::string_view cred;
    REQUIRE(http_auth_credentials("Basic dXNlcjpwdw==", "basic", cred));
    CHECK(cred == "dXNlcjpwdw==");
    REQUIRE(http_auth_credentials("BEARER   tok  ", "bearer", cred));
    CHECK(cred == "tok");
    CHECK(http_auth_credentials("bearer x", "bearer", cred));
    CHECK_FALSE(http_auth_credentials("Bearerx", "bearer", cred));
    CHECK_FALSE(http_auth_credentials("Bearer", "bearer", cred));
    CHECK_FALSE(http_auth_credentials("Basic x", "bearer", cred));
    CHECK_FALSE(http_auth_credentials(std::string_view("Bea\rer x", 8), "bearer", cred));
}

namespace
{

struct taken
{
    int r{0};
    int status{0};
    socketley::http::request_view v;
    std::vector<std::pair<std::string, std::string>> fields;
};

taken take(std::string_view in, size_t max_head = 1024, size_t max_body = 64)
{
    taken t;
    t.r = socketley::http::take_request(in, max_head, max_body, t.v, t.status, [&t](std::string_view f, std::string_view v) {
        t.fields.emplace_back(std::string(f.substr(0, f.find(':'))), std::string(v));
    });
    return t;
}

}   // namespace

TEST_CASE("a request is taken whole: its line, its fields, its body, and the next one behind it left alone")
{
    const std::string two = "POST /c/x?y=1 HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nX-A:  v \r\n\r\nabcGET / HTTP/1.1\r\n\r\n";
    taken t = take(two);
    REQUIRE(t.r == 1);
    CHECK(t.v.method == "POST");
    CHECK(t.v.path == "/c/x");
    CHECK(t.v.query == "y=1");
    CHECK(t.v.body_len == 3);
    CHECK(two.substr(t.v.head_len, t.v.body_len) == "abc");
    CHECK_FALSE(t.v.close);
    REQUIRE(t.fields.size() == 3);
    CHECK(t.fields[2] == std::pair<std::string, std::string>{"X-A", "v"});
    taken next = take(std::string_view(two).substr(t.v.head_len + t.v.body_len));
    CHECK(next.r == 1);
    CHECK(next.v.method == "GET");
}

TEST_CASE("a request not yet whole waits, and one that cannot be read is refused with its status")
{
    CHECK(take("GET / HTTP/1.1\r\nHost: h\r\n").r == 0);
    CHECK(take("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab").r == 0);
    taken big = take("POST / HTTP/1.1\r\nContent-Length: 65\r\n\r\n");
    CHECK(big.r == -1);
    CHECK(big.status == 413);
    taken te = take("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
    CHECK(te.r == -1);
    CHECK(te.status == 411);
    CHECK(take(std::string(2000, 'a'), 1024).status == 431);
    CHECK(take("GET / HTTP/2.0\r\n\r\n").status == 400);
    CHECK(take("GET /\r\n\r\n").r == -1);
    CHECK(take("GET / HTTP/1.1\nHost: h\r\n\r\n").r == -1);
}

TEST_CASE("a chunked body is opened where the caller takes one, bounded, the next request behind it left alone")
{
    const auto chunked = [](std::string_view in, std::string& body, size_t max_body = 64) {
        taken t;
        t.r = socketley::http::take_request(in, 1024, max_body, t.v, t.status, [](std::string_view, std::string_view) {}, &body);
        return t;
    };
    const std::string req = "POST /i/d HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
                            "5\r\nhello\r\n1;ext=1\r\n \r\n5\r\nworld\r\n0\r\nX-T: 1\r\n\r\nGET / HTTP/1.1\r\n\r\n";
    std::string body;
    taken t = chunked(req, body);
    REQUIRE(t.r == 1);
    CHECK(t.v.chunked);
    CHECK(body == "hello world");
    taken next = take(std::string_view(req).substr(t.v.head_len + t.v.body_len));
    CHECK(next.r == 1);
    CHECK(next.v.method == "GET");
    // Every cut short of the last chunk's end waits.
    for (size_t cut = req.find("\r\n\r\n") + 4; cut < t.v.head_len + t.v.body_len; ++cut)
    {
        CAPTURE(cut);
        std::string b;
        CHECK(chunked(std::string_view(req).substr(0, cut), b).r == 0);
    }
    // Opened past max_body: 413; a size that is not hex, or a chunk without its CRLF: 400.
    std::string b;
    taken big = chunked("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n41\r\n" + std::string(65, 'x') + "\r\n0\r\n\r\n", b);
    CHECK(big.r == -1);
    CHECK(big.status == 413);
    taken hex = chunked("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nab\r\n0\r\n\r\n", b);
    CHECK(hex.r == -1);
    CHECK(hex.status == 400);
    taken crlf = chunked("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc\r\n0\r\n\r\n", b);
    CHECK(crlf.r == -1);
    // gzip under chunked is not opened here, and stays refused; so does Content-Length beside Transfer-Encoding.
    CHECK(chunked("POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", b).status == 411);
    CHECK(chunked("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n", b).status == 400);
}

TEST_CASE("keep-alive is the version's, and the last Connection field's when there is one")
{
    CHECK(take("GET / HTTP/1.0\r\n\r\n").v.close);
    CHECK_FALSE(take("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").v.close);
    CHECK(take("GET / HTTP/1.1\r\nConnection: close\r\n\r\n").v.close);
    CHECK_FALSE(take("GET / HTTP/1.1\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n").v.close);
    CHECK(take("GET / HTTP/1.1\r\nConnection: Upgrade, close\r\n\r\n").v.close);
    CHECK(take("GET / HTTP/1.1\r\nConnection: close\r\n\r\n").fields.empty());
}

// ─── The dates and tags a file answer carries, written without printf ─────────
#include "shared/http/conditional.h"
#include <cstdio>
#include <ctime>
#include <random>

namespace
{
std::string date_by_libc(int64_t secs)
{
    static constexpr const char* days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                             "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const time_t t = static_cast<time_t>(secs);
    std::tm tm{};
    if (!::gmtime_r(&t, &tm))
        return {};
    char buf[64];
    const int n = std::snprintf(buf, sizeof buf, "%s, %02d %s %04lld %02d:%02d:%02d GMT", days[tm.tm_wday], tm.tm_mday,
                                months[tm.tm_mon], static_cast<long long>(tm.tm_year) + 1900, tm.tm_hour, tm.tm_min,
                                tm.tm_sec);
    return std::string(buf, static_cast<size_t>(n));
}
}   // namespace

TEST_CASE("an HTTP date is gmtime's, for every second it is asked of")
{
    // The edges a civil-date formula gets wrong: the epoch and the day before it, leap days of a century that is and
    // one that is not a leap year, the last second of 9999 and the first of 10000, and year 0.
    const int64_t edges[] = {0, -1, 86399, 86400, -86400, -86401, 951782400, 951868799, 4107456000, 4107542399,
                             68169600, 253402300799, 253402300800, -62167219200, -62167219201, 1793491200};
    for (const int64_t s : edges)
        CHECK(socketley::http::http_date_of(s) == date_by_libc(s));
    std::mt19937_64 rng(11);
    std::uniform_int_distribution<int64_t> any(-62167219200, 253402300799);
    int same = 0;
    for (int i = 0; i < 200000; ++i)
    {
        const int64_t s = any(rng);
        same += socketley::http::http_date_of(s) == date_by_libc(s);
    }
    CHECK(same == 200000);
}

TEST_CASE("If-Range holds for the answer's date on every day of the week, and never for a weak tag")
{
    // 2026-11-01, a Sunday, and the six days after it.
    for (int64_t s = 1793491200; s < 1793491200 + 7 * 86400; s += 86400 + 3601)
    {
        const std::string date = socketley::http::http_date_of(s);
        CHECK(socketley::http::if_range_holds(date, "abc", s));
        CHECK_FALSE(socketley::http::if_range_holds(date, "abc", s + 1));
        CHECK_FALSE(socketley::http::if_range_holds(date, "abc", -1));
    }
    CHECK(socketley::http::if_range_holds("\"abc\"", "abc", -1));
    CHECK_FALSE(socketley::http::if_range_holds("W/\"abc\"", "abc", 0));
    CHECK_FALSE(socketley::http::if_range_holds("\"abd\"", "abc", -1));
}

TEST_CASE("a file's ETag is its inode, time and size in hex, as %llx writes them")
{
    std::mt19937_64 rng(3);
    for (int i = 0; i < 20000; ++i)
    {
        const socketley::file_stamp s{static_cast<int64_t>(rng() >> (i % 64)), static_cast<int64_t>(rng() >> (i % 63)),
                                      i % 5 == 0 ? 0 : rng()};
        char want[64];
        const int n = std::snprintf(want, sizeof want, "%llx-%llx-%llx", static_cast<unsigned long long>(s.ino),
                                    static_cast<unsigned long long>(s.mtime_ns), static_cast<unsigned long long>(s.size));
        CHECK(socketley::http::etag_of(s) == std::string(want, static_cast<size_t>(n)));
    }
}

// Round 8b: the request line goes on to the backend as it came, so each word is what RFC 9112 3 allows, or a reader
// that splits at any whitespace or stops at a NUL reads another request than the one routed and checked.
TEST_CASE("a request line is a token method, a target without control bytes and HTTP/1.x")
{
    auto ok = [](std::string_view l) {
        const size_t a = l.find(' ');
        const size_t b = a == std::string_view::npos ? a : l.find(' ', a + 1);
        return a != std::string_view::npos && b != std::string_view::npos && http_request_line_ok(l, a, b);
    };
    CHECK(ok("GET / HTTP/1.1"));
    CHECK(ok("POST /a?b=c%20d HTTP/1.0"));
    CHECK(ok("PROPFIND /caf\xc3\xa9 HTTP/1.1"));
    CHECK(ok("OPTIONS * HTTP/1.1"));
    CHECK_FALSE(ok("G\x01T / HTTP/1.1"));
    CHECK_FALSE(ok("GET /a\x0bHTTP/1.1 HTTP/1.1"));
    CHECK_FALSE(ok(std::string_view("GET /a\0b HTTP/1.1", 17)));
    CHECK_FALSE(ok("GET /a\x7f HTTP/1.1"));
    CHECK_FALSE(ok("GET /a HTTP/1.1 junk"));
    CHECK_FALSE(ok("GET /a /b HTTP/1.1"));
    CHECK_FALSE(ok("GET  /a HTTP/1.1"));
    CHECK_FALSE(ok("GET /a HTTP/9.9"));
    CHECK_FALSE(ok("GET /a http/1.1"));
    CHECK_FALSE(ok("GET /a HTTP/1.10"));
}

TEST_CASE("a request field value holding a NUL is refused")
{
    CHECK_FALSE(http_scan_request_headers(std::string_view("Host: x\r\nX-A: a\0b", 17)).ok);
    CHECK(http_scan_request_headers("Host: x\r\nX-A: a\x01" "b\t c").ok);
}

TEST_CASE("an event is written a data line for each line and read back whole, a comment and a half event left alone")
{
    namespace sse = socketley::http::sse;
    std::string out;
    sse::event(out, "0-17,1-4", "record", "{\"a\":1}\nsecond line");
    sse::comment(out);
    sse::event(out, {}, {}, "plain");
    CHECK(out == "id: 0-17,1-4\nevent: record\ndata: {\"a\":1}\ndata: second line\n\n: ping\n\ndata: plain\n\n");
    std::string buf = out + "id: 9\ndata: half";
    std::vector<sse::received> got;
    sse::read(buf, [&](const sse::received& e) { got.push_back(e); });
    REQUIRE(got.size() == 2);
    CHECK(got[0].id == "0-17,1-4");
    CHECK(got[0].name == "record");
    CHECK(got[0].data == "{\"a\":1}\nsecond line");
    CHECK(got[1].data == "plain");
    CHECK(buf == "id: 9\ndata: half");
    CHECK(sse::head("X: y\r\n").find("Content-Type: text/event-stream\r\n") != std::string::npos);
    CHECK(sse::head("X: y\r\n").ends_with("X: y\r\nConnection: close\r\n\r\n"));
}

TEST_CASE("a named origin is answered as itself, * as any page without credentials, another refused")
{
    namespace cors = socketley::http::cors;
    const auto o = cors::origins::parse("https://a.test, *");
    auto a = cors::decide(o, "https://a.test", true, "ETag");
    CHECK(a.allowed);
    CHECK(a.headers == "Access-Control-Allow-Origin: https://a.test\r\nAccess-Control-Allow-Credentials: true\r\n"
                       "Access-Control-Expose-Headers: ETag\r\nVary: Origin\r\n");
    a = cors::decide(o, "https://b.test", true, "ETag");
    CHECK(a.allowed);
    CHECK(a.headers == "Access-Control-Allow-Origin: *\r\nAccess-Control-Expose-Headers: ETag\r\n");
    a = cors::decide(cors::origins::parse("https://a.test"), "https://b.test", false);
    CHECK_FALSE(a.allowed);
    CHECK(a.headers == "Vary: Origin\r\n");
    CHECK(cors::decide(o, "", false).allowed);
    CHECK(cors::decide(o, "", false).headers.empty());
}
