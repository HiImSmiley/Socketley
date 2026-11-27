#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <cmath>
#include "doctest.h"
#include "../../socketley/daemon/flag_handlers.h"

#include <cstdint>
#include <limits>

// ─── WHY THESE FOUR ARE TESTED TOGETHER ─────────────────────────────────────
//
// They are one contract with four spellings, and until this file existed only
// two of them kept it: parse_uint16 and parse_uint32 both end with
// `ptr == sv.data() + sv.size()`, and the other two did not.
//
// from_chars and stod are both happy to read a PREFIX and report success, so a
// parser that does not check the position accepts trailing anything and takes
// the number in front of it.  Measured on the parent commit, through the flag
// each one serves:
//
//     --maxmemory 100MB     ->        100 bytes   (wanted 104857600)
//     --maxmemory 100X      ->        100 bytes
//     --maxmemory 17179869184G ->       0 bytes   -- and 0 is "unlimited"
//     --rate-limit 5abc     ->          5
//
// The size case is the one with teeth: `100MB` is the likeliest typo there is
// for a size, and it configured a cache to a hundred bytes — one that runs,
// accepts connections and stores nothing.  The overflow is worse for being
// plausible in the other direction: 2^34 G is exactly 2^64, so an absurdly high
// cap wrapped to the value that means no cap at all.
//
// The table below is what the flag handlers actually see, so a later change to
// any of the four has to keep answering it the same way.

TEST_CASE("parse_uint16 takes the whole string or nothing")
{
    uint16_t v = 0;
    CHECK(socketley::parse_whole("0", v));      CHECK(v == 0);
    CHECK(socketley::parse_whole("8080", v));   CHECK(v == 8080);
    CHECK(socketley::parse_whole("65535", v));  CHECK(v == 65535);

    CHECK_FALSE(socketley::parse_whole("65536", v));   // out of range
    CHECK_FALSE(socketley::parse_whole("80a", v));     // trailing
    CHECK_FALSE(socketley::parse_whole("a80", v));     // leading
    CHECK_FALSE(socketley::parse_whole("", v));
    CHECK_FALSE(socketley::parse_whole("-1", v));
    CHECK_FALSE(socketley::parse_whole(" 80", v));     // from_chars does not skip space
}

TEST_CASE("parse_uint32 takes the whole string or nothing")
{
    uint32_t v = 0;
    CHECK(socketley::parse_whole("4294967295", v)); CHECK(v == 4294967295u);
    CHECK(socketley::parse_whole("77", v));         CHECK(v == 77u);

    CHECK_FALSE(socketley::parse_whole("4294967296", v));
    CHECK_FALSE(socketley::parse_whole("77x", v));
    CHECK_FALSE(socketley::parse_whole("", v));
    CHECK_FALSE(socketley::parse_whole("-5", v));
}

TEST_CASE("parse_double takes the whole string or nothing")
{
    double d = 0;
    CHECK(parse_double("5", d));      CHECK(d == doctest::Approx(5.0));
    CHECK(parse_double("0.5", d));    CHECK(d == doctest::Approx(0.5));
    CHECK(parse_double("-2.25", d));  CHECK(d == doctest::Approx(-2.25));

    // Every one of these used to be accepted, taking the number in front.
    CHECK_FALSE(parse_double("5abc", d));
    CHECK_FALSE(parse_double("0.5 ", d));
    CHECK_FALSE(parse_double("", d));
    CHECK_FALSE(parse_double("abc", d));
}

// NaN parses as a number and behaves as none: every comparison against it is
// false, so the guards a caller writes afterwards neither reject nor accept it.
// --rate-limit nan was taken and meant NO rate limit at all -- 40 of 40 commands
// served, where a limit of 5 served 5 -- because `rate < 0` did not reject it at
// the door and `rate > 0` did not enable the limiter behind it.
TEST_CASE("parse_double refuses NaN, which is not a number a flag can mean")
{
    double d = 0;
    CHECK_FALSE(parse_double("nan", d));
    CHECK_FALSE(parse_double("NaN", d));
    CHECK_FALSE(parse_double("-nan", d));
    CHECK_FALSE(parse_double("NAN", d));

    // An infinity is left alone on purpose: for a rate it is a thing to mean,
    // and unlike NaN it compares the way a reader expects.
    CHECK(parse_double("inf", d));   CHECK(std::isinf(d)); CHECK(d > 0);
    CHECK(parse_double("-inf", d));  CHECK(std::isinf(d)); CHECK(d < 0);
    CHECK(parse_double("0", d));     CHECK(d == doctest::Approx(0.0));
}

TEST_CASE("parse_size_suffix: the suffixes it documents")
{
    size_t n = 0;
    CHECK(parse_size_suffix("0", n));     CHECK(n == 0u);
    CHECK(parse_size_suffix("100", n));   CHECK(n == 100u);
    CHECK(parse_size_suffix("1K", n));    CHECK(n == 1024u);
    CHECK(parse_size_suffix("1k", n));    CHECK(n == 1024u);
    CHECK(parse_size_suffix("100M", n));  CHECK(n == 104857600u);
    CHECK(parse_size_suffix("100m", n));  CHECK(n == 104857600u);
    CHECK(parse_size_suffix("1G", n));    CHECK(n == 1073741824u);
    CHECK(parse_size_suffix("1g", n));    CHECK(n == 1073741824u);
}

TEST_CASE("parse_size_suffix: a suffix it does not know is refused, not ignored")
{
    size_t n = 12345;   // poisoned, so an accepted-but-unwritten case is visible

    // The typo this is really about.  It used to answer 100.
    CHECK_FALSE(parse_size_suffix("100MB", n));
    CHECK_FALSE(parse_size_suffix("100KB", n));
    CHECK_FALSE(parse_size_suffix("100GB", n));
    CHECK_FALSE(parse_size_suffix("100X", n));
    CHECK_FALSE(parse_size_suffix("100 M", n));
    CHECK_FALSE(parse_size_suffix("M100", n));
    CHECK_FALSE(parse_size_suffix("", n));
    CHECK_FALSE(parse_size_suffix("M", n));
    CHECK_FALSE(parse_size_suffix("-1M", n));

    CHECK(n == 12345u);   // nothing above wrote to it
}

TEST_CASE("parse_size_suffix: a size that would wrap is refused, not wrapped")
{
    size_t n = 0;

    // 2^34 G is exactly 2^64.  This answered 0 — and 0 is documented as
    // "unlimited", so the largest request became no limit at all.
    CHECK_FALSE(parse_size_suffix("17179869184G", n));
    CHECK_FALSE(parse_size_suffix("17179869185G", n));
    CHECK_FALSE(parse_size_suffix("99999999999999999999G", n));

    // And the boundary still works: one below the wrap is a legal size.
    CHECK(parse_size_suffix("17179869183G", n));
    CHECK(n == 17179869183ull * 1024ull * 1024ull * 1024ull);
}

// ─── parse_duration_seconds ─────────────────────────────────────────────────
//
// One grammar for every flag that takes a duration.  Before this parser,
// three of the four duration flags never checked from_chars's end pointer, so
// `--health-interval 5x` configured five seconds without a word about the x.

#include "../../socketley/shared/util/duration_parse.h"

static constexpr uint64_t dur_max = std::numeric_limits<int>::max();

TEST_CASE("parse_duration_seconds: a bare number stays seconds")
{
    uint64_t s = 0;

    CHECK(parse_duration_seconds("0", dur_max, s) == duration_parse::ok);
    CHECK(s == 0u);
    CHECK(parse_duration_seconds("300", dur_max, s) == duration_parse::ok);
    CHECK(s == 300u);
    CHECK(parse_duration_seconds("007", dur_max, s) == duration_parse::ok);
    CHECK(s == 7u);

    // The compatibility line: the uint32 ceiling --idle-timeout always had.
    CHECK(parse_duration_seconds("4294967295",
                                 std::numeric_limits<uint32_t>::max(), s)
          == duration_parse::ok);
    CHECK(s == 4294967295u);
}

TEST_CASE("parse_duration_seconds: the six suffixes it documents")
{
    uint64_t s = 0;

    CHECK(parse_duration_seconds("5s", dur_max, s) == duration_parse::ok);
    CHECK(s == 5u);
    CHECK(parse_duration_seconds("5m", dur_max, s) == duration_parse::ok);
    CHECK(s == 300u);
    CHECK(parse_duration_seconds("5h", dur_max, s) == duration_parse::ok);
    CHECK(s == 18000u);
    CHECK(parse_duration_seconds("5d", dur_max, s) == duration_parse::ok);
    CHECK(s == 432000u);
    CHECK(parse_duration_seconds("5w", dur_max, s) == duration_parse::ok);
    CHECK(s == 3024000u);
    CHECK(parse_duration_seconds("2y", dur_max, s) == duration_parse::ok);
    CHECK(s == 63072000u);
    CHECK(duration_unit_seconds('y') == 0u);
    CHECK(parse_duration_seconds("0s", dur_max, s) == duration_parse::ok);
    CHECK(s == 0u);
}

TEST_CASE("parse_duration_seconds: malformed is refused, and refused whole")
{
    uint64_t s = 12345;   // poisoned, so an accepted-but-unwritten case shows

    CHECK(parse_duration_seconds("5x", dur_max, s)   == duration_parse::malformed);
    CHECK(parse_duration_seconds("m", dur_max, s)    == duration_parse::malformed);
    CHECK(parse_duration_seconds("-5s", dur_max, s)  == duration_parse::malformed);
    CHECK(parse_duration_seconds("+5s", dur_max, s)  == duration_parse::malformed);
    CHECK(parse_duration_seconds("5 s", dur_max, s)  == duration_parse::malformed);
    CHECK(parse_duration_seconds(" 5s", dur_max, s)  == duration_parse::malformed);
    CHECK(parse_duration_seconds("5s ", dur_max, s)  == duration_parse::malformed);
    CHECK(parse_duration_seconds("", dur_max, s)     == duration_parse::malformed);
    CHECK(parse_duration_seconds("s", dur_max, s)    == duration_parse::malformed);
    CHECK(parse_duration_seconds("5sm", dur_max, s)  == duration_parse::malformed);
    CHECK(parse_duration_seconds("5m5s", dur_max, s) == duration_parse::malformed);

    // Fractions are refused: 90m already spells 1.5h, and a rule that takes
    // 1.5h but must refuse 0.5s is two rules wearing one suffix.
    CHECK(parse_duration_seconds("1.5h", dur_max, s) == duration_parse::malformed);
    CHECK(parse_duration_seconds("5.", dur_max, s)   == duration_parse::malformed);
    CHECK(parse_duration_seconds(".5h", dur_max, s)  == duration_parse::malformed);

    // Uppercase is refused: 5M reads as months everywhere else, and a guess
    // wrong by a factor of 43200 is worse than a refusal.
    CHECK(parse_duration_seconds("5S", dur_max, s)   == duration_parse::malformed);
    CHECK(parse_duration_seconds("5M", dur_max, s)   == duration_parse::malformed);
    CHECK(parse_duration_seconds("5H", dur_max, s)   == duration_parse::malformed);
    CHECK(parse_duration_seconds("5D", dur_max, s)   == duration_parse::malformed);
    CHECK(parse_duration_seconds("5W", dur_max, s)   == duration_parse::malformed);

    CHECK(s == 12345u);   // nothing above wrote to it
}

TEST_CASE("parse_duration_seconds: a duration past the cap is refused, not wrapped")
{
    uint64_t s = 12345;

    // The multiplied form: 99999999999w is ~6e16 seconds, comfortably inside
    // uint64 but far past any caller's cap, so the cap is what refuses it.
    CHECK(parse_duration_seconds("99999999999w", dur_max, s)
          == duration_parse::out_of_range);

    // The digits themselves overflow uint64 before any unit is applied.
    CHECK(parse_duration_seconds("18446744073709551616", dur_max, s)
          == duration_parse::out_of_range);
    CHECK(parse_duration_seconds("18446744073709551616s", dur_max, s)
          == duration_parse::out_of_range);

    // A count whose product with the unit would wrap uint64: refused by the
    // divided comparison, which cannot itself wrap.
    CHECK(parse_duration_seconds("30516044060218w",
                                 std::numeric_limits<uint64_t>::max(), s)
          == duration_parse::out_of_range);

    // One second over the int cap the proxy flags store into.
    CHECK(parse_duration_seconds("2147483648", dur_max, s)
          == duration_parse::out_of_range);
    CHECK(s == 12345u);

    // And the boundary itself is a legal duration.
    CHECK(parse_duration_seconds("2147483647", dur_max, s)
          == duration_parse::ok);
    CHECK(s == 2147483647u);
    CHECK(parse_duration_seconds("3550w", dur_max, s) == duration_parse::ok);
    CHECK(s == 3550u * 604800u);
}

// ─── --storage targets and the credentials file (S18: shared/storage/storage_target) ───

#include "../../socketley/shared/storage/storage_target.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

using socketley::storage::parse_storage_credentials;
using socketley::storage::parse_storage_target;
using socketley::storage::read_storage_credentials;
using socketley::storage::split_storage_targets;
using socketley::storage::storage_credentials;
using socketley::storage::storage_target;

TEST_CASE("parse_storage_target: each of the four forms")
{
    storage_target t;
    std::string why;
    REQUIRE(parse_storage_target("files/photos", t, why));
    CHECK(t.runtime == "files");
    CHECK(t.url.empty());
    CHECK(t.bucket == "photos");
    CHECK(t.name == "files/photos");

    REQUIRE(parse_storage_target("10.0.0.5:9000/photos", t, why));
    CHECK(t.runtime.empty());
    CHECK(t.url == "http://10.0.0.5:9000");
    CHECK(t.bucket == "photos");

    REQUIRE(parse_storage_target("https://files.example/photos", t, why));
    CHECK(t.url == "https://files.example");
    CHECK(t.bucket == "photos");
    REQUIRE(parse_storage_target("https://files.example:8443/photos", t, why));
    CHECK(t.url == "https://files.example:8443");
    CHECK(t.bucket == "photos");

    // A runtime alone, where the bucket may be left out (mail's mailbox, a runtime's default bucket).
    REQUIRE(parse_storage_target("files", t, why, false));
    CHECK(t.runtime == "files");
    CHECK(t.bucket.empty());
}

TEST_CASE("parse_storage_target: a bucket is required unless the caller says not, and is a bucket name")
{
    storage_target t;
    std::string why;
    CHECK_FALSE(parse_storage_target("files", t, why));
    CHECK(why.find("names no bucket") != std::string::npos);
    // A slash with nothing after it is a bucket left empty, not a bucket left out, even where one may be.
    CHECK_FALSE(parse_storage_target("files/", t, why, false));
    // An address names no default bucket, so it needs one either way.
    CHECK_FALSE(parse_storage_target("10.0.0.5:9000", t, why, false));
    CHECK_FALSE(parse_storage_target("https://files.example/", t, why, false));
    // A host with no path names no bucket, required or not; its scheme's slash is no bucket's.
    for (const bool required : {true, false})
    {
        INFO("bucket_required " << required);
        CHECK_FALSE(parse_storage_target("https://s3.example.com", t, why, required));
        CHECK(why.find("names no bucket") != std::string::npos);
    }
    CHECK_FALSE(parse_storage_target("https://", t, why));
    CHECK(why.find("names no storage") != std::string::npos);
    for (const char* bad : {"files/Photos", "files/ab", "files/a_b", "10.0.0.5:9000/UP", "https://files.example/-x-"})
    {
        INFO(bad);
        CHECK_FALSE(parse_storage_target(bad, t, why));
        CHECK(why.find("is not a bucket name") != std::string::npos);
    }
    CHECK_FALSE(parse_storage_target("", t, why));
    CHECK_FALSE(parse_storage_target("/photos", t, why));
    CHECK_FALSE(parse_storage_target("bad name/photos", t, why));
    CHECK(why.find("neither a runtime's name nor an address") != std::string::npos);
}

TEST_CASE("parse_storage_target: a path between the host and the bucket is refused, it would sign another one")
{
    storage_target t;
    std::string why;
    CHECK_FALSE(parse_storage_target("http://10.0.0.5:9000/base/photos", t, why));
    CHECK(why.find("path between the host and the bucket") != std::string::npos);
    CHECK_FALSE(parse_storage_target("https://files.example/s3/photos", t, why));
}

TEST_CASE("parse_storage_target: runtime_only refuses an address and takes a runtime")
{
    storage_target t;
    std::string why;
    CHECK_FALSE(parse_storage_target("10.0.0.5:9000/photos", t, why, true, true));
    CHECK(why.find("is an address") != std::string::npos);
    CHECK_FALSE(parse_storage_target("https://files.example/photos", t, why, true, true));
    CHECK(parse_storage_target("files/mail", t, why, true, true));
    CHECK(t.runtime == "files");
    CHECK(t.bucket == "mail");
    CHECK(parse_storage_target("files", t, why, false, true));
}

TEST_CASE("split_storage_targets: trimmed, the empty ones dropped")
{
    CHECK(split_storage_targets(" files/a , ,10.0.0.5:9000/b,\tc ,") ==
          std::vector<std::string>{"files/a", "10.0.0.5:9000/b", "c"});
    CHECK(split_storage_targets("").empty());
    CHECK(split_storage_targets(" , ").empty());
}

TEST_CASE("parse_storage_credentials: key = value lines, comments, the region's default")
{
    storage_credentials c;
    CHECK(parse_storage_credentials("# the archive's key\naccess_key = AK1\nsecret_key=SEC1 # not part of it\n"
                                    "session_token = TOK\n",
                                    c));
    CHECK(c.access_key == "AK1");
    CHECK(c.secret == "SEC1");
    CHECK(c.session_token == "TOK");
    CHECK(c.region == "us-east-1");
    storage_credentials r;
    CHECK(parse_storage_credentials("access_key = AK\r\nsecret_key = S\r\nregion = eu-central-1\r\n", r));
    CHECK(r.secret == "S");
    CHECK(r.region == "eu-central-1");
    storage_credentials half;
    CHECK_FALSE(parse_storage_credentials("access_key = AK\n", half));
    storage_credentials none;
    CHECK_FALSE(parse_storage_credentials("# nothing\n\n", none));
}

TEST_CASE("parse_storage_credentials: the storage runtime's own form, its first key used")
{
    storage_credentials c;
    CHECK(parse_storage_credentials("[alice]\n# first\nAKFIRST:SECRETFIRST\nAKSECOND:SECRETSECOND\n[bob]\nAKBOB:SB\n", c));
    CHECK(c.access_key == "AKFIRST");
    CHECK(c.secret == "SECRETFIRST");
    // A secret holding ':' or '=' is kept whole after the first ':'.
    storage_credentials d;
    CHECK(parse_storage_credentials("[u]\nAK:se:cr=et\n", d));
    CHECK(d.access_key == "AK");
    CHECK(d.secret == "se:cr=et");
}

TEST_CASE("read_storage_credentials: the caller's file alone, a regular one")
{
    namespace fs = std::filesystem;
    std::string tmpl = (fs::temp_directory_path() / "socketley-creds-XXXXXX").string();
    REQUIRE(::mkdtemp(tmpl.data()) != nullptr);
    const fs::path dir = tmpl;
    const std::string p = (dir / "creds").string();
    {
        std::ofstream f(p);
        f << "[u]\nAK:SECRET\n";
    }
    storage_credentials c;
    std::string why;
    ::chmod(p.c_str(), 0644);
    CHECK_FALSE(read_storage_credentials(p, c, why));
    CHECK(why.find("chmod 600") != std::string::npos);
    ::chmod(p.c_str(), 0640);
    CHECK_FALSE(read_storage_credentials(p, c, why));
    ::chmod(p.c_str(), 0600);
    CHECK(read_storage_credentials(p, c, why));
    CHECK(c.access_key == "AK");
    CHECK(c.secret == "SECRET");
    storage_credentials d;
    CHECK_FALSE(read_storage_credentials(dir.string(), d, why));
    CHECK(why.find("not a regular file") != std::string::npos);
    CHECK_FALSE(read_storage_credentials((dir / "absent").string(), d, why));
    fs::remove_all(dir);
}
