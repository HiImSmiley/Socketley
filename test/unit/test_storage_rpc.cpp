// storage_rpc: what a script asks of a storage runtime and what it is told, encoded and decoded, and what is refused.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/storage/storage_rpc.h"

using namespace socketley::storage_rpc;

namespace
{

request full_request(op kind)
{
    request r;
    r.kind         = kind;
    r.bucket       = "photos";
    r.key          = "2026/11/a b.jpg";
    r.data         = std::string("\0\x01\xff body", 8);
    r.content_type = "image/jpeg";
    r.metadata     = {{"camera", "x100"}, {"", ""}};
    r.prefix       = "2026/";
    r.delimiter    = "/";
    r.start_after  = "2026/10/";
    r.max_keys     = 7;
    r.size         = (5ull << 30) + 3;
    r.stream       = "s-1";
    r.last         = true;
    r.length       = 4096;
    r.if_match     = "\"etag\"";
    r.if_none_match = "*";
    r.principal    = "tok";
    r.to           = "new";
    r.version_id   = "v1";
    return r;
}

bool same(const request& a, const request& b)
{
    return a.kind == b.kind && a.bucket == b.bucket && a.key == b.key && a.data == b.data &&
           a.content_type == b.content_type && a.metadata == b.metadata && a.prefix == b.prefix &&
           a.delimiter == b.delimiter && a.start_after == b.start_after && a.max_keys == b.max_keys &&
           a.size == b.size && a.stream == b.stream && a.last == b.last && a.length == b.length &&
           a.if_match == b.if_match && a.if_none_match == b.if_none_match && a.principal == b.principal &&
           a.to == b.to && a.version_id == b.version_id;
}

object_info info(std::string key)
{
    object_info i;
    i.key          = std::move(key);
    i.size         = 12345;
    i.etag         = "\"0123\"";
    i.content_type = "text/plain";
    i.mtime_ms     = 1'700'000'000'123;
    i.metadata     = {{"a", "1"}};
    return i;
}

bool same(const object_info& a, const object_info& b)
{
    return a.key == b.key && a.size == b.size && a.etag == b.etag && a.content_type == b.content_type &&
           a.mtime_ms == b.mtime_ms && a.metadata == b.metadata;
}

}   // namespace

TEST_CASE("every request decodes to what was encoded")
{
    for (uint8_t k = 1; k <= op_last; ++k)
    {
        const request r = full_request(static_cast<op>(k));
        request back;
        REQUIRE_MESSAGE(decode(encode(r), back), op_name(r.kind));
        CHECK_MESSAGE(same(r, back), op_name(r.kind));
    }
    request empty;
    request back;
    REQUIRE(decode(encode(empty), back));
    CHECK(same(empty, back));
}

TEST_CASE("a request of another version, of no op, cut short or over a bound is refused")
{
    const std::string good = encode(full_request(op::put));
    request back;
    // Every byte short of the end is a request that ends inside a field.
    for (size_t n = 0; n < good.size(); ++n)
        CHECK_FALSE_MESSAGE(decode(std::string_view(good).substr(0, n), back), n);
    std::string bad = good;
    bad[0] = static_cast<char>(version + 1);
    CHECK_FALSE(decode(bad, back));
    for (const uint8_t k : {uint8_t{0}, static_cast<uint8_t>(op_last + 1), uint8_t{255}})
    {
        bad = good;
        bad[1] = static_cast<char>(k);
        CHECK_FALSE(decode(bad, back));
    }
    // A body over max_value and a field over max_field.
    request big = full_request(op::put);
    big.data.assign(max_value + 1, 'x');
    CHECK_FALSE(decode(encode(big), back));
    big = full_request(op::put);
    big.data.assign(max_value, 'x');
    CHECK(decode(encode(big), back));
    big = full_request(op::get);
    big.key.assign(max_field + 1, 'k');
    CHECK_FALSE(decode(encode(big), back));
    // More than 256 metadata pairs.
    big = full_request(op::put);
    big.metadata.assign(257, {"n", "v"});
    CHECK_FALSE(decode(encode(big), back));
    big.metadata.resize(256);
    CHECK(decode(encode(big), back));
    // A flag that is neither 0 nor 1.
    bad = good;
    // The flag `last`, behind which come length (4), if_match (4 + 6), if_none_match (4 + 1), principal (4 + 3),
    // to (4 + 3) and version_id (4 + 2).
    const size_t last_at = good.size() - 6 - 7 - 7 - 5 - 10 - 4 - 1;
    REQUIRE((bad[last_at] == 0 || bad[last_at] == 1));
    bad[last_at] = 2;
    CHECK_FALSE(decode(bad, back));
}

TEST_CASE("every reply decodes to what was encoded for its op, and a refusal to its code")
{
    reply r;
    r.data      = "bytes";
    r.info      = info("k");
    r.objects   = {info("a"), info("b")};
    r.prefixes  = {"p/", "q/"};
    r.truncated = true;
    r.next      = "b";
    for (uint8_t k = 1; k <= op_last; ++k)
    {
        const op kind = static_cast<op>(k);
        reply back;
        REQUIRE_MESSAGE(decode(encode(r, kind), kind, back), op_name(kind));
        switch (kind)
        {
            case op::put:
            case op::head:
            case op::put_more:
                CHECK(same(back.info, r.info));
                break;
            case op::put_begin:
                CHECK(back.next == "b");
                break;
            case op::get:
            case op::get_range:
                CHECK(same(back.info, r.info));
                CHECK(back.data == "bytes");
                break;
            case op::users:
                REQUIRE(back.objects.size() == 2);
                CHECK(same(back.objects[1], r.objects[1]));
                CHECK(back.truncated);
                break;
            case op::versions:
            case op::sessions:
                REQUIRE(back.objects.size() == 2);
                CHECK(same(back.objects[1], r.objects[1]));
                CHECK(back.truncated);
                CHECK(back.next == "b");
                break;
            case op::move_prefix:
            case op::disconnect:
                CHECK(back.info.size == r.info.size);
                break;
            case op::list:
            case op::changes_since:
            {
                REQUIRE(back.objects.size() == 2);
                // A listing carries no user metadata; a change its metadata, which says whether the key is gone.
                object_info want = r.objects[0];
                if (kind == op::list)
                    want.metadata.clear();
                CHECK(same(back.objects[0], want));
                CHECK(back.prefixes == r.prefixes);
                CHECK(back.truncated);
                CHECK(back.next == "b");
                break;
            }
            default:
                break;
        }
    }
    reply no;
    no.ok      = false;
    no.code    = "NoSuchKey";
    no.message = "gone";
    reply back;
    REQUIRE(decode(encode(no, op::get), op::get, back));
    CHECK_FALSE(back.ok);
    CHECK(back.code == "NoSuchKey");
    CHECK(back.message == "gone");
}

TEST_CASE("a reply cut short, of another version or listing past the bound is refused")
{
    reply r;
    r.info    = info("k");
    r.data    = "bytes";
    r.objects = {info("a")};
    for (const op kind : {op::get, op::list, op::users, op::head, op::versions, op::sessions, op::changes_since})
    {
        const std::string good = encode(r, kind);
        reply back;
        for (size_t n = 0; n < good.size(); ++n)
            CHECK_FALSE_MESSAGE(decode(std::string_view(good).substr(0, n), kind, back), n);
        std::string bad = good;
        bad[0] = static_cast<char>(version + 1);
        CHECK_FALSE(decode(bad, kind, back));
    }
    reply many;
    many.objects.assign(max_list + 1, info("x"));
    reply back;
    CHECK_FALSE(decode(encode(many, op::list), op::list, back));
    many.objects.resize(max_list);
    CHECK(decode(encode(many, op::list), op::list, back));
}
