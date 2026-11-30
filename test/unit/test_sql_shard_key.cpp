#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <climits>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>

#include "shared/sql/pg_hash.h"
#include "shared/sql/pg_types.h"
#include "shared/sql/sql_lex.h"
#include "shared/sql/sql_shard_key.h"

namespace sql = socketley::sql;
using from = sql::shard_key::from;

namespace
{

// What Postgres 18.7 answered for its extended hash functions and two hash-partitioned tables.
struct hash_case { const char* fn; const char* value; int64_t seed; int64_t hash; };
const hash_case real_hashes[] = {
    {"i4", "0", 0LL, 4154612158245552303LL},
    {"i4", "1", 0LL, -3670598878359251130LL},
    {"i4", "-1", 0LL, -1888257769727981238LL},
    {"i4", "42", 0LL, 8010225493015854792LL},
    {"i4", "2147483647", 0LL, -9109110466470504941LL},
    {"i4", "-2147483648", 0LL, 1977219185673256887LL},
    {"i4", "123456", 0LL, -8204554688353752142LL},
    {"i4", "0", 1LL, 434346878670890809LL},
    {"i4", "1", 1LL, -7620678293940249823LL},
    {"i4", "-1", 1LL, 3987656643895367148LL},
    {"i4", "42", 1LL, 3812564155960986560LL},
    {"i4", "2147483647", 1LL, 2560836655869490746LL},
    {"i4", "-2147483648", 1LL, 3044001184559810835LL},
    {"i4", "123456", 1LL, -7785123539626401428LL},
    {"i4", "0", 8816678312871386365LL, -4403592609991167795LL},
    {"i4", "1", 8816678312871386365LL, 5968994663651403477LL},
    {"i4", "-1", 8816678312871386365LL, -5017072347659237694LL},
    {"i4", "42", 8816678312871386365LL, 7363975540656877951LL},
    {"i4", "2147483647", 8816678312871386365LL, -6050265599104649060LL},
    {"i4", "-2147483648", 8816678312871386365LL, 4938542303000433043LL},
    {"i4", "123456", 8816678312871386365LL, 7518462043501142587LL},
    {"i8", "0", 0LL, 4154612158245552303LL},
    {"i8", "1", 0LL, -3670598878359251130LL},
    {"i8", "-1", 0LL, -1888257769727981238LL},
    {"i8", "42", 0LL, 8010225493015854792LL},
    {"i8", "4294967296", 0LL, -3670598878359251130LL},
    {"i8", "-4294967297", 0LL, 495194309054116481LL},
    {"i8", "9223372036854775807", 0LL, 1977219185673256887LL},
    {"i8", "-9223372036854775808", 0LL, -9109110466470504941LL},
    {"i8", "0", 1LL, 434346878670890809LL},
    {"i8", "1", 1LL, -7620678293940249823LL},
    {"i8", "-1", 1LL, 3987656643895367148LL},
    {"i8", "42", 1LL, 3812564155960986560LL},
    {"i8", "4294967296", 1LL, -7620678293940249823LL},
    {"i8", "-4294967297", 1LL, -1813712187832781703LL},
    {"i8", "9223372036854775807", 1LL, 3044001184559810835LL},
    {"i8", "-9223372036854775808", 1LL, 2560836655869490746LL},
    {"i8", "0", 8816678312871386365LL, -4403592609991167795LL},
    {"i8", "1", 8816678312871386365LL, 5968994663651403477LL},
    {"i8", "-1", 8816678312871386365LL, -5017072347659237694LL},
    {"i8", "42", 8816678312871386365LL, 7363975540656877951LL},
    {"i8", "4294967296", 8816678312871386365LL, 5968994663651403477LL},
    {"i8", "-4294967297", 8816678312871386365LL, 2147707635919668551LL},
    {"i8", "9223372036854775807", 8816678312871386365LL, 4938542303000433043LL},
    {"i8", "-9223372036854775808", 8816678312871386365LL, -6050265599104649060LL},
    {"tx", "", 0LL, -6939563903564495251LL},
    {"tx", "61", 0LL, 3591986179850072241LL},
    {"tx", "616263", 0LL, -6747756470228489321LL},
    {"tx", "68656c6c6f20776f726c6421", 0LL, -2866487628948787489LL},
    {"tx", "65786163746c793132627974", 0LL, -1607044592329689743LL},
    {"tx", "746869727465656e2062797465", 0LL, -1147533121609491268LL},
    {"tx", "61206d756368206c6f6e6765722074657874206f6620666f7274792d6f6e65206279746573206f6b", 0LL, 6032683823949366213LL},
    {"tx", "636166c3a9", 0LL, 2866814374384725210LL},
    {"tx", "", 1LL, -150071773020461347LL},
    {"tx", "61", 1LL, 3325245193489759299LL},
    {"tx", "616263", 1LL, 2125675926272891485LL},
    {"tx", "68656c6c6f20776f726c6421", 1LL, 2892710398881624464LL},
    {"tx", "65786163746c793132627974", 1LL, -6145667683954881042LL},
    {"tx", "746869727465656e2062797465", 1LL, -5185534450367748998LL},
    {"tx", "61206d756368206c6f6e6765722074657874206f6620666f7274792d6f6e65206279746573206f6b", 1LL, -2975235912452200876LL},
    {"tx", "636166c3a9", 1LL, 7096887989000816717LL},
    {"tx", "", 8816678312871386365LL, -5700645584453517373LL},
    {"tx", "61", 8816678312871386365LL, -6705225459120232837LL},
    {"tx", "616263", 8816678312871386365LL, 3628778498291917250LL},
    {"tx", "68656c6c6f20776f726c6421", 8816678312871386365LL, -1886269529411655687LL},
    {"tx", "65786163746c793132627974", 8816678312871386365LL, 7971543605021937887LL},
    {"tx", "746869727465656e2062797465", 8816678312871386365LL, -7829037210646445165LL},
    {"tx", "61206d756368206c6f6e6765722074657874206f6620666f7274792d6f6e65206279746573206f6b", 8816678312871386365LL, -8662923778021801957LL},
    {"tx", "636166c3a9", 8816678312871386365LL, 3229754746392018114LL},
    {"bp", "6162", 0LL, 2833316173711343549LL},
    {"bp", "6162", 8816678312871386365LL, 596009030900183869LL},
    {"bp", "78", 0LL, -474845166489675639LL},
    {"bp", "78", 8816678312871386365LL, 862710693865977740LL},
};
// MODULUS 7 on (id int8): the id and the remainder of its partition.
const std::pair<int64_t, int> real_p1[] = {
    {-500, 3}, {-493, 0}, {-486, 6}, {-479, 0}, {-472, 2}, {-465, 2}, {-458, 2}, {-451, 0},
    {-444, 1}, {-437, 2}, {-430, 3}, {-423, 2}, {-416, 6}, {-409, 1}, {-402, 3}, {-395, 6},
    {-388, 6}, {-381, 5}, {-374, 6}, {-367, 1}, {-360, 3}, {-353, 5}, {-346, 3}, {-339, 4},
    {-332, 0}, {-325, 3}, {-318, 6}, {-311, 2}, {-304, 2}, {-297, 5}, {-290, 6}, {-283, 1},
    {-276, 4}, {-269, 5}, {-262, 0}, {-255, 1}, {-248, 5}, {-241, 3}, {-234, 0}, {-227, 5},
    {-220, 2}, {-213, 4}, {-206, 2}, {-199, 0}, {-192, 3}, {-185, 2}, {-178, 5}, {-171, 2},
    {-164, 1}, {-157, 1}, {-150, 3}, {-143, 1}, {-136, 0}, {-129, 2}, {-122, 1}, {-115, 2},
    {-108, 2}, {-101, 1}, {-94, 2}, {-87, 0}, {-80, 1}, {-73, 4}, {-66, 3}, {-59, 0},
    {-52, 5}, {-45, 1}, {-38, 4}, {-31, 3}, {-24, 3}, {-17, 6}, {-10, 5}, {-3, 3},
    {4, 0}, {11, 0}, {18, 4}, {25, 0}, {32, 2}, {39, 5}, {46, 2}, {53, 1},
    {60, 5}, {67, 2}, {74, 1}, {81, 3}, {88, 2}, {95, 1}, {102, 1}, {109, 4},
    {116, 3}, {123, 1}, {130, 4}, {137, 2}, {144, 0}, {151, 1}, {158, 5}, {165, 5},
    {172, 3}, {179, 0}, {186, 5}, {193, 0}, {200, 0}, {207, 2}, {214, 3}, {221, 4},
    {228, 2}, {235, 0}, {242, 0}, {249, 1}, {256, 5}, {263, 2}, {270, 6}, {277, 4},
    {284, 0}, {291, 6}, {298, 4}, {305, 5}, {312, 3}, {319, 4}, {326, 2}, {333, 0},
    {340, 6}, {347, 2}, {354, 0}, {361, 1}, {368, 2}, {375, 2}, {382, 3}, {389, 3},
    {396, 2}, {403, 1}, {410, 1}, {417, 3}, {424, 0}, {431, 2}, {438, 4}, {445, 5},
    {452, 3}, {459, 4}, {466, 6}, {473, 6}, {480, 4}, {487, 6}, {494, 0},
};
// MODULUS 4 on (t text, n int4): t as hex, n, the remainder.
struct p2_case { const char* t_hex; int32_t n; int r; };
const p2_case real_p2[] = {
    {"74656e616e742d31", 1, 1}, {"74656e616e742d313032", 11, 1}, {"74656e616e742d313036", 2, 2}, {"74656e616e742d3131", 11, 2},
    {"74656e616e742d313133", 9, 0}, {"74656e616e742d313137", 0, 0}, {"74656e616e742d313230", 3, 1}, {"74656e616e742d313234", 7, 3},
    {"74656e616e742d313238", 11, 0}, {"74656e616e742d313331", 1, 3}, {"74656e616e742d313335", 5, 0}, {"74656e616e742d313339", 9, 1},
    {"74656e616e742d313432", 12, 1}, {"74656e616e742d313436", 3, 3}, {"74656e616e742d3135", 2, 0}, {"74656e616e742d313533", 10, 3},
    {"74656e616e742d313537", 1, 1}, {"74656e616e742d313630", 4, 2}, {"74656e616e742d313634", 8, 2}, {"74656e616e742d313638", 12, 0},
    {"74656e616e742d313731", 2, 3}, {"74656e616e742d313735", 6, 2}, {"74656e616e742d313739", 10, 2}, {"74656e616e742d313832", 0, 1},
    {"74656e616e742d313836", 4, 2}, {"74656e616e742d3139", 6, 1}, {"74656e616e742d313933", 11, 1}, {"74656e616e742d313937", 2, 0},
    {"74656e616e742d3230", 7, 0}, {"74656e616e742d323033", 8, 2}, {"74656e616e742d323037", 12, 0}, {"74656e616e742d323130", 2, 1},
    {"74656e616e742d323134", 6, 1}, {"74656e616e742d323138", 10, 0}, {"74656e616e742d323231", 0, 2}, {"74656e616e742d323235", 4, 3},
    {"74656e616e742d323239", 8, 0}, {"74656e616e742d323332", 11, 0}, {"74656e616e742d323336", 2, 0}, {"74656e616e742d3234", 11, 0},
    {"74656e616e742d323433", 9, 0}, {"74656e616e742d323437", 0, 0}, {"74656e616e742d323530", 3, 2}, {"74656e616e742d323534", 7, 0},
    {"74656e616e742d323538", 11, 3}, {"74656e616e742d323631", 1, 3}, {"74656e616e742d323635", 5, 1}, {"74656e616e742d323639", 9, 3},
    {"74656e616e742d323732", 12, 3}, {"74656e616e742d323736", 3, 2}, {"74656e616e742d3238", 2, 1}, {"74656e616e742d323833", 10, 2},
    {"74656e616e742d323837", 1, 1}, {"74656e616e742d323930", 4, 1}, {"74656e616e742d323934", 8, 0}, {"74656e616e742d323938", 12, 0},
    {"74656e616e742d333030", 1, 0}, {"74656e616e742d3334", 8, 0}, {"74656e616e742d3338", 12, 0}, {"74656e616e742d3431", 2, 0},
    {"74656e616e742d3435", 6, 3}, {"74656e616e742d3439", 10, 3}, {"74656e616e742d3532", 0, 3}, {"74656e616e742d3536", 4, 1},
    {"74656e616e742d36", 6, 1}, {"74656e616e742d3633", 11, 3}, {"74656e616e742d3637", 2, 0}, {"74656e616e742d3730", 5, 1},
    {"74656e616e742d3734", 9, 0}, {"74656e616e742d3738", 0, 3}, {"74656e616e742d3831", 3, 0}, {"74656e616e742d3835", 7, 0},
    {"74656e616e742d3839", 11, 3}, {"74656e616e742d3932", 1, 1}, {"74656e616e742d3936", 5, 3},
};

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16));
    return out;
}

sql::shard_key find(std::string_view text, std::string_view key = "tenant_id")
{
    sql::statement_info info;
    REQUIRE(sql::analyze(text, sql::dialect::postgres, info));
    return sql::find_shard_key(text, info, key);
}

}   // namespace

TEST_CASE("shard key: every place a statement can name it")
{
    auto k = find("/* socketley: shard_key=42 */ SELECT * FROM orders");
    CHECK(k.how == from::hint);
    CHECK(k.value == "42");
    k = find("SET socketley.shard_key = '7'");
    CHECK(k.how == from::set);
    CHECK(k.value == "7");
    k = find("SELECT * FROM orders WHERE tenant_id = $2 AND id = $1");
    CHECK(k.how == from::param);
    CHECK(k.param == 2);
    k = find("SELECT * FROM orders o WHERE o.tenant_id = 42");
    CHECK(k.how == from::literal);
    CHECK(k.value == "42");
    k = find("SELECT * FROM orders WHERE 'acme' = TENANT_ID");
    CHECK(k.how == from::literal);
    CHECK(k.value == "acme");
    k = find("SELECT * FROM orders WHERE \"tenant_id\" = 'it''s'");
    CHECK(k.value == "it's");
    k = find("UPDATE orders SET paid = true WHERE tenant_id = -5");
    CHECK(k.value == "-5");
    k = find("INSERT INTO orders (id, tenant_id, note) VALUES (1, 99, 'x')");
    CHECK(k.how == from::insert);
    CHECK(k.value == "99");
    k = find("INSERT INTO orders (id, tenant_id) VALUES ($1, $2)");
    CHECK(k.how == from::param);
    CHECK(k.param == 2);
    k = find("DELETE FROM orders WHERE tenant_id = $$dollar$$");
    CHECK(k.value == "dollar");
}

TEST_CASE("shard key: what is not a key")
{
    CHECK(find("SELECT * FROM orders").how == from::none);
    CHECK(find("SELECT * FROM orders WHERE tenant_id > 4").how == from::none);
    CHECK(find("SELECT * FROM orders WHERE tenant_id = 4 + x").how == from::none);
    CHECK(find("SELECT * FROM orders WHERE other_tenant_id = 4").how == from::none);
    CHECK(find("SELECT 'tenant_id = 4' FROM orders").how == from::none);
    CHECK(find("SELECT * FROM orders -- tenant_id = 4").how == from::none);
    CHECK(find("SELECT * FROM orders /* tenant_id = 4 /* nested */ still */ WHERE x = 1").how == from::none);
    CHECK(find("INSERT INTO orders (id, tenant_id) VALUES (1, nextval('s'))").how == from::none);
    CHECK(find("INSERT INTO orders (id, note) VALUES (1, 'tenant_id')").how == from::none);
    CHECK(find("SELECT * FROM orders WHERE tenant_id = 4", "").how == from::none);
}

TEST_CASE("shard of: a value's shard by its type, nothing for what is no value of it")
{
    CHECK(sql::shard_of("42", socketley::sql::pg::oid::int8, 4).has_value());
    CHECK_FALSE(sql::shard_of("4x", socketley::sql::pg::oid::int8, 4).has_value());
    CHECK_FALSE(sql::shard_of("70000", socketley::sql::pg::oid::int2, 4).has_value());
    CHECK_FALSE(sql::shard_of("3000000000", socketley::sql::pg::oid::int4, 4).has_value());
    CHECK_FALSE(sql::shard_of("42", socketley::sql::pg::oid::jsonb, 4).has_value());
    CHECK_FALSE(sql::shard_of("42", socketley::sql::pg::oid::int8, 0).has_value());
    // int2, int4 and int8 of one value hash alike, as Postgres makes them (hashint8 folds into hashint4).
    CHECK(*sql::shard_of("12345", socketley::sql::pg::oid::int4, 7) == *sql::shard_of("12345", socketley::sql::pg::oid::int8, 7));
    CHECK(*sql::shard_of("-12345", socketley::sql::pg::oid::int2, 7) == *sql::shard_of("-12345", socketley::sql::pg::oid::int8, 7));
    // bpchar ignores its padding, text does not.
    CHECK(*sql::shard_of("ab   ", socketley::sql::pg::oid::bpchar, 7) == *sql::shard_of("ab", socketley::sql::pg::oid::bpchar, 7));
    for (uint32_t n : {1u, 2u, 3u, 16u})
        for (const char* v : {"0", "1", "-1", "9223372036854775807"})
            CHECK(*sql::shard_of(v, socketley::sql::pg::oid::int8, n) < n);
}

TEST_CASE("pg_hash: the extended hash functions answer what Postgres 18 answers")
{
    namespace pg = socketley::sql::pg;
    for (const auto& c : real_hashes)
    {
        const uint64_t seed = static_cast<uint64_t>(c.seed);
        uint64_t got = 0;
        const std::string fn = c.fn;
        if (fn == "i4")
            got = pg::hashint4extended(static_cast<int32_t>(std::stoll(c.value)), seed);
        else if (fn == "i8")
            got = pg::hashint8extended(std::stoll(c.value), seed);
        else if (fn == "tx")
            got = pg::hashtextextended(unhex(c.value), seed);
        else
            got = pg::hashbpcharextended(unhex(c.value), seed);
        CHECK_MESSAGE(static_cast<int64_t>(got) == c.hash, fn, "(", c.value, ", ", c.seed, ")");
    }
}

TEST_CASE("pg_hash: a row lands in the partition Postgres put it in, one key column and two")
{
    namespace pg = socketley::sql::pg;
    for (const auto& [id, r] : real_p1)
    {
        CHECK_MESSAGE(*sql::shard_of(std::to_string(id), pg::oid::int8, 7) == static_cast<uint32_t>(r), id);
        const uint64_t h[] = {pg::hashint8extended(id, pg::hash_partition_seed)};
        CHECK(pg::partition_remainder(h, 7) == static_cast<uint64_t>(r));
    }
    for (const auto& c : real_p2)
    {
        const uint64_t h[] = {pg::hashtextextended(unhex(c.t_hex), pg::hash_partition_seed),
                              pg::hashint4extended(c.n, pg::hash_partition_seed)};
        CHECK_MESSAGE(pg::partition_remainder(h, 4) == static_cast<uint64_t>(c.r), c.t_hex, "/", c.n);
    }
}
