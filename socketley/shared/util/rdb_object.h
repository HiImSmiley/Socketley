#pragma once
// A value in Redis's RDB object format, as DUMP writes it and RESTORE reads it: the forms of every Redis since 2.4,
// read with every length, count and order checked, so a malformed or hostile payload is refused rather than trusted.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::rdb
{

// The RDB version a payload is written in, Redis 8.12's.
constexpr uint16_t payload_version = 17;

// The value types and forms, by the number RDB gives them.
enum object_type : uint8_t
{
    t_string = 0,
    t_list = 1,
    t_set = 2,
    t_zset = 3,
    t_hash = 4,
    t_zset_2 = 5,
    t_module_pre_ga = 6,
    t_module_2 = 7,
    t_hash_zipmap = 9,
    t_list_ziplist = 10,
    t_set_intset = 11,
    t_zset_ziplist = 12,
    t_hash_ziplist = 13,
    t_list_quicklist = 14,
    t_stream_listpacks = 15,
    t_hash_listpack = 16,
    t_zset_listpack = 17,
    t_list_quicklist_2 = 18,
    t_stream_listpacks_2 = 19,
    t_set_listpack = 20,
    t_stream_listpacks_3 = 21,
    t_hash_metadata_pre_ga = 22,
    t_hash_listpack_ex_pre_ga = 23,
    t_hash_metadata = 24,
    t_hash_listpack_ex = 25,
    t_stream_listpacks_4 = 26,
    t_stream_listpacks_5 = 27,
    t_array = 28,
    t_hash_tmpl_lp = 29,
    t_hash_tmpl_lp_ref = 30,
    t_hash_tmpl_array = 31,
    t_hash_tmpl_array_ref = 32,
    t_bitmap = 33,
    t_set_listpack_ex = 34,
    t_set_metadata = 35,
};

// The latest a member's deadline may be, in unix milliseconds, as RDB bounds it.
constexpr uint64_t deadline_max = 0x0000FFFFFFFFFFFFULL;

struct object
{
    enum class kind : uint8_t { string, list, set, zset, hash };
    kind k = kind::string;
    std::string str;
    // List elements, set members, sorted-set members or hash fields, in the payload's order.
    std::vector<std::string> items;
    // A hash's values, beside its fields.
    std::vector<std::string> values;
    // A sorted set's scores, beside its members.
    std::vector<double> scores;
    // Each member's or field's deadline in unix milliseconds, 0 for none; filled only when `with_ttls`.
    std::vector<int64_t> ttls;
    // The value came in a form that carries member deadlines, whether or not any member has one.
    bool with_ttls = false;
    // A hash that came as a template.
    bool templ = false;
    // A list Redis keeps as a quicklist whatever its size: a ziplist, or more than one node, or a plain one.
    bool quick = false;
};

// The payload's two-byte version and eight-byte checksum, checked as RESTORE checks them: a version above ours or a
// checksum that does not match fails, a checksum of zero means none was written.
bool payload_footer_ok(std::string_view payload, bool skip_checksum, uint16_t& version);

// The value a payload holds, its footer already cut off; false for anything malformed, duplicated or unknown.
bool read_object(std::string_view body, uint16_t version, object& out);

// A listpack's entries as strings, the integers in decimal; false unless the whole blob is well formed.
bool listpack_entries(std::string_view lp, uint16_t version, std::vector<std::string>& out);

}   // namespace socketley::rdb
