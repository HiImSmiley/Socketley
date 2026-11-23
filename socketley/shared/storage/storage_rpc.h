#pragma once
// What a script asks of a storage runtime and what it is told, as the request
// channel carries it: a payload on the way in and a reply on the way out, both
// self-describing so the runtime that asks and the runtime that answers need
// share nothing but this file.
//
// An object moved this way is held whole in memory at both ends and crosses a
// process boundary in a frame that waits in a writer capped at 4 MiB, so
// `max_value` leaves room for a few of them in flight; anything larger is what
// the S3 port is for.
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../util/byte_codec.h"

namespace socketley::storage_rpc
{

inline constexpr size_t max_value = 1u << 20;
inline constexpr size_t max_field = 1u << 16;
inline constexpr uint32_t max_list = 1000;
inline constexpr uint8_t version = 5;

// users answers for the storage's users rather than its objects, a page of them after start_after, each an
// object_info whose key is the user and whose metadata holds name, email, admin, reset and the password's hash.
// An object larger than max_value goes in pieces: put_begin with its size answers a stream in `next`, and put_more
// hands each piece to it, the last answered with the object.  make_bucket makes a bucket, or finds it made.
// get_range reads `length` bytes, max_value at most, from `size` on, of an object stored as it came (not sealed,
// packed or moved to a tier), however large the object is.  abort gives up the stream `stream`, and what it wrote.
//
// Version 5 (share_P76 5.2) adds what the file layer does, each judged as the S3 requests it stands for: move renames
// `key` to `to` without copying a byte, move_prefix every key under the folder `key` (ending in '/') to the folder
// `to` in one call, changes_since lists what under `prefix` changed after the token in `start_after` (empty: nothing,
// only where things stand) as list does, a key gone with metadata removed=1, its next token in `next` and `truncated`
// while there are more (ExpiredToken where the storage no longer keeps them all), versions lists the versions of `key` (each object's metadata version_id, latest and marker), restore makes
// version `version_id` of `key` its latest again, sessions lists the network drives' sessions (key the session id,
// metadata user, address, protocol, security, opens, since, device), and disconnect ends those `key` names (a session
// id, a user or an address; the count in info.size).
//
// Who asks: with `principal`, an access token of the storage's --idp runtime, the account it names, judged as that
// user; without one only a bucket of the asking runtime's own (its name, or its name and '-' before anything), as the
// channel stamps who asks. sessions and disconnect take an admin's token, the daemon or the storage's own script.
enum class op : uint8_t { put = 1, get = 2, head = 3, del = 4, list = 5, users = 6, put_begin = 7, put_more = 8,
                          make_bucket = 9, get_range = 10, abort = 11, move = 12, move_prefix = 13, changes_since = 14,
                          versions = 15, restore = 16, sessions = 17, disconnect = 18 };
inline constexpr uint8_t op_last = 18;

inline const char* op_name(op o)
{
    switch (o)
    {
        case op::put:  return "put";
        case op::get:  return "get";
        case op::head: return "head";
        case op::del:  return "delete";
        case op::list: return "list";
        case op::users: return "users";
        case op::put_begin: return "put_begin";
        case op::put_more: return "put_more";
        case op::make_bucket: return "make_bucket";
        case op::get_range: return "get_range";
        case op::abort: return "abort";
        case op::move: return "move";
        case op::move_prefix: return "move_prefix";
        case op::changes_since: return "changes_since";
        case op::versions: return "versions";
        case op::restore: return "restore";
        case op::sessions: return "sessions";
        case op::disconnect: return "disconnect";
    }
    return "?";
}

struct request
{
    op          kind{op::get};
    std::string bucket;
    std::string key;
    // put
    std::string data;
    std::string content_type;
    // The user metadata, as name and value without the x-amz-meta- prefix.
    std::vector<std::pair<std::string, std::string>> metadata;
    // list
    std::string prefix;
    std::string delimiter;
    std::string start_after;
    uint32_t    max_keys{max_list};
    // put_begin's size, and put_more's stream and whether its piece is the last.
    uint64_t    size{0};
    std::string stream;
    bool        last{false};
    // get_range's length.
    uint32_t    length{0};
    // put's and del's preconditions, an ETag in quotes or *, asked under the key's lane so they cannot be raced.
    std::string if_match;
    std::string if_none_match;
    // Version 5: the asker's idp access token, a move's new name, restore's version.
    std::string principal;
    std::string to;
    std::string version_id;
};

inline std::string encode(const request& r)
{
    socketley::bytes::writer w;
    w.u8(version);
    w.u8(static_cast<uint8_t>(r.kind));
    w.bytes(r.bucket);
    w.bytes(r.key);
    w.bytes(r.data);
    w.bytes(r.content_type);
    w.u32(static_cast<uint32_t>(r.metadata.size()));
    for (const auto& [k, v] : r.metadata)
    {
        w.bytes(k);
        w.bytes(v);
    }
    w.bytes(r.prefix);
    w.bytes(r.delimiter);
    w.bytes(r.start_after);
    w.u32(r.max_keys);
    w.u64(r.size);
    w.bytes(r.stream);
    w.flag(r.last);
    w.u32(r.length);
    w.bytes(r.if_match);
    w.bytes(r.if_none_match);
    w.bytes(r.principal);
    w.bytes(r.to);
    w.bytes(r.version_id);
    return w.take();
}

inline bool decode(std::string_view in, request& r)
{
    socketley::bytes::reader rd(in);
    uint8_t v = 0, k = 0;
    if (!rd.u8(v) || v != version || !rd.u8(k) || k < 1 || k > op_last)
        return false;
    r.kind = static_cast<op>(k);
    uint32_t n = 0;
    if (!rd.bytes(r.bucket, max_field) || !rd.bytes(r.key, max_field) ||
        !rd.bytes(r.data, max_value) || !rd.bytes(r.content_type, max_field) || !rd.u32(n) || n > 256)
        return false;
    r.metadata.clear();
    for (uint32_t i = 0; i < n; ++i)
    {
        std::string name, value;
        if (!rd.bytes(name, max_field) || !rd.bytes(value, max_field))
            return false;
        r.metadata.emplace_back(std::move(name), std::move(value));
    }
    return rd.bytes(r.prefix, max_field) && rd.bytes(r.delimiter, max_field) &&
           rd.bytes(r.start_after, max_field) && rd.u32(r.max_keys) && rd.u64(r.size) &&
           rd.bytes(r.stream, max_field) && rd.flag(r.last) && rd.u32(r.length) &&
           rd.bytes(r.if_match, max_field) && rd.bytes(r.if_none_match, max_field) &&
           rd.bytes(r.principal, 8192) && rd.bytes(r.to, max_field) && rd.bytes(r.version_id, 64);
}

struct object_info
{
    std::string key;
    uint64_t    size{0};
    std::string etag;
    std::string content_type;
    int64_t     mtime_ms{0};
    std::vector<std::pair<std::string, std::string>> metadata;
};

struct reply
{
    bool        ok{true};
    // An S3 error code and its message when not ok.
    std::string code;
    std::string message;
    // get
    std::string data;
    // put, get, head
    object_info info;
    // list
    std::vector<object_info> objects;
    std::vector<std::string> prefixes;
    bool        truncated{false};
    std::string next;
};

inline void encode_info(socketley::bytes::writer& w, const object_info& i, bool with_meta)
{
    w.bytes(i.key);
    w.u64(i.size);
    w.bytes(i.etag);
    w.bytes(i.content_type);
    w.u64(static_cast<uint64_t>(i.mtime_ms));
    if (!with_meta)
    {
        w.u32(0);
        return;
    }
    w.u32(static_cast<uint32_t>(i.metadata.size()));
    for (const auto& [k, v] : i.metadata)
    {
        w.bytes(k);
        w.bytes(v);
    }
}

inline bool decode_info(socketley::bytes::reader& rd, object_info& i)
{
    uint64_t mt = 0;
    uint32_t n = 0;
    if (!rd.bytes(i.key, max_field) || !rd.u64(i.size) || !rd.bytes(i.etag, max_field) ||
        !rd.bytes(i.content_type, max_field) || !rd.u64(mt) || !rd.u32(n) || n > 256)
        return false;
    i.mtime_ms = static_cast<int64_t>(mt);
    i.metadata.clear();
    for (uint32_t j = 0; j < n; ++j)
    {
        std::string name, value;
        if (!rd.bytes(name, max_field) || !rd.bytes(value, max_field))
            return false;
        i.metadata.emplace_back(std::move(name), std::move(value));
    }
    return true;
}

inline std::string encode(const reply& r, op kind)
{
    socketley::bytes::writer w;
    w.u8(version);
    w.flag(r.ok);
    if (!r.ok)
    {
        w.bytes(r.code);
        w.bytes(r.message);
        return w.take();
    }
    switch (kind)
    {
        case op::put:
        case op::head:
        case op::put_more:
            encode_info(w, r.info, true);
            break;
        case op::put_begin:
            w.bytes(r.next);
            break;
        case op::make_bucket:
        case op::abort:
        case op::move:
        case op::restore:
            break;
        case op::move_prefix:
        case op::disconnect:
            encode_info(w, r.info, false);
            break;
        case op::versions:
        case op::sessions:
            w.u32(static_cast<uint32_t>(r.objects.size()));
            for (const auto& o : r.objects)
                encode_info(w, o, true);
            w.flag(r.truncated);
            w.bytes(r.next);
            break;
        case op::get:
        case op::get_range:
            encode_info(w, r.info, true);
            w.bytes(r.data);
            break;
        case op::del:
            break;
        case op::users:
            w.u32(static_cast<uint32_t>(r.objects.size()));
            for (const auto& o : r.objects)
                encode_info(w, o, true);
            w.flag(r.truncated);
            break;
        case op::list:
        case op::changes_since:
            w.u32(static_cast<uint32_t>(r.objects.size()));
            // A change says in its metadata whether the key is gone.
            for (const auto& o : r.objects)
                encode_info(w, o, kind == op::changes_since);
            w.u32(static_cast<uint32_t>(r.prefixes.size()));
            for (const auto& p : r.prefixes)
                w.bytes(p);
            w.flag(r.truncated);
            w.bytes(r.next);
            break;
    }
    return w.take();
}

inline bool decode(std::string_view in, op kind, reply& r)
{
    socketley::bytes::reader rd(in);
    uint8_t v = 0;
    if (!rd.u8(v) || v != version || !rd.flag(r.ok))
        return false;
    if (!r.ok)
        return rd.bytes(r.code, max_field) && rd.bytes(r.message, max_field);
    switch (kind)
    {
        case op::put:
        case op::head:
        case op::put_more:
            return decode_info(rd, r.info);
        case op::put_begin:
            return rd.bytes(r.next, max_field);
        case op::make_bucket:
        case op::abort:
        case op::move:
        case op::restore:
            return true;
        case op::move_prefix:
        case op::disconnect:
            return decode_info(rd, r.info);
        case op::versions:
        case op::sessions:
        {
            uint32_t n = 0;
            if (!rd.u32(n) || n > max_list)
                return false;
            r.objects.resize(n);
            for (auto& o : r.objects)
                if (!decode_info(rd, o))
                    return false;
            return rd.flag(r.truncated) && rd.bytes(r.next, max_field);
        }
        case op::get:
        case op::get_range:
            return decode_info(rd, r.info) && rd.bytes(r.data, max_value);
        case op::del:
            return true;
        case op::users:
        {
            uint32_t n = 0;
            if (!rd.u32(n) || n > max_list)
                return false;
            r.objects.resize(n);
            for (auto& o : r.objects)
                if (!decode_info(rd, o))
                    return false;
            return rd.flag(r.truncated);
        }
        case op::list:
        case op::changes_since:
        {
            uint32_t n = 0;
            if (!rd.u32(n) || n > max_list)
                return false;
            r.objects.resize(n);
            for (auto& o : r.objects)
                if (!decode_info(rd, o))
                    return false;
            if (!rd.u32(n) || n > max_list)
                return false;
            r.prefixes.resize(n);
            for (auto& p : r.prefixes)
                if (!rd.bytes(p, max_field))
                    return false;
            return rd.flag(r.truncated) && rd.bytes(r.next, max_field);
        }
    }
    return false;
}

// Who asks a version 5 request (move ... disconnect), as the storage judges it before serving it (share_P76 H9b).
struct v5_asker
{
    // The asking runtime by the channel's stamp, empty for the daemon; and the storage runtime's own name.
    std::string_view from;
    std::string_view owner;
    // The request named a principal (an access token), and whether the storage's idp took it, as an admin or not.
    bool principal{false};
    bool principal_valid{false};
    bool principal_admin{false};
    // The bucket's socketley:runtime tag (the runtime whose make_bucket made it), empty for none.
    std::string_view bucket_runtime;
};

// Why a version 5 request may not be served, empty when it may. Without a principal a runtime reaches a bucket of its
// own (its name, its name and "-...", or one it made); with one it acts as that user, whom the S3 rules judge after.
// The drives' sessions (op::sessions, op::disconnect) are an admin's: the daemon, the storage's own script, or a
// principal the idp names an admin.
inline std::string v5_refusal(op kind, std::string_view bucket, const v5_asker& a)
{
    const bool drives_verb = kind == op::sessions || kind == op::disconnect;
    bool admin = a.from.empty() || a.from == a.owner;
    if (a.principal)
    {
        if (!a.principal_valid)
            return "the principal is no access token of this storage's --idp runtime";
        admin = a.principal_admin;
    }
    else if (!a.from.empty() && !drives_verb && bucket != a.from &&
             !(bucket.size() > a.from.size() && bucket.starts_with(a.from) && bucket[a.from.size()] == '-') &&
             a.bucket_runtime != a.from)
        return "without a principal the runtime " + std::string(a.from) + " reaches only a bucket of its own: " +
               std::string(a.from) + ", " + std::string(a.from) + "-..., or one it made";
    if (drives_verb && !admin)
        return "only an admin may list or end the network drives' sessions";
    return {};
}

}   // namespace socketley::storage_rpc
