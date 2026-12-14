#include "db_shard.h"

#include "../../shared/util/byte_codec.h"

namespace socketley::db
{

std::string encode_crossing(const crossing& c)
{
    socketley::bytes::writer w(cross_marker);
    w.reserve(cross_marker.size() + 64 + c.who.sub.size() + c.method.size() + c.path.size() + c.body.size() +
              c.if_match.size() + c.if_none_match.size() + c.shape.owner.size() + c.shape.json.size());
    w.u8(static_cast<uint8_t>(c.who.kind));
    w.bytes(c.who.sub);
    w.bytes(c.method);
    w.bytes(c.path);
    w.bytes(c.body);
    w.bytes(c.if_match);
    w.bytes(c.if_none_match);
    if (c.shaped)
    {
        w.u8(static_cast<uint8_t>(c.shape.kind));
        w.u64(c.shape.base_v);
        w.u64(c.shape.base_seq);
        w.u8(c.shape.owner_set ? 1 : 0);
        w.bytes(c.shape.owner);
        w.bytes(c.shape.json);
    }
    return w.take();
}

bool decode_crossing(std::string_view in, crossing& out)
{
    socketley::bytes::reader r(in);
    uint8_t kind = 0;
    std::string_view sub;
    if (!r.marker(cross_marker) || !r.u8(kind) || kind > principal::key || !r.view(sub, 4096) || !r.view(out.method, 16) ||
        !r.view(out.path, 4096) || !r.view(out.body, 64u << 20) || !r.view(out.if_match, 256) ||
        !r.view(out.if_none_match, 256))
        return false;
    out.who = principal{static_cast<principal::kind_t>(kind), std::string(sub)};
    out.shaped = r.left() != 0;
    out.shape = {};
    if (!out.shaped)
        return true;
    uint8_t op = 0, owner_set = 0;
    if (!r.u8(op) || op > write_op::patch || !r.u64(out.shape.base_v) || !r.u64(out.shape.base_seq) ||
        !r.u8(owner_set) || owner_set > 1 || !r.view(out.shape.owner, 256) || !r.view(out.shape.json, store::max_doc) ||
        r.left() != 0 || (!owner_set && !out.shape.owner.empty()))
        return false;
    out.shape.kind = static_cast<write_op::kind_t>(op);
    out.shape.owner_set = owner_set != 0;
    return true;
}

std::string encode_crossing_reply(int status, uint64_t version, std::string_view body)
{
    socketley::bytes::writer w;
    w.reserve(16 + body.size());
    w.u32(static_cast<uint32_t>(status));
    w.u64(version);
    w.bytes(body);
    return w.take();
}

bool decode_crossing_reply(std::string_view in, int& status, uint64_t& version, std::string_view& body)
{
    socketley::bytes::reader r(in);
    uint32_t s = 0;
    if (!r.u32(s) || !r.u64(version) || !r.view(body, 64u << 20) || r.left() != 0)
        return false;
    status = static_cast<int>(s);
    return true;
}

}   // namespace socketley::db
