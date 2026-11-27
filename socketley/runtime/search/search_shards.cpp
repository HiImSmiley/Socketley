#include "search_shards.h"

#include "../../shared/util/byte_codec.h"

namespace socketley::search
{

namespace
{

constexpr size_t field_cap = 64u << 20;
constexpr size_t name_cap = 4096;

socketley::bytes::writer opened(shard_kind k)
{
    socketley::bytes::writer w(shard_marker);
    w.u8(static_cast<uint8_t>(k));
    return w;
}

bool open_as(socketley::bytes::reader& r, shard_kind k)
{
    uint8_t got = 0;
    return r.marker(shard_marker) && r.u8(got) && got == static_cast<uint8_t>(k);
}

}   // namespace

bool shard_kind_of(std::string_view payload, shard_kind& out)
{
    if (!payload.starts_with(shard_marker) || payload.size() <= shard_marker.size())
        return false;
    const auto k = static_cast<uint8_t>(payload[shard_marker.size()]);
    if (k < 1 || k > 5)
        return false;
    out = static_cast<shard_kind>(k);
    return true;
}

std::string encode_forward(const forwarded& f)
{
    auto w = opened(shard_kind::forward);
    w.reserve(64 + f.body.size() + f.path.size() + f.query.size());
    for (const std::string* s : {&f.method, &f.path, &f.query, &f.body, &f.content_type, &f.authorization, &f.origin,
                                 &f.peer})
        w.bytes(*s);
    w.flag(f.include_metadata);
    w.flag(f.has_typesense_key);
    w.bytes(f.typesense_key);
    w.flag(f.local);
    w.bytes(f.accept);
    return w.take();
}

bool decode_forward(std::string_view in, forwarded& out)
{
    socketley::bytes::reader r(in);
    if (!open_as(r, shard_kind::forward))
        return false;
    for (std::string* s : {&out.method, &out.path, &out.query, &out.body, &out.content_type, &out.authorization,
                           &out.origin, &out.peer})
        if (!r.bytes(*s, s == &out.body ? field_cap : name_cap))
            return false;
    return r.flag(out.include_metadata) && r.flag(out.has_typesense_key) && r.bytes(out.typesense_key, name_cap) &&
           r.flag(out.local) && r.bytes(out.accept, name_cap) && r.left() == 0;
}

std::string encode_answer(int status, std::string_view extra, std::string_view body)
{
    socketley::bytes::writer w;
    w.reserve(16 + extra.size() + body.size());
    w.u32(static_cast<uint32_t>(status));
    w.bytes(extra);
    w.bytes(body);
    return w.take();
}

bool decode_answer(std::string_view in, int& status, std::string& extra, std::string& body)
{
    socketley::bytes::reader r(in);
    uint32_t s = 0;
    if (!r.u32(s) || !r.bytes(extra, name_cap) || !r.bytes(body, field_cap) || r.left() != 0)
        return false;
    status = static_cast<int>(s);
    return true;
}

std::string encode_apply(const part_apply& a)
{
    auto w = opened(shard_kind::apply);
    size_t bytes = 64 + a.settings.size();
    for (const auto& op : a.ops)
        bytes += 8 + op.text.size();
    w.reserve(bytes);
    w.bytes(a.uid);
    w.u32(a.partitions);
    w.u32(static_cast<uint32_t>(a.parts.size()));
    for (const uint32_t k : a.parts)
        w.u32(k);
    w.bytes(a.pk);
    w.flag(a.force_pk);
    w.bytes(a.settings);
    w.u32(static_cast<uint32_t>(a.ops.size()));
    for (const auto& op : a.ops)
    {
        w.u8(op.kind);
        w.flag(op.only_existing);
        w.bytes(op.text);
    }
    return w.take();
}

bool decode_apply(std::string_view in, part_apply& out)
{
    socketley::bytes::reader r(in);
    uint32_t n = 0;
    if (!open_as(r, shard_kind::apply) || !r.bytes(out.uid, name_cap) || !r.u32(out.partitions) || !r.u32(n) ||
        n > 64)
        return false;
    out.parts.resize(n);
    for (auto& k : out.parts)
        if (!r.u32(k))
            return false;
    if (!r.bytes(out.pk, name_cap) || !r.flag(out.force_pk) || !r.bytes(out.settings, field_cap) || !r.u32(n))
        return false;
    out.ops.reserve(std::min<uint32_t>(n, 1u << 20));
    for (uint32_t i = 0; i < n; ++i)
    {
        part_op op;
        if (!r.u8(op.kind) || !r.flag(op.only_existing) || !r.bytes(op.text, field_cap))
            return false;
        out.ops.push_back(std::move(op));
    }
    return r.left() == 0;
}

std::string encode_applied(std::string_view code, std::string_view error, uint64_t deleted)
{
    socketley::bytes::writer w;
    w.bytes(code);
    w.bytes(error);
    w.u64(deleted);
    return w.take();
}

bool decode_applied(std::string_view in, std::string& code, std::string& error, uint64_t& deleted)
{
    socketley::bytes::reader r(in);
    return r.bytes(code, name_cap) && r.bytes(error, field_cap) && r.u64(deleted) && r.left() == 0;
}

std::string encode_task_event(uint64_t seq, std::string_view name, std::string_view json)
{
    auto w = opened(shard_kind::task_event);
    w.u64(seq);
    w.bytes(name);
    w.bytes(json);
    return w.take();
}

bool decode_task_event(std::string_view in, uint64_t& seq, std::string& name, std::string& json)
{
    socketley::bytes::reader r(in);
    return open_as(r, shard_kind::task_event) && r.u64(seq) && r.bytes(name, name_cap) && r.bytes(json, field_cap) &&
           r.left() == 0;
}

std::string encode_refresh(const part_refresh& x)
{
    auto w = opened(shard_kind::refresh);
    w.bytes(x.uid);
    w.flag(x.gone);
    w.flag(x.reopen);
    w.u32(x.partitions);
    w.u64(static_cast<uint64_t>(x.created_ns));
    w.u64(static_cast<uint64_t>(x.updated_ns));
    w.bytes(x.settings);
    w.bytes(x.features);
    return w.take();
}

bool decode_refresh(std::string_view in, part_refresh& out)
{
    socketley::bytes::reader r(in);
    uint64_t c = 0, u = 0;
    if (!open_as(r, shard_kind::refresh) || !r.bytes(out.uid, name_cap) || !r.flag(out.gone) ||
        !r.flag(out.reopen) || !r.u32(out.partitions) || !r.u64(c) || !r.u64(u) || !r.bytes(out.settings, field_cap) ||
        !r.bytes(out.features, field_cap) || r.left() != 0)
        return false;
    out.created_ns = static_cast<int64_t>(c);
    out.updated_ns = static_cast<int64_t>(u);
    return true;
}

std::string encode_live(const live_set& l)
{
    auto w = opened(shard_kind::live);
    w.bytes(l.uid);
    w.u32(static_cast<uint32_t>(l.changes.size()));
    for (const auto& c : l.changes)
    {
        w.bytes(c.key);
        w.bytes(c.field);
        w.flag(c.has);
        w.bytes(c.value);
    }
    return w.take();
}

bool decode_live(std::string_view in, live_set& out)
{
    socketley::bytes::reader r(in);
    uint32_t n = 0;
    if (!open_as(r, shard_kind::live) || !r.bytes(out.uid, name_cap) || !r.u32(n) || n > (1u << 20))
        return false;
    out.changes.resize(n);
    for (auto& c : out.changes)
        if (!r.bytes(c.key, name_cap) || !r.bytes(c.field, name_cap) || !r.flag(c.has) || !r.bytes(c.value, name_cap))
            return false;
    return r.left() == 0;
}

}   // namespace socketley::search
