#include "pg_logical.h"

#include <algorithm>

#include "../json/json_escape.h"
#include "../util/byte_codec.h"

namespace socketley::sql::pg
{

namespace
{

// A cursor over one message body that turns false at the first field past its end and stays false.
struct cursor
{
    std::string_view in;
    size_t at{0};
    bool ok{true};

    template <int N, class T>
    T be()
    {
        T v{};
        if (ok && !socketley::bytes::load_be(in, at, N, v))
            ok = false;
        if (ok)
            at += N;
        return v;
    }
    uint8_t u8() { return be<1, uint8_t>(); }
    uint16_t u16() { return be<2, uint16_t>(); }
    uint32_t u32() { return be<4, uint32_t>(); }
    uint64_t u64() { return be<8, uint64_t>(); }
    int64_t i64() { return static_cast<int64_t>(u64()); }
    // A nul-terminated string, the view without its nul.
    std::string_view str()
    {
        if (!ok)
            return {};
        const size_t nul = in.find('\0', at);
        if (nul == std::string_view::npos)
        {
            ok = false;
            return {};
        }
        const auto s = in.substr(at, nul - at);
        at = nul + 1;
        return s;
    }
    std::string_view take(size_t n)
    {
        if (!ok || in.size() - at < n)
        {
            ok = false;
            return {};
        }
        const auto s = in.substr(at, n);
        at += n;
        return s;
    }
    size_t left() const { return ok ? in.size() - at : 0; }
};

bool read_tuple(cursor& c, tuple_view& out)
{
    const uint16_t n = c.u16();
    if (!c.ok || n > max_columns)
        return false;
    out.values.assign(n, {});
    for (uint16_t i = 0; i < n && c.ok; ++i)
    {
        const char k = static_cast<char>(c.u8());
        auto& v = out.values[i];
        switch (k)
        {
        case 'n': v.k = tuple_value::kind::null; break;
        case 'u': v.k = tuple_value::kind::unchanged; break;
        case 't':
        case 'b':
            v.k = k == 't' ? tuple_value::kind::text : tuple_value::kind::binary;
            v.bytes = c.take(c.u32());
            break;
        default: return false;
        }
    }
    return c.ok;
}

bool fail(std::string& why, const char* what)
{
    why = what;
    return false;
}

}   // namespace

const relation_info* logical_decoder::relation(uint32_t id) const
{
    const auto it = m_rels.find(id);
    return it == m_rels.end() ? nullptr : &it->second;
}

bool logical_decoder::read(std::string_view body, logical_msg& out, std::string& why)
{
    out = logical_msg{};
    if (body.empty())
        return fail(why, "an empty pgoutput message");
    cursor c{body, 1};
    out.type = static_cast<logical>(body[0]);
    // The row and catalog messages of a streamed transaction start with its xid.
    const auto stream_xid = [&] {
        if (m_in_stream && m_proto >= 2)
            out.xid = c.u32();
    };
    switch (out.type)
    {
    case logical::begin:
        out.lsn = c.u64();
        out.ts = c.i64();
        out.xid = c.u32();
        break;
    case logical::commit:
        out.flags = c.u8();
        out.lsn = c.u64();
        out.end_lsn = c.u64();
        out.ts = c.i64();
        break;
    case logical::origin:
        out.lsn = c.u64();
        out.origin = c.str();
        break;
    case logical::relation:
    {
        stream_xid();
        relation_info r;
        r.id = c.u32();
        r.schema = c.str();
        r.table = c.str();
        r.replica_identity = static_cast<char>(c.u8());
        const uint16_t n = c.u16();
        if (!c.ok || n > max_columns)
            return fail(why, "a Relation message cut short or with too many columns");
        r.columns.resize(n);
        for (auto& col : r.columns)
        {
            col.key = c.u8() & 1;
            col.name = c.str();
            col.type_oid = c.u32();
            col.typmod = static_cast<int32_t>(c.u32());
        }
        if (!c.ok)
            return fail(why, "a Relation message cut short");
        // Names compared as a change line's reader gets them, where an invalid byte and its code point are one name.
        std::vector<std::string> names(r.columns.size());
        for (size_t i = 0; i < r.columns.size(); ++i)
            names[i] = socketley::json::bytes_as_read(r.columns[i].name);
        std::sort(names.begin(), names.end());
        if (std::adjacent_find(names.begin(), names.end()) != names.end())
            return fail(why, "a Relation naming one column twice, which no table has");
        if (!m_rels.contains(r.id) && m_rels.size() >= m_max_relations)
            return fail(why, "more relations than the decoder keeps");
        out.rel = r.id;
        m_rels[r.id] = std::move(r);
        break;
    }
    case logical::type:
        stream_xid();
        out.rel = c.u32();
        out.type_schema = c.str();
        out.type_name = c.str();
        break;
    case logical::insert:
        stream_xid();
        out.rel = c.u32();
        if (c.u8() != 'N' || !read_tuple(c, out.new_row))
            return fail(why, "an Insert without its new row");
        break;
    case logical::update:
    {
        stream_xid();
        out.rel = c.u32();
        char k = static_cast<char>(c.u8());
        if (k == 'K' || k == 'O')
        {
            out.old_kind = k;
            if (!read_tuple(c, out.old_row))
                return fail(why, "an Update's old row cut short");
            k = static_cast<char>(c.u8());
        }
        if (k != 'N' || !read_tuple(c, out.new_row))
            return fail(why, "an Update without its new row");
        break;
    }
    case logical::remove:
    {
        stream_xid();
        out.rel = c.u32();
        const char k = static_cast<char>(c.u8());
        if ((k != 'K' && k != 'O') || !read_tuple(c, out.old_row))
            return fail(why, "a Delete without its key or old row");
        out.old_kind = k;
        break;
    }
    case logical::truncate:
    {
        stream_xid();
        const uint32_t n = c.u32();
        out.flags = c.u8();
        if (!c.ok || n > c.left() / 4)
            return fail(why, "a Truncate whose relation count runs past it");
        out.rels.resize(n);
        for (auto& r : out.rels)
            r = c.u32();
        break;
    }
    case logical::message:
        stream_xid();
        out.flags = c.u8();
        out.lsn = c.u64();
        out.prefix = c.str();
        out.content = c.take(c.u32());
        break;
    case logical::stream_start:
        out.xid = c.u32();
        out.first_segment = c.u8() == 1;
        if (c.ok)
            m_in_stream = true;
        break;
    case logical::stream_stop:
        m_in_stream = false;
        break;
    case logical::stream_commit:
        out.xid = c.u32();
        out.flags = c.u8();
        out.lsn = c.u64();
        out.end_lsn = c.u64();
        out.ts = c.i64();
        break;
    case logical::stream_abort:
        out.xid = c.u32();
        out.sub_xid = c.u32();
        // The abort's LSN and time follow only with streaming = parallel.
        if (c.left() >= 16)
        {
            out.lsn = c.u64();
            out.ts = c.i64();
        }
        break;
    case logical::begin_prepare:
        out.lsn = c.u64();
        out.end_lsn = c.u64();
        out.ts = c.i64();
        out.xid = c.u32();
        out.gid = c.str();
        break;
    case logical::prepare:
    case logical::commit_prepared:
    case logical::stream_prepare:
        out.flags = c.u8();
        out.lsn = c.u64();
        out.end_lsn = c.u64();
        out.ts = c.i64();
        out.xid = c.u32();
        out.gid = c.str();
        break;
    case logical::rollback_prepared:
        out.flags = c.u8();
        out.lsn = c.u64();
        out.end_lsn = c.u64();
        out.ts = c.i64();
        c.i64();   // the rollback's own time; the prepare's is kept
        out.xid = c.u32();
        out.gid = c.str();
        break;
    default: return fail(why, "a pgoutput message of a letter this decoder does not know");
    }
    if (!c.ok)
        return fail(why, "a pgoutput message cut short");
    return true;
}

void logical_writer::tuple(std::span<const tuple_value> row)
{
    socketley::bytes::append_be16(out, static_cast<uint16_t>(row.size()));
    for (const tuple_value& v : row)
    {
        out += static_cast<char>(v.k);
        if (v.k == tuple_value::kind::text || v.k == tuple_value::kind::binary)
        {
            socketley::bytes::append_be32(out, static_cast<uint32_t>(v.bytes.size()));
            out += v.bytes;
        }
    }
}

void logical_writer::head(char letter)
{
    out += letter;
    if (stream_xid)
        socketley::bytes::append_be32(out, stream_xid);
}

void logical_writer::stream_start(uint32_t xid, bool first)
{
    out += 'S';
    socketley::bytes::append_be32(out, xid);
    out += static_cast<char>(first ? 1 : 0);
}

void logical_writer::stream_stop()
{
    out += 'E';
}

void logical_writer::stream_commit(uint32_t xid, uint64_t lsn, uint64_t end_lsn, int64_t ts)
{
    out += 'c';
    socketley::bytes::append_be32(out, xid);
    out += '\0';
    socketley::bytes::append_be64(out, lsn);
    socketley::bytes::append_be64(out, end_lsn);
    socketley::bytes::append_be64(out, static_cast<uint64_t>(ts));
}

void logical_writer::begin(uint64_t final_lsn, int64_t ts, uint32_t xid)
{
    out += 'B';
    socketley::bytes::append_be64(out, final_lsn);
    socketley::bytes::append_be64(out, static_cast<uint64_t>(ts));
    socketley::bytes::append_be32(out, xid);
}

void logical_writer::commit(uint64_t lsn, uint64_t end_lsn, int64_t ts)
{
    out += 'C';
    out += '\0';
    socketley::bytes::append_be64(out, lsn);
    socketley::bytes::append_be64(out, end_lsn);
    socketley::bytes::append_be64(out, static_cast<uint64_t>(ts));
}

void logical_writer::relation(const relation_info& r)
{
    head('R');
    socketley::bytes::append_be32(out, r.id);
    out += r.schema;
    out += '\0';
    out += r.table;
    out += '\0';
    out += r.replica_identity;
    socketley::bytes::append_be16(out, static_cast<uint16_t>(r.columns.size()));
    for (const relation_column& c : r.columns)
    {
        out += static_cast<char>(c.key ? 1 : 0);
        out += c.name;
        out += '\0';
        socketley::bytes::append_be32(out, c.type_oid);
        socketley::bytes::append_be32(out, static_cast<uint32_t>(c.typmod));
    }
}

void logical_writer::type(uint32_t oid, std::string_view schema, std::string_view name)
{
    head('Y');
    socketley::bytes::append_be32(out, oid);
    out += schema;
    out += '\0';
    out += name;
    out += '\0';
}

void logical_writer::insert(uint32_t rel, std::span<const tuple_value> row)
{
    head('I');
    socketley::bytes::append_be32(out, rel);
    out += 'N';
    tuple(row);
}

void logical_writer::update(uint32_t rel, char old_kind, std::span<const tuple_value> old_row,
                            std::span<const tuple_value> row)
{
    head('U');
    socketley::bytes::append_be32(out, rel);
    if (old_kind)
    {
        out += old_kind;
        tuple(old_row);
    }
    out += 'N';
    tuple(row);
}

void logical_writer::remove(uint32_t rel, char old_kind, std::span<const tuple_value> old_row)
{
    head('D');
    socketley::bytes::append_be32(out, rel);
    out += old_kind ? old_kind : 'K';
    tuple(old_row);
}

void logical_writer::truncate(std::span<const uint32_t> rels, bool cascade, bool restart_identity)
{
    head('T');
    socketley::bytes::append_be32(out, static_cast<uint32_t>(rels.size()));
    out += static_cast<char>((cascade ? 1 : 0) | (restart_identity ? 2 : 0));
    for (const uint32_t r : rels)
        socketley::bytes::append_be32(out, r);
}

void logical_writer::message(bool transactional, uint64_t lsn, std::string_view prefix, std::string_view content)
{
    head('M');
    out += static_cast<char>(transactional ? 1 : 0);
    socketley::bytes::append_be64(out, lsn);
    out += prefix;
    out += '\0';
    socketley::bytes::append_be32(out, static_cast<uint32_t>(content.size()));
    out += content;
}

}   // namespace socketley::sql::pg
