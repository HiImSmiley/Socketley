#include "message.h"

#include <cstring>

namespace socketley::dns
{

namespace
{

// The options of an OPT record's data, into `out`; false for one that runs past the record or is not well formed.
bool read_options(const uint8_t* rd, size_t rdlen, query_view& out)
{
    for (size_t i = 0; i < rdlen;)
    {
        if (rdlen - i < 4)
            return false;
        const uint16_t code = rd16(rd + i), olen = rd16(rd + i + 2);
        if (rdlen - i - 4 < olen)
            return false;
        const uint8_t* v = rd + i + 4;
        switch (code)
        {
            case opt_code::cookie:
                // 8 bytes of client cookie, and a server cookie of 8 to 32 when it brings one back (RFC 7873 5.2.2).
                if (olen != 8 && (olen < 16 || olen > 40))
                    return false;
                out.cookie = true;
                std::memcpy(out.client_cookie, v, 8);
                out.server_cookie_len = static_cast<uint8_t>(olen - 8);
                std::memcpy(out.server_cookie, v + 8, olen - 8);
                break;
            case opt_code::keepalive:
                out.keepalive = true;
                break;
            case opt_code::padding:
                out.padding = true;
                break;
            case opt_code::ecs:
                out.ecs = true;
                break;
            case opt_code::runtime_name:
                if (olen > max_runtime_name)
                    return false;
                std::memcpy(out.runtime, v, olen);
                out.runtime_len = static_cast<uint8_t>(olen);
                break;
            default:
                break;
        }
        i += 4 + olen;
    }
    return true;
}

}   // namespace

query_verdict read_query(const uint8_t* q, size_t len, query_view& out)
{
    if (len < header_len || (q[2] & 0x80))
        return query_verdict::drop;
    out.id     = rd16(q);
    out.opcode = static_cast<uint8_t>((q[2] >> 3) & 0x0F);
    out.rd     = (q[2] & 0x01) != 0;
    out.ad     = (q[3] & 0x20) != 0;
    out.cd     = (q[3] & 0x10) != 0;
    if (out.opcode != opcode::QUERY)
        return query_verdict::notimp;
    if (rd16(q + 4) != 1 || rd16(q + 6) != 0 || rd16(q + 8) != 0)
        return query_verdict::formerr;
    size_t next = 0;
    out.qname_len = read_name(q, len, header_len, out.qname, next);
    if (out.qname_len == 0 || next + 4 > len)
        return query_verdict::formerr;
    out.qtype        = rd16(q + next);
    out.qclass       = rd16(q + next + 2);
    out.question_end = next + 4;

    record_reader rr(q, len);
    record_view r;
    while (rr.next(r))
    {
        if (r.type != type::OPT)
            continue;
        if (out.edns || r.owner_len != 1)
            return query_verdict::formerr;
        out.edns         = true;
        out.udp_size     = r.rclass < 512 ? 512 : r.rclass;
        out.edns_version = static_cast<uint8_t>(r.ttl >> 16);
        out.do_bit       = (r.ttl & 0x8000) != 0;
        if (!read_options(rr.rdata(r), r.rdlen, out))
            return query_verdict::formerr;
    }
    if (rr.cut())
        return query_verdict::formerr;
    if (out.edns && out.edns_version != 0)
        return query_verdict::badvers;
    return query_verdict::ok;
}

bool write_opt(writer& w, const opt_out& o)
{
    const writer::mark at = w.save();
    w.put8(0);
    w.put16(type::OPT);
    w.put16(o.udp_size);
    w.put8(o.ext_rcode);
    w.put8(0);
    w.put16(o.do_bit ? 0x8000 : 0);
    const size_t rdlen_at = w.size();
    w.put16(0);
    if (o.cookie && o.cookie_len >= 8 && o.cookie_len <= 40)
    {
        w.put16(opt_code::cookie);
        w.put16(static_cast<uint16_t>(o.cookie_len));
        w.put(o.cookie, o.cookie_len);
    }
    if (o.keepalive != 0xFFFF)
    {
        w.put16(opt_code::keepalive);
        w.put16(2);
        w.put16(o.keepalive);
    }
    if (o.ede_code != ede::none)
    {
        const size_t text = o.ede_text.size() > 200 ? 200 : o.ede_text.size();
        w.put16(opt_code::ede);
        w.put16(static_cast<uint16_t>(2 + text));
        w.put16(o.ede_code);
        w.put(o.ede_text.data(), text);
    }
    if (w.overflowed())
    {
        w.restore(at);
        return false;
    }
    if (o.pad_block)
    {
        // The whole message a multiple of the block once the option's own four bytes are counted.
        const size_t after_header = w.size() + 4;
        const size_t pad = (o.pad_block - after_header % o.pad_block) % o.pad_block;
        if (w.size() + 4 + pad <= w.limit())
        {
            w.put16(opt_code::padding);
            w.put16(static_cast<uint16_t>(pad));
            static constexpr uint8_t zeros[512]{};
            for (size_t left = pad; left > 0;)
            {
                const size_t n = left < sizeof zeros ? left : sizeof zeros;
                w.put(zeros, n);
                left -= n;
            }
        }
    }
    w.patch16(rdlen_at, static_cast<uint16_t>(w.size() - rdlen_at - 2));
    w.patch16(10, static_cast<uint16_t>(rd16(w.data() + 10) + 1));
    return true;
}

}   // namespace socketley::dns
