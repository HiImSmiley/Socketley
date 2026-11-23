#include "oncrpc.h"

#include "../util/xdr.h"

namespace socketley::oncrpc
{

bool take_record(std::string_view in, size_t& consumed, std::string& record, bool& bad)
{
    consumed = 0;
    bad = false;
    record.clear();
    size_t at = 0;
    for (;;)
    {
        if (in.size() - at < 4)
            return false;
        const uint32_t mark = bytes::load_be32(in.data() + at);
        const bool last = mark & 0x80000000u;
        const size_t len = mark & 0x7FFFFFFFu;
        if (len > max_record || record.size() + len > max_record)
        {
            bad = true;
            return false;
        }
        if (in.size() - at - 4 < len)
            return false;
        record.append(in.substr(at + 4, len));
        at += 4 + len;
        if (last)
        {
            consumed = at;
            return true;
        }
    }
}

std::string frame(std::string_view body)
{
    std::string out;
    out.reserve(4 + body.size());
    bytes::append_be32(out, 0x80000000u | static_cast<uint32_t>(body.size()));
    out.append(body);
    return out;
}

bool parse_call(std::string_view record, call& out)
{
    xdr::reader r(record);
    out.xid = r.u32();
    // A CALL (0) of RPC version 2.
    if (r.u32() != 0 || r.u32() != 2)
        return false;
    out.prog = r.u32();
    out.vers = r.u32();
    out.proc = r.u32();
    out.cred_flavor = r.u32();
    out.cred = r.opaque(400);
    out.verf_flavor = r.u32();
    out.verf = r.opaque(400);
    out.args = r.rest();
    return r.ok();
}

bool parse_auth_sys(std::string_view cred, auth_sys_cred& out)
{
    xdr::reader r(cred);
    out.stamp = r.u32();
    out.machine.assign(r.opaque(255));
    out.uid = r.u32();
    out.gid = r.u32();
    const uint32_t n = r.count(16);
    out.gids.clear();
    for (uint32_t i = 0; i < n && r.ok(); ++i)
        out.gids.push_back(r.u32());
    return r.done();
}

namespace
{

xdr::writer reply_head(uint32_t xid, bool accepted_reply)
{
    xdr::writer w;
    w.u32(xid);
    w.u32(1);   // REPLY
    w.u32(accepted_reply ? 0 : 1);
    return w;
}

}   // namespace

std::string accepted(uint32_t xid, uint32_t stat, std::string_view results, uint32_t low, uint32_t high,
                     uint32_t verf_flavor, std::string_view verf)
{
    xdr::writer w = reply_head(xid, true);
    w.u32(verf_flavor);
    w.opaque(verf);
    w.u32(stat);
    if (stat == accept_success)
        w.raw(results);
    else if (stat == prog_mismatch)
    {
        w.u32(low);
        w.u32(high);
    }
    return w.take();
}

bool parse_gss_cred(std::string_view cred, gss_cred& out)
{
    xdr::reader r(cred);
    const uint32_t version = r.u32();
    out.proc = r.u32();
    out.seq = r.u32();
    out.service = r.u32();
    out.handle = r.opaque(64);
    return r.done() && version == 1 && out.proc <= gss_destroy && out.service >= gss_svc_none &&
           out.service <= gss_svc_privacy;
}

std::string_view gss_signed_header(std::string_view record, const call& c)
{
    const size_t end = static_cast<size_t>(c.cred.data() - record.data()) + c.cred.size();
    return end <= record.size() ? record.substr(0, end) : std::string_view();
}

std::string gss_init_res(std::string_view handle, uint32_t major, uint32_t minor, uint32_t window, std::string_view token)
{
    xdr::writer w;
    w.opaque(handle);
    w.u32(major);
    w.u32(minor);
    w.u32(window);
    w.opaque(token);
    return w.take();
}

std::string rpc_mismatch(uint32_t xid)
{
    xdr::writer w = reply_head(xid, false);
    w.u32(0);   // RPC_MISMATCH
    w.u32(2);
    w.u32(2);
    return w.take();
}

std::string auth_error(uint32_t xid, uint32_t auth_stat)
{
    xdr::writer w = reply_head(xid, false);
    w.u32(1);   // AUTH_ERROR
    w.u32(auth_stat);
    return w.take();
}

std::string tls_probe_reply(uint32_t xid)
{
    return accepted(xid, accept_success, {}, 0, 0, auth_none, "STARTTLS");
}

}   // namespace socketley::oncrpc
