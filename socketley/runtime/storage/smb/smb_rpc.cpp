#include "smb_rpc.h"

#include <algorithm>
#include <cstring>

#include "../../../shared/util/unicode.h"

namespace socketley::storage::smb::rpc
{

namespace
{

constexpr uint8_t pt_request = 0, pt_response = 2, pt_fault = 3, pt_bind = 11, pt_bind_ack = 12,
                  pt_alter_context = 14, pt_alter_context_resp = 15;
constexpr uint8_t pfc_first = 1, pfc_last = 2, pfc_object = 0x80;
constexpr uint16_t op_share_enum_all = 15, op_share_get_info = 16, op_srv_get_info = 21;
constexpr uint32_t nca_op_rng_error = 0x1C010002, nca_unk_if = 0x1C010003, nca_proto_error = 0x1C01000B;
constexpr uint32_t nerr_net_name_not_found = 0x00000906, werr_unknown_level = 0x0000007C;

// srvsvc 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0 and NDR20 8a885d04-1ceb-11c9-9fe8-08002b104860 v2, as laid out.
constexpr std::string_view srvsvc_uuid = std::string_view("\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88", 16);
constexpr std::string_view ndr20_uuid  = std::string_view("\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60", 16);

uint16_t le16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8);
}

uint32_t le32(std::string_view s, size_t at)
{
    return static_cast<uint32_t>(le16(s, at)) | static_cast<uint32_t>(le16(s, at + 2)) << 16;
}

void put16(std::string& o, uint16_t v)
{
    o += static_cast<char>(v & 0xff);
    o += static_cast<char>(v >> 8);
}

void put32(std::string& o, uint32_t v)
{
    put16(o, static_cast<uint16_t>(v));
    put16(o, static_cast<uint16_t>(v >> 16));
}

// NDR20's stub, every primitive aligned to its size from the stub's start.
struct ndr
{
    std::string out;
    uint32_t    next_ref{0x00020000};

    void align(size_t n)
    {
        while (out.size() % n)
            out += '\0';
    }
    void u32(uint32_t v)
    {
        align(4);
        put32(out, v);
    }
    uint32_t ref()
    {
        const uint32_t r = next_ref;
        next_ref += 4;
        u32(r);
        return r;
    }
    // A conformant varying string of UTF-16 with its NUL, as a [string] wchar_t* is.
    void str(std::string_view utf8)
    {
        std::string w;
        if (!unicode::to_utf16le(utf8, w))
            w.clear();
        w += std::string(2, '\0');
        const uint32_t n = static_cast<uint32_t>(w.size() / 2);
        u32(n);
        u32(0);
        u32(n);
        out += w;
        align(4);
    }
};

// A conformant varying string at `at` of `s`, read past; false when it is not one.
bool read_str(std::string_view s, size_t& at, std::string& out)
{
    at = (at + 3) & ~size_t{3};
    if (s.size() < at + 12)
        return false;
    const uint32_t max = le32(s, at), off = le32(s, at + 4), n = le32(s, at + 8);
    at += 12;
    if (off != 0 || n > max || n > (s.size() - at) / 2)
        return false;
    std::string w(s.substr(at, 2u * n));
    at += 2u * n;
    while (w.size() >= 2 && w[w.size() - 1] == '\0' && w[w.size() - 2] == '\0')
        w.resize(w.size() - 2);
    return unicode::from_utf16le(w, out);
}

std::string pdu(uint8_t type, uint32_t call_id, std::string_view body, uint8_t flags = pfc_first | pfc_last)
{
    std::string p;
    p += '\x05';
    p += '\x00';
    p += static_cast<char>(type);
    p += static_cast<char>(flags);
    p += std::string("\x10\x00\x00\x00", 4);
    put16(p, static_cast<uint16_t>(16 + body.size()));
    put16(p, 0);
    put32(p, call_id);
    p += body;
    return p;
}

// The stub in as many fragments as the client receives at most, each saying how much is left.
std::string response(uint32_t call_id, uint16_t context, const std::string& stub, uint16_t max_frag)
{
    const size_t per = (max_frag - 24u) & ~size_t{7};
    std::string out;
    size_t at = 0;
    do
    {
        const size_t n = std::min(per, stub.size() - at);
        std::string b;
        put32(b, static_cast<uint32_t>(stub.size() - at));
        put16(b, context);
        b += '\0';
        b += '\0';
        b.append(stub, at, n);
        const uint8_t flags = static_cast<uint8_t>((at == 0 ? pfc_first : 0) | (at + n == stub.size() ? pfc_last : 0));
        out += pdu(pt_response, call_id, b, flags);
        at += n;
    } while (at < stub.size());
    return out;
}

std::string fault(uint32_t call_id, uint16_t context, uint32_t status)
{
    std::string b;
    put32(b, 0);
    put16(b, context);
    b += '\0';
    b += '\0';
    put32(b, status);
    put32(b, 0);
    return pdu(pt_fault, call_id, b);
}

}   // namespace

std::string pipe::answer(std::string_view f)
{
    if (f.size() < 16 || f[0] != 5 || f[1] != 0 || !(static_cast<uint8_t>(f[4]) & 0x10) || le16(f, 8) != f.size() ||
        le16(f, 10) != 0)
        return {};
    const uint8_t type = static_cast<uint8_t>(f[2]);
    const uint8_t flags = static_cast<uint8_t>(f[3]);
    const uint32_t call_id = le32(f, 12);
    // ALTER_CONTEXT offers contexts as BIND does, on the association it made, and is answered with no address.
    if (type == pt_bind || (type == pt_alter_context && bound))
    {
        if (f.size() < 28)
            return {};
        const uint8_t n = static_cast<uint8_t>(f[24]);
        size_t at = 28;
        std::string results;
        bool accepted = false;
        for (uint8_t i = 0; i < n; ++i)
        {
            if (f.size() < at + 24)
                return {};
            const uint16_t id = le16(f, at);
            const uint8_t syntaxes = static_cast<uint8_t>(f[at + 2]);
            const std::string_view abstract = f.substr(at + 4, 16);
            const uint16_t major = le16(f, at + 20);
            at += 24;
            bool ndr = false;
            for (uint8_t k = 0; k < syntaxes; ++k)
            {
                if (f.size() < at + 20)
                    return {};
                ndr = ndr || (f.substr(at, 16) == ndr20_uuid && le32(f, at + 16) == 2);
                at += 20;
            }
            const bool ok = !accepted && ndr && abstract == srvsvc_uuid && major == 3;
            if (ok)
            {
                accepted = true;
                context = id;
            }
            // Accepted with NDR20, or refused as a provider refuses a transfer syntax it does not speak.
            put16(results, ok ? 0 : 2);
            put16(results, ok ? 0 : 2);
            if (ok)
            {
                results.append(ndr20_uuid);
                put32(results, 2);
            }
            else
                results.append(20, '\0');
        }
        const bool alter = type == pt_alter_context;
        bound = alter || accepted;
        if (!alter)
            max_frag = std::clamp<uint16_t>(le16(f, 18), 1024, 4280);
        std::string b;
        put16(b, 4280);
        put16(b, 4280);
        put32(b, 0x00012345);
        const std::string addr = alter ? std::string() : std::string("\\PIPE\\srvsvc");
        put16(b, static_cast<uint16_t>(alter ? 0 : addr.size() + 1));
        b += addr;
        if (!alter)
            b += '\0';
        while ((16 + b.size()) % 4)
            b += '\0';
        b += static_cast<char>(n);
        b.append(3, '\0');
        b += results;
        return pdu(alter ? pt_alter_context_resp : pt_bind_ack, call_id, b);
    }
    if (type != pt_request || !bound || f.size() < ((flags & pfc_object) ? 40u : 24u))
        return {};
    const uint16_t ctx = le16(f, 20);
    const uint16_t opnum = le16(f, 22);
    // A request on a context no BIND accepted, or in fragments, which none of these calls needs.
    if (ctx != context || (flags & (pfc_first | pfc_last)) != (pfc_first | pfc_last))
        return fault(call_id, ctx, ctx != context ? nca_unk_if : nca_proto_error);
    std::string_view stub = f.substr((flags & pfc_object) ? 40 : 24);
    ndr o;
    const auto share_1 = [&o](const share_info& s, bool deferred)
    {
        if (!deferred)
        {
            o.ref();
            o.u32(s.type);
            o.ref();
            return;
        }
        o.str(s.name);
        o.str(s.remark);
    };
    switch (opnum)
    {
        case op_share_enum_all:
        {
            // Level 1 is what Explorer and smbclient ask for, and the level answered whatever was asked.
            o.u32(1);
            o.u32(1);
            o.ref();
            o.u32(static_cast<uint32_t>(shares.size()));
            o.ref();
            o.u32(static_cast<uint32_t>(shares.size()));
            for (const share_info& s : shares)
                share_1(s, false);
            for (const share_info& s : shares)
                share_1(s, true);
            o.u32(static_cast<uint32_t>(shares.size()));
            o.ref();
            o.u32(0);
            o.u32(0);
            return response(call_id, ctx, o.out, max_frag);
        }
        case op_share_get_info:
        {
            size_t at = 0;
            std::string server, name;
            // ServerName, a unique pointer, then NetName and Level.
            if (stub.size() < 4)
                return fault(call_id, ctx, nca_op_rng_error);
            const uint32_t has_server = le32(stub, 0);
            at = 4;
            if ((has_server && !read_str(stub, at, server)) || !read_str(stub, at, name))
                return fault(call_id, ctx, nca_op_rng_error);
            at = (at + 3) & ~size_t{3};
            const uint32_t level = stub.size() >= at + 4 ? le32(stub, at) : 0;
            const share_info* found = nullptr;
            std::string fa, fb;
            for (const share_info& s : shares)
                if (unicode::fold(s.name, fa) && unicode::fold(name, fb) && fa == fb)
                    found = &s;
            o.u32(level);
            if (!found || level != 1)
            {
                o.u32(0);
                o.u32(found ? werr_unknown_level : nerr_net_name_not_found);
                return response(call_id, ctx, o.out, max_frag);
            }
            o.ref();
            share_1(*found, false);
            share_1(*found, true);
            o.u32(0);
            return response(call_id, ctx, o.out, max_frag);
        }
        case op_srv_get_info:
        {
            // ServerName, a unique pointer, then the Level, of which 101 is answered.
            size_t at = 4;
            std::string server;
            if (stub.size() < 4 || (le32(stub, 0) && !read_str(stub, at, server)))
                return fault(call_id, ctx, nca_op_rng_error);
            at = (at + 3) & ~size_t{3};
            const uint32_t level = stub.size() >= at + 4 ? le32(stub, at) : 0;
            if (level != 101)
            {
                o.u32(level);
                o.u32(0);
                o.u32(werr_unknown_level);
                return response(call_id, ctx, o.out, max_frag);
            }
            o.u32(101);
            o.ref();
            o.u32(500);
            o.ref();
            o.u32(10);
            o.u32(0);
            // SV_TYPE_WORKSTATION | SV_TYPE_SERVER | SV_TYPE_SERVER_UNIX | SV_TYPE_NT | SV_TYPE_SERVER_NT.
            o.u32(0x00009803);
            o.ref();
            o.str(server_name);
            o.str("socketley");
            o.u32(0);
            return response(call_id, ctx, o.out, max_frag);
        }
        default:
            return fault(call_id, ctx, nca_op_rng_error);
    }
}

}   // namespace socketley::storage::smb::rpc
