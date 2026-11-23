#include "smb_rpc.h"

#include <algorithm>
#include <cctype>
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
// lsarpc 12345778-1234-abcd-ef00-0123456789ab v0.0, wkssvc 6bffd098-a112-3610-9833-46c3f87e345a v1.0.
constexpr std::string_view lsarpc_uuid = std::string_view("\x78\x57\x34\x12\x34\x12\xcd\xab\xef\x00\x01\x23\x45\x67\x89\xab", 16);
constexpr std::string_view wkssvc_uuid = std::string_view("\x98\xd0\xff\x6b\x12\xa1\x10\x36\x98\x33\x46\xc3\xf8\x7e\x34\x5a", 16);
constexpr uint16_t op_lsa_close = 0, op_lsa_open_policy = 6, op_lsa_lookup_sids = 15, op_lsa_open_policy2 = 44,
                   op_lsa_lookup_sids2 = 57, op_lsa_lookup_names3 = 68, op_lsa_lookup_sids3 = 76,
                   op_lsa_lookup_names4 = 77;
constexpr uint16_t op_wksta_get_info = 0;
constexpr uint32_t status_ok = 0, status_some_not_mapped = 0x00000107, status_none_mapped = 0xC0000073,
                   status_invalid_parameter = 0xC000000D;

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
    void u16(uint16_t v)
    {
        align(2);
        put16(out, v);
    }
    void raw(std::string_view b) { out += b; }
    // An RPC_UNICODE_STRING's head (Length, MaximumLength, Buffer); its characters go deferred, by ustr_body.
    void ustr_head(std::string_view utf16)
    {
        // The structure holds a pointer, so it begins at four (after a 16-bit Use, as in LSAPR_TRANSLATED_NAME).
        align(4);
        u16(static_cast<uint16_t>(utf16.size()));
        u16(static_cast<uint16_t>(utf16.size()));
        if (utf16.empty())
            u32(0);
        else
            ref();
    }
    void ustr_body(std::string_view utf16)
    {
        if (utf16.empty())
            return;
        const uint32_t n = static_cast<uint32_t>(utf16.size() / 2);
        u32(n);
        u32(0);
        u32(n);
        out += utf16;
        align(4);
    }
    // An RPC_SID: its conformance (the sub-authority count), then the SID's bytes.
    void sid(std::string_view text)
    {
        std::vector<uint32_t> subs;
        uint64_t authority = 0;
        // "S-1-<authority>-<sub>..."
        size_t at = 4, part = 0;
        while (at <= text.size())
        {
            const size_t dash = std::min(text.find('-', at), text.size());
            uint64_t v = 0;
            for (size_t i = at; i < dash; ++i)
                v = v * 10 + static_cast<uint64_t>(text[i] - '0');
            if (part++ == 0)
                authority = v;
            else
                subs.push_back(static_cast<uint32_t>(v));
            at = dash + 1;
        }
        u32(static_cast<uint32_t>(subs.size()));
        out += '\x01';
        out += static_cast<char>(subs.size());
        for (int i = 5; i >= 0; --i)
            out += static_cast<char>((authority >> (8 * i)) & 0xff);
        for (const uint32_t v : subs)
            put32(out, v);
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

// An RPC_SID at `at` (its conformance first), read past as its text; false when it is not one.
bool read_sid(std::string_view s, size_t& at, std::string& text)
{
    at = (at + 3) & ~size_t{3};
    if (s.size() < at + 12)
        return false;
    const uint32_t n = le32(s, at);
    if (n > 15 || static_cast<uint8_t>(s[at + 4]) != 1 || static_cast<uint8_t>(s[at + 5]) != n ||
        s.size() < at + 12 + 4ull * n)
        return false;
    uint64_t authority = 0;
    for (size_t i = 0; i < 6; ++i)
        authority = authority << 8 | static_cast<uint8_t>(s[at + 6 + i]);
    text = "S-1-" + std::to_string(authority);
    for (uint32_t i = 0; i < n; ++i)
        text += "-" + std::to_string(le32(s, at + 12 + 4 * i));
    at += 12 + 4ull * n;
    return true;
}

std::string utf16_of(std::string_view utf8)
{
    std::string w;
    if (!unicode::to_utf16le(utf8, w))
        w.clear();
    return w;
}

// The domain part of a SID's text: everything but its last sub-authority.
std::string domain_sid_of(std::string_view sid)
{
    const size_t dash = sid.rfind('-');
    return dash == std::string_view::npos ? std::string(sid) : std::string(sid.substr(0, dash));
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

bool iface_of(std::string_view name, iface& out)
{
    std::string n(name);
    for (char& c : n)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + 32);
    if (n == "srvsvc")
        out = iface::srvsvc;
    else if (n == "lsarpc")
        out = iface::lsarpc;
    else if (n == "wkssvc")
        out = iface::wkssvc;
    else
        return false;
    return true;
}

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
            const bool ours = which == iface::srvsvc   ? abstract == srvsvc_uuid && major == 3
                              : which == iface::lsarpc ? abstract == lsarpc_uuid && major == 0
                                                       : abstract == wkssvc_uuid && major == 1;
            const bool ok = !accepted && ndr && ours;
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
        const std::string addr = alter ? std::string()
                                 : which == iface::srvsvc ? std::string("\\PIPE\\srvsvc")
                                 : which == iface::lsarpc ? std::string("\\PIPE\\lsass")
                                                          : std::string("\\PIPE\\wkssvc");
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
    if (which == iface::lsarpc)
        return lsa(call_id, ctx, opnum, stub);
    if (which == iface::wkssvc)
        return wkssvc(call_id, ctx, opnum, stub);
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

namespace
{

struct lsa_domain
{
    std::string name, sid;
};

// ReferencedDomains: a pointer to its list, the list, the trust entries and what they point to.
void put_domains(ndr& o, const std::vector<lsa_domain>& domains)
{
    o.ref();
    o.u32(static_cast<uint32_t>(domains.size()));
    if (domains.empty())
        o.u32(0);
    else
        o.ref();
    o.u32(32);
    if (domains.empty())
        return;
    o.u32(static_cast<uint32_t>(domains.size()));
    for (const lsa_domain& d : domains)
    {
        o.ustr_head(utf16_of(d.name));
        o.ref();
    }
    for (const lsa_domain& d : domains)
    {
        o.ustr_body(utf16_of(d.name));
        o.sid(d.sid);
    }
}

uint32_t domain_index(std::vector<lsa_domain>& domains, std::string_view name, std::string_view sid)
{
    uint32_t di = 0;
    while (di < domains.size() && domains[di].sid != sid)
        ++di;
    if (di == domains.size())
        domains.push_back({std::string(name), std::string(sid)});
    return di;
}

// The well-known names a security dialog shows beside the drive's own.
const sid_name* well_known(std::string_view sid, sid_name& fixed)
{
    if (sid == "S-1-5-32-544")
        return &(fixed = {"BUILTIN", "Administrators", 4});
    if (sid == "S-1-5-11")
        return &(fixed = {"NT AUTHORITY", "Authenticated Users", 5});
    if (sid == "S-1-1-0")
        return &(fixed = {"", "Everyone", 5});
    return nullptr;
}

bool same_name(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

}   // namespace

std::string pipe::lsa(uint32_t call_id, uint16_t ctx, uint16_t opnum, std::string_view stub)
{
    ndr o;
    switch (opnum)
    {
        // A policy handle that names nothing more than the association: every lookup is answered alike. Samba's
        // rpcclient and older clients open it with LsarOpenPolicy, whose answer is OpenPolicy2's.
        case op_lsa_open_policy:
        case op_lsa_open_policy2:
        {
            o.u32(0);
            o.raw(std::string("\x5c\x6b\x1e\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c", 16));
            o.u32(status_ok);
            return response(call_id, ctx, o.out, max_frag);
        }
        case op_lsa_close:
        {
            o.raw(std::string(20, '\0'));
            o.u32(status_ok);
            return response(call_id, ctx, o.out, max_frag);
        }
        case op_lsa_lookup_sids:
        case op_lsa_lookup_sids2:
        case op_lsa_lookup_sids3:
        {
            // PolicyHandle (20; LookupSids3 has none), SidEnumBuffer { Entries, SidInfo* -> [ Sid* ... ] then each SID }.
            const size_t head = opnum == op_lsa_lookup_sids3 ? 0 : 20;
            if (stub.size() < head + 8)
                return fault(call_id, ctx, nca_op_rng_error);
            size_t at = head;
            const uint32_t entries = le32(stub, at);
            at += 8;
            if (entries > 1000)
                return fault(call_id, ctx, nca_op_rng_error);
            std::vector<std::string> sids;
            if (entries)
            {
                if (stub.size() < at + 4 + 4ull * entries)
                    return fault(call_id, ctx, nca_op_rng_error);
                const uint32_t max = le32(stub, at);
                at += 4;
                if (max != entries)
                    return fault(call_id, ctx, nca_op_rng_error);
                std::vector<bool> present;
                for (uint32_t i = 0; i < entries; ++i, at += 4)
                    present.push_back(le32(stub, at) != 0);
                for (uint32_t i = 0; i < entries; ++i)
                {
                    std::string t;
                    if (present[i] && !read_sid(stub, at, t))
                        return fault(call_id, ctx, nca_op_rng_error);
                    sids.push_back(std::move(t));
                }
            }
            // Each SID named where it is known: the domain of the descriptor's SIDs, BUILTIN, NT AUTHORITY.
            std::vector<lsa_domain> domains;
            struct one
            {
                uint16_t use{8};
                std::string name;
                uint32_t domain{0xFFFFFFFF};
            };
            std::vector<one> out_names;
            uint32_t mapped = 0;
            for (const std::string& sid : sids)
            {
                one n;
                const sid_name* found = nullptr;
                if (names_ok())
                    if (const auto it = names->find(sid); it != names->end())
                        found = &it->second;
                sid_name fixed;
                if (!found)
                    found = well_known(sid, fixed);
                if (found)
                {
                    const std::string dsid = sid == "S-1-1-0" ? std::string("S-1-1") : domain_sid_of(sid);
                    n.use = found->use;
                    n.name = found->name;
                    n.domain = domain_index(domains, found->domain, dsid);
                    ++mapped;
                }
                out_names.push_back(std::move(n));
            }
            put_domains(o, domains);
            // TranslatedNames { Entries, Names* } and each name, with Flags in the _EX form of LookupSids2 and 3.
            const bool ex = opnum != op_lsa_lookup_sids;
            o.u32(static_cast<uint32_t>(out_names.size()));
            if (out_names.empty())
                o.u32(0);
            else
            {
                o.ref();
                o.u32(static_cast<uint32_t>(out_names.size()));
                for (const one& n : out_names)
                {
                    o.u16(n.use);
                    o.ustr_head(utf16_of(n.name));
                    o.u32(n.domain);
                    if (ex)
                        o.u32(0);
                }
                for (const one& n : out_names)
                    o.ustr_body(utf16_of(n.name));
            }
            o.u32(mapped);
            o.u32(mapped == out_names.size() ? status_ok : mapped ? status_some_not_mapped : status_none_mapped);
            return response(call_id, ctx, o.out, max_frag);
        }
        case op_lsa_lookup_names3:
        case op_lsa_lookup_names4:
        {
            // PolicyHandle (20; LookupNames4 has none), Count, Names [ RPC_UNICODE_STRING ... ] and their characters.
            size_t at = opnum == op_lsa_lookup_names4 ? 0 : 20;
            if (stub.size() < at + 8)
                return fault(call_id, ctx, nca_op_rng_error);
            const uint32_t count = le32(stub, at);
            at += 4;
            if (count > 1000 || (count && le32(stub, at) != count))
                return fault(call_id, ctx, nca_op_rng_error);
            if (count)
                at += 4;
            if (stub.size() < at + 8ull * count)
                return fault(call_id, ctx, nca_op_rng_error);
            std::vector<uint16_t> lens;
            std::vector<bool> present;
            for (uint32_t i = 0; i < count; ++i, at += 8)
            {
                lens.push_back(le16(stub, at));
                present.push_back(le32(stub, at + 4) != 0);
            }
            std::vector<std::string> asked;
            for (uint32_t i = 0; i < count; ++i)
            {
                std::string name;
                if (present[i])
                {
                    // max, offset, actual, then the UTF-16 characters, to the next four bytes.
                    if (stub.size() < at + 12)
                        return fault(call_id, ctx, nca_op_rng_error);
                    const uint32_t actual = le32(stub, at + 8);
                    at += 12;
                    if (actual > 1024 || stub.size() < at + 2ull * actual || 2ull * actual < lens[i])
                        return fault(call_id, ctx, nca_op_rng_error);
                    if (!unicode::from_utf16le(stub.substr(at, lens[i]), name))
                        name.clear();
                    at += 2ull * actual;
                    at = (at + 3) & ~size_t{3};
                }
                asked.push_back(std::move(name));
            }
            // Each name as "DOMAIN\name", "name@domain" or "name", among the drive's users and the well-known ones.
            std::vector<lsa_domain> domains;
            struct found_sid
            {
                uint16_t use{8};
                std::string sid;
                uint32_t domain{0xFFFFFFFF};
            };
            std::vector<found_sid> out_sids;
            uint32_t mapped = 0;
            for (const std::string& full : asked)
            {
                std::string_view want = full, dom;
                if (const size_t bs = want.find('\\'); bs != std::string_view::npos)
                {
                    dom = want.substr(0, bs);
                    want = want.substr(bs + 1);
                }
                else if (const size_t at_sign = want.find('@'); at_sign != std::string_view::npos)
                {
                    dom = want.substr(at_sign + 1);
                    want = want.substr(0, at_sign);
                }
                found_sid f;
                const auto take = [&](const std::string& sid, const sid_name& n)
                {
                    f.use = n.use;
                    f.sid = sid;
                    f.domain = domain_index(domains, n.domain, sid == "S-1-1-0" ? std::string("S-1-1") : domain_sid_of(sid));
                };
                if (!want.empty() && names_ok())
                    for (const auto& [sid, n] : *names)
                        if (same_name(n.name, want) && (dom.empty() || same_name(n.domain, dom)))
                        {
                            take(sid, n);
                            break;
                        }
                if (f.sid.empty() && !want.empty())
                    for (const char* sid : {"S-1-5-32-544", "S-1-5-11", "S-1-1-0"})
                    {
                        sid_name fixed;
                        const sid_name* n = well_known(sid, fixed);
                        if (n && same_name(n->name, want) && (dom.empty() || same_name(n->domain, dom)))
                        {
                            take(sid, *n);
                            break;
                        }
                    }
                if (!f.sid.empty())
                    ++mapped;
                out_sids.push_back(std::move(f));
            }
            put_domains(o, domains);
            // TranslatedSids (LSAPR_TRANSLATED_SIDS_EX2): Entries, Sids* -> { Use, Sid*, DomainIndex, Flags } ...
            o.u32(static_cast<uint32_t>(out_sids.size()));
            if (out_sids.empty())
                o.u32(0);
            else
            {
                o.ref();
                o.u32(static_cast<uint32_t>(out_sids.size()));
                for (const found_sid& s : out_sids)
                {
                    o.u16(s.use);
                    if (s.sid.empty())
                        o.u32(0);
                    else
                        o.ref();
                    o.u32(s.domain);
                    o.u32(0);
                }
                for (const found_sid& s : out_sids)
                    if (!s.sid.empty())
                        o.sid(s.sid);
            }
            o.u32(mapped);
            o.u32(mapped == out_sids.size() ? status_ok : mapped ? status_some_not_mapped : status_none_mapped);
            return response(call_id, ctx, o.out, max_frag);
        }
        default:
            return fault(call_id, ctx, nca_op_rng_error);
    }
}

std::string pipe::wkssvc(uint32_t call_id, uint16_t ctx, uint16_t opnum, std::string_view stub)
{
    if (opnum != op_wksta_get_info)
        return fault(call_id, ctx, nca_op_rng_error);
    // ServerName (a unique string), then the Level, of which 100 is answered.
    size_t at = 4;
    std::string server;
    if (stub.size() < 4 || (le32(stub, 0) && !read_str(stub, at, server)))
        return fault(call_id, ctx, nca_op_rng_error);
    at = (at + 3) & ~size_t{3};
    const uint32_t level = stub.size() >= at + 4 ? le32(stub, at) : 0;
    ndr o;
    if (level != 100)
    {
        o.u32(level);
        o.u32(0);
        o.u32(werr_unknown_level);
        return response(call_id, ctx, o.out, max_frag);
    }
    o.u32(100);
    o.ref();
    o.u32(500);
    o.ref();
    o.ref();
    o.u32(10);
    o.u32(0);
    o.str(server_name);
    o.str(domain.empty() ? std::string("WORKGROUP") : domain);
    o.u32(0);
    return response(call_id, ctx, o.out, max_frag);
}

}   // namespace socketley::storage::smb::rpc
