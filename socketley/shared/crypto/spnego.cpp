#include "spnego.h"

#include "../util/der.h"

namespace socketley::spnego
{

namespace
{

// [APPLICATION 0], constructed, which wraps a GSS-API initial token.
constexpr uint8_t gss_app = 0x60;
constexpr uint8_t enumerated = 0x0A;

bool mech_list(std::string_view seq, std::vector<std::string>& out)
{
    uint8_t tag = 0;
    std::string_view c;
    if (!der::take(seq, tag, c) || tag != der::sequence || !seq.empty())
        return false;
    while (!c.empty())
    {
        std::string_view oid;
        std::string text;
        if (!der::take(c, tag, oid) || tag != der::oid_tag || !der::oid_text(oid, text))
            return false;
        out.push_back(std::move(text));
    }
    return true;
}

}   // namespace

std::string server_init(const std::vector<std::string_view>& mechs)
{
    std::string oids;
    for (const std::string_view m : mechs)
        oids += der::tlv(der::oid_tag, der::oid(m));
    const std::string init = der::tlv(der::sequence, der::tlv(der::context(0), der::tlv(der::sequence, oids)));
    return der::tlv(gss_app, der::tlv(der::oid_tag, der::oid(oid_spnego)) + der::tlv(der::context(0), init));
}

bool parse_client(std::string_view token, client_token& out)
{
    out = client_token{};
    uint8_t tag = 0;
    std::string_view body;
    if (!der::take(token, tag, body))
        return false;
    std::string_view fields;
    if (tag == gss_app)
    {
        // The GSS-API wrapping: the SPNEGO OID, then [0] NegTokenInit.
        std::string_view oid, init;
        std::string text;
        if (!der::take(body, tag, oid) || tag != der::oid_tag || !der::oid_text(oid, text) || text != oid_spnego ||
            !der::take(body, tag, init) || tag != der::context(0) || !der::take(init, tag, fields) ||
            tag != der::sequence)
            return false;
        out.init = true;
    }
    else if (tag == der::context(1))
    {
        if (!der::take(body, tag, fields) || tag != der::sequence)
            return false;
    }
    else
        return false;
    while (!fields.empty())
    {
        std::string_view f;
        if (!der::take(fields, tag, f))
            return false;
        const uint8_t n = static_cast<uint8_t>(tag & 0x1F);
        if ((tag & 0xE0) != 0xA0)
            return false;
        std::string_view inner;
        uint8_t itag = 0;
        if (out.init && n == 0)
        {
            if (!mech_list(f, out.mechs))
                return false;
            out.mech_types.assign(f);
        }
        else if (n == 3)
        {
            if (!der::take(f, itag, inner) || itag != der::octets)
                return false;
            out.mic.assign(inner);
        }
        else if (n == 2)
        {
            if (!der::take(f, itag, inner) || itag != der::octets)
                return false;
            out.mech_token.assign(inner);
        }
        else if (!out.init && n == 0)
        {
            int32_t v = 0;
            if (!der::take(f, itag, inner) || itag != enumerated || !der::read_uint(inner, v) || v > 3)
                return false;
            out.state = v;
        }
        // reqFlags, mechListMIC and a response's supportedMech are not needed by a server that offers NTLMSSP.
    }
    return true;
}

std::string server_resp(neg_state state, std::string_view mech, std::string_view token, std::string_view mic)
{
    std::string f = der::tlv(der::context(0), der::tlv(enumerated, der::uint_contents(static_cast<uint32_t>(state))));
    if (!mech.empty())
        f += der::tlv(der::context(1), der::tlv(der::oid_tag, der::oid(mech)));
    if (!token.empty())
        f += der::tlv(der::context(2), der::tlv(der::octets, token));
    if (!mic.empty())
        f += der::tlv(der::context(3), der::tlv(der::octets, mic));
    return der::tlv(der::context(1), der::tlv(der::sequence, f));
}

}   // namespace socketley::spnego
