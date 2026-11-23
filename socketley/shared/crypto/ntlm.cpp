#include "ntlm.h"

#include "mac.h"
#include "md4.h"
#include "rc4.h"
#include "../util/unicode.h"

namespace socketley::ntlm
{

namespace
{

constexpr std::string_view signature = std::string_view("NTLMSSP\0", 8);
// An AUTHENTICATE's header up to its Version, and with the MIC behind it.
constexpr size_t auth_head = 64;
constexpr size_t mic_off   = 72;
constexpr uint16_t av_eol = 0, av_nb_computer = 1, av_nb_domain = 2, av_dns_computer = 3, av_dns_domain = 4,
                   av_flags = 6, av_timestamp = 7;
// MsvAvFlags: the AUTHENTICATE carries a MIC.
constexpr uint32_t av_flag_mic = 0x2;

uint16_t le16(std::string_view s, size_t at)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[at]) | static_cast<uint8_t>(s[at + 1]) << 8);
}

uint32_t le32(std::string_view s, size_t at)
{
    return static_cast<uint32_t>(le16(s, at)) | static_cast<uint32_t>(le16(s, at + 2)) << 16;
}

void put16(std::string& out, uint16_t v)
{
    out += static_cast<char>(v & 0xff);
    out += static_cast<char>(v >> 8);
}

void put32(std::string& out, uint32_t v)
{
    put16(out, static_cast<uint16_t>(v));
    put16(out, static_cast<uint16_t>(v >> 16));
}

void put64(std::string& out, uint64_t v)
{
    put32(out, static_cast<uint32_t>(v));
    put32(out, static_cast<uint32_t>(v >> 32));
}

// A field's bytes: its length and offset at `at` of the header, which must lie inside the message.
bool field(std::string_view msg, size_t at, std::string_view& out)
{
    if (msg.size() < at + 8)
        return false;
    const uint16_t len = le16(msg, at);
    const uint32_t off = le32(msg, at + 4);
    if (off > msg.size() || len > msg.size() - off)
        return false;
    out = msg.substr(off, len);
    return true;
}

bool utf16_field(std::string_view msg, size_t at, bool wide, std::string& out)
{
    std::string_view raw;
    if (!field(msg, at, raw))
        return false;
    // An OEM name is in a code page the message does not name, so only ASCII is taken for what it says.
    if (!wide)
    {
        for (const char c : raw)
            if (static_cast<unsigned char>(c) >= 0x80)
                return false;
        out.assign(raw);
        return true;
    }
    return unicode::from_utf16le(raw, out);
}

void av(std::string& out, uint16_t id, std::string_view utf8)
{
    std::string w;
    unicode::to_utf16le(utf8, w);
    put16(out, id);
    put16(out, static_cast<uint16_t>(w.size()));
    out += w;
}

}   // namespace

std::string nt_hash(std::string_view password)
{
    std::string w;
    if (!unicode::to_utf16le(password, w))
        return {};
    const auto h = crypto::md4(w);
    return std::string(reinterpret_cast<const char*>(h.data()), h.size());
}

std::string ntowf_v2(std::string_view nt, std::string_view user, std::string_view domain)
{
    std::string upper, w, d;
    if (nt.size() != 16 || !unicode::upcase(user, upper) || !unicode::to_utf16le(upper, w) ||
        !unicode::to_utf16le(domain, d))
        return {};
    return crypto::hmac_md5(nt, w + d);
}

bool parse_negotiate(std::string_view msg, uint32_t& flags)
{
    if (msg.size() < 16 || msg.substr(0, 8) != signature || le32(msg, 8) != 1)
        return false;
    flags = le32(msg, 12);
    return true;
}

std::string make_challenge(uint32_t client_flags, std::string_view server_challenge, const target& t,
                           uint64_t filetime)
{
    // What the client offered of what this server does, and always NTLM with extended security and target info.
    uint32_t flags = f_ntlm | f_extended | f_target_info | f_target_domain | f_request_target | f_version;
    flags |= client_flags & (f_unicode | f_sign | f_seal | f_always_sign | f_128 | f_56 | f_key_exch);
    if (!(client_flags & f_unicode))
        flags |= f_oem;
    std::string name;
    if (flags & f_unicode)
        unicode::to_utf16le(t.nb_domain, name);
    else
        name = t.nb_domain;
    std::string info;
    av(info, av_nb_domain, t.nb_domain);
    av(info, av_nb_computer, t.nb_computer);
    av(info, av_dns_domain, t.dns_domain);
    av(info, av_dns_computer, t.dns_computer);
    put16(info, av_timestamp);
    put16(info, 8);
    put64(info, filetime);
    put16(info, av_eol);
    put16(info, 0);

    constexpr uint32_t head = 56;
    std::string out(signature);
    put32(out, 2);
    put16(out, static_cast<uint16_t>(name.size()));
    put16(out, static_cast<uint16_t>(name.size()));
    put32(out, head);
    put32(out, flags);
    out.append(server_challenge.substr(0, 8));
    out.append(8 - std::min<size_t>(8, server_challenge.size()), '\0');
    out.append(8, '\0');
    put16(out, static_cast<uint16_t>(info.size()));
    put16(out, static_cast<uint16_t>(info.size()));
    put32(out, head + static_cast<uint32_t>(name.size()));
    // Version: 10.0, build 20348, NTLM revision 15, as a Windows server of this time writes it.
    out.append("\x0a\x00\x7c\x4f\x00\x00\x00\x0f", 8);
    out += name;
    out += info;
    return out;
}

bool parse_authenticate(std::string_view msg, authenticate& out)
{
    out = authenticate{};
    if (msg.size() < auth_head || msg.substr(0, 8) != signature || le32(msg, 8) != 3)
        return false;
    out.flags = le32(msg, 60);
    const bool wide = out.flags & f_unicode;
    std::string_view lm, nt, key;
    if (!field(msg, 12, lm) || !field(msg, 20, nt) || !utf16_field(msg, 28, wide, out.domain) ||
        !utf16_field(msg, 36, wide, out.user) || !utf16_field(msg, 44, wide, out.workstation) ||
        !field(msg, 52, key))
        return false;
    out.lm_response.assign(lm);
    out.nt_response.assign(nt);
    out.encrypted_session_key.assign(key);
    // The proof's target info, after its 28 bytes of version, time and client challenge.
    if (nt.size() > 16 + 28)
    {
        std::string_view pairs = nt.substr(16 + 28);
        while (pairs.size() >= 4)
        {
            const uint16_t id = le16(pairs, 0), len = le16(pairs, 2);
            if (id == av_eol || len > pairs.size() - 4)
                break;
            const std::string_view v = pairs.substr(4, len);
            if (id == av_flags && len == 4)
                out.has_mic = le32(v, 0) & av_flag_mic;
            else if (id == av_timestamp && len == 8)
                out.filetime = static_cast<uint64_t>(le32(v, 0)) | static_cast<uint64_t>(le32(v, 4)) << 32;
            pairs.remove_prefix(4 + len);
        }
    }
    if (out.has_mic)
    {
        if (msg.size() < mic_off + 16)
            return false;
        out.mic_at = mic_off;
        out.mic.assign(msg.substr(mic_off, 16));
    }
    return true;
}

std::string client_response(std::string_view nt_hash, std::string_view user, std::string_view domain,
                            std::string_view server_challenge, std::string_view client_challenge, uint64_t filetime)
{
    const std::string key = ntowf_v2(nt_hash, user, domain);
    if (key.size() != 16 || server_challenge.size() != 8 || client_challenge.size() != 8)
        return {};
    // MS-NLMP 2.2.2.7: RespType and HiRespType 1, six reserved bytes, the time, the client's challenge, four reserved
    // bytes, then the AV pairs (MsvAvEOL alone) and four more.
    std::string blob("\x01\x01\0\0\0\0\0\0", 8);
    for (int i = 0; i < 8; ++i)
        blob += static_cast<char>((filetime >> (8 * i)) & 0xff);
    blob += client_challenge;
    blob.append(4, '\0');
    blob.append(4, '\0');
    blob.append(4, '\0');
    const std::string proof = crypto::hmac_md5(key, std::string(server_challenge) + blob);
    return proof.size() == 16 ? proof + blob : std::string();
}

bool verify(const authenticate& a, std::string_view ntowf2, std::string_view server_challenge,
            std::string& session_key)
{
    session_key.clear();
    // NTLMv2 alone: a proof of 16 bytes and a blob behind it; NTLMv1's 24 are refused.
    if (ntowf2.size() != 16 || server_challenge.size() != 8 || a.nt_response.size() < 16 + 28)
        return false;
    const std::string_view proof = std::string_view(a.nt_response).substr(0, 16);
    const std::string_view blob  = std::string_view(a.nt_response).substr(16);
    const std::string want = crypto::hmac_md5(ntowf2, std::string(server_challenge) + std::string(blob));
    if (want.size() != 16 || !crypto::secure_equal(want, proof))
        return false;
    const std::string base = crypto::hmac_md5(ntowf2, proof);
    if (base.size() != 16)
        return false;
    if (a.flags & f_key_exch)
    {
        if (a.encrypted_session_key.size() != 16)
            return false;
        session_key = crypto::rc4(base, a.encrypted_session_key);
    }
    else
        session_key = base;
    return true;
}

bool mic_holds(const authenticate& a, std::string_view session_key, std::string_view negotiate_msg,
               std::string_view challenge_msg, std::string_view authenticate_msg)
{
    if (!a.has_mic)
        return true;
    if (a.mic.size() != 16 || authenticate_msg.size() < a.mic_at + 16)
        return false;
    std::string zeroed(authenticate_msg);
    zeroed.replace(a.mic_at, 16, 16, '\0');
    const std::string want =
        crypto::hmac_md5(session_key, std::string(negotiate_msg) + std::string(challenge_msg) + zeroed);
    return want.size() == 16 && crypto::secure_equal(want, a.mic);
}

std::string sign(std::string_view session_key, uint32_t flags, bool to_client, uint32_t seq, std::string_view msg)
{
    if (session_key.size() != 16)
        return {};
    // The magic constants with their NUL, as MS-NLMP 3.4.5.2 and 3.4.5.3 have them.
    const std::string_view way = to_client ? "server-to-client" : "client-to-server";
    std::string sign_magic = "session key to " + std::string(way) + " signing key magic constant";
    std::string seal_magic = "session key to " + std::string(way) + " sealing key magic constant";
    sign_magic += '\0';
    seal_magic += '\0';
    const std::string sign_key = crypto::md5(std::string(session_key) + sign_magic);
    const size_t seal_len = (flags & f_128) ? 16 : (flags & f_56) ? 7 : 5;
    const std::string seal_key = crypto::md5(std::string(session_key.substr(0, seal_len)) + seal_magic);
    std::string seq_msg;
    put32(seq_msg, seq);
    seq_msg += msg;
    std::string checksum = crypto::hmac_md5(sign_key, seq_msg);
    if (sign_key.size() != 16 || seal_key.size() != 16 || checksum.size() != 16)
        return {};
    checksum.resize(8);
    if (flags & f_key_exch)
        checksum = crypto::rc4(seal_key, checksum);
    std::string out;
    put32(out, 1);
    out += checksum;
    put32(out, seq);
    return out;
}

}   // namespace socketley::ntlm
