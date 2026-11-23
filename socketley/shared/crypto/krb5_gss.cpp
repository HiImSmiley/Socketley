#include "krb5_gss.h"

namespace socketley::krb5::gss
{

namespace
{

constexpr uint8_t flag_sent_by_acceptor = 0x01, flag_sealed = 0x02, flag_acceptor_subkey = 0x04;

void put64(std::string& o, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
        o += static_cast<char>((v >> (8 * i)) & 0xff);
}

uint64_t get64(std::string_view s)
{
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i)
        v = v << 8 | static_cast<uint8_t>(s[i]);
    return v;
}

uint16_t get16(std::string_view s)
{
    return static_cast<uint16_t>(static_cast<uint8_t>(s[0]) << 8 | static_cast<uint8_t>(s[1]));
}

// What a token from the initiator may say in its flags: not that the acceptor sent it, nor a subkey this acceptor
// never asserted.
bool from_initiator(uint8_t flags)
{
    return !(flags & (flag_sent_by_acceptor | flag_acceptor_subkey));
}

}   // namespace

std::string get_mic(const key& k, uint64_t seq, std::string_view msg)
{
    std::string head("\x04\x04", 2);
    head += static_cast<char>(flag_sent_by_acceptor);
    head.append(5, '\xFF');
    put64(head, seq);
    const std::string mac = checksum(k, usage_acceptor_sign, std::string(msg) + head);
    return mac.empty() ? std::string() : head + mac;
}

bool verify_mic(const key& k, std::string_view msg, std::string_view token, uint64_t& seq)
{
    if (token.size() <= 16 || token.substr(0, 2) != std::string_view("\x04\x04", 2) ||
        !from_initiator(static_cast<uint8_t>(token[2])) || token.substr(3, 5) != std::string_view("\xFF\xFF\xFF\xFF\xFF", 5))
        return false;
    const std::string_view head = token.substr(0, 16);
    if (!verify_checksum(k, usage_initiator_sign, std::string(msg) + std::string(head), token.substr(16)))
        return false;
    seq = get64(token.substr(8, 8));
    return true;
}

std::string wrap(const key& k, uint64_t seq, std::string_view msg)
{
    // EC 0 (AES needs no padding), RRC 0 in the header sealed with the message and in the one sent.
    std::string head("\x05\x04", 2);
    head += static_cast<char>(flag_sent_by_acceptor | flag_sealed);
    head += '\xFF';
    head.append(4, '\0');
    put64(head, seq);
    const std::string sealed = encrypt(k, usage_acceptor_seal, std::string(msg) + head);
    return sealed.empty() ? std::string() : head + sealed;
}

bool unwrap(const key& k, std::string_view token, std::string& msg, uint64_t& seq)
{
    if (token.size() < 16 || token.substr(0, 2) != std::string_view("\x05\x04", 2) || static_cast<uint8_t>(token[3]) != 0xFF)
        return false;
    const auto flags = static_cast<uint8_t>(token[2]);
    if (!from_initiator(flags))
        return false;
    const uint16_t ec = get16(token.substr(4, 2));
    const uint16_t rrc = get16(token.substr(6, 2));
    std::string data(token.substr(16));
    // The data was rotated right by RRC bytes; turned back, its first bytes are what came last.
    if (!data.empty() && rrc)
    {
        const size_t r = rrc % data.size();
        data = data.substr(r) + data.substr(0, r);
    }
    seq = get64(token.substr(8, 8));
    if (flags & flag_sealed)
    {
        std::string plain;
        if (!decrypt(k, usage_initiator_seal, data, plain) || plain.size() < static_cast<size_t>(ec) + 16)
            return false;
        // The header sealed inside is the one sent, but for its RRC, which is 0 there.
        std::string head(token.substr(0, 16));
        head[6] = head[7] = '\0';
        if (plain.compare(plain.size() - 16, 16, head) != 0)
            return false;
        msg = plain.substr(0, plain.size() - ec - 16);
        return true;
    }
    // Integrity alone: the message, EC bytes of filler, then the checksum over the message and the header with EC and
    // RRC 0.
    const size_t mac_len = mac_bytes(k.etype);
    if (data.size() < mac_len || ec != mac_len)
        return false;
    const std::string_view body = std::string_view(data).substr(0, data.size() - mac_len);
    std::string head(token.substr(0, 16));
    head[4] = head[5] = head[6] = head[7] = '\0';
    if (!verify_checksum(k, usage_initiator_seal, std::string(body) + head, std::string_view(data).substr(body.size())))
        return false;
    msg.assign(body);
    return true;
}

std::string initiator_mic(const key& k, uint64_t seq, std::string_view msg)
{
    std::string head("\x04\x04\x00", 3);
    head.append(5, '\xFF');
    put64(head, seq);
    const std::string mac = checksum(k, usage_initiator_sign, std::string(msg) + head);
    return mac.empty() ? std::string() : head + mac;
}

std::string initiator_wrap(const key& k, uint64_t seq, std::string_view msg, bool sealed, uint16_t rrc)
{
    std::string head("\x05\x04", 2);
    head += static_cast<char>(sealed ? flag_sealed : 0);
    head += '\xFF';
    head.append(4, '\0');
    put64(head, seq);
    std::string data;
    if (sealed)
        data = encrypt(k, usage_initiator_seal, std::string(msg) + head);
    else
    {
        const std::string mac = checksum(k, usage_initiator_seal, std::string(msg) + head);
        data = std::string(msg) + mac;
        head[4] = static_cast<char>(mac.size() >> 8);
        head[5] = static_cast<char>(mac.size() & 0xff);
    }
    if (data.empty())
        return {};
    if (rrc && !data.empty())
    {
        const size_t r = rrc % data.size();
        data = data.substr(data.size() - r) + data.substr(0, data.size() - r);
        head[6] = static_cast<char>(rrc >> 8);
        head[7] = static_cast<char>(rrc & 0xff);
    }
    return head + data;
}

bool verify_acceptor_mic(const key& k, std::string_view msg, std::string_view token, uint64_t& seq)
{
    if (token.size() <= 16 || token.substr(0, 2) != std::string_view("\x04\x04", 2) ||
        !(static_cast<uint8_t>(token[2]) & flag_sent_by_acceptor))
        return false;
    if (!verify_checksum(k, usage_acceptor_sign, std::string(msg) + std::string(token.substr(0, 16)), token.substr(16)))
        return false;
    seq = get64(token.substr(8, 8));
    return true;
}

bool unwrap_acceptor(const key& k, std::string_view token, std::string& msg, uint64_t& seq)
{
    if (token.size() < 16 || token.substr(0, 2) != std::string_view("\x05\x04", 2) ||
        static_cast<uint8_t>(token[2]) != (flag_sent_by_acceptor | flag_sealed))
        return false;
    std::string plain;
    if (!decrypt(k, usage_acceptor_seal, token.substr(16), plain) || plain.size() < 16 ||
        plain.compare(plain.size() - 16, 16, token.substr(0, 16)) != 0)
        return false;
    seq = get64(token.substr(8, 8));
    msg = plain.substr(0, plain.size() - 16);
    return true;
}

}   // namespace socketley::krb5::gss
