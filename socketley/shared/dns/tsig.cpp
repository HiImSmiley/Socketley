#include "tsig.h"

#include "wire.h"
#include "../crypto/mac.h"

#include <cstdlib>

namespace socketley::dns::tsig
{

namespace
{

constexpr std::string_view sha256_name{"\x0bhmac-sha256\x00", 13};
constexpr std::string_view sha512_name{"\x0bhmac-sha512\x00", 13};

std::string_view name_of(algorithm a)
{
    return a == algorithm::hmac_sha512 ? sha512_name : sha256_name;
}

std::string mac_of(const key& k, std::string_view data)
{
    return k.alg == algorithm::hmac_sha512 ? crypto::hmac_sha512(k.secret, data) : crypto::hmac_sha256(k.secret, data);
}

void put16(std::string& o, uint16_t v)
{
    o.push_back(static_cast<char>(v >> 8));
    o.push_back(static_cast<char>(v & 0xFF));
}

void put48(std::string& o, uint64_t v)
{
    for (int s = 40; s >= 0; s -= 8)
        o.push_back(static_cast<char>((v >> s) & 0xFF));
}

// Past the name at `off` (compressed or not); 0 when it runs out.
size_t skip_name(const uint8_t* m, size_t len, size_t off)
{
    while (off < len)
    {
        const uint8_t l = m[off];
        if (l == 0)
            return off + 1;
        if ((l & 0xC0) == 0xC0)
            return off + 2 <= len ? off + 2 : 0;
        if (l & 0xC0)
            return 0;
        off += 1 + l;
    }
    return 0;
}

// The TSIG record ending a message, if it has one.
struct found
{
    bool present{false};
    size_t start{0};   // where the record begins
    std::string owner; // lower case wire
    std::string alg;   // lower case wire
    uint64_t time{0};
    uint16_t fudge{0};
    std::string mac;
    uint16_t original_id{0};
    uint16_t error{0};
    std::string other;
};

bool find(const uint8_t* m, size_t len, found& f, std::string& why)
{
    f = found{};
    if (len < header_len)
        return why = "a message shorter than its header", false;
    const uint16_t qd = rd16(m + 4), an = rd16(m + 6), ns = rd16(m + 8), ar = rd16(m + 10);
    if (ar == 0)
        return true;
    size_t at = header_len;
    for (uint16_t i = 0; i < qd; ++i)
    {
        at = skip_name(m, len, at);
        if (at == 0 || at + 4 > len)
            return why = "a question cut short", false;
        at += 4;
    }
    const uint32_t before = static_cast<uint32_t>(an) + ns + ar - 1;
    for (uint32_t i = 0; i < before; ++i)
    {
        at = skip_name(m, len, at);
        if (at == 0 || at + 10 > len)
            return why = "a record cut short", false;
        const uint16_t rdlen = rd16(m + at + 8);
        if (at + 10 + rdlen > len)
            return why = "a record cut short", false;
        at += 10 + rdlen;
    }
    const size_t start = at;
    uint8_t owner[max_name];
    size_t next = 0;
    const size_t on = read_name(m, len, at, owner, next);
    if (on == 0 || next + 10 > len)
        return why = "the last record cut short", false;
    if (rd16(m + next) != type)
        return true;   // a message that ends in another record is unsigned
    const uint16_t rdlen = rd16(m + next + 8);
    size_t rd = next + 10;
    const size_t end = rd + rdlen;
    if (end != len)
        return why = "the TSIG record is not where the message ends", false;
    f.present = true;
    f.start = start;
    f.owner.assign(reinterpret_cast<const char*>(owner), on);
    // The algorithm's name, never compressed.
    uint8_t alg[max_name];
    size_t after = 0;
    const size_t an_len = read_name(m, end, rd, alg, after);
    if (an_len == 0 || after + 10 > end)
        return why = "a TSIG record cut short", false;
    f.alg.assign(reinterpret_cast<const char*>(alg), an_len);
    rd = after;
    for (int i = 0; i < 6; ++i)
        f.time = (f.time << 8) | m[rd + i];
    f.fudge = rd16(m + rd + 6);
    const uint16_t mac_len = rd16(m + rd + 8);
    rd += 10;
    if (rd + mac_len + 6 > end)
        return why = "a TSIG record cut short", false;
    f.mac.assign(reinterpret_cast<const char*>(m + rd), mac_len);
    rd += mac_len;
    f.original_id = rd16(m + rd);
    f.error = rd16(m + rd + 2);
    const uint16_t other_len = rd16(m + rd + 4);
    rd += 6;
    if (rd + other_len != end)
        return why = "a TSIG record of the wrong length", false;
    f.other.assign(reinterpret_cast<const char*>(m + rd), other_len);
    return true;
}

// The message as it was before the signer added its TSIG: cut before the record, one additional record fewer, the ID
// the signer gave it.
std::string stripped(const uint8_t* m, const found& f)
{
    std::string s(reinterpret_cast<const char*>(m), f.start);
    auto* h = reinterpret_cast<uint8_t*>(s.data());
    wr16(h, f.original_id);
    wr16(h + 10, static_cast<uint16_t>(rd16(h + 10) - 1));
    return s;
}

}   // namespace

bool algorithm_of(std::string_view text, algorithm& out)
{
    while (!text.empty() && text.back() == '.')
        text.remove_suffix(1);
    std::string t;
    for (const char c : text)
        t += static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    if (t == "hmac-sha256")
        out = algorithm::hmac_sha256;
    else if (t == "hmac-sha512")
        out = algorithm::hmac_sha512;
    else
        return false;
    return true;
}

bool sign(std::string& msg, const key& k, int64_t now_s, std::string& mac)
{
    if (msg.size() < header_len || k.name.empty() || k.secret.empty())
        return false;
    const auto* h = reinterpret_cast<const uint8_t*>(msg.data());
    const uint16_t id = rd16(h);
    const uint64_t t = static_cast<uint64_t>(now_s);
    // RFC 8945 4.3.3: the message, then the record's variables.
    std::string data = msg;
    data += k.name;
    put16(data, rclass::ANY);
    data.append(4, '\0');
    data += name_of(k.alg);
    put48(data, t);
    put16(data, fudge);
    put16(data, 0);   // error
    put16(data, 0);   // other len
    mac = mac_of(k, data);
    if (mac.empty())
        return false;
    std::string rdata(name_of(k.alg));
    put48(rdata, t);
    put16(rdata, fudge);
    put16(rdata, static_cast<uint16_t>(mac.size()));
    rdata += mac;
    put16(rdata, id);
    put16(rdata, 0);
    put16(rdata, 0);
    msg += k.name;
    put16(msg, type);
    put16(msg, rclass::ANY);
    msg.append(4, '\0');
    put16(msg, static_cast<uint16_t>(rdata.size()));
    msg += rdata;
    auto* hw = reinterpret_cast<uint8_t*>(msg.data());
    wr16(hw + 10, static_cast<uint16_t>(rd16(hw + 10) + 1));
    return true;
}

bool verifier::take(const uint8_t* msg, size_t len, int64_t now_s, std::string& why)
{
    found f;
    if (!find(msg, len, f, why))
        return false;
    if (!f.present)
    {
        if (m_seen == 0)
            return why = "the first message of the answer is not signed", false;
        if (++m_unsigned_count >= 100)
            return why = "a hundred messages in a row unsigned", false;
        m_unsigned.append(reinterpret_cast<const char*>(msg), len);
        ++m_seen;
        return true;
    }
    if (f.owner != m_key.name)
        return why = "the answer is signed with another key", false;
    if (f.alg != name_of(m_key.alg))
        return why = "the answer is signed with another algorithm", false;
    if (f.error != 0)
        return why = f.error == badkey    ? "the server does not know the key"
                     : f.error == badsig  ? "the server found the request's signature wrong"
                     : f.error == badtime ? "the server's clock and this one's are more than 300 s apart"
                                          : "the server answered TSIG error " + std::to_string(f.error),
               false;
    const int64_t skew = now_s - static_cast<int64_t>(f.time);
    if (std::llabs(skew) > static_cast<int64_t>(f.fudge))
        return why = "the answer was signed " + std::to_string(skew) + " s from this clock, past its fudge", false;
    std::string data;
    put16(data, static_cast<uint16_t>(m_prior.size()));
    data += m_prior;
    if (m_seen == 0)
    {
        data += stripped(msg, f);
        data += f.owner;
        put16(data, rclass::ANY);
        data.append(4, '\0');
        data += f.alg;
        put48(data, f.time);
        put16(data, f.fudge);
        put16(data, f.error);
        put16(data, static_cast<uint16_t>(f.other.size()));
        data += f.other;
    }
    else
    {
        // RFC 8945 5.3.1: the unsigned messages since, this one, and the timers alone.
        data += m_unsigned;
        data += stripped(msg, f);
        put48(data, f.time);
        put16(data, f.fudge);
    }
    const std::string want = mac_of(m_key, data);
    if (want.empty() || f.mac.size() != want.size() || !crypto::secure_equal(f.mac, want))
        return why = "the answer's signature does not verify", false;
    m_prior = f.mac;
    m_unsigned.clear();
    m_unsigned_count = 0;
    ++m_seen;
    return true;
}

request_check verify_request(const uint8_t* msg, size_t len, const std::function<const key*(std::string_view)>& lookup,
                             int64_t now_s)
{
    request_check out;
    found f;
    std::string why;
    if (!find(msg, len, f, why) || !f.present)
        return out;
    out.present = true;
    out.start = f.start;
    out.key_name = f.owner;
    const key* k = lookup(f.owner);
    algorithm alg{};
    if (!k || !algorithm_of(dns::to_text(f.alg), alg))
    {
        out.error = badkey;
        return out;
    }
    out.alg = alg;
    key signer = *k;
    signer.alg = alg;
    std::string data = stripped(msg, f);
    data += f.owner;
    put16(data, rclass::ANY);
    data.append(4, '\0');
    data += f.alg;
    put48(data, f.time);
    put16(data, f.fudge);
    put16(data, f.error);
    put16(data, static_cast<uint16_t>(f.other.size()));
    data += f.other;
    const std::string want = mac_of(signer, data);
    if (want.empty() || f.mac.size() != want.size() || !crypto::secure_equal(f.mac, want))
    {
        out.error = badsig;
        return out;
    }
    out.used = k;
    out.mac = f.mac;
    if (std::llabs(now_s - static_cast<int64_t>(f.time)) > static_cast<int64_t>(f.fudge))
        out.error = badtime;
    return out;
}

bool sign_response(std::string& msg, const key& k, const std::string& request_mac, int64_t now_s, uint16_t error,
                   std::string_view key_name, algorithm alg)
{
    if (msg.size() < header_len)
        return false;
    const auto* h = reinterpret_cast<const uint8_t*>(msg.data());
    const uint16_t id = rd16(h);
    const uint64_t t = static_cast<uint64_t>(now_s);
    const std::string_view owner = key_name.empty() ? std::string_view(k.name) : key_name;
    const std::string_view alg_name = name_of(alg);
    key signer = k;
    signer.alg = alg;
    std::string mac;
    // BADKEY and BADSIG are answered without a MAC (5.3.2); otherwise the request's MAC, the response, the variables.
    if (error != badkey && error != badsig)
    {
        std::string data;
        put16(data, static_cast<uint16_t>(request_mac.size()));
        data += request_mac;
        data += msg;
        data += owner;
        put16(data, rclass::ANY);
        data.append(4, '\0');
        data += alg_name;
        put48(data, t);
        put16(data, fudge);
        put16(data, error);
        put16(data, 0);
        mac = mac_of(signer, data);
        if (mac.empty())
            return false;
    }
    std::string rdata(alg_name);
    put48(rdata, t);
    put16(rdata, fudge);
    put16(rdata, static_cast<uint16_t>(mac.size()));
    rdata += mac;
    put16(rdata, id);
    put16(rdata, error);
    put16(rdata, 0);
    msg += owner;
    put16(msg, type);
    put16(msg, rclass::ANY);
    msg.append(4, '\0');
    put16(msg, static_cast<uint16_t>(rdata.size()));
    msg += rdata;
    auto* hw = reinterpret_cast<uint8_t*>(msg.data());
    wr16(hw + 10, static_cast<uint16_t>(rd16(hw + 10) + 1));
    return true;
}

}   // namespace socketley::dns::tsig
