#include "stream_tokens.h"

#include <charconv>

#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/sasl.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/random_id.h"

namespace socketley::stream
{

namespace
{
constexpr int scram_iterations = 4096;

// A principal or a credential in a line: '%', ' ', ',' and newlines percent-escaped.
std::string esc(std::string_view s)
{
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string o;
    for (const char ch : s)
        if (ch == '%' || ch == ' ' || ch == ',' || ch == '\n' || ch == '\r' || ch == '\t')
        {
            o += '%';
            o += hex[static_cast<unsigned char>(ch) >> 4];
            o += hex[static_cast<unsigned char>(ch) & 15];
        }
        else
            o += ch;
    return o;
}

bool unesc(std::string_view s, std::string& out)
{
    out.clear();
    for (size_t i = 0; i < s.size(); ++i)
    {
        if (s[i] != '%')
        {
            out += s[i];
            continue;
        }
        if (i + 2 >= s.size())
            return false;
        int v = 0;
        const auto [p, ec] = std::from_chars(s.data() + i + 1, s.data() + i + 3, v, 16);
        if (ec != std::errc() || p != s.data() + i + 3)
            return false;
        out += static_cast<char>(v);
        i += 2;
    }
    return true;
}

bool num(std::string_view s, int64_t& v)
{
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    return ec == std::errc() && p == s.data() + s.size();
}

std::string credential(socketley::sasl::scram_hash h, std::string_view password)
{
    const std::string salt = socketley::random_b64url(24);
    const bool big = h == socketley::sasl::scram_hash::sha512;
    const std::string salted = socketley::crypto::pbkdf2(big ? EVP_sha512() : EVP_sha256(), password, salt,
                                                         scram_iterations, big ? 64 : 32);
    return socketley::sasl::scram_text(socketley::sasl::scram_from_salted(h, salted, salt, scram_iterations));
}
}   // namespace

std::pair<std::string_view, std::string_view> principal_parts(std::string_view p)
{
    const size_t colon = p.find(':');
    if (colon == std::string_view::npos)
        return {"User", p};
    return {p.substr(0, colon), p.substr(colon + 1)};
}

bool token_store::load(std::string_view text, std::string& why)
{
    std::map<std::string, delegation_token> fresh;
    size_t line_no = 0;
    for (size_t at = 0; at < text.size();)
    {
        const size_t e = std::min(text.find('\n', at), text.size());
        const std::string_view line = text.substr(at, e - at);
        at = e + 1;
        ++line_no;
        if (line.empty() || line[0] == '#')
            continue;
        // id hmac owner requester issue expiry max renewers scram256 scram512
        std::vector<std::string_view> f;
        for (size_t p = 0; p <= line.size();)
        {
            const size_t sp = std::min(line.find(' ', p), line.size());
            f.push_back(line.substr(p, sp - p));
            p = sp + 1;
        }
        delegation_token t;
        bool ok = f.size() == 10 && unesc(f[0], t.id) && socketley::base64::decode(f[1], t.hmac) &&
                  unesc(f[2], t.owner) && unesc(f[3], t.requester) && num(f[4], t.issue_ms) && num(f[5], t.expiry_ms) &&
                  num(f[6], t.max_ms) && unesc(f[8], t.scram256) && unesc(f[9], t.scram512);
        if (ok && f[7] != "-")
            for (size_t p = 0; p <= f[7].size() && ok;)
            {
                const size_t c = std::min(f[7].find(',', p), f[7].size());
                std::string r;
                ok = unesc(f[7].substr(p, c - p), r);
                t.renewers.push_back(std::move(r));
                p = c + 1;
            }
        if (!ok || t.id.empty())
        {
            why = "line " + std::to_string(line_no) + " is not a token";
            return false;
        }
        fresh[t.id] = std::move(t);
    }
    m_tokens = std::move(fresh);
    return true;
}

std::string token_store::save() const
{
    std::string o;
    for (const auto& [id, t] : m_tokens)
    {
        std::string renewers;
        for (const auto& r : t.renewers)
            renewers += (renewers.empty() ? "" : ",") + esc(r);
        o += esc(t.id) + " " + socketley::base64::encode(t.hmac) + " " + esc(t.owner) + " " + esc(t.requester) + " " +
             std::to_string(t.issue_ms) + " " + std::to_string(t.expiry_ms) + " " + std::to_string(t.max_ms) + " " +
             (renewers.empty() ? std::string("-") : renewers) + " " + esc(t.scram256) + " " + esc(t.scram512) + "\n";
    }
    return o;
}

delegation_token token_store::issue(std::string_view secret, std::string owner, std::string requester,
                                    std::vector<std::string> renewers, int64_t max_lifetime, int64_t now_ms)
{
    delegation_token t;
    // Kafka's token ids are 22 characters of base64url, as a UUID's.
    do
        t.id = socketley::random_b64url(16);
    while (m_tokens.contains(t.id));
    t.hmac = socketley::crypto::hmac_sha512(secret, t.id);
    t.owner = std::move(owner);
    t.requester = std::move(requester);
    t.renewers = std::move(renewers);
    t.issue_ms = now_ms;
    const int64_t life = max_lifetime > 0 ? std::min(max_lifetime, max_lifetime_ms) : max_lifetime_ms;
    t.max_ms = now_ms + life;
    t.expiry_ms = std::min(now_ms + expiry_ms, t.max_ms);
    const std::string password = socketley::base64::encode(t.hmac);
    t.scram256 = credential(socketley::sasl::scram_hash::sha256, password);
    t.scram512 = credential(socketley::sasl::scram_hash::sha512, password);
    m_tokens[t.id] = t;
    return t;
}

delegation_token* token_store::by_hmac(std::string_view hmac)
{
    for (auto& [id, t] : m_tokens)
        if (t.hmac.size() == hmac.size() && socketley::crypto::secure_equal(t.hmac, hmac))
            return &t;
    return nullptr;
}

const delegation_token* token_store::by_id(std::string_view id) const
{
    const auto it = m_tokens.find(std::string(id));
    return it == m_tokens.end() ? nullptr : &it->second;
}

bool token_store::erase(std::string_view id) { return m_tokens.erase(std::string(id)) != 0; }

bool token_store::sweep(int64_t now_ms)
{
    return std::erase_if(m_tokens, [&](const auto& kv) { return kv.second.expiry_ms <= now_ms; }) != 0;
}

}   // namespace socketley::stream
