#pragma once
// Kafka's delegation tokens (P4, KIP-48): a job (Spark, Flink) signs in with SCRAM as the token's id and its HMAC as
// the password, with the extension tokenauth=true, and acts as the token's owner until it expires; the owner or a
// renewer renews it, up to its maximal lifetime. Shard 0 keeps them in <state>/stream/<name>/meta/tokens, a line a
// token, with the SCRAM credentials made from the HMAC, so every shard signs a token in without the secret.
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::stream
{

struct delegation_token
{
    std::string id;
    std::string hmac;                       // raw bytes
    std::string owner, requester;           // principals, "User:<name>"
    std::vector<std::string> renewers;      // principals
    int64_t issue_ms{0}, expiry_ms{0}, max_ms{0};
    std::string scram256, scram512;         // as scram_text writes them
};

class token_store
{
public:
    // Kafka's defaults: delegation.token.max.lifetime.ms and delegation.token.expiry.time.ms.
    static constexpr int64_t max_lifetime_ms = 7ll * 24 * 3600 * 1000;
    static constexpr int64_t expiry_ms = 24ll * 3600 * 1000;

    // False with `why` naming the line that does not read; the tokens kept as they were.
    bool load(std::string_view text, std::string& why);
    std::string save() const;

    // A new token for `owner`, its HMAC by `secret`, its SCRAM credentials made from the HMAC's base64.
    delegation_token issue(std::string_view secret, std::string owner, std::string requester,
                           std::vector<std::string> renewers, int64_t max_lifetime, int64_t now_ms);
    delegation_token* by_hmac(std::string_view hmac);
    const delegation_token* by_id(std::string_view id) const;
    bool erase(std::string_view id);
    // Tokens past their expiry let go; true when any was.
    bool sweep(int64_t now_ms);
    const std::map<std::string, delegation_token>& all() const { return m_tokens; }
    bool empty() const { return m_tokens.empty(); }

private:
    std::map<std::string, delegation_token> m_tokens;
};

// "User:alice" as its type and name.
std::pair<std::string_view, std::string_view> principal_parts(std::string_view p);

}   // namespace socketley::stream
