#pragma once
// SASL as a server speaks it, whatever the protocol around it: PLAIN (RFC 4616) and SCRAM-SHA-256/512 (RFC 5802,
// RFC 7677), the exchange and the credential a users file keeps for it. Kafka's SaslAuthenticate carries these bytes,
// and so may SMTP, IMAP and Postgres.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::sasl
{

struct plain_message
{
    std::string authz, user, secret;
};

// What a PLAIN message is, for a protocol that answers each case its own way (IMAP's AUTHORIZATIONFAILED, SMTP's 501
// against 535): malformed when it is not "authzid NUL authcid NUL passwd" (two NULs, no third), empty_user when the
// authentication identity is empty, other_user when the authorization identity names another user than the one
// signing in, which no server here grants (RFC 4616 lets a client ask). An empty secret is the caller's to refuse.
enum class plain_result : uint8_t { ok, malformed, empty_user, other_user };
inline plain_result read_plain(std::string_view msg, plain_message& out)
{
    const size_t a = msg.find('\0');
    if (a == std::string_view::npos)
        return plain_result::malformed;
    const size_t b = msg.find('\0', a + 1);
    if (b == std::string_view::npos || msg.find('\0', b + 1) != std::string_view::npos)
        return plain_result::malformed;
    out.authz = std::string(msg.substr(0, a));
    out.user = std::string(msg.substr(a + 1, b - a - 1));
    out.secret = std::string(msg.substr(b + 1));
    if (out.user.empty())
        return plain_result::empty_user;
    // RFC 4616 lets a client ask to act as another; nothing here grants that, so it must be empty or itself.
    if (!out.authz.empty() && out.authz != out.user)
        return plain_result::other_user;
    return plain_result::ok;
}
// read_plain's ok with a secret: false for anything else.
inline bool parse_plain(std::string_view msg, plain_message& out)
{
    return read_plain(msg, out) == plain_result::ok && !out.secret.empty();
}

enum class scram_hash : uint8_t { sha256, sha512 };
// "SCRAM-SHA-256" or "SCRAM-SHA-512"; false for any other mechanism name.
bool scram_hash_of(std::string_view mechanism, scram_hash& out);

// What a server keeps of a password for SCRAM: never the password, only what proves a client knows it.
struct scram_credential
{
    std::string salt;
    int iterations{0};
    std::string stored_key;
    std::string server_key;
};

// The credential of `password` with `salt`; empty keys when it could not be made.
scram_credential scram_make(scram_hash h, std::string_view password, std::string_view salt, int iterations = 4096);
// The credential from a password already salted and hashed, as Kafka's AlterUserScramCredentials brings it.
scram_credential scram_from_salted(scram_hash h, std::string_view salted, std::string_view salt, int iterations);
// As Kafka's kafka-configs.sh prints it: salt=<b64>,stored_key=<b64>,server_key=<b64>,iterations=<n>.
std::string scram_text(const scram_credential& c);
bool scram_parse(std::string_view text, scram_credential& out);

// One SCRAM exchange as its server: the client's first message, then the client's final one.
class scram_server
{
public:
    explicit scram_server(scram_hash h) : m_hash(h) {}

    // The user the client names, unescaped; false with `why` when the message is not a client-first-message or asks
    // for channel binding, which no transport here offers.
    bool client_first(std::string_view msg, std::string& user, std::string& why);
    // The server-first-message for the user's credential; one an unknown user is given is made from `secret` and the
    // name, so the answer says nothing of who exists. `nonce` is drawn when empty.
    std::string server_first(const scram_credential& c, std::string_view nonce = {});
    static scram_credential stand_in(scram_hash h, std::string_view secret, std::string_view user);
    // Whether the client's proof is right; the server-final-message ("v=...") to send it, or "e=..." when not.
    bool client_final(std::string_view msg, std::string& server_final, std::string& why);
    const std::string& user() const { return m_user; }
    // An extension of the client-first-message (RFC 5802 5.1, Kafka's tokenauth=true): its value, empty when absent.
    std::string_view extension(std::string_view key) const;

private:
    scram_hash m_hash;
    std::string m_user;
    std::string m_client_first_bare;
    std::string m_server_first;
    std::string m_nonce;
    std::string m_gs2;
    scram_credential m_cred;
    bool m_started{false};
};

}   // namespace socketley::sasl
