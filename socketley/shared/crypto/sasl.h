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

// The channel binding of RFC 5929 a TLS connection gives SCRAM-*-PLUS: "tls-server-end-point", the hash of the
// server's certificate, is the one type Postgres and libpq speak.
inline constexpr std::string_view tls_server_end_point = "tls-server-end-point";

// One SCRAM exchange as its server: the client's first message, then the client's final one.
class scram_server
{
public:
    explicit scram_server(scram_hash h) : m_hash(h) {}

    // The channel binding this server offers, the tls-server-end-point data of its connection; `plus` when the client
    // chose the -PLUS mechanism, which must then bind to it, and without it a client that says it could bind ("y")
    // while a binding was offered is refused as a downgrade (RFC 5802 6).
    void bind_channel(std::string data, bool plus)
    {
        m_binding = std::move(data);
        m_plus = plus;
    }
    // The user of the exchange decided before it (Postgres' startup packet): the client-first-message's n= is then
    // taken as written, empty too, and never names the session's user.
    void take_user(std::string user)
    {
        m_given_user = std::move(user);
        m_user_given = true;
    }
    // The user the client names, unescaped, or the one take_user() gave; false with `why` when the message is not a
    // client-first-message, or its channel binding is not the one offered.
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
    std::string m_binding, m_given_user;
    scram_credential m_cred;
    bool m_started{false}, m_plus{false}, m_bound{false}, m_user_given{false};
};

// The iteration counts a client takes from a server: fewer would be the server's own weakness, more would hold the
// client in PBKDF2 at the server's word (PgBouncer's CVE-2026-6669 was an unbounded count).
struct scram_limits
{
    int min_iterations{4096};
    int max_iterations{16384};
};

// The keys a client derives from a password, salt and count: ClientKey and ServerKey of RFC 5802 3.
struct scram_client_keys
{
    std::string client_key, server_key;
};
// The keys of `password` with `salt` and `iterations`, from a process-wide cache bound to the password (a changed
// password never meets the old keys), derived and kept when absent; empty keys when they could not be made.
scram_client_keys scram_client_keys_of(scram_hash h, std::string_view password, std::string_view salt, int iterations);
// Whether the cache holds the keys, so a caller may derive them on a thread when it does not.
bool scram_client_keys_cached(scram_hash h, std::string_view password, std::string_view salt, int iterations);

// One SCRAM exchange as its client: first(), then the server-first-message, then the server-final-message.
class scram_client
{
public:
    // `user` goes into n= escaped, and may be empty where the protocol names the user elsewhere (Postgres).
    scram_client(scram_hash h, std::string user, std::string password, scram_limits limits = {});
    ~scram_client();
    scram_client(const scram_client&) = delete;
    scram_client& operator=(const scram_client&) = delete;

    // The channel binding data of the connection (the server certificate's tls-server-end-point hash), and whether
    // the -PLUS mechanism was chosen: with it the client binds ("p="), with data but without it says "y", else "n".
    void bind_channel(std::string data, bool plus);
    // The client-first-message; `nonce` is drawn when empty.
    std::string first(std::string_view nonce = {});
    // The server-first-message read and checked: its nonce extends ours, its salt decodes, its count is in bounds.
    bool take_server_first(std::string_view msg, std::string& why);
    // The salt and count take_server_first() read, for a caller that derives the keys on a thread.
    const std::string& salt() const { return m_salt; }
    int iterations() const { return m_iterations; }
    // The client-final-message, with the keys derived here (or from the cache) when `keys` is null.
    std::string client_final(const scram_client_keys* keys = nullptr);
    // Whether the server-final-message carries the signature only a server holding the credential can make.
    bool verify_server_final(std::string_view msg, std::string& why);

private:
    scram_hash m_hash;
    scram_limits m_limits;
    std::string m_user, m_password;
    std::string m_gs2{"n,,"}, m_binding;
    std::string m_nonce, m_first_bare, m_server_first, m_server_nonce, m_salt, m_server_signature;
    int m_iterations{0};
};

}   // namespace socketley::sasl
