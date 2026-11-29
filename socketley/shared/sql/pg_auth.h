#pragma once
// Signing in, both ways: a client to the pooler (SCRAM-SHA-256 and -PLUS on crypto/sasl's server, cleartext over TLS)
// and the pooler to a server (SCRAM as a client with its keys cached, md5 for old servers, cleartext).
#include <cstdint>
#include <string>
#include <string_view>

#include "../crypto/sasl.h"

namespace socketley::sql::pg
{

inline constexpr int max_scram_iterations = 100000;   // what a server may ask of the pooler (CVE-2026-6669's bound)

// Postgres' rolpassword form, SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey>, as pg_authid holds it.
bool parse_verifier(std::string_view text, socketley::sasl::scram_credential& out);
std::string make_verifier(std::string_view password, int iterations = 4096);

// The pooler as a server's SCRAM client.  The salted password's keys are kept per (password, salt, iterations) on this
// thread, so a new server connection costs three HMACs rather than 4096 rounds; a changed password never meets an old
// key.  `cbind` is the server certificate's tls-server-end-point hash for -PLUS, empty for none.
class scram_client
{
public:
    scram_client(std::string_view password, std::string_view cbind = {});
    // The mechanism to name in SASLInitialResponse among those the server offered (a nul-separated list), empty when
    // none of them is one this client takes.
    std::string_view choose(std::string_view offered) const;
    std::string client_first();
    // The client-final-message for the server-first-message; false with `why` for a malformed one, a nonce that does
    // not extend ours, or more than max_scram_iterations.
    bool server_first(std::string_view msg, std::string& client_final, std::string& why);
    // Whether the server proved it knows the verifier too.
    bool server_final(std::string_view msg, std::string& why);

private:
    std::string m_password, m_cbind, m_nonce, m_client_first_bare, m_auth_message, m_server_key;
    bool m_plus{false};
};

// The md5 response to AuthenticationMD5Password: "md5" + md5(md5(password + user) + salt) in hex.
std::string md5_response(std::string_view user, std::string_view password, std::string_view salt4);

}   // namespace socketley::sql::pg
