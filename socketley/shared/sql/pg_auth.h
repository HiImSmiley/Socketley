#pragma once
// Signing in, both ways: a client to the pooler (SCRAM-SHA-256 and -PLUS on crypto/sasl's server, cleartext over TLS)
// and the pooler to a server (SCRAM as a client with its keys cached, md5 for old servers, cleartext).
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "../crypto/sasl.h"

namespace socketley::sql::pg
{

inline constexpr int max_scram_iterations = 100000;   // what a server may ask of the pooler (CVE-2026-6669's bound)

// Postgres' rolpassword form, SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey>, as pg_authid holds it.
bool parse_verifier(std::string_view text, socketley::sasl::scram_credential& out);
std::string make_verifier(std::string_view password, int iterations = 4096);

// The pooler as a server's SCRAM client.  The salted password's keys are kept per (password, salt, iterations) in this
// process, so a new server connection costs three HMACs rather than 4096 rounds; a changed password never meets an old
// key.  `cbind` is the server certificate's tls-server-end-point hash for -PLUS, empty for none.
class scram_client
{
public:
    scram_client(std::string_view password, std::string_view cbind = {});
    ~scram_client();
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
    std::unique_ptr<socketley::sasl::scram_client> m_scram;
    std::string m_cbind;
    // What choose() picked, which decides the channel binding flag of client_first().
    mutable bool m_plus{false};
};

// The exchange with a client after its startup named the user: start_scram() or start_cleartext(), then take() for
// every PasswordMessage ('p') until the step is no longer `more`.
class auth_server
{
public:
    enum class step : uint8_t
    {
        more,    // `out` holds the next Authentication message; wait for the client's answer
        check,   // a cleartext password arrived (password()): the caller checks it, then calls finish()
        ok,      // the client proved it (`out` holds SASLFinal for SCRAM); the caller sends AuthenticationOk
        fail,    // `out` holds the FATAL ErrorResponse (28P01, or 08P01 for a broken exchange); close after it
    };

    // SCRAM against `cred`, a stand-in for an unknown user so the answer says nothing of who exists; -PLUS is offered
    // when `cbind` (the connection's tls-server-end-point hash) is not empty.  `out` gets AuthenticationSASL.
    void start_scram(std::string user, const socketley::sasl::scram_credential& cred, std::string cbind,
                     std::string& out);
    // A cleartext password (an idp token, a scrypt line), only over TLS or a local socket: the caller's to know.
    void start_cleartext(std::string user, std::string& out);
    // OAUTHBEARER (RFC 7628, libpq 18's OAuth): the token of step::check is password(); a client without one, or with
    // one finish() refused, is sent `error_json` (Postgres' invalid_token answer naming the issuer) and then refused.
    void start_oauth(std::string user, std::string error_json, std::string& out);
    step take(std::string_view body, std::string& out);
    // The caller's verdict after step::check; `out` gets the ErrorResponse when the password does not hold.
    step finish(bool holds, std::string& out);

    const std::string& user() const { return m_user; }
    // The password of step::check, wiped by finish().
    const std::string& password() const { return m_password; }
    // Whether the client signed in with SCRAM-SHA-256-PLUS, bound to this TLS connection.
    bool bound() const { return m_plus; }
    // Why the exchange failed, for the log; the client is told only Postgres' own words.
    const std::string& why() const { return m_why; }

private:
    step refuse(std::string& out, bool protocol);

    enum class phase : uint8_t { none, sasl_initial, sasl_final, cleartext, checking, oauth_initial, oauth_error, done };
    phase m_phase{phase::none};
    std::string m_user, m_password, m_cbind, m_why, m_oauth_error;
    bool m_oauth{false};
    socketley::sasl::scram_credential m_cred;
    socketley::sasl::scram_server m_scram{socketley::sasl::scram_hash::sha256};
    bool m_plus{false};
};

// The md5 response to AuthenticationMD5Password: "md5" + md5(md5(password + user) + salt) in hex.
std::string md5_response(std::string_view user, std::string_view password, std::string_view salt4);

}   // namespace socketley::sql::pg
