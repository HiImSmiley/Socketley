#pragma once
// What the identity provider decides without a socket: its clients, the forms and queries it reads, PKCE, the
// tokens it signs and verifies, and where it may send a browser back to.
#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "../../shared/crypto/jwt_verify.h"
#include "../../shared/http/session_verifier.h"
#include "../../shared/ipc/shard_tally.h"
#include "../../shared/net/address_key.h"
#include "../../shared/util/transparent_string.h"

typedef struct evp_pkey_st EVP_PKEY;

namespace socketley::idp
{

// What an unknown user's password is checked against, a hash of the cost of a real one that no password makes: a
// constant, so no shard derives one on its loop.
inline constexpr std::string_view no_account_hash =
    "$scrypt$ln=14,r=8,p=1$UtWLNVX5FXTOzqls4cWkRQ==$NZlBUc0O7vs30nuIN9cFX8vTusUv0k0BmpAwoVusHuc=";


// One relying party from --clients: an id, a secret (empty for a public client, which must use PKCE), and the
// addresses a browser may be sent back to, compared whole.
struct client
{
    std::string id;
    std::string secret;
    std::vector<std::string> redirects;
    // Whether it may sign a person in by the device grant (RFC 8628), which `device` in place of a redirect allows.
    bool device{false};
    // Whether its access tokens may ask for SSH certificates, which `ssh` in place of a redirect allows.
    bool ssh{false};
    // Whether it may have tokens of its own by the client credentials grant (RFC 6749 4.4), which `service` allows.
    bool service{false};

    // What a person is shown it is, and whether it named itself by the https address of its metadata document.
    std::string name;
    bool metadata{false};

    bool is_public() const { return secret.empty(); }
    // Compared whole, but a loopback address at any port, which the application takes as it runs (RFC 8252 7.3).
    bool allows(std::string_view redirect) const;
};

// `id secret redirect [redirect...]` a line, `-` as the secret for a public client, `device` among the redirects
// for the device grant, `ssh` for SSH certificates, `service` for the client credentials grant, `#` starting a comment; false with `why` naming the line for anything else, so a client is
// never half read.
bool parse_clients(std::string_view text, std::vector<client>& out, std::string& why);

// Whether `id` is a client id that is the address of its metadata document: https, a path, and no credentials, query,
// fragment or dot segment, as draft-ietf-oauth-client-id-metadata-document has it.
bool metadata_client_id(std::string_view id);

// The client the metadata document `doc`, fetched from `url`, describes: a public client, its redirects https or on this
// machine; false with `why` when it is another address's document or asks for what this provider does not give one.
bool parse_client_metadata(std::string_view url, std::string_view doc, client& out, std::string& why);

// How long a metadata document is kept, by its Cache-Control max-age within a minute and a day, five minutes without.
int64_t metadata_keep_secs(std::string_view cache_control);

// A resource server's address as a token names it (RFC 8707), its scheme and host lower case and a lone / dropped;
// empty for anything but an https address, or http on this machine, without a query or fragment.
std::string canonical_resource(std::string_view url);

using params = std::vector<std::pair<std::string, std::string>>;

// An application/x-www-form-urlencoded body or a query: `+` is a space, and a pair that does not decode is left out.
params parse_form(std::string_view in);

// The value of the first `name`, empty when there is none.
std::string_view param(const params& p, std::string_view name);

// Percent-encoded for a query value: everything but RFC 3986's unreserved characters.
std::string url_encode(std::string_view in);

// Text safe inside HTML, attribute values included.
std::string html_escape(std::string_view in);

// A device grant's user code: eight letters a person reads and types without mistaking one for another,
// XXXX-XXXX; empty when there was no randomness.
std::string make_user_code();
// What a person typed as a user code, upper case without the dash and spaces; empty when it is not one.
std::string normal_user_code(std::string_view typed);
// The shard among `shards` that keeps the user code `normal`.
uint32_t user_code_shard(std::string_view normal, uint32_t shards);


// RFC 7636: a verifier of 43 to 128 unreserved characters whose SHA-256, base64url, is the S256 challenge.
bool pkce_matches(std::string_view verifier, std::string_view challenge);

// Whether `scope`, space-separated, holds `want`.
bool has_scope(std::string_view scope, std::string_view want);

// `https://host/...` or `http://host/...`: the host, lower case and without a port, empty for anything else.
std::string url_host(std::string_view url);
// Whether a url_host is this machine's loopback, the only place an http:// address is taken: localhost, 127.0.0.1, [::1].
inline bool local_host(std::string_view host)
{
    return host == "localhost" || host == "127.0.0.1" || host == "[::1]";
}

// Whether a browser may be sent to `url` after signing in: an address on the issuer's own host, or on
// `cookie_domain` or a name below it.
bool return_allowed(std::string_view url, std::string_view issuer, std::string_view cookie_domain);

// Whether a form a browser posted came from a page return_allowed() would send it to, `origin` being its Origin or
// else its Referer; true when it names none, as a client that is no browser sends neither.
// Whether a request over the daemon's channel is one this provider takes from `from`, the runtime the channel says
// asks ("" the daemon, for `socketley idp-user`): a shard's call from a shard of this provider alone, and of the
// commands another runtime only what it asks for its users (lookup, verify, ntlm, find-users, find-groups, and a
// storage's drives' ssh, kerberos and krb) and ssh-host, held to foreign_host_refusal.
bool channel_request_allowed(std::string_view own_name, std::string_view from, std::string_view payload);
// Why a host certificate asked by another runtime (ssh-host, a storage's SFTP key) for `names` is not signed, empty when
// it is: every name is one of that runtime's own --domain names (`asker_domains`, as the daemon keeps its
// configuration, never what the request says), and is this provider's --domain or below it, or below its
// --cookie-domain, the parent the sign-in is shared under. One runtime thereby gets no certificate for a host of
// another.
std::string foreign_host_refusal(std::string_view names, std::string_view asker_domains, std::string_view idp_domains,
                                 std::string_view cookie_domain);

bool form_origin_allowed(std::string_view origin, std::string_view issuer, std::string_view cookie_domain);

// Why `email` is no plain address, local@domain in ASCII without quotes, comments or control characters; empty when
// it is one, or empty.
std::string email_problem(std::string_view email);

// What failures from an address count under, as mail counts them too, and the IPv6 site around it.
using socketley::address_key;
using socketley::network_key;

// Failed attempts by what they were made at -- an address, an account -- within a window, and the attempts at each
// still being checked, so many sent at once are counted before any of them is answered.
class attempt_limits
{
public:
    static constexpr int64_t window_s = 15 * 60;

    // Whether `key` is refused outright: its failures in the window and its attempts in flight reach `limit`.
    bool barred(const std::string& key, int64_t now, int limit);
    // Seconds before `key` may try again: none while its failures and attempts in flight are below `free`, then 30
    // after the last failure, doubling with each one more, to 300 at most.
    int64_t wait(const std::string& key, int64_t now, int free);
    // Whether what holds `key` up is only this shard's own attempts still being checked, so the next can wait for one.
    bool held_here(const std::string& key, int64_t now, int free);
    void begin(const std::string& key);
    void end(const std::string& key);
    // The attempts in flight of the other shards read in `r`, where this shard counts its own as `shard` of `shards`,
    // instead of their word of each (begun_elsewhere); null counts alone.
    void share(shard_tally::region* r, uint32_t shard, uint32_t shards);
    bool shared() const { return m_shared != nullptr; }
    // An attempt at `key` another shard began at `at` and is checking, and its end, counted beside this shard's own.
    void begun_elsewhere(const std::string& key, int64_t at) { m_keys[key].elsewhere.push_back(at); }
    void ended_elsewhere(const std::string& key);
    void failed(const std::string& key, int64_t at);
    // Failures out of the window forgotten, and keys with nothing left.
    void age(int64_t now);
    bool empty() const { return m_keys.empty(); }

private:
    // How long an attempt another shard began is counted, should the word of its end never come.
    static constexpr int64_t elsewhere_s = 60;
    struct entry
    {
        std::vector<int64_t> at;
        uint32_t in_flight{0};
        std::vector<int64_t> elsewhere;
    };
    // The failures of `key` still in the window, its entry made when it has none.
    entry& fresh(const std::string& key, int64_t now);
    // The attempts at `key` the other shards count in the shared region now.
    int64_t others(const std::string& key) const;
    std::unordered_map<std::string, entry, string_hash, string_equal> m_keys;
    shard_tally::region* m_shared{nullptr};
    uint32_t m_shard{0}, m_shards{1};
};


// A signed token's claims, and its checks, as every runtime that takes this provider's tokens makes them.
using socketley::jwt::claims;
using socketley::jwt::verified_tokens;
using socketley::jwt::verify_token;

// A JWT signed with `key` under `kid`, `typ` naming what it is for, holding `body`, a JSON object's members
// without the braces.
std::string sign_token(EVP_PKEY* key, std::string_view kid, std::string_view typ, std::string_view body);


// The secret of the tokens only this provider reads back, made from `key`'s private half, so it lives and changes
// with the key; empty when that half cannot be read.
std::string token_secret(EVP_PKEY* key);

// A JWT signed HS256 with `secret`, for what this provider alone reads back, as a refresh token: an HMAC costs a
// microsecond where an ECDSA signature costs tens.
std::string sign_secret_token(std::string_view secret, std::string_view typ, std::string_view body);
bool verify_secret_token(std::string_view secret, std::string_view typ, std::string_view issuer, std::string_view token,
                         int64_t now, claims& out, std::string& why);



}   // namespace socketley::idp
