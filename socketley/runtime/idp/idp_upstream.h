#pragma once
// Signing in through another provider (identity brokering): the providers an idp knows -- Google, Microsoft, Apple,
// GitHub, Discord, Steam, a code by e-mail, and any OpenID provider by its discovery document -- their file in the
// idp's state directory, and what each one's answers say, read without a socket.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "idp_logic.h"
#include "../../shared/json/json_doc.h"

namespace socketley::idp
{

enum class upstream_kind : uint8_t
{
    oidc,
    github,
    discord,
    steam,
    email,
};

// One provider as `socketley <idp> provider add` keeps it.
struct upstream
{
    // google, outlook, apple, github, discord, steam, email or oidc:<name>.
    std::string name;
    std::string client_id;
    std::string secret;
    // Where it is reached in place of its own address (a test's mock, GitHub Enterprise), and an oidc: provider's issuer.
    std::string issuer;
    // Microsoft's tenant: common, consumers, organizations or a tenant's id.
    std::string tenant;
    // Apple's: the team, the key's id and the .p8 key itself, which make the client secret.
    std::string team_id, key_id, key;
    // E-mail's: the mail runtime that sends the code, and the address it comes from (the runtime's no-reply when empty).
    std::string mail, from;
    // Whether a person new here gets an account by signing in through it (off: `no-signup`).
    bool signup{true};
};

// What a provider name stands for.
struct upstream_spec
{
    upstream_kind kind;
    // As a person reads it on a button.
    std::string_view label;
    // Its issuer or the base its addresses hang off, when not given.
    std::string_view base;
    std::string_view scope;
    // Whether the code is bound by PKCE (S256), and the answer posted (Apple's form_post) rather than sent back in the address.
    bool pkce;
    bool form_post;
};

// The spec of a provider name, null for one that is none; every oidc:<name> shares one.
const upstream_spec* spec_of(std::string_view name);
// Whether `name` is one: a known one, or oidc: and 1..32 of [a-z0-9-].
bool valid_provider_name(std::string_view name);
// What a button says: "Google", ..., an oidc: provider's own name.
std::string provider_label(std::string_view name);
// Where a provider's answer comes back: <issuer>/callback/<name>.
std::string callback_url(std::string_view issuer, std::string_view name);
// The issuer an OpenID provider is asked at: given, or its own (Microsoft's of the tenant).
std::string upstream_issuer(const upstream& u);
// Why `u` cannot sign anyone in yet -- the field it lacks -- empty when it can.
std::string upstream_problem(const upstream& u);

// The providers file: a line `provider <name>` and then one field a line (`client-id`, `secret` in base64, `issuer`,
// `tenant`, `team-id`, `key-id`, `key` in base64, `mail`, `from`, `no-signup`); `#` starts a comment.  The export of
// `provider export` is the same text after a first line `socketley-idp-providers 1`.
inline constexpr std::string_view providers_header = "socketley-idp-providers 1";
bool parse_providers(std::string_view text, std::vector<upstream>& out, std::string& why);
std::string providers_text(const std::vector<upstream>& list, bool header);
// A value of one word may hold no whitespace or control character, at most 2048 bytes.
bool provider_word(std::string_view v);

// What a provider's discovery document says of it.
struct upstream_discovery
{
    std::string issuer;
    std::string authorization_endpoint;
    std::string token_endpoint;
    std::string userinfo_endpoint;
    std::string jwks_uri;
    // Whether the issuer names its tenant as {tenantid}, the token's tid put in (Microsoft's common endpoint).
    bool tenant_issuer{false};
};
// The document at <issuer>/.well-known/openid-configuration: its issuer the one asked (or, as Microsoft's common one
// says, a {tenantid} template on its host), every endpoint https or on the same scheme and host as the issuer asked.
bool parse_discovery(std::string_view json, std::string_view asked_issuer, upstream_discovery& out, std::string& why);

// Who a provider says signed in.
struct upstream_identity
{
    std::string provider;
    std::string sub;
    std::string email;
    bool email_verified{false};
    std::string name;
    // What a new account's username starts from.
    std::string username;
    // When they last gave their password there, 0 when it did not say.
    int64_t auth_time{0};
};

// Whether the provider's word that an address is verified is taken. Not Microsoft's: through its common endpoint any
// tenant signs in, and a tenant's admin writes its users' addresses (nOAuth); not Steam's, which gives none.
bool vouches_for_email(std::string_view provider);
// The claims of a verified ID token: email, email_verified (true or "true"), name, preferred_username, auth_time.
void identity_from_claims(const socketley::json::jvalue& body, upstream_identity& out);
// The token endpoint's JSON answer: its access token and ID token, false with `why` for an error or no token.
bool token_answer(std::string_view json, std::string& access, std::string& id_token, std::string& why);
// GitHub's /user and /user/emails (the primary address, and whether GitHub verified it), Discord's /users/@me.
bool github_user(std::string_view json, upstream_identity& out, std::string& why);
void github_emails(std::string_view json, upstream_identity& out);
bool discord_user(std::string_view json, upstream_identity& out, std::string& why);
// The `user` field Apple posts at a person's first sign-in: their name, empty when it says none.
std::string apple_user_name(std::string_view json);

// ─── Steam: OpenID 2.0 ───
// The address a browser is sent to, to come back to `return_to` with the claimed id; `realm` is the issuer's origin.
std::string openid_login_url(std::string_view endpoint, std::string_view return_to, std::string_view realm);
// Whether the answer `p` is a positive assertion of `endpoint` sent back to `return_to`, its claimed id a SteamID64
// under `id_prefix` (in `steam_id`), every signed field present; false with `why`.
bool openid_response(const params& p, std::string_view return_to, std::string_view endpoint, std::string_view id_prefix,
                     std::string& steam_id, std::string& why);
// The body that asks the provider whether it made that assertion, and whether its key-value answer says so.
std::string openid_check_body(const params& p);
bool openid_valid(std::string_view body);

// Apple's client secret: an ES256 JWT of the team, signed by the .p8 key, for `client_id`, good for a day.
std::string apple_client_secret(const upstream& u, std::string_view audience, int64_t now, std::string& why);

// The start of a new account's username from what the provider said: lower case [a-z0-9._-], at most 32, never a
// name a mailbox or a service reserves; empty when nothing is left.
std::string username_base(const upstream_identity& id);
// A reserved name (root, admin, postmaster ...), which a person signing up never gets.
bool reserved_username(std::string_view name);

}   // namespace socketley::idp
