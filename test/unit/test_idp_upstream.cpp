// Signing in through another provider, without a network: the providers file, a discovery document, an ID token's
// every check failing on its own defect, the answers of GitHub, Discord and Apple, Steam's OpenID 2.0 assertion, Apple's
// client secret, and the usernames a new account gets.
#include "doctest.h"

#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include "runtime/idp/idp_logic.h"
#include "runtime/idp/idp_upstream.h"
#include "shared/crypto/jws.h"
#include "shared/crypto/jwt_verify.h"
#include "shared/crypto/oidc_token.h"
#include "shared/json/json_doc.h"
#include "shared/util/base64.h"

namespace ip = socketley::idp;
namespace oidc = socketley::oidc;

namespace
{

constexpr int64_t now_s = 1'800'000'000;
const std::string issuer = "https://accounts.example.com";
const std::string client = "client-1";

EVP_PKEY* p256()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
}

// The key's JWK Set, its one key under `kid`.
std::string jwks_of(EVP_PKEY* k, std::string_view kid)
{
    std::string jwk = socketley::jws::jwk_of(k);
    jwk.insert(1, "\"kid\":\"" + std::string(kid) + "\",\"alg\":\"ES256\",\"use\":\"sig\",");
    return "{\"keys\":[" + jwk + "]}";
}

socketley::jwt::jwks_keys keys_of(const std::string& set)
{
    socketley::jwt::jwks_keys keys;
    std::string why;
    REQUIRE_MESSAGE(socketley::jwt::parse_jwks(set, keys, why), why);
    return keys;
}

std::string token(EVP_PKEY* k, std::string_view kid, const std::string& claims)
{
    return socketley::jws::compact(k, "{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"" + std::string(kid) + "\"}", claims);
}

std::string claims(std::string_view extra = {}, int64_t iat = now_s, int64_t exp = now_s + 600)
{
    return "{\"iss\":\"" + issuer + "\",\"aud\":\"" + client + "\",\"sub\":\"10769150350006150715113082367\",\"iat\":" +
           std::to_string(iat) + ",\"exp\":" + std::to_string(exp) + ",\"nonce\":\"n-1\"" + std::string(extra) + "}";
}

oidc::token_rules rules()
{
    oidc::token_rules r;
    r.issuer = issuer;
    r.audiences = {client};
    return r;
}

bool check(const socketley::jwt::jwks_keys& keys, const std::string& tok, std::string& why, oidc::verified_token* out = nullptr,
           const oidc::token_rules& r = rules())
{
    oidc::verified_token t;
    why.clear();
    const bool ok = oidc::verify(r, keys, tok, now_s, t, why, [](const socketley::json::jvalue& body, std::string& w) {
        if (socketley::json::string_of(body, "nonce") != "n-1")
        {
            w = "the token's nonce is not this sign-in's";
            return false;
        }
        return true;
    });
    if (out)
        *out = std::move(t);
    return ok;
}

}   // namespace

TEST_CASE("an ID token: each check fails on its own defect")
{
    EVP_PKEY* k = p256();
    EVP_PKEY* other = p256();
    REQUIRE(k);
    REQUIRE(other);
    const auto keys = keys_of(jwks_of(k, "k1"));
    std::string why;
    oidc::verified_token t;

    CHECK_MESSAGE(check(keys, token(k, "k1", claims(",\"email\":\"a@x.org\",\"email_verified\":true")), why, &t), why);
    CHECK(t.subject == "10769150350006150715113082367");
    ip::upstream_identity id;
    ip::identity_from_claims(t.body, id);
    CHECK(id.email == "a@x.org");
    CHECK(id.email_verified);

    // Signed by another key under the same kid.
    CHECK_FALSE(check(keys, token(other, "k1", claims()), why));
    CHECK(why == "the token's signature does not verify");
    // A kid the set lacks: the caller fetches the set again on this text.
    CHECK_FALSE(check(keys, token(k, "k2", claims()), why));
    CHECK(why.find("no key") != std::string::npos);
    // Another audience.
    std::string c = claims();
    c.replace(c.find(client), client.size(), "client-2");
    CHECK_FALSE(check(keys, token(k, "k1", c), why));
    CHECK(why.find("audience") != std::string::npos);
    // Another issuer.
    c = claims();
    c.replace(c.find(issuer), issuer.size(), "https://evil.example.com");
    CHECK_FALSE(check(keys, token(k, "k1", c), why));
    CHECK(why.find("issuer") != std::string::npos);
    // Expired, past the leeway.
    CHECK_FALSE(check(keys, token(k, "k1", claims({}, now_s - 4000, now_s - oidc::leeway_secs - 1)), why, &t));
    CHECK(t.expired);
    // Another sign-in's nonce.
    c = claims();
    c.replace(c.find("n-1"), 3, "n-2");
    CHECK_FALSE(check(keys, token(k, "k1", c), why));
    CHECK(why.find("nonce") != std::string::npos);
    // A signature cut short, and a token of two parts.
    std::string good = token(k, "k1", claims());
    CHECK_FALSE(check(keys, good.substr(0, good.size() - 4), why));
    CHECK_FALSE(check(keys, good.substr(0, good.rfind('.')), why));
    // alg none.
    const std::string none = socketley::base64url::encode("{\"alg\":\"none\",\"kid\":\"k1\"}") + "." +
                             socketley::base64url::encode(claims()) + ".";
    CHECK_FALSE(check(keys, none, why));

    // Microsoft's common endpoint: the issuer a template the token's tenant fills.
    oidc::token_rules tr;
    tr.issuer = "https://login.microsoftonline.com/{tenantid}/v2.0";
    tr.tenant_issuer = true;
    tr.audiences = {client};
    c = claims(",\"tid\":\"9188040d-6c67-4c5b-b112-36a304b66dad\"");
    c.replace(c.find(issuer), issuer.size(), "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0");
    CHECK_MESSAGE(check(keys, token(k, "k1", c), why, nullptr, tr), why);
    // A tenant that names another issuer than the token's.
    c = claims(",\"tid\":\"00000000-0000-0000-0000-000000000000\"");
    c.replace(c.find(issuer), issuer.size(), "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0");
    CHECK_FALSE(check(keys, token(k, "k1", c), why, nullptr, tr));

    EVP_PKEY_free(k);
    EVP_PKEY_free(other);
}

TEST_CASE("the claims of an identity: email_verified only when it says so")
{
    const auto read = [](std::string_view json) {
        socketley::json::jvalue v;
        REQUIRE(socketley::json::json_reader(json).document(v));
        ip::upstream_identity id;
        ip::identity_from_claims(v, id);
        return id;
    };
    CHECK(read(R"({"email":"a@x.org","email_verified":"true"})").email_verified);
    CHECK_FALSE(read(R"({"email":"a@x.org","email_verified":false})").email_verified);
    CHECK_FALSE(read(R"({"email":"a@x.org","email_verified":"false"})").email_verified);
    // Microsoft says nothing of it: never verified, so it never links by address.
    CHECK_FALSE(read(R"({"email":"a@x.org"})").email_verified);
    const auto n = read(R"({"given_name":"Ada","family_name":"Lovelace","auth_time":1799999990})");
    CHECK(n.name == "Ada Lovelace");
    CHECK(n.auth_time == 1799999990);
}

TEST_CASE("Microsoft's and Steam's word that an address is verified is not taken")
{
    // Through Microsoft's common endpoint any tenant signs in, and its admin writes the addresses (nOAuth).
    CHECK_FALSE(ip::vouches_for_email("outlook"));
    CHECK_FALSE(ip::vouches_for_email("steam"));
    for (std::string_view p : {"google", "apple", "github", "discord", "email", "oidc:corp"})
        CHECK(ip::vouches_for_email(p));
}

TEST_CASE("a discovery document: its issuer is the one asked, its endpoints on https")
{
    ip::upstream_discovery d;
    std::string why;
    const std::string good = R"({"issuer":"https://accounts.example.com","authorization_endpoint":"https://accounts.example.com/auth",
        "token_endpoint":"https://oauth.example.com/token","jwks_uri":"https://accounts.example.com/certs"})";
    CHECK_MESSAGE(ip::parse_discovery(good, "https://accounts.example.com", d, why), why);
    CHECK(d.token_endpoint == "https://oauth.example.com/token");
    // Another issuer than the one asked (a mix-up).
    CHECK_FALSE(ip::parse_discovery(good, "https://login.example.org", d, why));
    // An endpoint over plain http of another host.
    std::string bad = good;
    bad.replace(bad.find("https://oauth"), 13, "http://oauth");
    CHECK_FALSE(ip::parse_discovery(bad, "https://accounts.example.com", d, why));
    // No JWK Set.
    CHECK_FALSE(ip::parse_discovery(R"({"issuer":"https://accounts.example.com","authorization_endpoint":"https://accounts.example.com/a","token_endpoint":"https://accounts.example.com/t"})",
                                    "https://accounts.example.com", d, why));
    // A local mock on http, the same host as asked.
    CHECK(ip::parse_discovery(R"({"issuer":"http://127.0.0.1:9000","authorization_endpoint":"http://127.0.0.1:9000/a","token_endpoint":"http://127.0.0.1:9000/t","jwks_uri":"http://127.0.0.1:9000/k"})",
                              "http://127.0.0.1:9000", d, why));
    // Microsoft's common: a template on the host asked.
    CHECK_MESSAGE(ip::parse_discovery(R"({"issuer":"https://login.microsoftonline.com/{tenantid}/v2.0","authorization_endpoint":"https://login.microsoftonline.com/common/oauth2/v2.0/authorize","token_endpoint":"https://login.microsoftonline.com/common/oauth2/v2.0/token","jwks_uri":"https://login.microsoftonline.com/common/discovery/v2.0/keys"})",
                                      "https://login.microsoftonline.com/common/v2.0", d, why), why);
    CHECK(d.tenant_issuer);
    // The template on another port, or the host spelt otherwise, is another origin (fuzz_idp_upstream found the second).
    for (const char* other : {"https://login.microsoftonline.com:8443/{tenantid}/v2.0", "https://login.Microsoftonline.com/{tenantid}/v2.0"})
        CHECK_FALSE(ip::parse_discovery(std::string(R"({"issuer":")") + other + R"(","authorization_endpoint":"https://login.microsoftonline.com/common/oauth2/v2.0/authorize","token_endpoint":"https://login.microsoftonline.com/common/oauth2/v2.0/token","jwks_uri":"https://login.microsoftonline.com/common/discovery/v2.0/keys"})",
                                        "https://login.microsoftonline.com/common/v2.0", d, why));
    CHECK_FALSE(ip::parse_discovery("not json", "https://accounts.example.com", d, why));
}

TEST_CASE("the providers file: written and read back, refused where it is wrong")
{
    ip::upstream g;
    g.name = "google";
    g.client_id = "123.apps.googleusercontent.com";
    g.secret = "s e\ncret\x01";
    ip::upstream a;
    a.name = "apple";
    a.client_id = "com.example.web";
    a.team_id = "TEAM123456";
    a.key_id = "KEY1234567";
    a.key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    a.signup = false;
    ip::upstream e;
    e.name = "email";
    e.mail = "mx";
    ip::upstream o;
    o.name = "oidc:corp";
    o.issuer = "https://sso.corp.example";
    o.client_id = "c";
    o.secret = "s";
    const std::string text = ip::providers_text({g, a, e, o}, true);
    // Secrets never stand in the file as they are.
    CHECK(text.find("s e\ncret") == std::string::npos);
    std::vector<ip::upstream> back;
    std::string why;
    REQUIRE_MESSAGE(ip::parse_providers(text, back, why), why);
    REQUIRE(back.size() == 4);
    CHECK(back[0].secret == g.secret);
    CHECK(back[1].key == a.key);
    CHECK_FALSE(back[1].signup);
    CHECK(back[2].mail == "mx");
    CHECK(back[3].issuer == o.issuer);
    for (const auto& u : back)
        CHECK_MESSAGE(ip::upstream_problem(u).empty(), u.name);

    CHECK_FALSE(ip::parse_providers("provider google\nprovider google\n", back, why));
    CHECK_FALSE(ip::parse_providers("client-id x\n", back, why));
    CHECK_FALSE(ip::parse_providers("provider facebook\n", back, why));
    CHECK_FALSE(ip::parse_providers("provider google\nclient-id two words\n", back, why));
    CHECK_FALSE(ip::parse_providers("socketley-idp-providers 2\n", back, why));
    ip::upstream half;
    half.name = "github";
    half.client_id = "x";
    CHECK(ip::upstream_problem(half).find("--secret-file") != std::string::npos);
    // Plain http only to this machine.
    ip::upstream plain = g;
    plain.issuer = "http://accounts.example.com";
    CHECK_FALSE(ip::upstream_problem(plain).empty());
    plain.issuer = "http://127.0.0.1:9000";
    CHECK(ip::upstream_problem(plain).empty());
    plain.issuer = "http://127.0.0.1.evil.example";
    CHECK_FALSE(ip::upstream_problem(plain).empty());
    CHECK(ip::valid_provider_name("oidc:corp-1"));
    CHECK_FALSE(ip::valid_provider_name("oidc:"));
    CHECK_FALSE(ip::valid_provider_name("oidc:Corp"));
    CHECK_FALSE(ip::valid_provider_name("phone"));
    CHECK(ip::callback_url("https://auth.example.com", "google") == "https://auth.example.com/callback/google");
}

TEST_CASE("GitHub, Discord and Apple: who they say signed in")
{
    ip::upstream_identity id;
    std::string why;
    REQUIRE(ip::github_user(R"({"id":583231,"login":"Octo-Cat","name":"The Octocat","email":null})", id, why));
    CHECK(id.sub == "583231");
    ip::github_emails(R"([{"email":"o@x.org","primary":true,"verified":false},{"email":"p@x.org","primary":false,"verified":true}])", id);
    CHECK(id.email == "p@x.org");
    CHECK(id.email_verified);
    ip::upstream_identity none;
    ip::github_emails(R"([{"email":"o@x.org","primary":true,"verified":false}])", none);
    CHECK_FALSE(none.email_verified);
    CHECK_FALSE(ip::github_user(R"({"login":"x"})", id, why));

    ip::upstream_identity d;
    REQUIRE(ip::discord_user(R"({"id":"80351110224678912","username":"nelly","global_name":"Nelly","email":"n@x.org","verified":true})", d, why));
    CHECK(d.sub == "80351110224678912");
    CHECK(d.email_verified);
    ip::upstream_identity d2;
    REQUIRE(ip::discord_user(R"({"id":"1","username":"u","email":"n@x.org","verified":false})", d2, why));
    CHECK_FALSE(d2.email_verified);

    CHECK(ip::apple_user_name(R"({"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"x@privaterelay.appleid.com"})") ==
          "Ada Lovelace");
    CHECK(ip::apple_user_name("not json").empty());

    std::string access, idt;
    CHECK(ip::token_answer(R"({"access_token":"a","token_type":"Bearer","id_token":"i"})", access, idt, why));
    CHECK(access == "a");
    CHECK(idt == "i");
    CHECK_FALSE(ip::token_answer(R"({"error":"invalid_grant"})", access, idt, why));
}

TEST_CASE("Steam: an OpenID 2.0 assertion and each of its defects")
{
    const std::string ep = "https://steamcommunity.com/openid/login";
    const std::string prefix = "https://steamcommunity.com/openid/id/";
    const std::string back = "https://auth.example.com/callback/steam?state=0.ab";
    ip::params p{{"openid.ns", "http://specs.openid.net/auth/2.0"},
                 {"openid.mode", "id_res"},
                 {"openid.op_endpoint", ep},
                 {"openid.claimed_id", prefix + "76561197960435530"},
                 {"openid.identity", prefix + "76561197960435530"},
                 {"openid.return_to", back},
                 {"openid.response_nonce", "2026-12-14T10:00:00Zabc"},
                 {"openid.assoc_handle", "1234567890"},
                 {"openid.signed", "signed,op_endpoint,claimed_id,identity,return_to,response_nonce,assoc_handle"},
                 {"openid.sig", "c2ln"}};
    std::string id, why;
    REQUIRE_MESSAGE(ip::openid_response(p, back, ep, prefix, id, why), why);
    CHECK(id == "76561197960435530");
    const auto with = [&](std::string_view k, std::string_view v) {
        ip::params q = p;
        for (auto& kv : q)
            if (kv.first == k)
                kv.second = v;
        return q;
    };
    CHECK_FALSE(ip::openid_response(with("openid.return_to", "https://evil.example/callback/steam?state=0.ab"), back, ep, prefix, id, why));
    CHECK_FALSE(ip::openid_response(with("openid.op_endpoint", "https://evil.example/openid/login"), back, ep, prefix, id, why));
    CHECK_FALSE(ip::openid_response(with("openid.claimed_id", "https://evil.example/openid/id/76561197960435530"), back, ep, prefix, id, why));
    CHECK_FALSE(ip::openid_response(with("openid.claimed_id", prefix + "7656119796043553"), back, ep, prefix, id, why));
    CHECK_FALSE(ip::openid_response(with("openid.signed", "op_endpoint,identity,return_to"), back, ep, prefix, id, why));
    CHECK_FALSE(ip::openid_response(with("openid.mode", "cancel"), back, ep, prefix, id, why));
    const std::string body = ip::openid_check_body(p);
    CHECK(body.find("openid.mode=check_authentication") != std::string::npos);
    CHECK(ip::openid_valid("ns:http://specs.openid.net/auth/2.0\nis_valid:true\n"));
    CHECK_FALSE(ip::openid_valid("ns:http://specs.openid.net/auth/2.0\nis_valid:false\n"));
    CHECK_FALSE(ip::openid_valid("is_valid:truex\n"));
    const std::string url = ip::openid_login_url(ep, back, "https://auth.example.com/");
    CHECK(url.starts_with(ep + "?"));
    CHECK(url.find("checkid_setup") != std::string::npos);
}

TEST_CASE("Apple's client secret: an ES256 JWT of the team, for the client")
{
    EVP_PKEY* k = p256();
    REQUIRE(k);
    BIO* b = BIO_new(BIO_s_mem());
    REQUIRE(PEM_write_bio_PrivateKey(b, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    char* data = nullptr;
    const long n = BIO_get_mem_data(b, &data);
    ip::upstream u;
    u.name = "apple";
    u.client_id = "com.example.web";
    u.team_id = "TEAM123456";
    u.key_id = "KEY1234567";
    u.key.assign(data, static_cast<size_t>(n));
    BIO_free(b);
    std::string why;
    const std::string secret = ip::apple_client_secret(u, "https://appleid.apple.com", now_s, why);
    REQUIRE_MESSAGE(!secret.empty(), why);
    const auto keys = keys_of(jwks_of(k, "KEY1234567"));
    oidc::token_rules r;
    r.issuer = "TEAM123456";
    r.audiences = {"https://appleid.apple.com"};
    oidc::verified_token t;
    CHECK_MESSAGE(oidc::verify(r, keys, secret, now_s, t, why), why);
    CHECK(t.subject == "com.example.web");
    u.key = "not a key";
    CHECK(ip::apple_client_secret(u, "https://appleid.apple.com", now_s, why).empty());
    EVP_PKEY_free(k);
}

TEST_CASE("a new account's username: from the provider's, never a reserved one")
{
    ip::upstream_identity id;
    id.username = "Octo-Cat";
    CHECK(ip::username_base(id) == "octo-cat");
    id.username.clear();
    id.email = "Ada.Lovelace+x@example.com";
    CHECK(ip::username_base(id) == "ada.lovelacex");
    id.email = "postmaster@example.com";
    CHECK(ip::username_base(id).empty());
    id.email.clear();
    id.name = "Ada Lovelace";
    CHECK(ip::username_base(id) == "ada.lovelace");
    CHECK(ip::reserved_username("root"));
    CHECK(ip::reserved_username("admin"));
    CHECK_FALSE(ip::reserved_username("ada"));
}
