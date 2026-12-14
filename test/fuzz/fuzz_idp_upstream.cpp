// Fuzz target: what another provider, or a stranger posing as one, sends an idp signing in through it -- a discovery
// document, Steam's OpenID 2.0 assertion, Apple's form_post and the `user` it carries, a token endpoint's answer,
// GitHub's and Discord's profiles -- and the providers file `provider import` reads (runtime/idp/idp_upstream).
//
// The first byte picks what the rest is; the last choice mutates a real ID token of a fixed key.
//
// Properties checked, beyond "did it crash":
//   * a discovery document taken names the issuer asked (or its {tenantid} template on the same host), and every
//     endpoint it gives is https or on the issuer's own scheme and host;
//   * a providers file taken is written back and read again to the same providers, secrets and all;
//   * a Steam assertion taken is of the endpoint and return address asked, its claimed id 17 digits under the prefix;
//   * a profile taken has an id, and a GitHub id only digits;
//   * an ID token whose bytes the input changed is never taken, and the unchanged one always is.

#include "fuzz_common.h"
#include "runtime/idp/idp_logic.h"
#include "runtime/idp/idp_upstream.h"
#include "shared/crypto/jws.h"
#include "shared/crypto/jwt_verify.h"
#include "shared/crypto/oidc_token.h"
#include "shared/json/json_doc.h"

#include <openssl/evp.h>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace ip = socketley::idp;

namespace
{

const std::string asked = "https://accounts.example.com";
const std::string ep = "https://steamcommunity.com/openid/login";
const std::string id_prefix = "https://steamcommunity.com/openid/id/";
const std::string return_to = "https://auth.example.com/callback/steam?state=0.ab";
constexpr int64_t now_s = 1'800'000'000;

bool same_origin(std::string_view a, std::string_view b)
{
    const auto origin = [](std::string_view u) {
        const size_t s = u.find("://");
        if (s == std::string_view::npos)
            return std::string_view{};
        const size_t slash = u.find('/', s + 3);
        return u.substr(0, slash);
    };
    return !origin(a).empty() && origin(a) == origin(b);
}

bool endpoint_ok(std::string_view e)
{
    return e.empty() || e.starts_with("https://") || same_origin(e, asked);
}

// A P-256 key of the run's, and a token it signed.
struct token_maker
{
    EVP_PKEY* key{nullptr};
    socketley::jwt::jwks_keys keys;
    std::string token;

    token_maker()
    {
        key = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
        std::string jwk = socketley::jws::jwk_of(key);
        jwk.insert(1, "\"kid\":\"k1\",");
        std::string why;
        socketley::jwt::parse_jwks("{\"keys\":[" + jwk + "]}", keys, why);
        token = socketley::jws::compact(key, R"({"alg":"ES256","kid":"k1"})",
                                        R"({"iss":"https://accounts.example.com","aud":"c","sub":"s","iat":1800000000,"exp":1800000600,"nonce":"n"})");
    }
};

bool verifies(const token_maker& t, std::string_view tok)
{
    socketley::oidc::token_rules r;
    r.issuer = asked;
    r.audiences = {"c"};
    socketley::oidc::verified_token out;
    std::string why;
    return socketley::oidc::verify(r, t.keys, tok, now_s, out, why, [](const socketley::json::jvalue& b, std::string& w) {
        if (socketley::json::string_of(b, "nonce") != "n")
        {
            w = "nonce";
            return false;
        }
        return true;
    });
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    const int choice = data[0] % 6;
    const std::string_view in(reinterpret_cast<const char*>(data + 1), size - 1);
    std::string why;
    switch (choice)
    {
        case 0:
        {
            ip::upstream_discovery d;
            if (ip::parse_discovery(in, asked, d, why))
            {
                FUZZ_CHECK(d.issuer == asked || (d.tenant_issuer && same_origin(d.issuer, asked) &&
                                                 d.issuer.find("{tenantid}") != std::string::npos), "idp upstream property at line 110");
                FUZZ_CHECK(!d.authorization_endpoint.empty() && !d.token_endpoint.empty() && !d.jwks_uri.empty(), "idp upstream property at line 112");
                FUZZ_CHECK(endpoint_ok(d.authorization_endpoint) && endpoint_ok(d.token_endpoint) &&
                           endpoint_ok(d.jwks_uri) && endpoint_ok(d.userinfo_endpoint), "idp upstream property at line 113");
            }
            break;
        }
        case 1:
        {
            std::vector<ip::upstream> list, again;
            if (ip::parse_providers(in, list, why))
            {
                const std::string text = ip::providers_text(list, true);
                FUZZ_CHECK(ip::parse_providers(text, again, why), "idp upstream property at line 124");
                FUZZ_CHECK(again.size() == list.size(), "idp upstream property at line 125");
                for (size_t i = 0; i < list.size() && i < again.size(); ++i)
                {
                    FUZZ_CHECK(again[i].name == list[i].name && again[i].secret == list[i].secret &&
                               again[i].key == list[i].key && again[i].client_id == list[i].client_id &&
                               again[i].signup == list[i].signup && again[i].issuer == list[i].issuer, "idp upstream property at line 128");
                    (void)ip::upstream_problem(list[i]);
                }
            }
            break;
        }
        case 2:
        {
            const ip::params p = ip::parse_form(in);
            std::string steam_id;
            if (ip::openid_response(p, return_to, ep, id_prefix, steam_id, why))
            {
                FUZZ_CHECK(steam_id.size() == 17 &&
                           std::all_of(steam_id.begin(), steam_id.end(), [](char c) { return c >= '0' && c <= '9'; }), "idp upstream property at line 142");
                FUZZ_CHECK(ip::param(p, "openid.return_to") == return_to && ip::param(p, "openid.op_endpoint") == ep, "idp upstream property at line 144");
                FUZZ_CHECK(ip::param(p, "openid.claimed_id") == id_prefix + steam_id, "idp upstream property at line 145");
            }
            (void)ip::openid_check_body(p);
            (void)ip::openid_valid(in);
            break;
        }
        case 3:
        {
            // Apple's form_post: the code, the state and the user's JSON, as a form.
            const ip::params p = ip::parse_form(in);
            (void)ip::apple_user_name(ip::param(p, "user"));
            (void)ip::apple_user_name(in);
            std::string access, id_token;
            if (ip::token_answer(in, access, id_token, why))
                FUZZ_CHECK(!access.empty() || !id_token.empty(), "idp upstream property at line 159");
            break;
        }
        case 4:
        {
            ip::upstream_identity id;
            if (ip::github_user(in, id, why))
            {
                FUZZ_CHECK(!id.sub.empty() && std::all_of(id.sub.begin(), id.sub.end(), [](char c) { return c >= '0' && c <= '9'; }), "idp upstream property at line 167");
                ip::github_emails(in, id);
                (void)ip::username_base(id);
            }
            ip::upstream_identity d;
            if (ip::discord_user(in, d, why))
            {
                FUZZ_CHECK(!d.sub.empty(), "idp upstream property at line 174");
                FUZZ_CHECK(!ip::reserved_username(ip::username_base(d)) || ip::username_base(d).empty(), "idp upstream property at line 175");
            }
            socketley::json::jvalue v;
            if (socketley::json::json_reader(in).document(v))
            {
                ip::upstream_identity c;
                ip::identity_from_claims(v, c);
            }
            break;
        }
        default:
        {
            static const token_maker t;
            FUZZ_CHECK(verifies(t, t.token), "idp upstream property at line 188");
            // The token with the input's bytes laid over it from the position the first byte gives.
            if (in.empty())
                break;
            std::string tok = t.token;
            const size_t at = static_cast<uint8_t>(in[0]) * tok.size() / 256;
            const std::string_view over = in.substr(1);
            for (size_t i = 0; i < over.size() && at + i < tok.size(); ++i)
                tok[at + i] = over[i];
            if (tok != t.token)
                FUZZ_CHECK(!verifies(t, tok), "idp upstream property at line 198");
            break;
        }
    }
    return 0;
}
