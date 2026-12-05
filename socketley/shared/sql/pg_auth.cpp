#include "pg_auth.h"

#include <charconv>

#include <openssl/crypto.h>

#include "pg_wire.h"
#include "../crypto/mac.h"
#include "../crypto/sasl_bearer.h"
#include "../util/base64.h"
#include "../util/hex.h"
#include "../util/byte_codec.h"
#include "../util/random_id.h"

namespace socketley::sql::pg
{

namespace
{
constexpr std::string_view scram_sha256 = "SCRAM-SHA-256";
constexpr std::string_view scram_sha256_plus = "SCRAM-SHA-256-PLUS";
constexpr std::string_view oauthbearer = "OAUTHBEARER";

void wipe(std::string& s)
{
    OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}

// A body that is one nul-ended string and nothing after it: PasswordMessage.
bool read_cstring(std::string_view body, std::string_view& out)
{
    if (body.empty() || body.back() != 0 || body.find('\0') != body.size() - 1)
        return false;
    out = body.substr(0, body.size() - 1);
    return true;
}

// SASLInitialResponse: the mechanism, nul-ended, then its data with a 4-byte length (-1 for none, which no SCRAM
// client sends).
struct sasl_initial
{
    std::string_view mechanism, data;
};
bool read_sasl_initial(std::string_view body, sasl_initial& out)
{
    const size_t nul = body.find('\0');
    if (nul == std::string_view::npos || nul == 0)
        return false;
    out.mechanism = body.substr(0, nul);
    uint32_t len = 0;
    if (!bytes::load_be32(body, nul + 1, len) || len > body.size() - nul - 5 || len != body.size() - nul - 5)
        return false;
    out.data = body.substr(nul + 5);
    return true;
}

// Whether an AuthenticationSASL list (each name nul-ended, then one more nul) names `mechanism`.
bool offers(std::string_view list, std::string_view mechanism)
{
    while (!list.empty())
    {
        const size_t nul = list.find('\0');
        if (nul == std::string_view::npos || nul == 0)
            return false;
        if (list.substr(0, nul) == mechanism)
            return true;
        list.remove_prefix(nul + 1);
    }
    return false;
}
}   // namespace

bool parse_verifier(std::string_view text, sasl::scram_credential& out)
{
    out = {};
    constexpr std::string_view head = "SCRAM-SHA-256$";
    if (!text.starts_with(head))
        return false;
    text.remove_prefix(head.size());
    const size_t colon = text.find(':'), dollar = text.find('$');
    if (colon == text.npos || dollar == text.npos || colon > dollar)
        return false;
    const std::string_view count = text.substr(0, colon), salt = text.substr(colon + 1, dollar - colon - 1);
    const std::string_view keys = text.substr(dollar + 1);
    const size_t k = keys.find(':');
    if (k == keys.npos)
        return false;
    int i = 0;
    const auto [p, ec] = std::from_chars(count.data(), count.data() + count.size(), i);
    if (ec != std::errc() || p != count.data() + count.size() || i < 1 || i > max_scram_iterations)
        return false;
    out.iterations = i;
    if (!base64::decode(salt, out.salt) || out.salt.empty() || !base64::decode(keys.substr(0, k), out.stored_key) ||
        !base64::decode(keys.substr(k + 1), out.server_key) || out.stored_key.size() != 32 ||
        out.server_key.size() != 32)
    {
        out = {};
        return false;
    }
    return true;
}

std::string make_verifier(std::string_view password, int iterations)
{
    std::string salt(16, '\0');
    if (iterations < 1 || iterations > max_scram_iterations || !random_bytes(salt.data(), salt.size()))
        return {};
    const sasl::scram_credential c = sasl::scram_make(sasl::scram_hash::sha256, password, salt, iterations);
    if (c.stored_key.empty() || c.server_key.empty())
        return {};
    return std::string(scram_sha256) + "$" + std::to_string(iterations) + ":" + base64::encode(c.salt) + "$" +
           base64::encode(c.stored_key) + ":" + base64::encode(c.server_key);
}

std::string md5_response(std::string_view user, std::string_view password, std::string_view salt4)
{
    std::string inner = crypto::md5(std::string(password) + std::string(user));
    std::string inner_hex = hex_encode(inner.data(), inner.size());
    wipe(inner);
    const std::string outer = crypto::md5(inner_hex + std::string(salt4));
    wipe(inner_hex);
    return "md5" + hex_encode(outer.data(), outer.size());
}

// ---- auth_server ----

void auth_server::start_scram(std::string user, const sasl::scram_credential& cred, std::string cbind,
                              std::string& out)
{
    m_user = std::move(user);
    m_cred = cred;
    m_cbind = std::move(cbind);
    m_phase = phase::sasl_initial;
    // Postgres lists -PLUS first when the connection can bind.
    if (m_cbind.empty())
        build_auth_sasl(out, scram_sha256);
    else
        build_auth_sasl(out, scram_sha256_plus, scram_sha256);
}

void auth_server::start_cleartext(std::string user, std::string& out)
{
    m_user = std::move(user);
    m_phase = phase::cleartext;
    build_auth_cleartext(out);
}

void auth_server::start_oauth(std::string user, std::string error_json, std::string& out)
{
    m_user = std::move(user);
    m_oauth_error = std::move(error_json);
    m_oauth = true;
    m_phase = phase::oauth_initial;
    build_auth_sasl(out, oauthbearer);
}

auth_server::step auth_server::refuse(std::string& out, bool protocol)
{
    m_phase = phase::done;
    wipe(m_password);
    if (m_oauth && !protocol)
    {
        build_error(out, "FATAL", sqlstate::invalid_authorization,
                    "OAuth bearer authentication failed for user \"" + m_user + "\"");
        return step::fail;
    }
    const std::string message =
        protocol ? "invalid authentication message" : "password authentication failed for user \"" + m_user + "\"";
    build_error(out, "FATAL", protocol ? sqlstate::protocol_violation : sqlstate::invalid_password, message);
    return step::fail;
}

auth_server::step auth_server::take(std::string_view body, std::string& out)
{
    switch (m_phase)
    {
    case phase::sasl_initial:
    {
        sasl_initial v;
        if (!read_sasl_initial(body, v))
        {
            m_why = "a malformed SASLInitialResponse";
            return refuse(out, true);
        }
        const bool plus = v.mechanism == scram_sha256_plus;
        if (!(v.mechanism == scram_sha256 || (plus && !m_cbind.empty())))
        {
            m_why = "the client chose a SASL mechanism it was not offered";
            return refuse(out, true);
        }
        m_plus = plus;
        m_scram.take_user(m_user);
        m_scram.bind_channel(m_cbind, plus);
        std::string named;
        if (!m_scram.client_first(v.data, named, m_why))
            return refuse(out, true);
        build_auth_sasl_continue(out, m_scram.server_first(m_cred));
        m_phase = phase::sasl_final;
        return step::more;
    }
    case phase::sasl_final:
    {
        std::string server_final;
        if (!m_scram.client_final(body, server_final, m_why))
            return refuse(out, server_final != "e=invalid-proof");
        build_auth_sasl_final(out, server_final);
        m_phase = phase::done;
        return step::ok;
    }
    case phase::cleartext:
    {
        std::string_view pw;
        if (!read_cstring(body, pw))
        {
            m_why = "a malformed PasswordMessage";
            return refuse(out, true);
        }
        if (pw.empty())
        {
            m_why = "an empty password";
            return refuse(out, false);
        }
        m_password = std::string(pw);
        m_phase = phase::checking;
        return step::check;
    }
    case phase::oauth_initial:
    {
        sasl_initial v;
        if (!read_sasl_initial(body, v) || v.mechanism != oauthbearer)
        {
            m_why = "a malformed SASLInitialResponse or a mechanism it was not offered";
            return refuse(out, true);
        }
        // gs2-header: no channel binding (n or y) and no authorization identity, then the key-value pairs.
        const std::string_view d = v.data;
        if (d.size() < 3 || (d[0] != 'n' && d[0] != 'y') || d[1] != ',')
        {
            m_why = "a malformed OAUTHBEARER gs2 header";
            return refuse(out, true);
        }
        if (d.substr(2, 2) == "a=")
        {
            m_why = "an authorization identity in OAUTHBEARER";
            return refuse(out, true);
        }
        std::string who, token;
        if (!socketley::sasl::parse_bearer("OAUTHBEARER", d, who, token))
        {
            // No token (libpq's discovery) or none of the Bearer form: where to get one.
            wipe(token);
            build_auth_sasl_continue(out, m_oauth_error);
            m_phase = phase::oauth_error;
            return step::more;
        }
        m_password = std::move(token);
        m_phase = phase::checking;
        return step::check;
    }
    case phase::oauth_error:
        // RFC 7628 3.2.3: the client ends a failed exchange with a lone kvsep.
        m_why = body == "\x01" ? "the OAuth token was refused or missing" : "no kvsep after the OAuth error";
        return refuse(out, body != "\x01");
    case phase::none:
    case phase::checking:
    case phase::done:
        break;
    }
    m_why = "a password message the exchange did not ask for";
    return refuse(out, true);
}

auth_server::step auth_server::finish(bool holds, std::string& out)
{
    if (m_phase != phase::checking)
    {
        m_why = "a verdict on no password";
        return refuse(out, true);
    }
    wipe(m_password);
    if (!holds && m_oauth)
    {
        build_auth_sasl_continue(out, m_oauth_error);
        m_phase = phase::oauth_error;
        return step::more;
    }
    if (!holds)
    {
        m_why = "the password is not the user's";
        return refuse(out, false);
    }
    m_phase = phase::done;
    return step::ok;
}

// ---- scram_client ----

scram_client::scram_client(std::string_view password, std::string_view cbind)
    : m_scram(std::make_unique<sasl::scram_client>(sasl::scram_hash::sha256, std::string(), std::string(password),
                                                   sasl::scram_limits{1, max_scram_iterations})),
      m_cbind(cbind)
{
}

scram_client::~scram_client() = default;

std::string_view scram_client::choose(std::string_view offered) const
{
    m_plus = !m_cbind.empty() && offers(offered, scram_sha256_plus);
    if (m_plus)
        return scram_sha256_plus;
    return offers(offered, scram_sha256) ? scram_sha256 : std::string_view{};
}

std::string scram_client::client_first()
{
    // As libpq: n= stays empty, the user is the startup's; "y" when it could bind and -PLUS was not offered.
    m_scram->bind_channel(m_cbind, m_plus);
    return m_scram->first();
}

bool scram_client::server_first(std::string_view msg, std::string& client_final, std::string& why)
{
    if (!m_scram->take_server_first(msg, why))
        return false;
    client_final = m_scram->client_final();
    if (client_final.empty())
    {
        why = "the SCRAM keys could not be derived";
        return false;
    }
    return true;
}

bool scram_client::server_final(std::string_view msg, std::string& why) { return m_scram->verify_server_final(msg, why); }

}   // namespace socketley::sql::pg
