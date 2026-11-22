#include "sasl.h"

#include <charconv>

#include "mac.h"
#include "../util/base64.h"
#include "../util/random_id.h"

namespace socketley::sasl
{

plain_result read_plain(std::string_view msg, plain_message& out)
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

bool parse_plain(std::string_view msg, plain_message& out)
{
    return read_plain(msg, out) == plain_result::ok && !out.secret.empty();
}

bool scram_hash_of(std::string_view mechanism, scram_hash& out)
{
    if (mechanism == "SCRAM-SHA-256")
        out = scram_hash::sha256;
    else if (mechanism == "SCRAM-SHA-512")
        out = scram_hash::sha512;
    else
        return false;
    return true;
}

namespace
{
const EVP_MD* md_of(scram_hash h) { return h == scram_hash::sha256 ? EVP_sha256() : EVP_sha512(); }
size_t size_of(scram_hash h) { return h == scram_hash::sha256 ? 32 : 64; }

// The value of attribute `name` ("r", "s", ...) among the comma-separated attributes, empty when absent.
std::string_view attr(std::string_view msg, char name, bool& found)
{
    found = false;
    while (!msg.empty())
    {
        const size_t comma = msg.find(',');
        const std::string_view a = msg.substr(0, comma);
        if (a.size() >= 2 && a[0] == name && a[1] == '=')
        {
            found = true;
            return a.substr(2);
        }
        if (comma == std::string_view::npos)
            break;
        msg.remove_prefix(comma + 1);
    }
    return {};
}

// A saslname with =2C and =3D for ',' and '='; false for any other escape.
bool unescape(std::string_view in, std::string& out)
{
    out.clear();
    for (size_t i = 0; i < in.size(); ++i)
    {
        if (in[i] == ',')
            return false;
        if (in[i] != '=')
        {
            out += in[i];
            continue;
        }
        if (in.substr(i, 3) == "=2C")
            out += ',';
        else if (in.substr(i, 3) == "=3D")
            out += '=';
        else
            return false;
        i += 2;
    }
    return !out.empty();
}

std::string xor_of(std::string_view a, std::string_view b)
{
    std::string out(a);
    for (size_t i = 0; i < out.size() && i < b.size(); ++i)
        out[i] = static_cast<char>(out[i] ^ b[i]);
    return out;
}
}   // namespace

scram_credential scram_make(scram_hash h, std::string_view password, std::string_view salt, int iterations)
{
    const EVP_MD* md = md_of(h);
    scram_credential c;
    c.salt = std::string(salt);
    c.iterations = iterations;
    const std::string salted = crypto::pbkdf2(md, password, salt, iterations, size_of(h));
    if (salted.empty())
        return c;
    return scram_from_salted(h, salted, salt, iterations);
}

scram_credential scram_from_salted(scram_hash h, std::string_view salted, std::string_view salt, int iterations)
{
    const EVP_MD* md = md_of(h);
    scram_credential c;
    c.salt = std::string(salt);
    c.iterations = iterations;
    c.stored_key = crypto::digest(md, crypto::hmac(md, salted, "Client Key"));
    c.server_key = crypto::hmac(md, salted, "Server Key");
    return c;
}

std::string scram_text(const scram_credential& c)
{
    return "salt=" + socketley::base64::encode(c.salt) + ",stored_key=" + socketley::base64::encode(c.stored_key) +
           ",server_key=" + socketley::base64::encode(c.server_key) + ",iterations=" + std::to_string(c.iterations);
}

bool scram_parse(std::string_view text, scram_credential& out)
{
    out = {};
    bool have[4] = {};
    while (!text.empty())
    {
        const size_t comma = text.find(',');
        const std::string_view kv = text.substr(0, comma);
        const size_t eq = kv.find('=');
        if (eq == std::string_view::npos)
            return false;
        const std::string_view k = kv.substr(0, eq), v = kv.substr(eq + 1);
        if (k == "salt")
            have[0] = socketley::base64::decode(v, out.salt);
        else if (k == "stored_key")
            have[1] = socketley::base64::decode(v, out.stored_key);
        else if (k == "server_key")
            have[2] = socketley::base64::decode(v, out.server_key);
        else if (k == "iterations")
        {
            auto [p, ec] = std::from_chars(v.data(), v.data() + v.size(), out.iterations);
            have[3] = ec == std::errc() && p == v.data() + v.size() && out.iterations >= 4096;
        }
        if (comma == std::string_view::npos)
            break;
        text.remove_prefix(comma + 1);
    }
    return have[0] && have[1] && have[2] && have[3] && !out.stored_key.empty() && !out.server_key.empty();
}

scram_credential scram_server::stand_in(scram_hash h, std::string_view secret, std::string_view user)
{
    const EVP_MD* md = md_of(h);
    scram_credential c;
    c.salt = crypto::hmac(md, secret, std::string("salt:") + std::string(user)).substr(0, 16);
    c.iterations = 4096;
    c.stored_key = crypto::hmac(md, secret, std::string("stored:") + std::string(user));
    c.server_key = crypto::hmac(md, secret, std::string("server:") + std::string(user));
    return c;
}

bool scram_server::client_first(std::string_view msg, std::string& user, std::string& why)
{
    if (m_started)
    {
        why = "a second client-first-message";
        return false;
    }
    m_started = true;
    // gs2-header: "n," or "y," (no binding), then an optional "a=authzid", then ','.
    if (msg.size() < 3 || (msg[0] != 'n' && msg[0] != 'y') || msg[1] != ',')
    {
        why = msg.starts_with("p=") ? "channel binding is not offered" : "not a client-first-message";
        return false;
    }
    const size_t end = msg.find(',', 2);
    if (end == std::string_view::npos)
    {
        why = "not a client-first-message";
        return false;
    }
    m_gs2 = std::string(msg.substr(0, end + 1));
    const std::string_view authz = msg.substr(2, end - 2);
    m_client_first_bare = std::string(msg.substr(end + 1));
    bool found = false;
    const std::string_view name = attr(m_client_first_bare, 'n', found);
    if (!found || !unescape(name, m_user) || !m_client_first_bare.starts_with("n="))
    {
        why = "the client-first-message names no user";
        return false;
    }
    std::string az;
    if (!authz.empty() && (!authz.starts_with("a=") || !unescape(authz.substr(2), az) || az != m_user))
    {
        why = "an authorization identity other than the user";
        return false;
    }
    const std::string_view nonce = attr(m_client_first_bare, 'r', found);
    if (!found || nonce.empty())
    {
        why = "the client-first-message has no nonce";
        return false;
    }
    m_nonce = std::string(nonce);
    user = m_user;
    return true;
}

std::string scram_server::server_first(const scram_credential& c, std::string_view nonce)
{
    m_cred = c;
    m_nonce += nonce.empty() ? socketley::random_b64url(18) : std::string(nonce);
    m_server_first = "r=" + m_nonce + ",s=" + socketley::base64::encode(c.salt) + ",i=" + std::to_string(c.iterations);
    return m_server_first;
}

bool scram_server::client_final(std::string_view msg, std::string& server_final, std::string& why)
{
    server_final = "e=other-error";
    if (m_server_first.empty())
    {
        why = "a client-final-message before the server-first-message";
        return false;
    }
    const size_t p = msg.rfind(",p=");
    if (p == std::string_view::npos)
    {
        why = "the client-final-message carries no proof";
        return false;
    }
    const std::string_view without_proof = msg.substr(0, p);
    bool found = false;
    const std::string_view binding = attr(without_proof, 'c', found);
    std::string gs2;
    if (!found || !socketley::base64::decode(binding, gs2) || gs2 != m_gs2)
    {
        why = "the channel binding is not the header the exchange began with";
        server_final = "e=channel-bindings-dont-match";
        return false;
    }
    // librdkafka writes its own nonce again before the server's, and Kafka takes any nonce that ends in the server's.
    if (!attr(without_proof, 'r', found).ends_with(m_nonce) || !found)
    {
        why = "the nonce is not the exchange's";
        return false;
    }
    std::string proof;
    if (!socketley::base64::decode(msg.substr(p + 3), proof) || proof.size() != size_of(m_hash))
    {
        why = "the proof is not one";
        return false;
    }
    const EVP_MD* md = md_of(m_hash);
    const std::string auth = m_client_first_bare + "," + m_server_first + "," + std::string(without_proof);
    const std::string client_key = xor_of(proof, crypto::hmac(md, m_cred.stored_key, auth));
    if (!crypto::secure_equal(crypto::digest(md, client_key), m_cred.stored_key))
    {
        why = "the password is not the user's";
        server_final = "e=invalid-proof";
        return false;
    }
    server_final = "v=" + socketley::base64::encode(crypto::hmac(md, m_cred.server_key, auth));
    return true;
}

}   // namespace socketley::sasl
