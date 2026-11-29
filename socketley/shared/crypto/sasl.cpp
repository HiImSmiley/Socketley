#include "sasl.h"

#include <charconv>
#include <mutex>

#include "mac.h"
#include "../util/base64.h"
#include "../util/random_id.h"

namespace socketley::sasl
{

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
    // gs2-header: a channel binding flag ("n", "y" or "p=<type>"), an optional "a=authzid", each ended by ','.
    const size_t flag_end = msg.find(',');
    const size_t end = flag_end == std::string_view::npos ? flag_end : msg.find(',', flag_end + 1);
    if (end == std::string_view::npos)
    {
        why = "not a client-first-message";
        return false;
    }
    const std::string_view flag = msg.substr(0, flag_end);
    if (flag == "n")
    {
        if (m_plus)
        {
            why = "the -PLUS mechanism without a channel binding";
            return false;
        }
    }
    else if (flag == "y")
    {
        // The client could have bound and believes the server could not: someone took -PLUS out of the offer.
        if (m_plus || !m_binding.empty())
        {
            why = "the client could bind the channel the server offered";
            return false;
        }
    }
    else if (flag.starts_with("p="))
    {
        if (!m_plus || m_binding.empty() || flag.substr(2) != tls_server_end_point)
        {
            why = "channel binding is not offered";
            return false;
        }
        m_bound = true;
    }
    else
    {
        why = "not a client-first-message";
        return false;
    }
    m_gs2 = std::string(msg.substr(0, end + 1));
    const std::string_view authz = msg.substr(flag_end + 1, end - flag_end - 1);
    m_client_first_bare = std::string(msg.substr(end + 1));
    bool found = false;
    const std::string_view name = attr(m_client_first_bare, 'n', found);
    if (m_user_given)
    {
        if (!found || !m_client_first_bare.starts_with("n="))
        {
            why = "the client-first-message names no user";
            return false;
        }
        m_user = m_given_user;
    }
    else if (!found || !unescape(name, m_user) || !m_client_first_bare.starts_with("n="))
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

std::string_view scram_server::extension(std::string_view key) const
{
    const std::string_view bare(m_client_first_bare);
    for (size_t at = 0; at < bare.size();)
    {
        const size_t comma = std::min(bare.find(',', at), bare.size());
        const std::string_view a = bare.substr(at, comma - at);
        if (a.size() > key.size() && a.starts_with(key) && a[key.size()] == '=')
            return a.substr(key.size() + 1);
        at = comma + 1;
    }
    return {};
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
    if (!found || !socketley::base64::decode(binding, gs2) || gs2 != m_gs2 + (m_bound ? m_binding : std::string()))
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

namespace
{
// SCRAM's saslname: ',' and '=' escaped.
std::string escape(std::string_view s)
{
    std::string out;
    for (const char c : s)
        out += c == ',' ? std::string("=2C") : c == '=' ? std::string("=3D") : std::string(1, c);
    return out;
}

// A few derivations, since one process signs in to few servers under few passwords.
struct client_key_cache
{
    struct slot
    {
        scram_hash hash{scram_hash::sha256};
        int iterations{0};
        std::string password, salt;
        scram_client_keys keys;
    };
    std::mutex lock;
    slot slots[16];
    size_t next{0};

    slot* find(scram_hash h, std::string_view password, std::string_view salt, int iterations)
    {
        for (slot& e : slots)
            if (e.iterations == iterations && e.hash == h && e.salt == salt && crypto::secure_equal(e.password, password))
                return &e;
        return nullptr;
    }
};

client_key_cache& key_cache()
{
    static client_key_cache c;
    return c;
}

void wipe(std::string& s)
{
    OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}
}   // namespace

bool scram_client_keys_cached(scram_hash h, std::string_view password, std::string_view salt, int iterations)
{
    client_key_cache& c = key_cache();
    std::lock_guard g(c.lock);
    return c.find(h, password, salt, iterations) != nullptr;
}

scram_client_keys scram_client_keys_of(scram_hash h, std::string_view password, std::string_view salt, int iterations)
{
    client_key_cache& c = key_cache();
    {
        std::lock_guard g(c.lock);
        if (const auto* e = c.find(h, password, salt, iterations))
            return e->keys;
    }
    const EVP_MD* md = md_of(h);
    std::string salted = crypto::pbkdf2(md, password, salt, iterations, size_of(h));
    if (salted.empty())
        return {};
    scram_client_keys k{crypto::hmac(md, salted, "Client Key"), crypto::hmac(md, salted, "Server Key")};
    wipe(salted);
    if (k.client_key.empty() || k.server_key.empty())
        return {};
    std::lock_guard g(c.lock);
    client_key_cache::slot& e = c.slots[c.next++ % std::size(c.slots)];
    wipe(e.password);
    wipe(e.keys.client_key);
    wipe(e.keys.server_key);
    e = {h, iterations, std::string(password), std::string(salt), k};
    return k;
}

scram_client::scram_client(scram_hash h, std::string user, std::string password, scram_limits limits)
    : m_hash(h), m_limits(limits), m_user(std::move(user)), m_password(std::move(password))
{
}

scram_client::~scram_client() { wipe(m_password); }

void scram_client::bind_channel(std::string data, bool plus)
{
    m_binding = std::move(data);
    if (plus && !m_binding.empty())
        m_gs2 = "p=" + std::string(tls_server_end_point) + ",,";
    else
        m_gs2 = m_binding.empty() ? "n,," : "y,,";
}

std::string scram_client::first(std::string_view nonce)
{
    m_nonce = nonce.empty() ? socketley::random_b64url(18) : std::string(nonce);
    m_first_bare = "n=" + escape(m_user) + ",r=" + m_nonce;
    return m_gs2 + m_first_bare;
}

bool scram_client::take_server_first(std::string_view msg, std::string& why)
{
    why = "the server's SCRAM challenge does not read";
    if (m_nonce.empty() || !m_server_first.empty())
        return false;
    bool found = false;
    // RFC 5802 5.1: a mandatory extension (m=) this client does not know ends the exchange.
    if (msg.starts_with("m="))
        return false;
    const std::string_view nonce = attr(msg, 'r', found);
    if (!found || !nonce.starts_with(m_nonce) || nonce.size() <= m_nonce.size())
        return false;
    const std::string_view salt = attr(msg, 's', found);
    if (!found || !socketley::base64::decode(salt, m_salt) || m_salt.empty())
        return false;
    const std::string_view count = attr(msg, 'i', found);
    int i = 0;
    const auto [p, ec] = std::from_chars(count.data(), count.data() + count.size(), i);
    if (!found || ec != std::errc() || p != count.data() + count.size())
        return false;
    if (i < m_limits.min_iterations || i > m_limits.max_iterations)
    {
        why = "the server asks for " + std::to_string(i) + " SCRAM iterations, outside " +
              std::to_string(m_limits.min_iterations) + ".." + std::to_string(m_limits.max_iterations);
        return false;
    }
    m_iterations = i;
    m_server_nonce = std::string(nonce);
    m_server_first = std::string(msg);
    why.clear();
    return true;
}

std::string scram_client::client_final(const scram_client_keys* keys)
{
    if (m_server_first.empty())
        return {};
    scram_client_keys own;
    if (!keys)
    {
        own = scram_client_keys_of(m_hash, m_password, m_salt, m_iterations);
        keys = &own;
    }
    if (keys->client_key.size() != size_of(m_hash) || keys->server_key.size() != size_of(m_hash))
        return {};
    const EVP_MD* md = md_of(m_hash);
    const bool plus = m_gs2.starts_with("p=");
    const std::string without_proof =
        "c=" + socketley::base64::encode(m_gs2 + (plus ? m_binding : std::string())) + ",r=" + m_server_nonce;
    const std::string auth = m_first_bare + "," + m_server_first + "," + without_proof;
    std::string proof = xor_of(keys->client_key, crypto::hmac(md, crypto::digest(md, keys->client_key), auth));
    m_server_signature = crypto::hmac(md, keys->server_key, auth);
    std::string out = without_proof + ",p=" + socketley::base64::encode(proof);
    wipe(proof);
    wipe(own.client_key);
    wipe(own.server_key);
    return out;
}

bool scram_client::verify_server_final(std::string_view msg, std::string& why)
{
    bool found = false;
    const std::string_view error = attr(msg, 'e', found);
    if (found)
    {
        why = "the server refused the SCRAM proof: " + std::string(error);
        return false;
    }
    std::string got;
    if (m_server_signature.empty() || !socketley::base64::decode(attr(msg, 'v', found), got) || !found ||
        !crypto::secure_equal(got, m_server_signature))
    {
        why = "the server's SCRAM signature does not match: it is not the server the credentials are for";
        return false;
    }
    return true;
}

}   // namespace socketley::sasl
