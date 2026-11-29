#include "my_auth.h"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include "../crypto/mac.h"
#include "../util/random_id.h"

namespace socketley::sql::my::auth
{

namespace
{

std::string sha1(std::string_view a, std::string_view b = {})
{
    std::string m;
    m.reserve(a.size() + b.size());
    m.append(a).append(b);
    std::string d = crypto::digest(EVP_sha1(), m);
    OPENSSL_cleanse(m.data(), m.size());
    return d;
}

std::string sha256(std::string_view a, std::string_view b = {})
{
    std::string m;
    m.reserve(a.size() + b.size());
    m.append(a).append(b);
    std::string d = crypto::digest(EVP_sha256(), m);
    OPENSSL_cleanse(m.data(), m.size());
    return d;
}

void wipe(std::string& s)
{
    OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}

// `a` XOR `b`, both the same length.
std::string xored(std::string_view a, std::string_view b)
{
    std::string out(a.size(), '\0');
    for (size_t i = 0; i < a.size(); ++i)
        out[i] = static_cast<char>(a[i] ^ b[i]);
    return out;
}

// The password with its NUL, each byte XORed with the nonce's byte at its place modulo the nonce's length.
std::string masked(std::string_view password, std::string_view nonce)
{
    std::string m(password);
    m += '\0';
    if (!nonce.empty())
        for (size_t i = 0; i < m.size(); ++i)
            m[i] = static_cast<char>(m[i] ^ nonce[i % nonce.size()]);
    return m;
}

struct pkey_free
{
    void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); }
};
struct ctx_free
{
    void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); }
};
struct bio_free
{
    void operator()(BIO* b) const { BIO_free(b); }
};

std::string public_pem_of(EVP_PKEY* k)
{
    std::unique_ptr<BIO, bio_free> b(BIO_new(BIO_s_mem()));
    if (!b || PEM_write_bio_PUBKEY(b.get(), k) != 1)
        return {};
    char* p = nullptr;
    const long n = BIO_get_mem_data(b.get(), &p);
    return n > 0 ? std::string(p, static_cast<size_t>(n)) : std::string();
}

bool rsa_oaep(EVP_PKEY* k, bool encrypt, std::string_view in, std::string& out)
{
    std::unique_ptr<EVP_PKEY_CTX, ctx_free> c(EVP_PKEY_CTX_new(k, nullptr));
    if (!c || (encrypt ? EVP_PKEY_encrypt_init(c.get()) : EVP_PKEY_decrypt_init(c.get())) != 1 ||
        EVP_PKEY_CTX_set_rsa_padding(c.get(), RSA_PKCS1_OAEP_PADDING) != 1)
        return false;
    const auto* src = reinterpret_cast<const unsigned char*>(in.data());
    size_t n = 0;
    if ((encrypt ? EVP_PKEY_encrypt(c.get(), nullptr, &n, src, in.size())
                 : EVP_PKEY_decrypt(c.get(), nullptr, &n, src, in.size())) != 1)
        return false;
    out.assign(n, '\0');
    auto* dst = reinterpret_cast<unsigned char*>(out.data());
    if ((encrypt ? EVP_PKEY_encrypt(c.get(), dst, &n, src, in.size())
                 : EVP_PKEY_decrypt(c.get(), dst, &n, src, in.size())) != 1)
    {
        wipe(out);
        return false;
    }
    out.resize(n);
    return true;
}

}   // namespace

std::string make_nonce()
{
    unsigned char b[nonce_bytes];
    if (!random_bytes(b, sizeof b))
        return {};
    std::string out(nonce_bytes, '\0');
    for (size_t i = 0; i < nonce_bytes; ++i)
    {
        // Seven bits, as MySQL's generate_user_salt, with NUL and '$' moved off since the greeting ends on a NUL.
        unsigned char c = b[i] & 0x7f;
        if (c == '\0' || c == '$')
            ++c;
        out[i] = static_cast<char>(c);
    }
    return out;
}

std::string native_scramble(std::string_view password, std::string_view nonce)
{
    if (password.empty())
        return {};
    std::string s1 = sha1(password);
    const std::string s2 = sha1(s1);
    const std::string s3 = sha1(nonce.substr(0, nonce_bytes), s2);
    std::string out = xored(s1, s3);
    wipe(s1);
    return out;
}

std::string native_verifier(std::string_view password)
{
    std::string s1 = sha1(password);
    std::string out = sha1(s1);
    wipe(s1);
    return out;
}

bool native_check(std::string_view verifier, std::string_view nonce, std::string_view scramble)
{
    if (verifier.size() != 20 || scramble.size() != 20)
        return false;
    const std::string s3 = sha1(nonce.substr(0, nonce_bytes), verifier);
    std::string s1 = xored(scramble, s3);
    const bool ok = crypto::secure_equal(sha1(s1), verifier);
    wipe(s1);
    return ok;
}

std::string sha2_scramble(std::string_view password, std::string_view nonce)
{
    if (password.empty())
        return {};
    std::string m1 = sha256(password);
    const std::string m2 = sha256(m1);
    const std::string m3 = sha256(m2, nonce.substr(0, nonce_bytes));
    std::string out = xored(m1, m3);
    wipe(m1);
    return out;
}

std::string sha2_verifier(std::string_view password)
{
    std::string m1 = sha256(password);
    std::string out = sha256(m1);
    wipe(m1);
    return out;
}

bool sha2_check(std::string_view verifier, std::string_view nonce, std::string_view scramble)
{
    if (verifier.size() != 32 || scramble.size() != 32)
        return false;
    const std::string m3 = sha256(verifier, nonce.substr(0, nonce_bytes));
    std::string m1 = xored(scramble, m3);
    const bool ok = crypto::secure_equal(sha256(m1), verifier);
    wipe(m1);
    return ok;
}

std::string clear_text(std::string_view password)
{
    std::string out(password);
    out += '\0';
    return out;
}

bool from_clear_text(std::string_view data, std::string& password)
{
    if (!data.empty() && data.back() == '\0')
        data.remove_suffix(1);
    if (data.find('\0') != std::string_view::npos)
        return false;
    password.assign(data);
    return true;
}

// ---- RSA ----

struct rsa_key::impl
{
    std::unique_ptr<EVP_PKEY, pkey_free> key;
};

rsa_key::rsa_key() : m(std::make_unique<impl>()) {}
rsa_key::~rsa_key() = default;
rsa_key::rsa_key(rsa_key&&) noexcept = default;
rsa_key& rsa_key::operator=(rsa_key&&) noexcept = default;

bool rsa_key::generate(std::string& why)
{
    m->key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048)));
    if (!m->key)
    {
        why = "no RSA key could be made";
        return false;
    }
    m_public = public_pem_of(m->key.get());
    return !m_public.empty();
}

bool rsa_key::load(std::string_view pem, std::string& why)
{
    std::unique_ptr<BIO, bio_free> b(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    EVP_PKEY* k = b ? PEM_read_bio_PrivateKey(b.get(), nullptr, nullptr, nullptr) : nullptr;
    if (!k || EVP_PKEY_base_id(k) != EVP_PKEY_RSA)
    {
        EVP_PKEY_free(k);
        why = "the key is no RSA private key in PEM";
        return false;
    }
    m->key.reset(k);
    m_public = public_pem_of(k);
    return !m_public.empty();
}

std::string rsa_key::private_pem() const
{
    if (!m->key)
        return {};
    std::unique_ptr<BIO, bio_free> b(BIO_new(BIO_s_mem()));
    if (!b || PEM_write_bio_PrivateKey(b.get(), m->key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        return {};
    char* p = nullptr;
    const long n = BIO_get_mem_data(b.get(), &p);
    return n > 0 ? std::string(p, static_cast<size_t>(n)) : std::string();
}

bool rsa_key::decrypt_password(std::string_view cipher, std::string_view nonce, std::string& password) const
{
    std::string plain;
    if (!m->key || nonce.empty() || !rsa_oaep(m->key.get(), false, cipher, plain))
        return false;
    for (size_t i = 0; i < plain.size(); ++i)
        plain[i] = static_cast<char>(plain[i] ^ nonce[i % nonce.size()]);
    const bool ok = from_clear_text(plain, password);
    wipe(plain);
    return ok;
}

bool encrypt_password(std::string_view public_pem, std::string_view password, std::string_view nonce,
                      std::string& cipher, std::string& why)
{
    std::unique_ptr<BIO, bio_free> b(BIO_new_mem_buf(public_pem.data(), static_cast<int>(public_pem.size())));
    std::unique_ptr<EVP_PKEY, pkey_free> k(b ? PEM_read_bio_PUBKEY(b.get(), nullptr, nullptr, nullptr) : nullptr);
    if (!k || EVP_PKEY_base_id(k.get()) != EVP_PKEY_RSA)
    {
        why = "the server's public key is no RSA key in PEM";
        return false;
    }
    std::string m = masked(password, nonce);
    const bool ok = rsa_oaep(k.get(), true, m, cipher);
    wipe(m);
    if (!ok)
        why = "the password is too long for the server's RSA key";
    return ok;
}

// ---- caching_sha2_password, the server's side ----

sha2_server::sha2_server(std::string_view nonce, bool secure, const rsa_key* key)
    : m_nonce(nonce), m_secure(secure), m_key(key)
{
}

sha2_server::~sha2_server() { wipe(m_password); }

sha2_server::next sha2_server::first(std::string_view scramble, const std::string* cached)
{
    if (scramble.empty())
    {
        m_empty = true;
        return next::check;
    }
    if (scramble.size() != 32)
        return next::refuse;
    if (cached && sha2_check(*cached, m_nonce, scramble))
        return next::fast_ok;
    // No cached verifier, or one that does not match: a password changed since is checked in full too.
    if (!m_secure && !m_key)
        return next::refuse;
    m_full = true;
    return next::full;
}

sha2_server::next sha2_server::more(std::string_view data)
{
    if (!m_full)
        return next::refuse;
    if (m_secure)
    {
        // A Unix socket or TLS: the password comes in clear.
        if (!from_clear_text(data, m_password) || m_password.empty())
            return next::refuse;
        m_full = false;
        return next::check;
    }
    if (data.size() == 1 && data[0] == sha2_request_key && m_key && !m_key_sent)
    {
        m_key_sent = true;
        return next::key;
    }
    if (!m_key || !m_key_sent || !m_key->decrypt_password(data, m_nonce, m_password) || m_password.empty())
        return next::refuse;
    m_full = false;
    return next::check;
}

// ---- The client's side ----

client::client(std::string_view password, bool secure, std::string_view server_key)
    : m_password(password), m_secure(secure), m_key(server_key)
{
}

client::~client() { wipe(m_password); }

bool client::start(std::string_view plugin, std::string_view nonce, std::string& data, std::string& why)
{
    m_plugin.assign(plugin);
    m_nonce.assign(nonce.substr(0, nonce_bytes));
    m_asked_key = false;
    data.clear();
    if (plugin == native_password)
        data = native_scramble(m_password, m_nonce);
    else if (plugin == caching_sha2_password)
        data = sha2_scramble(m_password, m_nonce);
    else if (plugin == clear_password)
    {
        if (!m_secure)
        {
            why = "the server asks for the password in clear over a connection that is not encrypted";
            return false;
        }
        data = clear_text(m_password);
    }
    else if (plugin == sha256_password)
    {
        if (m_password.empty())
            data.assign(1, '\0');
        else if (m_secure)
            data = clear_text(m_password);
        else if (!m_key.empty())
            return encrypt_password(m_key, m_password, m_nonce, data, why);
        else
        {
            m_asked_key = true;
            data.assign(1, sha256_request_key);
        }
    }
    else
    {
        why = "the server asks for the sign-in plugin " + std::string(plugin) + ", which is not spoken";
        return false;
    }
    return true;
}

client::next client::more(std::string_view data, std::string& reply, std::string& why)
{
    reply.clear();
    if (m_plugin == caching_sha2_password && data.size() == 1 && data[0] == sha2_fast_ok)
        return next::wait;
    if (m_plugin == caching_sha2_password && data.size() == 1 && data[0] == sha2_full)
    {
        if (m_secure)
        {
            reply = clear_text(m_password);
            return next::send;
        }
        if (!m_key.empty())
            return encrypt_password(m_key, m_password, m_nonce, reply, why) ? next::send : next::fail;
        m_asked_key = true;
        reply.assign(1, sha2_request_key);
        return next::send;
    }
    if (m_asked_key && (m_plugin == caching_sha2_password || m_plugin == sha256_password))
    {
        // The key the server sent unasked is never taken: only the one it sends after the client asked.
        m_asked_key = false;
        m_key.assign(data);
        return encrypt_password(m_key, m_password, m_nonce, reply, why) ? next::send : next::fail;
    }
    why = "the server sent sign-in data the plugin " + m_plugin + " does not expect";
    return next::fail;
}

}   // namespace socketley::sql::my::auth
