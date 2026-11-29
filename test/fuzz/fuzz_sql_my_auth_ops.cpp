// Fuzz target: the sign-in plugins of socketley/shared/sql/my_auth.h -- what an unauthenticated MySQL client sends a
// sql runtime (caching_sha2_password's scramble, its password in clear or under RSA), and what a server sends the
// pooler signing in to it.
//
// The first byte picks the case (bits 0-1), whether the connection is secure (bit 2), whether an RSA key is offered
// (bit 3) and whether a verifier is cached (bit 4); the rest is split at the first NUL into a password and the data
// of the exchange.
//
// Properties checked, beyond "did it crash":
//   * the server's fast path takes a scramble only when it is the one computed here for the password and nonce: never
//     another (an authentication bypass if it did); mysql_native_password likewise;
//   * the server hands a password to be checked only from a secure connection or from what decrypted under its key
//     after it sent the key, never one sent in clear over a plain connection;
//   * a client and the server it speaks to agree: the password the server is given is the client's;
//   * a client over a plain connection never sends its password in clear, whatever the server sends it.
//
// WHAT THIS TARGET DOES NOT COVER: the packets around the exchange (fuzz_sql_my_wire_ops), the check of the password
// against --users (scrypt), the cache of verifiers.

#include "fuzz_common.h"
#include "shared/sql/my_auth.h"

#include <openssl/evp.h>

#include <string>
#include <string_view>

namespace auth = socketley::sql::my::auth;

namespace
{

constexpr std::string_view nonce = "abcdefghij0123456789";
constexpr std::string_view secret = "pencil-password-0123";

std::string digest(const EVP_MD* md, std::string_view a, std::string_view b = {})
{
    std::string m(a);
    m.append(b);
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(m.data(), m.size(), out, &n, md, nullptr);
    return std::string(reinterpret_cast<char*>(out), n);
}

std::string xored(const std::string& a, const std::string& b)
{
    std::string out(a);
    for (size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<char>(out[i] ^ b[i]);
    return out;
}

// Computed apart from my_auth.cpp, as MySQL's manual gives the two formulas.
std::string sha2_expect(std::string_view pw)
{
    const std::string m1 = digest(EVP_sha256(), pw);
    return xored(m1, digest(EVP_sha256(), digest(EVP_sha256(), m1), nonce));
}

std::string native_expect(std::string_view pw)
{
    const std::string s1 = digest(EVP_sha1(), pw);
    return xored(s1, digest(EVP_sha1(), nonce, digest(EVP_sha1(), s1)));
}

const auth::rsa_key& key()
{
    static auth::rsa_key k = [] {
        auth::rsa_key r;
        std::string why;
        if (!r.generate(why))
            fuzz::fail("generate", __FILE__, __LINE__, "no RSA key for the fuzzer");
        return r;
    }();
    return k;
}

void raw_server(std::string_view data, bool secure, bool with_key, bool cached)
{
    const std::string verifier = auth::sha2_verifier(secret);
    auth::sha2_server s(nonce, secure, with_key ? &key() : nullptr);
    const size_t cut = std::min<size_t>(data.size(), static_cast<uint8_t>(data.empty() ? 0 : data[0]) % 40);
    const std::string_view first = data.substr(0, cut);
    auth::sha2_server::next n = s.first(first, cached ? &verifier : nullptr);
    if (n == auth::sha2_server::next::fast_ok)
        FUZZ_CHECK(cached && first == sha2_expect(secret), "the fast path took a scramble that is not the password's");
    if (n == auth::sha2_server::next::check)
        FUZZ_CHECK(first.empty() && s.empty_password(), "a first answer handed a password to be checked");
    std::string_view rest = data.substr(cut);
    bool key_sent = false;
    for (int step = 0; step < 3 && n != auth::sha2_server::next::refuse && n != auth::sha2_server::next::check &&
                       n != auth::sha2_server::next::fast_ok;
         ++step)
    {
        const size_t len = std::min<size_t>(rest.size(), rest.empty() ? 0 : 1 + static_cast<uint8_t>(rest[0]) * 2);
        const std::string_view msg = rest.substr(rest.empty() ? 0 : 1, len > 0 ? len - 1 : 0);
        rest.remove_prefix(std::min(rest.size(), len));
        n = s.more(msg);
        if (n == auth::sha2_server::next::key)
        {
            FUZZ_CHECK(with_key && !secure, "the key was sent where it is not offered or not needed");
            key_sent = true;
        }
        if (n == auth::sha2_server::next::check)
        {
            FUZZ_CHECK(!s.password().empty(), "an empty password handed to be checked after the full path began");
            if (!secure)
            {
                FUZZ_CHECK(with_key && key_sent, "a password taken from a plain connection without the key");
                std::string clear(s.password());
                clear += '\0';
                FUZZ_CHECK(msg != clear, "a password taken in clear from a plain connection");
            }
        }
    }
}

void exchange(std::string_view pw, bool secure, bool with_key, bool cached)
{
    if (pw.find('\0') != std::string_view::npos || pw.size() > 200)
        return;
    const std::string verifier = auth::sha2_verifier(pw);
    auth::client c(pw, secure);
    auth::sha2_server s(nonce, secure, with_key ? &key() : nullptr);
    std::string data, reply, why;
    FUZZ_CHECK(c.start(auth::caching_sha2_password, nonce, data, why), "the client refused caching_sha2_password");
    auth::sha2_server::next n = s.first(data, cached ? &verifier : nullptr);
    if (pw.empty())
    {
        FUZZ_CHECK(n == auth::sha2_server::next::check && s.empty_password(), "an empty password not taken as empty");
        return;
    }
    if (cached)
    {
        FUZZ_CHECK(n == auth::sha2_server::next::fast_ok, "the fast path refused the right scramble");
        return;
    }
    if (!secure && !with_key)
    {
        FUZZ_CHECK(n == auth::sha2_server::next::refuse, "a full sign-in begun with no way to send the password");
        return;
    }
    FUZZ_CHECK(n == auth::sha2_server::next::full, "no full sign-in without a cached verifier");
    std::string more(1, auth::sha2_full);
    for (int step = 0; step < 3; ++step)
    {
        const auth::client::next cn = c.more(more, reply, why);
        FUZZ_CHECK(cn == auth::client::next::send, "the client stopped in the full sign-in");
        if (!secure)
            FUZZ_CHECK(reply != auth::clear_text(pw), "the client sent its password in clear over a plain connection");
        n = s.more(reply);
        if (n == auth::sha2_server::next::key)
        {
            more = key().public_pem();
            continue;
        }
        break;
    }
    FUZZ_CHECK(n == auth::sha2_server::next::check, "the full sign-in did not reach the check");
    FUZZ_CHECK(s.password() == pw, "the server was given another password than the client's");
}

void native(std::string_view data)
{
    const std::string verifier = auth::native_verifier(secret);
    const std::string_view scramble = data.substr(0, 20);
    if (auth::native_check(verifier, nonce, scramble))
        FUZZ_CHECK(scramble == native_expect(secret), "mysql_native_password took a scramble that is not the password's");
    FUZZ_CHECK(auth::native_check(verifier, nonce, native_expect(secret)), "mysql_native_password refused the right one");
    if (data.size() >= 32)
        if (auth::sha2_check(auth::sha2_verifier(secret), nonce, data.substr(0, 32)))
            FUZZ_CHECK(data.substr(0, 32) == sha2_expect(secret), "sha2_check took a scramble that is not the password's");
}

void client_raw(std::string_view pw, std::string_view data, bool secure)
{
    if (pw.empty() || pw.find('\0') != std::string_view::npos)
        return;
    for (const std::string_view plugin :
         {auth::caching_sha2_password, auth::sha256_password, auth::native_password, auth::clear_password})
    {
        auth::client c(pw, secure);
        std::string first, reply, why;
        if (!c.start(plugin, nonce, first, why))
        {
            FUZZ_CHECK(plugin == auth::clear_password && !secure, "the client refused a plugin it speaks");
            continue;
        }
        if (!secure)
            FUZZ_CHECK(first != auth::clear_text(pw), "the client began with its password in clear on a plain connection");
        std::string_view rest = data;
        for (int step = 0; step < 4 && !rest.empty(); ++step)
        {
            const size_t len = std::min<size_t>(rest.size(), static_cast<uint8_t>(rest[0]) + 1);
            const std::string_view msg = rest.substr(1, len - 1);
            rest.remove_prefix(len);
            if (c.more(msg, reply, why) != auth::client::next::send)
                break;
            if (!secure)
                FUZZ_CHECK(reply != auth::clear_text(pw), "the client sent its password in clear on a plain connection");
        }
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    data = fuzz::never_null(data);
    const uint8_t sel = data[0];
    const std::string_view in(reinterpret_cast<const char*>(data + 1), size - 1);
    const size_t nul = in.find('\0');
    const std::string_view pw = in.substr(0, nul);
    const std::string_view rest = nul == std::string_view::npos ? std::string_view() : in.substr(nul + 1);
    const bool secure = sel & 4, with_key = sel & 8, cached = sel & 16;
    switch (sel & 3)
    {
    case 0: raw_server(in, secure, with_key, cached); break;
    case 1: exchange(pw, secure, with_key, cached); break;
    case 2: native(in); break;
    case 3: client_raw(pw, rest, secure); break;
    }
    return 0;
}
