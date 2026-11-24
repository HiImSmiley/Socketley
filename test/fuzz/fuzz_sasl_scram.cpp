// Fuzz target: SCRAM-SHA-256/512 as a server takes it (socketley/shared/crypto/sasl.h scram_server) -- what an
// unauthenticated client sends a stream's Kafka port, NATS or AMQP sign-in before any account is known.
//
// The first byte picks the hash (bit 0) and the mode (bit 1):
//   * raw: the rest split at the first NUL into a client-first and a client-final message, both given to the server;
//   * valid: a well-formed exchange built from the bytes -- a user name (escaped as RFC 5802 says: =2C, =3D), a client
//     nonce, an extension or none -- with the right proof, computed here independently (PBKDF2, HMAC, RFC 5802).
//
// Properties checked, beyond "did it crash":
//   * the server takes a client-final only when its proof is the one computed here for the exchange as sent: never a
//     proof it should refuse (raw mode; an authentication bypass if it did);
//   * a valid exchange is taken, its user unescaped back to the name, and the server-final is the signature computed
//     here ("v=" with the ServerSignature), never "e=";
//   * the server's nonce begins with the client's.
//
// WHAT THIS TARGET DOES NOT COVER: the connection layers around it (the Kafka SaslAuthenticate framing is in
// fuzz_kafka_request), the credential files (fuzz_stream_config), the stand-in for an unknown user.

#include "fuzz_common.h"
#include "shared/crypto/sasl.h"
#include "shared/util/base64.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <string>
#include <string_view>

namespace sasl = socketley::sasl;

namespace
{

constexpr std::string_view password = "pencil-password-0123";
constexpr std::string_view salt = "fixed-salt-for-the-fuzzer";
constexpr int iterations = 4096;

const EVP_MD* md(sasl::scram_hash h) { return h == sasl::scram_hash::sha256 ? EVP_sha256() : EVP_sha512(); }

std::string hmac(sasl::scram_hash h, std::string_view key, std::string_view data)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    HMAC(md(h), key.data(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char*>(data.data()), data.size(), out, &n);
    return std::string(reinterpret_cast<char*>(out), n);
}

std::string digest(sasl::scram_hash h, std::string_view data)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(data.data(), data.size(), out, &n, md(h), nullptr);
    return std::string(reinterpret_cast<char*>(out), n);
}

// What the client side of the exchange knows: SaltedPassword once, ClientKey and ServerKey from it (RFC 5802 3).
struct keys
{
    std::string salted, client_key, stored_key, server_key;
    sasl::scram_credential cred;
};

const keys& keys_of(sasl::scram_hash h)
{
    static keys k256, k512;
    keys& k = h == sasl::scram_hash::sha256 ? k256 : k512;
    if (k.salted.empty())
    {
        k.salted.resize(static_cast<size_t>(EVP_MD_get_size(md(h))));
        PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), reinterpret_cast<const unsigned char*>(salt.data()),
                          static_cast<int>(salt.size()), iterations, md(h), static_cast<int>(k.salted.size()),
                          reinterpret_cast<unsigned char*>(k.salted.data()));
        k.client_key = hmac(h, k.salted, "Client Key");
        k.stored_key = digest(h, k.client_key);
        k.server_key = hmac(h, k.salted, "Server Key");
        k.cred = sasl::scram_make(h, password, salt, iterations);
    }
    return k;
}

std::string b64(std::string_view s) { return socketley::base64::encode(s); }

// The proof RFC 5802 asks for, of the exchange as sent: ClientKey XOR HMAC(StoredKey, AuthMessage).
std::string proof_of(sasl::scram_hash h, const keys& k, std::string_view auth_message)
{
    std::string sig = hmac(h, k.stored_key, auth_message), p = k.client_key;
    for (size_t i = 0; i < p.size() && i < sig.size(); ++i)
        p[i] = static_cast<char>(p[i] ^ sig[i]);
    return p;
}

// The client-first-message-bare of a client-first message: after the gs2 header's two commas.
std::string_view bare_of(std::string_view first)
{
    const size_t a = first.find(',');
    if (a == std::string_view::npos)
        return {};
    const size_t b = first.find(',', a + 1);
    return b == std::string_view::npos ? std::string_view{} : first.substr(b + 1);
}

std::string escape(std::string_view user)
{
    std::string out;
    for (char c : user)
    {
        if (c == ',')
            out += "=2C";
        else if (c == '=')
            out += "=3D";
        else
            out += c;
    }
    return out;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;
    const sasl::scram_hash h = (data[0] & 1) ? sasl::scram_hash::sha512 : sasl::scram_hash::sha256;
    const bool valid = (data[0] & 2) != 0;
    const std::string_view rest(reinterpret_cast<const char*>(data + 1), size - 1);
    const keys& k = keys_of(h);
    sasl::scram_server s(h);
    std::string user, why;

    if (!valid)
    {
        const size_t nul = rest.find('\0');
        const std::string_view first = rest.substr(0, nul), final_ = nul == std::string_view::npos ? std::string_view{} : rest.substr(nul + 1);
        if (!s.client_first(first, user, why))
            return 0;
        const std::string server_first = s.server_first(k.cred, "fuzzsrvnonce");
        std::string server_final;
        if (!s.client_final(final_, server_final, why))
            return 0;
        // Taken: the proof must be the one RFC 5802 gives for this exchange, nothing else.
        const size_t p = final_.rfind(",p=");
        FUZZ_CHECK(p != std::string_view::npos, "scram");
        const std::string auth = std::string(bare_of(first)) + "," + server_first + "," + std::string(final_.substr(0, p));
        FUZZ_CHECK(final_.substr(p + 3) == b64(proof_of(h, k, auth)), "scram");
        FUZZ_CHECK(server_final.starts_with("v="), "scram");
        return 0;
    }

    // A well-formed exchange from the bytes: a user name, a client nonce (printable, no comma), maybe an extension.
    std::string name, nonce;
    size_t i = 0;
    for (; i < rest.size() && name.size() < 40; ++i)
    {
        const char c = rest[i];
        if (c == '\0')
            break;
        if (static_cast<unsigned char>(c) >= 0x21 && static_cast<unsigned char>(c) < 0x7f)
            name += c;
    }
    for (++i; i < rest.size() && nonce.size() < 40; ++i)
    {
        const char c = rest[i];
        if (static_cast<unsigned char>(c) >= 0x21 && static_cast<unsigned char>(c) < 0x7f && c != ',')
            nonce += c;
    }
    if (name.empty())
        name = "u";
    if (nonce.empty())
        nonce = "n";
    const bool ext = !rest.empty() && (rest.back() & 1);
    const std::string bare = "n=" + escape(name) + ",r=" + nonce + (ext ? ",tokenauth=true" : "");
    const std::string first = "n,," + bare;
    FUZZ_CHECK(s.client_first(first, user, why), "scram");
    FUZZ_CHECK(user == name, "scram");
    const std::string server_first = s.server_first(k.cred);
    const size_t r = server_first.find("r=");
    FUZZ_CHECK(r == 0, "scram");
    const size_t comma = server_first.find(',');
    const std::string full_nonce = server_first.substr(2, comma - 2);
    FUZZ_CHECK(full_nonce.starts_with(nonce) && full_nonce.size() > nonce.size(), "scram");
    const std::string without_proof = "c=" + b64("n,,") + ",r=" + full_nonce;
    const std::string auth = bare + "," + server_first + "," + without_proof;
    const std::string final_ = without_proof + ",p=" + b64(proof_of(h, k, auth));
    std::string server_final;
    FUZZ_CHECK(s.client_final(final_, server_final, why), "scram");
    FUZZ_CHECK(server_final == "v=" + b64(hmac(h, k.server_key, auth)), "scram");
    return 0;
}
