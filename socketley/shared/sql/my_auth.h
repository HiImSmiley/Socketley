#pragma once
// The sign-in plugins of MySQL and MariaDB on both sides: mysql_native_password, caching_sha2_password with its fast
// path, full path and RSA key exchange, sha256_password and mysql_clear_password as a client, and the nonce.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace socketley::sql::my::auth
{

inline constexpr std::string_view native_password = "mysql_native_password";
inline constexpr std::string_view caching_sha2_password = "caching_sha2_password";
inline constexpr std::string_view sha256_password = "sha256_password";
inline constexpr std::string_view clear_password = "mysql_clear_password";
inline constexpr std::string_view client_ed25519 = "client_ed25519";

inline constexpr size_t nonce_bytes = 20;

// What caching_sha2_password's AuthMoreData carries in one byte.
inline constexpr char sha2_fast_ok = 0x03;
inline constexpr char sha2_full = 0x04;
// What a client sends for the server's public key: caching_sha2_password asks with 2, sha256_password with 1.
inline constexpr char sha2_request_key = 0x02;
inline constexpr char sha256_request_key = 0x01;

// A greeting's nonce: 20 random bytes with no NUL and no '$', as MySQL draws them; empty when no randomness was had.
std::string make_nonce();

// mysql_native_password: SHA1(pw) XOR SHA1(nonce, SHA1(SHA1(pw))), empty for an empty password.
std::string native_scramble(std::string_view password, std::string_view nonce);
// SHA1(SHA1(pw)), what a server keeps.
std::string native_verifier(std::string_view password);
bool native_check(std::string_view verifier, std::string_view nonce, std::string_view scramble);

// caching_sha2_password: SHA256(pw) XOR SHA256(SHA256(SHA256(pw)), nonce), empty for an empty password.
std::string sha2_scramble(std::string_view password, std::string_view nonce);
// SHA256(SHA256(pw)), what the server's cache holds after a full sign-in.
std::string sha2_verifier(std::string_view password);
bool sha2_check(std::string_view verifier, std::string_view nonce, std::string_view scramble);

// MariaDB's client_ed25519: the 64-byte Ed25519 signature of `nonce` under the key MariaDB derives from the password
// (SHA512 of the password itself where RFC 8032 hashes a 32-byte seed), and that key's 32-byte public half, which the
// server keeps as the account's authentication string.
std::string ed25519_signature(std::string_view password, std::string_view nonce);
std::string ed25519_public(std::string_view password);

// A password as a client sends it in clear (TLS, a Unix socket), with its NUL.
std::string clear_text(std::string_view password);
// The password from what a client sent in clear, its NUL taken off; false where a NUL stands inside it.
bool from_clear_text(std::string_view data, std::string& password);

// An RSA key pair a server hands its public half of to a client without TLS.
class rsa_key
{
public:
    rsa_key();
    ~rsa_key();
    rsa_key(rsa_key&&) noexcept;
    rsa_key& operator=(rsa_key&&) noexcept;

    // A new 2048-bit key, a few tens of milliseconds of work: done once, never on a loop per connection.
    bool generate(std::string& why);
    // A private key in PEM.
    bool load(std::string_view pem, std::string& why);
    std::string private_pem() const;
    const std::string& public_pem() const { return m_public; }
    // The password a client encrypted with OAEP under the public key, the nonce's XOR undone and its NUL taken off.
    bool decrypt_password(std::string_view cipher, std::string_view nonce, std::string& password) const;

private:
    struct impl;
    std::unique_ptr<impl> m;
    std::string m_public;
};

// The password with its NUL, XORed with the nonce over and over, encrypted with OAEP under a server's public key.
bool encrypt_password(std::string_view public_pem, std::string_view password, std::string_view nonce,
                      std::string& cipher, std::string& why);

// The server's side of caching_sha2_password, without I/O: each step says what to send next.
class sha2_server
{
public:
    enum class next : uint8_t
    {
        fast_ok,   // AuthMoreData 0x03, then OK: the scramble matched the cached verifier
        full,      // AuthMoreData 0x04: the client sends its password next
        key,       // AuthMoreData with the public key in PEM
        check,     // the password is in password(): check it against --users, then OK, and cache sha2_verifier
        refuse,    // ERR 1045
    };

    // `secure` for TLS or a Unix socket, where the password may come in clear; `key` null where RSA is not offered.
    sha2_server(std::string_view nonce, bool secure, const rsa_key* key);
    ~sha2_server();

    // The client's first answer, `cached` the verifier kept from an earlier full sign-in of this user, or null.
    next first(std::string_view scramble, const std::string* cached);
    // What the client sent after `full` or `key`.
    next more(std::string_view data);
    const std::string& password() const { return m_password; }
    // Whether the client sent an empty answer: a user without a password.
    bool empty_password() const { return m_empty; }

private:
    std::string m_nonce;
    bool m_secure;
    const rsa_key* m_key;
    bool m_full = false;
    bool m_key_sent = false;
    bool m_empty = false;
    std::string m_password;
};

// The client's side of every plugin a pooler meets at a server: what to answer the greeting, an auth switch and
// each AuthMoreData.
class client
{
public:
    enum class next : uint8_t
    {
        send,   // send `reply` as the next packet
        wait,   // send nothing; OK or ERR comes next
        fail,   // `why` says it
    };

    // `secure` for TLS or a Unix socket; `server_key` a public key in PEM known beforehand; `ask_key` to take the one
    // the server sends when none is known, which an attacker on a plain connection could replace (MySQL's
    // get-server-public-key, off by default as there).
    client(std::string_view password, bool secure, std::string_view server_key = {}, bool ask_key = false);
    ~client();

    // The answer for `plugin` and `nonce`, for the handshake response or an auth switch (client_ed25519 signs the
    // whole nonce, as MariaDB's auth switch gives it).
    bool start(std::string_view plugin, std::string_view nonce, std::string& data, std::string& why);
    // After AuthMoreData `data`.
    next more(std::string_view data, std::string& reply, std::string& why);

private:
    std::string m_password;
    bool m_secure;
    std::string m_key;
    bool m_ask_key;
    std::string m_plugin;
    std::string m_nonce;
    bool m_asked_key = false;
};

}   // namespace socketley::sql::my::auth
