#pragma once
// A credential handed over once and kept only as its hash -- a tunnel agent's invitation and key, a mesh's join token
// and pre-auth key: `<name>.<secret>` split, the secret hashed as the file keeps it, and a presented one compared with
// that hash in a time that says nothing of where they differ.
#include <cstdint>
#include <string>
#include <string_view>

#include <openssl/evp.h>

#include "mac.h"
#include "../util/hex.h"

namespace socketley::crypto::enrollment
{

// SHA-256 of a secret, lower-case hex, as a registry keeps it; empty when OpenSSL could not compute it.
inline std::string hash_secret(std::string_view secret)
{
    unsigned char d[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (!EVP_Digest(secret.data(), secret.size(), d, &n, EVP_sha256(), nullptr) || n != 32)
        return {};
    return hex_encode(d, n);
}

// Whether `presented` is the secret whose hash is `stored`; never for an empty hash.
inline bool credential_matches(std::string_view stored, std::string_view presented)
{
    const std::string h = hash_secret(presented);
    return !stored.empty() && !h.empty() && secure_equal(stored, h);
}

// `<name>.<secret>` split at its first dot, a secret of at least `min_secret` bytes; false for anything else.
inline bool split_credential(std::string_view cred, std::string& name, std::string& secret, size_t min_secret = 32)
{
    const size_t dot = cred.find('.');
    if (dot == std::string_view::npos || dot == 0 || cred.size() - dot - 1 < min_secret)
        return false;
    name = std::string(cred.substr(0, dot));
    secret = std::string(cred.substr(dot + 1));
    return true;
}

}   // namespace socketley::crypto::enrollment
