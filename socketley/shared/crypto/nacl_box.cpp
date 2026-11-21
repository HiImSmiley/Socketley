#include "nacl_box.h"

#include <cstring>
#include <memory>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace socketley::crypto::nacl
{

namespace
{

constexpr uint32_t sigma[4] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};

uint32_t load32(const uint8_t* p)
{
    return uint32_t{p[0]} | uint32_t{p[1]} << 8 | uint32_t{p[2]} << 16 | uint32_t{p[3]} << 24;
}

void store32(uint8_t* p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

uint32_t rotl(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

// Salsa20's 20 rounds over `x`, ten double rounds of columns then rows.
void rounds(uint32_t x[16])
{
    for (int i = 0; i < 10; ++i)
    {
        x[4] ^= rotl(x[0] + x[12], 7);    x[8] ^= rotl(x[4] + x[0], 9);
        x[12] ^= rotl(x[8] + x[4], 13);   x[0] ^= rotl(x[12] + x[8], 18);
        x[9] ^= rotl(x[5] + x[1], 7);     x[13] ^= rotl(x[9] + x[5], 9);
        x[1] ^= rotl(x[13] + x[9], 13);   x[5] ^= rotl(x[1] + x[13], 18);
        x[14] ^= rotl(x[10] + x[6], 7);   x[2] ^= rotl(x[14] + x[10], 9);
        x[6] ^= rotl(x[2] + x[14], 13);   x[10] ^= rotl(x[6] + x[2], 18);
        x[3] ^= rotl(x[15] + x[11], 7);   x[7] ^= rotl(x[3] + x[15], 9);
        x[11] ^= rotl(x[7] + x[3], 13);   x[15] ^= rotl(x[11] + x[7], 18);
        x[1] ^= rotl(x[0] + x[3], 7);     x[2] ^= rotl(x[1] + x[0], 9);
        x[3] ^= rotl(x[2] + x[1], 13);    x[0] ^= rotl(x[3] + x[2], 18);
        x[6] ^= rotl(x[5] + x[4], 7);     x[7] ^= rotl(x[6] + x[5], 9);
        x[4] ^= rotl(x[7] + x[6], 13);    x[5] ^= rotl(x[4] + x[7], 18);
        x[11] ^= rotl(x[10] + x[9], 7);   x[8] ^= rotl(x[11] + x[10], 9);
        x[9] ^= rotl(x[8] + x[11], 13);   x[10] ^= rotl(x[9] + x[8], 18);
        x[12] ^= rotl(x[15] + x[14], 7);  x[13] ^= rotl(x[12] + x[15], 9);
        x[14] ^= rotl(x[13] + x[12], 13); x[15] ^= rotl(x[14] + x[13], 18);
    }
}

// The input of a block: the constants, the key, and the 16 bytes of nonce and counter.
void setup(uint32_t in[16], const uint8_t key[32], const uint8_t sixteen[16])
{
    in[0] = sigma[0];
    in[5] = sigma[1];
    in[10] = sigma[2];
    in[15] = sigma[3];
    for (int i = 0; i < 4; ++i)
    {
        in[1 + i] = load32(key + 4 * i);
        in[11 + i] = load32(key + 16 + 4 * i);
        in[6 + i] = load32(sixteen + 4 * i);
    }
}

void hsalsa20(const uint8_t key[32], const uint8_t n16[16], uint8_t out[32])
{
    uint32_t x[16];
    setup(x, key, n16);
    rounds(x);
    const int pick[8] = {0, 5, 10, 15, 6, 7, 8, 9};
    for (int i = 0; i < 8; ++i)
        store32(out + 4 * i, x[pick[i]]);
    noise::wipe(x, sizeof x);
}

// XSalsa20's keystream over `n` bytes from its start, XORed into `buf`.
void xsalsa20_xor(const uint8_t key[32], const nonce& nc, uint8_t* buf, size_t n)
{
    uint8_t sub[32];
    hsalsa20(key, nc.data(), sub);
    uint8_t sixteen[16] = {};
    std::memcpy(sixteen, nc.data() + 16, 8);
    uint32_t in[16], x[16];
    uint8_t block[64];
    uint64_t counter = 0;
    for (size_t at = 0; at < n; at += 64, ++counter)
    {
        for (int i = 0; i < 8; ++i)
            sixteen[8 + i] = static_cast<uint8_t>(counter >> (8 * i));
        setup(in, sub, sixteen);
        std::memcpy(x, in, sizeof x);
        rounds(x);
        for (int i = 0; i < 16; ++i)
            store32(block + 4 * i, x[i] + in[i]);
        const size_t take = std::min<size_t>(64, n - at);
        for (size_t i = 0; i < take; ++i)
            buf[at + i] ^= block[i];
    }
    noise::wipe(sub, sizeof sub);
    noise::wipe(in, sizeof in);
    noise::wipe(x, sizeof x);
    noise::wipe(block, sizeof block);
}

bool poly1305(const uint8_t key[32], std::string_view msg, uint8_t tag[16])
{
    static EVP_MAC* mac = EVP_MAC_fetch(nullptr, "POLY1305", nullptr);
    if (!mac)
        return false;
    std::unique_ptr<EVP_MAC_CTX, decltype(&EVP_MAC_CTX_free)> ctx(EVP_MAC_CTX_new(mac), EVP_MAC_CTX_free);
    size_t n = 0;
    return ctx && EVP_MAC_init(ctx.get(), key, 32, nullptr) == 1 &&
           EVP_MAC_update(ctx.get(), reinterpret_cast<const unsigned char*>(msg.data()), msg.size()) == 1 &&
           EVP_MAC_final(ctx.get(), tag, &n, 16) == 1 && n == 16;
}

}   // namespace

bool beforenm(const noise::key& priv, const noise::key& pub, noise::key& out)
{
    noise::key shared{};
    if (!noise::dh(priv, pub, shared))
        return false;
    const uint8_t zero[16] = {};
    hsalsa20(shared.data(), zero, out.data());
    noise::wipe(shared.data(), shared.size());
    return true;
}

bool seal(const noise::key& k, const nonce& n, std::string_view plain, std::string& out)
{
    // The first 32 bytes of the keystream are Poly1305's key; the message is XORed with what follows them.
    std::string buf(32 + plain.size(), '\0');
    std::memcpy(buf.data() + 32, plain.data(), plain.size());
    xsalsa20_xor(k.data(), n, reinterpret_cast<uint8_t*>(buf.data()), buf.size());
    uint8_t tag[16];
    const bool ok = poly1305(reinterpret_cast<const uint8_t*>(buf.data()), std::string_view(buf).substr(32), tag);
    if (ok)
    {
        out.append(reinterpret_cast<const char*>(tag), sizeof tag);
        out.append(buf, 32, std::string::npos);
    }
    noise::wipe(buf.data(), 32);
    return ok;
}

bool open(const noise::key& k, const nonce& n, std::string_view sealed, std::string& out)
{
    if (sealed.size() < overhead)
        return false;
    const std::string_view cipher = sealed.substr(overhead);
    uint8_t poly_key[64] = {};
    xsalsa20_xor(k.data(), n, poly_key, 32);
    uint8_t tag[16];
    const bool authentic = poly1305(poly_key, cipher, tag) && CRYPTO_memcmp(tag, sealed.data(), sizeof tag) == 0;
    noise::wipe(poly_key, sizeof poly_key);
    if (!authentic)
        return false;
    std::string buf(32 + cipher.size(), '\0');
    std::memcpy(buf.data() + 32, cipher.data(), cipher.size());
    xsalsa20_xor(k.data(), n, reinterpret_cast<uint8_t*>(buf.data()), buf.size());
    out.append(buf, 32, std::string::npos);
    noise::wipe(buf.data(), buf.size());
    return true;
}

bool box(const noise::key& priv, const noise::key& pub, const nonce& n, std::string_view plain, std::string& out)
{
    noise::key k{};
    const bool ok = beforenm(priv, pub, k) && seal(k, n, plain, out);
    noise::wipe(k.data(), k.size());
    return ok;
}

bool box_open(const noise::key& priv, const noise::key& pub, const nonce& n, std::string_view sealed, std::string& out)
{
    noise::key k{};
    const bool ok = beforenm(priv, pub, k) && open(k, n, sealed, out);
    noise::wipe(k.data(), k.size());
    return ok;
}

}   // namespace socketley::crypto::nacl
