#include "krb5_crypto.h"

#include <cstring>
#include <vector>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "mac.h"

namespace socketley::krb5
{

namespace
{

constexpr size_t block = 16;

bool sha2_type(int32_t etype)
{
    return etype == etype_aes128_sha256 || etype == etype_aes256_sha384;
}

const EVP_MD* sha2_md(int32_t etype)
{
    return etype == etype_aes256_sha384 ? EVP_sha384() : EVP_sha256();
}

const EVP_CIPHER* ecb_of(size_t key_len)
{
    return key_len == 32 ? EVP_aes_256_ecb() : key_len == 16 ? EVP_aes_128_ecb() : nullptr;
}

// One AES block each way, with nothing chained: the primitive CBC and CTS are made of here.
bool aes_blocks(std::string_view key, const uint8_t* in, uint8_t* out, size_t n, bool enc)
{
    const EVP_CIPHER* c = ecb_of(key.size());
    if (!c || n % block)
        return false;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return false;
    int len = 0;
    const bool ok = EVP_CipherInit_ex(ctx, c, nullptr, reinterpret_cast<const unsigned char*>(key.data()), nullptr,
                                      enc ? 1 : 0) == 1 &&
                    EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
                    EVP_CipherUpdate(ctx, out, &len, in, static_cast<int>(n)) == 1 && static_cast<size_t>(len) == n;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

uint32_t be32(std::string_view s)
{
    return static_cast<uint32_t>(static_cast<uint8_t>(s[0])) << 24 | static_cast<uint32_t>(static_cast<uint8_t>(s[1])) << 16 |
           static_cast<uint32_t>(static_cast<uint8_t>(s[2])) << 8 | static_cast<uint32_t>(static_cast<uint8_t>(s[3]));
}

std::string be32_bytes(uint32_t v)
{
    std::string s(4, '\0');
    s[0] = static_cast<char>(v >> 24);
    s[1] = static_cast<char>(v >> 16);
    s[2] = static_cast<char>(v >> 8);
    s[3] = static_cast<char>(v);
    return s;
}

// RFC 3961 DR for the AES simplified profile: the constant n-folded to a block, encrypted again and again, the
// outputs joined until a key's length.
std::string dr(std::string_view key, std::string_view constant)
{
    std::string in = constant.size() == block ? std::string(constant) : nfold(constant, block);
    std::string out;
    uint8_t buf[block];
    while (out.size() < key.size())
    {
        if (!aes_blocks(key, reinterpret_cast<const uint8_t*>(in.data()), buf, block, true))
            return {};
        in.assign(reinterpret_cast<const char*>(buf), block);
        out += in;
    }
    out.resize(key.size());
    return out;
}

// RFC 8009 KDF-HMAC-SHA2: one round of SP 800-108's counter mode, `bits` of output.
std::string kdf_sha2(int32_t etype, std::string_view key, std::string_view label, size_t bits)
{
    std::string msg = be32_bytes(1);
    msg += label;
    msg += '\0';
    msg += be32_bytes(static_cast<uint32_t>(bits));
    std::string h = crypto::hmac(sha2_md(etype), key, msg);
    h.resize(bits / 8);
    return h;
}

size_t sha2_mac_bytes(int32_t etype)
{
    return etype == etype_aes256_sha384 ? 24 : 16;
}

}   // namespace

bool supported(int32_t etype)
{
    return etype == etype_aes128_sha1 || etype == etype_aes256_sha1 || sha2_type(etype);
}

size_t key_bytes(int32_t etype)
{
    switch (etype)
    {
        case etype_aes128_sha1:
        case etype_aes128_sha256:   return 16;
        case etype_aes256_sha1:
        case etype_aes256_sha384:   return 32;
        default:                    return 0;
    }
}

int32_t checksum_type(int32_t etype)
{
    switch (etype)
    {
        case etype_aes128_sha1:     return cksum_sha1_96_aes128;
        case etype_aes256_sha1:     return cksum_sha1_96_aes256;
        case etype_aes128_sha256:   return cksum_sha256_128_aes128;
        case etype_aes256_sha384:   return cksum_sha384_192_aes256;
        default:                    return 0;
    }
}

int32_t etype_of_checksum(int32_t cksumtype)
{
    switch (cksumtype)
    {
        case cksum_sha1_96_aes128:     return etype_aes128_sha1;
        case cksum_sha1_96_aes256:     return etype_aes256_sha1;
        case cksum_sha256_128_aes128:  return etype_aes128_sha256;
        case cksum_sha384_192_aes256:  return etype_aes256_sha384;
        default:                       return 0;
    }
}

size_t mac_bytes(int32_t etype)
{
    return sha2_type(etype) ? sha2_mac_bytes(etype) : 12;
}

std::string nfold(std::string_view in, size_t bytes)
{
    // RFC 3961 5.1: copies of the input, each rotated right 13 bits further than the one before, joined to a length
    // both sizes divide, then cut into `bytes`-long pieces added in one's-complement arithmetic.
    if (in.empty() || bytes == 0)
        return std::string(bytes, '\0');
    const size_t inbits = in.size() * 8, outbits = bytes * 8;
    const auto gcd = [](size_t a, size_t b)
    {
        while (b)
        {
            const size_t t = a % b;
            a = b;
            b = t;
        }
        return a;
    };
    const size_t total = inbits / gcd(inbits, outbits) * outbits;
    const auto bit = [&in, inbits](size_t i) -> unsigned
    {
        i %= inbits;
        return (static_cast<uint8_t>(in[i / 8]) >> (7 - i % 8)) & 1u;
    };
    std::vector<uint8_t> big(total / 8, 0);
    for (size_t k = 0; k < total / inbits; ++k)
    {
        const size_t rot = (13 * k) % inbits;
        for (size_t i = 0; i < inbits; ++i)
            if (bit(i + inbits - rot))
            {
                const size_t at = k * inbits + i;
                big[at / 8] = static_cast<uint8_t>(big[at / 8] | (0x80u >> (at % 8)));
            }
    }
    std::vector<uint8_t> out(bytes, 0);
    for (size_t chunk = 0; chunk < total / outbits; ++chunk)
    {
        unsigned carry = 0;
        for (size_t i = bytes; i-- > 0;)
        {
            carry += out[i] + big[chunk * bytes + i];
            out[i] = static_cast<uint8_t>(carry & 0xff);
            carry >>= 8;
        }
        // End-around carry.
        while (carry)
            for (size_t i = bytes; carry && i-- > 0;)
            {
                carry += out[i];
                out[i] = static_cast<uint8_t>(carry & 0xff);
                carry >>= 8;
            }
    }
    return std::string(out.begin(), out.end());
}

std::string cts_encrypt(std::string_view k, std::string_view plain)
{
    const size_t n = plain.size();
    if (n < block)
        return {};
    // CBC with a zero IV over the input padded with zeros to whole blocks ...
    const size_t blocks = (n + block - 1) / block;
    std::string p(plain);
    p.resize(blocks * block, '\0');
    std::string c(blocks * block, '\0');
    uint8_t prev[block] = {};
    for (size_t b = 0; b < blocks; ++b)
    {
        uint8_t x[block];
        for (size_t i = 0; i < block; ++i)
            x[i] = static_cast<uint8_t>(p[b * block + i]) ^ prev[i];
        if (!aes_blocks(k, x, prev, block, true))
            return {};
        std::memcpy(c.data() + b * block, prev, block);
    }
    if (blocks == 1)
        return c;
    // ... then the last two blocks swapped and the one now last cut to the input's length (CBC-CS3).
    const size_t last = n - (blocks - 1) * block;
    std::string out = c.substr(0, (blocks - 2) * block);
    out += c.substr((blocks - 1) * block, block);
    out += c.substr((blocks - 2) * block, last);
    return out;
}

bool cts_decrypt(std::string_view k, std::string_view cipher, std::string& plain)
{
    const size_t n = cipher.size();
    plain.clear();
    if (n < block)
        return false;
    const size_t blocks = (n + block - 1) / block;
    if (blocks == 1)
    {
        plain.resize(block);
        return aes_blocks(k, reinterpret_cast<const uint8_t*>(cipher.data()), reinterpret_cast<uint8_t*>(plain.data()),
                          block, false);
    }
    const size_t last = n - (blocks - 1) * block;
    // The blocks as CBC made them: the second-last given is the last made, the given last the head of the one before.
    std::string c(cipher.substr(0, (blocks - 2) * block));
    const std::string_view cn = cipher.substr((blocks - 2) * block, block);
    const std::string_view tail = cipher.substr((blocks - 1) * block, last);
    uint8_t d[block];
    if (!aes_blocks(k, reinterpret_cast<const uint8_t*>(cn.data()), d, block, false))
        return false;
    std::string before(tail);
    before.append(reinterpret_cast<const char*>(d) + last, block - last);
    c += before;
    c += cn;
    std::string p(c.size(), '\0');
    uint8_t prev[block] = {};
    for (size_t b = 0; b < blocks; ++b)
    {
        uint8_t x[block];
        if (!aes_blocks(k, reinterpret_cast<const uint8_t*>(c.data() + b * block), x, block, false))
            return false;
        for (size_t i = 0; i < block; ++i)
            p[b * block + i] = static_cast<char>(x[i] ^ prev[i]);
        std::memcpy(prev, c.data() + b * block, block);
    }
    p.resize(n);
    plain = std::move(p);
    return true;
}

std::string derive(const key& k, uint32_t usage, uint8_t which)
{
    std::string label = be32_bytes(usage);
    label += static_cast<char>(which);
    if (sha2_type(k.etype))
    {
        // Ke as long as the key; Ki and Kc as the hash's truncation.
        const size_t bits = which == 0xAA ? k.bytes.size() * 8 : sha2_mac_bytes(k.etype) * 8;
        return kdf_sha2(k.etype, k.bytes, label, bits);
    }
    return dr(k.bytes, label);
}

bool string_to_key(int32_t etype, std::string_view password, std::string_view salt, std::string_view params, key& out)
{
    const size_t len = key_bytes(etype);
    if (!len)
        return false;
    uint32_t iterations = sha2_type(etype) ? 32768 : 4096;
    if (!params.empty())
    {
        if (params.size() != 4)
            return false;
        iterations = be32(params);
        // RFC 3962: 0 stands for 2^32, which no one waits out; past 2^24 is refused as a denial of service.
        if (iterations == 0 || iterations > (1u << 24))
            return false;
    }
    out.etype = etype;
    if (sha2_type(etype))
    {
        std::string saltp = etype == etype_aes128_sha256 ? "aes128-cts-hmac-sha256-128" : "aes256-cts-hmac-sha384-192";
        saltp += '\0';
        saltp += salt;
        const std::string tkey = crypto::pbkdf2(sha2_md(etype), password, saltp, static_cast<int>(iterations), len);
        if (tkey.size() != len)
            return false;
        out.bytes = kdf_sha2(etype, tkey, "kerberos", len * 8);
        return out.bytes.size() == len;
    }
    const std::string tkey = crypto::pbkdf2(EVP_sha1(), password, salt, static_cast<int>(iterations), len);
    if (tkey.size() != len)
        return false;
    out.bytes = dr(tkey, "kerberos");
    return out.bytes.size() == len;
}

key random_key(int32_t etype)
{
    key k;
    k.etype = etype;
    k.bytes.resize(key_bytes(etype));
    if (k.bytes.empty() || RAND_bytes(reinterpret_cast<unsigned char*>(k.bytes.data()), static_cast<int>(k.bytes.size())) != 1)
        k.bytes.clear();
    return k;
}

std::string encrypt(const key& k, uint32_t usage, std::string_view plain)
{
    if (!supported(k.etype) || k.bytes.size() != key_bytes(k.etype))
        return {};
    std::string conf(block, '\0');
    if (RAND_bytes(reinterpret_cast<unsigned char*>(conf.data()), static_cast<int>(block)) != 1)
        return {};
    const std::string ke = derive(k, usage, 0xAA), ki = derive(k, usage, 0x55);
    std::string data = conf;
    data += plain;
    std::string c = cts_encrypt(ke, data);
    if (c.empty())
        return {};
    std::string h;
    if (sha2_type(k.etype))
    {
        // RFC 8009: the MAC over the (zero) cipher state and the ciphertext.
        std::string in(block, '\0');
        in += c;
        h = crypto::hmac(sha2_md(k.etype), ki, in);
        h.resize(sha2_mac_bytes(k.etype));
    }
    else
    {
        h = crypto::hmac_sha1(ki, data);
        h.resize(12);
    }
    return c + h;
}

bool decrypt(const key& k, uint32_t usage, std::string_view cipher, std::string& plain)
{
    plain.clear();
    if (!supported(k.etype) || k.bytes.size() != key_bytes(k.etype))
        return false;
    const size_t mac = mac_bytes(k.etype);
    if (cipher.size() < block + mac)
        return false;
    const std::string_view c = cipher.substr(0, cipher.size() - mac), h = cipher.substr(cipher.size() - mac);
    const std::string ke = derive(k, usage, 0xAA), ki = derive(k, usage, 0x55);
    std::string want;
    std::string data;
    if (sha2_type(k.etype))
    {
        std::string in(block, '\0');
        in += c;
        want = crypto::hmac(sha2_md(k.etype), ki, in);
        want.resize(mac);
        // The MAC before the decryption: nothing unauthenticated is decrypted.
        if (!crypto::secure_equal(want, h) || !cts_decrypt(ke, c, data))
            return false;
    }
    else
    {
        if (!cts_decrypt(ke, c, data))
            return false;
        want = crypto::hmac_sha1(ki, data);
        want.resize(mac);
        if (!crypto::secure_equal(want, h))
            return false;
    }
    plain = data.substr(block);
    return true;
}

std::string checksum(const key& k, uint32_t usage, std::string_view msg)
{
    if (!supported(k.etype) || k.bytes.size() != key_bytes(k.etype))
        return {};
    const std::string kc = derive(k, usage, 0x99);
    std::string h = sha2_type(k.etype) ? crypto::hmac(sha2_md(k.etype), kc, msg) : crypto::hmac_sha1(kc, msg);
    h.resize(mac_bytes(k.etype));
    return h;
}

bool verify_checksum(const key& k, uint32_t usage, std::string_view msg, std::string_view mac)
{
    const std::string want = checksum(k, usage, msg);
    return !want.empty() && crypto::secure_equal(want, mac);
}

}   // namespace socketley::krb5
