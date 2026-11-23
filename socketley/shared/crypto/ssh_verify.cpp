#include "ssh_verify.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>

#include "../net/ssh_wire.h"

namespace socketley::ssh
{

namespace
{

EVP_PKEY* ed25519_key(wire_reader& r)
{
    const std::string_view pub = r.string(64);
    if (!r.done() || pub.size() != 32)
        return nullptr;
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, reinterpret_cast<const unsigned char*>(pub.data()),
                                       pub.size());
}

EVP_PKEY* from_params(const char* type, OSSL_PARAM_BLD* bld)
{
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr);
    EVP_PKEY* key = nullptr;
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1)
        key = nullptr;
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    return key;
}

EVP_PKEY* p256_key(wire_reader& r)
{
    const std::string_view curve = r.string(32);
    const std::string_view q = r.string(133);
    if (!r.done() || curve != "nistp256" || q.size() != 65 || q[0] != 0x04)
        return nullptr;
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    EVP_PKEY* key = nullptr;
    if (bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, q.data(), q.size()) == 1)
        key = from_params("EC", bld);
    OSSL_PARAM_BLD_free(bld);
    return key;
}

EVP_PKEY* rsa_key(wire_reader& r)
{
    const std::string_view e = r.string(64);
    const std::string_view n = r.string(2048);
    // 2048 bits at least, 16384 at most, as OpenSSH takes them.
    if (!r.done() || n.size() < 256 || n.size() > 2049 || e.empty())
        return nullptr;
    BIGNUM* bn_e = BN_bin2bn(reinterpret_cast<const unsigned char*>(e.data()), static_cast<int>(e.size()), nullptr);
    BIGNUM* bn_n = BN_bin2bn(reinterpret_cast<const unsigned char*>(n.data()), static_cast<int>(n.size()), nullptr);
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    EVP_PKEY* key = nullptr;
    if (bn_e && bn_n && bld && BN_num_bits(bn_n) >= 2048 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, bn_n) == 1 &&
        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, bn_e) == 1)
        key = from_params("RSA", bld);
    OSSL_PARAM_BLD_free(bld);
    BN_free(bn_e);
    BN_free(bn_n);
    return key;
}

// ECDSA's (mpint r, mpint s) as the DER that OpenSSL checks.
std::string ecdsa_der(std::string_view rs)
{
    wire_reader r(rs);
    const std::string_view rr = r.string(33), ss = r.string(33);
    if (!r.done())
        return {};
    ECDSA_SIG* sig = ECDSA_SIG_new();
    BIGNUM* br = BN_bin2bn(reinterpret_cast<const unsigned char*>(rr.data()), static_cast<int>(rr.size()), nullptr);
    BIGNUM* bs = BN_bin2bn(reinterpret_cast<const unsigned char*>(ss.data()), static_cast<int>(ss.size()), nullptr);
    std::string out;
    if (sig && br && bs && ECDSA_SIG_set0(sig, br, bs) == 1)
    {
        br = bs = nullptr;
        unsigned char* der = nullptr;
        const int n = i2d_ECDSA_SIG(sig, &der);
        if (n > 0)
            out.assign(reinterpret_cast<const char*>(der), static_cast<size_t>(n));
        OPENSSL_free(der);
    }
    BN_free(br);
    BN_free(bs);
    ECDSA_SIG_free(sig);
    return out;
}

}   // namespace

std::string signature_algo(std::string_view algo, std::string_view key_type)
{
    constexpr std::string_view cert = "-cert-v01@openssh.com";
    const bool is_cert = algo.ends_with(cert);
    const std::string_view base = is_cert ? algo.substr(0, algo.size() - cert.size()) : algo;
    std::string_view plain_type = key_type;
    if (plain_type.ends_with(cert))
        plain_type.remove_suffix(cert.size());
    if (is_cert != key_type.ends_with(cert))
        return {};
    if (base == "ssh-ed25519" && plain_type == "ssh-ed25519")
        return std::string(base);
    if (base == "ecdsa-sha2-nistp256" && plain_type == "ecdsa-sha2-nistp256")
        return std::string(base);
    if ((base == "rsa-sha2-256" || base == "rsa-sha2-512") && plain_type == "ssh-rsa")
        return std::string(base);
    return {};
}

bool verify_signature(std::string_view key_blob, std::string_view algo, std::string_view sig_blob,
                      std::string_view data)
{
    wire_reader k(key_blob);
    const std::string_view type = k.string(64);
    wire_reader s(sig_blob);
    const std::string_view sig_algo = s.string(64);
    std::string_view sig = s.string(1024);
    if (!k.ok() || !s.done() || sig_algo != algo)
        return false;
    EVP_PKEY* key = nullptr;
    const EVP_MD* md = nullptr;
    std::string der;
    if (algo == "ssh-ed25519" && type == "ssh-ed25519")
        key = ed25519_key(k);
    else if (algo == "ecdsa-sha2-nistp256" && type == "ecdsa-sha2-nistp256")
    {
        key = p256_key(k);
        md = EVP_sha256();
        der = ecdsa_der(sig);
        sig = der;
    }
    else if ((algo == "rsa-sha2-256" || algo == "rsa-sha2-512") && type == "ssh-rsa")
    {
        key = rsa_key(k);
        md = algo == "rsa-sha2-512" ? EVP_sha512() : EVP_sha256();
    }
    if (!key || sig.empty())
    {
        EVP_PKEY_free(key);
        return false;
    }
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    const bool ok = ctx && EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, key) == 1 &&
                    EVP_DigestVerify(ctx, reinterpret_cast<const unsigned char*>(sig.data()), sig.size(),
                                     reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

}   // namespace socketley::ssh
