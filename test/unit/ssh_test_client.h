#pragma once
// An SSH client's side of a key exchange against shared/net/ssh_transport, for the fuzz target and the unit test that
// drive a server past NEWKEYS: one fixed Ed25519 host key, packets in the clear, curve25519-sha256 with the
// strict-exchange marker and chacha20-poly1305@openssh.com, and the keys both ways derived from it.
#include "shared/crypto/noise_primitives.h"
#include "shared/crypto/ssh_cipher.h"
#include "shared/net/ssh_transport.h"
#include "shared/net/ssh_wire.h"

#include <openssl/evp.h>

#include <cstring>
#include <memory>
#include <string>

namespace socketley::ssh::test
{

struct host
{
    EVP_PKEY* key{nullptr};
    std::string blob;
};

inline const host& fixed_host()
{
    static host h = []
    {
        host out;
        EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (c && EVP_PKEY_keygen_init(c) > 0)
            EVP_PKEY_keygen(c, &out.key);
        EVP_PKEY_CTX_free(c);
        unsigned char pub[32];
        size_t n = sizeof pub;
        if (out.key && EVP_PKEY_get_raw_public_key(out.key, pub, &n) == 1)
        {
            wire_writer w;
            w.string("ssh-ed25519");
            w.string(std::string_view(reinterpret_cast<const char*>(pub), n));
            out.blob = w.take();
        }
        return out;
    }();
    return h;
}

inline std::string sha256(std::string_view in)
{
    unsigned char md[32];
    unsigned int n = 0;
    EVP_Digest(in.data(), in.size(), md, &n, EVP_sha256(), nullptr);
    return std::string(reinterpret_cast<const char*>(md), n);
}

// A packet before the first NEWKEYS: its length, padding length, payload and at least four bytes of padding, to 8.
inline std::string clear_packet(std::string_view payload)
{
    size_t pad = 8 - (5 + payload.size()) % 8;
    if (pad < 4)
        pad += 8;
    wire_writer w;
    w.u32(static_cast<uint32_t>(1 + payload.size() + pad));
    w.byte(static_cast<uint8_t>(pad));
    w.raw(payload);
    w.raw(std::string(pad, '\0'));
    return w.take();
}

// The payloads of the clear packets at the front of `out`, taken off it; stops at a packet not whole yet.
inline bool take_clear(std::string& out, std::string& payload)
{
    if (out.size() < 5)
        return false;
    const uint32_t len = (uint32_t{static_cast<uint8_t>(out[0])} << 24) | (uint32_t{static_cast<uint8_t>(out[1])} << 16) |
                         (uint32_t{static_cast<uint8_t>(out[2])} << 8) | static_cast<uint8_t>(out[3]);
    if (len < 1 || len > transport::max_packet || out.size() < 4 + len)
        return false;
    const uint8_t pad = static_cast<uint8_t>(out[4]);
    if (pad + 1u > len)
        return false;
    payload.assign(out, 5, len - 1 - pad);
    out.erase(0, 4 + len);
    return true;
}

inline std::string kexinit()
{
    wire_writer w;
    w.byte(msg_kexinit);
    w.raw(std::string(16, 'c'));
    w.string("curve25519-sha256,kex-strict-c-v00@openssh.com");
    w.string("ssh-ed25519");
    w.string("chacha20-poly1305@openssh.com");
    w.string("chacha20-poly1305@openssh.com");
    w.string("hmac-sha2-256-etm@openssh.com");
    w.string("hmac-sha2-256-etm@openssh.com");
    w.string("none");
    w.string("none");
    w.string("");
    w.string("");
    w.boolean(false);
    w.u32(0);
    return w.take();
}

inline std::string derive(const std::string& k, const std::string& h, char letter, size_t len)
{
    std::string out = sha256(k + h + letter + h);
    while (out.size() < len)
        out += sha256(k + h + out);
    out.resize(len);
    return out;
}

// The exchange made right; the client's sealer for what follows, null where the server did not follow, and with
// `opener` what opens the server's packets after its NEWKEYS.
inline std::unique_ptr<packet_cipher> exchange(transport& t, std::unique_ptr<packet_cipher>* opener = nullptr)
{
    const std::string ident_c = "SSH-2.0-fuzz";
    const std::string kex_c = kexinit();
    noise::keypair x;
    if (!noise::generate(x))
        return nullptr;
    const std::string q_c(reinterpret_cast<const char*>(x.pub.data()), 32);
    wire_writer init;
    init.byte(msg_kex_ecdh_init);
    init.string(q_c);
    if (!t.feed(ident_c + "\r\n" + clear_packet(kex_c) + clear_packet(init.out()), 0))
        return nullptr;
    // The server's identification line, its KEXINIT and its reply.
    std::string& out = t.out();
    const size_t eol = out.find("\r\n");
    if (eol == std::string::npos)
        return nullptr;
    const std::string ident_s = out.substr(0, eol);
    out.erase(0, eol + 2);
    std::string kex_s, reply;
    if (!take_clear(out, kex_s) || !take_clear(out, reply) || reply.empty() ||
        static_cast<uint8_t>(reply[0]) != msg_kex_ecdh_init + 1)
        return nullptr;
    wire_reader r(std::string_view(reply).substr(1));
    const std::string_view blob = r.string(4096), q_s = r.string(4096);
    if (!r.ok() || q_s.size() != 32)
        return nullptr;
    noise::key peer{}, ss{};
    std::memcpy(peer.data(), q_s.data(), 32);
    if (!noise::dh(x.priv, peer, ss))
        return nullptr;
    wire_writer kw;
    kw.mpint(std::string_view(reinterpret_cast<const char*>(ss.data()), 32));
    const std::string k = kw.take();
    wire_writer hw;
    hw.string(ident_c);
    hw.string(ident_s);
    hw.string(kex_c);
    hw.string(kex_s);
    hw.string(blob);
    hw.string(q_c);
    hw.string(q_s);
    hw.raw(k);
    const std::string h = sha256(hw.out());
    // The server's NEWKEYS, then the client's, after which the client seals as the exchange derived.
    wire_writer nk;
    nk.byte(msg_newkeys);
    if (!t.feed(clear_packet(nk.out()), 0))
        return nullptr;
    out.clear();
    const std::string cipher = "chacha20-poly1305@openssh.com";
    if (opener)
        *opener = packet_cipher::make(cipher, "", derive(k, h, 'D', cipher_key_len(cipher)),
                                      derive(k, h, 'B', cipher_iv_len(cipher)), {}, false);
    return packet_cipher::make(cipher, "", derive(k, h, 'C', cipher_key_len(cipher)),
                               derive(k, h, 'A', cipher_iv_len(cipher)), {}, true);
}

}   // namespace socketley::ssh::test
