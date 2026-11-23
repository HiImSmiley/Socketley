#include "ssh_transport.h"

#include <algorithm>
#include <cstring>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include "../crypto/noise_primitives.h"

namespace socketley::ssh
{

namespace
{

constexpr std::string_view kex_mlkem = "mlkem768x25519-sha256";
constexpr std::string_view kex_x25519 = "curve25519-sha256";
constexpr std::string_view kex_x25519_libssh = "curve25519-sha256@libssh.org";
constexpr std::string_view kex_p256 = "ecdh-sha2-nistp256";
constexpr std::string_view kex_p384 = "ecdh-sha2-nistp384";
constexpr std::string_view kex_ours =
    "mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384";
constexpr std::string_view cert_suffix = "-cert-v01@openssh.com";
constexpr std::string_view strict_c = "kex-strict-c-v00@openssh.com";
constexpr std::string_view strict_s = "kex-strict-s-v00@openssh.com";
constexpr std::string_view ext_info_c = "ext-info-c";
constexpr std::string_view ciphers =
    "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes128-ctr";
constexpr std::string_view macs = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com";
// zlib@openssh.com compresses from the sign-in on; plain zlib (from the first NEWKEYS) is not offered, so nothing
// unauthenticated is ever inflated.
constexpr std::string_view zlib_openssh = "zlib@openssh.com";
constexpr std::string_view compressions = "none,zlib@openssh.com";
constexpr size_t mlkem_pk = 1184, mlkem_ct = 1088;

std::string sha256(std::string_view a)
{
    unsigned char md[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(a.data()), a.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

bool listed(std::string_view list, std::string_view name)
{
    while (!list.empty())
    {
        const size_t comma = list.find(',');
        if (list.substr(0, comma) == name)
            return true;
        if (comma == std::string_view::npos)
            break;
        list.remove_prefix(comma + 1);
    }
    return false;
}

// RFC 4253 7.1: the first of the client's names the server has too.
std::string pick(const std::vector<std::string_view>& client, std::string_view ours)
{
    for (const std::string_view c : client)
        if (listed(ours, c))
            return std::string(c);
    return {};
}

bool contains(const std::vector<std::string_view>& v, std::string_view s)
{
    return std::find(v.begin(), v.end(), s) != v.end();
}

std::string sha384(std::string_view a)
{
    unsigned char md[SHA384_DIGEST_LENGTH];
    SHA384(reinterpret_cast<const unsigned char*>(a.data()), a.size(), md);
    return std::string(reinterpret_cast<const char*>(md), sizeof md);
}

// ECDH on P-256 or P-384 (RFC 5656 4): the client's point taken, a key of the server's made, the shared x-coordinate.
bool ecdh(std::string_view curve, std::string_view q_c, std::string& q_s, std::string& secret)
{
    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
    EVP_PKEY* peer = nullptr;
    EVP_PKEY_CTX* pc = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    OSSL_PARAM* params = nullptr;
    if (bld && pc && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, std::string(curve).c_str(), 0) == 1 &&
        OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, q_c.data(), q_c.size()) == 1 &&
        (params = OSSL_PARAM_BLD_to_param(bld)) && EVP_PKEY_fromdata_init(pc) == 1)
        EVP_PKEY_fromdata(pc, &peer, EVP_PKEY_PUBLIC_KEY, params);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(pc);
    // A point off the curve is refused here, before it is used.
    EVP_PKEY_CTX* check = peer ? EVP_PKEY_CTX_new_from_pkey(nullptr, peer, nullptr) : nullptr;
    bool ok = check && EVP_PKEY_public_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    EVP_PKEY* mine = ok ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", std::string(curve).c_str()) : nullptr;
    EVP_PKEY_CTX* dc = mine ? EVP_PKEY_CTX_new_from_pkey(nullptr, mine, nullptr) : nullptr;
    size_t n = 0;
    ok = dc && EVP_PKEY_derive_init(dc) == 1 && EVP_PKEY_derive_set_peer(dc, peer) == 1 &&
         EVP_PKEY_derive(dc, nullptr, &n) == 1;
    if (ok)
    {
        secret.resize(n);
        ok = EVP_PKEY_derive(dc, reinterpret_cast<unsigned char*>(secret.data()), &n) == 1;
        secret.resize(n);
    }
    size_t qlen = 0;
    if (ok && EVP_PKEY_get_octet_string_param(mine, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, nullptr, 0, &qlen) == 1)
    {
        q_s.resize(qlen);
        ok = EVP_PKEY_get_octet_string_param(mine, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                             reinterpret_cast<unsigned char*>(q_s.data()), qlen, &qlen) == 1;
    }
    else
        ok = false;
    EVP_PKEY_CTX_free(dc);
    EVP_PKEY_free(mine);
    EVP_PKEY_free(peer);
    return ok;
}

// An ECDSA signature's DER as SSH carries it: mpint r and mpint s inside a string (RFC 5656 3.1.2).
std::string ecdsa_wire(std::string_view der)
{
    const auto* p = reinterpret_cast<const unsigned char*>(der.data());
    ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
    if (!sig)
        return {};
    const BIGNUM *r = nullptr, *s = nullptr;
    ECDSA_SIG_get0(sig, &r, &s);
    std::string rb(static_cast<size_t>(BN_num_bytes(r)), '\0'), sb(static_cast<size_t>(BN_num_bytes(s)), '\0');
    BN_bn2bin(r, reinterpret_cast<unsigned char*>(rb.data()));
    BN_bn2bin(s, reinterpret_cast<unsigned char*>(sb.data()));
    ECDSA_SIG_free(sig);
    wire_writer w;
    w.mpint(rb);
    w.mpint(sb);
    return w.take();
}

// ML-KEM-768 encapsulation to the client's public key: the ciphertext and the shared secret.
bool mlkem_encapsulate(std::string_view pk, std::string& ct, std::string& ss)
{
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-768", nullptr,
                                                   reinterpret_cast<const unsigned char*>(pk.data()), pk.size());
    if (!key)
        return false;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr);
    size_t ctlen = 0, sslen = 0;
    bool ok = ctx && EVP_PKEY_encapsulate_init(ctx, nullptr) == 1 &&
              EVP_PKEY_encapsulate(ctx, nullptr, &ctlen, nullptr, &sslen) == 1;
    if (ok)
    {
        ct.resize(ctlen);
        ss.resize(sslen);
        ok = EVP_PKEY_encapsulate(ctx, reinterpret_cast<unsigned char*>(ct.data()), &ctlen,
                                  reinterpret_cast<unsigned char*>(ss.data()), &sslen) == 1;
        ct.resize(ctlen);
        ss.resize(sslen);
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok && ct.size() == mlkem_ct && ss.size() == 32;
}

}   // namespace

std::string sign_with(const host_key& k, std::string_view data)
{
    if (!k.key)
        return {};
    // A certificate signs as its key does: the signature's algorithm is the certificate's without its suffix.
    std::string algo = k.algo;
    if (algo.ends_with(cert_suffix))
        algo.resize(algo.size() - cert_suffix.size());
    const EVP_MD* md = algo == "rsa-sha2-512"          ? EVP_sha512()
                       : algo == "rsa-sha2-256"        ? EVP_sha256()
                       : algo == "ecdsa-sha2-nistp256" ? EVP_sha256()
                                                       : nullptr;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    size_t len = 0;
    std::string sig;
    bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, md, nullptr, k.key) == 1 &&
              EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
    if (ok)
    {
        sig.resize(len);
        ok = EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(sig.data()), &len,
                            reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
        sig.resize(len);
    }
    EVP_MD_CTX_free(ctx);
    if (ok && algo == "ecdsa-sha2-nistp256")
    {
        sig = ecdsa_wire(sig);
        ok = !sig.empty();
    }
    if (!ok)
        return {};
    wire_writer w;
    w.string(algo);
    w.string(sig);
    return w.take();
}

transport::transport(const transport_config& cfg, int64_t now_ms)
    : m_cfg(cfg), m_rx(packet_cipher::none()), m_tx(packet_cipher::none()), m_kex_at_ms(now_ms)
{
    // The identification line, then the server's KEXINIT at once (RFC 4253 4.2, 7.1).
    m_out = m_cfg.ident + "\r\n";
    send_kexinit();
}

bool transport::feed(std::string_view in, int64_t now_ms)
{
    if (m_closed)
        return false;
    m_in.append(in);
    if (!m_version_done)
    {
        if (!take_version())
            return false;
        if (!m_version_done)
            return true;
    }
    if (!take_packets(now_ms))
        return false;
    tick(now_ms);
    return !m_closed;
}

bool transport::take_version()
{
    // "SSH-2.0-<software> [comment]" CR LF, at most 255 bytes with them; a server takes no other lines first.
    const size_t nl = m_in.find('\n', m_in_off);
    if (nl == std::string::npos)
    {
        if (m_in.size() - m_in_off > 255)
        {
            m_closed = true;
            return false;
        }
        return true;
    }
    std::string_view line(m_in.data() + m_in_off, nl - m_in_off);
    if (!line.empty() && line.back() == '\r')
        line.remove_suffix(1);
    if (line.size() > 253 || !(line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-")))
    {
        m_out += "Protocol mismatch.\r\n";
        m_closed = true;
        return false;
    }
    m_client_ident.assign(line);
    m_in_off = nl + 1;
    m_version_done = true;
    return true;
}

bool transport::take_packets(int64_t now_ms)
{
    while (!m_closed)
    {
        const size_t avail = m_in.size() - m_in_off;
        const char* at = m_in.data() + m_in_off;
        if (!m_rx_have_len)
        {
            if (avail < 4)
                break;
            uint32_t len = 0;
            if (!m_rx->length(m_rx_seq, at, len) || len < 5 || len > max_packet)
                return fail(disconnect_protocol_error, "bad packet length");
            m_rx_len = len;
            m_rx_have_len = true;
        }
        const size_t need = 4 + static_cast<size_t>(m_rx_len) + m_rx->trailer();
        if (avail < need)
            break;
        std::string payload;
        if (!m_rx->open(m_rx_seq, at, m_rx_len, payload))
            return fail(disconnect_mac_error, "corrupted packet");
        if (m_zin && !inflate_in(payload))
            return fail(disconnect_compression_error, "bad compressed packet");
        const uint32_t seq = m_rx_seq++;
        m_in_off += need;
        m_rx_have_len = false;
        m_bytes += need;
        if (!packet(std::move(payload), seq, now_ms))
            return false;
    }
    // What was taken leaves the buffer once it is most of it.
    if (m_in_off > 0 && (m_in_off == m_in.size() || m_in_off >= (64u << 10)))
    {
        m_in.erase(0, m_in_off);
        m_in_off = 0;
    }
    return !m_closed;
}

bool transport::packet(std::string payload, uint32_t seq, int64_t now_ms)
{
    if (payload.empty())
        return fail(disconnect_protocol_error, "empty packet");
    const uint8_t type = static_cast<uint8_t>(payload[0]);
    // A wrongly guessed first exchange packet is dropped (RFC 4253 7).
    if (m_skip_guess && type == msg_kex_ecdh_init)
    {
        m_skip_guess = false;
        return true;
    }
    const bool kex_msg = type == msg_kexinit || type == msg_kex_ecdh_init || type == msg_newkeys;
    if (!m_first_done && !kex_msg)
    {
        // Before the first keys nothing but the exchange; under strict exchange not even IGNORE or DEBUG.
        if (m_strict || !(type == msg_ignore || type == msg_debug || type == msg_disconnect))
            return fail(disconnect_protocol_error, "unexpected message before the key exchange is done");
    }
    switch (type)
    {
        case msg_disconnect:
            m_closed = true;
            return false;
        case msg_ignore:
        case msg_debug:
        case msg_unimplemented:
        case msg_ext_info:
            return true;
        case msg_kexinit:
            if (!m_first_done && m_kexinit_c.empty() && seq != 0 && listed_strict(payload))
                return fail(disconnect_protocol_error, "strict key exchange: KEXINIT was not the first packet");
            return on_kexinit(payload);
        case msg_kex_ecdh_init:
            if (m_kex != kex_state::got_init)
                return fail(disconnect_protocol_error, "unexpected key exchange message");
            return on_ecdh_init(payload);
        case msg_newkeys:
            if (m_kex != kex_state::wait_newkeys)
                return fail(disconnect_protocol_error, "unexpected NEWKEYS");
            if (!on_newkeys())
                return false;
            m_kex_at_ms = now_ms;
            return true;
        case msg_service_request:
        {
            wire_reader r(std::string_view(payload).substr(1));
            const std::string_view name = r.string(64);
            if (!r.ok() || name != "ssh-userauth")
                return fail(disconnect_service_not_available, "no such service");
            wire_writer w;
            w.byte(msg_service_accept);
            w.string(name);
            send(w.out());
            return true;
        }
        default:
            if (type >= 50)
            {
                m_upper.emplace_back(std::move(payload), seq);
                return true;
            }
            unimplemented(seq);
            return true;
    }
}

bool transport::listed_strict(std::string_view kexinit)
{
    // The client's kex list, read only to see the strict marker before the exchange is taken up.
    if (kexinit.size() < 17)
        return false;
    wire_reader r(kexinit.substr(17));
    return contains(r.names(), strict_c);
}

bool transport::next(std::string& payload, uint32_t& seq)
{
    if (m_upper.empty())
        return false;
    payload = std::move(m_upper.front().first);
    seq = m_upper.front().second;
    m_upper.pop_front();
    return true;
}

void transport::seal(std::string_view payload)
{
    std::string packed;
    if (m_zout)
    {
        // The stream's zlib header before its first block; each packet ends on a byte its reader opens whole.
        if (!m_zout_head)
        {
            packed.assign("\x78\x01", 2);
            m_zout_head = true;
        }
        m_zout->compress(payload, packed);
        payload = packed;
    }
    if (!m_tx->seal(m_tx_seq++, payload, m_out))
    {
        m_closed = true;
        return;
    }
    m_bytes += payload.size();
}

void transport::send(std::string_view payload)
{
    if (m_closed)
        return;
    // Between the server's KEXINIT and its NEWKEYS only the exchange's own messages go (RFC 4253 7.1); the first
    // KEXINIT goes out at once, so nothing of the layers above leaves before the first keys.
    if (m_kex == kex_state::sent_init || m_kex == kex_state::got_init)
    {
        m_held.emplace_back(payload);
        return;
    }
    seal(payload);
}

void transport::unimplemented(uint32_t seq)
{
    wire_writer w;
    w.byte(msg_unimplemented);
    w.u32(seq);
    send(w.out());
}

void transport::disconnect(uint32_t reason, std::string_view why)
{
    if (m_closed)
        return;
    wire_writer w;
    w.byte(msg_disconnect);
    w.u32(reason);
    w.string(why);
    w.string("");
    seal(w.out());
    m_closed = true;
}

bool transport::fail(uint32_t reason, std::string_view why)
{
    disconnect(reason, why);
    m_closed = true;
    return false;
}

void transport::tick(int64_t now_ms)
{
    if (m_closed || !m_first_done || m_kex != kex_state::idle)
        return;
    if (m_bytes >= m_cfg.rekey_bytes || now_ms - m_kex_at_ms >= m_cfg.rekey_ms)
    {
        send_kexinit();
        m_kex = kex_state::sent_init;
    }
}

void transport::send_kexinit()
{
    wire_writer w;
    w.byte(msg_kexinit);
    char cookie[16];
    RAND_bytes(reinterpret_cast<unsigned char*>(cookie), sizeof cookie);
    w.raw(std::string_view(cookie, sizeof cookie));
    std::string kex(kex_ours);
    // The strict marker belongs to the first exchange only.
    if (!m_first_done)
        kex += "," + std::string(strict_s);
    w.string(kex);
    std::string hosts;
    for (const host_key& k : m_cfg.host_keys)
        hosts += (hosts.empty() ? "" : ",") + k.algo;
    w.string(hosts);
    w.string(ciphers);
    w.string(ciphers);
    w.string(macs);
    w.string(macs);
    w.string(compressions);
    w.string(compressions);
    w.string("");
    w.string("");
    w.boolean(false);
    w.u32(0);
    m_kexinit_s = w.take();
    seal(m_kexinit_s);
    if (m_kex == kex_state::idle)
        m_kex = kex_state::sent_init;
}

bool transport::on_kexinit(std::string_view payload)
{
    if (m_kex == kex_state::got_init || m_kex == kex_state::wait_newkeys)
        return fail(disconnect_protocol_error, "a second KEXINIT in one exchange");
    if (payload.size() < 17)
        return fail(disconnect_protocol_error, "short KEXINIT");
    m_kexinit_c.assign(payload);
    wire_reader r(payload.substr(17));
    const auto kex = r.names();
    const auto host = r.names();
    const auto enc_cs = r.names();
    const auto enc_sc = r.names();
    const auto mac_cs = r.names();
    const auto mac_sc = r.names();
    const auto comp_cs = r.names();
    const auto comp_sc = r.names();
    r.names();
    r.names();
    const bool guess = r.boolean();
    r.u32();
    if (!r.ok())
        return fail(disconnect_protocol_error, "malformed KEXINIT");
    if (!m_first_done)
    {
        m_strict = contains(kex, strict_c);
        m_ext_info = contains(kex, ext_info_c);
    }
    std::string host_ours;
    for (const host_key& k : m_cfg.host_keys)
        host_ours += (host_ours.empty() ? "" : ",") + k.algo;
    algos a;
    a.kex = pick(kex, kex_ours);
    a.host = pick(host, host_ours);
    a.cipher_in = pick(enc_cs, ciphers);
    a.cipher_out = pick(enc_sc, ciphers);
    a.mac_in = cipher_is_aead(a.cipher_in) ? std::string() : pick(mac_cs, macs);
    a.mac_out = cipher_is_aead(a.cipher_out) ? std::string() : pick(mac_sc, macs);
    a.comp_in = pick(comp_cs, compressions);
    a.comp_out = pick(comp_sc, compressions);
    if (a.kex.empty() || a.host.empty() || a.cipher_in.empty() || a.cipher_out.empty() ||
        (!cipher_is_aead(a.cipher_in) && a.mac_in.empty()) || (!cipher_is_aead(a.cipher_out) && a.mac_out.empty()) ||
        a.comp_in.empty() || a.comp_out.empty())
        return fail(disconnect_key_exchange_failed, "no algorithms in common");
    m_algos = std::move(a);
    m_sha384 = m_algos.kex == kex_p384;
    // A client that sent its first exchange packet on a guess that did not hold has it dropped.
    m_skip_guess = guess && !(kex.front() == m_algos.kex && host.front() == m_algos.host);
    if (m_kex == kex_state::idle)
        send_kexinit();
    m_kex = kex_state::got_init;
    return true;
}

bool transport::on_ecdh_init(std::string_view payload)
{
    wire_reader r(payload.substr(1));
    const std::string_view q_c = r.string(4096);
    if (!r.ok())
        return fail(disconnect_protocol_error, "malformed key exchange");
    noise::keypair x;
    if (!noise::generate(x))
        return fail(disconnect_key_exchange_failed, "no key");
    std::string q_s;
    wire_writer kw;
    if (m_algos.kex == kex_mlkem)
    {
        // ML-KEM-768's public key and X25519's: the ciphertext and X25519's back, K = SHA-256 of both secrets.
        if (q_c.size() != mlkem_pk + 32)
            return fail(disconnect_key_exchange_failed, "bad hybrid public key");
        std::string ct, ss_m;
        noise::key peer{}, ss_x{};
        std::memcpy(peer.data(), q_c.data() + mlkem_pk, 32);
        if (!mlkem_encapsulate(q_c.substr(0, mlkem_pk), ct, ss_m) || !noise::dh(x.priv, peer, ss_x))
            return fail(disconnect_key_exchange_failed, "key exchange failed");
        q_s = ct + std::string(reinterpret_cast<const char*>(x.pub.data()), 32);
        std::string k = sha256(ss_m + std::string(reinterpret_cast<const char*>(ss_x.data()), 32));
        OPENSSL_cleanse(ss_m.data(), ss_m.size());
        noise::wipe(ss_x.data(), ss_x.size());
        kw.string(k);
        OPENSSL_cleanse(k.data(), k.size());
    }
    else if (m_algos.kex == kex_p256 || m_algos.kex == kex_p384)
    {
        const bool p384 = m_algos.kex == kex_p384;
        std::string secret;
        if (q_c.size() != (p384 ? 97u : 65u) || q_c[0] != 0x04 || !ecdh(p384 ? "P-384" : "P-256", q_c, q_s, secret))
            return fail(disconnect_key_exchange_failed, "bad ECDH public key");
        kw.mpint(secret);
        OPENSSL_cleanse(secret.data(), secret.size());
    }
    else
    {
        if (q_c.size() != 32)
            return fail(disconnect_key_exchange_failed, "bad X25519 public key");
        noise::key peer{}, ss{};
        std::memcpy(peer.data(), q_c.data(), 32);
        if (!noise::dh(x.priv, peer, ss))
            return fail(disconnect_key_exchange_failed, "key exchange failed");
        q_s.assign(reinterpret_cast<const char*>(x.pub.data()), 32);
        kw.mpint(std::string_view(reinterpret_cast<const char*>(ss.data()), 32));
        noise::wipe(ss.data(), ss.size());
    }
    m_k = kw.take();
    const host_key* hk = nullptr;
    for (const host_key& k : m_cfg.host_keys)
        if (k.algo == m_algos.host)
            hk = &k;
    if (!hk)
        return fail(disconnect_key_exchange_failed, "no host key");
    wire_writer hw;
    hw.string(m_client_ident);
    hw.string(m_cfg.ident);
    hw.string(m_kexinit_c);
    hw.string(m_kexinit_s);
    hw.string(hk->blob);
    hw.string(q_c);
    hw.string(q_s);
    hw.raw(m_k);
    m_h = digest(hw.out());
    m_host_blob = hk->blob;
    if (m_session_id.empty())
        m_session_id = m_h;
    const std::string sig = sign_with(*hk, m_h);
    if (sig.empty())
        return fail(disconnect_key_exchange_failed, "host key signature failed");
    wire_writer reply;
    reply.byte(msg_kex_ecdh_reply);
    reply.string(hk->blob);
    reply.string(q_s);
    reply.string(sig);
    seal(reply.out());
    // Client to server: IV 'A', key 'C', MAC 'E'; server to client: 'B', 'D', 'F' (RFC 4253 7.2).
    m_rx_next = packet_cipher::make(m_algos.cipher_in, m_algos.mac_in,
                                    derive('C', cipher_key_len(m_algos.cipher_in)),
                                    derive('A', cipher_iv_len(m_algos.cipher_in)),
                                    derive('E', mac_key_len(m_algos.mac_in)), false);
    m_tx_next = packet_cipher::make(m_algos.cipher_out, m_algos.mac_out,
                                    derive('D', cipher_key_len(m_algos.cipher_out)),
                                    derive('B', cipher_iv_len(m_algos.cipher_out)),
                                    derive('F', mac_key_len(m_algos.mac_out)), true);
    OPENSSL_cleanse(m_k.data(), m_k.size());
    m_k.clear();
    if (!m_rx_next || !m_tx_next)
        return fail(disconnect_key_exchange_failed, "keys not made");
    const char newkeys = static_cast<char>(msg_newkeys);
    seal(std::string_view(&newkeys, 1));
    m_tx = std::move(m_tx_next);
    m_zlib_out_next = m_algos.comp_out == zlib_openssh;
    m_zlib_in_next = m_algos.comp_in == zlib_openssh;
    m_zlib_out = m_zlib_out_next;
    compression_chosen();
    if (m_strict)
        m_tx_seq = 0;
    m_kex = kex_state::wait_newkeys;
    // EXT_INFO right after the first NEWKEYS, for a client that asked (RFC 8308 2.4).
    if (!m_first_done && m_ext_info)
    {
        wire_writer e;
        e.byte(msg_ext_info);
        e.u32(2);
        e.string("server-sig-algs");
        e.string(m_cfg.server_sig_algs);
        // A signature bound to this host key (PROTOCOL 2.5), so one made for another server is no good here.
        e.string("publickey-hostbound@openssh.com");
        e.string("0");
        seal(e.out());
    }
    while (!m_held.empty())
    {
        seal(m_held.front());
        m_held.pop_front();
    }
    if (m_auth_held)
    {
        m_auth_held = false;
        m_authenticated = true;
        compression_chosen();
    }
    return true;
}

std::string transport::digest(std::string_view data) const
{
    return m_sha384 ? sha384(data) : sha256(data);
}

bool transport::on_newkeys()
{
    m_rx = std::move(m_rx_next);
    m_zlib_in = m_zlib_in_next;
    compression_chosen();
    if (m_strict)
        m_rx_seq = 0;
    m_newkeys_in = true;
    m_first_done = true;
    m_kex = kex_state::idle;
    m_kexinit_c.clear();
    m_bytes = 0;
    return true;
}

void transport::authenticated()
{
    // A USERAUTH_SUCCESS held behind an exchange goes out as it was, uncompressed; compression begins after it.
    if (!m_held.empty())
    {
        m_auth_held = true;
        return;
    }
    m_authenticated = true;
    compression_chosen();
}

void transport::compression_chosen()
{
    if (!m_authenticated)
        return;
    // One stream each way for the connection: a later exchange that keeps zlib keeps it going.
    if (m_zlib_out && !m_zout)
        m_zout = std::make_unique<deflater>();
    else if (!m_zlib_out)
        m_zout.reset();
    if (m_zlib_in && !m_zin)
        m_zin = std::make_unique<inflater>();
    else if (!m_zlib_in)
        m_zin.reset();
}

bool transport::inflate_in(std::string& payload)
{
    std::string_view in = payload;
    if (!m_zin_head)
    {
        // CMF and FLG (RFC 1950): deflate, a window of at most 32 KiB, no dictionary, the check holding.
        if (in.size() < 2)
            return false;
        const auto cmf = static_cast<uint8_t>(in[0]), flg = static_cast<uint8_t>(in[1]);
        if ((cmf & 0x0F) != 8 || (cmf >> 4) > 7 || (flg & 0x20) || ((cmf << 8) | flg) % 31 != 0)
            return false;
        in.remove_prefix(2);
        m_zin_head = true;
    }
    m_zin->feed(reinterpret_cast<const uint8_t*>(in.data()), in.size());
    std::string out;
    if (m_zin->run(out, max_packet) != inflater::result::need_input)
        return false;
    payload = std::move(out);
    return !payload.empty();
}

std::string transport::derive(char letter, size_t len) const
{
    if (len == 0)
        return {};
    // K1 = HASH(K || H || X || session_id), Kn = HASH(K || H || K1 || ... || Kn-1) (RFC 4253 7.2).
    std::string out = digest(m_k + m_h + letter + m_session_id);
    while (out.size() < len)
        out += digest(m_k + m_h + out);
    out.resize(len);
    return out;
}

}   // namespace socketley::ssh
