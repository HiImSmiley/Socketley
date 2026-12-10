#pragma once
// SSH's transport layer (RFC 4253) as a server speaks it, apart from any socket: bytes in, bytes out, and the upper
// layers' messages between. The version exchange; the key exchange in mlkem768x25519-sha256 (ML-KEM-768 with X25519,
// draft-ietf-sshm-mlkem-hybrid-kex), curve25519-sha256 (RFC 8731) or ecdh-sha2-nistp256/384 (RFC 5656), signed by an
// Ed25519, ECDSA P-256 or RSA host key (rsa-sha2-512/256, RFC 8332), or a certificate of one; the ciphers of
// ssh_cipher.h; strict key exchange (kex-strict-s-v00@openssh.com,
// against the Terrapin prefix truncation: sequence numbers reset at each NEWKEYS, nothing but the exchange before the
// first); EXT_INFO with server-sig-algs for a client that asks (RFC 8308); zlib@openssh.com, a zlib stream each way
// from the sign-in on (ssh -C); and a new exchange after a GiB either way or an hour, or whenever the client starts
// one. The ssh-userauth service is accepted here; every message of 50 and up goes to the layers above.
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "ssh_wire.h"
#include "../crypto/ssh_cipher.h"
#include "../util/deflate.h"
#include "../util/inflate.h"

typedef struct evp_pkey_st EVP_PKEY;

namespace socketley::ssh
{

// A host key as one signature algorithm offers it: "ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512" /
// "rsa-sha2-256" over the same RSA key, or a certificate's algorithm ("ssh-ed25519-cert-v01@openssh.com") with the
// certificate as its blob; the key is the caller's and outlives the transport.
struct host_key
{
    std::string algo;
    EVP_PKEY*   key{nullptr};
    std::string blob;
};

// `data` signed by `k` in its algorithm, as an SSH signature blob (the algorithm's name and the signature); empty when
// the signature fails.
std::string sign_with(const host_key& k, std::string_view data);

struct transport_config
{
    std::vector<host_key> host_keys;
    // The identification line, without its CR LF.
    std::string ident{"SSH-2.0-socketley"};
    // The user key algorithms the authentication takes, told by server-sig-algs.
    std::string server_sig_algs{"ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,"
                                "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
                                "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com"};
    uint64_t rekey_bytes{1ull << 30};
    int64_t  rekey_ms{3600 * 1000};
};

class transport
{
public:
    // The packet a client may send at most (RFC 4253 6.1 asks for 35,000; OpenSSH takes 256 KiB).
    static constexpr uint32_t max_packet = 256u * 1024 + 1024;

    transport(const transport_config& cfg, int64_t now_ms);

    // Bytes the client sent, taken as far as they go; false when the connection is to end (a DISCONNECT the reason
    // why may wait in out()).
    bool feed(std::string_view in, int64_t now_ms);
    // What is to be sent to the client, taken by the caller.
    std::string& out() { return m_out; }
    // The next message of the layers above (50 and up), its sequence number for an UNIMPLEMENTED.
    bool next(std::string& payload, uint32_t& seq);
    // A message of the layers above sent, or kept until a key exchange under way is done; one of two parts has its
    // body encrypted from where it lies.
    void send(std::string_view payload) { send(payload, {}); }
    void send(std::string_view head, std::string_view body);
    void unimplemented(uint32_t seq);
    // A DISCONNECT sent; nothing more is taken or sent after it.
    void disconnect(uint32_t reason, std::string_view why);
    // A new key exchange begun when the keys have carried enough or lasted long enough.
    void tick(int64_t now_ms);
    // The user signed in, its USERAUTH_SUCCESS just sent: zlib@openssh.com, where it was chosen, compresses from here.
    void authenticated();

    bool closed() const { return m_closed; }
    // The first exchange is done: the session's id is known and packets are sealed.
    bool established() const { return !m_session_id.empty() && m_newkeys_in; }
    const std::string& session_id() const { return m_session_id; }
    // The host key blob the exchange was signed with, which publickey-hostbound binds a signature to.
    const std::string& host_key_blob() const { return m_host_blob; }
    const std::string& client_ident() const { return m_client_ident; }

private:
    enum class kex_state { idle, sent_init, got_init, wait_newkeys };
    struct algos
    {
        std::string kex, host, cipher_in, cipher_out, mac_in, mac_out, comp_in, comp_out;
    };
    // The next packet's payload opened from its zlib stream; false for one that is not, or opens past max_packet.
    bool inflate_in(std::string& payload);
    // Compression each way as the keys in use chose it, and whether it runs (after the sign-in).
    void compression_chosen();

    bool take_version();
    bool take_packets(int64_t now_ms);
    bool packet(std::string payload, uint32_t seq, int64_t now_ms);
    void seal(std::string_view head, std::string_view body = {});
    void send_kexinit();
    bool on_kexinit(std::string_view payload);
    bool on_ecdh_init(std::string_view payload);
    bool on_newkeys();
    // Whether a KEXINIT names the client's strict-exchange marker.
    static bool listed_strict(std::string_view kexinit);
    bool fail(uint32_t reason, std::string_view why);
    std::string derive(char letter, size_t len) const;

    const transport_config& m_cfg;
    std::string m_out;
    std::string m_in;
    size_t m_in_off{0};
    bool m_version_done{false};
    bool m_closed{false};
    std::string m_client_ident;

    std::unique_ptr<packet_cipher> m_rx, m_tx;
    std::unique_ptr<packet_cipher> m_rx_next, m_tx_next;
    uint32_t m_rx_seq{0}, m_tx_seq{0};
    // A packet whose length was read, waiting for its bytes.
    uint32_t m_rx_len{0};
    bool m_rx_have_len{false};

    kex_state m_kex{kex_state::idle};
    std::string m_kexinit_c, m_kexinit_s;
    algos m_algos;
    bool m_strict{false};
    bool m_ext_info{false};
    bool m_skip_guess{false};
    bool m_newkeys_in{false};
    bool m_first_done{false};
    std::string m_k, m_h, m_session_id, m_host_blob;
    // SHA-384 for ecdh-sha2-nistp384, SHA-256 for the rest.
    std::string digest(std::string_view data) const;
    std::deque<std::string> m_held;
    std::deque<std::pair<std::string, uint32_t>> m_upper;
    uint64_t m_bytes{0};
    int64_t m_kex_at_ms{0};
    // zlib@openssh.com: chosen each way by the keys in use, running once the user signed in; one stream each way for
    // the whole connection, its two-byte zlib header at its start.
    bool m_authenticated{false};
    bool m_auth_held{false};
    bool m_zlib_in{false}, m_zlib_out{false};
    bool m_zin_head{false}, m_zout_head{false};
    std::unique_ptr<deflater> m_zout;
    std::unique_ptr<inflater> m_zin;
    // The compression of the keys the next NEWKEYS brings, each way.
    bool m_zlib_in_next{false}, m_zlib_out_next{false};
};

}   // namespace socketley::ssh
