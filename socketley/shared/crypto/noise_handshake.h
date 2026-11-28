#pragma once
// Noise's handshake (revision 34) for the pattern IK with 25519, ChaChaPoly and BLAKE2s: the initiator knows the
// responder's static key before it begins and sends its own encrypted in the first message, so one round trip
// authenticates both sides.  Pure: bytes in and out, no socket.
//
//   IK:
//     <- s
//     ...
//     -> e, es, s, ss
//     <- e, ee, se
#include <cstdint>
#include <string>
#include <string_view>

#include "noise_primitives.h"
#include "noise_transport.h"

namespace socketley::noise
{

inline constexpr std::string_view ik_protocol = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
// IK with the pre-shared key mixed in at the end of the second message: WireGuard's handshake (whitepaper 5.4).
inline constexpr std::string_view ikpsk2_protocol = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
// The largest message Noise allows, handshake or transport.
inline constexpr size_t max_message = 65535;
// What IK's first message is beyond its payload: e, s sealed, and the payload's tag.
inline constexpr size_t ik_first_overhead = key_bytes + key_bytes + tag_bytes + tag_bytes;
// And the second: e and the payload's tag.
inline constexpr size_t ik_second_overhead = key_bytes + tag_bytes;

// Noise's SymmetricState: the chaining key, the handshake hash, and the cipher keyed as the handshake goes.
class symmetric_state
{
public:
    bool init(std::string_view protocol);
    void mix_hash(std::string_view data);
    bool mix_key(std::string_view ikm);
    // Noise's MixKeyAndHash, a pre-shared key's token: the chaining key, a hash mixed in, and the cipher's key.
    bool mix_key_and_hash(std::string_view ikm);
    bool encrypt_and_hash(std::string_view plain, std::string& out);
    bool decrypt_and_hash(std::string_view sealed, std::string& out);
    // The two transport ciphers, initiator-to-responder first.
    bool split(cipher_state& first, cipher_state& second);
    const hash& handshake_hash() const { return m_h; }
    symmetric_state() = default;
    symmetric_state(symmetric_state&&) = default;
    symmetric_state& operator=(symmetric_state&&) = default;
    ~symmetric_state();

private:
    hash m_ck{};
    hash m_h{};
    aead m_k;
    uint64_t m_n{0};
    bool m_ok{true};
};

class ik_handshake
{
public:
    // The side that dials, holding `s` and knowing the responder's `rs`.
    static ik_handshake initiator(const keypair& s, const key& rs, std::string_view prologue);
    // The side that answers, holding `s`, which learns the initiator's static key from the first message.
    static ik_handshake responder(const keypair& s, std::string_view prologue);
    // IKpsk2 (WireGuard's): every ephemeral also mixed into the key, as a psk pattern's `e` is, and `psk` mixed in
    // at the end of the second message; WireGuard without a pre-shared key uses 32 zero bytes.
    static ik_handshake initiator_psk2(const keypair& s, const key& rs, const key& psk, std::string_view prologue);
    static ik_handshake responder_psk2(const keypair& s, const key& psk, std::string_view prologue);

    // The ephemeral the next written message uses, instead of a fresh one; for test vectors only.
    void use_ephemeral(const keypair& e) { m_e = e; m_fixed_e = true; }

    // The next message with `payload`, appended to `out`; false when it is not this side's turn, the payload makes it
    // longer than Noise allows, or a primitive failed.
    bool write_message(std::string_view payload, std::string& out);
    // The far side's next message, its payload appended to `payload`; false when it is not authentic, has the wrong
    // shape, or is not that side's turn, after which the handshake is over for good.
    bool read_message(std::string_view msg, std::string& payload);

    bool done() const { return m_step == 2 && !m_failed; }
    bool failed() const { return m_failed; }
    const key& remote_static() const { return m_rs; }
    const hash& handshake_hash() const { return m_ss.handshake_hash(); }
    // Once done(): the cipher this side sends with and the one it receives with.
    bool split(cipher_state& send, cipher_state& recv);

private:
    ik_handshake() = default;
    bool begin(std::string_view prologue);
    bool m_psk2{false};
    key m_psk{};
    bool fail() { m_failed = true; return false; }

    bool m_initiator{false};
    int m_step{0};
    bool m_failed{false};
    bool m_fixed_e{false};
    symmetric_state m_ss;
    keypair m_s;
    keypair m_e;
    key m_rs{};
    key m_re{};
};

}   // namespace socketley::noise
