#pragma once
// Noise's transport after a handshake: a CipherState per direction, each message sealed under the next counter, and
// over a byte stream every message a record of a big-endian u16 length and the sealed bytes.  Pure, no socket.
#include <cstdint>
#include <string>
#include <string_view>

#include "noise_primitives.h"

namespace socketley::noise
{

// The largest plaintext one record carries: Noise's 65535 bytes less the tag.
inline constexpr size_t max_record_plain = 65535 - tag_bytes;
// A side that has sealed or opened this many messages under one key stops rather than come near the nonce Noise
// reserves; a link reconnects long before.
inline constexpr uint64_t max_nonce = (uint64_t{1} << 60);

class cipher_state
{
public:
    bool set_key(const uint8_t k[key_bytes]);
    bool has_key() const { return m_k.has_key(); }
    bool encrypt(std::string_view ad, std::string_view plain, std::string& out);
    bool decrypt(std::string_view ad, std::string_view sealed, std::string& out);
    uint64_t nonce() const { return m_n; }
    // The counter written big-endian into the nonce, as Tailscale's control protocol has it, not Noise's little-endian.
    void counter_big_endian() { m_big = true; }
    // The cipher itself, for a transport that counts its own nonces (WireGuard's, a counter in every message).
    aead take() { return std::move(m_k); }

private:
    aead m_k;
    uint64_t m_n{0};
    bool m_big{false};
};

// Both directions of a link once its handshake is done, and the records on its byte stream.
class transport
{
public:
    transport() = default;
    transport(cipher_state send, cipher_state recv) : m_send(std::move(send)), m_recv(std::move(recv)) {}

    // `plain` sealed as as many records as it takes, appended to `out`; false once a primitive failed or the
    // nonces ran out, after which nothing more is sealed.
    bool seal(std::string_view plain, std::string& out);
    // Bytes read from the stream: every record that is whole opened and its plaintext appended to `plain`, a partial
    // one kept; false, with error() set, once a record was not authentic, after which the link is to be closed.
    bool open(std::string_view bytes, std::string& plain);
    const std::string& error() const { return m_error; }
    // What open() holds of a record not yet whole.
    size_t buffered() const { return m_in.size(); }

private:
    cipher_state m_send;
    cipher_state m_recv;
    std::string m_in;
    std::string m_error;
    bool m_broken{false};
};

}   // namespace socketley::noise
