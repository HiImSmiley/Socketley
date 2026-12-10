#pragma once
// SSH's binary packets (RFC 4253 6) sealed and opened one direction at a time, in the ciphers a server offers today:
// chacha20-poly1305@openssh.com (PROTOCOL.chacha20poly1305), aes256-gcm@openssh.com and aes128-gcm@openssh.com
// (RFC 5647 as OpenSSH speaks it), and aes256-ctr / aes128-ctr with hmac-sha2-256-etm@openssh.com or
// hmac-sha2-512-etm@openssh.com; and "none" for the packets before the first NEWKEYS.
//
// In each of them the packet's length is read off its first four bytes (in the clear, or under chacha's header key),
// so a reader knows how much to wait for before anything else is opened.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace socketley::ssh
{

// The sizes a cipher and a MAC take from the key exchange; 0 for a name not had here.
size_t cipher_key_len(std::string_view cipher);
size_t cipher_iv_len(std::string_view cipher);
// An AEAD cipher carries its own tag, and no MAC is negotiated for it.
bool cipher_is_aead(std::string_view cipher);
size_t mac_key_len(std::string_view mac);

class packet_cipher
{
public:
    virtual ~packet_cipher() = default;
    // "none" for the packets before the first key exchange; else the cipher and (for one that is not AEAD) the MAC,
    // keyed as the exchange derived them; null for a name not had here.
    static std::unique_ptr<packet_cipher> none();
    static std::unique_ptr<packet_cipher> make(std::string_view cipher, std::string_view mac, std::string_view key,
                                               std::string_view iv, std::string_view mac_key, bool sealing);

    // What the padding rounds to, and what follows the packet on the wire (a tag or a MAC).
    virtual size_t block() const = 0;
    virtual size_t trailer() const = 0;
    // Whether the four length bytes stand outside what the padding rounds (an AEAD or encrypt-then-MAC cipher).
    virtual bool length_apart() const = 0;

    // `head` and `body` made one packet's payload (with its length, padding length and random padding) and sealed onto
    // `out` as the sequence number `seq` says; the body is encrypted from where it lies, never copied first.
    virtual bool seal(uint32_t seq, std::string_view head, std::string_view body, std::string& out) = 0;
    bool seal(uint32_t seq, std::string_view payload, std::string& out) { return seal(seq, payload, {}, out); }
    // The packet length its first four wire bytes give.
    virtual bool length(uint32_t seq, const char* first4, uint32_t& len) = 0;
    // The packet of `4 + len + trailer()` wire bytes at `wire` checked and opened: its payload into `payload`.
    virtual bool open(uint32_t seq, const char* wire, uint32_t len, std::string& payload) = 0;
};

}   // namespace socketley::ssh
