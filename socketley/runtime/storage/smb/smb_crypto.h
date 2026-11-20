#pragma once
// What SMB 3 keys, signs and seals with (MS-SMB2 3.1.4, 3.2.4.1.1, 3.3.5.2.1.1): the dialect and algorithms a server
// chooses from a client's offer, 3.1.1's preauth integrity hash, the keys a session's key is made into, a message's
// signature, and the transform header that carries an encrypted one.
#include <cstdint>
#include <string>
#include <string_view>

#include "smb_codec.h"

namespace socketley::storage::smb
{

// The highest dialect both speak, 0 for none.
uint16_t choose_dialect(const negotiate_req& r);
// The cipher and signing algorithm a 3.1.1 server picks, GCM and GMAC first: 0 for no cipher, and `signing` stays
// AES-CMAC when the client offered no signing context.
uint16_t choose_cipher(const negotiate_req& r);
uint16_t choose_signing(const negotiate_req& r);

// SHA-512 of the hash so far and `message`, as each NEGOTIATE and SESSION_SETUP of 3.1.1 extends it.
std::string preauth_next(std::string_view hash, std::string_view message);
inline std::string preauth_start()
{
    return std::string(64, '\0');
}

struct session_keys
{
    std::string signing;
    // Server to client, and client to server.
    std::string encrypt;
    std::string decrypt;
    std::string application;
};
// The keys of a session whose sign-in gave `session_key`, for `dialect`, `preauth` (3.1.1's hash once the session is
// set up) and `cipher` (a 256-bit one takes the whole key).
session_keys derive_keys(uint16_t dialect, std::string_view session_key, std::string_view preauth, uint16_t cipher);

// The signature of `msg` (a whole message, its signature field taken as zero): HMAC-SHA256 for 2.x, AES-CMAC for 3.x,
// AES-GMAC for 3.1.1 when negotiated, the nonce from its MessageId and whether it is the server's and a CANCEL.
std::string signature_of(uint16_t dialect, uint16_t signing, std::string_view key, std::string_view msg);
// Writes the signature into `msg` and sets its signed flag.
void sign(uint16_t dialect, uint16_t signing, std::string_view key, std::string& msg);
// The same of the `n` bytes at `msg`, where they lie.
void sign(uint16_t dialect, uint16_t signing, std::string_view key, char* msg, size_t n);
bool signature_holds(uint16_t dialect, uint16_t signing, std::string_view key, std::string_view msg);

// The transform header (0xFD 'S' 'M' 'B') around `plain`, sealed under `key` with `nonce_counter` (unique per key) for
// session `session_id`; empty on failure.
inline constexpr size_t transform_size = 52;
std::string seal_message(uint16_t cipher, std::string_view key, uint64_t nonce_counter, uint64_t session_id,
                         std::string_view plain);
// The same where the bytes lie: the `n` at `msg` sealed in place and their transform header written to the
// transform_size bytes at `head`.
bool seal_in_place(uint16_t cipher, std::string_view key, uint64_t nonce_counter, uint64_t session_id, char* head,
                   char* msg, size_t n);
// The plain message of a transformed one, and its session; false when the tag does not hold or the header is bad.
bool open_message(uint16_t cipher, std::string_view key, std::string_view sealed, std::string& plain);
// The same in place: the `n` bytes at `sealed` (header and all) opened where they lie, the message after the header.
bool open_in_place(uint16_t cipher, std::string_view key, char* sealed, size_t n);
// The session a transform header names, without opening it.
bool transform_session(std::string_view sealed, uint64_t& session_id);

}   // namespace socketley::storage::smb
