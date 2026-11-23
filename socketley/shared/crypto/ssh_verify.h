#pragma once
// A user's SSH signature checked against the public key blob it is made with (RFC 4252 7): ssh-ed25519 (RFC 8709),
// ecdsa-sha2-nistp256 (RFC 5656) and RSA in rsa-sha2-256 / rsa-sha2-512 (RFC 8332); "ssh-rsa" over SHA-1 is not
// taken, as OpenSSH no longer takes it.
#include <string>
#include <string_view>

namespace socketley::ssh
{

// The signature algorithm a key blob is checked in when the client names `algo` for it: the algorithm itself for
// a plain key ("ssh-ed25519", "rsa-sha2-512" over an "ssh-rsa" blob), or a certificate algorithm's base
// ("rsa-sha2-512-cert-v01@openssh.com" is checked as "rsa-sha2-512"); empty when the two do not go together.
std::string signature_algo(std::string_view algo, std::string_view key_type);

// Whether `sig_blob` (the algorithm's name and the signature) is the key `key_blob`'s over `data` in `algo`.
bool verify_signature(std::string_view key_blob, std::string_view algo, std::string_view sig_blob,
                      std::string_view data);

}   // namespace socketley::ssh
