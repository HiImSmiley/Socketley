// Fuzz target: the OpenSSH key and certificate reader (socketley/shared/crypto/ssh_cert.h), which an idp with
// --ssh-ca runs on every public key a signed-in person sends it to certify.
//
// The first input byte picks what the rest is: a certificate blob (low bits 00), a key revocation list (10, the
// reader sshd's RevokedKeys and the idp's --ssh-ca share), or an authorized_keys line (odd).
//
// Properties checked, beyond "did it crash":
//   * a certificate read whole was read from every byte of its input, the signed part a prefix of it;
//   * a key line read writes back to a line that reads to the same key;
//   * a KRL of any bytes is read or refused, for a key and for a certificate alike; and the list krl_of writes for a
//     serial revokes that serial's certificate of its authority and no other serial's.
//
// WHAT THIS TARGET DOES NOT COVER: the signature's mathematics, which OpenSSL owns, and the idp's checks of the
// account and the token before a key is read.

#include "fuzz_common.h"
#include "shared/crypto/ssh_cert.h"

#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 64 * 1024)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::string why;
    if ((data[0] & 3) == 2)
    {
        // An Ed25519 key blob: its type and 32 bytes, the authority's and the subject's told apart by their bytes.
        const auto ed25519 = [](char fill)
        {
            std::string b("\0\0\0\x0bssh-ed25519\0\0\0\x20", 19);
            b.append(32, fill);
            return b;
        };
        static const std::string ca = ed25519('\x11'), key = ed25519('\x22');
        socketley::ssh::cert c;
        c.type = "ssh-ed25519-cert-v01@openssh.com";
        c.subject_blob = key;
        c.signature_key = ca;
        c.key_id = "fuzz";
        for (size_t i = 0; i < 8 && i < in.size(); ++i)
            c.serial = c.serial << 8 | static_cast<uint8_t>(in[i]);
        bool revoked = false;
        socketley::ssh::krl_revokes(in, key, &c, revoked, why);
        socketley::ssh::krl_revokes(in, key, nullptr, revoked, why);
        const std::string krl = socketley::ssh::krl_of(ca, {c.serial}, 1);
        revoked = false;
        FUZZ_CHECK(socketley::ssh::krl_revokes(krl, key, &c, revoked, why) && revoked,
                   "a KRL krl_of wrote for a serial does not revoke that serial's certificate");
        c.serial ^= 1;
        revoked = true;
        FUZZ_CHECK(socketley::ssh::krl_revokes(krl, key, &c, revoked, why) && !revoked,
                   "a KRL krl_of wrote for a serial revokes another serial's certificate");
        return 0;
    }
    if ((data[0] & 1) == 0)
    {
        socketley::ssh::cert c;
        if (socketley::ssh::parse_cert(in, c, why))
        {
            FUZZ_CHECK(in.starts_with(c.signed_part), "the signed part is not the front of the certificate");
            FUZZ_CHECK(c.signed_part.size() < in.size(), "a certificate with no signature after its signed part");
            socketley::ssh::verify_cert(c);
        }
        else
            FUZZ_CHECK(!why.empty(), "a certificate refused without saying why");
        return 0;
    }
    socketley::ssh::public_key k;
    if (!socketley::ssh::parse_public_key(in, k, why))
        return 0;
    socketley::ssh::public_key again;
    FUZZ_CHECK(socketley::ssh::parse_public_key(socketley::ssh::line_of(k.blob, k.comment), again, why),
               "a key read does not read again from the line it writes");
    FUZZ_CHECK(again.blob == k.blob && again.type == k.type, "a key written and read again is another key");
    socketley::ssh::fingerprint(k.blob);
    return 0;
}
