// Fuzz target: what a stranger's browser posts for a passkey -- the CBOR of shared/util/cbor, the attestation object,
// the authenticator data and its COSE key, and the client data JSON of shared/crypto/webauthn.
//
// The first byte picks what the rest is; the last choice is a real assertion of a fixed Ed25519 key whose signed bytes
// the input mutates.
//
// Properties checked, beyond "did it crash":
//   * a CBOR item skipped whole ends within the input, and skipped again from its start ends at the same byte;
//   * every view the authenticator data and the attestation give points inside the input;
//   * a COSE key taken uses no more bytes than it was given, is of one of the three algorithms and verifies nothing
//     for empty data with an empty signature;
//   * client data taken has a challenge no longer than its JSON;
//   * an assertion whose authenticator data or client data was changed by the input is never taken, and the
//     unchanged one always is.

#include "fuzz_common.h"
#include "shared/crypto/jws.h"
#include "shared/crypto/webauthn.h"
#include "shared/util/base64.h"
#include "shared/util/cbor.h"

#include <openssl/evp.h>

#include <string>
#include <string_view>
#include <vector>

namespace wa = socketley::webauthn;

namespace
{

bool inside(std::string_view part, std::string_view whole)
{
    return part.empty() || (part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size());
}

const std::string rp = "example.com";
const std::vector<std::string> origins{"https://example.com"};
const std::string challenge(32, 'c');

struct signer
{
    EVP_PKEY* key{nullptr};
    wa::public_key pub;

    signer()
    {
        const unsigned char seed[32] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
        key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed, sizeof seed);
        unsigned char raw[32];
        size_t n = sizeof raw;
        FUZZ_CHECK(key && EVP_PKEY_get_raw_public_key(key, raw, &n) == 1, "the fixed key is made");
        // The COSE OKP key of it, read as an authenticator's would be.
        std::string cose = "\xa4\x01\x01\x03\x27\x20\x06\x21\x58\x20";
        cose.append(reinterpret_cast<const char*>(raw), 32);
        size_t used = 0;
        std::string why;
        FUZZ_CHECK(wa::read_cose_key(cose, used, pub, why), "the fixed key's COSE form is read");
    }

    std::string sign(std::string_view data) const
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        std::string out(64, '\0');
        size_t n = out.size();
        const bool ok = ctx && EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, key) == 1 &&
                        EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(out.data()), &n,
                                       reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
        EVP_MD_CTX_free(ctx);
        FUZZ_CHECK(ok && n == 64, "the fixed key signs");
        return out;
    }
};

const signer& fixed()
{
    static const signer s;
    return s;
}

void cbor_items(std::string_view in)
{
    socketley::cbor::reader r(in);
    if (!r.skip())
        return;
    const size_t end = r.pos();
    FUZZ_CHECK(end <= in.size(), "a skipped item ends within the input");
    socketley::cbor::reader again(in.substr(0, end));
    FUZZ_CHECK(again.skip() && again.done(), "the item alone skips to its end");
    // Item by item, as the parsers read: heads and strings within what is left.
    socketley::cbor::reader walk(in);
    socketley::cbor::head h;
    std::string_view s;
    for (int i = 0; i < 4096 && walk.next(h, &s); ++i)
    {
        FUZZ_CHECK(inside(s, in), "a string read lies in the input");
        FUZZ_CHECK(walk.pos() <= in.size(), "the reader stays within the input");
    }
}

void auth_data(std::string_view in)
{
    wa::auth_data ad;
    std::string why;
    if (!wa::parse_auth_data(in, ad, why))
    {
        FUZZ_CHECK(!why.empty(), "a refusal says why");
        return;
    }
    FUZZ_CHECK(ad.rp_id_hash.size() == 32 && inside(ad.rp_id_hash, in), "the RP ID hash is the input's 32 bytes");
    FUZZ_CHECK(inside(ad.aaguid, in) && inside(ad.cred_id, in), "the attested views lie in the input");
    FUZZ_CHECK(ad.cred_id.size() <= wa::max_credential_id, "a credential id is within its bound");
    if (ad.flags & wa::flag_at)
        FUZZ_CHECK(!ad.cred_id.empty() && !ad.key.spki.empty(), "attested data names a credential and its key");
}

void attestation(std::string_view in)
{
    std::string_view fmt, ad;
    std::string why;
    if (!wa::parse_attestation(in, fmt, ad, why))
        return;
    FUZZ_CHECK(inside(fmt, in) && inside(ad, in), "the format and the authenticator data lie in the input");
    auth_data(ad);
    // A registration of it, against a challenge the input cannot know, is never taken.
    wa::registration r;
    const wa::expected e{challenge, rp, origins, false};
    const std::string cd = "{\"type\":\"webauthn.create\",\"challenge\":\"" + socketley::base64url::encode(challenge) +
                           "\",\"origin\":\"https://example.com\"}";
    if (wa::check_registration(e, cd, in, r, why))
    {
        FUZZ_CHECK(ad.substr(0, 32) == socketley::jws::sha256(rp), "a registration taken is for the RP ID");
        FUZZ_CHECK((ad[32] & wa::flag_up) != 0, "a registration taken had the user present");
    }
}

void cose_key(std::string_view in)
{
    size_t used = 0;
    wa::public_key k;
    std::string why;
    if (!wa::read_cose_key(in, used, k, why))
        return;
    FUZZ_CHECK(used <= in.size(), "a key uses no more bytes than it was given");
    FUZZ_CHECK(k.alg == wa::es256 || k.alg == wa::eddsa || k.alg == wa::rs256, "a key is of one of the three algorithms");
    FUZZ_CHECK(!k.spki.empty(), "a key taken has its SPKI");
    FUZZ_CHECK(!wa::verify(k, "", ""), "an empty signature verifies nothing");
}

void client_data(std::string_view in)
{
    wa::client_data cd;
    std::string why;
    if (!wa::parse_client_data(in, cd, why))
        return;
    FUZZ_CHECK(cd.challenge.size() <= in.size() && cd.origin.size() <= in.size(), "what client data says came from it");
}

// A real assertion, its authenticator data and client data overwritten where the input says.
void assertion(std::string_view in)
{
    const signer& s = fixed();
    const std::string ad0 = socketley::jws::sha256(rp) + std::string("\x05\x00\x00\x00\x07", 5);
    const std::string cd0 = "{\"type\":\"webauthn.get\",\"challenge\":\"" + socketley::base64url::encode(challenge) +
                            "\",\"origin\":\"https://example.com\",\"crossOrigin\":false}";
    const std::string sig = s.sign(ad0 + socketley::jws::sha256(cd0));
    std::string ad = ad0, cd = cd0;
    // Pairs of (where, what): an even byte's position in the joined bytes, then the byte put there.
    for (size_t i = 0; i + 1 < in.size(); i += 2)
    {
        const size_t at = static_cast<uint8_t>(in[i]) % (ad.size() + cd.size());
        if (at < ad.size())
            ad[at] = in[i + 1];
        else
            cd[at - ad.size()] = in[i + 1];
    }
    // A tail past the pairs is added to the client data, as a longer JSON.
    if (in.size() % 2 == 1 && !cd.empty())
        cd.insert(cd.size() - 1, ",\"x\":1");
    const wa::expected e{challenge, rp, origins, false};
    wa::assertion a;
    std::string why;
    const bool taken = wa::check_assertion(e, cd, ad, sig, s.pub, a, why);
    if (ad == ad0 && cd == cd0)
        FUZZ_CHECK(taken, "the unchanged assertion is taken");
    else
        FUZZ_CHECK(!taken, "an assertion whose signed bytes changed is never taken");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = fuzz::never_null(data);
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 6)
    {
    case 0: cbor_items(in); break;
    case 1: auth_data(in); break;
    case 2: attestation(in); break;
    case 3: cose_key(in); break;
    case 4: client_data(in); break;
    default: assertion(in); break;
    }
    return 0;
}
