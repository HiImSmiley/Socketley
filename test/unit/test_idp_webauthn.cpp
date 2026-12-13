// Passkeys without a browser: CBOR read strictly, the COSE keys of the three algorithms, the two WebAuthn ceremonies
// and every check of theirs failing on its own defect, and a passkey kept as an account's field.
#include "doctest.h"

#include <cstring>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>

#include "runtime/idp/idp_passkeys.h"
#include "shared/crypto/jws.h"
#include "shared/crypto/webauthn.h"
#include "shared/util/base64.h"
#include "shared/util/cbor.h"

namespace wa = socketley::webauthn;

namespace
{

// ── A CBOR writer, of what an authenticator writes ──

std::string head(int major, uint64_t n)
{
    std::string out;
    const auto put = [&](int ai, int bytes) {
        out += static_cast<char>(major << 5 | ai);
        for (int i = bytes - 1; i >= 0; --i)
            out += static_cast<char>(n >> (8 * i) & 0xff);
    };
    if (n < 24)
        out += static_cast<char>(major << 5 | static_cast<int>(n));
    else if (n < 0x100)
        put(24, 1);
    else if (n < 0x10000)
        put(25, 2);
    else if (n < 0x100000000ull)
        put(26, 4);
    else
        put(27, 8);
    return out;
}

std::string cint(int64_t v)
{
    return v >= 0 ? head(0, static_cast<uint64_t>(v)) : head(1, static_cast<uint64_t>(-1 - v));
}

std::string cbytes(std::string_view b)
{
    return head(2, b.size()) + std::string(b);
}

std::string ctext(std::string_view t)
{
    return head(3, t.size()) + std::string(t);
}

std::string bn_bytes(const EVP_PKEY* k, const char* name)
{
    BIGNUM* bn = nullptr;
    REQUIRE(EVP_PKEY_get_bn_param(k, name, &bn) == 1);
    std::string out(static_cast<size_t>(BN_num_bytes(bn)), '\0');
    BN_bn2bin(bn, reinterpret_cast<unsigned char*>(out.data()));
    BN_free(bn);
    return out;
}

// An authenticator's key of one algorithm, its COSE form, and its signatures.
struct key
{
    int64_t alg;
    EVP_PKEY* pkey{nullptr};

    explicit key(int64_t a) : alg(a)
    {
        if (a == wa::es256)
            pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
        else if (a == wa::eddsa)
            pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
        else
            pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048));
        REQUIRE(pkey);
    }
    ~key() { EVP_PKEY_free(pkey); }
    key(const key&) = delete;
    key& operator=(const key&) = delete;

    std::string cose() const
    {
        if (alg == wa::es256)
        {
            unsigned char pt[65];
            size_t n = 0;
            REQUIRE(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pt, sizeof pt, &n) == 1);
            REQUIRE(n == 65);
            return head(5, 5) + cint(1) + cint(2) + cint(3) + cint(-7) + cint(-1) + cint(1) + cint(-2) +
                   cbytes(std::string_view(reinterpret_cast<char*>(pt) + 1, 32)) + cint(-3) +
                   cbytes(std::string_view(reinterpret_cast<char*>(pt) + 33, 32));
        }
        if (alg == wa::eddsa)
        {
            unsigned char raw[32];
            size_t n = sizeof raw;
            REQUIRE(EVP_PKEY_get_raw_public_key(pkey, raw, &n) == 1);
            return head(5, 4) + cint(1) + cint(1) + cint(3) + cint(-8) + cint(-1) + cint(6) + cint(-2) +
                   cbytes(std::string_view(reinterpret_cast<char*>(raw), 32));
        }
        return head(5, 4) + cint(1) + cint(3) + cint(3) + cint(-257) + cint(-1) +
               cbytes(bn_bytes(pkey, OSSL_PKEY_PARAM_RSA_N)) + cint(-2) + cbytes(bn_bytes(pkey, OSSL_PKEY_PARAM_RSA_E));
    }

    std::string sign(std::string_view data) const
    {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        REQUIRE(EVP_DigestSignInit(ctx, nullptr, alg == wa::eddsa ? nullptr : EVP_sha256(), nullptr, pkey) == 1);
        size_t n = 0;
        const auto* d = reinterpret_cast<const unsigned char*>(data.data());
        REQUIRE(EVP_DigestSign(ctx, nullptr, &n, d, data.size()) == 1);
        std::string out(n, '\0');
        REQUIRE(EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(out.data()), &n, d, data.size()) == 1);
        out.resize(n);
        EVP_MD_CTX_free(ctx);
        return out;
    }
};

const std::string rp = "example.com";
const std::string challenge = std::string(32, '\x5a');
const std::vector<std::string> origins{"https://example.com", "https://auth.example.com"};
const std::string cred = std::string(32, '\x11');

std::string client(std::string_view type, std::string_view origin = "https://auth.example.com",
                   std::string_view extra = "", std::string_view ch = challenge)
{
    return "{\"type\":\"" + std::string(type) + "\",\"challenge\":\"" + socketley::base64url::encode(ch) +
           "\",\"origin\":\"" + std::string(origin) + "\",\"crossOrigin\":false" + std::string(extra) + "}";
}

std::string be32(uint32_t v)
{
    return {static_cast<char>(v >> 24), static_cast<char>(v >> 16), static_cast<char>(v >> 8), static_cast<char>(v)};
}

std::string auth_data(uint8_t flags, uint32_t count, std::string_view rp_id = rp, std::string_view attested = "")
{
    return socketley::jws::sha256(rp_id) + std::string(1, static_cast<char>(flags)) + be32(count) +
           std::string(attested);
}

std::string attested(const key& k, std::string_view id = cred)
{
    return std::string(16, '\0') + std::string{static_cast<char>(id.size() >> 8), static_cast<char>(id.size() & 0xff)} +
           std::string(id) + k.cose();
}

std::string attestation(std::string_view ad, std::string_view fmt = "none")
{
    return head(5, 3) + ctext("fmt") + ctext(fmt) + ctext("attStmt") + head(5, 0) + ctext("authData") + cbytes(ad);
}

wa::expected want(bool uv = false)
{
    return wa::expected{challenge, rp, origins, uv};
}

// A registration of `k`, and then an assertion of it: what the first ceremony keeps, for the second.
wa::public_key registered(const key& k)
{
    wa::registration r;
    std::string why;
    REQUIRE(wa::check_registration(want(), client("webauthn.create"),
                                   attestation(auth_data(wa::flag_up | wa::flag_uv | wa::flag_at, 0, rp, attested(k))),
                                   r, why));
    return r.key;
}

bool assert_with(const key& k, const wa::public_key& pub, std::string_view cd, std::string_view ad, std::string& why,
                 bool uv = false, std::string sig = {})
{
    if (sig.empty())
        sig = k.sign(std::string(ad) + socketley::jws::sha256(cd));
    wa::assertion a;
    return wa::check_assertion(want(uv), cd, ad, sig, pub, a, why);
}

}   // namespace

TEST_CASE("CBOR is read strictly: definite lengths, no tags, every length within the bytes left")
{
    using socketley::cbor::reader;
    int64_t v = 0;
    std::string_view s;
    uint64_t pairs = 0;
    {
        const std::string in = head(5, 2) + cint(-7) + cbytes("ab") + ctext("x") + cint(1000000);
        reader r(in);
        REQUIRE(r.map(pairs));
        CHECK(pairs == 2);
        REQUIRE(r.integer(v));
        CHECK(v == -7);
        REQUIRE(r.bytes(s));
        CHECK(s == "ab");
        REQUIRE(r.text(s));
        CHECK(s == "x");
        REQUIRE(r.integer(v));
        CHECK(v == 1000000);
        CHECK(r.done());
    }
    // An indefinite length, a tag, a reserved argument, a string longer than its bytes: refused.
    for (const std::string& bad : {std::string("\x5f\x41" "a\xff", 4), std::string("\xc0\x01", 2), std::string("\x1c", 1),
                                  std::string("\x45" "ab", 3), std::string("\x9a\xff\xff\xff\xff", 5),
                                  std::string("\x18", 1), std::string("\xf8\x10", 2)})
    {
        reader r(bad);
        CHECK_FALSE(r.skip());
    }
    // An array claiming more items than there are bytes is refused before anything is read.
    {
        const std::string in = head(4, 1000);
        reader r(in);
        socketley::cbor::head h;
        CHECK_FALSE(r.next(h));
    }
    // Nesting past the depth skip() follows is refused, as is an integer past 64 bits signed.
    {
        std::string deep;
        for (int i = 0; i <= reader::max_depth + 1; ++i)
            deep += head(4, 1);
        deep += cint(0);
        reader r(deep);
        CHECK_FALSE(r.skip());
        const std::string big = head(1, ~0ull);
        reader r2(big);
        CHECK_FALSE(r2.integer(v));
    }
}

TEST_CASE("a passkey of each algorithm is registered and then signs in")
{
    for (const int64_t alg : {wa::es256, wa::eddsa, wa::rs256})
    {
        CAPTURE(alg);
        const key k(alg);
        const wa::public_key pub = registered(k);
        CHECK(pub.alg == alg);
        std::string why;
        CHECK(assert_with(k, pub, client("webauthn.get"), auth_data(wa::flag_up, 1), why));
        CHECK(why.empty());
        // Another key of the same algorithm does not sign for it.
        const key other(alg);
        const std::string ad = auth_data(wa::flag_up, 2);
        const std::string cd = client("webauthn.get");
        CHECK_FALSE(assert_with(k, pub, cd, ad, why, false, other.sign(ad + socketley::jws::sha256(cd))));
    }
}

TEST_CASE("a registration is refused for each defect on its own")
{
    const key k(wa::es256);
    const auto refused = [&](const std::string& cd, const std::string& att, bool uv = false) {
        wa::registration r;
        std::string why;
        const bool ok = wa::check_registration(want(uv), cd, att, r, why);
        CHECK((ok || !why.empty()));
        return !ok;
    };
    const uint8_t f = wa::flag_up | wa::flag_at;
    const std::string good = attestation(auth_data(f, 0, rp, attested(k)));
    CHECK_FALSE(refused(client("webauthn.create"), good));
    CHECK(refused(client("webauthn.get"), good));
    CHECK(refused(client("webauthn.create", "https://evil.example"), good));
    CHECK(refused(client("webauthn.create", "https://example.com.evil"), good));
    CHECK(refused(client("webauthn.create", "https://auth.example.com", "", std::string(32, 'x')), good));
    CHECK(refused(client("webauthn.create", "https://auth.example.com", ",\"crossOrigin\":true"), good));
    CHECK(refused(client("webauthn.create", "https://auth.example.com", ",\"topOrigin\":\"https://a.example\""), good));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(f, 0, "evil.example", attested(k)))));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(wa::flag_at, 0, rp, attested(k)))));
    CHECK(refused(client("webauthn.create"), good, true));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(f | wa::flag_bs, 0, rp, attested(k)))));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(wa::flag_up, 0))));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(f, 0, rp, attested(k) + "x"))));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(f, 0, rp, attested(k, std::string(1024, 'c'))))));
    CHECK(refused(client("webauthn.create"), attestation(auth_data(f, 0, rp, attested(k, "")))));
    CHECK(refused(client("webauthn.create"), good + "x"));
    // A statement of another format is read past: the policy is "none", so no format is judged.
    CHECK_FALSE(refused(client("webauthn.create"), attestation(auth_data(f, 0, rp, attested(k)), "packed")));
    // Backed up and eligible to be: taken, and the flags come back.
    wa::registration r;
    std::string why;
    REQUIRE(wa::check_registration(want(), client("webauthn.create"),
                                   attestation(auth_data(f | wa::flag_be | wa::flag_bs, 0, rp, attested(k))), r, why));
    CHECK(r.cred_id == cred);
    CHECK((r.flags & wa::flag_bs) != 0);
}

TEST_CASE("an assertion is refused for each defect on its own")
{
    const key k(wa::es256);
    const wa::public_key pub = registered(k);
    std::string why;
    const std::string cd = client("webauthn.get");
    CHECK(assert_with(k, pub, cd, auth_data(wa::flag_up, 7), why));
    CHECK_FALSE(assert_with(k, pub, client("webauthn.create"), auth_data(wa::flag_up, 7), why));
    CHECK_FALSE(assert_with(k, pub, client("webauthn.get", "http://auth.example.com"), auth_data(wa::flag_up, 7), why));
    CHECK_FALSE(assert_with(k, pub, client("webauthn.get", "https://evil.example"), auth_data(wa::flag_up, 7), why));
    CHECK_FALSE(assert_with(k, pub, client("webauthn.get", "https://auth.example.com", "", "other"),
                            auth_data(wa::flag_up, 7), why));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(wa::flag_up, 7, "evil.example"), why));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(0, 7), why));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(wa::flag_up, 7), why, true));
    CHECK(assert_with(k, pub, cd, auth_data(wa::flag_up | wa::flag_uv, 7), why, true));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(wa::flag_up | wa::flag_bs, 7), why));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(wa::flag_up | wa::flag_at, 7, rp, attested(k)), why));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(wa::flag_up, 7) + "x", why));
    CHECK_FALSE(assert_with(k, pub, cd, auth_data(wa::flag_up, 7).substr(0, 36), why));
    // A signature changed by one bit, or over other client data, does not hold.
    const std::string ad = auth_data(wa::flag_up, 7);
    std::string sig = k.sign(ad + socketley::jws::sha256(cd));
    sig.back() = static_cast<char>(sig.back() ^ 1);
    CHECK_FALSE(assert_with(k, pub, cd, ad, why, false, sig));
    CHECK_FALSE(assert_with(k, pub, cd, ad, why, false, k.sign(ad + socketley::jws::sha256(client("webauthn.get", "https://example.com")))));
    // Client data that is not JSON, or JSON past its bound, is not read.
    CHECK_FALSE(assert_with(k, pub, "{\"type\":", ad, why));
    CHECK_FALSE(assert_with(k, pub, client("webauthn.get", "https://auth.example.com", ",\"x\":\"" + std::string(5000, 'a') + "\""), ad, why));
}

TEST_CASE("a COSE key is read only whole, of a curve, length and algorithm taken")
{
    const key k(wa::es256);
    size_t used = 0;
    wa::public_key out;
    std::string why;
    const std::string good = k.cose();
    CHECK(wa::read_cose_key(good, used, out, why));
    CHECK(used == good.size());
    // A point not on the curve.
    std::string off = good;
    off[off.size() - 1] = static_cast<char>(off.back() ^ 1);
    CHECK_FALSE(wa::read_cose_key(off, used, out, why));
    // The algorithm of another key type, a curve other than P-256, and an RSA key of 1024 bits.
    CHECK_FALSE(wa::read_cose_key(head(5, 5) + cint(1) + cint(2) + cint(3) + cint(-8) + good.substr(5), used, out, why));
    std::string p384 = good;
    p384[6] = 2;
    CHECK_FALSE(wa::read_cose_key(p384, used, out, why));
    EVP_PKEY* small = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(1024));
    REQUIRE(small);
    const std::string rsa1024 = head(5, 4) + cint(1) + cint(3) + cint(3) + cint(-257) + cint(-1) +
                                cbytes(bn_bytes(small, OSSL_PKEY_PARAM_RSA_N)) + cint(-2) +
                                cbytes(bn_bytes(small, OSSL_PKEY_PARAM_RSA_E));
    EVP_PKEY_free(small);
    CHECK_FALSE(wa::read_cose_key(rsa1024, used, out, why));
    // A key with a label twice.
    CHECK_FALSE(wa::read_cose_key(head(5, 2) + cint(1) + cint(2) + cint(1) + cint(2), used, out, why));
}

TEST_CASE("a passkey is kept as its account's field and read back whole, or not at all")
{
    using namespace socketley::idp;
    const key k(wa::eddsa);
    passkey p;
    p.cred_id = std::string("\x00\x01\x02\xff", 4);
    p.field = passkey_field(p.cred_id);
    p.name = "Phone of mine";
    p.key = registered(k);
    p.sign_count = 42;
    p.be = p.bs = true;
    p.created = 1700000000;
    p.used = 1700003600;
    p.transports = "internal,hybrid";
    p.aaguid = std::string(32, '0');
    CHECK(p.field.starts_with(passkey_prefix));
    CHECK(p.field.size() == passkey_prefix.size() + 32);
    passkey back;
    REQUIRE(parse_passkey(p.field, passkey_value(p), back));
    CHECK(back.cred_id == p.cred_id);
    CHECK(back.name == p.name);
    CHECK(back.key.spki == p.key.spki);
    CHECK(back.key.alg == wa::eddsa);
    CHECK(back.sign_count == 42);
    CHECK((back.be && back.bs && !back.uv));
    CHECK(back.used == p.used);
    CHECK(back.transports == p.transports);
    // Under another credential's field, cut short, or of another version: not a passkey.
    CHECK_FALSE(parse_passkey(passkey_field("other"), passkey_value(p), back));
    const std::string v = passkey_value(p);
    CHECK_FALSE(parse_passkey(p.field, v.substr(0, v.size() / 2), back));
    CHECK_FALSE(parse_passkey(p.field, "2" + v.substr(1), back));
    // A name with a tab or a line in it would be another field's text: not a name.
    CHECK(valid_passkey_name("Work phone"));
    CHECK_FALSE(valid_passkey_name(""));
    CHECK_FALSE(valid_passkey_name("a\tb"));
    CHECK_FALSE(valid_passkey_name(std::string(65, 'a')));
    account a;
    a.fields["password"] = "x";
    CHECK_FALSE(has_passkeys(a));
    CHECK_FALSE(two_step(a));
    a.fields[p.field] = v;
    a.fields["passkey_second"] = "1";
    CHECK(has_passkeys(a));
    CHECK(two_step(a));
}

TEST_CASE("an origin is the scheme, the host lower case and a port other than the scheme's")
{
    using socketley::idp::origin_of;
    CHECK(origin_of("https://Auth.Example.com/x?y") == "https://auth.example.com");
    CHECK(origin_of("https://auth.example.com:443") == "https://auth.example.com");
    CHECK(origin_of("http://localhost:9400/") == "http://localhost:9400");
    CHECK(origin_of("http://localhost:80") == "http://localhost");
    CHECK(origin_of("ftp://x").empty());
    CHECK(origin_of("https://").empty());
    CHECK(origin_of("https://user@host").empty());
}
