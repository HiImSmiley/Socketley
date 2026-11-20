// NTLM as SMB's sign-in takes it, against MS-NLMP 4.2.4's NTLMv2 example, with MD4 (RFC 1320) and RC4 (RFC 6229)
// against theirs.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "shared/crypto/mac.h"
#include "shared/crypto/md4.h"
#include "shared/crypto/ntlm.h"
#include "shared/crypto/rc4.h"
#include "shared/util/hex.h"

namespace
{

std::string unhex(std::string_view h)
{
    std::string out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out += static_cast<char>(std::stoi(std::string(h.substr(i, 2)), nullptr, 16));
    return out;
}

std::string hexof(std::string_view s)
{
    return socketley::hex_encode(s);
}

std::string u16(std::string_view ascii)
{
    std::string out;
    for (const char c : ascii)
    {
        out += c;
        out += '\0';
    }
    return out;
}

void put16(std::string& out, uint16_t v)
{
    out += static_cast<char>(v & 0xff);
    out += static_cast<char>(v >> 8);
}

void put32(std::string& out, uint32_t v)
{
    put16(out, static_cast<uint16_t>(v));
    put16(out, static_cast<uint16_t>(v >> 16));
}

// An AUTHENTICATE as a client writes it, with room for a MIC, its fields in order behind the header.
std::string authenticate_msg(uint32_t flags, const std::string& lm, const std::string& nt, const std::string& domain,
                             const std::string& user, const std::string& ws, const std::string& key,
                             const std::string& mic = std::string(16, '\0'))
{
    std::string head("NTLMSSP\0", 8);
    put32(head, 3);
    std::string payload;
    uint32_t at = 88;
    for (const std::string* f : {&lm, &nt, &domain, &user, &ws, &key})
    {
        put16(head, static_cast<uint16_t>(f->size()));
        put16(head, static_cast<uint16_t>(f->size()));
        put32(head, at);
        at += static_cast<uint32_t>(f->size());
        payload += *f;
    }
    put32(head, flags);
    head += std::string(8, '\0');
    head += mic;
    return head + payload;
}

const std::string server_challenge = unhex("0123456789abcdef");
const std::string temp = unhex("01010000000000000000000000000000aaaaaaaaaaaaaaaa0000000002000c0044006f006d00610069006e00"
                               "01000c005300650072007600650072000000000000000000");

}   // namespace

TEST_CASE("MD4 and RC4 give their RFCs' values")
{
    const auto md4hex = [](std::string_view m)
    {
        const auto h = socketley::crypto::md4(m);
        return hexof(std::string_view(reinterpret_cast<const char*>(h.data()), h.size()));
    };
    CHECK(md4hex("") == "31d6cfe0d16ae931b73c59d7e0c089c0");
    CHECK(md4hex("a") == "bde52cb31de33e46245e05fbdbd6fb24");
    CHECK(md4hex("abc") == "a448017aaf21d8525fc10ae87aa6729d");
    CHECK(md4hex("message digest") == "d9130a8164549fe818874806e1c7014b");
    CHECK(md4hex("abcdefghijklmnopqrstuvwxyz") == "d79e1c308aa5bbcdeea8ed63df412da9");
    CHECK(md4hex("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") == "043f8582f241db351ce627e153e7f0e4");
    CHECK(md4hex("12345678901234567890123456789012345678901234567890123456789012345678901234567890") ==
          "e33b4ddc9c38f2199c3e7b164fcc0536");
    // 40-bit and 256-bit keys of RFC 6229, at offsets 0, 16 and 4096.
    const std::string ks = socketley::crypto::rc4(unhex("0102030405"), std::string(4112, '\0'));
    CHECK(hexof(ks.substr(0, 16)) == "b2396305f03dc027ccc3524a0a1118a8");
    CHECK(hexof(ks.substr(16, 16)) == "6982944f18fc82d589c403a47a0d0919");
    CHECK(hexof(ks.substr(4096, 16)) == "ff25b58995996707e51fbdf08b34d875");
    std::string k32;
    for (int i = 1; i <= 32; ++i)
        k32 += static_cast<char>(i);
    CHECK(hexof(socketley::crypto::rc4(k32, std::string(16, '\0'))) == "eaa6bd25880bf93d3f5d1e4ca2611d91");
    CHECK(hexof(socketley::crypto::hmac_md5("key", "The quick brown fox jumps over the lazy dog")) ==
          "80070713463e7749b90c2dc24911e275");
}

TEST_CASE("the password hashes and the NTLMv2 proof of MS-NLMP 4.2.4")
{
    namespace n = socketley::ntlm;
    const std::string nt = n::nt_hash("Password");
    CHECK(hexof(nt) == "a4f49c406510bdcab6824ee7c30fd852");
    const std::string v2 = n::ntowf_v2(nt, "User", "Domain");
    CHECK(hexof(v2) == "0c868a403bfd7a93a3001ef22ef02e3f");
    // The user's name is taken in upper case, the domain as it is.
    CHECK(n::ntowf_v2(nt, "USER", "Domain") == v2);
    CHECK(n::ntowf_v2(nt, "User", "DOMAIN") != v2);

    const std::string proof = socketley::crypto::hmac_md5(v2, server_challenge + temp);
    CHECK(hexof(proof) == "68cd0ab851e51c96aabc927bebef6a1c");
    const std::string lm = unhex("86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa");
    const uint32_t flags = n::f_unicode | n::f_ntlm | n::f_extended | n::f_target_info | n::f_128;
    std::string msg = authenticate_msg(flags, lm, proof + temp, u16("Domain"), u16("User"), u16("COMPUTER"), {});
    n::authenticate a;
    REQUIRE(n::parse_authenticate(msg, a));
    CHECK(a.user == "User");
    CHECK(a.domain == "Domain");
    CHECK(a.workstation == "COMPUTER");
    CHECK_FALSE(a.has_mic);
    CHECK_FALSE(a.anonymous());
    std::string key;
    REQUIRE(n::verify(a, v2, server_challenge, key));
    CHECK(hexof(key) == "8de40ccadbc14a82f15cb0ad0de95ca3");
    CHECK(n::mic_holds(a, key, "", "", msg));

    // The random session key the client sealed under it, as KEY_EXCH has it.
    msg = authenticate_msg(flags | n::f_key_exch, lm, proof + temp, u16("Domain"), u16("User"), u16("COMPUTER"),
                           unhex("c5dad2544fc9799094ce1ce90bc9d03e"));
    REQUIRE(n::parse_authenticate(msg, a));
    REQUIRE(n::verify(a, v2, server_challenge, key));
    CHECK(key == std::string(16, '\x55'));

    // Another password, another challenge, a changed blob and NTLMv1's 24 bytes are each refused.
    CHECK_FALSE(n::verify(a, n::ntowf_v2(n::nt_hash("password"), "User", "Domain"), server_challenge, key));
    CHECK(key.empty());
    CHECK_FALSE(n::verify(a, v2, unhex("0123456789abcdee"), key));
    std::string bent = proof + temp;
    bent[40] ^= 1;
    REQUIRE(n::parse_authenticate(authenticate_msg(flags, lm, bent, u16("Domain"), u16("User"), {}, {}), a));
    CHECK_FALSE(n::verify(a, v2, server_challenge, key));
    REQUIRE(n::parse_authenticate(authenticate_msg(flags, lm, std::string(24, 'x'), u16("Domain"), u16("User"), {}, {}), a));
    CHECK_FALSE(n::verify(a, v2, server_challenge, key));
}

TEST_CASE("a MIC the client says it sent is checked over the three messages")
{
    namespace n = socketley::ntlm;
    const std::string v2 = n::ntowf_v2(n::nt_hash("Password"), "User", "Domain");
    // The client's target info with MsvAvFlags saying a MIC follows.
    std::string blob = temp.substr(0, temp.size() - 8);
    blob += unhex("0600040002000000");
    blob += std::string(8, '\0');
    const std::string proof = socketley::crypto::hmac_md5(v2, server_challenge + blob);
    const uint32_t flags = n::f_unicode | n::f_ntlm | n::f_extended | n::f_key_exch;
    const std::string sealed = unhex("c5dad2544fc9799094ce1ce90bc9d03e");
    const std::string base = socketley::crypto::hmac_md5(v2, proof);
    const std::string session = socketley::crypto::rc4(base, sealed);
    const std::string negotiate = std::string("NTLMSSP\0\x01\0\0\0", 12) + std::string("\x07\x82\x08\xa2", 4);
    const std::string challenge = n::make_challenge(n::f_unicode, server_challenge, {"DOMAIN", "SERVER", "", ""}, 0);
    std::string msg = authenticate_msg(flags, std::string(24, '\0'), proof + blob, u16("Domain"), u16("User"), {}, sealed);
    const std::string mic = socketley::crypto::hmac_md5(session, negotiate + challenge + msg);
    msg = authenticate_msg(flags, std::string(24, '\0'), proof + blob, u16("Domain"), u16("User"), {}, sealed, mic);
    n::authenticate a;
    REQUIRE(n::parse_authenticate(msg, a));
    CHECK(a.has_mic);
    CHECK(a.mic == mic);
    std::string key;
    REQUIRE(n::verify(a, v2, server_challenge, key));
    CHECK(key == session);
    CHECK(n::mic_holds(a, key, negotiate, challenge, msg));
    std::string other = negotiate;
    other[13] ^= 1;
    CHECK_FALSE(n::mic_holds(a, key, other, challenge, msg));
    CHECK_FALSE(n::mic_holds(a, std::string(16, 'k'), negotiate, challenge, msg));
}

TEST_CASE("a CHALLENGE names the server and carries the time, and broken messages are refused")
{
    namespace n = socketley::ntlm;
    const std::string c = n::make_challenge(n::f_unicode | n::f_key_exch | n::f_seal | n::f_oem | 0x4,
                                            server_challenge, {"FILES", "NAS", "files.example", "nas.files.example"},
                                            0x01d9000000000000ull);
    REQUIRE(c.size() > 56);
    CHECK(c.substr(0, 8) == std::string("NTLMSSP\0", 8));
    CHECK(c[8] == 2);
    CHECK(c.substr(24, 8) == server_challenge);
    const uint32_t flags = static_cast<uint8_t>(c[20]) | static_cast<uint8_t>(c[21]) << 8 |
                           static_cast<uint8_t>(c[22]) << 16 | static_cast<uint32_t>(static_cast<uint8_t>(c[23])) << 24;
    CHECK((flags & n::f_unicode));
    CHECK((flags & n::f_key_exch));
    CHECK((flags & n::f_extended));
    CHECK_FALSE((flags & n::f_oem));
    CHECK(c.find(u16("FILES")) != std::string::npos);
    CHECK(c.find(u16("nas.files.example")) != std::string::npos);
    CHECK(c.find(std::string("\x07\x00\x08\x00\x00\x00\x00\x00\x00\x00\xd9\x01", 12)) != std::string::npos);
    uint32_t f = 0;
    CHECK(n::parse_negotiate(std::string("NTLMSSP\0\x01\0\0\0\x05\x02\x00\x00", 16), f));
    CHECK(f == 0x205);
    CHECK_FALSE(n::parse_negotiate(std::string("NTLMSSP\0\x02\0\0\0\0\0\0\0", 16), f));

    n::authenticate a;
    CHECK_FALSE(n::parse_authenticate("", a));
    std::string msg = authenticate_msg(n::f_unicode, {}, {}, {}, {}, {}, {});
    REQUIRE(n::parse_authenticate(msg, a));
    CHECK(a.anonymous());
    // A field that reaches past the message.
    msg[20] = 0x7f;
    CHECK_FALSE(n::parse_authenticate(msg, a));
    // A name that is not UTF-16.
    msg = authenticate_msg(n::f_unicode, {}, {}, {}, std::string("\x00\xd8", 2), {}, {});
    CHECK_FALSE(n::parse_authenticate(msg, a));
    msg = authenticate_msg(n::f_unicode, {}, {}, {}, u16("x"), {}, {});
    msg[8] = 1;
    CHECK_FALSE(n::parse_authenticate(msg, a));
}

TEST_CASE("NTLM's signature, as SPNEGO's mechListMIC is made, under MS-NLMP 4.2.4's session key")
{
    // Values from ~/socketley-perf/share/gen/ntlm_sign_vectors.py, whose keys and sealed "Plaintext" give 4.2.4.4's.
    const std::string key(16, '\x55');
    const std::string types = unhex("302206092a864882f71201020206092a864886f712010202060a2b06010401823702020a");
    const uint32_t kx = socketley::ntlm::f_128 | socketley::ntlm::f_key_exch | socketley::ntlm::f_extended, plain = socketley::ntlm::f_128 | socketley::ntlm::f_extended;
    CHECK(socketley::ntlm::sign(key, kx, false, 0, types) == unhex("01000000a997641ecdebadf700000000"));
    CHECK(socketley::ntlm::sign(key, kx, true, 0, types) == unhex("01000000e7c6ab1d8180851000000000"));
    CHECK(socketley::ntlm::sign(key, plain, false, 0, types) == unhex("01000000ad72097b13f2f22b00000000"));
    CHECK(socketley::ntlm::sign(key, plain, true, 0, types) == unhex("01000000a1ceb6aad03a98f900000000"));
    CHECK(socketley::ntlm::sign(std::string(15, '\x55'), kx, false, 0, types).empty());
}

TEST_CASE("an AUTHENTICATE in OEM names is read in ASCII alone, and a name past it refused")
{
    // fuzz_ntlmssp's find: OEM (no NEGOTIATE_UNICODE), a workstation of "ff" and a domain holding 0xDA.
    const std::string bad = unhex(
        "4e544c4d5353500003000000180018005800000018001800700000000200020088000000060006008a00000002000200900000000000000092000000300200"
        "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000006666666666666666da66666666666666666666");
    socketley::ntlm::authenticate a;
    CHECK_FALSE(socketley::ntlm::parse_authenticate(bad, a));
    std::string good = bad;
    good[good.size() - 11] = 'f';
    REQUIRE(socketley::ntlm::parse_authenticate(good, a));
    CHECK(a.domain == "ff");
    CHECK(a.user == "ffffff");
}
