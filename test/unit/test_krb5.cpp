// Kerberos (shared/crypto/krb5_*): the encryption types against every test vector their RFCs give -- RFC 3961's
// n-fold, RFC 3962's PBKDF2 string-to-key and CBC with ciphertext stealing, RFC 8009's string-to-key, key derivation,
// encryptions and checksums -- and the KDC and acceptor end to end without a network: pre-authentication required,
// a TGT that buys a service ticket the acceptor takes, and each check refusing what it is there to refuse.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/crypto/krb5_acceptor.h"
#include "shared/crypto/krb5_codec.h"
#include "shared/crypto/krb5_crypto.h"
#include "shared/crypto/krb5_gss.h"
#include "shared/crypto/krb5_kdc.h"

#include <string>
#include <vector>

using namespace socketley::krb5;

namespace
{

std::string hex(std::string_view h)
{
    std::string out;
    int hi = -1;
    for (const char c : h)
    {
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (v < 0)
            continue;
        if (hi < 0)
            hi = v;
        else
        {
            out += static_cast<char>(hi << 4 | v);
            hi = -1;
        }
    }
    return out;
}

std::string iterations(uint32_t n)
{
    return std::string{static_cast<char>(n >> 24), static_cast<char>(n >> 16), static_cast<char>(n >> 8),
                       static_cast<char>(n)};
}

}   // namespace

TEST_CASE("n-fold: RFC 3961 A.1")
{
    CHECK(nfold("012345", 8) == hex("be072631276b1955"));
    CHECK(nfold("password", 7) == hex("78a07b6caf85fa"));
    CHECK(nfold("Rough Consensus, and Running Code", 8) == hex("bb6ed30870b7f0e0"));
    CHECK(nfold("password", 21) == hex("59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"));
    CHECK(nfold("MASSACHVSETTS INSTITVTE OF TECHNOLOGY", 24) ==
          hex("db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"));
    CHECK(nfold("Q", 21) == hex("518a54a2 15a8452a 518a54a2 15a8452a 518a54a2 15"));
    CHECK(nfold("ba", 21) == hex("fb25d531 ae897449 9f52fd92 ea9857c4 ba24cf29 7e"));
    CHECK(nfold("kerberos", 8) == hex("6b657262 65726f73"));
    CHECK(nfold("kerberos", 16) == hex("6b657262 65726f73 7b9b5b2b 93132b93"));
    CHECK(nfold("kerberos", 21) == hex("8372c236 344e5f15 50cd0747 e15d62ca 7a5a3bce a4"));
    CHECK(nfold("kerberos", 32) == hex("6b657262 65726f73 7b9b5b2b 93132b93 5c9bdcda d95c9899 c4cae4de e6d6cae4"));
}

TEST_CASE("string-to-key: RFC 3962 B, every iteration count")
{
    struct v
    {
        uint32_t    n;
        std::string pass, salt, k128, k256;
    };
    const std::vector<v> vs = {
        {1, "password", "ATHENA.MIT.EDUraeburn", "42263c6e89f4fc28b8df68ee09799f15",
         "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"},
        {2, "password", "ATHENA.MIT.EDUraeburn", "c651bf29e2300ac27fa469d693bdda13",
         "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff"},
        {1200, "password", "ATHENA.MIT.EDUraeburn", "4c01cd46d632d01e6dbe230a01ed642a",
         "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a"},
        {5, "password", hex("1234567878563412"), "e9b23d52273747dd5c35cb55be619d8e",
         "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31"},
        {1200, std::string(64, 'X'), "pass phrase equals block size", "59d1bb789a828b1aa54ef9c2883f69ed",
         "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34"},
        {1200, std::string(65, 'X'), "pass phrase exceeds block size", "cb8005dc5f90179a7f02104c0018751d",
         "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b"},
        {50, hex("f09d849e"), "EXAMPLE.COMpianist", "f149c1f2e154a73452d43e7fe62a56e5",
         "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e"},
    };
    for (const v& x : vs)
    {
        key k;
        REQUIRE(string_to_key(etype_aes128_sha1, x.pass, x.salt, iterations(x.n), k));
        CHECK(k.bytes == hex(x.k128));
        REQUIRE(string_to_key(etype_aes256_sha1, x.pass, x.salt, iterations(x.n), k));
        CHECK(k.bytes == hex(x.k256));
    }
    key k;
    CHECK_FALSE(string_to_key(etype_aes128_sha1, "p", "s", iterations(0), k));
    CHECK_FALSE(string_to_key(etype_aes128_sha1, "p", "s", iterations((1u << 24) + 1), k));
    CHECK_FALSE(string_to_key(etype_aes128_sha1, "p", "s", "\x01", k));
    CHECK_FALSE(string_to_key(23, "p", "s", {}, k));   // RC4 is not had
}

TEST_CASE("CBC with ciphertext stealing: RFC 3962 B")
{
    const std::string k = hex("636869636b656e207465726979616b69");
    const std::string in = hex("4920776f756c64206c696b652074686520"
                               "47656e6572616c20476175277320436869636b656e2c20706c656173652c20616e6420776f6e746f6e"
                               "20736f75702e");
    struct v
    {
        size_t      len;
        std::string out;
    };
    const std::vector<v> vs = {
        {17, "c6353568f2bf8cb4d8a580362da7ff7f97"},
        {31, "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5"},
        {32, "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584"},
        {47, "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5"},
        {48, "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8"},
        {64, "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc840"
             "9dad8bbb96c4cdc03bc103e1a194bbd8"},
    };
    for (const v& x : vs)
    {
        CAPTURE(x.len);
        const std::string plain = in.substr(0, x.len);
        CHECK(cts_encrypt(k, plain) == hex(x.out));
        std::string back;
        REQUIRE(cts_decrypt(k, hex(x.out), back));
        CHECK(back == plain);
    }
}

TEST_CASE("RFC 8009 A: string-to-key, key derivation, encryption and checksums")
{
    const std::string salt = hex("10DF9DD783E5BC8ACEA1730E74355F61") + "ATHENA.MIT.EDUraeburn";
    key k;
    REQUIRE(string_to_key(etype_aes128_sha256, "password", salt, iterations(32768), k));
    CHECK(k.bytes == hex("089BCA48B105EA6EA77CA5D2F39DC5E7"));
    REQUIRE(string_to_key(etype_aes256_sha384, "password", salt, iterations(32768), k));
    CHECK(k.bytes == hex("45BD806DBF6A833A9CFFC1C94589A222367A79BC21C413718906E9F578A78467"));

    const key k128{etype_aes128_sha256, hex("3705D96080C17728A0E800EAB6E0D23C")};
    CHECK(derive(k128, 2, 0x99) == hex("B31A018A48F54776F403E9A396325DC3"));
    CHECK(derive(k128, 2, 0xAA) == hex("9B197DD1E8C5609D6E67C3E37C62C72E"));
    CHECK(derive(k128, 2, 0x55) == hex("9FDA0E56AB2D85E1569A688696C26A6C"));
    const key k256{etype_aes256_sha384, hex("6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52")};
    CHECK(derive(k256, 2, 0x99) == hex("EF5718BE86CC84963D8BBB5031E9F5C4BA41F28FAF69E73D"));
    CHECK(derive(k256, 2, 0xAA) == hex("56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49"));
    CHECK(derive(k256, 2, 0x55) == hex("69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F"));

    // Each sample ciphertext (its confounder inside) decrypts under the base key to its plaintext.
    const std::string p21 = hex("000102030405060708090A0B0C0D0E0F1011121314");
    struct enc
    {
        const key*  k;
        size_t      plain;
        std::string cipher;
    };
    const std::vector<enc> es = {
        {&k128, 0, "EF85FB890BB8472F4DAB20394DCA781DAD877EDA39D50C870C0D5A0A8E48C718"},
        {&k128, 6, "84D7F30754ED987BAB0BF3506BEB09CFB55402CEF7E6877CE99E247E52D16ED4421DFDF8976C"},
        {&k128, 16, "3517D640F50DDC8AD3628722B3569D2AE07493FA8263254080EA65C1008E8FC295FB4852E7D83E1E7C48C37EEBE6B0D3"},
        {&k128, 21, "720F73B18D9859CD6CCB4346115CD336C70F58EDC0C4437C5573544C31C813BCE1E6D072C186B39A413C2F92CA9B8334"
                    "A287FFCBFC"},
        {&k256, 0, "41F53FA5BFE7026D91FAF9BE959195A058707273A96A40F0A01960621AC612748B9BBFBE7EB4CE3C"},
        {&k256, 6, "4ED7B37C2BCAC8F74F23C1CF07E62BC7B75FB3F637B9F559C7F664F69EAB7B6092237526EA0D1F61CB20D69D10F2"},
        {&k256, 16, "BC47FFEC7998EB91E8115CF8D19DAC4BBBE2E163E87DD37F49BECA92027764F68CF51F14D798C2273F35DF574D1F932E"
                    "40C4FF255B36A266"},
        {&k256, 21, "40013E2DF58E8751957D2878BCD2D6FE101CCFD556CB1EAE79DB3C3EE86429F2B2A602AC86FEF6ECB647D6295FAE077A"
                    "1FEB517508D2C16B4192E01F62"},
    };
    for (const enc& e : es)
    {
        CAPTURE(e.plain);
        std::string plain;
        REQUIRE(decrypt(*e.k, 2, hex(e.cipher), plain));
        CHECK(plain == p21.substr(0, e.plain));
        std::string bad = hex(e.cipher);
        bad[bad.size() / 2] ^= 1;
        CHECK_FALSE(decrypt(*e.k, 2, bad, plain));
        CHECK_FALSE(decrypt(*e.k, 3, hex(e.cipher), plain));
    }
    CHECK(checksum(k128, 2, p21) == hex("D78367186643D67B411CBA9139FC1DEE"));
    CHECK(checksum(k256, 2, p21) == hex("45EE791567EEFCA37F4AC1E0222DE80D43C3BFA06699672A"));
    CHECK(verify_checksum(k256, 2, p21, hex("45EE791567EEFCA37F4AC1E0222DE80D43C3BFA06699672A")));
    CHECK_FALSE(verify_checksum(k256, 2, p21 + "x", hex("45EE791567EEFCA37F4AC1E0222DE80D43C3BFA06699672A")));
}

TEST_CASE("KerberosTime: written and read back, a time that never was refused")
{
    int64_t t = 0;
    REQUIRE(parse_kerberos_time("19700101000000Z", t));
    CHECK(t == 0);
    REQUIRE(parse_kerberos_time("20370913024805Z", t));
    CHECK(kerberos_time(t) == "20370913024805Z");
    REQUIRE(parse_kerberos_time("20280229235959Z", t));
    CHECK(kerberos_time(t) == "20280229235959Z");
    for (const char* bad : {"10280229235959Z", "19691231235959Z", "20270229000000Z", "20260431000000Z", "20261301000000Z",
                            "20260100000000Z", "20260101240000Z", "20260101006000Z", "20260101000060Z", "2026010100000Z",
                            "20260101000000z", "2026010100000aZ", "20260101000000Z0"})
    {
        CAPTURE(bad);
        CHECK_FALSE(parse_kerberos_time(bad, t));
    }
}

TEST_CASE("every type: encrypt and decrypt from 0 to 100 bytes, a changed byte refused")
{
    for (const int32_t e : {etype_aes128_sha1, etype_aes256_sha1, etype_aes128_sha256, etype_aes256_sha384})
    {
        CAPTURE(e);
        const key k = random_key(e);
        REQUIRE(k.bytes.size() == key_bytes(e));
        for (size_t n = 0; n <= 100; ++n)
        {
            const std::string plain(n, static_cast<char>('a' + n % 26));
            const std::string c = encrypt(k, 7, plain);
            REQUIRE(c.size() == 16 + n + mac_bytes(e));
            std::string back;
            REQUIRE(decrypt(k, 7, c, back));
            CHECK(back == plain);
            std::string bad = c;
            bad[n % bad.size()] ^= 0x80;
            CHECK_FALSE(decrypt(k, 7, bad, back));
        }
        std::string back;
        CHECK_FALSE(decrypt(k, 7, std::string(10, 'x'), back));
    }
}

namespace
{

constexpr int64_t now_sec = 1795000000;
int64_t clock_at = now_sec;

void now(int64_t& s, int32_t& us)
{
    s = clock_at;
    us = 0;
}

key alice_key()
{
    key k;
    string_to_key(etype_aes256_sha1, "device-password-of-alice", "EXAMPLE.COMalice", {}, k);
    return k;
}

class keys final : public key_source
{
public:
    bool disabled{false};
    std::vector<std::string> told;
    bool user(std::string_view name, user_keys& out) override
    {
        if (name != "alice")
            return false;
        out.keys = {alice_key()};
        out.salt = "EXAMPLE.COMalice";
        out.disabled = disabled;
        return true;
    }
    bool service(std::string_view name, int32_t etype, key& out, int32_t& kvno) override
    {
        if ((name != "krbtgt/EXAMPLE.COM" && name != "cifs/files.example.com") || etype != etype_aes256_sha1)
            return false;
        out = {etype, std::string(32, name[0])};
        kvno = 3;
        return true;
    }
    bool service_kvno(std::string_view name, int32_t etype, int32_t kvno, key& out) override
    {
        int32_t v = 0;
        return kvno == 3 && service(name, etype, out, v);
    }
    void signed_in(std::string_view name, bool ok, std::string_view why) override
    {
        told.push_back(std::string(name) + (ok ? " ok" : " " + std::string(why)));
    }
};

std::string as_req(int64_t ts, const key* k, uint32_t nonce = 77)
{
    kdc_req r;
    r.msg_type = msg_as_req;
    r.has_cname = true;
    r.cname = principal_of("alice");
    r.realm = "EXAMPLE.COM";
    r.has_sname = true;
    r.sname = principal_of("krbtgt/EXAMPLE.COM", nt_srv_inst);
    r.till = now_sec + 3600;
    r.nonce = nonce;
    r.etypes = {etype_aes256_sha1};
    if (k)
    {
        pa_enc_ts t;
        t.time = ts;
        r.padata.push_back({pa_enc_timestamp, encode_enc_data({k->etype, -1, encrypt(*k, ku_pa_enc_ts, encode_pa_enc_ts(t))})});
    }
    return encode_kdc_req(r);
}

int error_of(const std::string& rep)
{
    krb_error e;
    return application_of(rep) == msg_error && decode_krb_error(rep, e) ? e.code : 0;
}

struct tgt
{
    ticket   tkt;
    key      session;
};

tgt as(kdc& k)
{
    const key ak = alice_key();
    const std::string rep = k.answer(as_req(now_sec, &ak));
    kdc_rep r;
    REQUIRE(decode_kdc_rep(rep, r));
    std::string plain;
    REQUIRE(decrypt(ak, ku_as_rep_enc, r.enc.cipher, plain));
    enc_kdc_rep_part p;
    REQUIRE(decode_enc_kdc_rep_part(plain, p));
    CHECK(p.nonce == 77);
    CHECK((p.flags & tf_pre_authent) != 0);
    tgt t;
    REQUIRE(decode_ticket(r.tkt.raw, t.tkt));
    t.tkt.raw = r.tkt.raw;
    t.session = {p.key.type, p.key.value};
    return t;
}

// A TGS-REQ for `service` under `t`; `cksum_body` false leaves the checksum over another body.
std::string tgs_req(const tgt& t, const std::string& service, int64_t ctime, int32_t cusec, bool cksum_body = true)
{
    kdc_req r;
    r.msg_type = msg_tgs_req;
    r.realm = "EXAMPLE.COM";
    r.has_sname = true;
    r.sname = principal_of(service, nt_srv_hst);
    r.till = now_sec + 3600;
    r.nonce = 99;
    r.etypes = {etype_aes256_sha1};
    kdc_req parsed;
    REQUIRE(decode_kdc_req(encode_kdc_req(r), parsed));
    authenticator a;
    a.crealm = "EXAMPLE.COM";
    a.cname = principal_of("alice");
    a.ctime = ctime;
    a.cusec = cusec;
    a.has_cksum = true;
    a.cksum.type = checksum_type(t.session.etype);
    a.cksum.value = checksum(t.session, ku_tgs_req_auth_cksum, cksum_body ? parsed.body_raw : std::string("other"));
    ap_req ap;
    ap.tkt = t.tkt;
    ap.authenticator = {t.session.etype, -1, encrypt(t.session, ku_tgs_req_auth, encode_authenticator(a))};
    r.padata.push_back({pa_tgs_req, encode_ap_req(ap)});
    return encode_kdc_req(r);
}

}   // namespace

TEST_CASE("KDC: AS needs pre-authentication and gives a TGT under the user's key")
{
    clock_at = now_sec;
    keys ks;
    kdc k("EXAMPLE.COM", ks, now);
    // No pre-authentication: PREAUTH_REQUIRED with ETYPE-INFO2 naming the salt, so no AS-REP to guess offline.
    const std::string rep = k.answer(as_req(now_sec, nullptr));
    krb_error e;
    REQUIRE(decode_krb_error(rep, e));
    CHECK(e.code == err_preauth_required);
    CHECK(e.e_data.find("EXAMPLE.COMalice") != std::string::npos);
    // The wrong key, a skewed clock, an unknown user, another realm.
    const key wrong{etype_aes256_sha1, std::string(32, 'w')};
    CHECK(error_of(k.answer(as_req(now_sec, &wrong))) == err_preauth_failed);
    const key ak = alice_key();
    CHECK(error_of(k.answer(as_req(now_sec + 301, &ak))) == err_skew);
    CHECK(error_of(k.answer(as_req(now_sec - 301, &ak))) == err_skew);
    kdc_req other;
    REQUIRE(decode_kdc_req(as_req(now_sec, &ak), other));
    other.cname = principal_of("mallory");
    CHECK(error_of(k.answer(encode_kdc_req(other))) == err_c_principal_unknown);
    other.cname = principal_of("alice");
    other.realm = "OTHER.ORG";
    CHECK(error_of(k.answer(encode_kdc_req(other))) == err_generic);
    other.realm = "EXAMPLE.COM";
    other.etypes = {23};
    CHECK(error_of(k.answer(encode_kdc_req(other))) == err_etype_nosupp);
    // And the right one.
    as(k);
    CHECK(ks.told.back() == "alice ok");
    ks.disabled = true;
    CHECK(error_of(k.answer(as_req(now_sec, &ak))) == err_client_revoked);
    CHECK(k.answer("not der").empty());
}

TEST_CASE("KDC and acceptor: a TGT buys a service ticket the acceptor takes, once")
{
    clock_at = now_sec;
    keys ks;
    kdc k("EXAMPLE.COM", ks, now);
    const tgt t = as(k);
    const std::string rep = k.answer(tgs_req(t, "cifs/files.example.com", now_sec, 1));
    kdc_rep r;
    REQUIRE(decode_kdc_rep(rep, r));
    std::string plain;
    REQUIRE(decrypt(t.session, ku_tgs_rep_session, r.enc.cipher, plain));
    enc_kdc_rep_part p;
    REQUIRE(decode_enc_kdc_rep_part(plain, p));
    CHECK(p.nonce == 99);
    CHECK(p.sname.text() == "cifs/files.example.com");

    // The same authenticator again is a replay; one without the body's checksum is refused; a skewed one too.
    CHECK(error_of(k.answer(tgs_req(t, "cifs/files.example.com", now_sec, 1))) == err_repeat);
    CHECK(error_of(k.answer(tgs_req(t, "cifs/files.example.com", now_sec, 2, false))) == err_ap_modified);
    CHECK(error_of(k.answer(tgs_req(t, "cifs/files.example.com", now_sec + 400, 3))) == err_skew);
    CHECK(error_of(k.answer(tgs_req(t, "cifs/nowhere.example.com", now_sec, 4))) == err_s_principal_unknown);
    // A TGT whose ciphertext was touched does not decrypt.
    // The ticket goes on as the DER it came as.
    tgt bad = t;
    bad.tkt.raw[bad.tkt.raw.size() - 5] ^= 1;
    CHECK(error_of(k.answer(tgs_req(bad, "cifs/files.example.com", now_sec, 5))) == err_ap_modified);
    // A disabled user's TGT buys nothing more.
    ks.disabled = true;
    CHECK(error_of(k.answer(tgs_req(t, "cifs/files.example.com", now_sec, 6))) == err_client_revoked);
    ks.disabled = false;
    // Past the TGT's end.
    clock_at = now_sec + 11 * 3600;
    CHECK(error_of(k.answer(tgs_req(t, "cifs/files.example.com", clock_at, 7))) == err_tkt_expired);
    clock_at = now_sec;

    // The acceptor of the storage, with the keytab the idp writes.
    std::vector<keytab_entry> kt = {{"cifs/files.example.com", "EXAMPLE.COM", 3, {etype_aes256_sha1, std::string(32, 'c')}, 0}};
    std::vector<keytab_entry> read_back;
    REQUIRE(decode_keytab(encode_keytab(kt), read_back));
    REQUIRE(read_back.size() == 1);
    CHECK(read_back[0].principal == "cifs/files.example.com");
    CHECK(read_back[0].k == kt[0].k);
    acceptor acc(read_back, now);
    const key svc_session{p.key.type, p.key.value};
    const auto token = [&](int32_t cusec, int64_t ctime, const std::string& who)
    {
        authenticator a;
        a.crealm = "EXAMPLE.COM";
        a.cname = principal_of(who);
        a.ctime = ctime;
        a.cusec = cusec;
        a.has_subkey = true;
        a.subkey = {etype_aes256_sha1, std::string(32, 's')};
        ap_req ap;
        REQUIRE(decode_ticket(r.tkt.raw, ap.tkt));
        ap.options = ap_mutual_required;
        ap.authenticator = {svc_session.etype, -1, encrypt(svc_session, ku_ap_req_auth, encode_authenticator(a))};
        return gss_frame(oid_krb5(), tok_ap_req, encode_ap_req(ap));
    };
    accepted ok;
    std::string err, why;
    REQUIRE(acc.accept(token(1, now_sec, "alice"), ok, err, why));
    CHECK(ok.client.text() == "alice");
    CHECK(ok.session.bytes == std::string(32, 's'));
    CHECK_FALSE(ok.ap_rep.empty());
    CHECK_FALSE(acc.accept(token(1, now_sec, "alice"), ok, err, why));
    CHECK(why == "a replayed authenticator");
    CHECK_FALSE(acc.accept(token(2, now_sec + 600, "alice"), ok, err, why));
    CHECK(why == "the clocks differ by more than five minutes");
    CHECK_FALSE(acc.accept(token(3, now_sec, "mallory"), ok, err, why));
    CHECK(why == "the authenticator names another client than the ticket");
    // Another key in the keytab: the ticket is not ours.
    acceptor other({{"cifs/files.example.com", "EXAMPLE.COM", 3, {etype_aes256_sha1, std::string(32, 'x')}, 0}}, now);
    CHECK_FALSE(other.accept(token(4, now_sec, "alice"), ok, err, why));
    CHECK(why == "the ticket does not decrypt under the keytab's key");
    CHECK_FALSE(acc.accept("\x60\x03\x06\x01\x00", ok, err, why));
}

TEST_CASE("GSS per-message tokens (RFC 4121 4.2): each side's GetMIC and Wrap taken by the other, and only by it")
{
    namespace gss = socketley::krb5::gss;
    for (const int32_t et : {etype_aes128_sha1, etype_aes256_sha1, etype_aes128_sha256, etype_aes256_sha384})
    {
        CAPTURE(et);
        const key k = random_key(et);
        const key other = random_key(et);
        const std::string msg = "an RPC call's arguments, as RPCSEC_GSS integrity covers them";
        uint64_t seq = 0;
        // GetMIC: the initiator's taken with its sequence number, not over other bytes, another key or as the
        // acceptor's; the acceptor's taken by the initiator alone.
        const std::string mic = gss::initiator_mic(k, 41, msg);
        REQUIRE(mic.size() > 16);
        CHECK(mic.substr(0, 3) == std::string("\x04\x04\x00", 3));
        CHECK(gss::verify_mic(k, msg, mic, seq));
        CHECK(seq == 41);
        CHECK_FALSE(gss::verify_mic(k, msg + "!", mic, seq));
        CHECK_FALSE(gss::verify_mic(other, msg, mic, seq));
        CHECK_FALSE(gss::verify_acceptor_mic(k, msg, mic, seq));
        const std::string amic = gss::get_mic(k, 7, msg);
        CHECK(static_cast<uint8_t>(amic[2]) == 0x01);
        CHECK(gss::verify_acceptor_mic(k, msg, amic, seq));
        CHECK(seq == 7);
        CHECK_FALSE(gss::verify_mic(k, msg, amic, seq));
        // Wrap, sealed: opened whatever the rotation (RRC) the initiator sent it with; the header inside checked.
        for (const uint16_t rrc : {uint16_t{0}, uint16_t{12}, uint16_t{28}, uint16_t{1000}})
        {
            CAPTURE(rrc);
            const std::string w = gss::initiator_wrap(k, 9, msg, true, rrc);
            std::string got;
            REQUIRE(gss::unwrap(k, w, got, seq));
            CHECK(got == msg);
            CHECK(seq == 9);
            std::string bent = w;
            bent[bent.size() / 2] ^= 1;
            CHECK_FALSE(gss::unwrap(k, bent, got, seq));
            CHECK_FALSE(gss::unwrap(other, w, got, seq));
        }
        // Wrap with integrity alone: the message in the clear, a checksum behind it (EC its length).
        const std::string wi = gss::initiator_wrap(k, 3, msg, false, 16);
        std::string got;
        REQUIRE(gss::unwrap(k, wi, got, seq));
        CHECK(got == msg);
        CHECK(seq == 3);
        CHECK(wi.find(msg.substr(0, 8)) != std::string::npos);
        std::string bent = wi;
        bent[20] ^= 1;
        CHECK_FALSE(gss::unwrap(k, bent, got, seq));
        // The acceptor's Wrap: sealed, the initiator opens it; the acceptor itself does not take it as the initiator's.
        const std::string aw = gss::wrap(k, 5, msg);
        CHECK(static_cast<uint8_t>(aw[2]) == 0x03);
        CHECK(gss::unwrap_acceptor(k, aw, got, seq));
        CHECK(got == msg);
        CHECK(seq == 5);
        CHECK_FALSE(gss::unwrap(k, aw, got, seq));
        // Short or foreign tokens are none.
        CHECK_FALSE(gss::unwrap(k, std::string("\x05\x04\x02\xFF", 4), got, seq));
        CHECK_FALSE(gss::verify_mic(k, msg, std::string(16, '\0'), seq));
    }
}

TEST_CASE("a keytab entry whose name holds a slash is skipped, so what is read writes back as itself")
{
    using namespace socketley::krb5;
    const auto counted = [](std::string& o, std::string_view v) {
        o += static_cast<char>(v.size() >> 8);
        o += static_cast<char>(v.size() & 0xff);
        o += v;
    };
    const auto entry = [&](std::vector<std::string_view> names) {
        std::string r;
        r += static_cast<char>(0);
        r += static_cast<char>(names.size());
        counted(r, "EXAMPLE.COM");
        for (const auto n : names)
            counted(r, n);
        r += std::string("\0\0\0\x03", 4);   // name type NT-SRV-HST
        r += std::string("\0\0\0\0", 4);     // timestamp
        r += static_cast<char>(2);              // kvno, the byte
        r += std::string("\0\x12", 2);         // aes256-cts-hmac-sha1-96
        counted(r, std::string(32, 'k'));
        r += std::string("\0\0\0\x02", 4);   // kvno, the 32 bits
        std::string sized;
        for (int s = 24; s >= 0; s -= 8)
            sized += static_cast<char>((r.size() >> s) & 0xff);
        return sized + r;
    };
    const std::string kt = std::string("\x05\x02", 2) + entry({"cifs", "files.example.com"}) + entry({"host", "a/b"});
    std::vector<keytab_entry> read;
    REQUIRE(decode_keytab(kt, read));
    REQUIRE(read.size() == 1);
    CHECK(read[0].principal == "cifs/files.example.com");
    CHECK(read[0].kvno == 2);
    // And it writes back as what was read.
    std::vector<keytab_entry> again;
    REQUIRE(decode_keytab(encode_keytab(read), again));
    CHECK(encode_keytab(again) == encode_keytab(read));
}
