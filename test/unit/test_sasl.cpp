#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "shared/crypto/mac.h"
#include "shared/crypto/password_file.h"
#include "shared/crypto/sasl.h"
#include "shared/util/base64.h"
#include "runtime/stream/stream_scram.h"

namespace sa = socketley::sasl;

TEST_CASE("PLAIN takes authzid NUL user NUL password, and no one may act as another")
{
    sa::plain_message m;
    REQUIRE(sa::parse_plain(std::string("\0alice\0secret", 13), m));
    CHECK(m.user == "alice");
    CHECK(m.secret == "secret");
    CHECK(m.authz.empty());
    CHECK(sa::parse_plain(std::string("alice\0alice\0secret", 18), m));
    CHECK_FALSE(sa::parse_plain(std::string("root\0alice\0secret", 17), m));
    CHECK_FALSE(sa::parse_plain(std::string("\0alice\0", 7), m));
    CHECK_FALSE(sa::parse_plain(std::string("\0\0secret", 8), m));
    CHECK_FALSE(sa::parse_plain(std::string("alice secret"), m));
    CHECK_FALSE(sa::parse_plain(std::string("\0alice\0sec\0ret", 14), m));
}

// RFC 7677 section 3: user "user", password "pencil".
TEST_CASE("SCRAM-SHA-256 answers RFC 7677's exchange byte for byte")
{
    std::string salt;
    REQUIRE(socketley::base64::decode("W22ZaJ0SNY7soEsUEjb6gQ==", salt));
    const sa::scram_credential cred = sa::scram_make(sa::scram_hash::sha256, "pencil", salt, 4096);
    CHECK(socketley::base64::encode(cred.stored_key) == "WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=");
    CHECK(socketley::base64::encode(cred.server_key) == "wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=");

    sa::scram_server s(sa::scram_hash::sha256);
    std::string user, why;
    REQUIRE(s.client_first("n,,n=user,r=rOprNGfwEbeRWgbNEkqO", user, why));
    CHECK(user == "user");
    CHECK(s.server_first(cred, "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0") ==
          "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096");
    std::string final_msg;
    REQUIRE(s.client_final("c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                           "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
                           final_msg, why));
    CHECK(final_msg == "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");
}

TEST_CASE("a SCRAM proof of another password, another nonce or another header is refused")
{
    std::string salt;
    REQUIRE(socketley::base64::decode("W22ZaJ0SNY7soEsUEjb6gQ==", salt));
    const sa::scram_credential cred = sa::scram_make(sa::scram_hash::sha256, "not-pencil", salt, 4096);
    const std::string good_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                                   "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const auto run = [&](const sa::scram_credential& c, const std::string& fin, std::string& answer) {
        sa::scram_server s(sa::scram_hash::sha256);
        std::string user, why;
        REQUIRE(s.client_first("n,,n=user,r=rOprNGfwEbeRWgbNEkqO", user, why));
        s.server_first(c, "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0");
        return s.client_final(fin, answer, why);
    };
    std::string answer;
    CHECK_FALSE(run(cred, good_final, answer));
    CHECK(answer == "e=invalid-proof");
    const sa::scram_credential right = sa::scram_make(sa::scram_hash::sha256, "pencil", salt, 4096);
    std::string other_nonce = good_final;
    other_nonce.replace(other_nonce.find("k0,p="), 2, "k1");
    CHECK_FALSE(run(right, other_nonce, answer));
    std::string other_header = good_final;
    other_header.replace(0, 6, "c=eSws");
    CHECK_FALSE(run(right, other_header, answer));
    CHECK(answer == "e=channel-bindings-dont-match");
    // The stand-in an unknown name is given answers like any credential and is never right.
    CHECK_FALSE(run(sa::scram_server::stand_in(sa::scram_hash::sha256, "secret", "user"), good_final, answer));

    sa::scram_server s(sa::scram_hash::sha256);
    std::string user, why;
    CHECK_FALSE(s.client_first("p=tls-unique,,n=user,r=abc", user, why));
    sa::scram_server t(sa::scram_hash::sha512);
    CHECK(t.client_first("n,,n=a=3Db=2Cc,r=abc", user, why));
    CHECK(user == "a=b,c");
    sa::scram_server u(sa::scram_hash::sha512);
    CHECK_FALSE(u.client_first("n,a=root,n=alice,r=abc", user, why));
}

// librdkafka writes its own nonce before the server's whole one; Kafka takes a nonce that ends in the server's.
TEST_CASE("a client-final nonce that ends in the server's, as librdkafka sends it, is taken; one that does not is refused")
{
    const std::string salt = "0123456789abcdef";
    const sa::scram_credential cred = sa::scram_make(sa::scram_hash::sha256, "pencil", salt, 4096);
    const std::string cnonce = "ad9wog75W\\iB{m~u<NAIQ8SB=q[SvCgz";
    const auto run = [&](const std::string& final_nonce, std::string& answer) {
        sa::scram_server s(sa::scram_hash::sha256);
        std::string user, why;
        REQUIRE(s.client_first("n,,n=shop,r=" + cnonce, user, why));
        const std::string first = s.server_first(cred, "nZNnULrt7lOD7N7yzkeQjQCJ");
        const std::string full = first.substr(2, first.find(',') - 2);
        const std::string wo = "c=biws,r=" + (final_nonce.empty() ? cnonce + full : final_nonce);
        const std::string auth = "n=shop,r=" + cnonce + "," + first + "," + wo;
        const std::string salted = socketley::crypto::pbkdf2(EVP_sha256(), "pencil", salt, 4096, 32);
        const std::string client_key = socketley::crypto::hmac_sha256(salted, "Client Key");
        const std::string sig = socketley::crypto::hmac_sha256(socketley::crypto::digest(EVP_sha256(), client_key), auth);
        std::string proof = client_key;
        for (size_t i = 0; i < proof.size(); ++i)
            proof[i] = static_cast<char>(proof[i] ^ sig[i]);
        return s.client_final(wo + ",p=" + socketley::base64::encode(proof), answer, why);
    };
    std::string answer;
    CHECK(run("", answer));
    CHECK(answer.starts_with("v="));
    CHECK_FALSE(run(cnonce + "nZNnULrt7lOD7N7yzkeQjQCX", answer));
    CHECK_FALSE(run(cnonce, answer));
}

TEST_CASE("a SCRAM-SHA-512 credential written as Kafka prints it reads back, and proves its own password")
{
    const sa::scram_credential c = sa::scram_make(sa::scram_hash::sha512, "hunter2", "0123456789abcdef", 8192);
    REQUIRE(c.stored_key.size() == 64);
    const std::string text = sa::scram_text(c);
    CHECK(text.starts_with("salt=MDEyMzQ1Njc4OWFiY2RlZg==,stored_key="));
    CHECK(text.ends_with(",iterations=8192"));
    sa::scram_credential back;
    REQUIRE(sa::scram_parse(text, back));
    CHECK(back.stored_key == c.stored_key);
    CHECK(back.server_key == c.server_key);
    CHECK(back.iterations == 8192);
    CHECK_FALSE(sa::scram_parse("salt=AA==,iterations=4096", back));
    CHECK_FALSE(sa::scram_parse(text.substr(0, text.size() - 4) + "=100", back));
}

TEST_CASE("a users line takes SCRAM fields after its hash, and a reader that wants only the hash gets it unchanged")
{
    socketley::user_table t;
    std::string why;
    REQUIRE(t.parse("alice:$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA scram-sha-256=salt=AA==,stored_key=AA==,server_key=AA==,"
                    "iterations=4096 scram-sha-512=salt=AQ==,stored_key=AQ==,server_key=AQ==,iterations=4096\n"
                    "bob:$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA\n",
                    why));
    REQUIRE(t.hash_of("alice"));
    CHECK(*t.hash_of("alice") == "$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA");
    REQUIRE(t.scram_of("alice", false));
    CHECK(t.scram_of("alice", false)->starts_with("salt=AA=="));
    CHECK(t.scram_of("alice", true)->starts_with("salt=AQ=="));
    CHECK_FALSE(t.scram_of("bob", false));
    CHECK(*t.hash_of("bob") == "$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA");
    CHECK_FALSE(t.parse("carol:$scrypt$x frobnicate=1\n", why));
    CHECK(why.find("frobnicate") != std::string::npos);
}

TEST_CASE("a users line takes mysql-native= with MySQL's * or without, forty hex digits and nothing else")
{
    socketley::user_table t;
    std::string why;
    REQUIRE(t.parse("alice:$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA mysql-native=*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19\n"
                    "bob:$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA mysql-native=2470c0c06dee42fd1618bb99005adca2ec9d1e19 admin\n",
                    why));
    REQUIRE(t.mysql_native_of("alice"));
    CHECK(*t.mysql_native_of("alice") == std::string("\x24\x70\xc0\xc0\x6d\xee\x42\xfd\x16\x18\xbb\x99\x00\x5a"
                                                     "\xdc\xa2\xec\x9d\x1e\x19", 20));
    CHECK(*t.mysql_native_of("bob") == *t.mysql_native_of("alice"));
    CHECK(t.is_admin("bob"));
    CHECK_FALSE(t.parse("carol:$scrypt$x mysql-native=*2470\n", why));
    CHECK(why.find("mysql-native") != std::string::npos);
    CHECK_FALSE(t.parse("carol:$scrypt$x mysql-native=zz70C0C06DEE42FD1618BB99005ADCA2EC9D1E19\n", why));
    REQUIRE(t.parse("dave:$scrypt$x\n", why));
    CHECK_FALSE(t.mysql_native_of("dave"));
}

TEST_CASE("a credential from a salted password is the one the password makes, and the API's file keeps it whole")
{
    namespace sa = socketley::sasl;
    const std::string salt = "0123456789abcdef";
    const sa::scram_credential made = sa::scram_make(sa::scram_hash::sha512, "pencil", salt, 4096);
    const std::string salted = socketley::crypto::pbkdf2(EVP_sha512(), "pencil", salt, 4096, 64);
    const sa::scram_credential from = sa::scram_from_salted(sa::scram_hash::sha512, salted, salt, 4096);
    CHECK(from.stored_key == made.stored_key);
    CHECK(from.server_key == made.server_key);

    socketley::stream::scram_store s;
    s.set("bob smith", true, sa::scram_text(from));
    s.set("alice", false, sa::scram_text(sa::scram_make(sa::scram_hash::sha256, "x", salt, 8192)));
    socketley::stream::scram_store back;
    std::string why;
    REQUIRE(back.load(s.save(), why));
    REQUIRE(back.of("bob smith", true));
    CHECK(*back.of("bob smith", true) == sa::scram_text(from));
    CHECK_FALSE(back.of("bob smith", false));
    CHECK(back.erase("bob smith", true));
    CHECK_FALSE(back.erase("bob smith", true));
    CHECK(back.all().size() == 1);
    CHECK_FALSE(back.load("alice scram-sha-256=nonsense\n", why));
    CHECK_FALSE(back.load("alice\n", why));
    CHECK(why.find("line 1") != std::string::npos);
}
