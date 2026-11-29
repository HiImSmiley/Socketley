#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <memory>
#include <string>

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <cstdlib>
#include <unistd.h>

#include "shared/crypto/sasl.h"
#include "shared/crypto/tls_context.h"
#include "shared/util/base64.h"

namespace sa = socketley::sasl;

namespace
{

// One exchange between a client and a server, false at the first step either refuses; `server_why` says which.
struct exchange
{
    sa::scram_client& c;
    sa::scram_server& s;
    std::string server_user, server_final, why;

    exchange(sa::scram_client& client, sa::scram_server& server) : c(client), s(server) {}

    bool run(const sa::scram_credential& cred)
    {
        if (!s.client_first(c.first(), server_user, why))
            return false;
        if (!c.take_server_first(s.server_first(cred), why))
            return false;
        const std::string fin = c.client_final();
        if (fin.empty())
            return false;
        if (!s.client_final(fin, server_final, why))
            return false;
        return c.verify_server_final(server_final, why);
    }
};

const sa::scram_credential& pencil()
{
    static const sa::scram_credential c = sa::scram_make(sa::scram_hash::sha256, "pencil", "0123456789abcdef", 4096);
    return c;
}

EVP_PKEY* make_key(int kind)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(kind, nullptr);
    EVP_PKEY* key = nullptr;
    if (ctx && EVP_PKEY_keygen_init(ctx) > 0)
    {
        if (kind == EVP_PKEY_RSA)
            EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
        if (kind == EVP_PKEY_EC)
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1);
        EVP_PKEY_keygen(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

// A self-signed certificate for `cn` signed over `md` (null for Ed25519), with `san` as a DNS name when given.
X509* make_cert(EVP_PKEY* key, const EVP_MD* md, const char* cn, const char* san = nullptr)
{
    X509* x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 7);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, key);
    X509_NAME* name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_set_issuer_name(x, name);
    if (san)
    {
        X509V3_CTX v3;
        X509V3_set_ctx_nodb(&v3);
        X509V3_set_ctx(&v3, x, x, nullptr, nullptr, 0);
        const std::string value = std::string("DNS:") + san;
        if (X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3, NID_subject_alt_name, value.c_str()))
        {
            X509_add_ext(x, ext, -1);
            X509_EXTENSION_free(ext);
        }
    }
    X509_sign(x, key, md);
    return x;
}

std::string digest_of(X509* x, const EVP_MD* md)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    REQUIRE(X509_digest(x, md, out, &n) == 1);
    return std::string(reinterpret_cast<const char*>(out), n);
}

// A server SSL holding `cert` (no handshake needed for its own certificate).
struct own_cert
{
    SSL_CTX* ctx{SSL_CTX_new(TLS_method())};
    SSL* ssl{nullptr};
    own_cert(X509* cert, EVP_PKEY* key)
    {
        REQUIRE(SSL_CTX_use_certificate(ctx, cert) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey(ctx, key) == 1);
        ssl = SSL_new(ctx);
    }
    ~own_cert()
    {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
    }
};

// A TLS 1.3 handshake in memory: a server with `server_cert`, a client presenting `client_cert` when given, that
// certificate trusted as its own anchor unless `trust` is false.
struct handshake
{
    SSL_CTX* sctx{SSL_CTX_new(TLS_server_method())};
    SSL_CTX* cctx{SSL_CTX_new(TLS_client_method())};
    SSL* server{nullptr};
    SSL* client{nullptr};

    handshake(X509* server_cert, EVP_PKEY* server_key, X509* client_cert = nullptr, EVP_PKEY* client_key = nullptr,
              bool trust = true)
    {
        REQUIRE(SSL_CTX_use_certificate(sctx, server_cert) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey(sctx, server_key) == 1);
        if (client_cert)
        {
            REQUIRE(SSL_CTX_use_certificate(cctx, client_cert) == 1);
            REQUIRE(SSL_CTX_use_PrivateKey(cctx, client_key) == 1);
            if (trust)
                X509_STORE_add_cert(SSL_CTX_get_cert_store(sctx), client_cert);
            // An untrusted certificate is let through the handshake so that what it names can be asked.
            SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, trust ? nullptr : +[](int, X509_STORE_CTX*) { return 1; });
        }
        server = SSL_new(sctx);
        client = SSL_new(cctx);
        BIO *a = nullptr, *b = nullptr;
        REQUIRE(BIO_new_bio_pair(&a, 0, &b, 0) == 1);
        SSL_set_bio(server, a, a);
        SSL_set_bio(client, b, b);
        SSL_set_accept_state(server);
        SSL_set_connect_state(client);
        bool sdone = false, cdone = false;
        for (int i = 0; i < 20 && !(sdone && cdone); ++i)
        {
            if (!cdone)
                cdone = SSL_do_handshake(client) == 1;
            if (!sdone)
                sdone = SSL_do_handshake(server) == 1;
        }
        REQUIRE(sdone);
        REQUIRE(cdone);
    }
    ~handshake()
    {
        SSL_free(server);
        SSL_free(client);
        SSL_CTX_free(sctx);
        SSL_CTX_free(cctx);
    }
};

}   // namespace

// RFC 7677 section 3, now from the client's side: the same nonces give the same client-final-message.
TEST_CASE("the SCRAM client writes RFC 7677's client-final-message byte for byte and checks its server signature")
{
    sa::scram_client c(sa::scram_hash::sha256, "user", "pencil");
    CHECK(c.first("rOprNGfwEbeRWgbNEkqO") == "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    std::string why;
    REQUIRE(c.take_server_first("r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                                why));
    CHECK(c.client_final() == "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                              "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=");
    CHECK(c.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=", why));
    CHECK_FALSE(c.verify_server_final("v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=", why));
    CHECK_FALSE(c.verify_server_final("e=invalid-proof", why));
    CHECK(why.find("invalid-proof") != std::string::npos);
}

TEST_CASE("client and server agree with each other under SHA-256 and SHA-512, and not under another password")
{
    for (const auto h : {sa::scram_hash::sha256, sa::scram_hash::sha512})
    {
        const auto cred = sa::scram_make(h, "s3cret,=x", "salty-salt", 4096);
        sa::scram_client c(h, "al,i=ce", "s3cret,=x");
        sa::scram_server s(h);
        exchange e{c, s};
        CHECK(e.run(cred));
        CHECK(e.server_user == "al,i=ce");

        sa::scram_client bad(h, "al,i=ce", "s3cret,=y");
        sa::scram_server s2(h);
        exchange e2{bad, s2};
        CHECK_FALSE(e2.run(cred));
        CHECK(e2.server_final == "e=invalid-proof");
    }
}

TEST_CASE("the client takes the iteration counts of its limits and no other")
{
    const auto challenge = [](int i) {
        return "r=abcdefSERVER,s=" + socketley::base64::encode("salt") + ",i=" + std::to_string(i);
    };
    std::string why;
    {
        sa::scram_client c(sa::scram_hash::sha256, "", "pw", {1, 100000});
        c.first("abcdef");
        CHECK(c.take_server_first(challenge(100000), why));
        CHECK(c.iterations() == 100000);
    }
    {
        sa::scram_client c(sa::scram_hash::sha256, "", "pw", {1, 100000});
        c.first("abcdef");
        CHECK_FALSE(c.take_server_first(challenge(100001), why));
        CHECK(why.find("100001") != std::string::npos);
    }
    {
        sa::scram_client c(sa::scram_hash::sha256, "", "pw", {1, 100000});
        c.first("abcdef");
        CHECK(c.take_server_first(challenge(1), why));
        CHECK_FALSE(c.take_server_first(challenge(1), why));
    }
    {
        sa::scram_client c(sa::scram_hash::sha256, "", "pw");
        c.first("abcdef");
        CHECK_FALSE(c.take_server_first(challenge(16385), why));
    }
    sa::scram_client c(sa::scram_hash::sha256, "", "pw");
    c.first("abcdef");
    CHECK_FALSE(c.take_server_first("r=zzzzzzSERVER,s=c2FsdA==,i=4096", why));
    CHECK_FALSE(c.take_server_first("r=abcdef,s=c2FsdA==,i=4096", why));
    CHECK_FALSE(c.take_server_first("m=ext,r=abcdefS,s=c2FsdA==,i=4096", why));
    CHECK_FALSE(c.take_server_first("r=abcdefS,s=,i=4096", why));
    CHECK_FALSE(c.take_server_first("r=abcdefS,s=c2FsdA==,i=40x6", why));
    CHECK(c.client_final().empty());
}

TEST_CASE("the user a Postgres startup named is the session's, whatever the client-first-message says")
{
    for (const std::string named : {"", "mallory"})
    {
        sa::scram_client c(sa::scram_hash::sha256, named, "pencil");
        sa::scram_server s(sa::scram_hash::sha256);
        s.take_user("alice");
        exchange e{c, s};
        CHECK(e.run(pencil()));
        CHECK(e.server_user == "alice");
        CHECK(s.user() == "alice");
    }
    // Without take_user an empty name is still no user.
    sa::scram_client c(sa::scram_hash::sha256, "", "pencil");
    sa::scram_server s(sa::scram_hash::sha256);
    exchange e{c, s};
    CHECK_FALSE(e.run(pencil()));
}

TEST_CASE("SCRAM-SHA-256-PLUS binds the exchange to the server's certificate and refuses a downgrade")
{
    const std::string binding(32, '\x5a'), other(32, '\x5b');
    const auto run = [&](std::string server_data, bool server_plus, std::string client_data, bool client_plus) {
        sa::scram_client c(sa::scram_hash::sha256, "", "pencil");
        c.bind_channel(std::move(client_data), client_plus);
        sa::scram_server s(sa::scram_hash::sha256);
        s.take_user("alice");
        s.bind_channel(std::move(server_data), server_plus);
        exchange e{c, s};
        return e.run(pencil());
    };
    CHECK(run(binding, true, binding, true));
    // A man in the middle terminates TLS with its own certificate: the client binds to that one.
    CHECK_FALSE(run(binding, true, other, true));
    // -PLUS chosen, but the client sends no binding.
    CHECK_FALSE(run(binding, true, "", false));
    // The client could bind and was told the server could not, while the server offered it: a downgrade.
    CHECK_FALSE(run(binding, false, binding, false));
    // No TLS on the client's side: "n", fine for the plain mechanism.
    CHECK(run(binding, false, "", false));
    // A client that asks for a binding the server does not offer.
    CHECK_FALSE(run("", false, binding, true));
    CHECK(run("", false, binding, false));
}

TEST_CASE("the client's keys are cached for the password they were made from and no other")
{
    CHECK_FALSE(sa::scram_client_keys_cached(sa::scram_hash::sha256, "cache-pw", "cache-salt", 4096));
    const auto k = sa::scram_client_keys_of(sa::scram_hash::sha256, "cache-pw", "cache-salt", 4096);
    CHECK(k.client_key.size() == 32);
    CHECK(sa::scram_client_keys_cached(sa::scram_hash::sha256, "cache-pw", "cache-salt", 4096));
    CHECK_FALSE(sa::scram_client_keys_cached(sa::scram_hash::sha256, "cache-pX", "cache-salt", 4096));
    CHECK_FALSE(sa::scram_client_keys_cached(sa::scram_hash::sha256, "cache-pw", "cache-salt", 4097));
    CHECK_FALSE(sa::scram_client_keys_cached(sa::scram_hash::sha512, "cache-pw", "cache-salt", 4096));
    const auto again = sa::scram_client_keys_of(sa::scram_hash::sha256, "cache-pw", "cache-salt", 4096);
    CHECK(again.client_key == k.client_key);
    CHECK(again.server_key == k.server_key);
    // Sixteen other derivations push it out.
    for (int i = 0; i < 16; ++i)
        sa::scram_client_keys_of(sa::scram_hash::sha256, "other-" + std::to_string(i), "cache-salt", 4096);
    CHECK_FALSE(sa::scram_client_keys_cached(sa::scram_hash::sha256, "cache-pw", "cache-salt", 4096));
}

TEST_CASE("tls-server-end-point hashes a certificate under its signature's hash, SHA-256 for SHA-1, none for Ed25519")
{
    EVP_PKEY* rsa = make_key(EVP_PKEY_RSA);
    EVP_PKEY* ec = make_key(EVP_PKEY_EC);
    EVP_PKEY* ed = make_key(EVP_PKEY_ED25519);
    REQUIRE(rsa);
    REQUIRE(ec);
    REQUIRE(ed);
    X509* rsa256 = make_cert(rsa, EVP_sha256(), "rsa256");
    X509* rsa1 = make_cert(rsa, EVP_sha1(), "rsa1");
    X509* ec384 = make_cert(ec, EVP_sha384(), "ec384");
    X509* ed25519 = make_cert(ed, nullptr, "ed25519");
    REQUIRE(rsa256);
    REQUIRE(ec384);
    REQUIRE(ed25519);

    {
        own_cert o(rsa256, rsa);
        CHECK(tls_context::server_end_point_hash(o.ssl) == digest_of(rsa256, EVP_sha256()));
    }
    {
        own_cert o(ec384, ec);
        const std::string h = tls_context::server_end_point_hash(o.ssl);
        CHECK(h.size() == 48);
        CHECK(h == digest_of(ec384, EVP_sha384()));
    }
    {
        own_cert o(ed25519, ed);
        CHECK(tls_context::server_end_point_hash(o.ssl).empty());
    }
    // OpenSSL 3 may refuse to sign over SHA-1 at its security level; then there is nothing to hash.
    if (X509_get_signature_nid(rsa1) == NID_sha1WithRSAEncryption)
    {
        own_cert o(rsa1, rsa);
        CHECK(tls_context::server_end_point_hash(o.ssl) == digest_of(rsa1, EVP_sha256()));
    }
    CHECK(tls_context::server_end_point_hash(nullptr).empty());

    // The client's view of the same certificate after a handshake is the same bytes.
    {
        handshake hs(ec384, ec);
        CHECK(tls_context::peer_end_point_hash(hs.client) == digest_of(ec384, EVP_sha384()));
        CHECK(tls_context::server_end_point_hash(hs.server) == digest_of(ec384, EVP_sha384()));
    }

    X509_free(rsa256);
    X509_free(rsa1);
    X509_free(ec384);
    X509_free(ed25519);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);
    EVP_PKEY_free(ed);
}

TEST_CASE("SCRAM-SHA-256-PLUS over a real handshake: both sides bind to the same certificate")
{
    EVP_PKEY* key = make_key(EVP_PKEY_EC);
    X509* cert = make_cert(key, EVP_sha384(), "db.example");
    {
        handshake hs(cert, key);
        sa::scram_client c(sa::scram_hash::sha256, "", "pencil");
        c.bind_channel(tls_context::peer_end_point_hash(hs.client), true);
        sa::scram_server s(sa::scram_hash::sha256);
        s.take_user("alice");
        s.bind_channel(tls_context::server_end_point_hash(hs.server), true);
        exchange e{c, s};
        CHECK(e.run(pencil()));
    }
    X509_free(cert);
    EVP_PKEY_free(key);
}

TEST_CASE("a client certificate names its user by common name or subjectAltName, once its chain is verified")
{
    EVP_PKEY* skey = make_key(EVP_PKEY_EC);
    X509* scert = make_cert(skey, EVP_sha256(), "server");
    EVP_PKEY* ckey = make_key(EVP_PKEY_EC);
    X509* ccert = make_cert(ckey, EVP_sha256(), "alice", "alice.ops");
    {
        handshake hs(scert, skey, ccert, ckey);
        CHECK(tls_context::peer_names_user(hs.server, "alice"));
        CHECK(tls_context::peer_names_user(hs.server, "alice.ops"));
        CHECK_FALSE(tls_context::peer_names_user(hs.server, "Alice"));
        CHECK_FALSE(tls_context::peer_names_user(hs.server, "alic"));
        CHECK_FALSE(tls_context::peer_names_user(hs.server, ""));
    }
    {
        // Presented but not trusted: its names count for nothing.
        handshake hs(scert, skey, ccert, ckey, false);
        CHECK_FALSE(tls_context::peer_names_user(hs.server, "alice"));
    }
    X509_free(scert);
    X509_free(ccert);
    EVP_PKEY_free(skey);
    EVP_PKEY_free(ckey);
}

namespace
{

// A server context of tls_context's own making, from a certificate and key written to files the way --cert and
// --key name them.
struct file_server
{
    std::string dir;
    tls_context ctx;

    file_server(X509* cert, EVP_PKEY* key)
    {
        char tmpl[] = "/tmp/test_sql_scram.XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        dir = tmpl;
        FILE* c = fopen((dir + "/cert.pem").c_str(), "w");
        FILE* k = fopen((dir + "/key.pem").c_str(), "w");
        REQUIRE(c);
        REQUIRE(k);
        PEM_write_X509(c, cert);
        PEM_write_PrivateKey(k, key, nullptr, nullptr, 0, nullptr, nullptr);
        fclose(c);
        fclose(k);
        REQUIRE(ctx.init_server(dir + "/cert.pem", dir + "/key.pem"));
    }
    ~file_server()
    {
        unlink((dir + "/cert.pem").c_str());
        unlink((dir + "/key.pem").c_str());
        rmdir(dir.c_str());
    }

    // A handshake with a client that offers `wire` (ALPN's wire form, empty for none); what was negotiated, or
    // "!" when the handshake failed.
    std::string meet(std::string_view wire)
    {
        SSL_CTX* cctx = SSL_CTX_new(TLS_client_method());
        SSL* server = SSL_new(ctx.native());
        SSL* client = SSL_new(cctx);
        if (!wire.empty())
            SSL_set_alpn_protos(client, reinterpret_cast<const unsigned char*>(wire.data()),
                                static_cast<unsigned>(wire.size()));
        BIO *a = nullptr, *b = nullptr;
        BIO_new_bio_pair(&a, 0, &b, 0);
        SSL_set_bio(server, a, a);
        SSL_set_bio(client, b, b);
        SSL_set_accept_state(server);
        SSL_set_connect_state(client);
        bool sdone = false, cdone = false, failed = false;
        for (int i = 0; i < 20 && !(sdone && cdone) && !failed; ++i)
        {
            if (!cdone)
            {
                const int r = SSL_do_handshake(client);
                cdone = r == 1;
                failed = r <= 0 && SSL_get_error(client, r) == SSL_ERROR_SSL;
            }
            if (!sdone && !failed)
            {
                const int r = SSL_do_handshake(server);
                sdone = r == 1;
                failed = r <= 0 && SSL_get_error(server, r) == SSL_ERROR_SSL;
            }
        }
        std::string out = failed || !sdone || !cdone ? "!" : std::string(tls_context::negotiated_alpn(server));
        SSL_free(server);
        SSL_free(client);
        SSL_CTX_free(cctx);
        return out;
    }
};

}   // namespace

TEST_CASE("a context negotiates the first of its ALPN protocols the client lists, and refuses others when it must")
{
    EVP_PKEY* key = make_key(EVP_PKEY_EC);
    X509* cert = make_cert(key, EVP_sha256(), "db.example");
    {
        file_server s(cert, key);
        // A new context offers nothing, as before set_alpn existed.
        CHECK(s.meet(std::string("\x02h2", 3)).empty());
        REQUIRE(s.ctx.set_alpn({"postgresql"}, true));
        CHECK(s.meet(std::string("\x0apostgresql", 11)) == "postgresql");
        CHECK(s.meet(std::string("\x02h2\x0apostgresql", 14)) == "postgresql");
        CHECK(s.meet(std::string("\x02h2", 3)) == "!");
        // No ALPN at all is the caller's to judge.
        CHECK(s.meet({}).empty());
        REQUIRE(s.ctx.set_alpn({"h2", "http/1.1"}));
        CHECK(s.meet(std::string("\x08http/1.1\x02h2", 12)) == "h2");
        CHECK(s.meet(std::string("\x08http/1.1", 9)) == "http/1.1");
        CHECK(s.meet(std::string("\x03" "dot", 4)).empty());
        // A malformed list from a client names nothing.
        CHECK(s.meet(std::string("\x09h2", 3)) != "h2");
        CHECK_FALSE(s.ctx.set_alpn({""}));
        CHECK_FALSE(s.ctx.set_alpn({std::string(256, 'x')}));
        REQUIRE(s.ctx.set_alpn({}));
        CHECK(s.meet(std::string("\x02h2", 3)).empty());
        // RPC-over-TLS keeps its own answer on any context.
        CHECK(s.meet(std::string("\x06sunrpc", 7)) == "sunrpc");
    }
    X509_free(cert);
    EVP_PKEY_free(key);
}

// ---- Postgres' side: sql/pg_auth ----

#include "shared/sql/pg_auth.h"
#include "shared/sql/pg_wire.h"

namespace pg = socketley::sql::pg;

namespace
{

// One Authentication message's code and data, out of the bytes a builder wrote.
struct auth_msg
{
    uint32_t code{0};
    std::string data;
};
auth_msg auth_of(const std::string& bytes)
{
    auto h = pg::peek(bytes);
    REQUIRE(h);
    REQUIRE(h->type == 'R');
    REQUIRE(h->total() == bytes.size());
    auth_msg m;
    std::string_view data;
    REQUIRE(pg::read_auth(std::string_view(bytes).substr(pg::head_size), m.code, data));
    m.data = std::string(data);
    return m;
}

std::string body_of(const std::string& bytes)
{
    auto h = pg::peek(bytes);
    REQUIRE(h);
    REQUIRE(h->total() == bytes.size());
    return bytes.substr(pg::head_size);
}

// A client's SASLInitialResponse body, as libpq writes it.
std::string sasl_initial(std::string_view mechanism, std::string_view data)
{
    std::string out;
    pg::build_sasl_initial(out, mechanism, data);
    return body_of(out);
}

// The whole exchange of the pooler's auth_server with the pooler's scram_client, as a server and as its client
// would hold it over the wire; true when both sides end signed in.
bool sign_in(pg::auth_server& server, pg::scram_client& client, const sa::scram_credential& cred, std::string cbind)
{
    std::string out;
    server.start_scram("alice", cred, std::move(cbind), out);
    const auth_msg offer = auth_of(out);
    REQUIRE(offer.code == 10);
    const std::string_view mech = client.choose(offer.data);
    if (mech.empty())
        return false;
    out.clear();
    if (server.take(sasl_initial(mech, client.client_first()), out) != pg::auth_server::step::more)
        return false;
    const auth_msg cont = auth_of(out);
    REQUIRE(cont.code == 11);
    std::string fin, why;
    if (!client.server_first(cont.data, fin, why))
        return false;
    std::string resp;
    pg::build_sasl_response(resp, fin);
    out.clear();
    if (server.take(body_of(resp), out) != pg::auth_server::step::ok)
        return false;
    const auth_msg done = auth_of(out);
    REQUIRE(done.code == 12);
    return client.server_final(done.data, why);
}

}   // namespace

TEST_CASE("Postgres' verifier text is read and written as pg_authid keeps it")
{
    // From a Postgres 16 `SELECT rolpassword FROM pg_authid` for the password "pencil".
    const std::string v = pg::make_verifier("pencil");
    sa::scram_credential c;
    REQUIRE(pg::parse_verifier(v, c));
    CHECK(c.iterations == 4096);
    CHECK(c.salt.size() == 16);
    // The same password with the same salt and count gives the same keys as scram_make.
    const auto again = sa::scram_make(sa::scram_hash::sha256, "pencil", c.salt, 4096);
    CHECK(again.stored_key == c.stored_key);
    CHECK(again.server_key == c.server_key);
    CHECK(v.starts_with("SCRAM-SHA-256$4096:"));

    CHECK_FALSE(pg::parse_verifier("md5d41d8cd98f00b204e9800998ecf8427e", c));
    CHECK_FALSE(pg::parse_verifier("SCRAM-SHA-256$0:c2FsdA==$" + std::string(44, 'A') + ":" + std::string(44, 'A'), c));
    CHECK_FALSE(pg::parse_verifier("SCRAM-SHA-256$100001:c2FsdA==$" + std::string(44, 'A') + ":" + std::string(44, 'A'),
                                   c));
    CHECK(pg::parse_verifier("SCRAM-SHA-256$100000:c2FsdA==$" + std::string(43, 'A') + "=:" + std::string(43, 'A') + "=",
                             c));
    CHECK_FALSE(pg::parse_verifier("SCRAM-SHA-256$4096:c2FsdA==$QUFB:" + std::string(43, 'A') + "=", c));
    CHECK_FALSE(pg::parse_verifier("SCRAM-SHA-256$4096:$" + std::string(43, 'A') + "=:" + std::string(43, 'A') + "=", c));
    CHECK_FALSE(pg::parse_verifier("SCRAM-SHA-256$4096c2FsdA==$x:y", c));
    CHECK(pg::make_verifier("x", 0).empty());
    CHECK(pg::make_verifier("x", 100001).empty());
}

TEST_CASE("md5's answer is the one libpq computes")
{
    // "md5" + md5hex(md5hex("secret" + "postgres") + salt), as Python's hashlib computes it.
    CHECK(pg::md5_response("postgres", "secret", std::string("\x01\x02\x03\x04", 4)) ==
          "md5bb41a296aab6baccb36ff243a562abff");
}

TEST_CASE("the pooler's SCRAM server and client sign in to each other, bound to TLS when there is one")
{
    const auto cred = sa::scram_make(sa::scram_hash::sha256, "pencil", "0123456789abcdef", 4096);
    const std::string cbind(48, '\x11');
    {
        pg::auth_server s;
        pg::scram_client c("pencil");
        CHECK(sign_in(s, c, cred, {}));
        CHECK_FALSE(s.bound());
        CHECK(s.user() == "alice");
    }
    {
        pg::auth_server s;
        pg::scram_client c("pencil", cbind);
        CHECK(sign_in(s, c, cred, cbind));
        CHECK(s.bound());
    }
    {
        // The client binds to another certificate than the server holds: someone in between.
        pg::auth_server s;
        pg::scram_client c("pencil", std::string(48, '\x22'));
        CHECK_FALSE(sign_in(s, c, cred, cbind));
    }
    {
        // A client with TLS whose server offers no -PLUS says "y", fine when the server truly has none.
        pg::auth_server s;
        pg::scram_client c("pencil", cbind);
        CHECK(sign_in(s, c, cred, {}));
    }
    {
        pg::auth_server s;
        pg::scram_client c("not-pencil");
        CHECK_FALSE(sign_in(s, c, cred, {}));
    }
}

TEST_CASE("the server's answers to a broken or false exchange are Postgres' FATAL errors")
{
    const auto cred = sa::scram_make(sa::scram_hash::sha256, "pencil", "0123456789abcdef", 4096);
    const auto error_code = [](const std::string& out) {
        auto h = pg::peek(out);
        REQUIRE(h);
        REQUIRE(h->type == 'E');
        pg::error_view e;
        REQUIRE(pg::read_error(std::string_view(out).substr(pg::head_size, h->len - 4), e));
        CHECK(e.severity == "FATAL");
        return std::string(e.sqlstate);
    };
    std::string out;
    {
        // -PLUS chosen where it was not offered.
        pg::auth_server s;
        out.clear();
        s.start_scram("alice", cred, {}, out);
        out.clear();
        CHECK(s.take(sasl_initial("SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,n=,r=abc"), out) ==
              pg::auth_server::step::fail);
        CHECK(error_code(out) == "08P01");
    }
    {
        pg::auth_server s;
        out.clear();
        s.start_scram("alice", cred, {}, out);
        out.clear();
        CHECK(s.take(sasl_initial("SCRAM-SHA-1", "n,,n=,r=abc"), out) == pg::auth_server::step::fail);
        CHECK(error_code(out) == "08P01");
    }
    {
        pg::auth_server s;
        out.clear();
        s.start_scram("alice", cred, {}, out);
        out.clear();
        CHECK(s.take(std::string("SCRAM-SHA-256\0\0\0\0\x09n,,n=,r=", 23), out) == pg::auth_server::step::fail);
    }
    {
        // The proof of another password: 28P01, the words Postgres uses.
        pg::auth_server s;
        out.clear();
        s.start_scram("alice", cred, {}, out);
        pg::scram_client c("wrong");
        out.clear();
        REQUIRE(s.take(sasl_initial("SCRAM-SHA-256", c.client_first()), out) == pg::auth_server::step::more);
        std::string fin, why;
        REQUIRE(c.server_first(auth_of(out).data, fin, why));
        std::string resp;
        pg::build_sasl_response(resp, fin);
        out.clear();
        CHECK(s.take(body_of(resp), out) == pg::auth_server::step::fail);
        CHECK(error_code(out) == "28P01");
        // Nothing more is taken after a failure.
        out.clear();
        CHECK(s.take(body_of(resp), out) == pg::auth_server::step::fail);
    }
    {
        pg::auth_server s;
        out.clear();
        s.start_cleartext("alice", out);
        CHECK(auth_of(out).code == 3);
        std::string pw;
        pg::build_password(pw, "token-123");
        out.clear();
        REQUIRE(s.take(body_of(pw), out) == pg::auth_server::step::check);
        CHECK(s.password() == "token-123");
        CHECK(s.finish(true, out) == pg::auth_server::step::ok);
        CHECK(s.password().empty());
    }
    {
        pg::auth_server s;
        out.clear();
        s.start_cleartext("alice", out);
        std::string pw;
        pg::build_password(pw, "wrong");
        out.clear();
        REQUIRE(s.take(body_of(pw), out) == pg::auth_server::step::check);
        CHECK(s.finish(false, out) == pg::auth_server::step::fail);
        CHECK(error_code(out) == "28P01");
        CHECK(s.password().empty());
    }
    {
        pg::auth_server s;
        out.clear();
        s.start_cleartext("alice", out);
        out.clear();
        CHECK(s.take(std::string("abc", 3), out) == pg::auth_server::step::fail);
        CHECK(error_code(out) == "08P01");
    }
}

TEST_CASE("the pooler's SCRAM client takes at most 100,000 iterations from a server")
{
    for (const int i : {100000, 100001})
    {
        pg::scram_client c("pw");
        CHECK(c.choose(std::string("SCRAM-SHA-256\0\0", 15)) == "SCRAM-SHA-256");
        const std::string first = c.client_first();
        REQUIRE(first.starts_with("n,,n=,r="));
        const std::string nonce = first.substr(8);
        std::string fin, why;
        const bool taken = c.server_first("r=" + nonce + "S,s=c2FsdA==,i=" + std::to_string(i), fin, why);
        CHECK(taken == (i == 100000));
    }
    pg::scram_client c("pw", std::string(32, '\x01'));
    CHECK(c.choose(std::string("SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0", 34)) == "SCRAM-SHA-256-PLUS");
    CHECK(c.client_first().starts_with("p=tls-server-end-point,,n=,r="));
    pg::scram_client d("pw");
    CHECK(d.choose(std::string("SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0", 34)) == "SCRAM-SHA-256");
    CHECK(d.choose(std::string("OAUTHBEARER\0\0", 13)).empty());
}
