// The identity provider's decisions without a socket: which clients a file declares, what a form says, PKCE, the
// tokens it signs and what makes one fail, and where a browser may be sent back to.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdlib>
#include <string>
#include <unistd.h>

#include <openssl/evp.h>

#include "runtime/idp/idp_logic.h"
#include "runtime/idp/idp_ssh_certs.h"
#include "shared/crypto/jws.h"
#include "shared/ipc/call_markers.h"
#include "shared/json/json_escape.h"
#include "shared/util/base64.h"
#include "shared/util/random_id.h"

using namespace socketley::idp;

namespace
{

EVP_PKEY* fresh_key()
{
    std::string err;
    const std::string path = "/tmp/skl-idp-test-" + std::to_string(::getpid()) + "-" + std::to_string(rand()) + ".key";
    EVP_PKEY* k = socketley::jws::load_or_make_key(path, "the test key", err);
    ::unlink(path.c_str());
    return k;
}

}   // namespace

TEST_CASE("a clients file is read whole or not at all")
{
    std::vector<client> c;
    std::string why;
    REQUIRE(parse_clients("# apps\nwiki s3cret https://wiki.example.com/cb https://wiki.example.com/cb2\n"
                          "spa - http://localhost:5173/cb\n\n",
                          c, why));
    REQUIRE(c.size() == 2);
    CHECK(c[0].id == "wiki");
    CHECK(c[0].secret == "s3cret");
    CHECK(c[0].allows("https://wiki.example.com/cb2"));
    CHECK_FALSE(c[0].allows("https://wiki.example.com/cb/"));
    CHECK(c[1].is_public());

    CHECK_FALSE(parse_clients("wiki s3cret\n", c, why));
    CHECK(why.find("line 1") != std::string::npos);
    CHECK_FALSE(parse_clients("wiki s3cret http://wiki.example.com/cb\n", c, why));
    CHECK_FALSE(parse_clients("wiki s3cret http://localhost.evil.example/cb\n", c, why));
    CHECK_FALSE(parse_clients("wiki s3cret https://wiki.example.com/cb#x\n", c, why));
    CHECK_FALSE(parse_clients("a s https://a.example/cb\na t https://a.example/cb\n", c, why));
    CHECK(why.find("twice") != std::string::npos);
    CHECK_FALSE(parse_clients("we/ird s https://a.example/cb\n", c, why));
    // `service` alone is a line: a client with no redirect that signs in as itself.
    REQUIRE(parse_clients("svc s3cret service\nweb s https://a.example/cb\n", c, why));
    CHECK(c[0].service);
    CHECK(c[0].redirects.empty());
    CHECK_FALSE(c[1].service);
}

TEST_CASE("a loopback redirect is taken at any port, and nothing that only reads like this machine is")
{
    client c;
    c.redirects = {"http://localhost/callback", "http://127.0.0.1/callback", "https://app.example.com/cb"};
    CHECK(c.allows("http://localhost/callback"));
    CHECK(c.allows("http://localhost:53682/callback"));
    CHECK(c.allows("http://127.0.0.1:8080/callback"));
    CHECK_FALSE(c.allows("http://localhost:53682/other"));
    CHECK_FALSE(c.allows("http://localhost.evil.example/callback"));
    CHECK_FALSE(c.allows("http://localhost:/callback"));
    CHECK_FALSE(c.allows("http://[::1]:9/callback"));
    CHECK_FALSE(c.allows("https://app.example.com:8443/cb"));
    CHECK_FALSE(c.allows("https://localhost/callback"));
}

TEST_CASE("a client named by its metadata document's address is one with a path and nothing that hides another")
{
    CHECK(metadata_client_id("https://claude.ai/oauth/claude-code-client-metadata"));
    CHECK(metadata_client_id("https://app.example.com:8443/client.json"));
    CHECK_FALSE(metadata_client_id("http://app.example.com/client.json"));
    CHECK_FALSE(metadata_client_id("https://app.example.com"));
    CHECK_FALSE(metadata_client_id("https://app.example.com/"));
    CHECK_FALSE(metadata_client_id("https://app.example.com/client.json?x=1"));
    CHECK_FALSE(metadata_client_id("https://app.example.com/client.json#x"));
    CHECK_FALSE(metadata_client_id("https://app.example.com/a/../client.json"));
    CHECK_FALSE(metadata_client_id("https://app.example.com/./client.json"));
    CHECK_FALSE(metadata_client_id("https://user@app.example.com/client.json"));
    CHECK_FALSE(metadata_client_id("https://app.example.com/client json"));
    CHECK_FALSE(metadata_client_id("wiki"));
}

TEST_CASE("a metadata document is taken for its own address alone, as a public client with safe redirects")
{
    // Claude Code's own, as https://claude.ai/oauth/claude-code-client-metadata serves it.
    const std::string_view url = "https://claude.ai/oauth/claude-code-client-metadata";
    const std::string_view doc =
        R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code",)"
        R"("client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],)"
        R"("grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"})";
    client c;
    std::string why;
    REQUIRE(parse_client_metadata(url, doc, c, why));
    CHECK(c.id == url);
    CHECK(c.name == "Claude Code");
    CHECK(c.metadata);
    CHECK(c.is_public());
    CHECK_FALSE(c.device);
    CHECK(c.allows("http://localhost:41234/callback"));
    CHECK_FALSE(c.allows("https://claude.ai/callback"));

    const auto refused = [&](std::string_view d) { return !parse_client_metadata(url, d, c, why); };
    CHECK(refused(R"({"client_id":"https://evil.example/c","client_name":"x","redirect_uris":["https://evil.example/cb"]})"));
    CHECK(refused(R"({"client_name":"x","redirect_uris":["https://a.example/cb"]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","redirect_uris":["https://a.example/cb"]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x","redirect_uris":[]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x",)"
                  R"("redirect_uris":["http://a.example/cb"]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x",)"
                  R"("redirect_uris":["https://a.example/cb#f"]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x",)"
                  R"("redirect_uris":["https://a.example/cb"],"token_endpoint_auth_method":"client_secret_basic"})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x",)"
                  R"("redirect_uris":["https://a.example/cb"],"token_endpoint_auth_methods_supported":["private_key_jwt"]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x",)"
                  R"("redirect_uris":["https://a.example/cb"],"client_secret":"s"})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"x",)"
                  R"("redirect_uris":["https://a.example/cb"],"grant_types":["client_credentials"]})"));
    CHECK(refused(R"({"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"a\nb",)"
                  R"("redirect_uris":["https://a.example/cb"]})"));
    CHECK(refused("[]"));
    CHECK(refused("not json"));
}

TEST_CASE("a metadata document is kept as its Cache-Control says, within a minute and a day")
{
    CHECK(metadata_keep_secs("") == 300);
    CHECK(metadata_keep_secs("public, max-age=3600") == 3600);
    CHECK(metadata_keep_secs("Max-Age=5") == 60);
    CHECK(metadata_keep_secs("max-age=31536000") == 86400);
    CHECK(metadata_keep_secs("no-store") == 60);
    CHECK(metadata_keep_secs("max-age=x") == 300);
}

TEST_CASE("a resource server is named as tokens name it, and nothing but an https address is one")
{
    CHECK(canonical_resource("https://mcp.example.com/mcp") == "https://mcp.example.com/mcp");
    CHECK(canonical_resource("HTTPS://MCP.Example.COM/Mcp") == "https://mcp.example.com/Mcp");
    CHECK(canonical_resource("https://mcp.example.com/") == "https://mcp.example.com");
    CHECK(canonical_resource("https://mcp.example.com:8443") == "https://mcp.example.com:8443");
    CHECK(canonical_resource("http://127.0.0.1:9600/mcp") == "http://127.0.0.1:9600/mcp");
    CHECK(canonical_resource("http://mcp.example.com/mcp").empty());
    CHECK(canonical_resource("https://mcp.example.com/mcp#f").empty());
    CHECK(canonical_resource("https://mcp.example.com/mcp?a=1").empty());
    CHECK(canonical_resource("https://u@mcp.example.com/mcp").empty());
    CHECK(canonical_resource("mcp.example.com").empty());
    CHECK(canonical_resource("").empty());
}

TEST_CASE("a form is decoded, and a pair that does not decode is left out")
{
    const params p = parse_form("a=1&b=x+y&c=%2Fpath%3Fq&bad=%zz&&d");
    CHECK(param(p, "a") == "1");
    CHECK(param(p, "b") == "x y");
    CHECK(param(p, "c") == "/path?q");
    CHECK(param(p, "bad").empty());
    CHECK(param(p, "d").empty());
    CHECK(url_encode("a b/c?d=é") == "a%20b%2Fc%3Fd%3D%C3%A9");
    CHECK(html_escape("<a href=\"x\">'&") == "&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
    CHECK(socketley::json::quote("a\"b\\c\n") == "\"a\\\"b\\\\c\\n\"");
}

TEST_CASE("PKCE S256 matches RFC 7636's own example and nothing else")
{
    // RFC 7636 Appendix B.
    const std::string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    CHECK(pkce_matches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    CHECK_FALSE(pkce_matches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"));
    CHECK_FALSE(pkce_matches("short", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    CHECK_FALSE(pkce_matches(verifier, ""));
}

TEST_CASE("a browser is sent back only to the provider's host or the cookie domain")
{
    const std::string_view iss = "https://auth.example.com";
    CHECK(return_allowed("/", iss, ""));
    CHECK(return_allowed("https://auth.example.com/x", iss, ""));
    CHECK_FALSE(return_allowed("https://app.example.com/x", iss, ""));
    CHECK(return_allowed("https://app.example.com/x", iss, "example.com"));
    CHECK(return_allowed("https://example.com/", iss, ".example.com"));
    CHECK_FALSE(return_allowed("https://badexample.com/", iss, "example.com"));
    CHECK_FALSE(return_allowed("https://example.com.evil.net/", iss, "example.com"));
    CHECK_FALSE(return_allowed("https://evil.net@app.example.com/", iss, "example.com"));
    CHECK_FALSE(return_allowed("//evil.net/", iss, "example.com"));
    CHECK_FALSE(return_allowed("http://app.example.com/", iss, "example.com"));
    CHECK_FALSE(return_allowed("javascript:alert(1)", iss, "example.com"));
    CHECK(url_host("https://Auth.Example.com:8443/p") == "auth.example.com");
    // A browser drops the tab and goes to //evil.example.
    CHECK_FALSE(return_allowed("/\t/evil.example", iss, ""));
    CHECK_FALSE(return_allowed("/\n/evil.example", iss, ""));
    CHECK(url_host("https://[::1]:8443/cb") == "[::1]");
    CHECK(url_host("https://[::1]evil.example/cb").empty());
    // A browser reads the backslash as a slash and goes to evil.example.
    CHECK_FALSE(return_allowed("https://evil.example\\.example.com/", iss, "example.com"));
    CHECK_FALSE(return_allowed("https://evil.example\\@app.example.com/", iss, "example.com"));
    CHECK_FALSE(return_allowed("https://evil.example%2f.example.com/", iss, "example.com"));
    CHECK(url_host("https://evil.example\\.example.com/").empty());
    CHECK(url_host("https://a b.example.com/").empty());
    CHECK(url_host("https://\xe2\x84\x80.example.com/").empty());
    CHECK(return_allowed("https://app.example.com:8443/x?y=\\", iss, "example.com"));
}

TEST_CASE("a form is taken from the provider's pages, a name under the cookie domain, or a client naming none")
{
    const std::string_view iss = "https://auth.example.com";
    CHECK(form_origin_allowed("", iss, ""));
    CHECK(form_origin_allowed("https://auth.example.com", iss, ""));
    CHECK(form_origin_allowed("https://auth.example.com/login?rd=/", iss, ""));
    CHECK(form_origin_allowed("https://app.example.com", iss, "example.com"));
    CHECK_FALSE(form_origin_allowed("https://app.example.com", iss, ""));
    CHECK_FALSE(form_origin_allowed("https://evil.example", iss, "example.com"));
    CHECK_FALSE(form_origin_allowed("null", iss, "example.com"));
    CHECK_FALSE(form_origin_allowed("/login", iss, ""));
    CHECK_FALSE(form_origin_allowed("http://auth.example.com", iss, ""));
}

TEST_CASE("an e-mail address is a plain one, with nothing that would split a line or a field")
{
    CHECK(email_problem("").empty());
    CHECK(email_problem("alice@example.com").empty());
    CHECK(email_problem("a.b+tag_1@mail.example-x.co").empty());
    CHECK(email_problem("root@localhost").empty());
    CHECK_FALSE(email_problem("alice").empty());
    CHECK_FALSE(email_problem("@example.com").empty());
    CHECK_FALSE(email_problem("alice@").empty());
    CHECK_FALSE(email_problem("a@b@example.com").empty());
    CHECK_FALSE(email_problem("alice@example.com\t9G").empty());
    CHECK_FALSE(email_problem("alice\n@example.com").empty());
    CHECK_FALSE(email_problem("al ice@example.com").empty());
    CHECK_FALSE(email_problem("\"a\"@example.com").empty());
    CHECK_FALSE(email_problem(".alice@example.com").empty());
    CHECK_FALSE(email_problem("a..b@example.com").empty());
    CHECK_FALSE(email_problem("alice@example..com").empty());
    CHECK_FALSE(email_problem("alice@-example.com").empty());
    CHECK_FALSE(email_problem("alice@exa_mple.com").empty());
    CHECK_FALSE(email_problem("al\xc3\xaf" "ce@example.com").empty());
    CHECK_FALSE(email_problem(std::string(65, 'a') + "@example.com").empty());
}

TEST_CASE("a token verifies with its own key and fails every way it was not made")
{
    EVP_PKEY* k = fresh_key();
    REQUIRE(k);
    const std::string kid = socketley::jws::thumbprint(k);
    const std::string iss = "https://auth.example.com";
    const std::string t = sign_token(k, kid, "JWT", "\"iss\":\"" + iss + "\",\"sub\":\"alice\",\"exp\":2000,\"admin\":true");
    claims c;
    std::string why;
    REQUIRE(verify_token(k, kid, "JWT", iss, t, 1000, c, why));
    CHECK(c["sub"] == "alice");
    CHECK(c["exp"] == "2000");
    CHECK(c["admin"] == "true");

    CHECK_FALSE(verify_token(k, kid, "JWT", iss, t, 2000, c, why));
    CHECK(why == "it has expired");
    CHECK_FALSE(verify_token(k, kid, "at+jwt", iss, t, 1000, c, why));
    CHECK_FALSE(verify_token(k, "other", "JWT", iss, t, 1000, c, why));
    CHECK_FALSE(verify_token(k, kid, "JWT", "https://other.example", t, 1000, c, why));

    // A claim changed after signing.
    const size_t d1 = t.find('.'), d2 = t.find('.', d1 + 1);
    const std::string forged = t.substr(0, d1 + 1) +
                               socketley::base64url::encode("{\"iss\":\"" + iss + "\",\"sub\":\"root\",\"exp\":2000}") +
                               t.substr(d2);
    CHECK_FALSE(verify_token(k, kid, "JWT", iss, forged, 1000, c, why));
    CHECK(why == "the signature does not hold");

    // The same claims signed by another key.
    EVP_PKEY* other = fresh_key();
    REQUIRE(other);
    const std::string theirs = sign_token(other, kid, "JWT", "\"iss\":\"" + iss + "\",\"sub\":\"alice\",\"exp\":2000");
    CHECK_FALSE(verify_token(k, kid, "JWT", iss, theirs, 1000, c, why));

    // alg none, which a careless verifier takes.
    const std::string none = socketley::base64url::encode("{\"alg\":\"none\",\"kid\":\"" + kid + "\",\"typ\":\"JWT\"}") + "." +
                             t.substr(d1 + 1, d2 - d1 - 1) + ".";
    CHECK_FALSE(verify_token(k, kid, "JWT", iss, none, 1000, c, why));
    CHECK_FALSE(verify_token(k, kid, "JWT", iss, "a.b", 1000, c, why));
    CHECK_FALSE(verify_token(k, kid, "JWT", iss, "", 1000, c, why));
    EVP_PKEY_free(other);
    EVP_PKEY_free(k);
}

TEST_CASE("a token only the provider reads is HS256 under a secret of its key, and nothing else passes for one")
{
    EVP_PKEY* k = fresh_key();
    EVP_PKEY* other = fresh_key();
    REQUIRE(k);
    REQUIRE(other);
    const std::string secret = token_secret(k);
    CHECK(secret.size() == 32);
    CHECK(token_secret(k) == secret);
    CHECK(token_secret(other) != secret);
    const std::string iss = "https://auth.example.com";
    const std::string body = "\"iss\":\"" + iss + "\",\"sub\":\"alice\",\"exp\":2000";
    const std::string t = sign_secret_token(secret, "refresh+jwt", body);
    claims c;
    std::string why;
    REQUIRE(verify_secret_token(secret, "refresh+jwt", iss, t, 1000, c, why));
    CHECK(c["sub"] == "alice");
    CHECK_FALSE(verify_secret_token(secret, "refresh+jwt", iss, t, 2000, c, why));
    CHECK_FALSE(verify_secret_token(secret, "at+jwt", iss, t, 1000, c, why));
    CHECK_FALSE(verify_secret_token(token_secret(other), "refresh+jwt", iss, t, 1000, c, why));
    CHECK(why == "the signature does not hold");
    // Neither kind is taken for the other, whatever the header says.
    const std::string kid = socketley::jws::thumbprint(k);
    CHECK_FALSE(verify_token(k, kid, "refresh+jwt", iss, t, 1000, c, why));
    CHECK_FALSE(verify_secret_token(secret, "refresh+jwt", iss, sign_token(k, kid, "refresh+jwt", body), 1000, c, why));
    const size_t d1 = t.find('.'), d2 = t.find('.', d1 + 1);
    const std::string forged = t.substr(0, d1 + 1) +
                               socketley::base64url::encode("{\"iss\":\"" + iss + "\",\"sub\":\"root\",\"exp\":2000}") +
                               t.substr(d2);
    CHECK_FALSE(verify_secret_token(secret, "refresh+jwt", iss, forged, 1000, c, why));
    EVP_PKEY_free(other);
    EVP_PKEY_free(k);
}

TEST_CASE("a token verified once is remembered for its typ until it expires, and a forgery is never remembered")
{
    EVP_PKEY* k = fresh_key();
    REQUIRE(k);
    const std::string kid = socketley::jws::thumbprint(k);
    const std::string iss = "https://auth.example.com";
    const std::string t = sign_token(k, kid, "at+jwt", "\"iss\":\"" + iss + "\",\"sub\":\"alice\",\"exp\":2000");
    verified_tokens seen;
    claims c;
    std::string why;
    REQUIRE(seen.verify(k, kid, "at+jwt", iss, t, 1000, c, why));
    c.clear();
    REQUIRE(seen.verify(k, kid, "at+jwt", iss, t, 1500, c, why));
    CHECK(c["sub"] == "alice");
    CHECK_FALSE(seen.verify(k, kid, "session+jwt", iss, t, 1500, c, why));
    CHECK_FALSE(seen.verify(k, kid, "at+jwt", "https://other.example", t, 1500, c, why));
    CHECK_FALSE(seen.verify(k, kid, "at+jwt", iss, t, 2000, c, why));
    const std::string forged = t.substr(0, t.rfind('.') + 1) + "AAAA";
    CHECK_FALSE(seen.verify(k, kid, "at+jwt", iss, forged, 1000, c, why));
    CHECK_FALSE(seen.verify(k, kid, "at+jwt", iss, forged, 1000, c, why));
    EVP_PKEY_free(k);
}

TEST_CASE("base64url decodes what it encodes and refuses a second spelling")
{
    for (int n = 0; n < 40; ++n)
    {
        std::string in;
        for (int i = 0; i < n; ++i)
            in += static_cast<char>(i * 37 + n);
        std::string out;
        REQUIRE(socketley::base64url::decode(socketley::base64url::encode(in), out));
        CHECK(out == in);
    }
    std::string out;
    CHECK_FALSE(socketley::base64url::decode("A", out));
    CHECK_FALSE(socketley::base64url::decode("AB=", out));
    CHECK_FALSE(socketley::base64url::decode("AB", out));   // the low bits of the last character are not zero
    CHECK(socketley::base64url::decode("AA", out));
    CHECK_FALSE(socketley::base64url::decode("Zm9vZm9v+A", out));
    CHECK(out.empty());
}

// ─── The accounts ───────────────────────────────────────────────────────────

#include <filesystem>
#include <fstream>

#include <map>
#include <memory>
#include <set>

#include "runtime/idp/idp_accounts.h"
#include "shared/loop/event_loop.h"
#include "shared/loop/file_io.h"

namespace
{

std::string fresh_dir()
{
    static int n = 0;
    const std::string d = "/tmp/skl-idp-accounts-" + std::to_string(::getpid()) + "-" + std::to_string(++n);
    std::filesystem::remove_all(d);
    return d;
}

}   // namespace

TEST_CASE("an account is kept across a reopen, with every field it was given, known or not")
{
    const std::string dir = fresh_dir();
    std::string id, why;
    {
        account_store s;
        REQUIRE(s.open(dir, why));
        REQUIRE(s.create({{"username", "Alice"}, {"email", "a@example.com"}, {"game.class", "mage"}}, id, why));
        CHECK(id.size() == 22);
        std::string other;
        CHECK_FALSE(s.create({{"username", "alice"}}, other, why));
        CHECK(why.find("taken") != std::string::npos);
        CHECK_FALSE(s.create({{"username", "bad name"}}, other, why));
        CHECK_FALSE(s.create({{"username", "bob"}, {"Bad", "x"}}, other, why));
        REQUIRE(s.update(id, {{"game.level", "12"}, {"email", ""}}, why));
    }
    account_store s;
    REQUIRE(s.open(dir, why));
    const account* a = s.by_name("ALICE");
    REQUIRE(a);
    CHECK(a->id == id);
    CHECK(a->field("game.class") == "mage");
    CHECK(a->field("game.level") == "12");
    CHECK(a->field("email").empty());
    CHECK(s.by_id(id) == a);
    std::filesystem::remove_all(dir);
}

TEST_CASE("a username changes without changing the id, and a removed account is gone after a reopen")
{
    const std::string dir = fresh_dir();
    std::string a, b, why;
    {
        account_store s;
        REQUIRE(s.open(dir, why));
        REQUIRE(s.create({{"username", "carol"}}, a, why));
        REQUIRE(s.create({{"username", "dave"}}, b, why));
        CHECK_FALSE(s.update(a, {{"username", "DAVE"}}, why));
        REQUIRE(s.update(a, {{"username", "caroline"}}, why));
        CHECK_FALSE(s.by_name("carol"));
        REQUIRE(s.remove(b, why));
    }
    account_store s;
    REQUIRE(s.open(dir, why));
    REQUIRE(s.by_name("caroline"));
    CHECK(s.by_name("caroline")->id == a);
    CHECK_FALSE(s.by_id(b));
    CHECK_FALSE(s.by_name("dave"));
    CHECK(s.size() == 1);
    std::filesystem::remove_all(dir);
}

TEST_CASE("a snapshot cuts the journal and holds what it held, a field it never heard of too")
{
    const std::string dir = fresh_dir();
    std::string id, why;
    {
        account_store s;
        REQUIRE(s.open(dir, why));
        REQUIRE(s.create({{"username", "erin"}, {"some.future-field", "kept"}}, id, why));
        for (int i = 0; i < 20; ++i)
            REQUIRE(s.update(id, {{"counter", std::to_string(i)}}, why));
        CHECK(s.journal_records() == 21);
        REQUIRE(s.compact(why));
        CHECK(s.journal_records() == 0);
        REQUIRE(s.update(id, {{"after", "1"}}, why));
    }
    account_store s;
    REQUIRE(s.open(dir, why));
    const account* a = s.by_name("erin");
    REQUIRE(a);
    CHECK(a->field("some.future-field") == "kept");
    CHECK(a->field("counter") == "19");
    CHECK(a->field("after") == "1");
    std::filesystem::remove_all(dir);
}

TEST_CASE("a snapshot of a newer format is refused, not read in part and written back")
{
    const std::string dir = fresh_dir();
    std::filesystem::create_directories(dir);
    {
        std::ofstream f(dir + "/accounts.snapshot");
        f << "{\"format\":\"socketley-idp-accounts\",\"version\":99}\n";
    }
    account_store s;
    std::string why;
    CHECK_FALSE(s.open(dir, why));
    CHECK(why.find("newer") != std::string::npos);
    std::filesystem::remove_all(dir);
}

TEST_CASE("a journal cut short by a crash keeps every whole record before the cut")
{
    const std::string dir = fresh_dir();
    std::string id, why;
    {
        account_store s;
        REQUIRE(s.open(dir, why));
        REQUIRE(s.create({{"username", "frank"}}, id, why));
        REQUIRE(s.update(id, {{"a", "1"}}, why));
        REQUIRE(s.update(id, {{"b", "2"}}, why));
    }
    const std::string j = dir + "/accounts.journal";
    std::filesystem::resize_file(j, std::filesystem::file_size(j) - 3);
    account_store s;
    REQUIRE(s.open(dir, why));
    const account* a = s.by_name("frank");
    REQUIRE(a);
    CHECK(a->field("a") == "1");
    CHECK(a->field("b").empty());
    // And the next change lands after the cut, read back whole.
    REQUIRE(s.update(id, {{"c", "3"}}, why));
    s.close();
    account_store t;
    REQUIRE(t.open(dir, why));
    CHECK(t.by_name("frank")->field("c") == "3");
    std::filesystem::remove_all(dir);
}

TEST_CASE("groups are a comma list, read one by one")
{
    account a;
    a.fields["groups"] = "beta, admins,team";
    CHECK(a.in_group("admins"));
    CHECK(a.in_group("beta"));
    CHECK_FALSE(a.in_group("admin"));
}

#include "runtime/idp/idp_shard.h"

TEST_CASE("a shard that reads the accounts takes each change in, and a new journal behind a snapshot whole")
{
    const std::string dir = fresh_dir();
    std::string a, b, why;
    account_store w;
    REQUIRE(w.open(dir, why));
    REQUIRE(w.create({{"username", "frank"}}, a, why));
    account_store r;
    REQUIRE(r.follow_open(dir, why));
    REQUIRE(r.by_name("frank"));
    CHECK_FALSE(r.update(a, {{"name", "F"}}, why));
    CHECK(why == "the accounts are written by shard 0");

    REQUIRE(w.update(a, {{"name", "Frank F"}}, why));
    REQUIRE(w.create({{"username", "gina"}}, b, why));
    // Nothing past the length shard 0 said, though the file holds more.
    CHECK(r.follow(w.journal_id(), 0));
    CHECK(r.by_name("frank")->field("name").empty());
    CHECK(r.follow(w.journal_id(), w.journal_end()));
    CHECK(r.by_name("frank")->field("name") == "Frank F");
    REQUIRE(r.by_name("gina"));

    const uint64_t before = w.journal_id();
    REQUIRE(w.compact(why));
    CHECK(w.journal_id() != before);
    REQUIRE(w.remove(b, why));
    // The journal it holds open is one the writer has left, so it reads the new one whole.
    CHECK_FALSE(r.follow(w.journal_id(), w.journal_end()));
    REQUIRE(r.follow_open(dir, why));
    CHECK(r.follow(w.journal_id(), w.journal_end()));
    CHECK_FALSE(r.by_name("gina"));
    REQUIRE(r.by_name("frank"));
    CHECK(r.by_name("frank")->field("name") == "Frank F");
    CHECK(r.size() == 1);
    std::filesystem::remove_all(dir);
}

namespace
{

struct ring : io_handler
{
    event_loop loop{256};
    std::unique_ptr<socketley::file_io> io;

    ring()
    {
        REQUIRE(loop.init());
        io = std::make_unique<socketley::file_io>(loop, this);
    }

    void on_cqe(struct io_uring_cqe* cqe) override
    {
        auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
        if (req && socketley::file_io::owns_type(req->type))
            io->on_cqe(cqe);
    }
};

}   // namespace

TEST_CASE("a compaction through the ring writes every account once while accounts are made, changed and removed")
{
    const std::string dir = fresh_dir();
    std::string why;
    ring e;
    std::map<std::string, std::string> want;   // username to the name it ends with
    {
        account_store w;
        REQUIRE(w.open(dir, why));
        w.set_io(e.io.get(), &e.loop);
        // Past the records a compaction waits for, and many 64 KiB pieces of snapshot.
        std::vector<field_list> batch;
        for (int i = 0; i < 3000; ++i)
            batch.push_back({{"username", "u" + std::to_string(i)}, {"email", "u" + std::to_string(i) + "@x.test"},
                             {"name", std::string(80, 'n')}});
        REQUIRE(w.create_many(batch, why) == 3000);
        bool durable = false;
        w.when_durable([&](bool ok) { durable = ok; });
        for (int i = 0; i < 10000 && !w.compacting(); ++i)
            e.loop.poll_completions(1);
        REQUIRE(durable);
        REQUIRE(w.compacting());
        for (int i = 0; i < 3000; ++i)
            want["u" + std::to_string(i)] = std::string(80, 'n');
        // Between its pieces: new accounts, at once enough to grow the table past its buckets, changes and removals.
        int round = 0;
        uint64_t records = 0;
        for (int spins = 0; spins < 100000 && w.compacting(); ++spins)
        {
            e.loop.poll_completions(1);
            if (round >= 40)
                continue;
            std::vector<field_list> more;
            for (int i = 0; i < (round == 2 ? 8000 : 50); ++i)
            {
                const std::string u = "r" + std::to_string(round) + "-" + std::to_string(i);
                more.push_back({{"username", u}, {"email", u + "@x.test"}});
                want[u] = "";
            }
            REQUIRE(w.create_many(more, why) == more.size());
            const std::string changed = "u" + std::to_string(round * 7);
            REQUIRE(w.update(w.by_name(changed)->id, {{"name", "N" + std::to_string(round)}}, why));
            want[changed] = "N" + std::to_string(round);
            const std::string gone = "u" + std::to_string(2999 - round * 3);
            REQUIRE(w.remove(w.by_name(gone)->id, why));
            want.erase(gone);
            records += more.size() + 2;
            ++round;
        }
        REQUIRE_FALSE(w.compacting());
        CHECK(round > 2);
        // Folded into the snapshot rather than given up, which leaves the whole journal behind it.
        CHECK(w.journal_records() == records);
        durable = false;
        w.when_durable([&](bool ok) { durable = ok; });
        for (int i = 0; i < 10000 && !durable; ++i)
            e.loop.poll_completions(1);
        REQUIRE(durable);
        CHECK(w.size() == want.size());
    }
    std::set<std::string> ids;
    size_t lines = 0;
    {
        std::ifstream f(dir + "/accounts.snapshot");
        std::string line;
        std::getline(f, line);
        while (std::getline(f, line))
        {
            ++lines;
            ids.insert(line.substr(0, line.find(',')));
        }
    }
    CHECK(lines >= 3000);
    CHECK(ids.size() == lines);
    account_store r;
    REQUIRE(r.open(dir, why));
    CHECK(r.size() == want.size());
    size_t right = 0;
    for (const auto& [u, name] : want)
        if (const account* a = r.by_name(u); a && a->field("name") == name)
            ++right;
    CHECK(right == want.size());
    // An address once each, as a snapshot holding an account twice would index it twice.
    CHECK(r.by_email("u5@x.test").size() == 1);
    std::filesystem::remove_all(dir);
}

TEST_CASE("a reader's store read whole elsewhere is taken in place of the one it held, and goes on following")
{
    const std::string dir = fresh_dir();
    std::string a, b, why;
    account_store w;
    REQUIRE(w.open(dir, why));
    REQUIRE(w.create({{"username", "ivy"}}, a, why));
    account_store r;
    REQUIRE(r.follow_open(dir, why));
    const uint64_t standing = r.standing_changes();
    REQUIRE(w.compact(why));
    REQUIRE(w.create({{"username", "jo"}}, b, why));
    CHECK_FALSE(r.follow(w.journal_id(), w.journal_end()));
    account_store fresh;
    REQUIRE(fresh.follow_open(dir, why));
    // The record written after the read is the tail the store taken in follows on to.
    REQUIRE(w.update(a, {{"name", "Ivy I"}}, why));
    r.take_followed(fresh);
    CHECK(r.standing_changes() > standing);
    CHECK(r.follow(w.journal_id(), w.journal_end()));
    REQUIRE(r.by_name("jo"));
    REQUIRE(r.by_name("ivy"));
    CHECK(r.by_name("ivy")->field("name") == "Ivy I");
    CHECK(r.size() == 2);
    CHECK_FALSE(r.update(a, {{"name", "X"}}, why));
    // The one handed back holds what was taken out, the account made before the snapshot alone.
    CHECK(fresh.size() == 1);
    CHECK_FALSE(fresh.by_name("jo"));
    fresh.close();
    CHECK(r.by_name("jo"));
    std::filesystem::remove_all(dir);
}

TEST_CASE("a shard that reads accounts nobody has written yet starts empty and reads them once there are some")
{
    const std::string dir = fresh_dir();
    std::string a, why;
    account_store r;
    REQUIRE(r.follow_open(dir, why));
    CHECK(r.size() == 0);
    CHECK(r.follow(0, 0));
    account_store w;
    REQUIRE(w.open(dir, why));
    REQUIRE(w.create({{"username", "hal"}}, a, why));
    CHECK_FALSE(r.follow(w.journal_id(), w.journal_end()));
    REQUIRE(r.follow_open(dir, why));
    CHECK(r.by_name("hal"));
    std::filesystem::remove_all(dir);
}

TEST_CASE("a shard that reads a journal the writer has made but not yet begun starts as if there were none")
{
    const std::string dir = fresh_dir();
    std::string a, why;
    std::filesystem::create_directories(dir);
    std::ofstream(dir + "/accounts.journal").close();
    account_store r;
    REQUIRE(r.follow_open(dir, why));
    CHECK(r.size() == 0);
    account_store w;
    REQUIRE(w.open(dir, why));
    REQUIRE(w.create({{"username", "ida"}}, a, why));
    CHECK_FALSE(r.follow(w.journal_id(), w.journal_end()));
    REQUIRE(r.follow_open(dir, why));
    CHECK(r.follow(w.journal_id(), w.journal_end()));
    CHECK(r.by_name("ida"));
    std::filesystem::remove_all(dir);
}

TEST_CASE("the shards' questions and answers come back as they were sent")
{
    shard_call c{shard_call::update, "acct-id", {{"name", "N"}, {"email", ""}}, 1234};
    shard_call d;
    REQUIRE(decode_call(encode_call(c), d));
    CHECK(d.op == shard_call::update);
    CHECK(d.key == "acct-id");
    CHECK(d.at == 1234);
    REQUIRE(d.fields.size() == 2);
    CHECK(d.fields[1].first == "email");
    CHECK(d.fields[1].second.empty());
    CHECK_FALSE(decode_call("not a call", d));
    CHECK_FALSE(decode_call(encode_call(c).substr(0, cross_marker.size() + 3), d));

    code_entry e{"wiki", "http://x/cb", "sub", "n", "openid", "chal", 10, 10500, 20, "https://mcp.example.com/mcp", {}, false, false};
    e.grant = "00112233445566ff";
    code_use use = code_use::none;
    code_entry f;
    REQUIRE(decode_code(encode_code(code_use::again_revoke, &e), use, f));
    CHECK(use == code_use::again_revoke);
    CHECK(f.grant == "00112233445566ff");
    CHECK(f.redirect == "http://x/cb");
    CHECK(f.challenge == "chal");
    CHECK(f.issued_ms == 10500);
    CHECK(f.expires == 20);
    CHECK(f.resource == "https://mcp.example.com/mcp");

    device_entry de;
    de.sub = "sub";
    de.auth_time = 7;
    de.issued_ms = 7250;
    device_entry df;
    device_poll what = device_poll::gone;
    REQUIRE(decode_device(encode_device(device_poll::approved, &de), what, df));
    CHECK(what == device_poll::approved);
    CHECK(df.auth_time == 7);
    CHECK(df.issued_ms == 7250);
    REQUIRE(decode_code(encode_code(code_use::first, nullptr), use, f));
    CHECK(use == code_use::none);
    CHECK_FALSE(decode_code(std::string(1, '\x04'), use, f));

    bool ok = true;
    std::string why;
    REQUIRE(decode_result(encode_result(false, "no such account"), ok, why));
    CHECK_FALSE(ok);
    CHECK(why == "no such account");

    uint32_t shard = 99;
    CHECK(code_shard("3.abcdef", 4, shard));
    CHECK(shard == 3);
    CHECK_FALSE(code_shard("4.abcdef", 4, shard));
    CHECK_FALSE(code_shard("abcdef", 4, shard));
    CHECK_FALSE(code_shard("1.abcdef", 1, shard));
    CHECK_FALSE(code_shard("x.abcdef", 4, shard));
}

TEST_CASE("an account's standing is read back as it was written, and a file cut short is not read at all")
{
    std::string doc(standing_format);
    append_standing(doc, "id-a", standing{0, true, false, false, {}, {}, {}});
    append_standing(doc, "id-b", standing{1700000000123, false, true, true, {}, {}, {}});
    append_standing(doc, "id-c", standing{});
    append_standing(doc, "id-d", standing{7, false, false, false, {"0a1b", "ffee"}, {}, {}});
    standing_table t;
    REQUIRE(parse_standing(doc, t));
    REQUIRE(t.size() == 4);
    CHECK(t.at("id-d").revoked_before == 7);
    CHECK(t.at("id-d").ended_session("0a1b"));
    CHECK(t.at("id-d").ended_session("ffee"));
    CHECK_FALSE(t.at("id-d").ended_session("0a1c"));
    CHECK_FALSE(t.at("id-d").ended_session(""));
    CHECK_FALSE(t.at("id-a").ended_session("0a1b"));
    CHECK(t.at("id-a").admin);
    CHECK(t.at("id-a").admits(1));
    CHECK(t.at("id-b").revoked_before == 1700000000123);
    CHECK(t.at("id-b").disabled);
    CHECK(t.at("id-b").reset);
    CHECK_FALSE(t.at("id-b").admits(1800000000000));
    CHECK_FALSE(t.at("id-c").admin);

    standing_table kept{{"old", standing{}}};
    CHECK_FALSE(parse_standing(doc.substr(0, doc.size() - 1), kept));
    CHECK_FALSE(parse_standing("not the format\n", kept));
    CHECK_FALSE(parse_standing(std::string(standing_format) + "id 12x -\n", kept));
    CHECK_FALSE(parse_standing(std::string(standing_format) + "id 12 q\n", kept));
    CHECK_FALSE(parse_standing(std::string(standing_format) + "id 12 a  ab\n", kept));
    CHECK_FALSE(parse_standing(std::string(standing_format) + "id 12 a ab \n", kept));
    CHECK(kept.size() == 1);
    REQUIRE(parse_standing(standing_format, kept));
    CHECK(kept.empty());

    standing s;
    s.revoked_before = 5000;
    CHECK_FALSE(s.admits(4999));
    CHECK(s.admits(5000));
    CHECK(issued_ms(claims{{"iat", "4"}, {"iat_ms", "4999"}}) == 4999);
    CHECK(issued_ms(claims{{"iat", "4"}}) == 4000);
}

TEST_CASE("signing with one key, then another, then the first, signs each with its own")
{
    EVP_PKEY* a = fresh_key();
    EVP_PKEY* b = fresh_key();
    REQUIRE(a);
    REQUIRE(b);
    for (int round = 0; round < 2; ++round)
    {
        const std::string sa = socketley::jws::es256(a, "input");
        const std::string sb = socketley::jws::es256(b, "input");
        REQUIRE(sa.size() == 64);
        REQUIRE(sb.size() == 64);
        CHECK(socketley::jws::es256_verify(a, "input", sa));
        CHECK(socketley::jws::es256_verify(b, "input", sb));
        CHECK_FALSE(socketley::jws::es256_verify(b, "input", sa));
        CHECK_FALSE(socketley::jws::es256_verify(a, "input", sb));
        CHECK_FALSE(socketley::jws::es256_verify(a, "other", sa));
    }
    // A signature whose r or s is short, which DER writes without its leading zeros, is padded on the left.
    int short_ones = 0;
    // About one signature in 128 has one, so 600 missed both one run in a hundred; 4000 misses one in 10^13.
    for (int i = 0; i < 4000 && short_ones < 2; ++i)
    {
        const std::string in = "n" + std::to_string(i);
        const std::string s = socketley::jws::es256(a, in);
        REQUIRE(socketley::jws::es256_verify(a, in, s));
        if (s[0] == '\0' || s[32] == '\0')
            ++short_ones;
    }
    CHECK(short_ones > 0);
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
}

TEST_CASE("a token signed under one secret, then another, verifies under its own alone")
{
    claims c;
    std::string why;
    const std::string body = "\"iss\":\"https://id.example\",\"sub\":\"a\",\"exp\":2000";
    for (int round = 0; round < 2; ++round)
    {
        const std::string t1 = sign_secret_token("secret-one", "refresh+jwt", body);
        const std::string t2 = sign_secret_token("secret-two", "refresh+jwt", body);
        CHECK(t1 != t2);
        CHECK(verify_secret_token("secret-one", "refresh+jwt", "https://id.example", t1, 1000, c, why));
        CHECK(verify_secret_token("secret-two", "refresh+jwt", "https://id.example", t2, 1000, c, why));
        CHECK_FALSE(verify_secret_token("secret-two", "refresh+jwt", "https://id.example", t1, 1000, c, why));
        CHECK_FALSE(verify_secret_token("secret-one", "refresh+jwt", "https://id.example", t2, 1000, c, why));
    }
}

TEST_CASE("a JSON string escapes quotes, backslashes and control characters, and keeps the rest as it is")
{
    CHECK(socketley::json::quote("") == "\"\"");
    CHECK(socketley::json::quote("plain") == "\"plain\"");
    CHECK(socketley::json::quote("a\"b\\c") == "\"a\\\"b\\\\c\"");
    CHECK(socketley::json::quote(std::string_view("x\ny\x01", 4)) == "\"x\\ny\\u0001\"");
    CHECK(socketley::json::quote("\"") == "\"\\\"\"");
    CHECK(socketley::json::quote("ünï") == "\"ünï\"");
    CHECK(socketley::base64url::encode("") == "");
    CHECK(socketley::base64url::encode("f") == "Zg");
    CHECK(socketley::base64url::encode("fo") == "Zm8");
    CHECK(socketley::base64url::encode("foo") == "Zm9v");
    CHECK(socketley::base64url::encode("foob") == "Zm9vYg");
    CHECK(socketley::base64url::encode("\xfb\xff") == "-_8");
}

TEST_CASE("random tokens have the length asked for, in their alphabet, and do not repeat")
{
    const std::string a = socketley::random_b64url(32), b = socketley::random_b64url(32);
    CHECK(a.size() == 43);
    CHECK(a != b);
    std::string raw;
    CHECK(socketley::base64url::decode(a, raw));
    CHECK(raw.size() == 32);
    const std::string h = socketley::random_hex(16), u = socketley::random_hex(8, true);
    CHECK(h.size() == 32);
    CHECK(h.find_first_not_of("0123456789abcdef") == std::string::npos);
    CHECK(u.size() == 16);
    CHECK(u.find_first_not_of("0123456789ABCDEF") == std::string::npos);
    // A request larger than one getrandom call answers whole, which the loop over short reads is for.
    std::string big(1 << 20, '\0');
    CHECK(socketley::random_bytes(big.data(), big.size()));
    CHECK(big.find(std::string(64, '\0')) == std::string::npos);
}

TEST_CASE("an IPv6 address counts under its /64, an IPv4 one written as IPv6 under itself")
{
    CHECK(address_key("203.0.113.9") == "203.0.113.9");
    CHECK(address_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd") == "2001:db8:1:2::/64");
    CHECK(address_key("2001:db8:1:2::1") == address_key("2001:db8:1:2:ffff::9"));
    CHECK(address_key("2001:db8:1:3::1") != address_key("2001:db8:1:2::1"));
    CHECK(address_key("::ffff:198.51.100.7") == "198.51.100.7");
    CHECK(address_key("not an address") == "not an address");
}

TEST_CASE("an IPv6 address is of a /48 as well, which every /64 of one site shares, and an IPv4 one of none")
{
    CHECK(network_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd") == "2001:db8:1::/48");
    CHECK(network_key("2001:db8:1:2::1") == network_key("2001:db8:1:ffff::9"));
    CHECK(network_key("2001:db8:2::1") != network_key("2001:db8:1::1"));
    CHECK(network_key("203.0.113.9").empty());
    CHECK(network_key("::ffff:198.51.100.7").empty());
    CHECK(network_key("not an address").empty());
}

TEST_CASE("attempts in flight count against the bar, and an account waits longer with each failure past its free ones")
{
    attempt_limits l;
    const int64_t t = 1'000'000;
    for (int i = 0; i < 4; ++i)
        l.begin("a");
    CHECK_FALSE(l.barred("a", t, 5));
    l.begin("a");
    CHECK(l.barred("a", t, 5));
    for (int i = 0; i < 5; ++i)
        l.end("a");
    CHECK_FALSE(l.barred("a", t, 5));
    for (int i = 0; i < 5; ++i)
        l.failed("a", t);
    CHECK(l.barred("a", t, 5));
    CHECK_FALSE(l.barred("a", t + attempt_limits::window_s + 1, 5));

    // Attempts another shard is checking count as this shard's own do, and are forgotten once they end or are old.
    for (int i = 0; i < 4; ++i)
        l.begun_elsewhere("e", t);
    l.begin("e");
    CHECK(l.barred("e", t, 5));
    l.ended_elsewhere("e");
    CHECK_FALSE(l.barred("e", t, 5));
    l.begun_elsewhere("e", t);
    CHECK(l.barred("e", t, 5));
    CHECK_FALSE(l.barred("e", t + 61, 5));
    l.end("e");

    // Only this shard's own attempts in flight holding a key up can be waited out here, failures and other shards not.
    for (int i = 0; i < 10; ++i)
        l.begin("h");
    CHECK(l.wait("h", t, 10) > 0);
    CHECK(l.held_here("h", t, 10));
    l.end("h");
    for (int i = 0; i < 6; ++i)
        l.failed("h", t);
    CHECK(l.held_here("h", t, 10));
    l.begun_elsewhere("h", t);
    for (int i = 0; i < 3; ++i)
        l.failed("h", t);
    CHECK_FALSE(l.held_here("h", t, 10));
    CHECK_FALSE(l.held_here("none", t, 10));
    for (int i = 0; i < 9; ++i)
        l.end("h");
    l.ended_elsewhere("h");

    for (int i = 0; i < 9; ++i)
        l.failed("u", t);
    CHECK(l.wait("u", t, 10) == 0);
    l.begin("u");
    CHECK(l.wait("u", t, 10) == 30);
    l.end("u");
    l.failed("u", t);
    CHECK(l.wait("u", t + 10, 10) == 20);
    CHECK(l.wait("u", t + 30, 10) == 0);
    l.failed("u", t + 30);
    CHECK(l.wait("u", t + 30, 10) == 60);
    for (int i = 0; i < 10; ++i)
        l.failed("u", t + 40);
    CHECK(l.wait("u", t + 40, 10) == 300);
    CHECK(l.wait("u", t + 40 + attempt_limits::window_s + 1, 10) == 0);

    l.age(t + 40 + attempt_limits::window_s + 1);
    CHECK(l.empty());
    l.begin("x");
    l.age(t + 10 * attempt_limits::window_s);
    CHECK_FALSE(l.empty());
}

TEST_CASE("attempts in flight at the other shards are read in the region the shards share, no word sent")
{
    auto r = std::make_unique<shard_tally::region>();
    attempt_limits a, b, c;
    a.share(r.get(), 0, 3);
    b.share(r.get(), 1, 3);
    c.share(r.get(), 2, 3);
    const int64_t t = 1'000'000;
    for (int i = 0; i < 3; ++i)
        a.begin("acct");
    c.begin("acct");
    // Four checked at two other shards: one more anywhere reaches five.
    CHECK_FALSE(b.barred("acct", t, 5));
    CHECK(b.barred("acct", t, 4));
    b.begin("acct");
    CHECK(b.barred("acct", t, 5));
    CHECK(a.barred("acct", t, 5));
    // Waited for as failures are; held up by this shard's own only while the others' alone stay below the free ones.
    CHECK(b.wait("acct", t, 5) == 30);
    CHECK(b.held_here("acct", t, 5));
    CHECK_FALSE(b.held_here("acct", t, 4));
    b.end("acct");
    CHECK(b.wait("acct", t, 5) == 0);
    // Ended ones count no more, and ending more than began takes nothing from another key or shard.
    for (int i = 0; i < 5; ++i)
        a.end("acct");
    CHECK(b.barred("acct", t, 1));
    CHECK_FALSE(b.barred("acct", t, 2));
    CHECK(a.barred("acct", t, 1));
    CHECK_FALSE(a.barred("other", t, 1));
    // A shard whose process died counts nothing once it starts again, and its old end takes nothing then.
    shard_tally::reclaim(*r, 2);
    CHECK_FALSE(a.barred("acct", t, 1));
    CHECK_FALSE(b.barred("acct", t, 1));
    c.end("acct");
    b.begin("acct");
    CHECK(a.barred("acct", t, 1));
    b.end("acct");
    CHECK_FALSE(a.barred("acct", t, 1));
}

TEST_CASE("an idp's SSH certificates are read back as written, and a line that is none refuses the whole file")
{
    using socketley::idp::issued_cert;
    const std::vector<issued_cert> certs{{1000, "kx_n_ZmMreivWHwzMM7D3g", 1790028800, false}, {2000, "abc", 1790030000, true}};
    std::vector<issued_cert> back;
    REQUIRE(socketley::idp::parse_ssh_certs(socketley::idp::render_ssh_certs(certs), back));
    REQUIRE(back.size() == 2);
    CHECK(back[0].serial == 1000);
    CHECK(back[0].sub == "kx_n_ZmMreivWHwzMM7D3g");
    CHECK_FALSE(back[0].revoked);
    CHECK(back[1].revoked);
    CHECK(back[1].valid_before == 1790030000);
    std::vector<issued_cert> none;
    CHECK_FALSE(socketley::idp::parse_ssh_certs("1000 abc 1790028800 maybe\n", none));
    CHECK_FALSE(socketley::idp::parse_ssh_certs("x abc 1 issued\n", none));
    CHECK(socketley::idp::parse_ssh_certs("\n\n", none));
    CHECK(none.empty());
}

TEST_CASE("a shard's call is taken from this provider's shards alone, and of another runtime only what it asks for its users")
{
    using socketley::idp::channel_request_allowed;
    const std::string cross = std::string(socketley::idp::cross_marker) + "update";
    const auto command = [](std::string_view action) { return std::string(socketley::idp::command_marker) + std::string(action) + "\nalice"; };
    // A worker of another runtime that names an account's groups is not this provider's shard.
    CHECK(channel_request_allowed("auth", "auth", cross));
    CHECK_FALSE(channel_request_allowed("auth", "files", cross));
    CHECK_FALSE(channel_request_allowed("auth", "", cross));
    // `socketley idp-user` comes from the daemon, and a shard passes it on under this provider's name.
    for (const char* action : {"add", "passwd", "set", "disable", "remove", "list", "show", "app-password"})
    {
        CHECK(channel_request_allowed("auth", "", command(action)));
        CHECK(channel_request_allowed("auth", "auth", command(action)));
        CHECK_FALSE(channel_request_allowed("auth", "files", command(action)));
    }
    // ssh-host too, which the provider then holds to the runtime's own names (foreign_host_refusal, below).
    for (const char* action : {"lookup", "verify", "ntlm", "find-users", "find-groups", "ssh", "kerberos", "krb", "ssh-host"})
        CHECK(channel_request_allowed("auth", "files", command(action)));
    // A name that only begins as one of a storage's questions is not it.
    CHECK_FALSE(channel_request_allowed("auth", "files", command("krbtgt")));
    CHECK_FALSE(channel_request_allowed("auth", "files", command("ssh-hosts")));
    // An action that only begins as one a runtime may ask is not that one.
    CHECK_FALSE(channel_request_allowed("auth", "files", command("lookup-and-set")));
    CHECK_FALSE(channel_request_allowed("auth", "files", std::string(socketley::idp::command_marker)));
    // What is neither is the instance's to turn away, as it did.
    CHECK(channel_request_allowed("auth", "files", "anything else"));
}

TEST_CASE("an account's standing carries its username beside its groups, and a file without one still reads")
{
    std::string doc(standing_format);
    standing s;
    s.groups = {"family", "ops"};
    s.username = "alice";
    s.ended = {"0a1b"};
    append_standing(doc, "id-a", s);
    append_standing(doc, "id-b", standing{});
    standing_table t;
    REQUIRE(parse_standing(doc, t));
    CHECK(t["id-a"].username == "alice");
    CHECK(t["id-a"].groups == std::vector<std::string>{"family", "ops"});
    CHECK(t["id-a"].ended == std::vector<std::string>{"0a1b"});
    CHECK(t["id-b"].username.empty());
    CHECK(shapes_standing("username"));
}

TEST_CASE("a host certificate another runtime asks for names only its own --domain, under the provider's domain or its cookie's")
{
    using socketley::idp::foreign_host_refusal;
    // The provider at auth.example.com, its sign-in shared under example.com; the storage asking is files.example.com.
    const std::string_view idp = "auth.example.com", cookie = "example.com", files = "files.example.com";
    // Its own name, below the parent the sign-in is shared under: signed.
    CHECK(foreign_host_refusal("files.example.com", files, idp, cookie).empty());
    CHECK(foreign_host_refusal("FILES.example.com", files, idp, cookie).empty());
    // Another runtime's host, or the provider's own, is not its to have: refused, whatever domain holds it.
    CHECK(foreign_host_refusal("mail.example.com", files, idp, cookie).starts_with("error: "));
    CHECK(foreign_host_refusal("auth.example.com", files, idp, cookie).starts_with("error: "));
    CHECK(foreign_host_refusal("files.example.com,mail.example.com", files, idp, cookie).starts_with("error: "));
    // Its own name outside the provider's domain and cookie domain: refused.
    CHECK(foreign_host_refusal("files.example.org", "files.example.com,files.example.org", idp, cookie)
              .starts_with("error: "));
    // Without a --cookie-domain only the provider's --domain bounds it, and the refusal says what would open it.
    const std::string no_cookie = foreign_host_refusal("files.example.com", files, idp, "");
    CHECK(no_cookie.starts_with("error: "));
    CHECK(no_cookie.find("--cookie-domain") != std::string::npos);
    CHECK(foreign_host_refusal("files.auth.example.com", "files.auth.example.com", idp, "").empty());
    // A runtime with no --domain is given nothing, nor is a request naming no host.
    CHECK(foreign_host_refusal("files.example.com", "", idp, cookie).starts_with("error: "));
    CHECK(foreign_host_refusal(" , ", files, idp, cookie).starts_with("error: "));
    // A name that only ends as the domain does is not below it.
    CHECK(foreign_host_refusal("badexample.com", "badexample.com", idp, cookie).starts_with("error: "));
}
