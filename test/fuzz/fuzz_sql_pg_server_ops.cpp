// Fuzz target: Postgres' server side (socketley/shared/sql/pg_server.h) and its binary formats (pg_format.h).
//
// The first byte picks the mode (low two bits); the second the size of the pieces the input is fed in (1 to 64):
//   * 0, before sign-in: the rest as a connection's first bytes, against an account whose password is "app-pw" and
//     one ("tok") with no password here, signed in by OAUTHBEARER and the token "good-token";
//   * 1, signed in: a valid startup and password first, then the rest as the client's messages, against the test
//     engine (statements, prepared ones, portals, COPY, a statement that parks and is finished between pieces);
//   * 2, formats: byte 2 picks a type, the rest is a binary value read as that type;
//   * 3, formats the other way: byte 2 picks a type, the rest is a text value written in binary.
//
// Properties checked, beyond "did it crash":
//   * feed() never says it consumed more than it was given, and what it leaves is fed again with what comes next;
//   * a session signs in only after the account's own password, or its bearer token, was checked and found right;
//   * everything the session sends is whole messages (after the one-byte answers of the startup phase), and every
//     ErrorResponse carries a five-character SQLSTATE;
//   * a binary value read as text is a text that type's writer takes again; a text written in binary is read back.
//
// WHAT THIS TARGET DOES NOT COVER: SCRAM's exchange itself (fuzz_sql_pg_auth_ops), the framing readers alone
// (fuzz_sql_pg_wire_ops), TLS (the start is recorded, never done).

#include "fuzz_common.h"
#include "../unit/pg_test_engine.h"
#include "shared/sql/pg_format.h"
#include "shared/sql/pg_server.h"
#include "shared/sql/pg_wire.h"
#include "shared/util/byte_codec.h"

#include <string>
#include <string_view>
#include <vector>

namespace pg = socketley::sql::pg;
using namespace std::literals;

namespace
{

constexpr uint32_t types[] = {16, 17, 20, 21, 23, 25, 26, 114, 700, 701, 1007, 1009, 1043, 1082, 1083, 1114, 1184,
                              1186, 1266, 1700, 2950, 3802};

struct io final : pg::server_io
{
    std::vector<std::string> sends;   // each send() whole, as the connection would get it
    bool right_password_seen{false};
    pg_test::engine* eng{nullptr};
    void send(std::string_view b) override { sends.emplace_back(b); }
    bool start_tls(std::string_view) override { return false; }
    bool tls_available() const override { return false; }
    bool is_tls() const override { return false; }
    bool is_local() const override { return true; }
    std::string_view alpn() const override { return {}; }
    std::string certificate_user() const override { return {}; }
    std::string_view channel_binding() const override { return {}; }
    pg::account account_of(std::string_view u) override
    {
        if (u == "tok")
            return pg::account{false, {}, false, false, true};
        return u == "app" ? pg::account{true, {}, true} : pg::account{};
    }
    void check_token(std::string_view u, std::string_view token, std::function<void(bool)> done) override
    {
        const bool ok = u == "tok" && token == "good-token";
        right_password_seen |= ok;
        done(ok);
    }
    std::string oauth_error() override
    {
        return R"({ "status": "invalid_token", "openid-configuration": "https://i/.well-known/openid-configuration", "scope": "openid" })";
    }
    void check_password(std::string_view u, std::string_view pw, std::function<void(bool)> done) override
    {
        const bool ok = u == "app" && pw == "app-pw";
        right_password_seen |= ok;
        done(ok);
    }
    bool may_sign_in() override { return true; }
    void sign_in_failed(std::string_view, std::string_view) override {}
    void open(std::string_view, std::string_view, std::string_view,
              std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done) override
    {
        auto e = std::make_unique<pg_test::engine>();
        eng = e.get();
        done(std::move(e), {});
    }
    uint32_t process_id() const override { return 1; }
    std::string_view secret() const override { return "0123456789abcdef0123456789abcdef"; }
    void cancel(uint32_t, std::string_view) override {}
    void wake() override {}
    void close() override {}
};

// Every send is whole messages, or one of the startup's one-byte answers ('S', 'N').
void check_output(const std::string& out)
{
    if (out == "N" || out == "S")
        return;
    size_t at = 0;
    while (at < out.size())
    {
        FUZZ_CHECK(out.size() - at >= 5, "a send ends inside a message head");
        const uint32_t len = socketley::bytes::load_be32(out.data() + at + 1);
        FUZZ_CHECK(len >= 4 && len - 4 <= out.size() - at - 5, "a message longer than its send");
        if (out[at] == 'E')
        {
            const std::string_view body(out.data() + at + 5, len - 4);
            const size_t c = body.find("\0C"sv);
            FUZZ_CHECK(c != std::string_view::npos || body.starts_with("C"), "an ErrorResponse without a SQLSTATE");
            const size_t from = body.starts_with("C") ? 1 : c + 2;
            FUZZ_CHECK(body.find('\0', from) == from + 5, "a SQLSTATE that is not five characters");
        }
        at += 1 + len;
    }
}

void feed_all(pg::server_session& s, io& x, std::string_view rest, size_t piece)
{
    std::string held;
    for (size_t at = 0; at < rest.size(); at += piece)
    {
        held.append(rest.substr(at, piece));
        const size_t used = s.feed(held);
        FUZZ_CHECK(used <= held.size(), "feed() consumed more than it was given");
        held.erase(0, used);
        // A parked statement finishes between two pieces, as the loop would finish it.
        if (x.eng && x.eng->held)
            x.eng->finish_held();
        if (s.closed())
            return;
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 3)
        return 0;
    fuzz::set_current(data, size);
    const int mode = data[0] & 3;
    const size_t piece = 1 + (data[1] & 63);
    if (mode == 2 || mode == 3)
    {
        const uint32_t oid = types[data[2] % (sizeof types / sizeof types[0])];
        const std::string_view rest(reinterpret_cast<const char*>(data + 3), size - 3);
        std::string a, b;
        if (mode == 2)
        {
            // An interval's time of INT64_MIN has hours no positive int64 holds: Postgres writes it and refuses it too.
            const bool unreadable = oid == 1186 && rest.substr(0, 8) == std::string_view("\x80\0\0\0\0\0\0\0", 8);
            if (pg::binary_to_text(oid, rest, a) && !unreadable)
                FUZZ_CHECK(pg::text_to_binary(oid, a, b), "a text written from binary is not read back");
        }
        else if (pg::text_to_binary(oid, rest, a))
            FUZZ_CHECK(pg::binary_to_text(oid, a, b), "a binary written from text is not read back");
        return 0;
    }
    io x;
    pg::server_session s(x);
    std::string input;
    if (mode == 1)
    {
        const pg::kv kvs[] = {{"user", "app"}, {"database", "app"}};
        pg::build_startup(input, pg::version_3_0, kvs, 2);
        pg::build_password(input, "app-pw");
    }
    input.append(reinterpret_cast<const char*>(data + 2), size - 2);
    feed_all(s, x, input, piece);
    if (s.signed_in())
        FUZZ_CHECK(x.right_password_seen, "signed in without the right password");
    for (const std::string& one : x.sends)
        check_output(one);
    return 0;
}
