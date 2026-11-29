// Fuzz target: Postgres' sign-in as the sql pooler holds it (socketley/shared/sql/pg_auth.h) -- the messages an
// unauthenticated client sends before any account is known, and a server's answers to the pooler as its client.
//
// The first byte picks the mode (low two bits); the second is a parameter:
//   * 0, raw: the rest split at the first NUL into a SASLInitialResponse body and a SASLResponse body for a server
//     whose credential is a password no input can know;
//   * 1, mutated: a valid exchange of the pooler's own client and server, one byte of the client-final-message
//     changed (where: byte 2 and 3, how: the parameter);
//   * 2, the pooler as a client: the rest split at NULs into an AuthenticationSASL list, a server-first-message and a
//     server-final-message;
//   * 3, cleartext: the rest as a PasswordMessage body.
//
// Properties checked, beyond "did it crash":
//   * raw input never signs in (an authentication bypass if it did);
//   * a changed client-final-message never signs in, unless the change leaves its proof's bytes as they were;
//   * the valid exchange signs in, both ways, and binds the user the startup named;
//   * the client takes no count over 100,000 and accepts no server-final-message but "v=" with the signature;
//   * a cleartext password reaches the caller exactly as sent, and a refused one is wiped.
//
// WHAT THIS TARGET DOES NOT COVER: the framing of these messages (fuzz_sql_pg_wire_ops), the adapter's phases, TLS
// itself (the channel binding is a fixed string here).

#include "fuzz_common.h"
#include "shared/crypto/sasl.h"
#include "shared/sql/pg_auth.h"
#include "shared/sql/pg_wire.h"
#include "shared/util/base64.h"

#include <cstdlib>
#include <random>
#include <string>
#include <string_view>

namespace pg = socketley::sql::pg;
namespace sasl = socketley::sasl;

namespace
{

const sasl::scram_credential& secret_cred()
{
    // A password drawn once: nothing in an input can prove it.
    static const sasl::scram_credential c = [] {
        std::random_device rd;
        std::string pw(32, '\0');
        for (auto& ch : pw)
            ch = static_cast<char>(rd());
        return sasl::scram_make(sasl::scram_hash::sha256, pw + "fuzz", "fuzz-salt-0123456", 4096);
    }();
    return c;
}

const sasl::scram_credential& pencil()
{
    static const sasl::scram_credential c = sasl::scram_make(sasl::scram_hash::sha256, "pencil", "fixed-salt-123456", 4096);
    return c;
}

// The data of the Authentication message `out` holds.
std::string auth_data(const std::string& out, uint32_t& code)
{
    const auto h = pg::peek(out);
    FUZZ_CHECK(h && h->type == 'R' && h->total() == out.size(), "the server did not answer one Authentication message");
    std::string_view data;
    FUZZ_CHECK(pg::read_auth(std::string_view(out).substr(pg::head_size), code, data), "an unreadable Authentication message");
    return std::string(data);
}

std::string initial_body(std::string_view mech, std::string_view data)
{
    std::string m;
    pg::build_sasl_initial(m, mech, data);
    return m.substr(pg::head_size);
}

void raw(std::string_view rest)
{
    const size_t nul = rest.find('\0');
    const std::string_view first = rest.substr(0, nul);
    const std::string_view second = nul == std::string_view::npos ? std::string_view{} : rest.substr(nul + 1);
    pg::auth_server s;
    std::string out;
    s.start_scram("alice", secret_cred(), std::string(32, 'b'), out);
    out.clear();
    auto step = s.take(first, out);
    FUZZ_CHECK(step != pg::auth_server::step::ok && step != pg::auth_server::step::check, "raw bytes signed in at once");
    if (step != pg::auth_server::step::more)
        return;
    out.clear();
    step = s.take(second, out);
    FUZZ_CHECK(step != pg::auth_server::step::ok, "raw bytes proved a password no input knows");
    FUZZ_CHECK(s.user() == "alice", "the session's user is not the startup's");
}

void mutated(std::string_view rest, uint16_t where, uint8_t how)
{
    const bool plus = how & 1;
    const std::string cbind(32, 'b');
    pg::auth_server s;
    pg::scram_client c("pencil", plus ? cbind : std::string());
    std::string out;
    s.start_scram("alice", pencil(), cbind, out);
    uint32_t code = 0;
    const std::string list = auth_data(out, code);
    const std::string_view mech = c.choose(list);
    FUZZ_CHECK(!mech.empty(), "the pooler's client chose nothing the pooler offered");
    out.clear();
    FUZZ_CHECK(s.take(initial_body(mech, c.client_first()), out) == pg::auth_server::step::more,
               "the pooler's own client-first-message was refused");
    const std::string server_first = auth_data(out, code);
    std::string fin, why;
    FUZZ_CHECK(c.server_first(server_first, fin, why), "the pooler's own server-first-message was refused");
    std::string changed = fin;
    const uint8_t flip = static_cast<uint8_t>(how | 1);
    const bool change = !rest.empty() && (rest[0] & 1);
    if (change && !changed.empty())
        changed[where % changed.size()] = static_cast<char>(changed[where % changed.size()] ^ flip);
    out.clear();
    const auto step = s.take(changed, out);
    if (!change)
    {
        FUZZ_CHECK(step == pg::auth_server::step::ok, "the valid exchange did not sign in");
        FUZZ_CHECK(s.bound() == plus, "the exchange's binding is not the one chosen");
        FUZZ_CHECK(s.user() == "alice", "the session's user is not the startup's");
        const std::string server_final = auth_data(out, code);
        FUZZ_CHECK(c.server_final(server_final, why), "the client refused the server's true signature");
        return;
    }
    if (step != pg::auth_server::step::ok)
        return;
    // Taken although changed: only a change that leaves the proof's bytes as they were may pass.
    const size_t p = fin.rfind(",p="), q = changed.rfind(",p=");
    FUZZ_CHECK(p != std::string::npos && q != std::string::npos && fin.substr(0, p) == changed.substr(0, q),
               "a changed client-final-message signed in");
    std::string a, b;
    FUZZ_CHECK(socketley::base64::decode(std::string_view(fin).substr(p + 3), a) &&
                   socketley::base64::decode(std::string_view(changed).substr(q + 3), b) && a == b,
               "a changed proof signed in");
}

void as_client(std::string_view rest, uint8_t how)
{
    std::string_view parts[3];
    for (int i = 0; i < 3; ++i)
    {
        const size_t nul = rest.find('\0');
        parts[i] = rest.substr(0, nul);
        rest = nul == std::string_view::npos ? std::string_view{} : rest.substr(nul + 1);
    }
    pg::scram_client c("pencil", how & 1 ? std::string(32, 'b') : std::string());
    // The list as a server writes it: names, each NUL-ended, then one more NUL.
    std::string list(parts[0]);
    for (auto& ch : list)
        if (ch == ',')
            ch = '\0';
    list += std::string(1, '\0') + std::string(1, '\0');
    const std::string_view mech = c.choose(list);
    FUZZ_CHECK(mech.empty() || mech == "SCRAM-SHA-256" || mech == "SCRAM-SHA-256-PLUS", "a mechanism the pooler does not speak");
    const std::string first = c.client_first();
    // The server-first-message, its nonce made to extend ours when the parameter says so.
    std::string server_first(parts[1]);
    if (how & 2)
        server_first = "r=" + first.substr(first.rfind("r=") + 2) + std::string(parts[1]);
    std::string fin, why;
    if (!c.server_first(server_first, fin, why))
        return;
    const size_t at = server_first.find(",i=");
    FUZZ_CHECK(at != std::string::npos, "a server-first-message without a count was taken");
    FUZZ_CHECK(std::atoll(server_first.c_str() + at + 3) <= pg::max_scram_iterations, "a count over 100,000 was taken");
    FUZZ_CHECK(!c.server_final(parts[2], why) || std::string_view(parts[2]).starts_with("v="),
               "a server-final-message without a signature was taken");
}

void cleartext(std::string_view rest)
{
    pg::auth_server s;
    std::string out;
    s.start_cleartext("alice", out);
    out.clear();
    const auto step = s.take(rest, out);
    if (step != pg::auth_server::step::check)
    {
        FUZZ_CHECK(step == pg::auth_server::step::fail, "a broken PasswordMessage was neither checked nor refused");
        return;
    }
    FUZZ_CHECK(!rest.empty() && rest.back() == '\0' && s.password() == rest.substr(0, rest.size() - 1),
               "the password the caller checks is not the one sent");
    FUZZ_CHECK(s.finish(false, out) == pg::auth_server::step::fail && s.password().empty(),
               "a refused password was not wiped");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4)
        return 0;
    fuzz::set_current(data, size);
    const std::string_view rest(reinterpret_cast<const char*>(data + 4), size - 4);
    switch (data[0] & 3)
    {
    case 0: raw(rest); break;
    case 1: mutated(rest, static_cast<uint16_t>(data[2] | data[3] << 8), data[1]); break;
    case 2: as_client(rest, data[1]); break;
    default: cleartext(rest); break;
    }
    return 0;
}
