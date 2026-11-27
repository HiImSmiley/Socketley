// SPNEGO (RFC 4178) as the SMB server speaks it (shared/crypto/spnego): the NegTokenInit it offers against its bytes,
// a client's NegTokenInit and NegTokenResp read, the server's NegTokenResp read back, and what is neither refused.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "shared/crypto/spnego.h"
#include "shared/util/der.h"

namespace sp = socketley::spnego;
namespace d = socketley::der;

TEST_CASE("the server's NegTokenInit for NTLMSSP alone is the 30 bytes Windows clients are sent")
{
    const std::string want("\x60\x1c\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x12\x30\x10\xa0\x0e\x30\x0c\x06\x0a\x2b\x06\x01\x04"
                           "\x01\x82\x37\x02\x02\x0a", 30);
    CHECK(sp::server_init({sp::oid_ntlmssp}) == want);
    // It reads as an init naming its mechanisms in order.
    sp::client_token t;
    REQUIRE(sp::parse_client(sp::server_init({sp::oid_ms_krb5, sp::oid_krb5, sp::oid_ntlmssp}), t));
    CHECK(t.init);
    REQUIRE(t.mechs.size() == 3);
    CHECK(t.mechs[0] == sp::oid_ms_krb5);
    CHECK(t.mechs[2] == sp::oid_ntlmssp);
}

TEST_CASE("a client's NegTokenInit gives its mechanisms, their bytes for the mechListMIC, and its token")
{
    const std::string mechs = d::tlv(d::sequence, d::tlv(d::oid_tag, d::oid(sp::oid_ntlmssp)));
    const std::string init = d::tlv(d::sequence, d::tlv(d::context(0), mechs) + d::tlv(d::context(2), d::tlv(d::octets, "TOKEN")));
    const std::string token = d::tlv(0x60, d::tlv(d::oid_tag, d::oid(sp::oid_spnego)) + d::tlv(d::context(0), init));
    sp::client_token t;
    REQUIRE(sp::parse_client(token, t));
    CHECK(t.init);
    CHECK(t.state == -1);
    REQUIRE(t.mechs.size() == 1);
    CHECK(t.mechs[0] == sp::oid_ntlmssp);
    CHECK(t.mech_types == mechs);
    CHECK(t.mech_token == "TOKEN");
    CHECK(t.mic.empty());
    // Another mechanism's OID where SPNEGO's belongs is no SPNEGO token.
    const std::string other = d::tlv(0x60, d::tlv(d::oid_tag, d::oid(sp::oid_krb5)) + d::tlv(d::context(0), init));
    CHECK_FALSE(sp::parse_client(other, t));
}

TEST_CASE("a NegTokenResp gives its state, token and mechListMIC, the server's own read back as it was made")
{
    sp::client_token t;
    REQUIRE(sp::parse_client(sp::server_resp(sp::neg_state::accept_incomplete, sp::oid_ntlmssp, "CHALLENGE"), t));
    CHECK_FALSE(t.init);
    CHECK(t.state == 1);
    CHECK(t.mech_token == "CHALLENGE");
    CHECK(t.mechs.empty());
    REQUIRE(sp::parse_client(sp::server_resp(sp::neg_state::accept_completed, {}, {}, "MIC-16-BYTES-..."), t));
    CHECK(t.state == 0);
    CHECK(t.mech_token.empty());
    CHECK(t.mic == "MIC-16-BYTES-...");
    // A client's last leg: its token and MIC, no state.
    const std::string resp = d::tlv(d::context(1), d::tlv(d::sequence, d::tlv(d::context(2), d::tlv(d::octets, "AUTH")) +
                                                                         d::tlv(d::context(3), d::tlv(d::octets, "MIC"))));
    REQUIRE(sp::parse_client(resp, t));
    CHECK(t.state == -1);
    CHECK(t.mech_token == "AUTH");
    CHECK(t.mic == "MIC");
}

TEST_CASE("bytes that are neither token are refused: empty, cut short, another outer tag, a state past reject's, a "
          "field that is no context tag")
{
    sp::client_token t;
    CHECK_FALSE(sp::parse_client({}, t));
    const std::string good = sp::server_resp(sp::neg_state::reject, {}, "x");
    REQUIRE(sp::parse_client(good, t));
    for (size_t n = 1; n < good.size(); ++n)
        CHECK_FALSE(sp::parse_client(std::string_view(good).substr(0, n), t));
    CHECK_FALSE(sp::parse_client(d::tlv(d::sequence, "abc"), t));
    CHECK_FALSE(sp::parse_client(d::tlv(d::context(1), d::tlv(d::sequence, d::tlv(d::context(0), d::tlv(0x0A, std::string(1, '\x04'))))), t));
    CHECK_FALSE(sp::parse_client(d::tlv(d::context(1), d::tlv(d::sequence, d::tlv(d::octets, "x"))), t));
    // A raw NTLMSSP message, which a client may send without SPNEGO, is not SPNEGO.
    CHECK_FALSE(sp::parse_client(std::string("NTLMSSP\0\x01\0\0\0", 12), t));
}
