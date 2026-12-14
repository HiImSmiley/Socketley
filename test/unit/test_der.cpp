// shared/util/der: the strict DER LDAP's bind and SPNEGO's tokens are read and written with.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "shared/util/der.h"

namespace der = socketley::der;

TEST_CASE("lengths, elements and unsigned integers are written in their shortest form")
{
    std::string out;
    der::length(out, 0);
    der::length(out, 127);
    der::length(out, 128);
    der::length(out, 0x1234);
    CHECK(out == std::string("\x00\x7F\x81\x80\x82\x12\x34", 7));
    CHECK(der::tlv(der::octets, "ab") == std::string("\x04\x02" "ab"));
    CHECK(der::uint_contents(0) == std::string("\x00", 1));
    CHECK(der::uint_contents(127) == "\x7F");
    CHECK(der::uint_contents(128) == std::string("\x00\x80", 2));
    CHECK(der::uint_contents(0xFFFFFFFF) == std::string("\x00\xFF\xFF\xFF\xFF", 5));
    CHECK(der::context(3) == 0xA3);
}

TEST_CASE("an element is taken whole, and one cut short, of a high tag or of an indefinite length is refused")
{
    const std::string big(300, 'x');
    std::string in = der::tlv(der::sequence, der::tlv(der::integer, der::uint_contents(5)) + der::tlv(der::octets, big));
    std::string_view rest = in;
    uint8_t tag = 0;
    std::string_view c;
    REQUIRE(der::take(rest, tag, c));
    CHECK(tag == der::sequence);
    CHECK(rest.empty());
    std::string_view inner = c;
    REQUIRE(der::take(inner, tag, c));
    CHECK(tag == der::integer);
    int32_t v = 0;
    REQUIRE(der::read_uint(c, v));
    CHECK(v == 5);
    REQUIRE(der::take(inner, tag, c));
    CHECK(c == big);
    CHECK(inner.empty());

    for (size_t n = 0; n < in.size(); ++n)
    {
        std::string_view cut = std::string_view(in).substr(0, n);
        CHECK_FALSE_MESSAGE(der::take(cut, tag, c), n);
    }
    for (const std::string& bad : {std::string("\x1F\x01x", 3), std::string("\x30\x80\x00\x00", 4),
                                  std::string("\x04\x85\x00\x00\x00\x00\x01x", 8), std::string("\x04", 1)})
    {
        std::string_view b = bad;
        CHECK_FALSE(der::take(b, tag, c));
    }
}

TEST_CASE("an INTEGER is read from 0 to INT32_MAX and nothing else")
{
    int32_t v = 0;
    CHECK(der::read_uint(std::string("\x7F\xFF\xFF\xFF", 4), v));
    CHECK(v == INT32_MAX);
    CHECK_FALSE(der::read_uint(std::string("\x00\x80\x00\x00\x00", 5), v));
    CHECK_FALSE(der::read_uint("\x80", v));
    CHECK_FALSE(der::read_uint("", v));
    CHECK_FALSE(der::read_uint(std::string("\x00\x00\x00\x00\x00\x01", 6), v));
}

TEST_CASE("OIDs from their text and back, the ones SPNEGO and Kerberos name among them")
{
    // SPNEGO (RFC 4178), NTLMSSP, Kerberos 5 (RFC 1964) and Microsoft's Kerberos.
    CHECK(der::oid("1.3.6.1.5.5.2") == std::string("\x2B\x06\x01\x05\x05\x02"));
    CHECK(der::oid("1.3.6.1.4.1.311.2.2.10") == std::string("\x2B\x06\x01\x04\x01\x82\x37\x02\x02\x0A"));
    CHECK(der::oid("1.2.840.113554.1.2.2") == std::string("\x2A\x86\x48\x86\xF7\x12\x01\x02\x02"));
    CHECK(der::oid("1.2.840.48018.1.2.2") == std::string("\x2A\x86\x48\x82\xF7\x12\x01\x02\x02"));
    for (const char* t : {"1.3.6.1.5.5.2", "1.3.6.1.4.1.311.2.2.10", "1.2.840.113554.1.2.2", "2.999.1", "0.0"})
    {
        std::string back;
        REQUIRE(der::oid_text(der::oid(t), back));
        CHECK(back == t);
    }
    for (const char* bad : {"", "1", "1.", ".1", "3.1", "1.40", "1.a", "1..2", "1.2.99999999999"})
        CHECK_MESSAGE(der::oid(bad).empty(), bad);
    std::string back;
    CHECK_FALSE(der::oid_text("", back));
    CHECK_FALSE(der::oid_text("\x2B\x86", back));
    CHECK_FALSE(der::oid_text(std::string("\x2B\x80\x01", 3), back));
    // An arc past 2^32 is refused when read as well as when written, so no text is given that will not encode back.
    CHECK_FALSE(der::oid_text(std::string("\x03\x95\xE2\xDB\xBF\xEE\x7F", 7), back));
    CHECK(der::oid("1.2.4294967296") == std::string("\x2A\x90\x80\x80\x80\x00", 6));
    CHECK_FALSE(der::oid_text(std::string("\x2A\x90\x80\x80\x80\x01", 6), back));
    CHECK(der::oid("2.4294967217").empty());
}
