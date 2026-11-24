// test_amqp10_credit: an AMQP 1.0 sender's link credit from a receiver's flow (amqp/amqp10_credit.h), its delivery
// counts sequence numbers that wrap after 2^32 deliveries (RFC 1982). Before, the credit was compared as plain
// integers: once a link's count wrapped, the receiver's count plus its credit came out below ours and the link was
// granted nothing ever again.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <cstdint>

#include "runtime/stream/amqp/amqp10_credit.h"

using socketley::amqp::link_credit;

TEST_CASE("credit is what the receiver offers past what we delivered")
{
    CHECK(link_credit(0, 100, 0) == 100);
    CHECK(link_credit(0, 100, 40) == 60);
    CHECK(link_credit(40, 100, 40) == 100);
    CHECK(link_credit(0, 100, 100) == 0);
    CHECK(link_credit(0, 0, 0) == 0);
}

TEST_CASE("a receiver behind us grants nothing (a flow that crossed our deliveries)")
{
    CHECK(link_credit(0, 10, 50) == 0);
    CHECK(link_credit(100, 0, 101) == 0);
}

TEST_CASE("the counts wrap: credit across 2^32 is still the receiver's offer")
{
    const uint32_t near = 0xFFFFFFF0u;
    CHECK(link_credit(near, 100, near) == 100);           // the receiver's count plus its credit wraps past zero
    CHECK(link_credit(near, 100, near + 50) == 50);       // ours wrapped too: 0x22 now
    CHECK(link_credit(near + 50, 100, near + 50) == 100); // both past zero
    CHECK(link_credit(near, 100, near + 100) == 0);       // all of it used, across the wrap
    CHECK(link_credit(near, 10, near + 20) == 0);         // behind us across the wrap
}
