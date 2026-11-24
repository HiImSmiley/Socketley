#pragma once
// AMQP 1.0's link credit as a sender reckons it from a receiver's flow (2.6.7): the receiver's delivery-count plus the
// link-credit it grants, less the sender's own delivery-count. The counts are sequence numbers (RFC 1982, 32 bits):
// they wrap, so the difference is taken modulo 2^32, and one that lies more than half the space ahead is a receiver
// behind us (a flow that crossed our deliveries), which grants nothing.
#include <cstdint>

namespace socketley::amqp
{

inline uint32_t link_credit(uint32_t their_delivery_count, uint32_t granted, uint32_t our_delivery_count)
{
    const uint32_t credit = their_delivery_count + granted - our_delivery_count;
    return credit > 0x7fffffffu ? 0 : credit;
}

}   // namespace socketley::amqp
