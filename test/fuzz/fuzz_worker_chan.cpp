// Fuzz target: the request channel's frames between processes (socketley/shared/ipc/worker_protocol.h): a chan_req
// a worker, the daemon or a sibling shard reads, with the stamp's trailer (who asks, whether the payload is a client's
// bytes) that an older frame does not have, and the chan_rep that answers it.
//
// The first byte picks the frame (even a request, odd a reply), the rest is its payload.
//
// Properties checked, beyond "did it crash":
//   * a request that reads, read into strings and into views, says the same in both;
//   * written again, stamp and all, it reads to the same ticket, target, payload, sender and relay bit, as a frame
//     built straight into a queue does, whose size is the one the queue was told;
//   * a reply that reads is written to bytes that read to the same reply.
//
// WHAT THIS TARGET DOES NOT COVER: who is believed (the channel and the sinks decide, test_request_channel and
// test_stream_channel_sender check it), and the pieces a long frame crosses in.

#include "fuzz_common.h"
#include "shared/ipc/worker_protocol.h"

#include <string>

namespace wp = worker_proto;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 1)
        return 0;
    const std::string_view payload(reinterpret_cast<const char*>(data) + 1, size - 1);
    if (data[0] % 2 == 0)
    {
        wp::chan_request_wire q;
        wp::chan_request_view v;
        const bool read = wp::decode_chan_request(payload, q);
        FUZZ_CHECK(read == wp::decode_chan_request(payload, v), "the two reads of a request disagree on whether it reads");
        if (!read)
            return 0;
        FUZZ_CHECK(q.ticket == v.ticket && q.target == v.target && q.payload == v.payload && q.from == v.from &&
                       q.relayed == v.relayed,
                   "the two reads of a request disagree on what it says");
        const std::string again = wp::encode_chan_request(q.ticket, q.target, q.payload, q.from, q.relayed);
        wp::chan_request_wire back;
        FUZZ_CHECK(wp::decode_chan_request(again, back), "a request written again does not read");
        FUZZ_CHECK(back.ticket == q.ticket && back.target == q.target && back.payload == q.payload &&
                       back.from == q.from && back.relayed == q.relayed,
                   "a request written again reads to another");
        std::string queued;
        wp::append_chan_request_frame(queued, q.ticket, q.target, q.payload, q.from, q.relayed);
        FUZZ_CHECK(queued.size() == wp::chan_request_frame_size(q.target, q.payload, q.from),
                   "a request built into a queue is not the size the queue was told");
        FUZZ_CHECK(std::string_view(queued).substr(wp::header_size) == again,
                   "a request built into a queue differs from one written whole");
        return 0;
    }
    wp::chan_reply_wire p;
    if (!wp::decode_chan_reply(payload, p))
        return 0;
    wp::chan_reply_wire back;
    FUZZ_CHECK(wp::decode_chan_reply(wp::encode_chan_reply(p.ticket, p.status, p.payload), back),
               "a reply written again does not read");
    FUZZ_CHECK(back.ticket == p.ticket && back.status == p.status && back.payload == p.payload,
               "a reply written again reads to another");
    return 0;
}
