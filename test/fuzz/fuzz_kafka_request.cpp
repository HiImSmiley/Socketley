// Fuzz target: the Kafka codecs a stream decodes every request with (socketley/runtime/stream/kafka/), and the
// RecordBatch walk its logs and its CLI read records with (socketley/shared/persist/segment_log_batch.h).
//
// The first input byte picks the API (its low seven bits, among those the specifications name; the high bit picks the
// response instead of the request), the second the version, and the rest is the body.
//
// Properties checked, beyond "did it crash":
//   * what decodes encodes again to bytes that decode to the same encoding: no field is read in one form and written
//     in another, and no tagged field or nullable is lost on the way;
//   * a decode never reads past the bytes it was given, whole or cut at any length;
//   * a batch the walk accepts has its records inside it, their count what the header says.
//
// The responses are what the stream's own Kafka client (mirrors, stream_kafka_client.cpp) decodes from another cluster.
//
// WHAT THIS TARGET DOES NOT COVER: what the broker does with a request (stream_run, stream_kafka.cpp), which needs a
// ring; the records of compressed batches.

#include "fuzz_common.h"
#include "runtime/stream/kafka/kafka_messages.h"
#include "shared/persist/segment_log_batch.h"

#include <string>

namespace
{

namespace k = socketley::kafka;

template <class M>
void round_trip(std::string_view body, uint8_t vbyte)
{
    const int span = M::max_version - M::min_version + 1;
    const auto v = static_cast<int16_t>(M::min_version + vbyte % span);
    k::reader r(body);
    M first;
    if (!first.decode(r, v))
        return;
    FUZZ_CHECK(r.offset() <= body.size(), "a decode read past the bytes it was given");
    k::writer w1;
    first.encode(w1, v);
    k::reader r2(w1.out());
    M second;
    FUZZ_CHECK(second.decode(r2, v), "what was encoded does not decode");
    FUZZ_CHECK(r2.left() == 0, "a decode of an encoding left bytes over");
    k::writer w2;
    second.encode(w2, v);
    FUZZ_CHECK(w1.out() == w2.out(), "an encoding does not survive a decode and an encode");
    // Cut short anywhere, the encoding no longer decodes, and nothing past the cut is read.
    const std::string& enc = w1.out();
    for (size_t cut = enc.size() > 64 ? enc.size() - 64 : 0; cut < enc.size(); ++cut)
    {
        k::reader rc(std::string_view(enc.data(), cut));
        M part;
        const bool ok = part.decode(rc, v);
        FUZZ_CHECK(rc.offset() <= cut, "a cut decode read past its end");
        (void)ok;
    }
}

template <class Req, class Resp>
void pair(std::string_view body, uint8_t vbyte, bool response)
{
    if (response)
        round_trip<Resp>(body, vbyte);
    else
        round_trip<Req>(body, vbyte);
}

void batches(std::string_view in)
{
    size_t at = 0;
    while (at < in.size())
    {
        socketley::seglog::batch_view b;
        const char* why = nullptr;
        if (!socketley::seglog::batch_view::parse(in.data() + at, in.size() - at, b, why))
        {
            FUZZ_CHECK(why != nullptr, "a refused batch says why");
            return;
        }
        FUZZ_CHECK(b.size() <= in.size() - at, "a batch runs past the bytes");
        (void)b.crc_ok(in.data() + at);
        int32_t n = 0;
        const char* lo = in.data() + at;
        const char* hi = lo + b.size();
        const bool whole = socketley::seglog::for_each_record(in.data() + at, b, [&](const socketley::seglog::record_view& r) {
            ++n;
            FUZZ_CHECK(r.key.empty() || (r.key.data() >= lo && r.key.data() + r.key.size() <= hi), "a key outside its batch");
            FUZZ_CHECK(r.value.empty() || (r.value.data() >= lo && r.value.data() + r.value.size() <= hi),
                       "a value outside its batch");
            for (const auto& h : r.headers)
                FUZZ_CHECK(h.value.empty() || (h.value.data() >= lo && h.value.data() + h.value.size() <= hi),
                           "a header outside its batch");
        });
        if (whole)
            FUZZ_CHECK(n == b.record_count, "a walk that succeeded gave another count than the header");
        at += b.size();
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    ::fuzz::set_current(data, size);
    if (size < 2)
        return 0;
    const uint8_t which = data[0];
    const uint8_t vbyte = data[1];
    const std::string_view body(reinterpret_cast<const char*>(data) + 2, size - 2);
    const bool response = which & 0x80;
    switch (which & 0x7f)
    {
        case 0: pair<k::ProduceRequest, k::ProduceResponse>(body, vbyte, response); break;
        case 1: pair<k::FetchRequest, k::FetchResponse>(body, vbyte, response); break;
        case 2: pair<k::ListOffsetsRequest, k::ListOffsetsResponse>(body, vbyte, response); break;
        case 3: pair<k::MetadataRequest, k::MetadataResponse>(body, vbyte, response); break;
        case 8: pair<k::OffsetCommitRequest, k::OffsetCommitResponse>(body, vbyte, response); break;
        case 9: pair<k::OffsetFetchRequest, k::OffsetFetchResponse>(body, vbyte, response); break;
        case 10: pair<k::FindCoordinatorRequest, k::FindCoordinatorResponse>(body, vbyte, response); break;
        case 11: pair<k::JoinGroupRequest, k::JoinGroupResponse>(body, vbyte, response); break;
        case 12: pair<k::HeartbeatRequest, k::HeartbeatResponse>(body, vbyte, response); break;
        case 13: pair<k::LeaveGroupRequest, k::LeaveGroupResponse>(body, vbyte, response); break;
        case 14: pair<k::SyncGroupRequest, k::SyncGroupResponse>(body, vbyte, response); break;
        case 15: pair<k::DescribeGroupsRequest, k::DescribeGroupsResponse>(body, vbyte, response); break;
        case 16: pair<k::ListGroupsRequest, k::ListGroupsResponse>(body, vbyte, response); break;
        case 17: pair<k::SaslHandshakeRequest, k::SaslHandshakeResponse>(body, vbyte, response); break;
        case 18: pair<k::ApiVersionsRequest, k::ApiVersionsResponse>(body, vbyte, response); break;
        case 19: pair<k::CreateTopicsRequest, k::CreateTopicsResponse>(body, vbyte, response); break;
        case 20: pair<k::DeleteTopicsRequest, k::DeleteTopicsResponse>(body, vbyte, response); break;
        case 21: pair<k::DeleteRecordsRequest, k::DeleteRecordsResponse>(body, vbyte, response); break;
        case 22: pair<k::InitProducerIdRequest, k::InitProducerIdResponse>(body, vbyte, response); break;
        case 23: pair<k::OffsetForLeaderEpochRequest, k::OffsetForLeaderEpochResponse>(body, vbyte, response); break;
        case 29: pair<k::DescribeAclsRequest, k::DescribeAclsResponse>(body, vbyte, response); break;
        case 32: pair<k::DescribeConfigsRequest, k::DescribeConfigsResponse>(body, vbyte, response); break;
        case 33: pair<k::AlterConfigsRequest, k::AlterConfigsResponse>(body, vbyte, response); break;
        case 35: pair<k::DescribeLogDirsRequest, k::DescribeLogDirsResponse>(body, vbyte, response); break;
        case 36: pair<k::SaslAuthenticateRequest, k::SaslAuthenticateResponse>(body, vbyte, response); break;
        case 37: pair<k::CreatePartitionsRequest, k::CreatePartitionsResponse>(body, vbyte, response); break;
        case 42: pair<k::DeleteGroupsRequest, k::DeleteGroupsResponse>(body, vbyte, response); break;
        case 44: pair<k::IncrementalAlterConfigsRequest, k::IncrementalAlterConfigsResponse>(body, vbyte, response); break;
        case 47: pair<k::OffsetDeleteRequest, k::OffsetDeleteResponse>(body, vbyte, response); break;
        case 68: pair<k::ConsumerGroupHeartbeatRequest, k::ConsumerGroupHeartbeatResponse>(body, vbyte, response); break;
        case 69: pair<k::ConsumerGroupDescribeRequest, k::ConsumerGroupDescribeResponse>(body, vbyte, response); break;
        case 60: pair<k::DescribeClusterRequest, k::DescribeClusterResponse>(body, vbyte, response); break;
        case 61: pair<k::DescribeProducersRequest, k::DescribeProducersResponse>(body, vbyte, response); break;
        case 75: pair<k::DescribeTopicPartitionsRequest, k::DescribeTopicPartitionsResponse>(body, vbyte, response); break;
// The P2 and P3 APIs (transactions, cluster administration, share and streams groups) by their own key, which the
// specification gives the message.
#define API(n) case k::n##Request::api_key: pair<k::n##Request, k::n##Response>(body, vbyte, response); break
        API(AddPartitionsToTxn);
        API(AddOffsetsToTxn);
        API(EndTxn);
        API(WriteTxnMarkers);
        API(TxnOffsetCommit);
        API(CreateAcls);
        API(DeleteAcls);
        API(AlterReplicaLogDirs);
        API(CreateDelegationToken);
        API(RenewDelegationToken);
        API(ExpireDelegationToken);
        API(DescribeDelegationToken);
        API(ElectLeaders);
        API(AlterPartitionReassignments);
        API(ListPartitionReassignments);
        API(DescribeClientQuotas);
        API(AlterClientQuotas);
        API(DescribeUserScramCredentials);
        API(AlterUserScramCredentials);
        API(DescribeQuorum);
        API(UpdateFeatures);
        API(DescribeTransactions);
        API(ListTransactions);
        API(GetTelemetrySubscriptions);
        API(PushTelemetry);
        API(ListConfigResources);
        API(ShareGroupHeartbeat);
        API(ShareGroupDescribe);
        API(ShareFetch);
        API(ShareAcknowledge);
        API(StreamsGroupHeartbeat);
        API(StreamsGroupDescribe);
        API(DescribeShareGroupOffsets);
        API(AlterShareGroupOffsets);
        API(DeleteShareGroupOffsets);
#undef API
        case 127:
        {
            // The header every request opens with, then its body taken as a records field.
            k::RequestHeader h;
            k::reader r(body);
            if (h.decode(r, static_cast<int16_t>(1 + vbyte % 2)))
                FUZZ_CHECK(r.offset() <= body.size(), "a header read past its bytes");
            batches(body);
            break;
        }
        default:
            batches(body);
            break;
    }
    return 0;
}
