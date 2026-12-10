// The Kafka APIs a stream shard answers, each decoded with the generated codecs and answered in its own version.
#include "stream_run.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstring>
#include <deque>
#include <tuple>

#include <arpa/inet.h>
#include <chrono>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "../../shared/ipc/stream_command.h"
#include "stream_instance.h"
#include "stream_cluster.h"
#include "stream_replica.h"
#include "stream_share.h"
#include "kafka/kafka_errors.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/password_hash.h"
#include "../../shared/crypto/sasl_bearer.h"
#include "../../shared/ipc/shard_target.h"
#include "../../shared/net/address_key.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/small_vector.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/persist/segment_log_codec.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace err = socketley::kafka::err;
namespace k = socketley::kafka;

namespace
{
struct api_range
{
    int16_t key, min, max;
};

// What this broker answers: each API from Kafka's lowest version to the highest whose fields it fills in.
constexpr api_range served[] = {
    {0, 3, 13},   // Produce (v12: KIP-890 part 2, the leader adds the partition to the transaction; v13 topic ids)
    {1, 4, 18},   // Fetch (v13 topic ids, v15 the replica's state, v16 the leader's endpoint; 17-18 a follower's fields)
    {2, 1, 11},   // ListOffsets (v8 earliest-local, v9 latest-tiered, v10 a remote answer's timeout, v11 earliest
                  // pending upload: KIP-405, KIP-1005, KIP-1075, KIP-1023)
    {3, 0, 13},   // Metadata (v13's top-level error is REBOOTSTRAP_REQUIRED, which nothing here calls for)
    {8, 2, 10},   // OffsetCommit: v9 is the one a KIP-848 member commits with, v10 names topics by id
    {9, 1, 10},   // OffsetFetch: v8 asks for several groups, v9 names the KIP-848 member asking, v10 topic ids
    {10, 0, 6},   // FindCoordinator (v4 batched keys, v5 TRANSACTION_ABORTABLE, v6 share-partitions)
    {11, 0, 9},   // JoinGroup
    {12, 0, 4},   // Heartbeat
    {13, 0, 5},   // LeaveGroup
    {14, 0, 5},   // SyncGroup
    {15, 0, 6},   // DescribeGroups (v6: a group that does not exist answered GROUP_ID_NOT_FOUND)
    {16, 0, 5},   // ListGroups
    {17, 0, 1},   // SaslHandshake: after v0 the tokens follow bare, after v1 in SaslAuthenticate
    {18, 0, 5},   // ApiVersions (v5: a client's cluster and node checked, REBOOTSTRAP_REQUIRED when another)
    {19, 2, 7},   // CreateTopics
    {20, 1, 6},   // DeleteTopics
    {21, 0, 2},   // DeleteRecords
    {22, 0, 5},   // InitProducerId (v5 may answer TRANSACTION_ABORTABLE, which nothing here gives)
    {23, 2, 4},   // OffsetForLeaderEpoch
    {29, 1, 3},   // DescribeAcls
    {30, 1, 3},   // CreateAcls
    {31, 1, 3},   // DeleteAcls
    {32, 1, 4},   // DescribeConfigs
    {33, 0, 2},   // AlterConfigs
    {35, 1, 5},   // DescribeLogDirs (v4 sizes, v5 IsCordoned: no directory here is cordoned)
    {36, 0, 2},   // SaslAuthenticate
    {37, 0, 3},   // CreatePartitions
    {43, 0, 2},   // ElectLeaders
    {42, 0, 3},   // DeleteGroups (v3: each group's error with a message)
    {24, 0, 5},   // AddPartitionsToTxn (v4 and after a broker's: several transactions, verify_only; v5 TRANSACTION_ABORTABLE)
    {25, 0, 4},   // AddOffsetsToTxn
    {26, 0, 5},   // EndTxn (v5: every end raises the epoch)
    {27, 1, 2},   // WriteTxnMarkers (kafka-transactions.sh abort)
    {28, 0, 6},   // TxnOffsetCommit (v5: adds the group itself; v6 names topics by id)
    {34, 1, 2},   // AlterReplicaLogDirs (JBOD)
    {44, 0, 1},   // IncrementalAlterConfigs
    {65, 0, 0},   // DescribeTransactions
    {66, 0, 2},   // ListTransactions
    {71, 0, 0},   // GetTelemetrySubscriptions (KIP-714)
    {72, 0, 0},   // PushTelemetry
    {74, 0, 1},   // ListConfigResources (ListClientMetricsResources)
    {76, 1, 1},   // ShareGroupHeartbeat (KIP-932)
    {77, 1, 1},   // ShareGroupDescribe
    {78, 1, 2},   // ShareFetch
    {79, 1, 2},   // ShareAcknowledge
    {90, 0, 1},   // DescribeShareGroupOffsets
    {91, 0, 0},   // AlterShareGroupOffsets
    {92, 0, 0},   // DeleteShareGroupOffsets
    {45, 0, 1},   // AlterPartitionReassignments
    {46, 0, 0},   // ListPartitionReassignments
    {47, 0, 0},   // OffsetDelete
    {55, 0, 2},   // DescribeQuorum
    {57, 0, 2},   // UpdateFeatures
    {60, 0, 2},   // DescribeCluster (v1 endpoint types, v2 fenced brokers when asked)
    {48, 0, 1},   // DescribeClientQuotas
    {49, 0, 1},   // AlterClientQuotas
    {50, 0, 0},   // DescribeUserScramCredentials
    {51, 0, 0},   // AlterUserScramCredentials
    {61, 0, 0},   // DescribeProducers
    {68, 0, 1},   // ConsumerGroupHeartbeat (KIP-848)
    {69, 0, 1},   // ConsumerGroupDescribe
    {75, 0, 0},   // DescribeTopicPartitions
    {88, 0, 1},   // StreamsGroupHeartbeat (KIP-1071)
    {89, 0, 1},   // StreamsGroupDescribe
    {38, 1, 3},   // CreateDelegationToken (P4)
    {39, 1, 2},   // RenewDelegationToken
    {40, 1, 2},   // ExpireDelegationToken
    {41, 1, 3},   // DescribeDelegationToken
};

const api_range* served_range(int16_t key)
{
    for (const auto& a : served)
        if (a.key == key)
            return &a;
    return nullptr;
}

int16_t first_flexible(int16_t key)
{
    for (const auto& s : k::api_specs)
        if (s.key == key)
            return s.first_flexible;
    return -1;
}

int64_t now_ms() { return socketley::wall::now_ms(); }

int8_t config_type_of(const config_key& key)
{
    switch (key.type)
    {
        case config_key::number: return 5;
        case config_key::boolean: return 1;
        case config_key::list: return 7;
        default: return 2;
    }
}

std::string peer_text(const sockaddr_storage& peer)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (peer.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(&peer)->sin_addr, buf, sizeof buf);
    else if (peer.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&peer)->sin6_addr, buf, sizeof buf);
    return std::string("/") + buf;
}

// The next sequence after `s`, which wraps to 0 past INT32_MAX as a producer's does.
int32_t next_seq(int32_t s) { return s == INT32_MAX ? 0 : s + 1; }
int32_t last_seq(int32_t base, int32_t delta)
{
    const int64_t v = static_cast<int64_t>(base) + delta;
    return static_cast<int32_t>(v > INT32_MAX ? v - INT32_MAX - 1 : v);
}
}   // namespace

// ─── dispatch ───────────────────────────────────────────────────────────────

bool stream_run::handle(const std::shared_ptr<kconn>& c, std::string_view frame)
{
    if (c->bare_sasl)
        return sasl_token(c, frame);
    k::reader r(frame);
    const int16_t api = r.i16();
    const int16_t v = r.i16();
    const int32_t corr = r.i32();
    bool client_null = false;
    const std::string_view client = r.string(client_null);
    if (!r.ok())
    {
        if (!c->forwarded)
            server_of(c)->close_conn(c);
        return true;
    }
    const api_range* a = served_range(api);
    if (!a || v < a->min || v > a->max)
    {
        if (api == k::ApiVersionsRequest::api_key)
        {
            // Answered as v0, which every client reads, with the versions it may ask in again.
            k::ApiVersionsResponse resp;
            resp.error_code = err::unsupported_version;
            for (const auto& s : served)
                resp.api_keys.push_back({s.key, s.min, s.max});
            respond(c, api, 0, corr, resp);
            return true;
        }
        LOG_DEBUG(("stream " + std::string(m_owner.get_name()) + ": API " + std::to_string(api) + " v" +
                   std::to_string(v) + " is not served; the connection is ended").c_str());
        if (!c->forwarded)
            server_of(c)->close_conn(c);
        return true;
    }
    if (const int16_t fl = first_flexible(api); fl >= 0 && v >= fl)
    {
        const uint32_t n = r.tag_count();
        for (uint32_t i = 0; i < n && r.ok(); ++i)
        {
            r.uvarint32();
            r.skip(r.uvarint32());
        }
    }
    // A client certificate the handshake verified is who the client is, as Kafka's ssl.principal.mapping has it.
    if (!c->authed && m_mtls && c->ssl)
    {
        // The common name, or what --principal-rules make of the whole subject; no rule matching signs nobody in.
        const std::string name = m_principal_rules.empty() ? tls_context::peer_principal(c->ssl)
                                                           : map_principal(m_principal_rules, tls_context::peer_dn(c->ssl));
        // The stream's script has the last word on this sign-in as on every other.
        if (!name.empty() && !sign_in(c, name, from_cert))
        {
            server_of(c)->close_conn(c);
            return true;
        }
    }
    if (!c->authed && api != k::ApiVersionsRequest::api_key && api != k::SaslHandshakeRequest::api_key &&
        api != k::SaslAuthenticateRequest::api_key)
    {
        server_of(c)->close_conn(c);
        return true;
    }
    if (c->client_id.empty() && !client_null)
        c->client_id = std::string(client.substr(0, 256));
    m_frame = frame;
    m_actor = c->principal;
    // In a cluster, what changes topics is answered at the controller's node: from shard 0 of any other, the request
    // goes there whole and its answer comes back as this broker's. DescribeQuorum too: only the controller's leader
    // knows every voter's log end, as only Kafka's active controller answers it.
    if (m_cluster && m_shard == 0 && !c->from_node && !m_cluster->is_leader() &&
        (api == 19 || api == 20 || api == 33 || api == 37 || api == 43 || api == 44 || api == 45 || api == 46 ||
         api == 55))
    {
        std::weak_ptr<kconn> weak = c;
        m_cluster->ask_controller(*c, std::string(frame), [this, alive = m_alive, weak](bool ok, std::string_view reply) {
            if (!*alive)
                return;
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (!ok || reply.size() < 8)
            {
                if (!cc->forwarded)
                    server_of(cc)->close_conn(cc);
                return;
            }
            cc->out.append(reply);
            finish(cc);
        });
        return false;
    }
    // A request that changes what the stream holds or who may do what is said in socketley.audit as it comes, by
    // the shard the client asked (one a sibling passed on is said there).
    switch (c->forwarded ? -1 : api)
    {
        case 19: case 20: case 21: case 30: case 31: case 33: case 37: case 42: case 43: case 44: case 45: case 47:
        case 49: case 51: case 26: case 38: case 39: case 40:
            for (const auto& s : k::api_specs)
                if (s.key == api)
                    audit(std::string("request.") + s.name, "cluster", true);
            break;
        default:
            break;
    }
    // producer_byte_rate is metered by the bytes a produce brings, here where the connection is.
    if (api == 0 && !c->forwarded && !m_quota.all().empty())
        c->throttle_ms = std::max(c->throttle_ms, quota_record(*c, quota_kind::produce, static_cast<double>(frame.size())));
    if (m_one_broker && !c->forwarded)
        if (const int routed = route(c, api, v, corr, r); routed >= 0)
            return routed != 0;
    switch (api)
    {
        case 0: return produce(c, v, corr, r);
        case 1: return fetch(c, v, corr, r);
        case 2: return list_offsets(c, v, corr, r);
        case 3: return metadata(c, v, corr, r);
        case 8: return offset_commit(c, v, corr, r);
        case 9: return offset_fetch(c, v, corr, r);
        case 10: return find_coordinator(c, v, corr, r);
        case 11: return join_group(c, v, corr, r);
        case 12: return heartbeat(c, v, corr, r);
        case 13: return leave_group(c, v, corr, r);
        case 14: return sync_group(c, v, corr, r);
        case 15: return describe_groups(c, v, corr, r);
        case 16: return list_groups(c, v, corr, r);
        case 17: return sasl_handshake(c, v, corr, r);
        case 18: return api_versions(c, v, corr, r);
        case 19: return create_topics(c, v, corr, r);
        case 20: return delete_topics(c, v, corr, r);
        case 21: return delete_records(c, v, corr, r);
        case 22: return init_producer_id(c, v, corr, r);
        case 23: return offset_for_leader_epoch(c, v, corr, r);
        // Shard 0 writes these tables and tells the others on a later turn: a describe reads the file's newest first.
        case 29: return load_meta(), describe_acls(c, v, corr, r);
        case 30: return create_acls(c, v, corr, r);
        case 31: return delete_acls(c, v, corr, r);
        case 32: return describe_configs(c, v, corr, r);
        case 33: return alter_configs(c, v, corr, r, false);
        case 35: return describe_log_dirs(c, v, corr, r);
        case 36: return sasl_authenticate(c, v, corr, r);
        case 37: return create_partitions(c, v, corr, r);
        case 42: return delete_groups(c, v, corr, r);
        case 44: return alter_configs(c, v, corr, r, true);
        case 47: return offset_delete(c, v, corr, r);
        case 60: return describe_cluster(c, v, corr, r);
        case 48: return load_meta(), describe_client_quotas(c, v, corr, r);
        case 49: return alter_client_quotas(c, v, corr, r);
        case 50: return load_meta(), describe_scram(c, v, corr, r);
        case 51: return alter_scram(c, v, corr, r);
        case 61: return describe_producers(c, v, corr, r);
        case 68: return consumer_group_heartbeat(c, v, corr, r);
        case 69: return consumer_group_describe(c, v, corr, r);
        case 75: return describe_topic_partitions(c, v, corr, r);
        case 43: return elect_leaders(c, v, corr, r);
        case 24: return add_partitions_to_txn(c, v, corr, r);
        case 25: return add_offsets_to_txn(c, v, corr, r);
        case 26: return end_txn(c, v, corr, r);
        case 27: return write_txn_markers(c, v, corr, r);
        case 28: return txn_offset_commit(c, v, corr, r);
        case 65: return describe_transactions(c, v, corr, r);
        case 34: return alter_replica_log_dirs(c, v, corr, r);
        case 55: return describe_quorum(c, v, corr, r);
        case 57: return update_features(c, v, corr, r);
        case 71: return get_telemetry_subscriptions(c, v, corr, r);
        case 72: return push_telemetry(c, v, corr, r);
        case 74: return list_config_resources(c, v, corr, r);
        case 76: return share_group_heartbeat(c, v, corr, r);
        case 77: return share_group_describe(c, v, corr, r);
        case 78: return share_fetch(c, v, corr, r);
        case 79: return share_acknowledge(c, v, corr, r);
        case 90: return describe_share_offsets(c, v, corr, r);
        case 91: return alter_share_offsets(c, v, corr, r, false);
        case 92: return alter_share_offsets(c, v, corr, r, true);
        case 66: return list_transactions(c, v, corr, r);
        case 45: return alter_reassignments(c, v, corr, r);
        case 46: return list_reassignments(c, v, corr, r);
        case 38: return create_token(c, v, corr, r);
        case 88: return streams_group_heartbeat(c, v, corr, r);
        case 89: return streams_group_describe(c, v, corr, r);
        case 39: return renew_token(c, v, corr, r, false);
        case 40: return renew_token(c, v, corr, r, true);
        case 41: return load_meta(), describe_tokens(c, v, corr, r);
        default: break;
    }
    if (!c->forwarded)
        server_of(c)->close_conn(c);
    return true;
}

bool stream_run::bad_request(const std::shared_ptr<kconn>& c)
{
    ++m_c.request_errors;
    if (!c->forwarded)
        server_of(c)->close_conn(c);
    return true;
}

bool stream_run::forward(const std::shared_ptr<kconn>& c, std::string_view frame)
{
    return forward_to(c, 0, frame);
}

bool stream_run::forward_to(const std::shared_ptr<kconn>& c, uint32_t s, std::string_view frame)
{
    std::weak_ptr<kconn> weak = c;
    sub_request(*c, s, std::string(frame), [this, weak](bool ok, std::string_view reply) {
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        if (!ok || reply.size() < 8)
        {
            server_of(cc)->close_conn(cc);
            return;
        }
        cc->out.append(reply);
        finish(cc);
    });
    return false;
}

void stream_run::sub_request(const kconn& from, uint32_t s, std::string frame, sub_done done)
{
    if (s == m_shard)
    {
        auto sc = std::make_shared<kconn>();
        sc->authed = true;
        sc->forwarded = true;
        sc->principal = from.principal;
        sc->groups = from.groups;
        sc->peer = from.peer;
        sc->admin = from.admin;
        sc->idp_admin = from.idp_admin;
        sc->client_id = from.client_id;
        sc->in = std::move(frame);
        sc->on_done = std::move(done);
        later([this, sc] { run_forwarded(sc); });
        return;
    }
    auto* mgr = m_owner.get_runtime_manager();
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::kafka));
    w.bytes(frame);
    w.bytes(with_groups(from.principal, from.groups));
    w.bytes(std::string_view(reinterpret_cast<const char*>(&from.peer), sizeof from.peer));
    // Whether the account administers, which the shard that answers judges as this one would.
    w.flag(from.admin);
    w.flag(from.idp_admin);
    const uint64_t cookie = m_next_cookie++;
    if (!mgr || !mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), s), w.take()))
    {
        later([done = std::move(done)] { done(false, {}); });
        return;
    }
    m_subs.emplace(cookie, std::move(done));
}

void stream_run::run_forwarded(const std::shared_ptr<kconn>& c)
{
    // The request's bytes are the connection's own, so what a deferred answer points into lives as long as it does.
    if (handle(c, c->in))
        deliver(c);
    else
        m_inbound.insert(c);
}

void stream_run::deliver(const std::shared_ptr<kconn>& c)
{
    m_inbound.erase(c);
    if (c->on_done)
    {
        auto done = std::move(c->on_done);
        c->on_done = nullptr;
        done(true, c->out);
        return;
    }
    complete(c->ticket, c->out);
}

uint32_t stream_run::owner_shard(std::string_view topic, int32_t index) const
{
    const topic_meta* tm = m_topics.find(topic);
    if (!tm || index < 0 || static_cast<size_t>(index) >= tm->owners.size())
        return m_shard;
    return shard_of_owner(tm->owners[static_cast<size_t>(index)]);
}

std::string stream_run::request_head(const kconn& c, int16_t api, int16_t v, int32_t corr) const
{
    k::writer w;
    w.i16(api);
    w.i16(v);
    w.i32(corr);
    w.string(c.client_id, false);
    if (const int16_t fl = first_flexible(api); fl >= 0 && v >= fl)
        w.uvarint(0);
    return w.out();
}

namespace
{
// The body of an answer a shard wrote into its frame, decoded in the request's version.
template <class M>
bool reply_body(std::string_view reply, int16_t v, M& out)
{
    const size_t head = M::first_flexible >= 0 && v >= M::first_flexible ? 9 : 8;
    if (reply.size() < head)
        return false;
    k::reader r(reply.substr(head));
    return out.decode(r, v) && r.ok();
}

// Each partition of an answer gathered from every shard taken from the shard that leads it.
template <class Resp, class Name, class Index, class Owner>
bool pick_partitions(std::map<uint32_t, std::string>& replies, uint32_t self, int16_t v, Name name, Index index,
                     Owner owner, Resp& out)
{
    std::map<uint32_t, Resp> each;
    for (auto& [s, reply] : replies)
        if (!reply_body(reply, v, each[s]))
            return false;
    if (!each.contains(self))
        return false;
    out = std::move(each[self]);
    for (size_t ti = 0; ti < out.topics.size(); ++ti)
        for (size_t pi = 0; pi < out.topics[ti].partitions.size(); ++pi)
        {
            const uint32_t s = owner(name(out.topics[ti]), index(out.topics[ti].partitions[pi]));
            auto it = each.find(s);
            if (s == self || it == each.end() || it->second.topics.size() <= ti ||
                it->second.topics[ti].partitions.size() <= pi)
                continue;
            out.topics[ti].partitions[pi] = it->second.topics[ti].partitions[pi];
        }
    return true;
}
}   // namespace

void stream_run::gather_whole(const std::shared_ptr<kconn>& c, std::vector<uint32_t> shards, merge_fn merge)
{
    struct op
    {
        std::weak_ptr<kconn> conn;
        std::map<uint32_t, std::string> replies;
        size_t pending{0};
        bool failed{false};
        merge_fn merge;
    };
    auto o = std::make_shared<op>();
    o->conn = c;
    o->merge = std::move(merge);
    if (std::find(shards.begin(), shards.end(), m_shard) == shards.end())
        shards.push_back(m_shard);
    o->pending = shards.size();
    ++m_c.relayed_requests;
    for (const uint32_t s : shards)
        sub_request(*c, s, std::string(m_frame), [this, o, s](bool ok, std::string_view reply) {
            if (ok && reply.size() >= 8)
                o->replies[s] = std::string(reply);
            else
                o->failed = true;
            if (--o->pending > 0)
                return;
            auto cc = o->conn.lock();
            if (!cc || cc->dead)
                return;
            if (o->failed)
            {
                server_of(cc)->close_conn(cc);
                return;
            }
            o->merge(cc, o->replies);
        });
}

int stream_run::route(const std::shared_ptr<kconn>& c, int16_t api, int16_t v, int32_t corr, k::reader r)
{
    // A request of one group goes whole to the shard that coordinates it, and its answer comes back as it is.
    const auto to_coordinator = [&](std::string_view group) {
        const uint32_t s = coordinator_shard(group);
        if (s == m_shard)
            return -1;
        ++m_c.relayed_requests;
        forward_to(c, s, m_frame);
        return 0;
    };
    const auto done = [this](const std::shared_ptr<kconn>& cc) { finish(cc); };
    switch (api)
    {
        case 8: { k::OffsetCommitRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 11: { k::JoinGroupRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 12: { k::HeartbeatRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 13: { k::LeaveGroupRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 14: { k::SyncGroupRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 47: { k::OffsetDeleteRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 68: { k::ConsumerGroupHeartbeatRequest q; return q.decode(r, v) ? to_coordinator(q.group_id) : -1; }
        case 9:
            if (v < 8)
            {
                k::OffsetFetchRequest q;
                return q.decode(r, v) ? to_coordinator(q.group_id) : -1;
            }
            [[fallthrough]];
        case 15:
        case 42:
        case 69:
        {
            // Several groups: each answered by its coordinator, in the order asked.
            std::vector<std::string> ids;
            if (api == 15)
            {
                k::DescribeGroupsRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (auto id : q.groups)
                    ids.emplace_back(id);
            }
            else if (api == 9)
            {
                k::OffsetFetchRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (const auto& g : q.groups)
                    ids.emplace_back(g.group_id);
            }
            else if (api == 69)
            {
                k::ConsumerGroupDescribeRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (auto id : q.group_ids)
                    ids.emplace_back(id);
            }
            else
            {
                k::DeleteGroupsRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (auto id : q.groups_names)
                    ids.emplace_back(id);
            }
            std::vector<uint32_t> shards;
            for (const auto& id : ids)
                if (const uint32_t s = coordinator_shard(id);
                    s != m_shard && std::find(shards.begin(), shards.end(), s) == shards.end())
                    shards.push_back(s);
            if (shards.empty())
                return -1;
            gather_whole(c, shards, [this, api, v, corr, ids, done](const std::shared_ptr<kconn>& cc,
                                                                     std::map<uint32_t, std::string>& replies) {
                const auto pick = [&](auto resp, auto list) {
                    std::map<uint32_t, decltype(resp)> each;
                    for (auto& [s, reply] : replies)
                        if (!reply_body(reply, v, each[s]))
                        {
                            server_of(cc)->close_conn(cc);
                            return;
                        }
                    resp = std::move(each[m_shard]);
                    auto& out = list(resp);
                    for (size_t i = 0; i < out.size() && i < ids.size(); ++i)
                        if (auto it = each.find(coordinator_shard(ids[i])); it != each.end() && i < list(it->second).size())
                            out[i] = list(it->second)[i];
                    respond(cc, api, v, corr, resp);
                    done(cc);
                };
                if (api == 15)
                    pick(k::DescribeGroupsResponse{}, [](auto& x) -> auto& { return x.groups; });
                else if (api == 9)
                    pick(k::OffsetFetchResponse{}, [](auto& x) -> auto& { return x.groups; });
                else if (api == 69)
                    pick(k::ConsumerGroupDescribeResponse{}, [](auto& x) -> auto& { return x.groups; });
                else
                    pick(k::DeleteGroupsResponse{}, [](auto& x) -> auto& { return x.results; });
            });
            return 0;
        }
        case 16:
        {
            // Every shard's groups, one list.
            std::vector<uint32_t> all;
            for (uint32_t s = 0; s < m_shards; ++s)
                all.push_back(s);
            gather_whole(c, all, [this, v, corr, done](const std::shared_ptr<kconn>& cc,
                                                      std::map<uint32_t, std::string>& replies) {
                k::ListGroupsResponse resp;
                for (auto& [s, reply] : replies)
                {
                    k::ListGroupsResponse one;
                    if (!reply_body(reply, v, one))
                    {
                        server_of(cc)->close_conn(cc);
                        return;
                    }
                    if (!resp.error_code)
                        resp.error_code = one.error_code;
                    for (auto& g : one.groups)
                        resp.groups.push_back(g);
                }
                respond(cc, 16, v, corr, resp);
                done(cc);
            });
            return 0;
        }
        case 2:
        case 21:
        case 23:
        case 61:
        {
            // A request about partitions: asked whole of each shard that leads one, each partition answered by its own.
            std::vector<uint32_t> shards;
            const auto note = [&](std::string_view topic, int32_t index) {
                if (const uint32_t s = owner_shard(topic, index);
                    s != m_shard && std::find(shards.begin(), shards.end(), s) == shards.end())
                    shards.push_back(s);
            };
            if (api == 2)
            {
                k::ListOffsetsRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (const auto& t : q.topics)
                    for (const auto& p : t.partitions)
                        note(t.name, p.partition_index);
            }
            else if (api == 21)
            {
                k::DeleteRecordsRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (const auto& t : q.topics)
                    for (const auto& p : t.partitions)
                        note(t.name, p.partition_index);
            }
            else if (api == 23)
            {
                k::OffsetForLeaderEpochRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (const auto& t : q.topics)
                    for (const auto& p : t.partitions)
                        note(t.topic, p.partition);
            }
            else
            {
                k::DescribeProducersRequest q;
                if (!q.decode(r, v))
                    return -1;
                for (const auto& t : q.topics)
                    for (const int32_t p : t.partition_indexes)
                        note(t.name, p);
            }
            if (shards.empty())
                return -1;
            gather_whole(c, shards, [this, api, v, corr, done](const std::shared_ptr<kconn>& cc,
                                                               std::map<uint32_t, std::string>& replies) {
                const auto owner = [this](std::string_view t, int32_t i) { return owner_shard(t, i); };
                const auto merged = [&](auto resp, auto name, auto index) {
                    if (!pick_partitions(replies, m_shard, v, name, index, owner, resp))
                    {
                        server_of(cc)->close_conn(cc);
                        return;
                    }
                    respond(cc, api, v, corr, resp);
                    done(cc);
                };
                const auto by_name = [](const auto& t) { return std::string_view(t.name); };
                const auto by_index = [](const auto& p) { return p.partition_index; };
                if (api == 2)
                    merged(k::ListOffsetsResponse{}, by_name, by_index);
                else if (api == 21)
                    merged(k::DeleteRecordsResponse{}, by_name, by_index);
                else if (api == 23)
                    merged(k::OffsetForLeaderEpochResponse{}, [](const auto& t) { return std::string_view(t.topic); },
                           [](const auto& p) { return p.partition; });
                else
                    merged(k::DescribeProducersResponse{}, by_name, by_index);
            });
            return 0;
        }
        default:
            return -1;
    }
}

// ─── versions and metadata ──────────────────────────────────────────────────

bool stream_run::feature_range(std::string_view name, int16_t& min, int16_t& max, int16_t& now) const
{
    for (const auto& f : feature_table)
        if (f.name == name)
        {
            min = f.min;
            max = f.max;
            now = f.finalized;
            if (auto it = m_topics.broker().find("feature." + std::string(name)); it != m_topics.broker().end())
            {
                int16_t n = now;
                std::from_chars(it->second.data(), it->second.data() + it->second.size(), n);
                now = std::clamp(n, min, max);
            }
            return true;
        }
    return false;
}

bool stream_run::api_versions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ApiVersionsRequest q;
    k::ApiVersionsResponse resp;
    if (!q.decode(r, v))
        resp.error_code = err::invalid_request;
    else if (v >= 3)
    {
        c->software_name = std::string(q.client_software_name.substr(0, 128));
        c->software_version = std::string(q.client_software_version.substr(0, 128));
    }
    // KIP-1242 (v5): a client naming the cluster and the node it believes it reached is told to bootstrap again when
    // this is another one, as after an address now another cluster's.
    if (v >= 5 && !resp.error_code &&
        ((!q.cluster_id_null && q.cluster_id != m_cluster_id) || (q.node_id >= 0 && q.node_id != broker_id(m_shard))))
        resp.error_code = err::rebootstrap_required;
    for (const auto& s : served)
        resp.api_keys.push_back({s.key, s.min, s.max});
    // KIP-584's features, as a KRaft broker reports them (`kafka-features.sh describe` prints these), at the levels
    // UpdateFeatures set within what is served.
    for (const auto& f : feature_table)
    {
        resp.supported_features.push_back({f.name, f.min, f.max});
        int16_t min = 0, max = 0, now = 0;
        feature_range(f.name, min, max, now);
        // A feature finalized at 0 is left out, as Kafka leaves it out.
        if (now > 0)
            resp.finalized_features.push_back({f.name, now, now});
    }
    resp.finalized_features_epoch = 0;
    respond(c, k::ApiVersionsRequest::api_key, v, corr, resp);
    return true;
}

bool stream_run::metadata(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::MetadataRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::MetadataResponse resp;
    std::deque<std::string> keep_meta;
    const std::string host = advertised_host(*c);
    for (const auto& be : cluster_brokers(c.get()))
    {
        auto& b = resp.brokers.emplace_back();
        b.node_id = be.id;
        b.host = keep_meta.emplace_back(be.host);
        b.port = be.port;
        b.rack = keep_meta.emplace_back(be.rack);
        b.rack_null = be.rack.empty();
    }
    resp.cluster_id = m_cluster_id;
    resp.cluster_id_null = false;
    // The broker answering, not the controller's leader: every broker passes an administrative request on to the
    // controller (as Kafka's KRaft brokers name any live broker), and a client keeps the id it was told -- librdkafka
    // waits for that broker, and asks no new Metadata, until its request times out. Told the leader's, a client that
    // asked during or before a failover waited for a gone node for good.
    resp.controller_id = broker_id(0);
    resp.cluster_authorized_operations = INT32_MIN;
    const auto add = [&](const topic_meta& t) {
        auto& e = resp.topics.emplace_back();
        e.name = t.name;
        e.topic_id = t.id;
        e.is_internal = t.internal;
        e.topic_authorized_operations = INT32_MIN;
        for (size_t i = 0; i < t.owners.size(); ++i)
        {
            auto& p = e.partitions.emplace_back();
            p.partition_index = static_cast<int32_t>(i);
            p.leader_id = leader_broker(t.owners[i]);
            p.leader_epoch = epoch_of(t, i);
            for (const int32_t b : replicas_of(t, i))
                p.replica_nodes.push_back(leader_broker(b));
            for (const int32_t b : isr_of(t, i))
                p.isr_nodes.push_back(leader_broker(b));
        }
    };
    const bool all = v >= 1 ? q.topics_null : q.topics.empty();
    if (all)
    {
        // Only the topics the principal may describe, so tenants do not see each other's.
        for (const auto& [n, t] : m_topics.all())
            if (may(*c, acl_op::describe, acl_resource::topic, n))
                add(t);
    }
    else
        for (const auto& rt : q.topics)
        {
            const topic_meta* t = !rt.name_null && !rt.name.empty() ? m_topics.find(rt.name) : m_topics.find(rt.topic_id);
            const bool may_create = m_owner.get_auto_create() && (v < 4 || q.allow_auto_topic_creation) &&
                                    (may(*c, acl_op::create, acl_resource::topic, rt.name) ||
                                     may(*c, acl_op::create, acl_resource::cluster, "kafka-cluster"));
            if (!t && may_create && !rt.name_null && topic_store::name_refusal(rt.name).empty() && !topic_is_daemons(rt.name))
            {
                if (m_shard == 0)
                {
                    std::string why;
                    create_topic(rt.name, -1, {}, false, why);
                    t = m_topics.find(rt.name);
                }
                else if (auto* mgr = m_owner.get_runtime_manager())
                {
                    socketley::bytes::writer w(command_prefix);
                    w.u8(static_cast<uint8_t>(verb::topic_create));
                    w.bytes(rt.name);
                    w.u32(0);
                    w.bytes("");
                    mgr->requests().post(this, 0, shard_target(m_owner.get_name(), 0), w.take(), request_class::background);
                    auto& e = resp.topics.emplace_back();
                    e.error_code = err::leader_not_available;
                    e.name = rt.name;
                    continue;
                }
            }
            if (t && !may(*c, acl_op::describe, acl_resource::topic, t->name))
            {
                auto& e = resp.topics.emplace_back();
                e.error_code = err::topic_authorization_failed;
                e.name = rt.name;
                e.name_null = rt.name_null && v >= 12;
                e.topic_authorized_operations = INT32_MIN;
                continue;
            }
            if (!t)
            {
                auto& e = resp.topics.emplace_back();
                e.error_code = rt.name_null || rt.name.empty() ? err::unknown_topic_id : err::unknown_topic_or_partition;
                e.name = rt.name;
                e.name_null = rt.name_null && v >= 12;
                e.topic_id = rt.topic_id;
                e.topic_authorized_operations = INT32_MIN;
                continue;
            }
            add(*t);
        }
    respond(c, 3, v, corr, resp);
    return true;
}

// ─── produce ────────────────────────────────────────────────────────────────

struct produce_op
{
    std::weak_ptr<kconn> conn;
    int16_t version{0};
    int32_t correlation{0};
    k::ProduceResponse resp;
    int pending{0};
    // Answers of the shards leading partitions of it under --no-cluster, which `resp` points into.
    std::vector<std::shared_ptr<std::string>> keep;
};

std::shared_ptr<produce_op> stream_run::take_produce_op()
{
    // An op whose answer went out (the ring holds its only reference) is taken again with its answer's room.
    auto& slot = m_produce_ops[m_produce_op_at];
    m_produce_op_at = (m_produce_op_at + 1) % m_produce_ops.size();
    if (!slot || slot.use_count() != 1)
    {
        slot = std::make_shared<produce_op>();
        return slot;
    }
    produce_op& o = *slot;
    o.pending = 0;
    o.keep.clear();
    o.resp.throttle_time_ms = 0;
    o.resp.node_endpoints.clear();
    return slot;
}

uint32_t stream_run::park_durable()
{
    if (!m_durable_free.empty())
    {
        const uint32_t slot = m_durable_free.back();
        m_durable_free.pop_back();
        return slot;
    }
    m_durable_waits.emplace_back();
    return static_cast<uint32_t>(m_durable_waits.size() - 1);
}

int16_t stream_run::check_producer(partition& p, const seglog::batch_view& b, producer_entry::batch& dup, bool& is_dup)
{
    is_dup = false;
    if (b.producer_id < 0)
        return err::none;
    auto it = p.producers.find(b.producer_id);
    // A producer this partition has no state for starts where it says, so a restart that lost it fences no one.
    if (it == p.producers.end())
        return err::none;
    const producer_entry& e = it->second;
    if (b.producer_epoch < e.epoch)
        return err::invalid_producer_epoch;
    if (b.producer_epoch > e.epoch)
        return b.base_sequence == 0 ? err::none : err::out_of_order_sequence_number;
    const int32_t last = last_seq(b.base_sequence, b.last_offset_delta);
    for (const auto& x : e.recent)
        if (x.first_seq == b.base_sequence && x.last_seq == last)
        {
            dup = x;
            is_dup = true;
            return err::none;
        }
    // At its epoch with no batch yet (a marker raised it, KIP-890 part 2), the producer begins at sequence 0, as Kafka's
    // inSequence(NO_SEQUENCE, first) holds: a later batch taken first would leave the one before it refused for ever.
    if (e.recent.empty() ? b.base_sequence != 0 : b.base_sequence != next_seq(e.recent.back().last_seq))
        return err::out_of_order_sequence_number;
    return err::none;
}

void stream_run::note_producer(partition& p, const seglog::batch_view& b, int64_t base, int64_t last)
{
    if (b.producer_id < 0)
        return;
    if (p.producers.size() >= max_producers_per_partition && !p.producers.contains(b.producer_id))
        trim_producers(p);
    producer_entry& e = p.producers[b.producer_id];
    if (b.producer_epoch != e.epoch)
    {
        e.epoch = b.producer_epoch;
        e.recent.clear();
    }
    // A transactional batch: the producer's transaction here begins at the first of them.
    if (b.transactional())
    {
        if (e.txn_first < 0)
            e.txn_first = base;
        auto& open = p.txns[b.producer_id];
        open.epoch = b.producer_epoch;
        if (open.first < 0)
            open.first = base;
    }
    e.recent.push_back({b.base_sequence, last_seq(b.base_sequence, b.last_offset_delta), base, last});
    if (e.recent.size() > 5)
        e.recent.pop_front();
    e.last_ts = b.max_ts;
}

void stream_run::trim_producers(partition& p)
{
    // The quarter silent longest, none with a transaction open: one pass for many ids, so a flood of them pays for it.
    std::vector<std::pair<int64_t, int64_t>> by_age;
    by_age.reserve(p.producers.size());
    for (const auto& [pid, e] : p.producers)
        if (e.txn_first < 0 && !p.txns.contains(pid))
            by_age.emplace_back(e.last_ts, pid);
    const size_t drop = std::min(by_age.size(), p.producers.size() / 4);
    std::nth_element(by_age.begin(), by_age.begin() + static_cast<std::ptrdiff_t>(drop), by_age.end());
    for (size_t i = 0; i < drop; ++i)
        p.producers.erase(by_age[i].second);
}

bool stream_run::add_implicitly(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, std::string_view body,
                                const k::ProduceRequest& q)
{
    // The partitions led here whose first batch is transactional at an epoch their open transaction does not have.
    std::vector<std::pair<std::string, int32_t>> parts;
    int64_t pid = -1;
    int16_t epoch = -1;
    for (const auto& tq : q.topic_data)
    {
        const topic_meta* tm = v >= 13 ? m_topics.find(tq.topic_id) : m_topics.find(tq.name);
        // What the produce refuses anyway is not added.
        if (!tm || tm->internal || tm->configs.contains("mirror") || !may(*c, acl_op::write, acl_resource::topic, tm->name))
            continue;
        for (const auto& pq : tq.partition_data)
        {
            partition* part = local(tm->name, pq.index);
            if (!part || !part->leader || pq.records_null || pq.records.mem.size() < seglog::batch_header)
                continue;
            seglog::batch_view b;
            const char* why = nullptr;
            if (!seglog::batch_view::parse(pq.records.mem.data(), pq.records.mem.size(), b, why) ||
                !b.transactional() || b.control() || b.producer_id < 0)
                continue;
            if (const auto open = part->txns.find(b.producer_id);
                open != part->txns.end() && b.producer_epoch <= open->second.epoch)
                continue;
            // A batch of an epoch the producer has passed is fenced by the produce itself.
            if (const auto pe = part->producers.find(b.producer_id);
                pe != part->producers.end() && b.producer_epoch < pe->second.epoch)
                continue;
            if (pid >= 0 && (b.producer_id != pid || b.producer_epoch != epoch))
                continue;
            pid = b.producer_id;
            epoch = b.producer_epoch;
            parts.emplace_back(tm->name, pq.index);
        }
    }
    if (parts.empty())
        return false;
    const int32_t coord = coordinator_broker("__transaction_state", q.transactional_id);
    if (coord < 0)
        return false;
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::txn_add));
    w.bytes(q.transactional_id);
    w.u64(static_cast<uint64_t>(pid));
    w.u32(static_cast<uint16_t>(epoch));
    w.u32(static_cast<uint32_t>(parts.size()));
    for (const auto& [t, p] : parts)
    {
        w.bytes(t);
        w.u32(static_cast<uint32_t>(p));
    }
    w.u32(0);
    ++m_c.txn_implicit_adds;
    c->txn_adding = true;
    std::weak_ptr<kconn> weak = c;
    ask_broker(coord, w.take(), [this, alive = m_alive, weak, v, corr, body](bool ok, std::string_view a) {
        if (!*alive)
            return;
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        cc->txn_adding = false;
        k::reader rr(body);
        if (ok && a == "ok")
        {
            // Taken again from the bytes still held, now that every leader here has the transaction.
            m_txn_rerun = true;
            const bool now = produce(cc, v, corr, rr);
            m_txn_rerun = false;
            if (now)
                finish(cc);
            return;
        }
        // The coordinator could not be reached or is between ends: retriable as NOT_ENOUGH_REPLICAS, as Kafka maps a
        // verification it could not finish; a fenced producer is told so.
        int e = err::not_enough_replicas;
        if (ok && a.starts_with("error "))
            std::from_chars(a.data() + 6, a.data() + a.size(), e);
        switch (e)
        {
            case err::concurrent_transactions:
            case err::coordinator_not_available:
            case err::not_coordinator:
            case err::coordinator_load_in_progress:
                e = err::not_enough_replicas;
                break;
            case err::producer_fenced:
                e = err::invalid_producer_epoch;
                break;
            default:
                break;
        }
        k::ProduceRequest q2;
        k::ProduceResponse resp;
        if (q2.decode(rr, v))
            for (const auto& tq : q2.topic_data)
            {
                auto& tr = resp.responses.emplace_back();
                tr.name = tq.name;
                tr.topic_id = tq.topic_id;
                for (const auto& pq : tq.partition_data)
                {
                    auto& pr = tr.partition_responses.emplace_back();
                    pr.index = pq.index;
                    pr.error_code = static_cast<int16_t>(e);
                    pr.base_offset = -1;
                    pr.log_append_time_ms = -1;
                    pr.log_start_offset = -1;
                    pr.error_message_null = true;
                }
            }
        respond(cc, 0, v, corr, resp);
        finish(cc);
    });
    return true;
}

bool stream_run::produce(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    const std::string_view body = r.rest();
    k::ProduceRequest& q = m_produce_req;
    if (!q.decode(r, v))
        return bad_request(c);
    // KIP-890 part 2: a transactional Produce v12 adds its partitions to the transaction at the coordinator first.
    // acks=0 is not transactional (Kafka's producer refuses it with idempotence), so it never waits here.
    if (v >= 12 && !q.transactional_id_null && q.acks != 0 && !m_txn_rerun &&
        may(*c, acl_op::write, acl_resource::transactional_id, q.transactional_id) &&
        add_implicitly(c, v, corr, body, q))
        return false;
    auto op = take_produce_op();
    op->conn = c;
    op->version = v;
    op->correlation = corr;
    const bool acks0 = q.acks == 0;
    const bool acks_ok = q.acks == 0 || q.acks == 1 || q.acks == -1;
    std::string opened;
    // What a request's compressed batches may open to in all, on the loop: 256 times the bytes of records it sent, at
    // least 1 MiB and at most 64 MiB, so a few KiB of zstd cannot cost the shard 64 MiB of decoding, while data that
    // compresses well, as padded or repeated records do, opens as it does at Kafka.
    size_t sent = 0;
    for (const auto& tq : q.topic_data)
        for (const auto& pq : tq.partition_data)
            sent += pq.records_null ? 0 : pq.records.mem.size();
    size_t open_budget = std::min(seglog::open_limit, std::max<size_t>(1 << 20, sent * 256));
    const int64_t now = now_ms();
    // Under --no-cluster, the partitions other shards lead, by shard, in the order asked.
    std::map<uint32_t, std::vector<std::pair<size_t, size_t>>> relay;
    op->resp.responses.resize(q.topic_data.size());
    for (size_t ti = 0; ti < q.topic_data.size(); ++ti)
    {
        const auto& tq = q.topic_data[ti];
        auto& tr = op->resp.responses[ti];
        tr.name = tq.name;
        tr.topic_id = tq.topic_id;
        // From v13 a topic is named by its id (KIP-516); one no topic has is UNKNOWN_TOPIC_ID.
        const topic_meta* tm = v >= 13 ? m_topics.find(tq.topic_id) : m_topics.find(tq.name);
        tr.partition_responses.resize(tq.partition_data.size());
        for (size_t pi = 0; pi < tq.partition_data.size(); ++pi)
        {
            const auto& pq = tq.partition_data[pi];
            auto& pr = tr.partition_responses[pi];
            pr = {};
            pr.index = pq.index;
            pr.base_offset = -1;
            pr.log_append_time_ms = -1;
            pr.log_start_offset = -1;
            pr.error_message_null = true;
            partition* part = nullptr;
            int16_t e = err::none;
            if (!acks_ok)
                e = err::invalid_required_acks;
            else if (!q.transactional_id_null && !may(*c, acl_op::write, acl_resource::transactional_id, q.transactional_id))
                e = err::transactional_id_authorization_failed;
            else if (!tm || pq.index < 0 || static_cast<size_t>(pq.index) >= tm->owners.size())
                e = !tm && v >= 13 ? err::unknown_topic_id : err::unknown_topic_or_partition;
            else if (tm->internal || topic_is_daemons(tm->name) || !may(*c, acl_op::write, acl_resource::topic, tm->name))
                e = err::topic_authorization_failed;
            // A mirror takes only its source's records until `mirror promote`.
            else if (tm->configs.contains("mirror"))
            {
                e = err::policy_violation;
                pr.error_message = "the topic is a mirror, read-only until socketley <stream> mirror promote";
                pr.error_message_null = false;
            }
            // A read replica serves another cluster's records from the bucket and takes none.
            else if (tm->configs.contains("remote.readreplica"))
            {
                e = err::policy_violation;
                pr.error_message = "the topic is a read replica of another cluster's tiered topic, read-only";
                pr.error_message_null = false;
            }
            else if (!(part = local(tm->name, pq.index)) && m_one_broker)
            {
                relay[owner_shard(tm->name, pq.index)].emplace_back(ti, pi);
                continue;
            }
            else if (!part || !part->leader)
                e = err::not_leader_or_follower;
            // A replicated partition is written only while the node's lease holds: one cut off from the controller
            // stops before the controller leads it elsewhere.
            else if (m_clustered && replica_count(*tm, static_cast<size_t>(pq.index)) > 1 &&
                     wall::now_ms_coarse() > m_lease_until_ms)
                e = err::not_leader_or_follower;
            // acks=all with fewer in-sync replicas than min.insync.replicas is refused before it is written.
            else if (q.acks == -1 && replica_count(*tm, static_cast<size_t>(pq.index)) > 1 &&
                     static_cast<int64_t>(isr_count(*tm, static_cast<size_t>(pq.index))) < min_insync(*tm))
                e = err::not_enough_replicas;
            else if (part->log->offline())
                e = err::kafka_storage_error;
            else if (pq.records_null || pq.records.mem.size() < seglog::batch_header)
                e = err::corrupt_message;
            else if (std::string why = no_room_for(pq.records.mem.size()); !why.empty())
            {
                e = err::policy_violation;
                // Kept with the answer, which is encoded after this scope ends: error_message only views it.
                op->keep.push_back(std::make_shared<std::string>(std::move(why)));
                pr.error_message = *op->keep.back();
                pr.error_message_null = false;
            }
            if (e)
            {
                pr.error_code = e;
                count_error(0, e);
                continue;
            }
            int64_t ts_before = INT64_MAX, ts_after = 3600000;
            if (auto it = tm->configs.find("message.timestamp.before.max.ms"); it != tm->configs.end())
                std::from_chars(it->second.data(), it->second.data() + it->second.size(), ts_before);
            if (auto it = tm->configs.find("message.timestamp.after.max.ms"); it != tm->configs.end())
                std::from_chars(it->second.data(), it->second.data() + it->second.size(), ts_after);
            ts_before = std::max<int64_t>(0, ts_before);
            ts_after = std::max<int64_t>(0, ts_after);
            // Every batch checked before any is appended, so a partition takes all of a request's or none.
            const char* data = pq.records.mem.data();
            const size_t n = pq.records.mem.size();
            struct batch_at
            {
                size_t at;
                uint32_t len;
            };
            socketley::small_vector<batch_at, 8> batches;
            for (size_t at = 0; at < n;)
            {
                seglog::batch_view b;
                const char* why = nullptr;
                if (!seglog::batch_view::parse(data + at, n - at, b, why))
                {
                    e = err::corrupt_message;
                    pr.error_message = why;
                    break;
                }
                if (static_cast<int64_t>(b.size()) > max_message_bytes(*tm))
                {
                    e = err::message_too_large;
                    break;
                }
                if (b.record_count <= 0 || !b.crc_ok(data + at))
                {
                    e = err::corrupt_message;
                    break;
                }
                // A client writes no marker; a transactional batch only with its transactional id, and only where
                // its coordinator allowed the producer's transaction at this epoch (KIP-890 part 1: a produce that
                // comes after its transaction ended finds none and is refused, so no transaction hangs open).
                if (b.control())
                {
                    e = err::invalid_record;
                    pr.error_message = "a client sends no control batch";
                    break;
                }
                if (b.transactional())
                {
                    const auto open = part->txns.find(b.producer_id);
                    const auto seen = part->producers.find(b.producer_id);
                    if (q.transactional_id_null)
                        e = err::invalid_txn_state;
                    // An epoch a marker has passed is fenced, whether or not a transaction is open (KIP-890 part 2:
                    // the late write of an ended transaction).
                    else if (seen != part->producers.end() && b.producer_epoch < seen->second.epoch)
                        e = err::invalid_producer_epoch;
                    else if (open == part->txns.end())
                        e = err::invalid_txn_state;
                    else if (b.producer_epoch < open->second.epoch)
                        e = err::invalid_producer_epoch;
                    else if (b.producer_epoch > open->second.epoch)
                        e = err::invalid_txn_state;
                    if (e)
                        break;
                }
                // zstd came with Produce v7 (KIP-110), and a client asking in an older version cannot have sent it.
                if (b.compression() == seglog::codec::zstd && v < 7)
                {
                    e = err::unsupported_compression_type;
                    break;
                }
                // The records read whole, opened when compressed, as Kafka's validator reads them: their count, their
                // offset deltas running 0, 1, 2, and for a compacted topic a key on each, since the cleaner keeps the
                // newest record of each key and a record without one has no place in it.
                std::string_view records;
                const char* why_not = nullptr;
                // The request's compressed batches open within its budget together.
                const size_t cap = std::min(seglog::open_limit, open_budget);
                if (!seglog::open_records(data + at, b, opened, records, why_not, cap))
                {
                    e = err::corrupt_message;
                    pr.error_message = b.compression() != seglog::codec::none
                                           ? "the request's batches open to more than 256 times what it sent (at least 1 MiB, "
                                             "at most 64 MiB), or a batch does not open"
                                           : why_not;
                    break;
                }
                if (b.compression() != seglog::codec::none)
                    open_budget -= std::min(open_budget, records.size());
                bool keyless = false, in_order = true;
                int32_t delta = 0;
                // KIP-937: under CreateTime a record stamped further in the past than message.timestamp.before.max.ms
                // or further ahead than message.timestamp.after.max.ms (an hour) refuses its batch.
                const bool create_time = !log_append_time(*tm);
                int64_t bad_ts_index = -1;
                const int64_t now_wall = create_time ? now : 0;
                const int64_t ts_low = create_time ? now_wall - std::min(now_wall, ts_before) : 0;
                const int64_t ts_high = create_time && ts_after < INT64_MAX - now_wall ? now_wall + ts_after : INT64_MAX;
                int64_t newest_ts = INT64_MIN;
                const bool whole = seglog::for_each_record(data + at, b, [&](const seglog::record_view& rec) {
                    keyless |= rec.key_null;
                    newest_ts = std::max(newest_ts, rec.timestamp);
                    if (create_time && bad_ts_index < 0 && rec.timestamp >= 0 && (rec.timestamp < ts_low || rec.timestamp > ts_high))
                        bad_ts_index = delta;
                    in_order &= rec.offset - b.base_offset == delta++;
                }, records);
                if (!whole || records.empty())
                {
                    e = err::corrupt_message;
                    pr.error_message = "a record of the batch is cut off, or the batch holds another count of them";
                    break;
                }
                if (!in_order || b.last_offset_delta != b.record_count - 1)
                {
                    e = err::invalid_record;
                    pr.error_message = "the batch's offset deltas do not run from 0 to its last";
                    break;
                }
                if (compacted(*tm) && keyless)
                {
                    e = err::invalid_record;
                    pr.error_message = "a compacted topic takes only records with a key";
                    break;
                }
                // A validate=lua topic's records go by the stream script's on_produce first (Kafka has nothing like it;
                // the records are opened for it, so it is a topic's choice).
                if (auto vit = tm->configs.find("validate"); vit != tm->configs.end() && vit->second == "lua")
                {
                    std::string why_lua;
                    if (const int32_t refused = ask_on_produce(tm->name, data + at, b, records, why_lua); refused != -2)
                    {
                        e = err::invalid_record;
                        op->keep.push_back(std::make_shared<std::string>(
                            why_lua.empty() ? std::string("the stream's on_produce refused the batch") : why_lua));
                        pr.error_message = *op->keep.back();
                        if (refused >= 0)
                            pr.record_errors.push_back({refused, {}, true});
                        break;
                    }
                }
                if (bad_ts_index >= 0)
                {
                    e = err::invalid_timestamp;
                    pr.error_message = "a record's timestamp is outside message.timestamp.before.max.ms and "
                                       "message.timestamp.after.max.ms of now";
                    pr.record_errors.push_back({static_cast<int32_t>(bad_ts_index), {}, true});
                    break;
                }
                // The header's newest timestamp is its records' own, written so where a client said another, as
                // Kafka's validator does: retention, the time index and a producer's expiry all go by it.
                if (b.max_ts != newest_ts && !log_append_time(*tm))
                {
                    char* head = const_cast<char*>(data + at);
                    seglog::store_be64(head + 35, newest_ts);
                    seglog::reseal(head, b.size());
                }
                batches.push_back({at, static_cast<uint32_t>(b.size())});
                at += b.size();
            }
            if (!e)
                m_topic_bytes[tm->name].first += n;
            else
                count_error(0, e);
            int64_t wait_end = -1;
            bool first = true;
            for (const auto& [at, len] : batches)
            {
                if (e)
                    break;
                char* bp = const_cast<char*>(data + at);
                seglog::batch_view b;
                const char* why = nullptr;
                seglog::batch_view::parse(bp, len, b, why);
                producer_entry::batch dup{};
                bool is_dup = false;
                e = check_producer(*part, b, dup, is_dup);
                if (e)
                    break;
                int64_t base = 0, last = 0;
                if (is_dup)
                {
                    base = dup.base;
                    last = dup.last;
                    ++m_c.duplicates;
                }
                else
                {
                    seglog::log::appended ap;
                    // A topic whose compression.type names a codec keeps its batches in it, whatever the producer
                    // sent: the batch built again (Kafka recompresses the same way), so not written from c->in.
                    std::shared_ptr<std::string> repacked;
                    if (const seglog::codec want = built_codec(*tm);
                        want != seglog::codec::none || compression_is_uncompressed(*tm))
                        if (want != b.compression())
                            repacked = repack_batch(bp, b, want);
                    const bool ok = repacked ? part->log->append(repacked->data(), static_cast<uint32_t>(repacked->size()),
                                                                 0, now, log_append_time(*tm), repacked, ap)
                                  : acks0 ? part->log->append_copy(std::string(bp, len), now, ap)
                                          : part->log->append(bp, len, epoch_of(*tm, static_cast<size_t>(pq.index)), now,
                                                              log_append_time(*tm), c, ap);
                    if (!ok)
                    {
                        e = err::kafka_storage_error;
                        break;
                    }
                    base = ap.base;
                    last = ap.last;
                    note_producer(*part, b, base, last);
                    m_c.records_in += static_cast<uint64_t>(b.record_count);
                    ++m_c.batches_in;
                    m_c.bytes_in += len;
                    part->bytes_in += len;
                    part->bytes_in_total += len;
                    m_total_bytes += len;
                }
                if (first)
                {
                    pr.base_offset = base;
                    first = false;
                }
                wait_end = std::max(wait_end, last + 1);
            }
            pr.error_code = e;
            pr.error_message_null = pr.error_message.empty();
            pr.log_start_offset = part->log->start();
            if (log_append_time(*tm) && wait_end >= 0)
                pr.log_append_time_ms = now;
            if (wait_end < 0)
                continue;
            ++op->pending;
            const uint32_t slot = park_durable();
            {
                auto& w = m_durable_waits[slot];
                w.op = op;
                w.topic.assign(tm->name);
                w.index = pq.index;
                w.ti = static_cast<uint32_t>(ti);
                w.pi = static_cast<uint32_t>(pi);
                w.acks_all = q.acks == -1;
                w.wait_end = wait_end;
                w.deadline = now + std::max<int32_t>(q.timeout_ms, 1000);
            }
            // Both callbacks carry this and the slot only, which std::function holds without allocating.
            part->log->when_durable(wait_end, [this, slot](bool ok) {
                later([this, slot, ok] {
                    // The slot is handed back when this ends, so its topic stays readable until then.
                    struct release
                    {
                        stream_run* s;
                        uint32_t slot;
                        ~release() { s->m_durable_free.push_back(slot); }
                    } const rel{this, slot};
                    auto& w = m_durable_waits[slot];
                    const auto op = std::move(w.op);
                    const std::string& topic = w.topic;
                    const int32_t index = w.index;
                    const size_t ti = w.ti, pi = w.pi;
                    const bool acks_all = w.acks_all;
                    const int64_t wait_end = w.wait_end, deadline = w.deadline;
                    // The rest of the answer once this partition's part is settled: here, or when the in-sync
                    // replicas have the records (acks=all in a cluster).
                    const auto settle = [this, op, ti, pi](int16_t e) {
                        if (e)
                            op->resp.responses[ti].partition_responses[pi].error_code = e;
                        if (--op->pending > 0)
                            return;
                        auto cc = op->conn.lock();
                        if (!cc || cc->dead || op->version < 0)
                            return;
                        leader_hints(cc.get(), op->version, op->resp, op->keep);
                        respond(cc, 0, op->version, op->correlation, op->resp);
                        finish(cc);
                    };
                    if (!ok)
                    {
                        ++m_c.storage_errors;
                        op->resp.responses[ti].partition_responses[pi].error_code = err::kafka_storage_error;
                    }
                    else if (partition* p = local(topic, index))
                    {
                        wake_fetches(*p);
                        advance_hw(*p);
                        if (acks_all && p->hw >= 0 && p->hw < wait_end)
                        {
                            p->hw_waiters.push_back({wait_end, settle, deadline});
                            return;
                        }
                    }
                    if (op->pending > 1)
                    {
                        --op->pending;
                        return;
                    }
                    --op->pending;
                    auto cc = op->conn.lock();
                    if (!cc || cc->dead || op->version < 0)
                        return;
                    // A test's lost answer: the batches are durable, the client never hears so and sends them again.
                    if (!m_lose_prefix.empty() && topic.starts_with(m_lose_prefix) && ++m_produce_answers % 2 == 0)
                    {
                        server_of(cc)->close_conn(cc);
                        return;
                    }
                    leader_hints(cc.get(), op->version, op->resp, op->keep);
                    respond(cc, 0, op->version, op->correlation, op->resp);
                    finish(cc);
                });
            });
        }
    }
    // What other shards lead goes to them as a produce of its own, its records copied, their answers put in place.
    if (!relay.empty())
        ++m_c.relayed_requests;
    for (auto& [s, parts] : relay)
    {
        k::ProduceRequest sub;
        sub.transactional_id = q.transactional_id;
        sub.transactional_id_null = q.transactional_id_null;
        sub.acks = q.acks;
        sub.timeout_ms = q.timeout_ms;
        size_t last_ti = SIZE_MAX;
        for (const auto& [ti, pi] : parts)
        {
            if (ti != last_ti)
            {
                auto& t = sub.topic_data.emplace_back();
                t.name = q.topic_data[ti].name;
                t.topic_id = q.topic_data[ti].topic_id;
                last_ti = ti;
            }
            sub.topic_data.back().partition_data.push_back(q.topic_data[ti].partition_data[pi]);
            m_c.relayed_bytes += q.topic_data[ti].partition_data[pi].records.mem.size();
        }
        k::writer w;
        sub.encode(w, v);
        std::string frame = request_head(*c, 0, v, corr) + w.out();
        if (acks0)
        {
            sub_request(*c, s, std::move(frame), [](bool, std::string_view) {});
            continue;
        }
        ++op->pending;
        sub_request(*c, s, std::move(frame), [this, op, parts](bool ok, std::string_view reply) {
            auto keep = std::make_shared<std::string>(reply);
            op->keep.push_back(keep);
            k::ProduceResponse got;
            const bool read = ok && reply_body(*keep, op->version, got);
            size_t j = SIZE_MAX, at = 0, prev = SIZE_MAX;
            for (const auto& [ti, pi] : parts)
            {
                if (ti != prev)
                {
                    ++j;
                    at = 0;
                    prev = ti;
                }
                auto& pr = op->resp.responses[ti].partition_responses[pi];
                if (read && j < got.responses.size() && at < got.responses[j].partition_responses.size())
                    pr = got.responses[j].partition_responses[at];
                else
                    // Not known to be written or not, which a producer's retry settles, once with idempotence.
                    pr.error_code = err::request_timed_out;
                ++at;
            }
            if (--op->pending > 0)
                return;
            auto cc = op->conn.lock();
            if (!cc || cc->dead)
                return;
            leader_hints(cc.get(), op->version, op->resp, op->keep);
            respond(cc, 0, op->version, op->correlation, op->resp);
            finish(cc);
        });
    }
    // acks=0 is answered by nothing at all; its batches were copied, so the request's bytes may go now.
    if (acks0)
    {
        op->version = -1;
        return true;
    }
    if (op->pending == 0)
    {
        leader_hints(c.get(), v, op->resp, op->keep);
        respond(c, 0, v, corr, op->resp);
        return true;
    }
    return false;
}

// ─── fetch ──────────────────────────────────────────────────────────────────

size_t stream_run::fill_fetch(fetch_wait& w, k::FetchResponse& out)
{
    const k::FetchRequest& q = w.req;
    const int16_t v = w.version;
    out.responses.clear();
    // The request's names are views into its connection's bytes, read only while that connection lives.
    if (const auto alive = w.conn.lock(); !alive || alive->dead)
        return 0;
    int64_t remaining = v >= 3 && q.max_bytes > 0 ? q.max_bytes : INT32_MAX;
    size_t total = 0;
    w.has_error = false;
    out.responses.clear();
    // A follower of another node fetching as a replica: only a node signed in with the cluster's key is one.
    const int32_t replica = v >= 15 ? (q.replica_state_set ? q.replica_state.replica_id : -1) : q.replica_id;
    const auto asker = w.conn.lock();
    const bool from_replica = replica >= 0 && asker && asker->node_peer;
    const int64_t now_ms_ = wall::now_ms_coarse();
    for (uint32_t ti = 0; ti < q.topics.size(); ++ti)
    {
        const auto& t = q.topics[ti];
        auto& tr = out.responses.emplace_back();
        tr.topic = t.topic;
        tr.topic_id = t.topic_id;
        const topic_meta* tm = v >= 13 ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
        for (uint32_t pi = 0; pi < t.partitions.size(); ++pi)
        {
            const auto& fp = t.partitions[pi];
            auto& pd = tr.partitions.emplace_back();
            pd.partition_index = fp.partition;
            pd.high_watermark = -1;
            pd.last_stable_offset = -1;
            pd.log_start_offset = -1;
            pd.preferred_read_replica = -1;
            pd.aborted_transactions_null = q.isolation_level == 0;
            partition* p = tm ? local(tm->name, fp.partition) : nullptr;
            const auto cc = w.conn.lock();
            if (!tm || fp.partition < 0 || static_cast<size_t>(fp.partition) >= tm->owners.size())
                pd.error_code = v >= 13 ? err::unknown_topic_id : err::unknown_topic_or_partition;
            else if (!cc || (!cc->node_peer && !may(*cc, acl_op::read, acl_resource::topic, tm->name)))
                pd.error_code = err::topic_authorization_failed;
            else if (!p && w.remote && w.remote->contains({ti, pi}))
            {
                // Another shard leads it, and named where its records lie, which go from here by sendfile too.
                const part_got& g = w.remote->at({ti, pi});
                pd.error_code = g.error;
                if (pd.error_code)
                {
                    w.has_error = true;
                    continue;
                }
                pd.high_watermark = g.hw;
                pd.last_stable_offset = g.lso >= 0 ? g.lso : g.hw;
                pd.log_start_offset = g.start;
                if (q.isolation_level == 1)
                    for (const auto& [pid, first] : g.aborted)
                        pd.aborted_transactions.push_back({pid, first});
                if ((remaining <= 0 && total > 0) || g.fd < 0 || g.len == 0)
                    continue;
                pd.records.fd = g.fd;
                pd.records.pos = g.pos;
                pd.records.len = g.len;
                total += g.len;
                remaining -= g.len;
                continue;
            }
            else if (!p || !p->leader)
                pd.error_code = err::not_leader_or_follower;
            else if (v >= 9 && fp.current_leader_epoch >= 0 && fp.current_leader_epoch != epoch_of(*tm, static_cast<size_t>(fp.partition)))
                pd.error_code = fp.current_leader_epoch > epoch_of(*tm, static_cast<size_t>(fp.partition))
                                    ? err::unknown_leader_epoch
                                    : err::fenced_leader_epoch;
            else if (replica >= 0 && !from_replica)
                pd.error_code = err::cluster_authorization_failed;
            if (pd.error_code)
            {
                w.has_error = true;
                continue;
            }
            seglog::log& log = *p->log;
            if (from_replica)
            {
                // Where the follower's log and this one agree, when its last epoch says they went apart, or it asks
                // from past this log's end (records it wrote leading that never reached this one, so maybe of no
                // epoch it kept): told to cut back, or it would ask for them forever.
                if (v >= 12 && (fp.last_fetched_epoch >= 0 || fp.fetch_offset > log.end()))
                {
                    auto [ep, end] = fp.last_fetched_epoch >= 0 ? log.end_offset_for_epoch(fp.last_fetched_epoch)
                                                                : std::pair<int32_t, int64_t>{log.latest_epoch(), log.end()};
                    // No epoch of this log at or below its last: they agree at most up to where this log begins.
                    if (ep < 0)
                        end = log.start();
                    end = std::min(end, log.end());
                    if (ep != fp.last_fetched_epoch || end < fp.fetch_offset)
                    {
                        pd.diverging_epoch.epoch = ep;
                        pd.diverging_epoch.end_offset = end;
                        pd.diverging_epoch_set = true;
                        pd.high_watermark = p->hw >= 0 ? p->hw : log.high_watermark();
                        pd.log_start_offset = log.start();
                        continue;
                    }
                }
                // Its end is where it asks from; caught up when that reaches this log's.
                p->follower_leo[replica] = fp.fetch_offset;
                if (fp.fetch_offset >= log.high_watermark())
                    p->follower_caught_ms[replica] = now_ms_;
                advance_hw(*p);
            }
            pd.high_watermark = p->hw >= 0 ? p->hw : log.high_watermark();
            pd.last_stable_offset = stable_end(*p);
            pd.log_start_offset = log_start(*p);
            if (remaining <= 0 && total > 0)
                continue;
            int64_t cap = std::min<int64_t>(std::max(0, fp.partition_max_bytes), remaining > 0 ? remaining : 0);
            // leader.replication.throttled.rate: a throttled replica gets what the bucket holds, nothing while empty.
            bool throttled = false;
            if (from_replica)
                if (const double rate = throttle_rate("leader.replication.throttled.rate");
                    rate > 0 && replica_throttled(*tm, fp.partition, replica, broker_id(m_shard),
                                                  "leader.replication.throttled.replicas"))
                {
                    const double room = m_leader_throttle.room(now_ms_, rate);
                    if (room < 1)
                        continue;
                    cap = std::min<int64_t>(cap, static_cast<int64_t>(room));
                    throttled = true;
                }
            seglog::span s;
            switch (log.read(fp.fetch_offset, static_cast<uint32_t>(cap), s))
            {
                case seglog::read_status::out_of_range:
                    // Below the disk's start a tiered partition is read back from the bucket: from the cache now,
                    // or nothing yet and the fetch woken once the piece is on the disk.
                    if (m_tier && !from_replica && fp.fetch_offset < log.start())
                    {
                        const auto g = m_tier->read(tm->name, fp.partition, fp.fetch_offset, static_cast<uint32_t>(cap), s,
                                                    [this, alive = m_alive, name = tm->name, idx = fp.partition] {
                                                        if (*alive)
                                                            if (partition* q = local(name, idx))
                                                                wake_fetches(*q);
                                                    });
                        if (g == tier::got::ok)
                            break;
                        if (g == tier::got::pending)
                            continue;
                    }
                    pd.error_code = err::offset_out_of_range;
                    // A follower told where this log starts, so one behind it begins there.
                    if (from_replica)
                        pd.log_start_offset = log.start();
                    w.has_error = true;
                    continue;
                case seglog::read_status::offline:
                    pd.error_code = err::kafka_storage_error;
                    w.has_error = true;
                    continue;
                case seglog::read_status::ok:
                    break;
            }
            // A consumer reads up to the replicated high watermark, never what only the leader has; read_committed
            // up to the last stable offset, told which aborted transactions lie in what it gets.
            const int64_t limit = from_replica ? -1 : q.isolation_level == 1 ? stable_end(*p) : p->hw;
            if (limit >= 0 && s.len)
            {
                if (fp.fetch_offset >= limit)
                    s.len = 0;
                else if (seglog::span lim; log.read(limit, 1, lim) == seglog::read_status::ok && lim.fd == s.fd &&
                                           lim.len && lim.pos >= s.pos && lim.pos < s.pos + s.len)
                    s.len = static_cast<uint32_t>(lim.pos - s.pos);
            }
            if (q.isolation_level == 1 && s.len)
                for (const auto& a : p->aborted)
                    if (a.last >= fp.fetch_offset && a.first < limit)
                        pd.aborted_transactions.push_back({a.producer_id, a.first});
            if (s.len)
            {
                pd.records.fd = s.fd;
                pd.records.pos = s.pos;
                pd.records.len = s.len;
                total += s.len;
                remaining -= s.len;
                if (throttled)
                    m_leader_throttle.tokens -= s.len;
            }
        }
    }
    return total;
}

fetch_session::entry* fetch_session::find(std::string_view topic, int32_t partition)
{
    const auto t = at.find(topic);
    if (t == at.end())
        return nullptr;
    const auto p = t->second.find(partition);
    return p == t->second.end() ? nullptr : &parts[p->second];
}

void fetch_session::add(entry e)
{
    at[e.topic][e.partition] = static_cast<uint32_t>(parts.size());
    parts.push_back(std::move(e));
}

void fetch_session::rebuild(bool reshaped)
{
    // The places change only when partitions came or went: a fetch that names none anew keeps the table as it is.
    if (reshaped)
    {
        std::stable_sort(parts.begin(), parts.end(), [](const auto& a, const auto& b) { return a.topic < b.topic; });
        at.clear();
    }
    view.clear();
    std::unordered_map<int32_t, uint32_t>* of_topic = nullptr;
    for (uint32_t i = 0; i < parts.size(); ++i)
    {
        const auto& e = parts[i];
        if (view.empty() || view.back().topic != e.topic)
        {
            auto& t = view.emplace_back();
            t.topic = e.topic;
            t.topic_id = e.topic_id;
            if (reshaped)
                of_topic = &at[e.topic];
        }
        if (reshaped)
            (*of_topic)[e.partition] = i;
        auto& fp = view.back().partitions.emplace_back();
        fp.partition = e.partition;
        fp.fetch_offset = e.fetch_offset;
        fp.partition_max_bytes = e.max_bytes;
        fp.current_leader_epoch = e.current_leader_epoch;
    }
}

int16_t stream_run::open_fetch_session(fetch_wait& w)
{
    k::FetchRequest& q = w.req;
    const int16_t v = w.version;
    const int32_t sid = q.session_id, ep = q.session_epoch;
    const int64_t now = wall::now_ms_coarse();
    // A session unused for two minutes is let go (min.incremental.fetch.session.eviction.ms).
    std::erase_if(m_sessions, [&](const auto& kv) { return now - kv.second->last_used_ms > 120000; });
    // The partitions a request names taken into a session, each once, by the name and the id both, whichever it
    // gave; false when the session would hold more than it may.
    const auto take = [&](fetch_session& s, bool& reshaped) {
        for (const auto& t : q.topics)
        {
            const topic_meta* tm = v >= 13 ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
            const std::string_view name = tm ? std::string_view(tm->name) : t.topic;
            for (const auto& fp : t.partitions)
            {
                if (fetch_session::entry* known = s.find(name, fp.partition))
                {
                    known->fetch_offset = fp.fetch_offset;
                    known->max_bytes = fp.partition_max_bytes;
                    known->current_leader_epoch = fp.current_leader_epoch;
                    continue;
                }
                if (s.parts.size() >= max_session_partitions)
                    return false;
                fetch_session::entry e;
                e.topic = std::string(name);
                e.topic_id = tm ? tm->id : t.topic_id;
                e.partition = fp.partition;
                e.max_bytes = fp.partition_max_bytes;
                e.fetch_offset = fp.fetch_offset;
                e.current_leader_epoch = fp.current_leader_epoch;
                s.add(std::move(e));
                reshaped = true;
            }
        }
        return true;
    };
    bool make = false;
    if (sid == 0)
    {
        if (ep == -1)
            return err::none;   // a fetch without a session, as before KIP-227
        if (ep != 0)
            return err::invalid_fetch_session_epoch;
        make = true;
    }
    else if (ep == -1 || ep == 0)
    {
        // Closed by the client; a new one made in its place when the epoch is 0.
        m_sessions.erase(sid);
        if (ep == -1)
            return err::none;
        make = true;
    }
    if (make)
    {
        if (m_sessions.size() >= max_fetch_sessions)
        {
            // The least recently used gives way, as Kafka's cache evicts.
            auto oldest = m_sessions.begin();
            for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it)
                if (it->second->last_use < oldest->second->last_use)
                    oldest = it;
            m_sessions.erase(oldest);
        }
        auto s = std::make_shared<fetch_session>();
        do
        {
            uint32_t r = 0;
            socketley::random_bytes(reinterpret_cast<uint8_t*>(&r), sizeof r);
            s->id = static_cast<int32_t>(r & 0x7fffffffu);
        } while (s->id == 0 || m_sessions.contains(s->id));
        bool reshaped = false;
        if (!take(*s, reshaped))
            return err::invalid_request;
        s->last_used_ms = now;
        s->last_use = ++m_session_uses;
        s->rebuild();
        q.topics = s->view;
        m_sessions[s->id] = s;
        w.session = std::move(s);
        w.session_full = true;
        return err::none;
    }
    auto it = m_sessions.find(sid);
    if (it == m_sessions.end())
        return err::fetch_session_id_not_found;
    fetch_session& s = *it->second;
    if (s.epoch != ep)
        return err::invalid_fetch_session_epoch;
    // What the request names is added or brought up to date; what it forgets is let go.
    bool reshaped = false;
    if (!take(s, reshaped))
    {
        m_sessions.erase(it);
        return err::invalid_request;
    }
    std::vector<bool> gone;
    for (const auto& f : q.forgotten_topics_data)
    {
        const topic_meta* tm = v >= 13 ? m_topics.find(f.topic_id) : m_topics.find(f.topic);
        const std::string_view name = tm ? std::string_view(tm->name) : f.topic;
        for (const int32_t p : f.partitions)
            if (const fetch_session::entry* e = s.find(name, p))
            {
                gone.resize(s.parts.size());
                gone[static_cast<size_t>(e - s.parts.data())] = true;
            }
    }
    if (!gone.empty())
    {
        size_t kept = 0;
        for (size_t i = 0; i < s.parts.size(); ++i)
            if (i >= gone.size() || !gone[i])
            {
                if (kept != i)
                    s.parts[kept] = std::move(s.parts[i]);
                ++kept;
            }
        s.parts.resize(kept);
        reshaped = true;
    }
    s.last_used_ms = now;
    s.last_use = ++m_session_uses;
    s.rebuild(reshaped);
    q.topics = s.view;
    q.forgotten_topics_data.clear();
    w.session = it->second;
    w.session_full = false;
    return err::none;
}

namespace
{
bool leader_moved(int16_t e) { return e == err::not_leader_or_follower || e == err::fenced_leader_epoch; }
}   // namespace

void stream_run::leader_hints(const kconn* c, int16_t v, k::ProduceResponse& resp,
                              std::vector<std::shared_ptr<std::string>>& keep) const
{
    if (v < 10)
        return;
    std::set<int32_t> leaders;
    for (auto& tr : resp.responses)
    {
        const topic_meta* tm = v >= 13 ? m_topics.find(tr.topic_id) : m_topics.find(tr.name);
        for (auto& pr : tr.partition_responses)
            if (leader_moved(pr.error_code) && tm && pr.index >= 0 && static_cast<size_t>(pr.index) < tm->owners.size())
            {
                pr.current_leader.leader_id = leader_broker(tm->owners[static_cast<size_t>(pr.index)]);
                pr.current_leader.leader_epoch = epoch_of(*tm, static_cast<size_t>(pr.index));
                pr.current_leader_set = true;
                leaders.insert(pr.current_leader.leader_id);
            }
    }
    if (leaders.empty())
        return;
    for (const auto& b : cluster_brokers(c))
        if (leaders.contains(b.id))
        {
            auto& e = resp.node_endpoints.emplace_back();
            e.node_id = b.id;
            e.host = *keep.emplace_back(std::make_shared<std::string>(b.host));
            e.port = b.port;
            e.rack_null = b.rack.empty();
            if (!e.rack_null)
                e.rack = *keep.emplace_back(std::make_shared<std::string>(b.rack));
        }
}

void stream_run::leader_hints(const kconn* c, int16_t v, k::FetchResponse& resp,
                              std::vector<std::shared_ptr<std::string>>& keep) const
{
    if (v < 12)
        return;
    std::set<int32_t> leaders;
    for (auto& tr : resp.responses)
    {
        const topic_meta* tm = v >= 13 ? m_topics.find(tr.topic_id) : m_topics.find(tr.topic);
        for (auto& pd : tr.partitions)
            if (leader_moved(pd.error_code) && tm && pd.partition_index >= 0 &&
                static_cast<size_t>(pd.partition_index) < tm->owners.size())
            {
                pd.current_leader.leader_id = leader_broker(tm->owners[static_cast<size_t>(pd.partition_index)]);
                pd.current_leader.leader_epoch = epoch_of(*tm, static_cast<size_t>(pd.partition_index));
                pd.current_leader_set = true;
                leaders.insert(pd.current_leader.leader_id);
            }
    }
    if (v < 16 || leaders.empty())
        return;
    for (const auto& b : cluster_brokers(c))
        if (leaders.contains(b.id))
        {
            auto& e = resp.node_endpoints.emplace_back();
            e.node_id = b.id;
            e.host = *keep.emplace_back(std::make_shared<std::string>(b.host));
            e.port = b.port;
            e.rack_null = b.rack.empty();
            if (!e.rack_null)
                e.rack = *keep.emplace_back(std::make_shared<std::string>(b.rack));
        }
}

void stream_run::close_fetch_answer(fetch_wait& w, k::FetchResponse& resp)
{
    leader_hints(w.conn.lock().get(), w.version, resp, w.keep);
    // Every answer to a fetch passes here: its errors and bytes counted by topic before a session trims it.
    for (const auto& tr : resp.responses)
    {
        std::string name(tr.topic);
        if (name.empty())
            if (const topic_meta* tm = m_topics.find(tr.topic_id))
                name = tm->name;
        uint64_t bytes = 0;
        for (const auto& pd : tr.partitions)
        {
            count_error(1, pd.error_code);
            bytes += pd.records.size();
        }
        if (bytes)
            m_topic_bytes[name].second += bytes;
    }
    if (!w.session)
        return;
    fetch_session& s = *w.session;
    resp.session_id = s.id;
    s.epoch = s.epoch == INT32_MAX ? 1 : s.epoch + 1;
    s.last_used_ms = wall::now_ms_coarse();
    s.last_use = ++m_session_uses;
    for (auto& tr : resp.responses)
    {
        std::string name(tr.topic);
        if (name.empty())
            if (const topic_meta* tm = m_topics.find(tr.topic_id))
                name = tm->name;
        const auto of_topic = s.at.find(name);
        std::erase_if(tr.partitions, [&](const k::FetchResponse::PartitionData& pd) {
            fetch_session::entry* at = nullptr;
            if (of_topic != s.at.end())
                if (const auto i = of_topic->second.find(pd.partition_index); i != of_topic->second.end())
                    at = &s.parts[i->second];
            const bool changed = !at || pd.error_code != 0 || pd.records.len > 0 || !pd.records.mem.empty() ||
                                 at->hw != pd.high_watermark || at->start != pd.log_start_offset;
            if (at)
            {
                at->hw = pd.high_watermark;
                at->start = pd.log_start_offset;
            }
            return !w.session_full && !changed;
        });
    }
    if (!w.session_full)
        std::erase_if(resp.responses, [](const auto& tr) { return tr.partitions.empty(); });
}

void stream_run::answer_fetch(const std::shared_ptr<fetch_wait>& w)
{
    if (w->done)
        return;
    w->done = true;
    auto c = w->conn.lock();
    if (!c || c->dead)
        return;
    k::FetchResponse resp;
    fill_fetch(*w, resp);
    close_fetch_answer(*w, resp);
    respond(c, 1, w->version, w->correlation, resp);
    finish(c);
}

void stream_run::wake_fetches(partition& p)
{
    wake_consumes(p);
    if (m_nats)
        m_nats->appended(p);
    if (m_amqp)
        m_amqp->appended(p);
    for (auto& weak : p.waiting)
        if (auto w = weak.lock(); w && !w->done && !w->queued)
        {
            w->queued = true;
            m_fetch_wake.push_back(std::move(w));
        }
    p.waiting.clear();
}

bool stream_run::fetch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    auto w = std::make_shared<fetch_wait>();
    w->conn = c;
    w->version = v;
    w->correlation = corr;
    if (!w->req.decode(r, v))
        return bad_request(c);
    k::FetchResponse resp;
    if (const int16_t e = v >= 7 ? open_fetch_session(*w) : err::none; e != err::none)
    {
        resp.error_code = e;
        respond(c, 1, v, corr, resp);
        return true;
    }
    if (m_one_broker)
    {
        std::map<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>> by_shard;
        for (uint32_t ti = 0; ti < w->req.topics.size(); ++ti)
        {
            const auto& t = w->req.topics[ti];
            const topic_meta* tm = v >= 13 ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
            if (!tm || !may(*c, acl_op::read, acl_resource::topic, tm->name))
                continue;
            for (uint32_t pi = 0; pi < t.partitions.size(); ++pi)
                if (const int32_t idx = t.partitions[pi].partition;
                    idx >= 0 && static_cast<size_t>(idx) < tm->owners.size() && !local(tm->name, idx))
                    by_shard[owner_shard(tm->name, idx)].emplace_back(ti, pi);
        }
        if (!by_shard.empty())
            return fetch_across(w, std::move(by_shard));
    }
    const size_t got = fill_fetch(*w, resp);
    if (got >= static_cast<size_t>(std::max(0, w->req.min_bytes)) || w->req.max_wait_ms <= 0 || w->has_error)
    {
        close_fetch_answer(*w, resp);
        respond(c, 1, v, corr, resp);
        return true;
    }
    for (const auto& t : w->req.topics)
    {
        const topic_meta* tm = v >= 13 ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
        for (const auto& fp : t.partitions)
            if (partition* p = tm ? local(tm->name, fp.partition) : nullptr)
                p->waiting.push_back(w);
    }
    ++m_c.fetch_waits;
    std::weak_ptr<fetch_wait> weak = w;
    if (!m_io.after(std::chrono::milliseconds(w->req.max_wait_ms), [this, weak](int64_t) {
            if (auto ww = weak.lock())
                answer_fetch(ww);
        }))
    {
        close_fetch_answer(*w, resp);
        respond(c, 1, v, corr, resp);
        return true;
    }
    m_parked.push_back(w);
    return false;
}

// ─── fetch across shards (--no-cluster) ─────────────────────────────────────

bool stream_run::fetch_across(const std::shared_ptr<fetch_wait>& w,
                              std::map<uint32_t, std::vector<std::pair<uint32_t, uint32_t>>> by_shard)
{
    auto g = std::make_shared<fetch_gather>();
    g->w = w;
    w->remote = std::make_shared<std::map<std::pair<uint32_t, uint32_t>, part_got>>();
    g->by_shard = std::move(by_shard);
    g->pending = g->by_shard.size();
    // Bounded under the channel's own deadline for a parked request, which would otherwise answer first.
    g->deadline_ms = now_ms() + std::clamp<int64_t>(w->req.max_wait_ms, 0, 25000);
    m_fetch_gathers.insert(g);
    ++m_c.relayed_requests;
    for (const auto& [s, parts] : g->by_shard)
        ask_spans(g, s, 0);
    return false;
}

void stream_run::ask_spans(const std::shared_ptr<fetch_gather>& g, uint32_t s, int64_t wait_ms)
{
    const k::FetchRequest& q = g->w->req;
    const int16_t v = g->w->version;
    socketley::bytes::writer w(command_prefix);
    w.u8(static_cast<uint8_t>(verb::spans));
    w.u32(static_cast<uint32_t>(wait_ms));
    const auto& parts = g->by_shard[s];
    w.u32(static_cast<uint32_t>(parts.size()));
    w.u8(static_cast<uint8_t>(q.isolation_level == 1 ? 1 : 0));
    for (const auto& [ti, pi] : parts)
    {
        const auto& t = q.topics[ti];
        const topic_meta* tm = v >= 13 ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
        const auto& fp = t.partitions[pi];
        w.bytes(tm ? std::string_view(tm->name) : std::string_view());
        w.u32(static_cast<uint32_t>(fp.partition));
        w.u64(static_cast<uint64_t>(fp.fetch_offset));
        const int32_t cap = v >= 3 && q.max_bytes > 0 ? std::min(q.max_bytes, fp.partition_max_bytes) : fp.partition_max_bytes;
        w.u32(static_cast<uint32_t>(std::max(0, cap)));
    }
    const uint64_t cookie = m_next_cookie++;
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr || !mgr->requests().post(this, cookie, shard_target(m_owner.get_name(), s), w.take()))
    {
        std::weak_ptr<fetch_gather> weak = g;
        later([this, weak, s] {
            if (auto gg = weak.lock())
                took_spans(gg, s, {});
        });
        return;
    }
    m_span_asks.emplace(cookie, std::make_pair(std::weak_ptr<fetch_gather>(g), s));
}

int stream_run::foreign_fd(const std::string& path, uint64_t dev, uint64_t ino)
{
    if (auto it = m_foreign_fds.find(path); it != m_foreign_fds.end())
    {
        if (it->second.second == std::make_pair(dev, ino))
            return it->second.first;
        ::close(it->second.first);
        m_foreign_fds.erase(it);
    }
    // A compaction or retention since the leader read it gives the name another file, which is then not read.
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || static_cast<uint64_t>(st.st_dev) != dev || static_cast<uint64_t>(st.st_ino) != ino)
    {
        ::close(fd);
        return -1;
    }
    if (m_foreign_fds.size() >= 4096)
    {
        for (auto& [p, e] : m_foreign_fds)
            ::close(e.first);
        m_foreign_fds.clear();
    }
    m_foreign_fds.emplace(path, std::make_pair(fd, std::make_pair(dev, ino)));
    return fd;
}

void stream_run::took_spans(const std::shared_ptr<fetch_gather>& g, uint32_t s, std::string_view reply)
{
    const auto& parts = g->by_shard[s];
    socketley::bytes::reader r(reply);
    bool any = false;
    for (const auto& key : parts)
    {
        part_got got;
        uint32_t error = 0, len = 0;
        uint64_t hw = 0, start = 0, dev = 0, ino = 0, pos = 0;
        std::string path;
        uint64_t lso = 0;
        uint32_t naborted = 0;
        bool whole = r.u32(error) && r.u64(hw) && r.u64(start) && r.bytes(path, 4096) && r.u64(dev) && r.u64(ino) &&
                     r.u64(pos) && r.u32(len) && r.u64(lso) && r.u32(naborted) && naborted <= 100000;
        for (uint32_t i = 0; whole && i < naborted; ++i)
        {
            uint64_t pid = 0, first = 0;
            whole = r.u64(pid) && r.u64(first);
            got.aborted.emplace_back(static_cast<int64_t>(pid), static_cast<int64_t>(first));
        }
        got.lso = static_cast<int64_t>(lso);
        if (!whole)
        {
            // The shard did not answer, which the client takes as it takes a leader gone: it asks again.
            got.error = err::not_leader_or_follower;
            any = true;
        }
        else
        {
            got.error = static_cast<int16_t>(error);
            got.hw = static_cast<int64_t>(hw);
            got.start = static_cast<int64_t>(start);
            if (len && !path.empty())
                if (const int fd = foreign_fd(path, dev, ino); fd >= 0)
                {
                    got.fd = ::dup(fd);
                    got.pos = pos;
                    got.len = len;
                }
            any |= got.error != 0 || got.fd >= 0;
        }
        (*g->w->remote)[key] = std::move(got);
    }
    if (g->done)
        return;
    if (!g->second)
    {
        if (--g->pending == 0)
            gathered_once(g);
        return;
    }
    if (any)
        finish_gather(g);
}

void stream_run::gathered_once(const std::shared_ptr<fetch_gather>& g)
{
    const auto& w = g->w;
    k::FetchResponse probe;
    const size_t got = fill_fetch(*w, probe);
    const int64_t left = g->deadline_ms - now_ms();
    if (got >= static_cast<size_t>(std::max(0, w->req.min_bytes)) || w->req.max_wait_ms <= 0 || w->has_error || left <= 0)
        return finish_gather(g);
    // Nothing yet: this shard's partitions wait here, the others' at their leaders, and whichever has records first
    // answers the fetch.
    g->second = true;
    std::weak_ptr<fetch_gather> weak = g;
    auto lw = std::make_shared<fetch_wait>();
    lw->conn = w->conn;
    lw->on_wake = [this, weak] {
        if (auto gg = weak.lock())
            finish_gather(gg);
    };
    const int16_t v = w->version;
    for (const auto& t : w->req.topics)
    {
        const topic_meta* tm = v >= 13 ? m_topics.find(t.topic_id) : m_topics.find(t.topic);
        for (const auto& fp : t.partitions)
            if (partition* p = tm ? local(tm->name, fp.partition) : nullptr)
                p->waiting.push_back(lw);
    }
    g->local = lw;
    m_parked.push_back(lw);
    for (const auto& [s, parts] : g->by_shard)
        ask_spans(g, s, left);
    if (!m_io.after(std::chrono::milliseconds(left), [this, weak](int64_t) {
            if (auto gg = weak.lock())
                finish_gather(gg);
        }))
        finish_gather(g);
}

void stream_run::finish_gather(const std::shared_ptr<fetch_gather>& g)
{
    if (g->done)
        return;
    g->done = true;
    if (g->local)
        g->local->done = true;
    m_fetch_gathers.erase(g);
    auto c = g->w->conn.lock();
    if (!c || c->dead)
        return;
    k::FetchResponse resp;
    fill_fetch(*g->w, resp);
    for (const auto& [key, got] : *g->w->remote)
        if (got.fd >= 0)
            m_c.relayed_bytes += got.len;
    close_fetch_answer(*g->w, resp);
    respond(c, 1, g->w->version, g->w->correlation, resp);
    finish(c);
}

void stream_run::spans(uint64_t ticket, std::string_view payload)
{
    struct ask
    {
        std::string topic;
        int32_t partition;
        int64_t offset;
        uint32_t max_bytes;
    };
    auto asks = std::make_shared<std::vector<ask>>();
    socketley::bytes::reader r(payload);
    uint8_t verb_byte = 0;
    uint32_t wait_ms = 0, n = 0;
    const auto refuse = [&] {
        complete(ticket, {});
    };
    uint8_t committed_only = 0;
    if (!r.marker(command_prefix) || !r.u8(verb_byte) || !r.u32(wait_ms) || !r.u32(n) || n > 100000 ||
        !r.u8(committed_only))
        return refuse();
    for (uint32_t i = 0; i < n; ++i)
    {
        ask a;
        uint32_t part = 0, max = 0;
        uint64_t off = 0;
        if (!r.bytes(a.topic, 255) || !r.u32(part) || !r.u64(off) || !r.u32(max))
            return refuse();
        a.partition = static_cast<int32_t>(part);
        a.offset = static_cast<int64_t>(off);
        a.max_bytes = max;
        asks->push_back(std::move(a));
    }
    // Each partition read as a fetch reads it, the span named by the file it is in, as the kernel names it now.
    const auto answer = [this, ticket, asks, committed_only](bool only_if_any) {
        socketley::bytes::writer w;
        bool any = false;
        for (const auto& a : *asks)
        {
            int16_t error = 0;
            int64_t hw = -1, start = -1, lso = -1;
            std::vector<std::pair<int64_t, int64_t>> aborted_here;
            seglog::span sp;
            partition* p = local(a.topic, a.partition);
            if (!p)
                error = err::not_leader_or_follower;
            else
            {
                hw = readable_end(*p);
                lso = stable_end(*p);
                start = p->log->start();
                switch (p->log->read(a.offset, a.max_bytes, sp))
                {
                    case seglog::read_status::out_of_range: error = err::offset_out_of_range; break;
                    case seglog::read_status::offline: error = err::kafka_storage_error; break;
                    case seglog::read_status::ok: break;
                }
                // A consumer of another shard reads up to the replicated watermark too, read_committed to the
                // last stable offset.
                const int64_t limit = committed_only ? lso : p->hw;
                if (!error && sp.len && limit >= 0)
                {
                    if (a.offset >= limit)
                        sp.len = 0;
                    else if (seglog::span lim; p->log->read(limit, 1, lim) == seglog::read_status::ok && lim.fd == sp.fd &&
                                               lim.len && lim.pos >= sp.pos && lim.pos < sp.pos + sp.len)
                        sp.len = static_cast<uint32_t>(lim.pos - sp.pos);
                }
                if (committed_only && !error && sp.len)
                    for (const auto& ab : p->aborted)
                        if (ab.last >= a.offset && ab.first < limit)
                            aborted_here.emplace_back(ab.producer_id, ab.first);
            }
            std::string path;
            struct stat st{};
            if (!error && sp.len && sp.fd >= 0 && ::fstat(sp.fd, &st) == 0)
            {
                char buf[4096];
                const std::string link = "/proc/self/fd/" + std::to_string(sp.fd);
                const ssize_t got = ::readlink(link.c_str(), buf, sizeof buf - 1);
                if (got > 0 && !std::string_view(buf, static_cast<size_t>(got)).ends_with(" (deleted)"))
                    path.assign(buf, static_cast<size_t>(got));
            }
            if (path.empty())
                sp.len = 0;
            any |= error != 0 || sp.len > 0;
            w.u32(static_cast<uint16_t>(error));
            w.u64(static_cast<uint64_t>(hw));
            w.u64(static_cast<uint64_t>(start));
            w.bytes(path);
            w.u64(static_cast<uint64_t>(st.st_dev));
            w.u64(static_cast<uint64_t>(st.st_ino));
            w.u64(sp.pos);
            w.u32(sp.len);
            w.u64(static_cast<uint64_t>(lso));
            w.u32(static_cast<uint32_t>(aborted_here.size()));
            for (const auto& [pid, first] : aborted_here)
            {
                w.u64(static_cast<uint64_t>(pid));
                w.u64(static_cast<uint64_t>(first));
            }
        }
        if (only_if_any && !any)
            return false;
        complete(ticket, w.take());
        return true;
    };
    if (answer(wait_ms > 0))
        return;
    // Nothing yet: answered when records come to one of them, or empty at the end of the wait.
    auto fw = std::make_shared<fetch_wait>();
    std::weak_ptr<fetch_wait> weak = fw;
    fw->on_wake = [answer] { answer(false); };
    for (const auto& a : *asks)
        if (partition* p = local(a.topic, a.partition))
            p->waiting.push_back(fw);
    m_parked.push_back(fw);
    if (!m_io.after(std::chrono::milliseconds(std::min<uint32_t>(wait_ms, 25000)), [weak](int64_t) {
            if (auto f = weak.lock(); f && !f->done)
            {
                f->done = true;
                auto fn = std::move(f->on_wake);
                f->on_wake = nullptr;
                if (fn)
                    fn();
            }
        }))
    {
        fw->done = true;
        answer(false);
    }
}

// ─── offsets of a log ───────────────────────────────────────────────────────

bool stream_run::list_offsets(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ListOffsetsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ListOffsetsResponse resp;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.topics.emplace_back();
        tr.name = t.name;
        const topic_meta* tm = m_topics.find(t.name);
        for (const auto& pq : t.partitions)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition_index = pq.partition_index;
            pr.timestamp = -1;
            pr.offset = -1;
            pr.leader_epoch = -1;
            partition* p = tm ? local(tm->name, pq.partition_index) : nullptr;
            if (!tm || pq.partition_index < 0 || static_cast<size_t>(pq.partition_index) >= tm->owners.size())
            {
                pr.error_code = err::unknown_topic_or_partition;
                continue;
            }
            if (!may(*c, acl_op::describe, acl_resource::topic, tm->name))
            {
                pr.error_code = err::topic_authorization_failed;
                continue;
            }
            if (!p || !p->leader)
            {
                pr.error_code = err::not_leader_or_follower;
                continue;
            }
            const int32_t epoch = epoch_of(*tm, static_cast<size_t>(pq.partition_index));
            if (v >= 4 && pq.current_leader_epoch >= 0 && pq.current_leader_epoch != epoch)
            {
                pr.error_code = pq.current_leader_epoch > epoch ? err::unknown_leader_epoch : err::fenced_leader_epoch;
                continue;
            }
            seglog::log& log = *p->log;
            pr.leader_epoch = epoch;
            if (pq.timestamp == -1)
                pr.offset = q.isolation_level == 1 ? stable_end(*p) : readable_end(*p);
            else if (pq.timestamp == -2)
                pr.offset = log_start(*p);
            // KIP-405's earliest-local and KIP-1005's latest-tiered.
            else if (pq.timestamp == -4 && v >= 8)
                pr.offset = log.start();
            else if (pq.timestamp == -5 && v >= 9)
                pr.offset = m_tier ? m_tier->remote_last(tm->name, pq.partition_index) : -1;
            // KIP-1023's earliest pending upload: the first offset not yet in the bucket, of a tiered topic only.
            else if (pq.timestamp == -6 && v >= 11)
            {
                if (!m_tier || !tiered(*tm))
                    pr.offset = -1;
                else if (const int64_t last = m_tier->remote_last(tm->name, pq.partition_index); last >= 0)
                    pr.offset = std::max(last + 1, log.start());
                else
                    pr.offset = log.start();
            }
            else if (pq.timestamp == -3)
            {
                const auto [ts, off] = log.max_timestamp();
                pr.timestamp = ts;
                pr.offset = off;
            }
            else if (pq.timestamp >= 0)
            {
                // A time before the disk's records is looked for in the bucket's segments first.
                const int64_t remote = m_tier ? m_tier->offset_for_time(tm->name, pq.partition_index, pq.timestamp) : -1;
                const int64_t off = remote >= 0 && remote < log.start() ? remote : log.offset_for_time(pq.timestamp);
                if (off < readable_end(*p))
                {
                    pr.offset = off;
                    pr.timestamp = pq.timestamp;
                }
                else
                    pr.leader_epoch = -1;
            }
            else
                pr.error_code = err::invalid_request;
        }
    }
    respond(c, 2, v, corr, resp);
    return true;
}

bool stream_run::offset_for_leader_epoch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::OffsetForLeaderEpochRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::OffsetForLeaderEpochResponse resp;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.topics.emplace_back();
        tr.topic = t.topic;
        const topic_meta* tm = m_topics.find(t.topic);
        // Kafka asks DESCRIBE of a consumer; a topic the client may not describe is answered as one it may not see.
        const bool allowed = tm && (c->node_peer || may(*c, acl_op::describe, acl_resource::topic, tm->name));
        for (const auto& pq : t.partitions)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition = pq.partition;
            pr.leader_epoch = -1;
            pr.end_offset = -1;
            partition* p = tm ? local(tm->name, pq.partition) : nullptr;
            if (tm && !allowed)
                pr.error_code = err::topic_authorization_failed;
            else if (!tm || pq.partition < 0 || static_cast<size_t>(pq.partition) >= tm->owners.size())
                pr.error_code = err::unknown_topic_or_partition;
            else if (!p || !p->leader)
                pr.error_code = err::not_leader_or_follower;
            else if (const int32_t epoch = epoch_of(*tm, static_cast<size_t>(pq.partition));
                     pq.current_leader_epoch >= 0 && pq.current_leader_epoch != epoch)
                pr.error_code = pq.current_leader_epoch > epoch ? err::unknown_leader_epoch : err::fenced_leader_epoch;
            else if (pq.leader_epoch >= 0)
            {
                // The largest epoch of this log at or below the one asked and where it ends (KIP-320), from the
                // epochs the log keeps; a log that has none yet is one epoch, 0, to its end.
                const auto [ep, end] = p->log->end_offset_for_epoch(pq.leader_epoch);
                if (ep >= 0)
                {
                    pr.leader_epoch = ep;
                    pr.end_offset = end;
                }
                else if (p->log->latest_epoch() < 0)
                {
                    pr.leader_epoch = 0;
                    pr.end_offset = p->log->end();
                }
            }
        }
    }
    respond(c, 23, v, corr, resp);
    return true;
}

// ─── groups ─────────────────────────────────────────────────────────────────

bool stream_run::find_coordinator(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::FindCoordinatorRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::FindCoordinatorResponse resp;
    const std::string host = advertised_host(*c);
    const auto brokers = m_clustered ? cluster_brokers(c.get()) : std::vector<broker_entry>{};
    std::deque<std::string> keep_hosts;
    const auto one = [&](std::string_view key, int16_t& e, int32_t& node, std::string_view& h, int32_t& port,
                         std::string_view& msg, bool& msg_null) {
        msg_null = true;
        if (q.key_type != 0 && q.key_type != 1 && (q.key_type != 2 || v < 6))
        {
            e = err::invalid_request;
            msg = v >= 6 ? "a coordinator of groups (0), transactions (1) or share-partitions (2)"
                         : "a coordinator of groups (0) or transactions (1)";
            msg_null = false;
            node = -1;
            port = -1;
            return;
        }
        // A share-partition's state (KIP-932, v6): its key "group:topicId:partition", the topic by its id, placed on
        // __share_group_state by the state's own key, as the share-partition's leader writes it.
        std::string share_state;
        if (q.key_type == 2)
        {
            const size_t c2 = key.rfind(':');
            const size_t c1 = c2 == std::string_view::npos || c2 == 0 ? std::string_view::npos : key.rfind(':', c2 - 1);
            int32_t p = -1;
            const std::string_view pt = c2 == std::string_view::npos ? std::string_view() : key.substr(c2 + 1);
            const bool p_ok = !pt.empty() && std::from_chars(pt.data(), pt.data() + pt.size(), p).ec == std::errc() &&
                              p >= 0;
            const topic_meta* tm = nullptr;
            if (c1 != std::string_view::npos && p_ok)
                for (const auto& [n, t] : m_topics.all())
                    if (topic_store::id_base64(t.id) == key.substr(c1 + 1, c2 - c1 - 1))
                        tm = &t;
            if (!tm || c1 == 0)
            {
                e = err::invalid_request;
                msg = "a share-partition's key is group:topicId:partition, of a topic that exists";
                msg_null = false;
                node = -1;
                port = -1;
                return;
            }
            share_state = share::state_key(key.substr(0, c1), tm->name, p);
            key = share_state;
            if (!m_topics.find("__share_group_state"))
            {
                e = err::coordinator_not_available;
                node = -1;
                port = -1;
                return;
            }
        }
        const char* topic = q.key_type == 2   ? "__share_group_state"
                            : q.key_type == 1 ? "__transaction_state"
                                              : "__consumer_offsets";
        if (q.key_type == 1)
        {
            if (!may(*c, acl_op::describe, acl_resource::transactional_id, key))
            {
                e = err::transactional_id_authorization_failed;
                node = -1;
                port = -1;
                return;
            }
            // The topic made on first use; the client asks again meanwhile.
            if (!m_topics.find(topic))
            {
                ensure_txn_topic([](bool) {});
                e = err::coordinator_not_available;
                node = -1;
                port = -1;
                return;
            }
        }
        // In a cluster, or for a transaction or a share-partition: the broker leading the key's partition of the
        // internal topic.
        if (m_clustered || q.key_type == 1 || q.key_type == 2)
        {
            const int32_t b = coordinator_broker(topic, key);
            if (!m_clustered)
            {
                const uint32_t s = shard_of_broker(b) % std::max<uint32_t>(1, m_shards);
                node = b < 0 ? -1 : broker_id(s);
                h = host;
                port = b < 0 ? -1 : broker_port(s);
                if (b < 0)
                    e = err::coordinator_not_available;
                return;
            }
            node = -1;
            port = -1;
            for (const auto& be : brokers)
                if (be.id == b)
                {
                    node = be.id;
                    h = keep_hosts.emplace_back(be.host);
                    port = be.port;
                }
            if (node < 0)
            {
                e = err::coordinator_not_available;
                msg = "the cluster's coordinators are not placed yet";
                msg_null = false;
            }
            return;
        }
        const uint32_t s = coordinator_shard(key);
        node = broker_id(s);
        h = host;
        port = broker_port(s);
    };
    if (v >= 4)
        for (const auto& key : q.coordinator_keys)
        {
            auto& co = resp.coordinators.emplace_back();
            co.key = key;
            one(key, co.error_code, co.node_id, co.host, co.port, co.error_message, co.error_message_null);
        }
    else
        one(q.key, resp.error_code, resp.node_id, resp.host, resp.port, resp.error_message, resp.error_message_null);
    respond(c, 10, v, corr, resp);
    return true;
}

bool stream_run::join_group(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::JoinGroupRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    if (coordinator_shard(q.group_id) != m_shard || !may(*c, acl_op::read, acl_resource::group, q.group_id))
    {
        k::JoinGroupResponse resp;
        resp.error_code = coordinator_shard(q.group_id) != m_shard ? err::not_coordinator : err::group_authorization_failed;
        resp.generation_id = -1;
        resp.member_id = q.member_id;
        resp.protocol_name_null = v >= 7;
        respond(c, 11, v, corr, resp);
        return true;
    }
    join_request jr;
    jr.group = std::string(q.group_id);
    jr.member_id = std::string(q.member_id);
    if (!q.group_instance_id_null)
        jr.instance_id = std::string(q.group_instance_id);
    jr.client_id = c->client_id;
    jr.client_host = peer_text(c->peer);
    jr.protocol_type = std::string(q.protocol_type);
    jr.session_timeout_ms = q.session_timeout_ms;
    jr.rebalance_timeout_ms = v >= 1 ? q.rebalance_timeout_ms : q.session_timeout_ms;
    for (const auto& p : q.protocols)
        jr.protocols.push_back({std::string(p.name), std::string(p.metadata)});
    jr.require_known_member = v >= 4;
    std::weak_ptr<kconn> weak = c;
    m_groups.join(now_ms(), jr, [this, weak, v, corr](const join_reply& rep) {
        later([this, weak, v, corr, rep] {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            k::JoinGroupResponse resp;
            resp.error_code = rep.error;
            resp.generation_id = rep.error ? -1 : rep.generation;
            resp.protocol_type = rep.protocol_type;
            resp.protocol_type_null = rep.protocol_type.empty();
            resp.protocol_name = rep.protocol_name;
            resp.protocol_name_null = rep.protocol_name.empty() && v >= 7;
            resp.leader = rep.leader;
            resp.member_id = rep.member_id;
            for (size_t i = 0; i < rep.members.size(); ++i)
            {
                auto& m = resp.members.emplace_back();
                m.member_id = rep.members[i].first;
                m.metadata = rep.members[i].second;
                m.group_instance_id = rep.member_instances[i];
                m.group_instance_id_null = rep.member_instances[i].empty();
            }
            respond(cc, 11, v, corr, resp);
            finish(cc);
        });
    });
    return false;
}

bool stream_run::sync_group(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::SyncGroupRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    if (coordinator_shard(q.group_id) != m_shard || !may(*c, acl_op::read, acl_resource::group, q.group_id))
    {
        k::SyncGroupResponse resp;
        resp.error_code = coordinator_shard(q.group_id) != m_shard ? err::not_coordinator : err::group_authorization_failed;
        resp.protocol_type_null = resp.protocol_name_null = true;
        respond(c, 14, v, corr, resp);
        return true;
    }
    std::vector<std::pair<std::string, std::string>> assignments;
    for (const auto& a : q.assignments)
        assignments.emplace_back(std::string(a.member_id), std::string(a.assignment));
    std::weak_ptr<kconn> weak = c;
    m_groups.sync(now_ms(), q.group_id, q.generation_id, q.member_id, q.protocol_type_null ? "" : q.protocol_type,
                  q.protocol_name_null ? "" : q.protocol_name, assignments, [this, weak, v, corr](const sync_reply& rep) {
                      later([this, weak, v, corr, rep] {
                          auto cc = weak.lock();
                          if (!cc || cc->dead)
                              return;
                          k::SyncGroupResponse resp;
                          resp.error_code = rep.error;
                          resp.protocol_type = rep.protocol_type;
                          resp.protocol_type_null = rep.protocol_type.empty();
                          resp.protocol_name = rep.protocol_name;
                          resp.protocol_name_null = rep.protocol_name.empty();
                          resp.assignment = rep.assignment;
                          respond(cc, 14, v, corr, resp);
                          finish(cc);
                      });
                  });
    return false;
}

bool stream_run::heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::HeartbeatRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::HeartbeatResponse resp;
    resp.error_code = coordinator_shard(q.group_id) != m_shard
                          ? err::not_coordinator
                      : !may(*c, acl_op::read, acl_resource::group, q.group_id)
                          ? err::group_authorization_failed
                          : m_groups.heartbeat(now_ms(), q.group_id, q.generation_id, q.member_id);
    respond(c, 12, v, corr, resp);
    return true;
}

bool stream_run::leave_group(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::LeaveGroupRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::LeaveGroupResponse resp;
    // Leaving takes the same right as joining: without it a stranger could put any member it can name out of a group.
    if (coordinator_shard(q.group_id) != m_shard || !may(*c, acl_op::read, acl_resource::group, q.group_id))
    {
        resp.error_code = coordinator_shard(q.group_id) != m_shard ? err::not_coordinator : err::group_authorization_failed;
        respond(c, 13, v, corr, resp);
        return true;
    }
    std::vector<std::string> ids, instances;
    if (v <= 2)
        ids.emplace_back(q.member_id);
    else
        for (const auto& m : q.members)
        {
            ids.emplace_back(m.member_id);
            instances.emplace_back(m.group_instance_id_null ? std::string_view() : m.group_instance_id);
        }
    const std::vector<int16_t> errs = m_groups.leave(now_ms(), q.group_id, ids, instances);
    if (v <= 2)
        resp.error_code = errs.empty() ? err::unknown_member_id : errs[0];
    else
        for (size_t i = 0; i < q.members.size(); ++i)
        {
            auto& m = resp.members.emplace_back();
            m.member_id = q.members[i].member_id;
            m.group_instance_id = q.members[i].group_instance_id;
            m.group_instance_id_null = q.members[i].group_instance_id_null;
            m.error_code = errs[i];
        }
    respond(c, 13, v, corr, resp);
    return true;
}

namespace
{
struct commit_op
{
    std::weak_ptr<kconn> conn;
    int16_t version{0};
    int32_t correlation{0};
    k::OffsetCommitResponse resp;
    std::string group;
    std::vector<std::tuple<std::string, int32_t, committed>> entries;
};
}   // namespace

bool stream_run::offset_commit(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::OffsetCommitRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto op = std::make_shared<commit_op>();
    op->conn = c;
    op->version = v;
    op->correlation = corr;
    op->group = std::string(q.group_id);
    const int32_t gen = v >= 1 ? q.generation_id_or_member_epoch : -1;
    int16_t e = coordinator_shard(q.group_id) != m_shard ? err::not_coordinator
                : !may(*c, acl_op::read, acl_resource::group, q.group_id)
                    ? err::group_authorization_failed
                    : m_groups.may_commit(q.group_id, gen, v >= 1 ? q.member_id : "", v);
    const int64_t now = now_ms();
    std::vector<std::pair<std::string, std::string>> records;
    for (const auto& t : q.topics)
    {
        auto& tr = op->resp.topics.emplace_back();
        tr.name = t.name;
        tr.topic_id = t.topic_id;
        // From v10 a topic is named by its id (KIP-848); one no topic has is UNKNOWN_TOPIC_ID.
        const topic_meta* tm = v >= 10 ? m_topics.find(t.topic_id) : m_topics.find(t.name);
        for (const auto& p : t.partitions)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition_index = p.partition_index;
            pr.error_code = e;
            if (e)
                continue;
            if (!tm || p.partition_index < 0 || static_cast<size_t>(p.partition_index) >= tm->owners.size())
            {
                pr.error_code = !tm && v >= 10 ? err::unknown_topic_id : err::unknown_topic_or_partition;
                continue;
            }
            if (!may(*c, acl_op::read, acl_resource::topic, tm->name))
            {
                pr.error_code = err::topic_authorization_failed;
                continue;
            }
            if (!p.committed_metadata_null && p.committed_metadata.size() > 4096)
            {
                pr.error_code = err::offset_metadata_too_large;
                continue;
            }
            committed cm;
            cm.offset = p.committed_offset;
            cm.leader_epoch = v >= 6 ? p.committed_leader_epoch : -1;
            cm.metadata = p.committed_metadata_null ? std::string() : std::string(p.committed_metadata);
            cm.commit_ms = now;
            records.emplace_back(offset_key(q.group_id, tm->name, p.partition_index),
                                 offset_value(cm.offset, cm.leader_epoch, cm.metadata, now));
            op->entries.emplace_back(tm->name, p.partition_index, std::move(cm));
        }
    }
    if (records.empty())
    {
        respond(c, 8, v, corr, op->resp);
        return true;
    }
    persist_offsets(std::move(records), [this, op](bool ok) {
        later([this, op, ok] {
            if (ok)
                for (const auto& [t, p, cm] : op->entries)
                {
                    m_groups.apply_commit(op->group, t, p, cm);
                    ++m_c.offset_commits;
                }
            else
                for (auto& t : op->resp.topics)
                    for (auto& p : t.partitions)
                        if (!p.error_code)
                            p.error_code = err::coordinator_not_available;
            auto cc = op->conn.lock();
            if (!cc || cc->dead)
                return;
            respond(cc, 8, op->version, op->correlation, op->resp);
            finish(cc);
        });
    });
    return false;
}

bool stream_run::offset_fetch(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::OffsetFetchRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::OffsetFetchResponse resp;
    // One group's offsets, of the topics asked or all of them, into `topics`; the group's error.
    const auto one = [&](std::string_view gid, std::string_view member, int32_t epoch, bool all, const auto& asked,
                         auto& topics) -> int16_t {
        if (coordinator_shard(gid) != m_shard)
            return err::not_coordinator;
        if (!may(*c, acl_op::describe, acl_resource::group, gid))
            return err::group_authorization_failed;
        if (!member.empty())
            if (const int16_t e = m_groups.may_fetch(gid, member, epoch); e != err::none)
                return e;
        const group* g = m_groups.find(gid);
        // A partition this group holds a transaction's offset for whose marker is not yet written: a client asking for
        // stable offsets (RequireStable, librdkafka's read_committed) is told so and asks again, as Kafka tells it,
        // rather than given the offset from before a transaction its EndTxn was already answered for.
        const auto unstable = [&](std::string_view topic, int32_t p) {
            if (!q.require_stable)
                return false;
            for (const auto& [pid, held] : m_txn_offsets)
                for (const txn_offset& o : held)
                    if (o.partition == p && o.group == gid && o.topic == topic)
                        return true;
            return false;
        };
        const auto entry = [&](std::string_view topic, int32_t p, auto& out) {
            out.partition_index = p;
            out.committed_offset = -1;
            out.committed_leader_epoch = -1;
            out.metadata_null = false;
            if (unstable(topic, p))
            {
                out.error_code = err::unstable_offset_commit;
                return;
            }
            if (!g)
                return;
            auto t = g->offsets.find(std::string(topic));
            if (t == g->offsets.end())
                return;
            auto it = t->second.find(p);
            if (it == t->second.end())
                return;
            out.committed_offset = it->second.offset;
            out.committed_leader_epoch = it->second.leader_epoch;
            out.metadata = it->second.metadata;
        };
        if (all)
        {
            if (g)
                for (const auto& [t, parts] : g->offsets)
                {
                    // Only the topics the client may describe, as Kafka leaves the others out of "all".
                    if (!may(*c, acl_op::describe, acl_resource::topic, t))
                        continue;
                    // From v10 a topic is answered by its id: one deleted since its offsets were committed has none.
                    const topic_meta* tm = v >= 10 ? m_topics.find(t) : nullptr;
                    if (v >= 10 && !tm)
                        continue;
                    auto& tr = topics.emplace_back();
                    tr.name = t;
                    if constexpr (requires { tr.topic_id; })
                        if (tm)
                            tr.topic_id = tm->id;
                    for (const auto& [p, cm] : parts)
                        entry(t, p, tr.partitions.emplace_back());
                }
        }
        else
            for (const auto& t : asked)
            {
                auto& tr = topics.emplace_back();
                tr.name = t.name;
                std::string_view name = t.name;
                bool unknown = false;
                if constexpr (requires { t.topic_id; })
                    if (v >= 10)
                    {
                        tr.topic_id = t.topic_id;
                        if (const topic_meta* tm = m_topics.find(t.topic_id))
                            name = tm->name;
                        else
                            unknown = true;
                    }
                const bool allowed = unknown || may(*c, acl_op::describe, acl_resource::topic, name);
                for (const int32_t p : t.partition_indexes)
                {
                    auto& pr = tr.partitions.emplace_back();
                    if (allowed)
                        entry(name, p, pr);
                    else
                    {
                        pr.partition_index = p;
                        pr.committed_offset = -1;
                        pr.committed_leader_epoch = -1;
                        pr.metadata_null = false;
                        pr.error_code = err::topic_authorization_failed;
                    }
                    if (unknown)
                        pr.error_code = err::unknown_topic_id;
                }
            }
        return err::none;
    };
    if (v >= 8)
        for (const auto& gq : q.groups)
        {
            auto& gr = resp.groups.emplace_back();
            gr.group_id = gq.group_id;
            gr.error_code = one(gq.group_id, gq.member_id_null ? std::string_view() : gq.member_id, gq.member_epoch,
                                gq.topics_null, gq.topics, gr.topics);
        }
    else
    {
        resp.error_code = one(q.group_id, {}, -1, v >= 2 && q.topics_null, q.topics, resp.topics);
        if (resp.error_code == err::not_coordinator && v < 2)
            for (const auto& t : q.topics)
            {
                auto& tr = resp.topics.emplace_back();
                tr.name = t.name;
                for (const int32_t p : t.partition_indexes)
                    tr.partitions.push_back({p, -1, -1, {}, false, err::not_coordinator});
            }
    }
    respond(c, 9, v, corr, resp);
    return true;
}

bool stream_run::offset_delete(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::OffsetDeleteRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::OffsetDeleteResponse resp;
    const group* g = m_groups.find(q.group_id);
    if (coordinator_shard(q.group_id) != m_shard)
        resp.error_code = err::not_coordinator;
    else if (!may(*c, acl_op::del, acl_resource::group, q.group_id))
        resp.error_code = err::group_authorization_failed;
    else if (!g)
        resp.error_code = err::group_id_not_found;
    std::vector<std::pair<std::string, std::string>> tombstones;
    std::vector<std::pair<std::string, int32_t>> gone;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.topics.emplace_back();
        tr.name = t.name;
        for (const auto& p : t.partitions)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition_index = p.partition_index;
            if (resp.error_code)
                continue;
            if (!may(*c, acl_op::read, acl_resource::topic, t.name))
                pr.error_code = err::topic_authorization_failed;
            else if (group_coordinator::subscribed_to(*g, t.name))
                pr.error_code = err::group_subscribed_to_topic;
            else
            {
                tombstones.emplace_back(offset_key(q.group_id, t.name, p.partition_index), std::string());
                gone.emplace_back(std::string(t.name), p.partition_index);
            }
        }
    }
    if (tombstones.empty())
    {
        respond(c, 47, v, corr, resp);
        return true;
    }
    const std::string gid(q.group_id);
    std::weak_ptr<kconn> weak = c;
    auto shared = std::make_shared<k::OffsetDeleteResponse>(std::move(resp));
    persist_offsets(std::move(tombstones), [this, weak, v, corr, gid, gone, shared](bool ok) {
        later([this, weak, v, corr, gid, gone, shared, ok] {
            if (ok)
                for (const auto& [t, p] : gone)
                    m_groups.apply_delete(gid, t, p);
            else
                shared->error_code = err::coordinator_not_available;
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            respond(cc, 47, v, corr, *shared);
            finish(cc);
        });
    });
    return false;
}

bool stream_run::describe_groups(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeGroupsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeGroupsResponse resp;
    for (const auto& id : q.groups)
    {
        auto& d = resp.groups.emplace_back();
        d.group_id = id;
        d.error_message_null = true;
        d.authorized_operations = INT32_MIN;
        if (coordinator_shard(id) != m_shard)
        {
            d.error_code = err::not_coordinator;
            continue;
        }
        if (!may(*c, acl_op::describe, acl_resource::group, id))
        {
            d.error_code = err::group_authorization_failed;
            continue;
        }
        const group* g = m_groups.find(id);
        if (!g)
        {
            d.group_state = "Dead";
            // From v6 a group that does not exist is said so (KIP-1043), where before it was a Dead group of none.
            if (v >= 6)
            {
                d.error_code = err::group_id_not_found;
                d.error_message = "the group does not exist";
                d.error_message_null = false;
            }
            continue;
        }
        if (g->kind == group_kind::consumer)
        {
            // Kafka's answer for a KIP-848 group, which ConsumerGroupDescribe describes.
            d.error_code = err::group_id_not_found;
            d.error_message = "the group is a consumer group, not a classic one";
            d.error_message_null = false;
            continue;
        }
        d.group_state = group_state_name(g->state);
        d.protocol_type = g->protocol_type;
        d.protocol_data = g->state == group_state::stable ? std::string_view(g->protocol_name) : std::string_view();
        for (const auto& [mid, m] : g->members)
        {
            auto& dm = d.members.emplace_back();
            dm.member_id = m.id;
            dm.group_instance_id = m.instance_id;
            dm.group_instance_id_null = m.instance_id.empty();
            dm.client_id = m.client_id;
            dm.client_host = m.client_host;
            for (const auto& p : m.protocols)
                if (p.name == g->protocol_name)
                    dm.member_metadata = p.metadata;
            dm.member_assignment = m.assignment;
        }
    }
    respond(c, 15, v, corr, resp);
    return true;
}

bool stream_run::list_groups(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ListGroupsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ListGroupsResponse resp;
    const auto named = [](const std::vector<std::string_view>& filter, std::string_view what) {
        return filter.empty() || std::any_of(filter.begin(), filter.end(), [&](std::string_view f) {
                   return f.size() == what.size() && std::equal(f.begin(), f.end(), what.begin(), [](char a, char b) {
                              return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                          });
               });
    };
    for (const auto& [id, g] : m_groups.all())
    {
        const bool consumer = g->kind == group_kind::consumer && g->cg;
        const bool streams = g->kind == group_kind::streams && g->sg;
        const std::string_view state = consumer ? consumer_state_name(*g->cg)
                                     : streams  ? streams_state_name(*g->sg)
                                                : group_state_name(g->state);
        const std::string_view type = consumer ? "consumer" : streams ? "streams" : "classic";
        if (!may(*c, acl_op::describe, acl_resource::group, id))
            continue;
        if (!named(q.states_filter, state) || !named(q.types_filter, type))
            continue;
        auto& lg = resp.groups.emplace_back();
        lg.group_id = g->id;
        lg.protocol_type = consumer ? std::string_view("consumer") : streams ? std::string_view("streams")
                                                                             : std::string_view(g->protocol_type);
        lg.group_state = state;
        lg.group_type = type;
    }
    // Share groups, type "share", with ListGroups v5's filter.
    for (const auto& [id, g] : m_share_groups)
    {
        const std::string_view state = g.members.empty() ? "Empty" : "Stable";
        if (!may(*c, acl_op::describe, acl_resource::group, id) || !named(q.states_filter, state) ||
            !named(q.types_filter, "share"))
            continue;
        auto& lg = resp.groups.emplace_back();
        lg.group_id = id;
        lg.protocol_type = "share";
        lg.group_state = state;
        lg.group_type = "share";
    }
    respond(c, 16, v, corr, resp);
    return true;
}

// ─── quotas ─────────────────────────────────────────────────────────────────

bool stream_run::describe_client_quotas(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeClientQuotasRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeClientQuotasResponse resp;
    if (!administers(*c, acl_op::describe_configs, acl_resource::cluster, "kafka-cluster"))
    {
        resp.error_code = err::cluster_authorization_failed;
        resp.entries_null = true;
        respond(c, 48, v, corr, resp);
        return true;
    }
    resp.error_message_null = true;
    std::deque<std::string> keep;
    for (const auto& [e, keys] : m_quota.all())
    {
        // Every component matches, and with strict the entity names no type the components leave out.
        bool match = true;
        size_t named = 0;
        for (const auto& comp : q.components)
        {
            const std::optional<std::optional<std::string>>* field =
                comp.entity_type == "user" ? &e.user : comp.entity_type == "client-id" ? &e.client : nullptr;
            if (!field || !*field)
            {
                match = false;
                break;
            }
            ++named;
            const bool is_default = !**field;
            if ((comp.match_type == 0 && (is_default || comp.match_null || ***field != comp.match)) ||
                (comp.match_type == 1 && !is_default) || (comp.match_type == 2 && is_default) || comp.match_type > 2)
            {
                match = false;
                break;
            }
        }
        const size_t types = (e.user ? 1 : 0) + (e.client ? 1 : 0);
        if (!match || (q.strict && named != types))
            continue;
        auto& entry = resp.entries.emplace_back();
        const auto put = [&](std::string_view type, const std::optional<std::optional<std::string>>& f) {
            if (!f)
                return;
            auto& ed = entry.entity.emplace_back();
            ed.entity_type = type;
            ed.entity_name_null = !*f;
            if (*f)
                ed.entity_name = **f;
        };
        put("user", e.user);
        put("client-id", e.client);
        for (const auto& [kind, value] : keys)
            entry.values.push_back({quota_keys[static_cast<size_t>(kind)], value});
    }
    respond(c, 48, v, corr, resp);
    return true;
}

bool stream_run::alter_client_quotas(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    // Shard 0 keeps the quotas file, as it keeps the topics.
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::AlterClientQuotasRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::AlterClientQuotasResponse resp;
    const bool allowed = administers(*c, acl_op::alter_configs, acl_resource::cluster, "kafka-cluster");
    quota_table next = m_quota;
    std::deque<std::string> why;
    bool changed = false;
    for (const auto& entry : q.entries)
    {
        auto& out = resp.entries.emplace_back();
        out.error_message_null = true;
        for (const auto& ed : entry.entity)
            out.entity.push_back({ed.entity_type, ed.entity_name, ed.entity_name_null});
        const auto fail = [&](int16_t e, std::string msg) {
            out.error_code = e;
            out.error_message = why.emplace_back(std::move(msg));
            out.error_message_null = false;
        };
        if (!allowed)
        {
            fail(err::cluster_authorization_failed, "altering quotas needs alter-configs on the cluster");
            continue;
        }
        quota_entity e;
        bool ok = !entry.entity.empty();
        for (const auto& ed : entry.entity)
        {
            auto& f = ed.entity_type == "user" ? e.user : e.client;
            if ((ed.entity_type != "user" && ed.entity_type != "client-id") || f)
            {
                ok = false;
                break;
            }
            f = ed.entity_name_null ? std::optional<std::string>{} : std::optional<std::string>{std::string(ed.entity_name)};
        }
        if (!ok)
        {
            fail(err::invalid_request, "a quota is set for a user, a client-id or both, each once; ip quotas are not served");
            continue;
        }
        std::vector<std::pair<quota_kind, std::optional<double>>> ops;
        for (const auto& op : entry.ops)
        {
            const auto kind = quota_key(op.key);
            if (!kind)
            {
                ok = false;
                fail(err::invalid_request, "the quota " + std::string(op.key) +
                                               " is not served; producer_byte_rate, consumer_byte_rate and "
                                               "request_percentage are");
                break;
            }
            if (!op.remove && !(op.value > 0 && std::isfinite(op.value)))
            {
                ok = false;
                fail(err::invalid_request, "a quota of " + std::string(op.key) + " is a positive number");
                break;
            }
            ops.emplace_back(*kind, op.remove ? std::nullopt : std::optional<double>(op.value));
        }
        if (!ok)
            continue;
        for (const auto& [kind, value] : ops)
        {
            if (value)
                next.set(e, kind, *value);
            else
                next.remove(e, kind);
            changed = true;
        }
    }
    if (changed && !q.validate_only)
    {
        std::string failed;
        if (!socketley::replace_file(m_state_dir + "/meta/quotas", next.save(), socketley::durability::data_and_dir, &failed))
        {
            for (auto& out : resp.entries)
                if (!out.error_code)
                {
                    out.error_code = err::kafka_storage_error;
                    out.error_message = why.emplace_back(failed);
                    out.error_message_null = false;
                }
        }
        else
        {
            load_quotas();
            tell_siblings();
        }
    }
    respond(c, 49, v, corr, resp);
    return true;
}

bool stream_run::consumer_group_heartbeat(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ConsumerGroupHeartbeatRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    consumer_answer a;
    if (coordinator_shard(q.group_id) != m_shard)
        a.error = err::not_coordinator;
    else if (!may(*c, acl_op::read, acl_resource::group, q.group_id))
        a.error = err::group_authorization_failed;
    else
    {
        consumer_beat b;
        b.group = std::string(q.group_id);
        b.member_id = std::string(q.member_id);
        b.client_id = c->client_id;
        b.client_host = peer_text(c->peer);
        b.epoch = q.member_epoch;
        b.rebalance_timeout_ms = q.rebalance_timeout_ms;
        b.may_name = v == 0;
        if (!q.instance_id_null)
            b.instance_id = std::string(q.instance_id);
        if (!q.rack_id_null)
            b.rack_id = std::string(q.rack_id);
        if (v >= 1 && !q.subscribed_topic_regex_null)
            b.regex = std::string(q.subscribed_topic_regex);
        if (!q.server_assignor_null)
            b.assignor = std::string(q.server_assignor);
        if (!q.subscribed_topic_names_null)
            b.topics = std::vector<std::string>(q.subscribed_topic_names.begin(), q.subscribed_topic_names.end());
        if (!q.topic_partitions_null)
        {
            tp_set owned;
            for (const auto& tp : q.topic_partitions)
                owned[tp.topic_id].insert(tp.partitions.begin(), tp.partitions.end());
            b.owned = std::move(owned);
        }
        a = m_groups.consumer_heartbeat(now_ms(), b, m_topics.all(), [&](std::string_view topic) {
            return may(*c, acl_op::describe, acl_resource::topic, topic);
        }, m_topics.generation());
    }
    k::ConsumerGroupHeartbeatResponse resp;
    resp.error_code = a.error;
    if (!a.message.empty())
    {
        resp.error_message = a.message;
        resp.error_message_null = false;
    }
    if (!a.error)
    {
        resp.member_id = a.member_id;
        resp.member_id_null = false;
        resp.member_epoch = a.epoch;
        resp.heartbeat_interval_ms = a.interval_ms;
    }
    if (a.assignment)
    {
        resp.assignment_null = false;
        for (const auto& [t, ps] : *a.assignment)
            resp.assignment.topic_partitions.push_back({t, std::vector<int32_t>(ps.begin(), ps.end())});
    }
    respond(c, 68, v, corr, resp);
    return true;
}

bool stream_run::consumer_group_describe(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ConsumerGroupDescribeRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ConsumerGroupDescribeResponse resp;
    const auto assignment = [&](const tp_set& s, k::ConsumerGroupDescribeResponse::Assignment& out) {
        for (const auto& [t, ps] : s)
        {
            const topic_meta* tm = m_topics.find(t);
            out.topic_partitions.push_back({t, tm ? std::string_view(tm->name) : std::string_view(),
                                            std::vector<int32_t>(ps.begin(), ps.end())});
        }
    };
    for (const auto& id : q.group_ids)
    {
        auto& d = resp.groups.emplace_back();
        d.group_id = id;
        if (coordinator_shard(id) != m_shard)
        {
            d.error_code = err::not_coordinator;
            continue;
        }
        if (!may(*c, acl_op::describe, acl_resource::group, id))
        {
            d.error_code = err::group_authorization_failed;
            continue;
        }
        const group* g = m_groups.find(id);
        if (!g || g->kind != group_kind::consumer || !g->cg)
        {
            // What librdkafka and the Java admin take to ask DescribeGroups instead.
            d.error_code = err::group_id_not_found;
            d.error_message = g ? "the group is not a consumer group" : "no such group";
            d.error_message_null = false;
            continue;
        }
        const consumer_group& cg = *g->cg;
        d.group_state = consumer_state_name(cg);
        d.group_epoch = cg.epoch;
        d.assignment_epoch = cg.assignment_epoch;
        d.assignor_name = cg.assignor;
        for (const auto& [mid, m] : cg.members)
        {
            auto& dm = d.members.emplace_back();
            dm.member_id = m.id;
            dm.instance_id = m.instance_id;
            dm.instance_id_null = m.instance_id.empty();
            dm.rack_id = m.rack_id;
            dm.rack_id_null = m.rack_id.empty();
            dm.member_epoch = m.static_left ? -2 : m.epoch;
            dm.client_id = m.client_id;
            dm.client_host = m.client_host;
            dm.subscribed_topic_names.assign(m.topics.begin(), m.topics.end());
            dm.subscribed_topic_regex = m.regex_text;
            dm.subscribed_topic_regex_null = m.regex_text.empty();
            assignment(m.assigned, dm.assignment);
            if (auto t = cg.target.find(mid); t != cg.target.end())
                assignment(t->second, dm.target_assignment);
            dm.member_type = 1;
        }
    }
    respond(c, 69, v, corr, resp);
    return true;
}

bool stream_run::delete_groups(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DeleteGroupsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::DeleteGroupsResponse>();
    std::vector<std::pair<std::string, std::string>> tombstones;
    for (const auto& id : q.groups_names)
    {
        auto& d = resp->results.emplace_back();
        d.group_id = id;
        d.error_message_null = true;
        if (coordinator_shard(id) != m_shard)
        {
            d.error_code = err::not_coordinator;
            continue;
        }
        if (!may(*c, acl_op::del, acl_resource::group, id))
        {
            d.error_code = err::group_authorization_failed;
            continue;
        }
        std::vector<std::pair<std::string, int32_t>> had;
        d.error_code = m_groups.remove(id, had);
        for (const auto& [t, p] : had)
            tombstones.emplace_back(offset_key(id, t, p), std::string());
    }
    // From v3 each group's error says why (KIP-1043's ErrorMessage), in words that outlive the answer.
    if (v >= 3)
        for (auto& d : resp->results)
        {
            const char* why = d.error_code == err::not_coordinator              ? "this broker does not coordinate the group"
                              : d.error_code == err::group_authorization_failed ? "not allowed to delete the group"
                              : d.error_code == err::group_id_not_found         ? "the group does not exist"
                              : d.error_code == err::non_empty_group            ? "the group still has members"
                              : d.error_code != err::none                       ? "the group could not be deleted"
                                                                                : nullptr;
            if (why)
            {
                d.error_message = why;
                d.error_message_null = false;
            }
        }
    if (tombstones.empty())
    {
        respond(c, 42, v, corr, *resp);
        return true;
    }
    std::weak_ptr<kconn> weak = c;
    persist_offsets(std::move(tombstones), [this, weak, v, corr, resp](bool) {
        later([this, weak, v, corr, resp] {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            respond(cc, 42, v, corr, *resp);
            finish(cc);
        });
    });
    return false;
}

std::shared_ptr<std::string> stream_run::repack_batch(const char* batch, const seglog::batch_view& b, seglog::codec c)
{
    std::string opened;
    std::string_view records;
    const char* why = nullptr;
    if (!seglog::open_records(batch, b, opened, records, why))
        return nullptr;
    seglog::batch_builder out(b.base_ts);
    bool whole = seglog::for_each_record(batch, b, [&](const seglog::record_view& r) {
        std::vector<std::pair<std::string_view, std::string_view>> hs;
        hs.reserve(r.headers.size());
        for (const auto& h : r.headers)
            hs.emplace_back(h.key, h.value);
        out.add(r.timestamp, r.key, r.key_null, r.value, r.value_null, hs);
    }, records);
    if (!whole || out.count() != b.record_count)
        return nullptr;
    // Everything of the attributes but the codec kept: the timestamp type, transactional, control.
    const auto attrs = static_cast<int16_t>(b.attributes & ~seglog::attr::codec_mask);
    auto s = std::make_shared<std::string>(
        c == seglog::codec::none ? out.finish(attrs, b.producer_id, b.producer_epoch, b.base_sequence)
                                 : out.finish_packed(c, attrs, b.producer_id, b.producer_epoch, b.base_sequence));
    return s;
}

bool stream_run::connection_allowed(const kconn& c)
{
    // This machine's own clients -- a benchmark's hundred producers, a test -- are not held to it.
    if ((c.peer.ss_family != AF_INET && c.peer.ss_family != AF_INET6) || is_loopback(c.peer))
        return true;
    auto& [second, n] = m_conn_rate[socketley::address_key(peer_text(c.peer).substr(1))];
    const int64_t now_s = c.opened_ms / 1000;
    if (second != now_s)
    {
        second = now_s;
        n = 0;
    }
    return ++n <= max_connections_per_second;
}

template <class R>
bool stream_run::answer_after_meta(const std::shared_ptr<kconn>& c, int16_t api, int16_t v, int32_t corr, R resp,
                                   std::deque<std::string> keep)
{
    if (!m_meta.is_open() && !m_cluster)
    {
        respond(c, api, v, corr, resp);
        return true;
    }
    // The answer's views into `keep` stay where they are: a deque moved keeps its elements in place.
    auto held = std::make_shared<std::pair<R, std::deque<std::string>>>(std::move(resp), std::move(keep));
    std::weak_ptr<kconn> weak = c;
    when_meta_done([this, alive = m_alive, weak, api, v, corr, held](bool ok) {
        if (!*alive)
            return;
        if (!ok)
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) +
                       ": the metadata journal could not be synced; the change is answered and may not survive a crash")
                          .c_str());
        later([this, alive, weak, api, v, corr, held] {
            if (!*alive)
                return;
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            respond(cc, api, v, corr, held->first);
            finish(cc);
        });
    });
    return false;
}

bool stream_run::producer_id_allowed(const std::string& principal, int32_t& throttle_ms)
{
    // Each id is state in every partition it writes until it expires: a principal is given 100 a minute.
    const int64_t now = wall::now_ms_coarse();
    auto& [since, n] = m_pid_rate[principal];
    if (now - since >= 60000)
    {
        since = now;
        n = 0;
    }
    if (n >= max_producer_ids_per_minute)
    {
        throttle_ms = static_cast<int32_t>(60000 - (now - since));
        return false;
    }
    ++n;
    return true;
}

bool stream_run::init_producer_id(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::InitProducerIdRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::InitProducerIdResponse resp;
    resp.producer_id = -1;
    resp.producer_epoch = -1;
    if (!q.transactional_id_null)
        return init_transactional(c, v, corr, q);
    if (false) {}
    else if (v >= 3 && q.producer_id >= 0 && q.producer_epoch >= 0 && q.producer_epoch < INT16_MAX - 1)
    {
        // KIP-360: the producer's own id with its epoch raised, so it starts its sequences again.
        resp.producer_id = q.producer_id;
        resp.producer_epoch = static_cast<int16_t>(q.producer_epoch + 1);
    }
    else if (!producer_id_allowed(c->principal, resp.throttle_time_ms))
        resp.error_code = err::throttling_quota_exceeded;
    else if (const int64_t pid = next_producer_id(); pid >= 0)
    {
        resp.producer_id = pid;
        resp.producer_epoch = 0;
    }
    else if (pid == -2)
        resp.error_code = err::coordinator_load_in_progress;
    else
        resp.error_code = err::coordinator_not_available;
    respond(c, 22, v, corr, resp);
    return true;
}

// ─── administration ─────────────────────────────────────────────────────────

bool stream_run::create_topics(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::CreateTopicsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::CreateTopicsResponse resp;
    std::deque<std::string> keep;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.topics.emplace_back();
        tr.name = t.name;
        tr.error_message_null = true;
        tr.num_partitions = -1;
        tr.replication_factor = -1;
        tr.configs_null = false;
        std::string why;
        int16_t e = err::none;
        int32_t parts = t.num_partitions;
        if (!t.assignments.empty())
        {
            if (parts != -1)
            {
                e = err::invalid_request;
                why = "both a partition count and a replica assignment";
            }
            parts = static_cast<int32_t>(t.assignments.size());
            for (const auto& a : t.assignments)
                for (const int32_t b : a.broker_ids)
                    if (b < 0 || node_of_broker(b) >= std::max<size_t>(1, m_nodes.nodes.size()) || shard_of_broker(b) >= m_shards)
                    {
                        e = err::invalid_replica_assignment;
                        why = "broker " + std::to_string(b) + " is none of this stream's";
                    }
        }
        const size_t node_count = m_nodes.nodes.empty() ? 1 : m_nodes.nodes.size();
        if (!e && t.replication_factor != -1 && (t.replication_factor < 1 || static_cast<size_t>(t.replication_factor) > node_count))
        {
            e = err::invalid_replication_factor;
            why = "a replication factor of " + std::to_string(t.replication_factor) + " needs as many nodes, and this stream has " +
                  std::to_string(node_count);
        }
        if (!e && topic_is_daemons(t.name))
        {
            e = err::invalid_topic_exception;
            why = "a topic named __ or socketley. is the broker's own";
        }
        topic_configs configs;
        for (const auto& cf : t.configs)
        {
            if (!e && config_is_operators(cf.name))
            {
                e = err::policy_violation;
                why = std::string(cf.name) + " is the operator's: socketley <stream> topic create --config";
            }
            if (!cf.value_null)
                configs[std::string(cf.name)] = std::string(cf.value);
        }
        if (!e && !may(*c, acl_op::create, acl_resource::topic, t.name) &&
            !may(*c, acl_op::create, acl_resource::cluster, "kafka-cluster"))
        {
            e = err::topic_authorization_failed;
            why = "the principal may not create " + std::string(t.name);
        }
        if (!e)
            e = create_topic(t.name, parts, configs, q.validate_only, why, t.replication_factor);
        tr.error_code = e;
        if (e)
        {
            tr.error_message = keep.emplace_back(why);
            tr.error_message_null = false;
            continue;
        }
        tr.num_partitions = parts < 0 ? m_defaults.partitions : parts;
        tr.replication_factor = 1;
        const topic_meta* tm = m_topics.find(t.name);
        topic_meta probe;
        probe.configs = configs;
        if (tm)
            tr.topic_id = tm->id;
        for (const auto& key : topic_config_keys())
        {
            auto& cr = tr.configs.emplace_back();
            cr.name = key.name;
            cr.value = keep.emplace_back(config_value(tm ? *tm : probe, m_defaults, key));
            cr.config_source = (tm ? tm->configs : probe.configs).contains(key.name) ? 1 : 5;
            if (config_is_secret(key.name))
            {
                cr.is_sensitive = true;
                cr.value = {};
                cr.value_null = true;
            }
        }
    }
    return answer_after_meta(c, 19, v, corr, std::move(resp), std::move(keep));
}

bool stream_run::delete_topics(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::DeleteTopicsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DeleteTopicsResponse resp;
    std::deque<std::string> keep;
    const auto one = [&](std::string_view name, const k::uuid& id) {
        auto& d = resp.responses.emplace_back();
        d.error_message_null = true;
        const topic_meta* tm = !name.empty() ? m_topics.find(name) : m_topics.find(id);
        d.name = tm ? std::string_view(keep.emplace_back(tm->name)) : name;
        d.name_null = d.name.empty() && v >= 6;
        d.topic_id = tm ? tm->id : id;
        std::string why;
        if (!tm)
        {
            d.error_code = name.empty() ? err::unknown_topic_id : err::unknown_topic_or_partition;
            return;
        }
        if (!administers(*c, acl_op::del, acl_resource::topic, tm->name))
        {
            d.error_code = err::topic_authorization_failed;
            return;
        }
        d.error_code = delete_topic(keep.back(), why);
        if (d.error_code)
        {
            d.error_message = keep.emplace_back(why);
            d.error_message_null = false;
        }
    };
    if (v >= 6)
        for (const auto& t : q.topics)
            one(t.name_null ? std::string_view() : t.name, t.topic_id);
    else
        for (const auto& n : q.topic_names)
            one(n, k::uuid{});
    return answer_after_meta(c, 20, v, corr, std::move(resp), std::move(keep));
}

bool stream_run::create_partitions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::CreatePartitionsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::CreatePartitionsResponse resp;
    std::deque<std::string> keep;
    bool changed = false;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.results.emplace_back();
        tr.name = t.name;
        tr.error_message_null = true;
        topic_meta* tm = m_topics.find_mut(t.name);
        std::string why;
        if (!tm)
            tr.error_code = err::unknown_topic_or_partition;
        else if (!administers(*c, acl_op::alter, acl_resource::topic, tm->name))
            tr.error_code = err::topic_authorization_failed;
        else if (t.count <= static_cast<int32_t>(tm->owners.size()) || t.count > 10000)
        {
            tr.error_code = err::invalid_partitions;
            why = "topic " + std::string(t.name) + " has " + std::to_string(tm->owners.size()) +
                  " partitions; the count can only grow, up to 10000";
        }
        else if (!partitions_fit(static_cast<size_t>(t.count) - tm->owners.size(), why))
            tr.error_code = err::policy_violation;
        else if (!q.validate_only)
        {
            grow_topic(*tm, t.count);
            changed = true;
        }
        if (!why.empty())
        {
            tr.error_message = keep.emplace_back(why);
            tr.error_message_null = false;
        }
    }
    if (changed)
    {
        std::string why;
        if (!save_topics(why))
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
        if (!open_partitions(why))
            LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
        tell_siblings();
    }
    return answer_after_meta(c, 37, v, corr, std::move(resp), std::move(keep));
}

bool stream_run::delete_records(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DeleteRecordsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    auto resp = std::make_shared<k::DeleteRecordsResponse>();
    // The records before `before` deleted from a partition led here, its answer filled in.
    const auto purge = [this](const std::string& topic, int32_t index, int64_t before,
                              k::DeleteRecordsResponse::DeleteRecordsPartitionResult& pr) {
        partition* part = local(topic, index);
        if (!part || !part->leader)
            pr.error_code = err::not_leader_or_follower;
        else if (!part->log->delete_before(before == -1 ? part->log->high_watermark() : before))
            pr.error_code = err::offset_out_of_range;
        else
        {
            part->log->retain(now_ms());
            pr.low_watermark = part->log->start();
        }
    };
    // Without --acl, a client that is no admin may still purge a Streams group's repartition topic as the group's own
    // member, which the group's coordinator decides (streams_may_purge): asked there, each group the name could be of.
    struct asked
    {
        size_t t, p;
        std::string topic;
        int32_t index;
        int64_t before;
        bool allowed{false};
    };
    auto asks = std::make_shared<std::vector<asked>>();
    const bool no_acl = m_owner.get_acl().empty() && !c->admin && !c->idp_admin;
    for (const auto& t : q.topics)
    {
        auto& tr = resp->topics.emplace_back();
        tr.name = t.name;
        const topic_meta* tm = m_topics.find(t.name);
        for (const auto& p : t.partitions)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition_index = p.partition_index;
            pr.low_watermark = -1;
            partition* part = tm ? local(tm->name, p.partition_index) : nullptr;
            if (!tm)
                pr.error_code = err::unknown_topic_or_partition;
            else if (no_acl && tm->name.ends_with("-repartition") && (!part || !part->leader))
                pr.error_code = err::not_leader_or_follower;   // asked again at its leader, where it is decided
            else if (no_acl && tm->name.ends_with("-repartition"))
                asks->push_back({resp->topics.size() - 1, tr.partitions.size() - 1, tm->name, p.partition_index,
                                 p.offset == -1 ? part->log->high_watermark() : p.offset});
            else if (!administers(*c, acl_op::del, acl_resource::topic, tm->name))
                pr.error_code = err::topic_authorization_failed;
            else
                purge(tm->name, p.partition_index, p.offset, pr);
        }
    }
    if (asks->empty())
    {
        respond(c, 21, v, corr, *resp);
        return true;
    }
    // Answered after the groups are asked, when the request's bytes the names point into are gone: copied here.
    auto keep = std::make_shared<std::deque<std::string>>();
    for (auto& tr : resp->topics)
        tr.name = keep->emplace_back(tr.name);
    // Each group the topic could be of: <application.id>-<name>-repartition, the application id up to any '-'. At most
    // 1024 questions a request, however many partitions (the same one named again) and dashes it brings: a partition
    // past them is refused as it was before, an admin's to purge.
    constexpr size_t max_questions = 1024;
    std::vector<std::pair<size_t, std::string>> questions;
    for (size_t i = 0; i < asks->size() && questions.size() < max_questions; ++i)
    {
        const std::string& topic = (*asks)[i].topic;
        const size_t end = topic.size() - std::string_view("-repartition").size();
        for (size_t dash = topic.find('-'); dash != std::string::npos && dash < end && questions.size() < max_questions;
             dash = topic.find('-', dash + 1))
            if (dash > 0)
                questions.emplace_back(i, topic.substr(0, dash));
    }
    auto pending = std::make_shared<size_t>(questions.size());
    std::weak_ptr<kconn> weak = c;
    const std::string principal = c->principal;
    const std::string host = peer_text(c->peer);   // as host_of() gives a member's client_host
    // The answer once every group asked has said: the allowed partitions purged, the others refused as before.
    const auto settle = [this, alive = m_alive, weak, v, corr, resp, keep, asks, purge]() {
        if (!*alive)
            return;
        for (auto& a : *asks)
        {
            auto& pr = resp->topics[a.t].partitions[a.p];
            if (a.allowed)
                purge(a.topic, a.index, a.before, pr);
            else
            {
                audit("refused", "topic:" + a.topic, false);
                pr.error_code = err::topic_authorization_failed;
            }
        }
        auto cc = weak.lock();
        if (!cc || cc->dead)
            return;
        respond(cc, 21, v, corr, *resp);
        finish(cc);
    };
    if (questions.empty())
    {
        settle();
        return false;
    }
    for (const auto& [i, gid] : questions)
    {
        const asked& a = (*asks)[i];
        socketley::bytes::writer w(command_prefix);
        w.u8(static_cast<uint8_t>(verb::streams_purge));
        w.bytes(gid);
        w.bytes(a.topic);
        w.u32(static_cast<uint32_t>(a.index));
        w.u64(static_cast<uint64_t>(a.before));
        w.bytes(principal);
        w.bytes(host);
        const int32_t broker = m_clustered ? coordinator_broker("__consumer_offsets", gid) : broker_id(coordinator_shard(gid));
        const auto said = [asks, pending, settle, i](bool ok, std::string_view answer) {
            if (ok && answer == "ok")
                (*asks)[i].allowed = true;
            if (--*pending == 0)
                settle();
        };
        ++m_c.streams_purge_asks;
        if (broker < 0)
            said(false, {});
        else
            ask_broker(broker, w.take(), said);
    }
    return false;
}

bool stream_run::describe_configs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeConfigsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeConfigsResponse resp;
    std::deque<std::string> keep;
    for (const auto& res : q.resources)
    {
        auto& rr = resp.results.emplace_back();
        rr.resource_type = res.resource_type;
        rr.resource_name = res.resource_name;
        rr.error_message_null = true;
        const auto wanted = [&](std::string_view name) {
            return res.configuration_keys_null || res.configuration_keys.empty() ||
                   std::find(res.configuration_keys.begin(), res.configuration_keys.end(), name) !=
                       res.configuration_keys.end();
        };
        if (res.resource_type == 2)
        {
            const topic_meta* tm = m_topics.find(res.resource_name);
            if (!tm)
            {
                rr.error_code = err::unknown_topic_or_partition;
                continue;
            }
            if (!may(*c, acl_op::describe_configs, acl_resource::topic, tm->name))
            {
                rr.error_code = err::topic_authorization_failed;
                continue;
            }
            for (const auto& key : topic_config_keys())
            {
                if (!wanted(key.name))
                    continue;
                auto& cr = rr.configs.emplace_back();
                cr.name = key.name;
                cr.value = keep.emplace_back(config_value(*tm, m_defaults, key));
                cr.config_source = tm->configs.contains(key.name) ? 1 : 5;
                cr.config_type = config_type_of(key);
                cr.documentation_null = true;
                if (config_is_secret(key.name))
                {
                    cr.is_sensitive = true;
                    cr.value = {};
                    cr.value_null = true;
                }
            }
        }
        else if (res.resource_type == 4)
        {
            // The broker's settings, the data directory among them, are told to who may describe the cluster's.
            if (!may(*c, acl_op::describe_configs, acl_resource::cluster, "kafka-cluster"))
            {
                rr.error_code = err::cluster_authorization_failed;
                continue;
            }
            // The broker's settings are the runtime's flags, read only here and changed with socketley edit.
            // Kafka's ConfigType: 1 BOOLEAN, 2 STRING, 3 INT, 5 LONG, 7 LIST.
            const bool always = m_defaults.sync == seglog::sync_policy::always;
            const struct
            {
                const char* name;
                std::string value;
                int8_t type;
            } broker[] = {
                {"log.retention.ms", std::to_string(m_defaults.retention_ms), 5},
                {"log.retention.bytes", "-1", 5},
                {"num.partitions", std::to_string(m_defaults.partitions), 3},
                {"auto.create.topics.enable", m_owner.get_auto_create() ? "true" : "false", 1},
                {"default.replication.factor", std::to_string(m_owner.get_replicas()), 3},
                {"min.insync.replicas", "1", 3},
                {"log.segment.bytes", std::to_string(m_defaults.segment_bytes), 3},
                {"message.max.bytes", "1048588", 3},
                {"socket.request.max.bytes", std::to_string(m_owner.get_max_packet()), 3},
                {"log.dirs", m_data_dir, 2},
                // --fsync: always is a flush after every message; interval every --fsync-interval.
                {"log.flush.interval.messages", always ? "1" : "9223372036854775807", 5},
                {"log.flush.interval.ms",
                 m_defaults.sync == seglog::sync_policy::interval ? std::to_string(m_defaults.flush_ms)
                                                                  : std::string("9223372036854775807"),
                 5},
                {"group.initial.rebalance.delay.ms", std::to_string(m_groups.initial_delay_ms), 3},
                {"offsets.retention.minutes", std::to_string(offsets_retention_ms / 60000), 3},
                {"producer.id.expiration.ms", std::to_string(producer_id_expiration_ms), 3},
                {"max.incremental.fetch.session.cache.slots", std::to_string(max_fetch_sessions), 3},
                {"max.connection.creation.rate", std::to_string(max_connections_per_second), 3},
                {"log.cleaner.enable", "true", 1},
                {"delete.topic.enable", "true", 1},
            };
            for (const auto& [name, value, type] : broker)
            {
                if (!wanted(name))
                    continue;
                auto& cr = rr.configs.emplace_back();
                cr.name = name;
                cr.value = keep.emplace_back(value);
                cr.config_type = type;
                cr.read_only = true;
                cr.config_source = 4;
                cr.documentation_null = true;
            }
            // group.max.size as an admin set it (DYNAMIC_DEFAULT_BROKER_CONFIG), else the plan's bound.
            if (wanted("group.max.size"))
            {
                const auto it = m_topics.broker().find("group.max.size");
                auto& cr = rr.configs.emplace_back();
                cr.name = "group.max.size";
                cr.value = keep.emplace_back(it == m_topics.broker().end() ? std::to_string(max_group_members) : it->second);
                cr.config_type = 3;
                cr.config_source = it == m_topics.broker().end() ? 5 : 3;
                cr.documentation_null = true;
            }
            // The throttles a client sets (DYNAMIC_DEFAULT_BROKER_CONFIG), or Kafka's default of none.
            for (const char* name : {"leader.replication.throttled.rate", "follower.replication.throttled.rate"})
            {
                if (!wanted(name))
                    continue;
                const auto it = m_topics.broker().find(name);
                auto& cr = rr.configs.emplace_back();
                cr.name = name;
                cr.value = keep.emplace_back(it == m_topics.broker().end() ? "9223372036854775807" : it->second);
                cr.config_type = 5;
                cr.config_source = it == m_topics.broker().end() ? 5 : 3;
                cr.documentation_null = true;
            }
        }
        else if (res.resource_type == 16)
        {
            // A client metrics subscription, as set.
            if (!administers(*c, acl_op::describe_configs, acl_resource::cluster, "kafka-cluster"))
            {
                rr.error_code = err::cluster_authorization_failed;
                continue;
            }
            const std::string base = "client_metrics." + std::string(res.resource_name) + ".";
            if (!m_topics.broker().contains(base + "metrics"))
            {
                rr.error_code = err::invalid_request;
                rr.error_message = keep.emplace_back("no client metrics subscription named " + std::string(res.resource_name));
                rr.error_message_null = false;
                continue;
            }
            for (const char* key : {"metrics", "interval.ms", "match"})
            {
                if (!wanted(key))
                    continue;
                const auto it = m_topics.broker().find(base + key);
                auto& cr = rr.configs.emplace_back();
                cr.name = key;
                const std::string val = it == m_topics.broker().end() ? (std::string(key) == "interval.ms" ? "300000" : "")
                                        : it->second == "-" ? std::string() : it->second;
                cr.value = keep.emplace_back(val);
                cr.config_source = it == m_topics.broker().end() ? 5 : 9;   // DEFAULT_CONFIG, CLIENT_METRICS_CONFIG
                cr.config_type = std::string(key) == "interval.ms" ? 3 : 7;
                cr.documentation_null = true;
            }
        }
        else if (res.resource_type == 32)
        {
            // A group's settings, as set or as the broker has them.
            if (!administers(*c, acl_op::describe_configs, acl_resource::group, res.resource_name))
            {
                rr.error_code = err::group_authorization_failed;
                continue;
            }
            static constexpr struct
            {
                const char* name;
                const char* fallback;
                int8_t type;
            } group_keys[] = {
                {"share.auto.offset.reset", "latest", 2},       {"share.isolation.level", "read_uncommitted", 2},
                {"share.record.lock.duration.ms", "30000", 3},  {"share.delivery.count.limit", "5", 3},
                {"share.session.timeout.ms", "45000", 3},       {"share.heartbeat.interval.ms", "5000", 3},
                {"consumer.session.timeout.ms", "45000", 3},    {"consumer.heartbeat.interval.ms", "5000", 3},
                {"errors.deadletterqueue.topic.name", "", 2},
            };
            for (const auto& gk : group_keys)
            {
                if (!wanted(gk.name))
                    continue;
                const std::string set = group_config(res.resource_name, gk.name, "\x01");
                auto& cr = rr.configs.emplace_back();
                cr.name = gk.name;
                cr.value = keep.emplace_back(set == "\x01" ? gk.fallback : set);
                cr.config_source = set == "\x01" ? 5 : 8;   // DEFAULT_CONFIG, or GROUP_CONFIG
                cr.config_type = gk.type;
                cr.documentation_null = true;
            }
        }
        else
            rr.error_code = err::invalid_request;
    }
    respond(c, 32, v, corr, resp);
    return true;
}

bool stream_run::alter_configs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r, bool incremental)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    std::deque<std::string> keep;
    bool changed = false;
    struct one
    {
        int8_t type;
        std::string_view name;
        int16_t error;
        std::string_view message;
    };
    std::vector<one> results;
    // The operator's setting a request names, which refuses it whole as a policy, before any value is judged.
    std::string operator_named;
    const auto apply = [&](int8_t type, std::string_view name, bool validate_only, auto&& each) {
        operator_named.clear();
        one res{type, name, err::none, {}};
        topic_meta* tm = type == 2 ? m_topics.find_mut(name) : nullptr;
        if (type != 2)
        {
            res.error = err::invalid_request;
            res.message = "the broker's settings are the runtime's flags: change them with socketley edit";
        }
        else if (!tm)
            res.error = err::unknown_topic_or_partition;
        else if (!administers(*c, acl_op::alter_configs, acl_resource::topic, tm->name))
            res.error = err::topic_authorization_failed;
        else
        {
            topic_configs next = incremental ? tm->configs : topic_configs{};
            // A whole new set keeps the operator's settings, which no client sets, changes or removes.
            if (!incremental)
                for (const auto& [k, val] : tm->configs)
                    if (config_is_operators(k))
                        next[k] = val;
            std::string why;
            const auto operators_changed = [&] {
                for (const auto* m : {&next, &tm->configs})
                    for (const auto& [k, val] : *m)
                        if (config_is_operators(k))
                        {
                            const auto a = next.find(k), b = tm->configs.find(k);
                            if (a == next.end() || b == tm->configs.end() || a->second != b->second)
                                return k;
                        }
                return std::string();
            };
            if (!each(next, why))
            {
                res.error = operator_named.empty() ? err::invalid_config : err::policy_violation;
                res.message = keep.emplace_back(why);
            }
            else if (const std::string k = operators_changed(); !k.empty())
            {
                res.error = err::policy_violation;
                res.message = keep.emplace_back(k + " is the operator's: socketley <stream> topic create --config");
            }
            else if (!validate_only)
            {
                tm->configs = std::move(next);
                changed = true;
                tell_script(true, "altered", tm->name);
            }
        }
        results.push_back(res);
    };
    // The broker settings a client may change: the replication throttles, kept for the whole cluster whichever broker
    // the request names (each op: 0 set, 1 delete).
    const auto broker_apply = [&](std::string_view name, bool validate_only,
                                  const std::vector<std::tuple<std::string, std::string, int8_t>>& ops) {
        one res{4, name, err::none, {}};
        std::string why;
        if (!administers(*c, acl_op::alter_configs, acl_resource::cluster, "kafka-cluster"))
            res.error = err::cluster_authorization_failed;
        else
            for (const auto& [key, value, op] : ops)
            {
                if (key == "group.max.size")
                {
                    // An admin's bound on a group's members, the plan's 1000 by default (Kafka's has none).
                    int64_t n = 0;
                    const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
                    if (op == 0 && (ec != std::errc() || ptr != value.data() + value.size() || n < 1 || n > 100000))
                        why = "group.max.size takes a number of members from 1 to 100000";
                    else if (op != 0 && op != 1)
                        why = "APPEND and SUBTRACT take a list setting, and group.max.size is none";
                }
                else if (key == "replica.alter.log.dirs.io.max.bytes.per.second")
                {
                    // kafka-reassign-partitions.sh --verify clears it with the replication throttles; a move between
                    // directories here is a rename or a copy with the partition held, which a rate would only hold
                    // longer, so there is nothing to clear and nothing to set.
                    if (op != 1)
                        why = key + " is not taken: a move between directories is a rename, or a copy with the "
                                    "partition held, and is not throttled";
                }
                else if (key != "leader.replication.throttled.rate" && key != "follower.replication.throttled.rate")
                    why = key + " is the runtime's flag or not one this broker has: change flags with socketley edit";
                else if (op == 0)
                {
                    int64_t n = -1;
                    const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
                    if (ec != std::errc() || ptr != value.data() + value.size() || n < 0)
                        why = key + " takes bytes a second, a whole number of at least 0";
                }
                else if (op != 1)
                    why = "APPEND and SUBTRACT take a list setting, and " + key + " is none";
                if (!why.empty())
                    break;
            }
        if (res.error == err::none && !why.empty())
        {
            res.error = err::invalid_config;
            res.message = keep.emplace_back(why);
        }
        else if (res.error == err::none && !validate_only)
        {
            for (const auto& [key, value, op] : ops)
                if (key != "replica.alter.log.dirs.io.max.bytes.per.second")
                    m_topics.set_broker(key, op == 0 && value != "0" ? value : std::string());
            changed = true;
        }
        results.push_back(res);
    };
    // A group's settings (resource type GROUP): the share group's, and its dead-letter topic (KIP-1191).
    const auto group_apply = [&](std::string_view name, bool validate_only,
                                 const std::vector<std::tuple<std::string, std::string, int8_t>>& ops) {
        one res{32, name, err::none, {}};
        std::string why;
        if (!administers(*c, acl_op::alter_configs, acl_resource::group, name))
            res.error = err::group_authorization_failed;
        else
            for (const auto& [key, value, op] : ops)
            {
                const auto number = [&](int64_t lo, int64_t hi) {
                    int64_t n = 0;
                    const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
                    return ec == std::errc() && ptr == value.data() + value.size() && n >= lo && n <= hi;
                };
                if (op == 1)
                    continue;
                if (op != 0)
                    why = "APPEND and SUBTRACT take a list setting, and " + key + " is none";
                else if (key == "share.auto.offset.reset")
                {
                    if (value != "earliest" && value != "latest")
                        why = key + " is earliest or latest";
                }
                else if (key == "share.isolation.level")
                {
                    if (value != "read_committed" && value != "read_uncommitted")
                        why = key + " is read_committed or read_uncommitted";
                }
                else if (key == "share.record.lock.duration.ms")
                {
                    if (!number(1000, 3600000))
                        why = key + " is 1000 to 3600000";
                }
                else if (key == "share.delivery.count.limit")
                {
                    if (!number(2, 10))
                        why = key + " is 2 to 10";
                }
                else if (key == "share.session.timeout.ms" || key == "share.heartbeat.interval.ms" ||
                         key == "consumer.session.timeout.ms" || key == "consumer.heartbeat.interval.ms")
                {
                    if (!number(1000, 3600000))
                        why = key + " is 1000 to 3600000";
                }
                else if (key == "errors.deadletterqueue.topic.name")
                {
                    // The group's dead letters are written there by the stream itself, so the one who names the
                    // topic needs to be one who may write it: a grant on a group is no write on any topic.
                    if (!value.empty() && !topic_store::name_refusal(value).empty())
                        why = topic_store::name_refusal(value);
                    else if (!value.empty() && !may(*c, acl_op::write, acl_resource::topic, value))
                        why = "errors.deadletterqueue.topic.name names a topic this account may not write";
                }
                else
                    why = "no group setting named " + key;
                if (!why.empty())
                    break;
            }
        if (res.error == err::none && !why.empty())
        {
            res.error = err::invalid_config;
            res.message = keep.emplace_back(why);
        }
        else if (res.error == err::none && !validate_only)
        {
            for (const auto& [key, value, op] : ops)
                m_topics.set_broker("group." + std::string(name) + "." + key, op == 0 ? value : std::string());
            changed = true;
        }
        results.push_back(res);
    };
    // A client metrics subscription (resource type CLIENT_METRICS, KIP-714): metrics (prefixes, or * for all),
    // interval.ms, match (client_id=…, client_software_name=… regexes).
    const auto client_metrics_apply = [&](std::string_view name, bool validate_only,
                                          const std::vector<std::tuple<std::string, std::string, int8_t>>& ops) {
        one res{16, name, err::none, {}};
        std::string why;
        if (!administers(*c, acl_op::alter_configs, acl_resource::cluster, "kafka-cluster"))
            res.error = err::cluster_authorization_failed;
        else if (name.empty() || name.find_first_of(" .=") != std::string_view::npos)
            why = "a subscription's name is a word without spaces, dots or '='";
        else
            for (const auto& [key, value, op] : ops)
            {
                if (op == 1)
                    continue;
                if (op != 0)
                    why = "APPEND and SUBTRACT are not taken here; SET the whole list";
                else if (key == "interval.ms")
                {
                    int64_t n = 0;
                    const auto [ptr, ec] = std::from_chars(value.data(), value.data() + value.size(), n);
                    if (ec != std::errc() || ptr != value.data() + value.size() || n < 100 || n > 3600000)
                        why = "interval.ms is 100 to 3600000";
                }
                else if (key == "match")
                {
                    for (size_t at = 0; at < value.size() && why.empty();)
                    {
                        const size_t comma = std::min(value.find(',', at), value.size());
                        const std::string_view m = std::string_view(value).substr(at, comma - at);
                        const size_t eq = m.find('=');
                        const std::string_view sel = m.substr(0, eq);
                        if (eq == std::string_view::npos ||
                            (sel != "client_id" && sel != "client_software_name" && sel != "client_software_version" &&
                             sel != "client_instance_id" && sel != "client_source_address"))
                            why = "match is a comma list of client_id=, client_software_name=, client_software_version=, "
                                  "client_instance_id= or client_source_address= regexes";
                        at = comma + 1;
                    }
                }
                else if (key != "metrics")
                    why = "no client metrics setting named " + key;
                if (!why.empty())
                    break;
            }
        if (res.error == err::none && !why.empty())
        {
            res.error = err::invalid_config;
            res.message = keep.emplace_back(why);
        }
        else if (res.error == err::none && !validate_only)
        {
            for (const auto& [key, value, op] : ops)
                m_topics.set_broker("client_metrics." + std::string(name) + "." + key, op == 0 ? value : std::string());
            // A subscription with no setting left is gone; one made with none gets an empty metrics list.
            if (!m_topics.broker().contains("client_metrics." + std::string(name) + ".metrics") &&
                std::any_of(ops.begin(), ops.end(), [](const auto& o) { return std::get<2>(o) == 0; }))
                m_topics.set_broker("client_metrics." + std::string(name) + ".metrics", "-");
            changed = true;
        }
        results.push_back(res);
    };
    const auto check = [](const std::string& key, const std::string& value, std::string& why) {
        const config_key* ck = find_config_key(key);
        if (!ck)
        {
            why = "no topic setting named " + key;
            return false;
        }
        why = config_value_refusal(*ck, value);
        return why.empty();
    };
    if (incremental)
    {
        k::IncrementalAlterConfigsRequest q;
        if (!q.decode(r, v))
            return bad_request(c);
        for (const auto& res : q.resources)
            if (res.resource_type == 4)
            {
                std::vector<std::tuple<std::string, std::string, int8_t>> ops;
                for (const auto& cf : res.configs)
                    ops.emplace_back(std::string(cf.name), std::string(cf.value_null ? std::string_view() : cf.value),
                                     cf.config_operation);
                broker_apply(res.resource_name, q.validate_only, ops);
            }
            else if (res.resource_type == 32 || res.resource_type == 16)
            {
                std::vector<std::tuple<std::string, std::string, int8_t>> ops;
                for (const auto& cf : res.configs)
                    ops.emplace_back(std::string(cf.name), std::string(cf.value_null ? std::string_view() : cf.value),
                                     cf.config_operation);
                if (res.resource_type == 32)
                    group_apply(res.resource_name, q.validate_only, ops);
                else
                    client_metrics_apply(res.resource_name, q.validate_only, ops);
            }
            else
            apply(res.resource_type, res.resource_name, q.validate_only,
                  [&](topic_configs& next, std::string& why) {
                      for (const auto& cf : res.configs)
                          if (config_is_operators(cf.name))
                          {
                              operator_named = std::string(cf.name);
                              why = operator_named + " is the operator's: socketley <stream> topic create --config";
                              return false;
                          }
                      for (const auto& cf : res.configs)
                      {
                          const std::string key(cf.name), value(cf.value_null ? std::string_view() : cf.value);
                          switch (cf.config_operation)
                          {
                              case 0:
                                  if (!check(key, value, why))
                                      return false;
                                  next[key] = value;
                                  break;
                              case 1:
                                  next.erase(key);
                                  break;
                              default:
                                  why = "APPEND and SUBTRACT take a list setting, and " + key + " is none";
                                  return false;
                          }
                      }
                      return true;
                  });
        k::IncrementalAlterConfigsResponse resp;
        for (const auto& o : results)
            resp.responses.push_back({o.error, o.message, o.message.empty(), o.type, o.name});
        if (changed)
            topics_saved();
        return answer_after_meta(c, 44, v, corr, std::move(resp), std::move(keep));
    }
    k::AlterConfigsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    for (const auto& res : q.resources)
        if (res.resource_type == 4)
        {
            // A whole new set: the throttles it does not name are let go.
            std::vector<std::tuple<std::string, std::string, int8_t>> ops;
            for (const char* key : {"leader.replication.throttled.rate", "follower.replication.throttled.rate", "group.max.size"})
                ops.emplace_back(key, std::string(), int8_t{1});
            for (const auto& cf : res.configs)
                ops.emplace_back(std::string(cf.name), std::string(cf.value_null ? std::string_view() : cf.value),
                                 cf.value_null ? int8_t{1} : int8_t{0});
            broker_apply(res.resource_name, q.validate_only, ops);
        }
        else
        apply(res.resource_type, res.resource_name, q.validate_only,
              [&](topic_configs& next, std::string& why) {
                  for (const auto& cf : res.configs)
                      if (config_is_operators(cf.name))
                      {
                          operator_named = std::string(cf.name);
                          why = operator_named + " is the operator's: socketley <stream> topic create --config";
                          return false;
                      }
                  for (const auto& cf : res.configs)
                  {
                      if (cf.value_null)
                          continue;
                      const std::string key(cf.name), value(cf.value);
                      if (!check(key, value, why))
                          return false;
                      next[key] = value;
                  }
                  return true;
              });
    k::AlterConfigsResponse resp;
    for (const auto& o : results)
        resp.responses.push_back({o.error, o.message, o.message.empty(), o.type, o.name});
    if (changed)
        topics_saved();
    return answer_after_meta(c, 33, v, corr, std::move(resp), std::move(keep));
}

void stream_run::topics_saved()
{
    std::string why;
    if (!save_topics(why))
        LOG_ERROR(("stream " + std::string(m_owner.get_name()) + ": " + why).c_str());
    for (const auto& [name, parts] : m_parts)
        if (const topic_meta* t = m_topics.find(name))
            for (const auto& p : parts)
                if (p && p->log)
                {
                    p->log->set_options(log_options(*t, m_defaults));
                    // A topic made tiered: its log guarded at once, not at the tier's next look.
                    if (m_tier && tiered(*t))
                        m_tier->watch(*t, *p, p->leader);
                }
    tell_siblings();
}

bool stream_run::describe_cluster(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeClusterRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeClusterResponse resp;
    const std::string host = advertised_host(*c);
    resp.error_message_null = true;
    resp.endpoint_type = 1;
    resp.cluster_id = m_cluster_id;
    resp.controller_id = m_cluster ? std::max(0, m_cluster->controller_broker()) : broker_id(0);
    resp.cluster_authorized_operations = INT32_MIN;
    std::deque<std::string> keep_hosts;
    for (const auto& be : cluster_brokers(c.get()))
    {
        // A fenced broker is left out, as Kafka's is, unless v2 asks for those too (KIP-1073), then marked.
        const bool fenced = m_fenced.contains(static_cast<uint32_t>(node_of_broker(be.id)));
        if (fenced && !(v >= 2 && q.include_fenced_brokers))
            continue;
        auto& b = resp.brokers.emplace_back();
        b.broker_id = be.id;
        b.host = keep_hosts.emplace_back(be.host.empty() ? host : be.host);
        b.port = be.port;
        b.rack = keep_hosts.emplace_back(be.rack);
        b.rack_null = be.rack.empty();
        b.is_fenced = fenced;
    }
    respond(c, 60, v, corr, resp);
    return true;
}

bool stream_run::describe_log_dirs(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeLogDirsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeLogDirsResponse resp;
    const auto dirs = m_data_dirs.empty() ? std::vector<std::string>{m_data_dir} : m_data_dirs;
    for (const auto& root : dirs)
    {
    auto& d = resp.results.emplace_back();
    d.log_dir = root;
    struct statvfs fs{};
    if (::statvfs(root.c_str(), &fs) == 0)
    {
        d.total_bytes = static_cast<int64_t>(fs.f_blocks * fs.f_frsize);
        d.usable_bytes = static_cast<int64_t>(fs.f_bavail * fs.f_frsize);
    }
    else
        d.total_bytes = d.usable_bytes = -1;
    for (const auto& [name, parts] : m_parts)
    {
        bool wanted = q.topics_null;
        std::vector<int32_t> which;
        for (const auto& t : q.topics)
            if (t.topic == name)
            {
                wanted = true;
                which = t.partitions;
            }
        if (!wanted)
            continue;
        auto& dt = d.topics.emplace_back();
        dt.name = name;
        for (const auto& p : parts)
            if (p && p->log && p->log->dir().starts_with(root + "/") &&
                (which.empty() || std::find(which.begin(), which.end(), p->index) != which.end()))
                dt.partitions.push_back({p->index, static_cast<int64_t>(p->log->bytes()), 0,
                                         std::any_of(m_dir_moves.begin(), m_dir_moves.end(), [&](const dir_move& m) {
                                             return m.topic == name && m.index == p->index && m.phase < 2;
                                         })});
    }
    }
    respond(c, 35, v, corr, resp);
    return true;
}

bool stream_run::describe_producers(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeProducersRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeProducersResponse resp;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.topics.emplace_back();
        tr.name = t.name;
        const topic_meta* tm = m_topics.find(t.name);
        for (const int32_t pi : t.partition_indexes)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition_index = pi;
            pr.error_message_null = true;
            partition* p = tm ? local(tm->name, pi) : nullptr;
            if (!tm)
                pr.error_code = err::unknown_topic_or_partition;
            else if (!may(*c, acl_op::read, acl_resource::topic, tm->name))
                pr.error_code = err::topic_authorization_failed;
            else if (!p)
                pr.error_code = err::not_leader_or_follower;
            else
                for (const auto& [pid, e] : p->producers)
                    pr.active_producers.push_back(
                        {pid, e.epoch, e.recent.empty() ? -1 : e.recent.back().last_seq, e.last_ts, -1, e.txn_first});
        }
    }
    respond(c, 61, v, corr, resp);
    return true;
}

bool stream_run::describe_topic_partitions(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeTopicPartitionsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeTopicPartitionsResponse resp;
    resp.next_cursor_null = true;
    const auto add = [&](const topic_meta* tm, std::string_view asked) {
        auto& e = resp.topics.emplace_back();
        e.topic_authorized_operations = INT32_MIN;
        if (!tm)
        {
            e.error_code = err::unknown_topic_or_partition;
            e.name = asked;
            return;
        }
        e.name = tm->name;
        e.topic_id = tm->id;
        e.is_internal = tm->internal;
        for (size_t i = 0; i < tm->owners.size(); ++i)
        {
            auto& p = e.partitions.emplace_back();
            p.partition_index = static_cast<int32_t>(i);
            p.leader_id = leader_broker(tm->owners[i]);
            p.leader_epoch = epoch_of(*tm, i);
            for (const int32_t r : replicas_of(*tm, i))
                p.replica_nodes.push_back(leader_broker(r));
            for (const int32_t r : isr_of(*tm, i))
                p.isr_nodes.push_back(leader_broker(r));
            for (const int32_t r : elr_of(*tm, i))
                p.eligible_leader_replicas.push_back(leader_broker(r));
            p.eligible_leader_replicas_null = false;
            p.last_known_elr_null = false;
        }
    };
    if (q.topics.empty())
        for (const auto& [n, t] : m_topics.all())
            add(&t, n);
    else
        for (const auto& t : q.topics)
            add(m_topics.find(t.name), t.name);
    respond(c, 75, v, corr, resp);
    return true;
}

namespace
{
// A rule in Kafka's terms: its resource type, name, pattern (3 literal, 4 prefixed), principal, host, operation and
// permission (3 allow, 2 deny).
struct kafka_acl
{
    int8_t type, pattern, op, perm;
    std::string_view name, principal, host;
};

kafka_acl kafka_view(const acl_rule& r)
{
    return {acl_table::kafka_resource(r.resource), static_cast<int8_t>(r.prefixed ? 4 : 3), acl_table::kafka_op(r.op),
            static_cast<int8_t>(r.allow ? 3 : 2), r.name, r.principal,
            r.any_host ? std::string_view("*") : std::string_view(r.host_text)};
}

// Kafka's AclBindingFilter: 1 is ANY for the numbers, a null string any; pattern 2 (MATCH) takes the literal name,
// the wildcard and every prefix of it.
bool filter_matches(const kafka_acl& a, int8_t type, bool name_null, std::string_view name, int8_t pattern,
                    bool principal_null, std::string_view principal, bool host_null, std::string_view host, int8_t op,
                    int8_t perm)
{
    if (type != 1 && type != a.type)
        return false;
    if (pattern == 2)
    {
        if (!name_null && !(a.name == name || (a.pattern == 3 && a.name == "*") || (a.pattern == 4 && name.starts_with(a.name))))
            return false;
    }
    else
    {
        if (pattern != 1 && pattern != a.pattern)
            return false;
        if (!name_null && a.name != name)
            return false;
    }
    return (principal_null || a.principal == principal) && (host_null || a.host == host) && (op == 1 || op == a.op) &&
           (perm == 1 || perm == a.perm);
}
}   // namespace

bool stream_run::describe_acls(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeAclsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeAclsResponse resp;
    resp.error_message_null = true;
    if (m_owner.get_acl().empty())
    {
        resp.error_code = err::security_disabled;
        resp.error_message = "this stream keeps no ACLs: who signs in may do everything";
        resp.error_message_null = false;
    }
    else if (!administers(*c, acl_op::describe, acl_resource::cluster, "kafka-cluster"))
        resp.error_code = err::cluster_authorization_failed;
    else
        // The file's rules and the API's, a resource each, as kafka-acls.sh --list prints them.
        for (const auto& rule : m_acl_all.rules())
        {
            const kafka_acl a = kafka_view(rule);
            if (!filter_matches(a, q.resource_type_filter, q.resource_name_filter_null, q.resource_name_filter,
                                v >= 1 ? q.pattern_type_filter : 3, q.principal_filter_null, q.principal_filter,
                                q.host_filter_null, q.host_filter, q.operation, q.permission_type))
                continue;
            auto& res = resp.resources.emplace_back();
            res.resource_type = a.type;
            res.resource_name = a.name;
            res.pattern_type = a.pattern;
            auto& x = res.acls.emplace_back();
            x.principal = a.principal;
            x.host = a.host;
            x.operation = a.op;
            x.permission_type = a.perm;
        }
    respond(c, 29, v, corr, resp);
    return true;
}

bool stream_run::create_acls(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    // Shard 0 keeps the API's rules, as it keeps the topics.
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::CreateAclsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::CreateAclsResponse resp;
    std::deque<std::string> why;
    std::vector<acl_rule> rules = m_acl_api.rules();
    bool changed = false;
    for (const auto& cr : q.creations)
    {
        auto& out = resp.results.emplace_back();
        out.error_message_null = true;
        const auto fail = [&](int16_t e, std::string msg) {
            out.error_code = e;
            out.error_message = why.emplace_back(std::move(msg));
            out.error_message_null = false;
        };
        if (m_owner.get_acl().empty())
        {
            fail(err::security_disabled, "this stream keeps no ACLs; give it --acl, whose rules the API's join");
            continue;
        }
        if (!administers(*c, acl_op::alter, acl_resource::cluster, "kafka-cluster"))
        {
            fail(err::cluster_authorization_failed, "creating ACLs needs alter on the cluster");
            continue;
        }
        acl_rule rule;
        rule.allow = cr.permission_type == 3;
        rule.principal = std::string(cr.principal);
        const auto plain = [](std::string_view s) { return !s.empty() && s.find_first_of(" \t\r\n#") == std::string_view::npos; };
        if ((cr.permission_type != 3 && cr.permission_type != 2) || !acl_table::from_kafka_op(cr.operation, rule.op) ||
            !acl_table::from_kafka_resource(cr.resource_type, rule.resource) ||
            (cr.resource_pattern_type != 3 && cr.resource_pattern_type != 4) || !plain(cr.principal) ||
            rule.principal.find(':') == std::string::npos || !plain(cr.resource_name))
        {
            fail(err::invalid_request, "an ACL is ALLOW or DENY of an operation on a topic, group, transactional id, "
                                       "user or the cluster, LITERAL or PREFIXED, for a principal Type:name; names "
                                       "without spaces or #");
            continue;
        }
        if (rule.resource == acl_resource::cluster)
            rule.name = "kafka-cluster";
        else if (cr.resource_pattern_type == 4)
        {
            rule.name = std::string(cr.resource_name);
            rule.prefixed = true;
        }
        else if (cr.resource_name.size() > 1 && cr.resource_name.back() == '*')
        {
            fail(err::invalid_request, "a LITERAL name ending in * is read as a prefix here; ask for PREFIXED");
            continue;
        }
        else
            rule.name = std::string(cr.resource_name);
        if (cr.host != "*" && !cr.host.empty())
        {
            if (!socketley::ip_block::parse(cr.host, rule.host))
            {
                fail(err::invalid_request, "the host " + std::string(cr.host) + " is no address or block of them");
                continue;
            }
            rule.any_host = false;
            rule.host_text = std::string(cr.host);
        }
        if (std::find(rules.begin(), rules.end(), rule) != rules.end())
            continue;
        rules.push_back(std::move(rule));
        changed = true;
    }
    if (changed)
    {
        acl_table next;
        next.assign(std::move(rules));
        std::string failed;
        if (!socketley::replace_file(m_state_dir + "/meta/acl", "# socketley stream ACLs: written by the broker from CreateAcls and DeleteAcls\n" + next.text(),
                                     socketley::durability::data_and_dir, &failed))
            for (auto& out : resp.results)
            {
                if (out.error_code)
                    continue;
                out.error_code = err::kafka_storage_error;
                out.error_message = why.emplace_back(failed);
                out.error_message_null = false;
            }
        else
        {
            load_meta();
            tell_siblings();
        }
    }
    respond(c, 30, v, corr, resp);
    return true;
}

bool stream_run::delete_acls(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::DeleteAclsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DeleteAclsResponse resp;
    const bool security = !m_owner.get_acl().empty();
    const bool allowed = security && administers(*c, acl_op::alter, acl_resource::cluster, "kafka-cluster");
    std::vector<acl_rule> keep = m_acl_api.rules();
    std::vector<bool> gone(keep.size(), false);
    // The rules matched, the API's first in the order kept, those of the file reported as not removable.
    std::deque<acl_rule> reported;
    for (const auto& f : q.filters)
    {
        auto& fr = resp.filter_results.emplace_back();
        fr.error_message_null = true;
        if (!security)
        {
            fr.error_code = err::security_disabled;
            fr.error_message = "this stream keeps no ACLs";
            fr.error_message_null = false;
            continue;
        }
        if (!allowed)
        {
            fr.error_code = err::cluster_authorization_failed;
            continue;
        }
        const auto matches = [&](const acl_rule& rule) {
            return filter_matches(kafka_view(rule), f.resource_type_filter, f.resource_name_filter_null,
                                  f.resource_name_filter, f.pattern_type_filter, f.principal_filter_null,
                                  f.principal_filter, f.host_filter_null, f.host_filter, f.operation, f.permission_type);
        };
        const auto report = [&](const acl_rule& rule, int16_t e) {
            const kafka_acl a = kafka_view(reported.emplace_back(rule));
            auto& m = fr.matching_acls.emplace_back();
            m.error_code = e;
            m.error_message_null = e == 0;
            if (e)
                m.error_message = "the rule is in the --acl file; it is removed there, not by the API";
            m.resource_type = a.type;
            m.resource_name = a.name;
            m.pattern_type = a.pattern;
            m.principal = a.principal;
            m.host = a.host;
            m.operation = a.op;
            m.permission_type = a.perm;
        };
        for (size_t i = 0; i < keep.size(); ++i)
            if (!gone[i] && matches(keep[i]))
            {
                gone[i] = true;
                report(keep[i], err::none);
            }
        for (const auto& rule : m_acl.rules())
            if (matches(rule))
                report(rule, err::invalid_request);
    }
    if (std::find(gone.begin(), gone.end(), true) != gone.end())
    {
        std::vector<acl_rule> left;
        for (size_t i = 0; i < keep.size(); ++i)
            if (!gone[i])
                left.push_back(keep[i]);
        acl_table next;
        next.assign(std::move(left));
        std::string failed;
        if (!socketley::replace_file(m_state_dir + "/meta/acl", "# socketley stream ACLs: written by the broker from CreateAcls and DeleteAcls\n" + next.text(),
                                     socketley::durability::data_and_dir, &failed))
        {
            for (auto& fr : resp.filter_results)
                for (auto& m : fr.matching_acls)
                    if (!m.error_code)
                    {
                        m.error_code = err::kafka_storage_error;
                        m.error_message = "the ACLs could not be written";
                        m.error_message_null = false;
                    }
        }
        else
        {
            load_meta();
            tell_siblings();
        }
    }
    respond(c, 31, v, corr, resp);
    return true;
}

bool stream_run::describe_scram(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::DescribeUserScramCredentialsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::DescribeUserScramCredentialsResponse resp;
    resp.error_message_null = true;
    if (!admin_may(*c, acl_op::describe))
    {
        resp.error_code = err::cluster_authorization_failed;
        respond(c, 50, v, corr, resp);
        return true;
    }
    std::deque<std::string> names;
    const auto credentials = [&](const std::string& user, auto& out) {
        for (const bool sha512 : {false, true})
        {
            const std::string* text = m_users.scram_of(user, sha512);
            if (!text && !m_users.hash_of(user))
                text = m_scram.of(user, sha512);
            socketley::sasl::scram_credential cred;
            if (text && socketley::sasl::scram_parse(*text, cred))
                out.credential_infos.push_back({static_cast<int8_t>(sha512 ? 2 : 1), cred.iterations});
        }
    };
    if (q.users_null || q.users.empty())
    {
        // Every user the API gave; the --users file's are named only when asked for, as its file says them.
        for (const auto& [user, e] : m_scram.all())
        {
            if (m_users.hash_of(user))
                continue;
            auto& res = resp.results.emplace_back();
            res.user = names.emplace_back(user);
            res.error_message_null = true;
            credentials(user, res);
        }
    }
    else
        for (size_t i = 0; i < q.users.size(); ++i)
        {
            auto& res = resp.results.emplace_back();
            res.user = q.users[i].name;
            res.error_message_null = true;
            const std::string user(q.users[i].name);
            bool twice = false;
            for (size_t j = 0; j < q.users.size(); ++j)
                twice = twice || (j != i && q.users[j].name == q.users[i].name);
            if (twice)
            {
                res.error_code = 92;
                res.error_message = "the user is named twice";
                res.error_message_null = false;
                continue;
            }
            credentials(user, res);
            if (res.credential_infos.empty())
            {
                res.error_code = 91;
                res.error_message = "the user has no SCRAM credential";
                res.error_message_null = false;
            }
        }
    respond(c, 50, v, corr, resp);
    return true;
}

bool stream_run::alter_scram(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::AlterUserScramCredentialsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::AlterUserScramCredentialsResponse resp;
    scram_store next = m_scram;
    std::deque<std::string> why;
    // One result a user, its first error the one said.
    std::map<std::string, size_t> at;
    const auto result = [&](std::string_view user) -> k::AlterUserScramCredentialsResponse::AlterUserScramCredentialsResult& {
        auto [it, made] = at.emplace(std::string(user), resp.results.size());
        if (made)
        {
            auto& res = resp.results.emplace_back();
            res.user = user;
            res.error_message_null = true;
        }
        return resp.results[it->second];
    };
    const auto fail = [&](std::string_view user, int16_t e, std::string msg) {
        auto& res = result(user);
        if (res.error_code)
            return;
        res.error_code = e;
        res.error_message = why.emplace_back(std::move(msg));
        res.error_message_null = false;
    };
    const bool allowed = admin_may(*c, acl_op::alter);
    // Every alteration of a user is checked first, and a user's are made all or none, as Kafka makes them.
    for (const auto& d : q.deletions)
    {
        result(d.name);
        if (!allowed)
            fail(d.name, err::cluster_authorization_failed, "altering SCRAM credentials needs alter on the cluster");
        else if (d.mechanism != 1 && d.mechanism != 2)
            fail(d.name, err::unsupported_sasl_mechanism, "SCRAM-SHA-256 and SCRAM-SHA-512 are served");
        else if (m_users.hash_of(d.name))
            fail(d.name, err::invalid_request, "the user is in the --users file; it is changed there");
        else if (!m_scram.of(d.name, d.mechanism == 2))
            fail(d.name, 91, "the user has no such SCRAM credential");
    }
    for (const auto& u : q.upsertions)
    {
        result(u.name);
        const size_t want = u.mechanism == 2 ? 64 : 32;
        if (!allowed)
            fail(u.name, err::cluster_authorization_failed, "altering SCRAM credentials needs alter on the cluster");
        else if (u.mechanism != 1 && u.mechanism != 2)
            fail(u.name, err::unsupported_sasl_mechanism, "SCRAM-SHA-256 and SCRAM-SHA-512 are served");
        else if (u.name.empty() || u.name.size() > 255)
            fail(u.name, 93, "a user is named, in at most 255 bytes");
        else if (u.iterations < 4096 || u.iterations > 16384 || u.salt.empty() || u.salted_password.size() != want)
            fail(u.name, 93, "a credential takes 4096 to 16384 iterations, a salt and the salted password of its hash");
        else if (m_users.hash_of(u.name))
            fail(u.name, err::invalid_request, "the user is in the --users file; it is changed there");
    }
    bool changed = false;
    const auto clean = [&](std::string_view user) { return result(user).error_code == err::none; };
    for (const auto& d : q.deletions)
        if (clean(d.name))
            changed = next.erase(std::string(d.name), d.mechanism == 2) || changed;
    for (const auto& u : q.upsertions)
        if (clean(u.name))
        {
            const auto cred = socketley::sasl::scram_from_salted(
                u.mechanism == 2 ? socketley::sasl::scram_hash::sha512 : socketley::sasl::scram_hash::sha256,
                u.salted_password, u.salt, u.iterations);
            next.set(std::string(u.name), u.mechanism == 2, socketley::sasl::scram_text(cred));
            changed = true;
        }
    if (changed)
    {
        std::string failed;
        if (!socketley::replace_file(m_state_dir + "/meta/scram", next.save(), socketley::durability::data_and_dir, &failed))
            for (auto& res : resp.results)
            {
                if (res.error_code)
                    continue;
                res.error_code = err::kafka_storage_error;
                res.error_message = why.emplace_back(failed);
                res.error_message_null = false;
            }
        else
        {
            load_meta();
            tell_siblings();
        }
    }
    respond(c, 51, v, corr, resp);
    return true;
}

bool stream_run::sasl_handshake(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::SaslHandshakeRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::SaslHandshakeResponse resp;
    // SCRAM gives no password away and is offered on any port; PLAIN sends it, so only over TLS or from this machine.
    // The --users file's accounts and those AlterUserScramCredentials gave.
    const bool accounts = !m_owner.get_users().empty() || !m_scram.empty() || !m_tokens.empty();
    const bool keys = !m_owner.get_keys().empty();
    // A bearer token is as good as a password for its hour, so it is taken where PLAIN is.
    const bool tokens = m_idp && (c->loopback || c->ssl);
    if (accounts)
    {
        resp.mechanisms.push_back("SCRAM-SHA-256");
        resp.mechanisms.push_back("SCRAM-SHA-512");
    }
    // In a cluster PLAIN is offered on any port, for the other nodes' fetchers, whose password is an HMAC; any other
    // account's PLAIN on a cleartext port is still refused when it comes (sasl_step).
    if (((accounts || keys) && (c->loopback || c->ssl)) || m_clustered)
        resp.mechanisms.push_back("PLAIN");
    if (tokens)
        resp.mechanisms.push_back("OAUTHBEARER");
    c->scram.reset();
    c->sasl = 0;
    if (accounts && q.mechanism == "SCRAM-SHA-256")
        c->sasl = 2;
    else if (accounts && q.mechanism == "SCRAM-SHA-512")
        c->sasl = 3;
    else if (q.mechanism == "PLAIN" && (((accounts || keys) && (c->loopback || c->ssl)) || m_clustered))
        c->sasl = 1;
    else if (tokens && q.mechanism == "OAUTHBEARER")
        c->sasl = 4;
    else
        resp.error_code = err::unsupported_sasl_mechanism;
    c->bare_sasl = v == 0 && c->sasl != 0;
    respond(c, 17, v, corr, resp);
    return true;
}

bool stream_run::sasl_token(const std::shared_ptr<kconn>& c, std::string_view frame)
{
    // After SaslHandshake v0 a token is answered by a token in a frame of its own, and a refusal ends the connection.
    return sasl_step(c, frame, [this](const std::shared_ptr<kconn>& cc, int16_t e, const std::string&,
                                      const std::string& bytes) {
        if (e)
        {
            server_of(cc)->close_conn(cc);
            return;
        }
        char head[4];
        seglog::store_be32(head, static_cast<int32_t>(bytes.size()));
        cc->out.append(head, 4);
        cc->out.append(bytes);
        m_c.bytes_out += 4 + bytes.size();
    });
}

bool stream_run::sasl_authenticate(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::SaslAuthenticateRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    return sasl_step(c, q.auth_bytes, [this, v, corr](const std::shared_ptr<kconn>& cc, int16_t e,
                                                      const std::string& why, const std::string& bytes) {
        k::SaslAuthenticateResponse resp;
        resp.error_code = e;
        resp.error_message = why;
        resp.error_message_null = e == 0;
        resp.auth_bytes = bytes;
        // KIP-368: a client told how long its session lasts signs in again before then, on the same connection.
        if (!e && cc->session_ends_ms)
            resp.session_lifetime_ms = std::max<int64_t>(1, cc->session_ends_ms - socketley::wall::now_ms());
        respond(cc, 36, v, corr, resp);
    });
}

bool stream_run::sasl_step(const std::shared_ptr<kconn>& c, std::string_view token, const sasl_answer& answer)
{
    const auto refuse = [&](int16_t e, std::string why) {
        c->sasl = 0;
        c->scram.reset();
        answer(c, e, why, std::string());
        return true;
    };
    if (c->sasl == 0)
        return refuse(err::illegal_sasl_state, "SaslHandshake agreed no mechanism");
    const std::string from = c->peer.ss_family == AF_INET || c->peer.ss_family == AF_INET6
                                 ? socketley::address_key(peer_text(c->peer).substr(1))
                                 : std::string();
    const auto now = std::chrono::steady_clock::now();
    if (const int64_t wait = from.empty() ? 0 : m_misses.barred_for(from, now); wait > 0)
        return refuse(err::sasl_authentication_failed,
                      "too many failed sign-ins from this address; again in " + std::to_string(wait) + "s");
    const char* mechanism = c->sasl == 1 ? "PLAIN" : c->sasl == 2 ? "SCRAM-SHA-256" : c->sasl == 3 ? "SCRAM-SHA-512"
                                                                                       : "OAUTHBEARER";
    const auto missed = [this, from, mechanism] {
        ++m_c.auth_failed;
        ++m_auth_failed_by[mechanism];
        if (!from.empty())
            m_misses.missed(from, std::chrono::steady_clock::now());
    };
    if (c->sasl == 4)
    {
        // RFC 7628: the gs2 header, then `auth=Bearer <token>` among the key-value pairs.
        std::string user, token_text;
        socketley::idp::session_verifier::who who;
        if (!socketley::sasl::parse_bearer("OAUTHBEARER", token, user, token_text) ||
            !m_idp->check_bearer(token_text, who, true))
        {
            missed();
            return refuse(err::sasl_authentication_failed,
                          "Authentication failed: the token is not one the idp gave a client of --idp-audience, or it expired");
        }
        // A person signs in as their username, a service as client:<id>; an authzid must name the same.
        const std::string name = who.service || who.username.empty() ? who.sub : who.username;
        if (!user.empty() && user != name && user != who.sub)
        {
            missed();
            return refuse(err::sasl_authentication_failed, "Authentication failed: the authorization id is not the token's");
        }
        if (c->authed && c->principal != "User:" + name)
            return refuse(err::sasl_authentication_failed,
                          "Authentication failed: signing in again must keep the principal (KIP-368)");
        if (!sign_in(c, name, from_idp))
            return refuse(err::sasl_authentication_failed, "Authentication failed: refused by the stream's script");
        c->session_ends_ms = who.expires > 0 ? who.expires * 1000 : 0;
        // A person's account is asked again every second; a service has none, and its token ends it.
        c->idp_sub = who.service ? std::string() : who.sub;
        c->idp_admin = !who.service && who.admin;
        c->groups = who.service ? std::vector<std::string>{} : who.groups;
        c->idp_sid = who.sid;
        c->idp_signed_in_ms = who.issued_ms;
        answer(c, err::none, std::string(), std::string());
        return true;
    }
    if (c->sasl == 1)
    {
        socketley::sasl::plain_message m;
        if (!socketley::sasl::parse_plain(token, m))
        {
            missed();
            return refuse(err::sasl_authentication_failed, "Authentication failed: Invalid username or password");
        }
        // Another node of the cluster, fetching as a replica: its password is the cluster key's HMAC of its name.
        if (m_clustered && std::string_view(m.user).starts_with("__node."))
        {
            const std::string node(std::string_view(m.user).substr(7));
            if (!m_nodes.find(node) || !socketley::crypto::secure_equal(replica_password(m_nodes.secret, node), m.secret))
            {
                missed();
                return refuse(err::sasl_authentication_failed, "Authentication failed: Invalid username or password");
            }
            c->authed = true;
            c->node_peer = true;
            c->principal = "Node:" + node;
            c->sasl = 0;
            answer(c, err::none, std::string(), std::string());
            return true;
        }
        // PLAIN gives the password away, so a cleartext port takes it only from this machine (a node's is an HMAC).
        if (!c->loopback && !c->ssl)
        {
            missed();
            return refuse(err::sasl_authentication_failed, "PLAIN is taken over TLS or from this machine only");
        }
        // A --keys key is its secret, compared in constant time, before the --users file's scrypt.
        if (const auto key = m_keys.find(std::string(m.user)); key != m_keys.end())
        {
            if (!socketley::crypto::secure_equal(key->second.secret, m.secret))
            {
                missed();
                return refuse(err::sasl_authentication_failed, "Authentication failed: Invalid username or password");
            }
            if (!sign_in(c, std::string(m.user), from_keys))
                return refuse(err::sasl_authentication_failed, "Authentication failed: refused by the stream's script");
            answer(c, err::none, std::string(), std::string());
            return true;
        }
        // scrypt costs tens of milliseconds, which the loop does not spend; a name nobody has costs the same.
        if (!m_pool.enabled())
            return refuse(err::sasl_authentication_failed, "PLAIN cannot be checked now; sign in with SCRAM");
        const std::string* hash = m_users.hash_of(m.user);
        auto matched = std::make_shared<bool>(false);
        std::weak_ptr<kconn> weak = c;
        const bool known = hash != nullptr;
        const auto checked = [this, weak, answer, matched, known, user = std::string(m.user), missed] {
            auto cc = weak.lock();
            if (!cc || cc->dead)
                return;
            if (*matched && known && sign_in(cc, user, from_users))
                answer(cc, err::none, std::string(), std::string());
            else if (*matched && known)
                answer(cc, err::sasl_authentication_failed, "Authentication failed: refused by the stream's script",
                       std::string());
            else
            {
                missed();
                cc->sasl = 0;
                answer(cc, err::sasl_authentication_failed, "Authentication failed: Invalid username or password",
                       std::string());
            }
            finish(cc);
        };
        m_pool.submit(m_pool.next_lane(),
                      [h = known ? *hash : m_stand_in_hash, pw = m.secret, matched] {
                          *matched = socketley::crypto::password_matches(h, pw);
                      },
                      // After the turn, since a pool that runs work in line would answer before the request is held.
                      [this, alive = m_alive, checked] {
                          if (*alive)
                              later(checked);
                      });
        return false;
    }
    const auto hash = c->sasl == 2 ? socketley::sasl::scram_hash::sha256 : socketley::sasl::scram_hash::sha512;
    const char* mech = c->sasl == 2 ? "SCRAM-SHA-256" : "SCRAM-SHA-512";
    std::string why;
    if (!c->scram)
    {
        c->scram = std::make_unique<socketley::sasl::scram_server>(hash);
        std::string user;
        if (!c->scram->client_first(token, user, why))
        {
            missed();
            return refuse(err::sasl_authentication_failed, why);
        }
        socketley::sasl::scram_credential cred;
        const std::string* text = nullptr;
        // A delegation token signs in as its id, with the extension tokenauth=true (KIP-48).
        if (c->scram->extension("tokenauth") == "true")
        {
            if (const delegation_token* t = m_tokens.by_id(user); t && t->expiry_ms > socketley::wall::now_ms())
                text = c->sasl == 3 ? &t->scram512 : &t->scram256;
        }
        else
        {
            text = m_users.scram_of(user, c->sasl == 3);
            if (!text && !m_users.hash_of(user))
                text = m_scram.of(user, c->sasl == 3);
        }
        // A name nobody has, or one without the field, is given a stand-in, so the answer says nothing of who exists.
        if (!text || !socketley::sasl::scram_parse(*text, cred))
            cred = socketley::sasl::scram_server::stand_in(hash, m_stand_in_secret, user);
        answer(c, err::none, std::string(), c->scram->server_first(cred));
        return true;
    }
    std::string final_msg;
    if (!c->scram->client_final(token, final_msg, why))
    {
        missed();
        return refuse(err::sasl_authentication_failed,
                      std::string("Authentication failed during authentication due to invalid credentials with SASL "
                                  "mechanism ") + mech);
    }
    const std::string user = c->scram->user();
    if (c->scram->extension("tokenauth") == "true")
    {
        const delegation_token* t = m_tokens.by_id(user);
        if (!t || t->expiry_ms <= socketley::wall::now_ms())
        {
            missed();
            return refuse(err::sasl_authentication_failed, "the delegation token expired");
        }
        if (!token_owner_stands(t->owner))
        {
            missed();
            return refuse(err::sasl_authentication_failed, "the delegation token's owner has no account any more");
        }
        // The token's owner is who the connection acts as, until the token expires.
        const auto [type, owner] = principal_parts(t->owner);
        (void)type;
        const int64_t ends = t->expiry_ms;
        if (!sign_in(c, std::string(owner), from_token))
            return refuse(err::sasl_authentication_failed, "Authentication failed: refused by the stream's script");
        c->principal = t->owner;
        c->token_id = user;
        c->session_ends_ms = ends;
        answer(c, err::none, std::string(), final_msg);
        return true;
    }
    if (!sign_in(c, user, m_users.scram_of(user, c->sasl == 3) || m_users.hash_of(user) ? from_users : from_api))
        return refuse(err::sasl_authentication_failed, "Authentication failed: refused by the stream's script");
    answer(c, err::none, std::string(), final_msg);
    return true;
}

// ─── leaders and reassignments (P2) ─────────────────────────────────────────

bool stream_run::elect_leaders(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::ElectLeadersRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ElectLeadersResponse resp;
    // The answer goes once the elections are committed: its names are kept here, not viewed in the topics (replaced
    // when the records are applied) or in the request (gone by then).
    std::deque<std::string> keep;
    const bool allowed = administers(*c, acl_op::alter, acl_resource::cluster, "kafka-cluster");
    const int8_t type = v >= 1 ? q.election_type : 0;
    bool changed = false;
    if (!allowed && v >= 1)
        resp.error_code = err::cluster_authorization_failed;
    else if (q.topic_partitions_null)
    {
        // Every partition: only those an election was needed for are named, as Kafka answers.
        for (const auto& [name, tc] : m_topics.all())
        {
            topic_meta* tm = m_topics.find_mut(name);
            k::ElectLeadersResponse::ReplicaElectionResult* tr = nullptr;
            for (size_t i = 0; i < tm->owners.size(); ++i)
            {
                const int16_t e = allowed ? elect_partition(*tm, i, type) : err::cluster_authorization_failed;
                if (e == err::election_not_needed)
                    continue;
                changed = changed || e == err::none;
                if (!tr)
                {
                    tr = &resp.replica_election_results.emplace_back();
                    tr->topic = keep.emplace_back(tm->name);
                }
                tr->partition_result.push_back({static_cast<int32_t>(i), e, {}, true});
            }
        }
    }
    else
        for (const auto& t : q.topic_partitions)
        {
            auto& tr = resp.replica_election_results.emplace_back();
            tr.topic = keep.emplace_back(t.topic);
            topic_meta* tm = m_topics.find_mut(t.topic);
            for (const int32_t p : t.partitions)
            {
                int16_t e = err::cluster_authorization_failed;
                if (!allowed) {}
                else if (!tm || p < 0 || static_cast<size_t>(p) >= tm->owners.size())
                    e = err::unknown_topic_or_partition;
                else
                    e = elect_partition(*tm, static_cast<size_t>(p), type);
                changed = changed || e == err::none;
                tr.partition_result.push_back({p, e, {}, true});
            }
        }
    if (changed)
        topics_saved();
    return answer_after_meta(c, 43, v, corr, std::move(resp), std::move(keep));
}

bool stream_run::alter_reassignments(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    if (m_shard != 0 && !c->forwarded)
        return forward(c, m_frame);
    k::AlterPartitionReassignmentsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::AlterPartitionReassignmentsResponse resp;
    resp.allow_replication_factor_change = q.allow_replication_factor_change;
    resp.error_message_null = true;
    std::deque<std::string> keep;
    if (!administers(*c, acl_op::alter, acl_resource::cluster, "kafka-cluster"))
    {
        resp.error_code = err::cluster_authorization_failed;
        respond(c, 45, v, corr, resp);
        return true;
    }
    const bool allow_rf = v < 1 || q.allow_replication_factor_change;
    bool changed = false;
    for (const auto& t : q.topics)
    {
        auto& tr = resp.responses.emplace_back();
        tr.name = t.name;
        topic_meta* tm = m_topics.find_mut(t.name);
        for (const auto& p : t.partitions)
        {
            auto& pr = tr.partitions.emplace_back();
            pr.partition_index = p.partition_index;
            pr.error_message_null = true;
            std::string why;
            if (!tm || p.partition_index < 0 || static_cast<size_t>(p.partition_index) >= tm->owners.size())
                pr.error_code = err::unknown_topic_or_partition;
            else
                pr.error_code = reassign_partition(*tm, static_cast<size_t>(p.partition_index),
                                                   p.replicas_null ? nullptr : &p.replicas, allow_rf, why, changed);
            if (!why.empty())
            {
                pr.error_message = keep.emplace_back(std::move(why));
                pr.error_message_null = false;
            }
        }
    }
    if (changed)
        topics_saved();
    return answer_after_meta(c, 45, v, corr, std::move(resp), std::move(keep));
}

bool stream_run::list_reassignments(const std::shared_ptr<kconn>& c, int16_t v, int32_t corr, k::reader& r)
{
    k::ListPartitionReassignmentsRequest q;
    if (!q.decode(r, v))
        return bad_request(c);
    k::ListPartitionReassignmentsResponse resp;
    resp.error_message_null = true;
    if (!administers(*c, acl_op::describe, acl_resource::cluster, "kafka-cluster"))
    {
        resp.error_code = err::cluster_authorization_failed;
        respond(c, 46, v, corr, resp);
        return true;
    }
    const auto one = [&](const topic_meta& t, size_t p, k::ListPartitionReassignmentsResponse::OngoingTopicReassignment*& tr) {
        if (!reassigning(t, p))
            return;
        if (!tr)
        {
            tr = &resp.topics.emplace_back();
            tr->name = t.name;
        }
        tr->partitions.push_back({static_cast<int32_t>(p), replicas_of(t, p), adding_of(t, p), removing_of(t, p)});
    };
    if (q.topics_null)
        for (const auto& [name, t] : m_topics.all())
        {
            k::ListPartitionReassignmentsResponse::OngoingTopicReassignment* tr = nullptr;
            for (size_t i = 0; i < t.owners.size(); ++i)
                one(t, i, tr);
        }
    else
        for (const auto& t : q.topics)
        {
            const topic_meta* tm = m_topics.find(t.name);
            if (!tm)
                continue;
            k::ListPartitionReassignmentsResponse::OngoingTopicReassignment* tr = nullptr;
            for (const int32_t p : t.partition_indexes)
                if (p >= 0 && static_cast<size_t>(p) < tm->owners.size())
                    one(*tm, static_cast<size_t>(p), tr);
        }
    respond(c, 46, v, corr, resp);
    return true;
}

}   // namespace socketley::stream
