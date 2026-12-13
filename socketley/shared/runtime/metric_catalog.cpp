#include "metric_catalog.h"

#include <algorithm>
#include <array>
#include <charconv>

#include "stats_text.h"

namespace socketley::metric_catalog
{

const char* kind_name(kind k)
{
    switch (k)
    {
        case kind::counter: return "counter";
        case kind::gauge:   return "gauge";
        case kind::untyped: return "untyped";
        case kind::histogram: return "histogram";
    }
    return "untyped";
}

namespace
{

constexpr field counter(std::string_view key, std::string_view name, std::string_view help, merge how = merge::sum)
{
    return field{key, family{name, kind::counter, help}, {}, {}, how};
}

constexpr field gauge(std::string_view key, std::string_view name, std::string_view help, merge how = merge::sum)
{
    return field{key, family{name, kind::gauge, help}, {}, {}, how};
}

// A latency_histogram line, written as the family's buckets, sum and count.
constexpr field histogram(std::string_view key, std::string_view name, std::string_view help)
{
    return field{key, family{name, kind::histogram, help}};
}

// One of fine_latency_histogram's lines: its first bucket a microsecond, for what is answered from memory.
constexpr field fine_histogram(std::string_view key, std::string_view name, std::string_view help)
{
    field f{key, family{name, kind::histogram, help}};
    f.fine = true;
    return f;
}

// A figure of a family several figures share, told apart by one label.
constexpr field member(std::string_view key, const family& f, std::string_view label, std::string_view value)
{
    return field{key, f, label, value};
}

// A family of figures named by the rest of their keys, after `key`: one label, or two (`a/b`).
constexpr field labeled(std::string_view key, const family& f, std::string_view label, std::string_view label2 = {})
{
    return field{key, f, label, {}, merge::sum, true, false, label2};
}

std::string decode_label_value(std::string_view v)
{
    std::string out;
    out.reserve(v.size());
    for (size_t i = 0; i < v.size(); ++i)
    {
        unsigned x = 0;
        if (v[i] == '%' && i + 2 < v.size() &&
            std::from_chars(v.data() + i + 1, v.data() + i + 3, x, 16).ec == std::errc{})
        {
            out += static_cast<char>(x);
            i += 2;
        }
        else
            out += v[i];
    }
    return out;
}

// A figure left to the catch-all family, named for how its shards merge.
constexpr field unnamed(std::string_view key, merge how)
{
    return field{key, family{}, {}, {}, how};
}

// ── QUIC, of every runtime that has an endpoint: storage's and a proxy's HTTP/3, a dns runtime's --doq and the
// forwarders it dials. One family a figure for all three types, which /metrics writes under one head.
constexpr family quic_connections{"socketley_quic_connections_total", kind::counter,
                                  "QUIC connections a runtime's endpoints accepted or dialled."};
constexpr family quic_handshakes{"socketley_quic_handshakes_total", kind::counter,
                                 "QUIC handshakes a runtime's endpoints finished."};
constexpr family quic_retries{"socketley_quic_retries_total", kind::counter,
                              "Retries a runtime's QUIC endpoints sent a client to prove its address."};
constexpr family quic_lost{"socketley_quic_lost_packets_total", kind::counter,
                           "QUIC packets a runtime's connections found lost."};
constexpr family quic_received{"socketley_quic_received_bytes_total", kind::counter,
                               "Bytes a runtime's QUIC connections received."};
constexpr family quic_sent{"socketley_quic_sent_bytes_total", kind::counter, "Bytes a runtime's QUIC connections sent."};
constexpr family quic_rtt{"socketley_quic_rtt_seconds", kind::histogram,
                          "The smoothed round trip of each QUIC connection a runtime's endpoints ended."};
#define SOCKETLEY_QUIC_FIELDS \
    field{"quic_connections", quic_connections}, field{"quic_handshakes", quic_handshakes}, \
    field{"quic_retries", quic_retries}, field{"quic_packets_lost", quic_lost}, \
    field{"quic_bytes_received", quic_received}, field{"quic_bytes_sent", quic_sent}, field{"quic_rtt", quic_rtt}

// ── --challenge, of a proxy and a web runtime: one family a figure for both, which /metrics writes under one head.
constexpr family challenge_pages{"socketley_challenge_pages_total", kind::counter,
                                  "Challenge pages a runtime sent instead of the page asked for."};
constexpr family challenge_answers{"socketley_challenge_answers_total", kind::counter,
                                    "Answers to a challenge's task, by result: solved, wrong, or expired (a task "
                                    "of this runtime's whose 5 minutes had passed)."};
// Of the two below, a sharded runtime's figure is its busiest shard's, since each shard judges the clients it serves.
constexpr family challenge_nets_hard{"socketley_challenge_networks_raised", kind::gauge,
                                     "Networks asked more work now for the challenges they left unsolved."};
constexpr family challenge_prints_hard{"socketley_challenge_fingerprints_raised", kind::gauge,
                                       "TLS fingerprints asked more work now for the challenges they left unsolved."};
#define SOCKETLEY_CHALLENGE_FIELDS \
    field{"challenge_pages", challenge_pages}, member("challenge_solved", challenge_answers, "result", "solved"), \
    member("challenge_wrong", challenge_answers, "result", "wrong"), \
    member("challenge_expired", challenge_answers, "result", "expired"), \
    field{"challenge_nets_hard", challenge_nets_hard, {}, {}, merge::max}, \
    field{"challenge_prints_hard", challenge_prints_hard, {}, {}, merge::max}

// ── storage ─────────────────────────────────────────────────────────────────

constexpr family storage_requests{"socketley_storage_requests_total", kind::counter,
                                  "Requests a storage runtime served, by operation."};
constexpr family storage_errors{"socketley_storage_errors_total", kind::counter,
                                "S3 errors a storage runtime answered, by code."};
constexpr family storage_share_sessions{"socketley_storage_share_sessions", kind::gauge,
                                        "Signed-in network drive sessions, by protocol."};
constexpr family storage_share_opens{"socketley_storage_share_opens", kind::gauge,
                                     "Files and folders network drives hold open, by protocol."};
constexpr family storage_share_requests{"socketley_storage_share_requests_total", kind::counter,
                                        "Network drive requests answered, by protocol and operation."};
constexpr family storage_share_errors{"socketley_storage_share_errors_total", kind::counter,
                                      "Network drive requests answered with an error, by protocol and status."};
constexpr family storage_share_bytes_read{"socketley_storage_share_bytes_read_total", kind::counter,
                                          "File bytes network drives read for their clients."};
constexpr family storage_share_bytes_written{"socketley_storage_share_bytes_written_total", kind::counter,
                                             "File bytes network drives wrote for their clients."};
constexpr family storage_share_logins{"socketley_storage_share_logins_total", kind::counter,
                                      "Network drive sign-ins, by protocol, method and result."};
constexpr family storage_share_breaks{"socketley_storage_share_lease_breaks_total", kind::counter,
                                      "Leases and oplocks network drives called back, by cause (open, write, rename, delete, "
                                      "setinfo) and by the protocol whose request made it (smb, nfs, sftp, ftp, s3, "
                                      "webdav, cluster, other)."};
constexpr family storage_share_compressed{"socketley_storage_share_smb_compressed_frames_total", kind::counter,
                                          "SMB 3.1.1 frames sent or taken compressed, by direction."};
constexpr family storage_share_commits{"socketley_storage_share_commits_total", kind::counter,
                                       "Files network drives committed as objects, by result."};
constexpr family storage_share_moves{"socketley_storage_share_moves_total", kind::counter,
                                     "Renames and server-side copies, by kind."};
constexpr family storage_share_sealed{"socketley_storage_smb_encrypted_bytes_total", kind::counter,
                                      "SMB message bytes taken and sent sealed, by cipher and direction."};
constexpr family storage_av{"socketley_storage_av_total", kind::counter,
                            "Objects streamed to clamd after they were written (--clamav), by what it said: clean, "
                            "found or unscanned."};

constexpr field storage_fields[] = {
    SOCKETLEY_QUIC_FIELDS,
    gauge("search_indexed", "socketley_storage_search_documents", "Names a storage runtime's name indexes hold."),
    gauge("search_unready", "socketley_storage_search_unready",
          "Libraries whose name index does not answer yet, as after a start or a reindex."),
    counter("search_answered", "socketley_storage_search_answered_total",
            "Libraries a web search was answered for from the name index."),
    counter("search_batches", "socketley_storage_search_batches_total", "Batches written to the name indexes."),
    gauge("buckets", "socketley_storage_buckets", "Buckets a storage runtime holds.", merge::first),
    gauge("objects", "socketley_storage_objects", "Objects a storage runtime holds."),
    gauge("bytes", "socketley_storage_bytes_stored", "Object bytes a storage runtime holds."),
    counter("bytes_in", "socketley_storage_bytes_received_total",
            "Bytes a storage runtime read from its clients, including protocol framing."),
    counter("bytes_out", "socketley_storage_bytes_sent_total",
            "Bytes a storage runtime wrote to its clients, including protocol framing."),
    counter("zero_copy_bytes", "socketley_storage_zero_copy_bytes_total",
            "Object bytes sent from file to socket without entering the process."),
    counter("tls_handshakes", "socketley_storage_tls_handshakes_total", "TLS handshakes a storage runtime completed."),
    counter("tls_failures", "socketley_storage_tls_failures_total", "TLS handshakes that failed or never finished."),
    counter("h2_conns", "socketley_storage_http2_connections_total", "Connections a storage runtime served over HTTP/2."),
    counter("h2_streams", "socketley_storage_http2_streams_total",
            "HTTP/2 streams a storage runtime opened, one per request."),
    counter("h2_refused", "socketley_storage_http2_refused_total",
            "HTTP/2 streams refused for the limit on those open at once."),
    counter("h2_resets_in", "socketley_storage_http2_resets_received_total", "HTTP/2 streams the client reset."),
    counter("h2_resets_out", "socketley_storage_http2_resets_sent_total", "HTTP/2 streams a storage runtime reset."),
    counter("h2_goaways", "socketley_storage_http2_goaways_total", "HTTP/2 connections a storage runtime ended with GOAWAY."),
    counter("h3_conns", "socketley_storage_http3_connections_total", "QUIC connections a storage runtime served over HTTP/3."),
    gauge("h3_open", "socketley_storage_http3_open_connections", "QUIC connections a storage runtime has open now."),
    counter("h3_streams", "socketley_storage_http3_streams_total",
            "HTTP/3 streams a storage runtime opened, one per request."),
    counter("h3_retries", "socketley_storage_http3_retries_total",
            "Retry packets a storage runtime sent to make new clients prove their address."),
    counter("h3_forwarded", "socketley_storage_http3_forwarded_total",
            "QUIC packets a shard handed to the shard holding their connection, after a client moved."),
    counter("notify_sent", "socketley_storage_notify_sent_total", "Event notifications delivered."),
    counter("notify_failed", "socketley_storage_notify_failed_total", "Event notification attempts that failed."),
    gauge("notify_queued", "socketley_storage_notify_queued", "Event notifications waiting to be delivered."),
    counter("notify_dropped", "socketley_storage_notify_dropped_total", "Event notifications dropped past the queue's bound."),
    gauge("replication_pending", "socketley_storage_replication_pending",
          "Versions and delete markers waiting to be replicated."),
    counter("replication_completed", "socketley_storage_replication_completed_total",
            "Versions and delete markers a replication target took."),
    counter("replication_failed", "socketley_storage_replication_failed_total",
            "Versions a replication target refused for good."),
    counter("replication_retries", "socketley_storage_replication_retries_total", "Replication attempts tried again."),
    counter("replication_bytes", "socketley_storage_replication_bytes_total", "Body bytes replication targets took."),
    gauge("cluster_pending", "socketley_storage_cluster_pending", "Changes waiting for another node of the cluster."),
    counter("cluster_sent", "socketley_storage_cluster_sent_total", "Changes the other nodes of the cluster took."),
    counter("cluster_failed", "socketley_storage_cluster_failed_total", "Changes the other nodes refused for good."),
    counter("cluster_in", "socketley_storage_cluster_received_total", "Bucket, IAM and share records other nodes sent."),
    gauge("cluster_seeding", "socketley_storage_cluster_seeding",
          "Nodes this runtime has not yet sent everything it holds."),
    counter("cluster_overflows", "socketley_storage_cluster_overflows_total", "Queues for a node let go for a full resend."),
    counter("cluster_synced", "socketley_storage_cluster_synced_total", "Writes answered once the nodes sync names had them."),
    counter("cluster_sync_timeouts", "socketley_storage_cluster_sync_timeouts_total",
            "Writes answered when their wait for the nodes was over."),
    counter("scrub_objects", "socketley_storage_scrub_objects_total", "Versions the scrub read back."),
    counter("scrub_bytes", "socketley_storage_scrub_bytes_total", "Bytes the scrub read back."),
    counter("scrub_corrupt", "socketley_storage_scrub_corrupt_total", "Copies the scrub found whose bytes are not their MD5's."),
    counter("scrub_passes", "socketley_storage_scrub_passes_total", "Whole passes of the scrub."),
    counter("scrub_heals", "socketley_storage_scrub_heals_total", "Corrupt copies another node was asked to send again."),
    counter("scrub_unhealed", "socketley_storage_scrub_unhealed_total", "Corrupt copies no other node held whole."),
    counter("compressed_objects", "socketley_storage_compressed_objects_total", "Versions compressed where they lie."),
    counter("compressed_bytes_in", "socketley_storage_compressed_bytes_in_total", "Bytes of the versions compressed."),
    counter("compressed_bytes_out", "socketley_storage_compressed_bytes_out_total",
            "What the versions compressed take on disk."),
    counter("tier_moved", "socketley_storage_tier_moved_total", "Versions a lifecycle moved to a tier."),
    counter("tier_moved_bytes", "socketley_storage_tier_moved_bytes_total", "Bytes of the versions moved to a tier."),
    counter("tier_failed", "socketley_storage_tier_failed_total", "Moves to a tier that did not finish."),
    counter("tier_reads", "socketley_storage_tier_reads_total", "Windows read back from a tier for a client."),
    counter("tier_read_failures", "socketley_storage_tier_read_failures_total", "Windows a tier did not give back."),
    counter("lifecycle_expired", "socketley_storage_lifecycle_expired_total", "Objects and versions lifecycle rules removed."),
    counter("lifecycle_aborted", "socketley_storage_lifecycle_aborted_total", "Uploads lifecycle rules aborted."),
    counter("multipart_completed", "socketley_storage_multipart_completed_total", "Multipart uploads completed."),
    counter("media_made", "socketley_storage_media_made_total", "Thumbnails and stream segments made."),
    counter("media_failed", "socketley_storage_media_failed_total", "Media that could not be made."),
    counter("fsyncs", "socketley_storage_fsyncs_total", "Syncs the store made for durability."),
    histogram("request_latency", "socketley_storage_request_duration_seconds",
              "S3 requests from their first byte to their whole answer sent."),
    member("gets", storage_requests, "op", "get"),
    member("heads", storage_requests, "op", "head"),
    member("puts", storage_requests, "op", "put"),
    member("deletes", storage_requests, "op", "delete"),
    member("lists", storage_requests, "op", "list"),
    member("copies", storage_requests, "op", "copy"),
    field{"error_", storage_errors, "code", {}, merge::sum, true},
    // The network drives (share_P76 8.7).
    member("share_smb_sessions", storage_share_sessions, "protocol", "smb"),
    member("share_smb_opens", storage_share_opens, "protocol", "smb"),
    field{"share_smb_op_", storage_share_requests, "op", {}, merge::sum, true, false, {}, false, "protocol", "smb"},
    field{"share_smb_err_", storage_share_errors, "code", {}, merge::sum, true, false, {}, false, "protocol", "smb"},
    member("share_smb_bytes_read", storage_share_bytes_read, "protocol", "smb"),
    member("share_smb_bytes_written", storage_share_bytes_written, "protocol", "smb"),
    field{"share_smb_login_ok_", storage_share_logins, "method", {}, merge::sum, true, false, {}, false, "protocol", "smb",
          "result", "ok"},
    field{"share_smb_login_fail_", storage_share_logins, "method", {}, merge::sum, true, false, {}, false, "protocol", "smb",
          "result", "fail"},
    labeled("share_breaks_", storage_share_breaks, "cause", "proto"),
    member("share_smb_compressed_in", storage_share_compressed, "direction", "in"),
    member("share_smb_compressed_out", storage_share_compressed, "direction", "out"),
    counter("share_smb_channels_bound", "socketley_storage_share_smb_channels_bound_total",
            "SMB connections bound to a session as a further channel (multichannel)."),
    counter("share_smb_relayed_to_shard", "socketley_storage_share_smb_relayed_to_shard_total",
            "SMB over QUIC connections taken by one shard and relayed to the shard that serves their client."),
    field{"share_commits_", storage_share_commits, "result", {}, merge::sum, true},
    field{"share_moves_", storage_share_moves, "kind", {}, merge::sum, true},
    field{"av_", storage_av, "result", {}, merge::sum, true},
    counter("share_audit_lines", "socketley_storage_share_audit_lines_total",
            "Lines the network drives' audit took: sign-ins, changes, refusals, what clamd found."),
    counter("share_worm_refused", "socketley_storage_share_worm_refused_total",
            "Changes of files a share's worm holds, refused."),
    gauge("share_staged_bytes", "socketley_storage_share_staged_bytes", "Bytes network drives hold in files being written."),
    field{"share_smb_sealed_in_", storage_share_sealed, "cipher", {}, merge::sum, true, false, {}, false, "direction", "in"},
    field{"share_smb_sealed_out_", storage_share_sealed, "cipher", {}, merge::sum, true, false, {}, false, "direction", "out"},
    gauge("share_smb_credits", "socketley_storage_smb_credits_granted",
          "SMB credits granted and not used yet, every connection's and channel's."),
    gauge("share_notify_watchers", "socketley_storage_share_notify_watchers",
          "Folders network drive clients watch for changes (CHANGE_NOTIFY)."),
    gauge("share_locks", "socketley_storage_share_locks", "Byte-range locks network drive clients hold."),
    histogram("share_commit_latency", "socketley_storage_share_commit_seconds",
              "Network drive files from the close that asks their commit to their bytes being the object's."),
    // Every shard holds a whole copy of these.
    unnamed("max_bytes", merge::first),
    unnamed("tls", merge::first),
    unnamed("shard_index", merge::first),
};

// ── mail ────────────────────────────────────────────────────────────────────

constexpr field mail_fields[] = {
    counter("mail_received", "socketley_mail_received_total", "Messages a mail runtime took."),
    counter("imap_search_indexed", "socketley_mail_search_documents_indexed_total",
            "Messages a mail runtime's shards wrote to its users' search indexes."),
    counter("imap_search_judged", "socketley_mail_search_documents_judged_total",
            "Messages a search judged by what the index kept rather than by reading them."),
    counter("mail_delivered", "socketley_mail_delivered_total", "Recipients a mail runtime delivered to."),
    counter("mail_deferred", "socketley_mail_deferred_total", "Tries a mail runtime put off."),
    counter("mail_bounced", "socketley_mail_bounced_total", "Recipients a mail runtime failed for good."),
    counter("mail_stored", "socketley_mail_stored_total", "Messages put into mailboxes."),
    gauge("mail_queued", "socketley_mail_queued", "Messages waiting in a mail runtime's queue."),
    gauge("mail_queued_bytes", "socketley_mail_queued_bytes", "Bytes waiting in a mail runtime's queue."),
    counter("mail_quarantined", "socketley_mail_quarantined_total", "Messages put into Junk."),
    counter("auth_failed", "socketley_mail_auth_failed_total", "Sign-ins a mail runtime refused."),
    histogram("mail_delivery_latency", "socketley_mail_delivery_duration_seconds",
              "Remote delivery attempts from a connection taking a message to the answer for its recipients, in loop "
              "turns."),
    field{"mail_self_listed", family{"socketley_mail_blocklisted", kind::gauge,
                                     "1 while a blocklist of its --dnsbl names the address a mail runtime sends from."},
          {}, {}, merge::max, false, true},
};

// ── tunnel ──────────────────────────────────────────────────────────────────

constexpr field tunnel_fields[] = {
    gauge("links", "socketley_tunnel_links", "Links a tunnel holds now: agents and people at an edge, the edge at an agent."),
    gauge("agents", "socketley_tunnel_agents", "Agents an edge knows, joined or invited."),
    counter("streams", "socketley_tunnel_streams_total", "Streams a tunnel opened for visitors and people."),
    counter("refused", "socketley_tunnel_refused_total", "Upgrades and streams a tunnel refused."),
    counter("visitors_refused", "socketley_tunnel_visitors_refused_total", "Requests a protected service's auth refused."),
    counter("bytes_in", "socketley_tunnel_bytes_in_total", "Bytes a tunnel read from its local connections and sent on."),
    counter("bytes_out", "socketley_tunnel_bytes_out_total", "Bytes a tunnel received and wrote to its local connections."),
    gauge("shares", "socketley_tunnel_shares", "Ports people share at an edge now."),
    gauge("flows", "socketley_tunnel_flows", "UDP flows a tunnel carries now, a visitor each."),
    counter("datagrams", "socketley_tunnel_datagrams_total", "UDP datagrams a tunnel carried onto its link."),
    counter("datagrams_dropped", "socketley_tunnel_datagrams_dropped_total",
            "UDP datagrams a tunnel dropped: no agent, a full link, too many flows, or cut."),
    gauge("agents_joined", "socketley_tunnel_agents_joined", "Agents an edge knows that have joined, so are expected linked."),
    gauge("agents_connected", "socketley_tunnel_agents_connected", "Agents an edge has a link to now."),
    counter("links_made", "socketley_tunnel_links_made_total", "Links a tunnel made, agents and people at an edge."),
    counter("joined", "socketley_tunnel_joins_total", "Invited agents that joined an edge."),
    counter("shared", "socketley_tunnel_shares_made_total", "Ports people shared at an edge."),
};

// ── server ──────────────────────────────────────────────────────────────────

constexpr field server_fields[] = {
    gauge("peak_connections", "socketley_server_peak_connections", "The most connections a server held at once.",
          merge::max),
    gauge("upstreams_connected", "socketley_server_upstreams_connected", "Upstreams a server has a connection to now."),
    gauge("upstreams_configured", "socketley_server_upstreams", "Upstreams a server was given.", merge::first),
    counter("cache_requests", "socketley_server_cache_requests_total", "Requests a server posted to its cache runtime."),
    gauge("cache_requests_pending", "socketley_server_cache_requests_pending",
          "Requests to its cache runtime a server is waiting on."),
    counter("cache_requests_refused", "socketley_server_cache_requests_refused_total",
            "Requests to its cache runtime refused for a full queue."),
    counter("cache_store_batches_dropped", "socketley_server_cache_store_batches_dropped_total",
            "Batches of messages for the cache a server dropped, so messages the cache does not hold."),
    histogram("http_latency", "socketley_server_http_request_duration_seconds",
              "HTTP requests from their head to their whole answer handed to the socket, in loop turns."),
    unnamed("mode", merge::first),
    unnamed("master_fd", merge::first),
};

// ── client ──────────────────────────────────────────────────────────────────

constexpr field client_fields[] = {
    counter("dial_attempts", "socketley_client_dial_attempts_total",
            "Connects a client tried, beside the connections the kernel confirmed."),
};

// ── proxy ───────────────────────────────────────────────────────────────────

constexpr field proxy_fields[] = {
    SOCKETLEY_QUIC_FIELDS,
    SOCKETLEY_CHALLENGE_FIELDS,
    gauge("backend_connections", "socketley_proxy_backend_connections", "Connections a proxy holds to its backends now."),
    gauge("backends", "socketley_proxy_backends", "Backends a proxy was given.", merge::first),
    gauge("declared_routes", "socketley_proxy_declared_routes", "Routes a proxy enforces out of what its backends declared.",
          merge::first),
    gauge("healthy_backends", "socketley_proxy_healthy_backends", "Backends its health checks find healthy now.",
          merge::first),
    gauge("open_circuits", "socketley_proxy_open_circuits", "Backends a proxy's circuit breaker keeps closed off now.",
          merge::max),
    counter("backend_responses", "socketley_proxy_backend_responses_total",
            "Responses a proxy's backends answered whole, HTTP only."),
    counter("backend_failures", "socketley_proxy_backend_failures_total",
            "Backend connects and exchanges that failed, which its circuit breaker counts."),
    counter("files_served", "socketley_proxy_files_served_total",
            "Files a FastCGI proxy answered from --root itself, without the application server."),
    counter("files_not_modified", "socketley_proxy_files_not_modified_total",
            "Of those, the ones answered 304 because the client's copy was still the file."),
    gauge("pooled_connections", "socketley_proxy_pooled_connections", "Idle backend connections a proxy keeps for reuse."),
    gauge("parked_connections", "socketley_proxy_parked_connections",
          "Backend connections kept on a keep-alive client for its next request."),
    gauge("peak_connections", "socketley_proxy_peak_connections", "The most client connections a proxy held at once.",
          merge::max),
    counter("h2_conns", "socketley_proxy_http2_connections_total", "Connections a proxy served over HTTP/2."),
    counter("h2_streams", "socketley_proxy_http2_streams_total", "HTTP/2 streams a proxy opened, one per request."),
    counter("doh_handed", "socketley_proxy_doh_handed_total",
            "TLS connections an entrance handed whole to the resolver whose name their ClientHello asked for."),
    counter("h2_refused", "socketley_proxy_http2_refused_total", "HTTP/2 streams refused for the limit on those open at once."),
    counter("h2_resets_in", "socketley_proxy_http2_resets_received_total", "HTTP/2 streams the client reset."),
    counter("h2_resets_out", "socketley_proxy_http2_resets_sent_total", "HTTP/2 streams a proxy reset."),
    counter("h2_goaways", "socketley_proxy_http2_goaways_total", "HTTP/2 connections a proxy ended with GOAWAY."),
    counter("h3_conns", "socketley_proxy_http3_connections_total", "QUIC connections a proxy served over HTTP/3."),
    counter("h3_streams", "socketley_proxy_http3_streams_total", "HTTP/3 streams a proxy opened, one per request."),
    counter("h3_retries", "socketley_proxy_http3_retries_total",
            "Retry packets a proxy sent to make new clients prove their address."),
    counter("h3_forwarded", "socketley_proxy_http3_forwarded_total",
            "QUIC packets a shard handed to the shard holding their connection."),
    histogram("request_latency", "socketley_proxy_request_duration_seconds",
              "HTTP requests from their head to the last byte of their backend's answer, in loop turns."),
    histogram("connect_latency", "socketley_proxy_backend_connect_duration_seconds",
              "New backend connections from the connect to its completion, in loop turns."),
    histogram("first_byte_latency", "socketley_proxy_backend_first_byte_seconds",
              "HTTP requests from the backend being asked, or connected, to its answer's first byte, in loop turns."),
};

// ── cache ───────────────────────────────────────────────────────────────────

constexpr field cache_fields[] = {
    gauge("keys", "socketley_cache_keys", "Keys a cache holds."),
    counter("commands_processed", "socketley_cache_commands_total", "Commands a cache ran."),
    counter("get_hits", "socketley_cache_get_hits_total", "Reads that found their key."),
    counter("get_misses", "socketley_cache_get_misses_total", "Reads that found no key."),
    counter("keys_expired", "socketley_cache_keys_expired_total", "Keys a cache removed when their time was up."),
    gauge("memory_used", "socketley_cache_memory_used_bytes", "Memory a cache's data takes, as its limit counts it."),
    gauge("max_memory", "socketley_cache_max_memory_bytes", "The memory a cache was limited to, 0 for none."),
    gauge("channels", "socketley_cache_channels", "Pub/sub channels with a subscriber."),
    gauge("followers", "socketley_cache_followers", "Replicas following this cache now."),
    gauge("master_link", "socketley_cache_master_link", "1 while a replica has a connection to its leader."),
    gauge("master_sync_in_progress", "socketley_cache_master_sync_in_progress",
          "1 while a replica's connection to its leader has not finished its first sync."),
    histogram("batch_latency", "socketley_cache_batch_duration_seconds",
              "A read's commands to their replies handed to the socket, per flush, in loop turns."),
    unnamed("mode", merge::first),
    unnamed("eviction", merge::first),
    unnamed("repl_role", merge::first),
};

// ── db ──────────────────────────────────────────────────────────────────────

// A db's shards read one store, so what it holds is any shard's and what they did is the sum.
constexpr field db_fields[] = {
    gauge("documents", "socketley_db_documents", "Documents a db holds.", merge::first),
    gauge("collections", "socketley_db_collections", "Collections a db holds.", merge::first),
    gauge("bytes", "socketley_db_bytes", "Document bytes a db holds.", merge::first),
    gauge("max_bytes", "socketley_db_max_bytes", "The bytes a db was limited to, 0 for none.", merge::first),
    gauge("disk_bytes", "socketley_db_disk_bytes", "Bytes a db's files take on disk.", merge::first),
    gauge("segments", "socketley_db_segments", "Journal segments a db keeps.", merge::first),
    counter("merges", "socketley_db_merges_total", "Merges of journal segments.", merge::first),
    gauge("keys", "socketley_db_keys", "Service keys a db accepts.", merge::first),
    gauge("seq", "socketley_db_sequence", "The sequence number of a db's last write.", merge::max),
    gauge("durable", "socketley_db_durable_sequence", "The last write a db knows is on disk.", merge::max),
    counter("cache_hits", "socketley_db_cache_hits_total", "Document reads its cache answered."),
    counter("cache_misses", "socketley_db_cache_misses_total", "Document reads that went to disk."),
    counter("reads", "socketley_db_reads_total", "Reads a db answered."),
    counter("writes", "socketley_db_writes_total", "Writes a db took."),
    counter("queries", "socketley_db_queries_total", "Queries a db answered."),
    counter("syncs", "socketley_db_syncs_total", "Syncs a db made for durability."),
    counter("refused", "socketley_db_refused_total", "Requests a db refused."),
    counter("conflicts", "socketley_db_conflicts_total", "Writes refused for a revision that was not the latest."),
    counter("expired", "socketley_db_expired_total", "Documents a db removed when their time was up."),
    gauge("feeds", "socketley_db_feeds", "Change feeds open now."),
    counter("events_sent", "socketley_db_events_sent_total", "Changes a db sent on its feeds."),
    counter("backups", "socketley_db_backups_total", "Backups a db made."),
    counter("backup_failures", "socketley_db_backup_failures_total", "Backups that failed."),
    counter("script_calls", "socketley_db_script_calls_total", "Calls of a db's script."),
    gauge("replica_connected", "socketley_db_replica_connected", "1 while a replica db has a connection to its primary.",
          merge::max),
    counter("replicated", "socketley_db_replicated_total", "Writes a replica took from its primary."),
    counter("resets", "socketley_db_replica_resets_total", "Times a replica started again from a full copy."),
    histogram("request_latency", "socketley_db_request_duration_seconds",
              "Requests from their arrival to their answer, a wait for the disk or another shard included, in loop "
              "turns."),
};

// ── dns ─────────────────────────────────────────────────────────────────────

constexpr family dns_queries{"socketley_dns_queries_total", kind::counter, "Queries a dns runtime took, by transport."};
constexpr family dns_responses{"socketley_dns_responses_total", kind::counter,
                               "Answers a dns runtime gave, by response code."};
constexpr family dns_cache_lookups{"socketley_dns_cache_lookups_total", kind::counter,
                                   "Questions a resolver looked up in its cache, by what it found."};
constexpr family dns_validations{"socketley_dns_validations_total", kind::counter,
                                 "Answers a resolver validated by DNSSEC, by the verdict."};
constexpr family dns_upstream_by_transport{"socketley_dns_upstream_queries_by_transport_total", kind::counter,
                                           "Questions a resolver sent to encrypted forwarders, by transport."};
constexpr family dns_ede{"socketley_dns_ede_total", kind::counter,
                         "Answers a resolver gave with an extended DNS error (RFC 8914), by its code."};

// Labelled by what is known only at run time, the rest of a prefixed key: a list's file or address cut to its last
// segment, a policy group's name ("policy" and "default" for a policy rule and a client in no group).
constexpr family dns_blocked_by_list{"socketley_dns_blocked_by_list_total", kind::counter,
                                     "Questions a resolver blocked, by the list (or the policy) that named them."};
constexpr family dns_blocked_by_group{"socketley_dns_blocked_by_group_total", kind::counter,
                                      "Questions a resolver blocked, by the asking client's group."};

constexpr family dns_trust_anchors{"socketley_dns_trust_anchors", kind::gauge,
                                   "The root's keys a resolver follows (RFC 5011), by their state."};

// The zones' self-check, a family a check (zone_probe.h), labelled by the zone: 1 good, 0 failing.
constexpr family dns_zone_check_delegation{"socketley_dns_zone_check_delegation", kind::gauge,
                                    "A dns runtime's zones checked from outside: delegation, 1 good and 0 failing."};
constexpr family dns_zone_check_ns{"socketley_dns_zone_check_ns", kind::gauge,
                                    "A dns runtime's zones checked from outside: ns, 1 good and 0 failing."};
constexpr family dns_zone_check_glue{"socketley_dns_zone_check_glue", kind::gauge,
                                    "A dns runtime's zones checked from outside: glue, 1 good and 0 failing."};
constexpr family dns_zone_check_ds{"socketley_dns_zone_check_ds", kind::gauge,
                                    "A dns runtime's zones checked from outside: ds, 1 good and 0 failing."};
constexpr family dns_zone_check_chain{"socketley_dns_zone_check_chain", kind::gauge,
                                    "A dns runtime's zones checked from outside: chain, 1 good and 0 failing."};
constexpr family dns_zone_check_serial{"socketley_dns_zone_check_serial", kind::gauge,
                                    "A dns runtime's zones checked from outside: serial, 1 good and 0 failing."};
constexpr family dns_zone_check_signatures{"socketley_dns_zone_check_signatures", kind::gauge,
                                    "A dns runtime's zones checked from outside: signatures, 1 good and 0 failing."};

constexpr field dns_fields[] = {
    SOCKETLEY_QUIC_FIELDS,
    gauge("zones", "socketley_dns_zones", "Zones a dns runtime serves.", merge::first),
    gauge("records", "socketley_dns_records", "Records in the zones a dns runtime serves.", merge::first),
    member("udp_queries", dns_queries, "transport", "udp"),
    member("tcp_queries", dns_queries, "transport", "tcp"),
    member("dot_queries", dns_queries, "transport", "dot"),
    member("doh_requests", dns_queries, "transport", "doh"),
    member("doq_queries", dns_queries, "transport", "doq"),
    member("noerror", dns_responses, "rcode", "NOERROR"),
    member("nxdomain", dns_responses, "rcode", "NXDOMAIN"),
    member("refused", dns_responses, "rcode", "REFUSED"),
    member("formerr", dns_responses, "rcode", "FORMERR"),
    member("notimp", dns_responses, "rcode", "NOTIMP"),
    member("other_rcode", dns_responses, "rcode", "other"),
    counter("truncated", "socketley_dns_truncated_total", "UDP answers cut short for TCP."),
    counter("referrals", "socketley_dns_referrals_total", "Answers that referred to another server."),
    counter("dropped", "socketley_dns_dropped_total", "Queries dropped unanswered as malformed."),
    counter("rrl_dropped", "socketley_dns_rrl_dropped_total", "Answers response rate limiting dropped."),
    counter("rrl_slipped", "socketley_dns_rrl_slipped_total", "Answers response rate limiting cut short instead."),
    counter("send_failed", "socketley_dns_send_failed_total", "Answers the kernel would not send."),
    counter("tcp_conns", "socketley_dns_tcp_connections_total", "TCP connections a dns runtime took."),
    counter("tcp_refused", "socketley_dns_tcp_refused_total", "TCP connections refused past the limit."),
    counter("tcp_evicted", "socketley_dns_tcp_evicted_total", "Idle TCP connections closed to make room."),
    counter("transfers", "socketley_dns_transfers_total", "Zone transfers served."),
    counter("transfers_refused", "socketley_dns_transfers_refused_total", "Zone transfers refused."),
    counter("notify_sent", "socketley_dns_notify_sent_total", "NOTIFY messages sent to secondaries."),
    counter("notify_acked", "socketley_dns_notify_acked_total", "NOTIFY messages a secondary answered."),
    counter("notify_given_up", "socketley_dns_notify_given_up_total", "NOTIFY messages given up on."),
    counter("zone_reloads", "socketley_dns_zone_reloads_total", "Zone files read again after a change."),
    counter("zone_reload_failures", "socketley_dns_zone_reload_failures_total",
            "Zone files that changed and could not be read."),
    // A resolver's.
    counter("resolver_queries", "socketley_dns_resolver_queries_total", "Questions a resolver was asked to resolve."),
    member("cache_hits", dns_cache_lookups, "result", "hit"),
    member("cache_misses", dns_cache_lookups, "result", "miss"),
    member("cache_stale", dns_cache_lookups, "result", "stale"),
    member("cache_prefetch", dns_cache_lookups, "result", "prefetch"),
    gauge("cache_bytes", "socketley_dns_cache_bytes", "Bytes of answers a resolver's cache holds.", merge::max),
    counter("blocked", "socketley_dns_blocked_total", "Questions a resolver's lists, script or policy blocked."),
    field{"blocked_list_", dns_blocked_by_list, "list", {}, merge::sum, true},
    field{"blocked_group_", dns_blocked_by_group, "group", {}, merge::sum, true},
    field{"trust_anchors_", dns_trust_anchors, "state", {}, merge::max, true},
    field{"zone_check_delegation_", dns_zone_check_delegation, "zone", {}, merge::max, true},
    field{"zone_check_ns_", dns_zone_check_ns, "zone", {}, merge::max, true},
    field{"zone_check_glue_", dns_zone_check_glue, "zone", {}, merge::max, true},
    field{"zone_check_ds_", dns_zone_check_ds, "zone", {}, merge::max, true},
    field{"zone_check_chain_", dns_zone_check_chain, "zone", {}, merge::max, true},
    field{"zone_check_serial_", dns_zone_check_serial, "zone", {}, merge::max, true},
    field{"zone_check_signatures_", dns_zone_check_signatures, "zone", {}, merge::max, true},
    gauge("nta", "socketley_dns_negative_trust_anchors", "Zones a resolver gives unvalidated (RFC 7646).", merge::max),
    gauge("healthy", "socketley_dns_healthy",
          "1 while a resolver's own question to the root answers (what BIRD or FRR announce an anycast route by).",
          merge::max),
    counter("health_checks", "socketley_dns_health_checks_total", "Health questions a resolver asked itself."),
    counter("health_failed", "socketley_dns_health_failed_total", "Health questions that found no answer."),
    counter("authority_dot_probes", "socketley_dns_authority_dot_probes_total",
            "Authoritative servers probed on port 853 (RFC 9539)."),
    counter("authority_dot_probe_ok", "socketley_dns_authority_dot_probe_ok_total",
            "RFC 9539 probes a DNS over TLS session answered."),
    counter("authority_dot_queries", "socketley_dns_authority_dot_queries_total",
            "Questions to authoritative servers asked over DNS over TLS (RFC 9539)."),
    counter("authority_doq_queries", "socketley_dns_authority_doq_queries_total",
            "Of the questions to authoritative servers over encryption (RFC 9539), those over DNS over QUIC."),
    counter("authority_dot_failed", "socketley_dns_authority_dot_failed_total",
            "Questions to authoritative servers over DNS over TLS whose session failed; the server is asked over port 53 for a day."),
    counter("rate_limited", "socketley_dns_rate_limited_total", "Questions past a client's --rate-limit."),
    counter("resolver_servfail", "socketley_dns_resolver_servfail_total", "Questions a resolver answered SERVFAIL."),
    counter("upstream_queries", "socketley_dns_upstream_queries_total", "Questions a resolver sent upstream."),
    counter("upstream_failed", "socketley_dns_upstream_failed_total", "Upstream questions that failed."),
    counter("upstream_timeouts", "socketley_dns_upstream_timeouts_total", "Upstream questions given up on."),
    counter("upstream_edns_fallback", "socketley_dns_upstream_edns_fallback_total",
            "Servers that answered an OPT with FORMERR or NOTIMP, asked without EDNS from then on."),
    counter("upstream_cookie_bad", "socketley_dns_upstream_cookie_bad_total",
            "Upstream answers whose client cookie was not the one sent, taken as forged."),
    member("upstream_dot_sent", dns_upstream_by_transport, "transport", "dot"),
    member("upstream_doh_sent", dns_upstream_by_transport, "transport", "doh"),
    member("upstream_doq_sent", dns_upstream_by_transport, "transport", "doq"),
    member("upstream_h3_sent", dns_upstream_by_transport, "transport", "h3"),
    counter("upstream_tls_failed", "socketley_dns_upstream_tls_failed_total",
            "Questions to encrypted forwarders (tls://, https://, quic://, h3://) their connection failed."),
    member("validated_secure", dns_validations, "result", "secure"),
    member("validated_insecure", dns_validations, "result", "insecure"),
    member("validated_bogus", dns_validations, "result", "bogus"),
    counter("synthesized", "socketley_dns_synthesized_total",
            "Questions a resolver answered from a secure zone's validated NSEC, NSEC3 and wildcard records."),
    gauge("denial_records", "socketley_dns_denial_records",
          "NSEC, NSEC3 and wildcard records a resolver keeps to answer from."),
    gauge("jobs_busy", "socketley_dns_jobs_busy", "Questions a resolver is resolving now."),
    counter("jobs_refused", "socketley_dns_jobs_refused_total",
            "Client questions a resolver answered SERVFAIL (EDE 14) at once, its pool of questions under way full."),
    gauge("list_rules", "socketley_dns_list_rules", "Rules of a resolver's block and allow lists.", merge::max),
    counter("list_compiles", "socketley_dns_list_compiles_total", "Times a resolver's lists were compiled."),
    counter("dot_conns", "socketley_dns_dot_connections_total", "DNS over TLS connections a dns runtime took."),
    counter("dot_handshake_failed", "socketley_dns_dot_handshake_failed_total", "DoT handshakes that failed."),
    counter("doq_conns", "socketley_dns_doq_connections_total", "DNS over QUIC connections a dns runtime took."),
    counter("doq_protocol_errors", "socketley_dns_doq_protocol_errors_total",
            "DoQ connections ended for a protocol error (RFC 9250 4.3)."),
    counter("doh_forbidden", "socketley_dns_doh_forbidden_total", "DoH requests from clients --recursion does not name."),
    counter("doh_direct", "socketley_dns_doh_direct_total",
            "DoH requests the entrance handed to the resolver through its DoH mailbox, not over HTTP/1.1."),
    counter("doh_handed", "socketley_dns_doh_handed_total",
            "Client connections the entrance handed to the resolver whole, whose TLS and HTTP it answers itself."),
    counter("doh_handed_refused", "socketley_dns_doh_handed_refused_total",
            "Connections handed to the resolver whose ClientHello asked for a name its certificate does not carry."),
    counter("doh_h2_streams", "socketley_dns_doh_h2_streams_total",
            "HTTP/2 streams opened on the client connections the entrance handed to the resolver."),
    histogram("upstream_rtt", "socketley_dns_upstream_rtt_seconds",
              "Upstream exchanges of a resolver from the question sent to its answer, in loop turns."),
    histogram("resolve_latency", "socketley_dns_resolve_duration_seconds",
              "Questions a resolver's cache did not hold, from the client's asking to its answer, in loop turns."),
    member("ede_0", dns_ede, "code", "0"),
    member("ede_1", dns_ede, "code", "1"),
    member("ede_2", dns_ede, "code", "2"),
    member("ede_3", dns_ede, "code", "3"),
    member("ede_4", dns_ede, "code", "4"),
    member("ede_5", dns_ede, "code", "5"),
    member("ede_6", dns_ede, "code", "6"),
    member("ede_7", dns_ede, "code", "7"),
    member("ede_8", dns_ede, "code", "8"),
    member("ede_9", dns_ede, "code", "9"),
    member("ede_10", dns_ede, "code", "10"),
    member("ede_11", dns_ede, "code", "11"),
    member("ede_12", dns_ede, "code", "12"),
    member("ede_13", dns_ede, "code", "13"),
    member("ede_14", dns_ede, "code", "14"),
    member("ede_15", dns_ede, "code", "15"),
    member("ede_16", dns_ede, "code", "16"),
    member("ede_17", dns_ede, "code", "17"),
    member("ede_18", dns_ede, "code", "18"),
    member("ede_19", dns_ede, "code", "19"),
    member("ede_20", dns_ede, "code", "20"),
    member("ede_21", dns_ede, "code", "21"),
    member("ede_22", dns_ede, "code", "22"),
    member("ede_23", dns_ede, "code", "23"),
    member("ede_24", dns_ede, "code", "24"),
    member("ede_25", dns_ede, "code", "25"),
    member("ede_26", dns_ede, "code", "26"),
    member("ede_27", dns_ede, "code", "27"),
    member("ede_28", dns_ede, "code", "28"),
    member("ede_29", dns_ede, "code", "29"),
    member("ede_30", dns_ede, "code", "30"),
    member("ede_other", dns_ede, "code", "other"),
};

// ── idp ─────────────────────────────────────────────────────────────────────

constexpr field idp_fields[] = {
    gauge("accounts", "socketley_idp_accounts", "Accounts an idp holds.", merge::first),
    gauge("clients", "socketley_idp_clients", "OAuth clients an idp knows.", merge::first),
    counter("sign_ins", "socketley_idp_sign_ins_total", "Sign-ins an idp let through."),
    counter("sign_ins_refused", "socketley_idp_sign_ins_refused_total", "Sign-ins refused for a wrong user or secret."),
    counter("sign_ins_barred", "socketley_idp_sign_ins_barred_total",
            "Sign-ins refused unchecked, for too many failures from the address or for the user."),
    counter("codes", "socketley_idp_codes_total", "Authorization codes an idp issued."),
    counter("tokens", "socketley_idp_tokens_total", "Tokens an idp issued."),
    counter("refreshes", "socketley_idp_refreshes_total", "Tokens an idp refreshed."),
    counter("userinfo", "socketley_idp_userinfo_total", "Userinfo requests an idp answered."),
    counter("consents", "socketley_idp_consents_total", "Applications known by their address a person allowed."),
    counter("client_fetches", "socketley_idp_client_fetches_total", "Client metadata documents an idp fetched and took."),
    counter("client_fetch_failures", "socketley_idp_client_fetch_failures_total",
            "Client metadata documents that could not be fetched or were refused."),
    histogram("sign_in_latency", "socketley_idp_sign_in_duration_seconds",
              "Password sign-ins from their form to their answer, the hash included, in loop turns."),
};

// ── mqtt ────────────────────────────────────────────────────────────────────

constexpr family mqtt_received{"socketley_mqtt_received_total", kind::counter, "Messages a broker took, by QoS."};
constexpr family mqtt_sent{"socketley_mqtt_sent_total", kind::counter, "Messages a broker delivered, by QoS."};
constexpr family mqtt_dropped{"socketley_mqtt_dropped_total", kind::counter,
                              "Messages a broker dropped undelivered, by reason."};
constexpr family mqtt_denied{"socketley_mqtt_denied_total", kind::counter,
                             "Publishes and subscriptions its ACL refused, by operation."};

constexpr field mqtt_fields[] = {
    gauge("sessions", "socketley_mqtt_sessions", "Sessions a broker holds, connected or kept."),
    gauge("sessions_connected", "socketley_mqtt_sessions_connected", "Sessions with a client connected now."),
    gauge("subscriptions", "socketley_mqtt_subscriptions", "Subscriptions a broker holds."),
    gauge("retained", "socketley_mqtt_retained", "Retained messages a broker holds."),
    gauge("retained_bytes", "socketley_mqtt_retained_bytes", "Bytes of the retained messages."),
    gauge("queued", "socketley_mqtt_queued", "Messages queued for sessions."),
    gauge("inflight", "socketley_mqtt_inflight", "QoS 1 and 2 messages sent and not yet acknowledged."),
    member("received_qos0", mqtt_received, "qos", "0"),
    member("received_qos1", mqtt_received, "qos", "1"),
    member("received_qos2", mqtt_received, "qos", "2"),
    member("sent_qos0", mqtt_sent, "qos", "0"),
    member("sent_qos1", mqtt_sent, "qos", "1"),
    member("sent_qos2", mqtt_sent, "qos", "2"),
    member("dropped_slow", mqtt_dropped, "reason", "slow"),
    member("dropped_queue", mqtt_dropped, "reason", "queue"),
    member("dropped_expired", mqtt_dropped, "reason", "expired"),
    member("dropped_too_large", mqtt_dropped, "reason", "too_large"),
    member("dropped_denied", mqtt_dropped, "reason", "denied"),
    member("denied_publish", mqtt_denied, "op", "publish"),
    member("denied_subscribe", mqtt_denied, "op", "subscribe"),
    counter("connects", "socketley_mqtt_connects_total", "CONNECTs a broker accepted."),
    counter("connects_refused", "socketley_mqtt_connects_refused_total", "CONNECTs a broker refused."),
    counter("auth_refused", "socketley_mqtt_auth_refused_total", "CONNECTs refused for their credentials."),
    counter("takeovers", "socketley_mqtt_takeovers_total", "Sessions a new connection of the same client took over."),
    counter("takeovers_refused", "socketley_mqtt_takeovers_refused_total", "Takeovers a broker refused."),
    counter("wills_sent", "socketley_mqtt_wills_sent_total", "Will messages a broker published."),
    counter("sessions_expired", "socketley_mqtt_sessions_expired_total", "Sessions ended when their expiry was up."),
    counter("sessions_evicted", "socketley_mqtt_sessions_evicted_total", "Sessions ended to stay under the limit."),
    counter("protocol_errors", "socketley_mqtt_protocol_errors_total", "Connections closed for a protocol error."),
    counter("retained_refused", "socketley_mqtt_retained_refused_total", "Retained messages refused past the limit."),
    counter("retained_cut", "socketley_mqtt_retained_cut_total",
            "SUBSCRIBEs whose filters walked four times the retained tree and were sent no more retained messages."),
    counter("tls_failures", "socketley_mqtt_tls_failures_total", "TLS handshakes that failed or never finished."),
    counter("websocket_refused", "socketley_mqtt_websocket_refused_total", "WebSocket upgrades a broker refused."),
    counter("snapshots", "socketley_mqtt_snapshots_total", "Snapshots of the broker's state written."),
    gauge("snapshot_failing", "socketley_mqtt_snapshot_failing", "1 while the last snapshot could not be written.",
          merge::max),
    gauge("snapshot_unsaved", "socketley_mqtt_snapshot_unsaved", "1 while a change waits for its snapshot.", merge::max),
};

// ── sync ────────────────────────────────────────────────────────────────────

constexpr field sync_fields[] = {
    gauge("indexed", "socketley_sync_indexed", "Files the index holds, over every target."),
    counter("carried", "socketley_sync_carried_total", "Files a sync carried to the storage."),
    counter("removed", "socketley_sync_removed_total", "Files a sync removed from the storage."),
    counter("bytes_carried", "socketley_sync_bytes_carried_total", "Bytes a sync carried."),
    gauge("waiting", "socketley_sync_waiting", "Changes waiting to be carried."),
    counter("failures", "socketley_sync_failures_total", "Files or repository runs a sync could not carry."),
    gauge("failing", "socketley_sync_failing", "Failures since the last thing a sync carried, which an alert is raised on."),
    gauge("watched", "socketley_sync_watched", "Directories inotify watches, 0 when the walk is all that sees a change."),
    counter("brought", "socketley_sync_brought_total", "Files an inout sync brought here from the storage."),
    counter("removed_here", "socketley_sync_removed_here_total", "Files an inout sync removed here, gone from the storage."),
    counter("conflicts", "socketley_sync_conflicts_total", "Files both sides changed, the storage's copy kept beside."),
    gauge("last_run_secs", "socketley_sync_last_run_seconds", "Seconds since the last walk of the directory ended."),
    gauge("repositories", "socketley_sync_repositories", "Git repositories a sync pulls."),
    counter("runs", "socketley_sync_runs_total", "Pulls of a repository a sync ran."),
};

// ── metrics ─────────────────────────────────────────────────────────────────

constexpr family metrics_refused{"socketley_metrics_samples_refused_total", kind::counter,
                                 "Samples a metrics runtime refused, by why."};

constexpr field metrics_fields[] = {
    gauge("series", "socketley_metrics_series", "Series a metrics runtime holds."),
    gauge("head_series", "socketley_metrics_head_series", "Series with samples not yet cut into a block."),
    counter("samples", "socketley_metrics_samples_appended_total", "Samples a metrics runtime stored."),
    counter("refused_series", "socketley_metrics_series_refused_total", "New series refused past --max-series."),
    member("refused_out_of_order", metrics_refused, "reason", "out_of_order"),
    member("refused_too_old", metrics_refused, "reason", "too_old"),
    gauge("bytes_on_disk", "socketley_metrics_disk_bytes", "Bytes a metrics runtime's store holds on the disk."),
    gauge("bytes_in_ram", "socketley_metrics_memory_bytes", "Bytes a metrics runtime's store holds in memory."),
    gauge("targets", "socketley_metrics_targets", "Targets a metrics runtime scrapes."),
    gauge("targets_up", "socketley_metrics_targets_up", "Targets whose last scrape answered."),
    counter("scrapes", "socketley_metrics_scrapes_total", "Scrapes a metrics runtime made."),
    counter("scrape_failures", "socketley_metrics_scrape_failures_total", "Scrapes that got no answer to store."),
    counter("queries", "socketley_metrics_queries_total", "PromQL queries a metrics runtime answered."),
    gauge("local_series", "socketley_metrics_local_series", "This daemon's own series the local feed holds."),
    counter("statsd_lines", "socketley_metrics_statsd_lines_total", "StatsD lines a metrics runtime took on --statsd."),
    counter("statsd_refused", "socketley_metrics_statsd_refused_total", "StatsD lines or samples dropped as no StatsD."),
};

constexpr field mcp_fields[] = {
    counter("requests", "socketley_mcp_requests_total", "MCP messages an mcp runtime took."),
    counter("tool_calls", "socketley_mcp_tool_calls_total", "Tools an mcp runtime ran."),
    counter("tool_errors", "socketley_mcp_tool_errors_total", "Tool runs that said they failed."),
    counter("errors", "socketley_mcp_errors_total", "Messages answered with a JSON-RPC error."),
    counter("legacy_requests", "socketley_mcp_legacy_requests_total", "Messages of a revision before 2026-07-28."),
    counter("refused", "socketley_mcp_refused_total", "Requests refused before a message: a key, an origin or a method."),
    gauge("tools", "socketley_mcp_tools", "Tools an mcp runtime offers.", merge::first),
    gauge("resources", "socketley_mcp_resources", "Resources an mcp runtime offers.", merge::first),
    gauge("prompts", "socketley_mcp_prompts", "Prompts an mcp runtime offers.", merge::first),
    gauge("keys", "socketley_mcp_keys", "Keys an mcp runtime takes.", merge::first),
};

constexpr field web_fields[] = {
    SOCKETLEY_CHALLENGE_FIELDS,
    counter("requests", "socketley_web_requests_total", "Requests a web runtime answered."),
    counter("not_modified", "socketley_web_not_modified_total", "Requests answered 304, the browser's copy still the file."),
    counter("not_found", "socketley_web_not_found_total", "Requests for an address no file answers."),
    counter("redirects", "socketley_web_redirects_total", "Directories named without their slash, sent to it with one."),
    counter("refused", "socketley_web_refused_total", "Requests refused: a method other than GET or HEAD, or a malformed one."),
    counter("unavailable", "socketley_web_unavailable_total", "Requests answered 503 for want of a descriptor or memory."),
    counter("ranges", "socketley_web_ranges_total", "Requests answered with a range of the file."),
    counter("from_memory", "socketley_web_memory_answers_total", "Bodies sent from memory with their head."),
    counter("zero_copy", "socketley_web_zero_copy_answers_total", "Bodies sent from their descriptor with sendfile."),
    counter("compressed", "socketley_web_compressed_answers_total", "Answers sent as a gzip or br copy."),
    counter("compress_jobs", "socketley_web_compress_jobs_total", "Text files the helper thread compressed."),
    counter("reloads", "socketley_web_reloads_total", "New releases swapped in under --root's name."),
    counter("stalled", "socketley_web_stalled_total", "Connections let go after a minute of not reading what they asked for."),
    gauge("addresses", "socketley_web_addresses", "Addresses a web runtime remembers what it resolved to."),
    gauge("kept_bytes", "socketley_web_kept_bytes", "Bytes of files and compressed copies a web runtime keeps in memory."),
    gauge("kept_files", "socketley_web_kept_files", "Descriptors of large files a web runtime keeps open to send from."),
    gauge("watching", "socketley_web_watching", "1 while inotify tells a web runtime of changes, 0 when it looks at each file.",
          merge::first),
};

constexpr family search_documents{"socketley_search_documents", kind::gauge, "Documents in an index of a search runtime."};
constexpr family search_segments{"socketley_search_segments", kind::gauge, "Segment files an index of a search runtime has."};
constexpr family search_disk{"socketley_search_index_disk_bytes", kind::gauge,
                             "Bytes an index of a search runtime takes on disk, as its last tick walked them."};
constexpr family search_memory{"socketley_search_index_memory_bytes", kind::gauge,
                               "Bytes an index of a search runtime holds in memory."};
constexpr family search_tasks{"socketley_search_tasks", kind::gauge, "A search runtime's kept tasks, by status."};
constexpr family search_requests{"socketley_search_requests_total", kind::counter,
                                 "Requests a search runtime answered, by operation."};
constexpr family search_apis{"socketley_search_api_requests_total", kind::counter,
                             "Requests a search runtime answered, by the API they spoke."};
constexpr family search_codes{"socketley_search_responses_total", kind::counter,
                              "Requests a search runtime answered, by HTTP status."};
constexpr family search_no_hits{"socketley_search_queries_no_hits_total", kind::counter,
                                "Searches of an index that found nothing."};

constexpr field search_fields[] = {
    gauge("indexes", "socketley_search_indexes", "Indexes a search runtime holds.", merge::first),
    unnamed("documents", merge::first),
    unnamed("partitions_written", merge::sum),
    field{"documents_", search_documents, "index", {}, merge::first, true},
    field{"segments_", search_segments, "index", {}, merge::first, true},
    field{"disk_bytes_", search_disk, "index", {}, merge::first, true},
    field{"memory_bytes_", search_memory, "index", {}, merge::first, true},
    gauge("tasks_pending", "socketley_search_tasks_pending", "Tasks enqueued or being processed.", merge::first),
    field{"task_status_", search_tasks, "status", {}, merge::first, true},
    counter("searches", "socketley_search_searches_total", "Searches a search runtime answered."),
    counter("writes", "socketley_search_writes_total", "Document writes a search runtime took."),
    counter("tasks_failed", "socketley_search_tasks_failed_total", "Tasks that failed."),
    counter("refused", "socketley_search_refused_total", "Requests answered with an error."),
    field{"op_", search_requests, "op", {}, merge::sum, true},
    field{"api_", search_apis, "api", {}, merge::sum, true},
    field{"code_", search_codes, "code", {}, merge::sum, true},
    field{"no_hits_", search_no_hits, "index", {}, merge::sum, true},
    counter("embed_requests", "socketley_search_embed_requests_total", "Requests sent to the services of embedders that compute vectors."),
    counter("embed_failures", "socketley_search_embed_failures_total", "Batches and queries an embedder's service gave no vectors for."),
    counter("embed_retries", "socketley_search_embed_retries_total", "Batches sent to an embedder's service again after it failed."),
    counter("embed_texts", "socketley_search_embed_texts_total", "Texts sent to embedders' services."),
    counter("embed_cache_hits", "socketley_search_embed_cache_hits_total", "Texts whose vector the embedding cache held."),
    counter("embed_cache_misses", "socketley_search_embed_cache_misses_total", "Texts whose vector had to be asked for."),
    counter("embed_queries_late", "socketley_search_embed_queries_late_total", "Searches answered by words because their query's vector came too late."),
    gauge("embed_cache_bytes", "socketley_search_embed_cache_bytes", "Bytes of vectors the embedding cache holds.", merge::max),
    gauge("embed_pending", "socketley_search_embed_pending", "Documents still waiting for the vector of an embedder that computes them.", merge::max),
    counter("merges", "socketley_search_merges_total", "Merges of an index's segments a search runtime made."),
    counter("merge_bytes", "socketley_search_merge_bytes_total", "Bytes the merges of a search runtime wrote."),
    counter("keys_refused", "socketley_search_keys_refused_total", "Requests that showed a key that is none."),
    counter("cache_hits", "socketley_search_cache_hits_total", "Document blocks found in the block cache."),
    counter("cache_misses", "socketley_search_cache_misses_total", "Document blocks read from their file."),
    gauge("cache_bytes", "socketley_search_cache_bytes", "Bytes of document blocks the block cache holds.", merge::max),
    counter("fetch_bytes", "socketley_search_fetch_bytes_total", "Bytes of document blocks read from disk."),
    counter("cache_passed", "socketley_search_cache_passed_total",
            "Pages a search or a merge read past its budget, used and not kept in the cache."),
    histogram("search_latency", "socketley_search_request_seconds", "The time each search, multi-search or facet search took."),
    histogram("task_latency", "socketley_search_task_seconds", "The time each task took, from its start to its end."),
};

constexpr family stream_requests{"socketley_stream_requests_total", kind::counter, "Kafka requests a stream answered, by API."};
constexpr family stream_errors{"socketley_stream_request_errors_total", kind::counter,
                               "Errors a stream answered, by API and Kafka error code."};
constexpr family stream_topic_in{"socketley_stream_topic_bytes_in_total", kind::counter, "Bytes produced to a topic."};
constexpr family stream_topic_out{"socketley_stream_topic_bytes_out_total", kind::counter,
                                  "Bytes of a topic's records sent to consumers."};
constexpr family stream_topic_size{"socketley_stream_topic_size_bytes", kind::gauge, "Bytes a topic's logs hold."};
constexpr family stream_group_members{"socketley_stream_group_members", kind::gauge, "Members of a consumer group."};
constexpr family stream_group_lag{"socketley_stream_group_lag", kind::gauge,
                                  "Records a group's committed offsets are behind each topic's end, summed over its "
                                  "partitions."};

constexpr family stream_auth_failed{"socketley_stream_auth_failed_total", kind::counter,
                                    "SASL sign-ins a stream refused, by mechanism."};

constexpr family stream_group_lag_seconds{"socketley_stream_group_lag_seconds", kind::gauge,
                                          "How far a group is behind each topic in record time, its most lagging "
                                          "partition's."};

constexpr family stream_route_delivered{"socketley_stream_route_delivered_total", kind::counter,
                                        "Records a --routes rule handed on, by rule number."};
constexpr family stream_route_failed{"socketley_stream_route_failed_total", kind::counter,
                                     "Deliveries of a rule that failed and were tried again."};
constexpr family stream_route_dlq{"socketley_stream_route_dlq_total", kind::counter,
                                  "Records a rule wrote to <topic>.dlq."};

constexpr field stream_fields[] = {
    labeled("route_delivered.", stream_route_delivered, "route"),
    labeled("route_failed.", stream_route_failed, "route"),
    labeled("route_dlq.", stream_route_dlq, "route"),
    labeled("group_lag_seconds.", stream_group_lag_seconds, "group", "topic"),
    labeled("auth_failed.", stream_auth_failed, "mechanism"),
    gauge("connections", "socketley_stream_connections", "Client connections a stream holds now."),
    gauge("fetch_sessions", "socketley_stream_fetch_sessions", "Fetch sessions (KIP-227) a stream keeps."),
    gauge("fetch_waiting", "socketley_stream_fetch_waiting", "Fetches waiting at the end of a log for records."),
    gauge("amqp_connections", "socketley_stream_amqp_connections", "AMQP connections a stream holds now."),
    gauge("amqp_channels", "socketley_stream_amqp_channels", "AMQP channels open on those connections."),
    gauge("amqp_queues", "socketley_stream_amqp_queues", "AMQP queues declared, each a topic and its share group."),
    counter("amqp_published", "socketley_stream_amqp_published_total", "Messages AMQP clients published."),
    counter("amqp_delivered", "socketley_stream_amqp_delivered_total", "Messages delivered to AMQP consumers and basic.get."),
    counter("amqp_acknowledged", "socketley_stream_amqp_acknowledged_total", "Deliveries AMQP consumers acknowledged."),
    counter("amqp_dead_lettered", "socketley_stream_amqp_dead_lettered_total", "Messages sent to a queue's dead-letter exchange."),
    counter("amqp_returned", "socketley_stream_amqp_returned_total", "Mandatory messages returned as unroutable."),
    counter("amqp_refused", "socketley_stream_amqp_refused_total", "Messages a full queue refused (x-overflow=reject-publish)."),
    gauge("disk_free_bytes", "socketley_stream_disk_free_bytes", "Free bytes of the filesystem under --dir.", merge::first),
    gauge("producers", "socketley_stream_producers", "Idempotent producers the partitions keep state for."),
    counter("acl_denied", "socketley_stream_acl_denied_total", "Requests and operations the --acl refused."),
    labeled("api_requests.", stream_requests, "api"),
    labeled("api_errors.", stream_errors, "api", "code"),
    labeled("topic_bytes_in.", stream_topic_in, "topic"),
    labeled("topic_bytes_out.", stream_topic_out, "topic"),
    labeled("topic_size.", stream_topic_size, "topic"),
    labeled("group_members.", stream_group_members, "group"),
    labeled("group_lag.", stream_group_lag, "group", "topic"),
    gauge("consumer_lag_sum", "socketley_stream_consumer_lag", "Records the groups a stream's shards coordinate are behind, summed."),
    gauge("consumer_lag_max", "socketley_stream_consumer_lag_max", "The most records one partition of a group is behind.",
          merge::max),
    gauge("topics", "socketley_stream_topics", "Topics a stream holds.", merge::first),
    gauge("partitions_leader", "socketley_stream_partitions_leader", "Partitions a stream's shards lead."),
    gauge("partitions_offline", "socketley_stream_partitions_offline", "Partitions whose log a write or sync error took offline."),
    gauge("log_segments", "socketley_stream_log_segments", "Segment files the partitions' logs are kept in."),
    gauge("log_bytes", "socketley_stream_log_bytes", "Bytes the partitions' logs hold on disk."),
    gauge("groups", "socketley_stream_groups", "Consumer groups a stream's shards coordinate."),
    // The total, also by API in socketley_stream_requests_total{api}.
    unnamed("requests", merge::sum),
    counter("records_in", "socketley_stream_records_in_total", "Records produced to a stream."),
    counter("batches_in", "socketley_stream_batches_in_total", "Record batches produced to a stream."),
    counter("zero_copy_bytes", "socketley_stream_zero_copy_bytes_total", "Bytes of records sent to consumers by sendfile."),
    counter("copied_bytes", "socketley_stream_copied_bytes_total", "Bytes of records read through the ring and sent from memory."),
    counter("cold_reads", "socketley_stream_cold_reads_total", "Batch headers a lookup read off the disk rather than the page cache."),
    counter("fsyncs", "socketley_stream_fsyncs_total", "fdatasyncs the logs' group commits ran."),
    counter("storage_errors", "socketley_stream_storage_errors_total", "Writes or syncs that failed and took a log offline."),
    counter("duplicate_batches", "socketley_stream_duplicate_batches_total", "Batches an idempotent producer sent again, answered with their first offsets."),
    counter("auth_failures", "socketley_stream_auth_failures_total", "SASL sign-ins refused for a wrong password, a name or a proof."),
    counter("offset_commits", "socketley_stream_offset_commits_total", "Offsets consumer groups committed."),
    counter("fetch_waits", "socketley_stream_fetch_waits_total", "Fetches that waited for records at the end of a log."),
    counter("rebalances", "socketley_stream_group_rebalances_total", "Rebalances of the groups a stream coordinates."),
    counter("recovered_torn_bytes", "socketley_stream_recovered_torn_bytes_total", "Bytes a start cut off a log's torn end, none of them answered."),
    gauge("transactions_open", "socketley_stream_transactions_open", "Transactions open at the coordinators of a stream's shards."),
    counter("transactions_committed", "socketley_stream_transactions_committed_total", "Transactions a stream's coordinators committed."),
    counter("transactions_aborted", "socketley_stream_transactions_aborted_total", "Transactions a stream's coordinators aborted, by their producer or past their timeout."),
    gauge("mirror_lag_records", "socketley_stream_mirror_lag_records", "Records a stream's mirrors are behind their sources."),
    counter("mirror_bytes", "socketley_stream_mirror_bytes_total", "Bytes of batches copied from mirror sources."),
    counter("mirror_failures", "socketley_stream_mirror_failures_total", "Fetches from mirror sources that failed."),
    counter("mirror_offsets_carried", "socketley_stream_mirror_offsets_carried_total", "Group offsets carried over from mirror sources."),
    counter("mirror_checkpoints_carried", "socketley_stream_mirror_checkpoints_carried_total", "Group offsets taken from MirrorMaker 2 checkpoints."),
    counter("tier_uploaded_bytes", "socketley_stream_tier_uploaded_bytes_total", "Bytes of sealed segments a stream put in its tier bucket."),
    counter("tier_upload_failures", "socketley_stream_tier_upload_failures_total", "Segment uploads to the tier bucket that failed and were tried again."),
    gauge("tier_backlog_segments", "socketley_stream_tier_backlog_segments", "Sealed segments waiting to go to the tier bucket."),
    counter("tier_reads", "socketley_stream_tier_reads_total", "Fetches answered from pieces read back from the tier bucket."),
    gauge("tier_cache_bytes", "socketley_stream_tier_cache_bytes", "Bytes of pieces from the tier bucket kept on the disk."),
};

constexpr family mesh_peer_rx{"socketley_mesh_peer_rx_bytes_total", kind::counter,
                              "Bytes a node took from a peer, by the peer's name."};
constexpr family mesh_peer_tx{"socketley_mesh_peer_tx_bytes_total", kind::counter,
                              "Bytes a node sent a peer, by the peer's name."};
constexpr family mesh_peer_handshake{"socketley_mesh_peer_handshake_age_seconds", kind::gauge,
                                     "Seconds since a node's last WireGuard handshake with a peer, by the peer's name."};
constexpr family mesh_peer_path{"socketley_mesh_peer_path", kind::gauge,
                                "How a node reaches a peer: 0 not at all, 1 directly, 3 through the relay."};

constexpr field sql_fields[] = {
    gauge("clients", "socketley_sql_clients", "Client connections a sql runtime holds.", merge::sum),
    gauge("clients_active", "socketley_sql_clients_active", "Clients with a statement running.", merge::sum),
    counter("accepted", "socketley_sql_accepted_total", "Client connections a sql runtime took."),
    counter("refused", "socketley_sql_refused_total", "Client connections a sql runtime refused."),
    counter("signed_in", "socketley_sql_sign_ins_total", "Clients that signed in."),
    counter("auth_failures", "socketley_sql_auth_failures_total", "Sign-ins that failed."),
    counter("transactions", "socketley_sql_transactions_total", "Transactions that ended."),
    counter("queries", "socketley_sql_queries_total", "Statements clients sent."),
    counter("query_timeouts", "socketley_sql_query_timeouts_total", "Statements cancelled at --query-timeout."),
    counter("cancels", "socketley_sql_cancel_requests_total", "Cancel requests clients sent."),
    counter("slow", "socketley_sql_slow_total", "Statements logged as slow."),
    counter("violations", "socketley_sql_protocol_violations_total", "Clients closed for breaking the protocol."),
};

constexpr family shield_banned_by{"socketley_shield_banned_total", kind::counter,
                                  "Bans a shield made, by reason: auth, tls_name, trap, challenge, scan, manual."};
constexpr family shield_dropped_by{"socketley_shield_dropped_total", kind::counter,
                                   "Packets a shield's XDP program dropped, by reason: a ban's, rate or udp_trap."};

constexpr field shield_fields[] = {
    gauge("bans", "socketley_shield_bans", "Bans a shield holds now.", merge::first),
    gauge("prefixes", "socketley_shield_prefixes", "Prefixes a shield's bans and block lists name.", merge::first),
    counter("reports", "socketley_shield_reports_total", "Reports runtimes sent a shield."),
    counter("bad_reports", "socketley_shield_bad_reports_total", "Reports a shield threw away as malformed or not a runtime's to make."),
    counter("unbanned", "socketley_shield_unbanned_total", "Bans that ended or were lifted."),
    counter("never_refused", "socketley_shield_never_refused_total", "Bans refused because the address is never banned."),
    counter("evicted", "socketley_shield_evicted_total", "Bans dropped early at the million-ban bound."),
    counter("trapped", "socketley_shield_trapped_total", "Connections that completed a handshake to a trap port."),
    counter("to_nodes", "socketley_shield_node_frames_sent_total", "Frames a shield sent the other shields of --nodes."),
    counter("from_nodes", "socketley_shield_node_frames_taken_total", "Frames a shield took from the other shields of --nodes."),
    field{"banned_", shield_banned_by, "reason", {}, merge::sum, true},
    field{"dropped_", shield_dropped_by, "reason", {}, merge::sum, true},
};

constexpr field mesh_fields[] = {
    // A node's peers by name, the 256 with the most traffic, which the node itself holds its figures to.
    field{"peer_rx_", mesh_peer_rx, "peer", {}, merge::sum, true},
    field{"peer_tx_", mesh_peer_tx, "peer", {}, merge::sum, true},
    field{"peer_handshake_age_", mesh_peer_handshake, "peer", {}, merge::sum, true},
    field{"peer_path_", mesh_peer_path, "peer", {}, merge::sum, true},
    counter("audit_events", "socketley_mesh_audit_events_total", "Lines a coordination wrote to its audit log."),
    counter("stun_answers", "socketley_mesh_stun_requests_total", "STUN binding requests a coordination answered."),
    counter("stun_limited", "socketley_mesh_stun_limited_total", "STUN requests left unanswered, past the rate of their /24 or /48."),
    counter("map_unchanged", "socketley_mesh_map_unchanged_total", "Netmaps not sent, the node's own being what it was."),
    gauge("filter_rules", "socketley_mesh_nft_rules", "Rules of the policy a node holds in nftables."),
    counter("dns_answered", "socketley_mesh_dns_queries_total", "Questions a node's stub answered from the network's names."),
    counter("dns_forwarded", "socketley_mesh_dns_forwarded_total", "Questions a node's stub passed on and had answered."),
    counter("dns_tcp", "socketley_mesh_dns_tcp_total", "Questions a node's stub was asked over TCP."),
    gauge("portmaps", "socketley_mesh_portmaps", "Mappings of a node's WireGuard port its router holds for it."),
    counter("stun_asked", "socketley_mesh_stun_asked_total", "STUN binding requests a node sent from its WireGuard port."),
    gauge("nodes", "socketley_mesh_nodes", "Nodes a mesh coordination's registry holds."),
    gauge("nodes_online", "socketley_mesh_nodes_online", "Nodes a mesh coordination has a link to now."),
    gauge("nodes_pending", "socketley_mesh_nodes_pending", "Nodes waiting for an admin's approval."),
    gauge("nodes_expired", "socketley_mesh_nodes_expired", "Nodes whose key ran out and that have not signed in again."),
    gauge("members_static", "socketley_mesh_members_static", "Static members, devices with a WireGuard app and a hub."),
    gauge("preauth_keys", "socketley_mesh_preauth_keys", "Pre-auth keys a coordination holds."),
    gauge("map_sessions", "socketley_mesh_map_sessions", "Nodes a coordination sends netmaps to now."),
    counter("map_updates", "socketley_mesh_map_updates_total", "Netmaps a coordination sent."),
    counter("map_bytes", "socketley_mesh_map_bytes_total", "Bytes of netmaps a coordination sent."),
    counter("registrations", "socketley_mesh_registrations_total", "Links of nodes a coordination took."),
    counter("registrations_refused", "socketley_mesh_registrations_refused_total",
            "Registrations and joins a coordination refused."),
    counter("handshakes_failed", "socketley_mesh_handshakes_failed_total",
            "Noise handshakes that were not a node's of this network."),
    counter("relay_packets", "socketley_mesh_relay_packets_total", "WireGuard packets the relay carried between nodes."),
    counter("relay_bytes", "socketley_mesh_relay_bytes_total", "Bytes of WireGuard packets the relay carried."),
    counter("relay_dropped", "socketley_mesh_relay_dropped_total",
            "Relayed packets dropped: a full link, or no link to the node they are for."),
    counter("joins", "socketley_mesh_joins_total", "Join tokens a coordination gave signed-in people."),
    gauge("peers", "socketley_mesh_peers", "Peers a node's interface holds."),
    gauge("peers_direct", "socketley_mesh_peers_direct", "Peers a node reaches directly."),
    gauge("peers_relayed", "socketley_mesh_peers_relayed", "Peers a node reaches through the relay."),
    counter("netmaps", "socketley_mesh_netmaps_total", "Netmaps a node took."),
    counter("netlink_errors", "socketley_mesh_netlink_errors_total", "Requests the kernel refused a node."),
    counter("relay_in", "socketley_mesh_relay_in_total", "Relayed packets a node handed its interface."),
    counter("relay_out", "socketley_mesh_relay_out_total", "Packets a node sent through the relay."),
    gauge("linked", "socketley_mesh_linked", "1 while a node has its link to the coordination."),
    gauge("disco", "socketley_mesh_disco", "1 while a node looks for direct ways (it has a raw socket)."),
    counter("disco_pings", "socketley_mesh_holepunch_attempts_total", "Disco pings a node sent to its peers' endpoints."),
    counter("disco_pongs", "socketley_mesh_disco_pongs_total", "Disco pongs a node took, each a way that answered."),
    counter("directs_found", "socketley_mesh_holepunch_success_total", "Peers a node found a direct way to."),
    counter("directs_lost", "socketley_mesh_directs_lost_total", "Direct ways that stopped answering, the peer back on the relay."),
};

constexpr type_entry entries[] = {
    {runtime_storage, storage_fields,
     {"socketley_storage_stat", kind::untyped, "A storage runtime's other stats figures, by name."}, true},
    {runtime_mail, mail_fields, {"socketley_mail_stat", kind::untyped, "A mail runtime's other stats figures, by name."}},
    {runtime_tunnel, tunnel_fields,
     {"socketley_tunnel_stat", kind::untyped, "A tunnel's other stats figures, by name."}},
    {runtime_server, server_fields,
     {"socketley_server_stat", kind::untyped, "A server's other stats figures, by name."}},
    {runtime_client, client_fields,
     {"socketley_client_stat", kind::untyped, "A client's other stats figures, by name."}},
    {runtime_proxy, proxy_fields, {"socketley_proxy_stat", kind::untyped, "A proxy's other stats figures, by name."}},
    {runtime_cache, cache_fields, {"socketley_cache_stat", kind::untyped, "A cache's other stats figures, by name."}},
    {runtime_db, db_fields, {"socketley_db_stat", kind::untyped, "A db's other stats figures, by name."}},
    {runtime_dns, dns_fields, {"socketley_dns_stat", kind::untyped, "A dns runtime's other stats figures, by name."}},
    {runtime_idp, idp_fields, {"socketley_idp_stat", kind::untyped, "An idp's other stats figures, by name."}},
    {runtime_mqtt, mqtt_fields, {"socketley_mqtt_stat", kind::untyped, "A broker's other stats figures, by name."}},
    {runtime_sync, sync_fields, {"socketley_sync_stat", kind::untyped, "A sync's other stats figures, by name."}},
    {runtime_metrics, metrics_fields,
     {"socketley_metrics_stat", kind::untyped, "A metrics runtime's other stats figures, by name."}},
    {runtime_mcp, mcp_fields, {"socketley_mcp_stat", kind::untyped, "An mcp runtime's other stats figures, by name."}},
    {runtime_web, web_fields, {"socketley_web_stat", kind::untyped, "A web runtime's other stats figures, by name."}},
    {runtime_search, search_fields,
     {"socketley_search_stat", kind::untyped, "A search runtime's other stats figures, by name."}},
    {runtime_stream, stream_fields,
     {"socketley_stream_stat", kind::untyped, "A stream runtime's other stats figures, by name."}},
    {runtime_mesh, mesh_fields, {"socketley_mesh_stat", kind::untyped, "A mesh runtime's other stats figures, by name."}},
    {runtime_sql, sql_fields, {"socketley_sql_stat", kind::untyped, "A sql runtime's other stats figures, by name."}},
    {runtime_shield, shield_fields, {"socketley_shield_stat", kind::untyped, "A shield's other stats figures, by name."}},
};

// Each type's keys sorted, for the one lookup a figure costs; built once, on first use, by whichever thread comes.
struct key_index
{
    std::vector<std::pair<std::string_view, uint16_t>> keys;
    std::vector<uint16_t> prefixes;
    bool histograms{false};
};

const key_index& index_of(const type_entry& e)
{
    static const auto all = [] {
        std::array<key_index, std::size(entries)> out;
        for (size_t t = 0; t < std::size(entries); ++t)
        {
            for (size_t i = 0; i < entries[t].fields.size(); ++i)
            {
                if (entries[t].fields[i].prefix)
                    out[t].prefixes.push_back(static_cast<uint16_t>(i));
                else
                    out[t].keys.emplace_back(entries[t].fields[i].key, static_cast<uint16_t>(i));
                out[t].histograms |= entries[t].fields[i].fam.type == kind::histogram;
            }
            std::sort(out[t].keys.begin(), out[t].keys.end());
        }
        return out;
    }();
    return all[static_cast<size_t>(&e - entries)];
}

int find_field(const type_entry& e, std::string_view key)
{
    const auto& keys = index_of(e).keys;
    const auto it = std::lower_bound(keys.begin(), keys.end(), key,
                                     [](const auto& p, std::string_view k) { return p.first < k; });
    return it != keys.end() && it->first == key ? it->second : -1;
}

void fold(uint64_t& held, uint64_t v, merge how)
{
    if (how == merge::sum)
        held += v;
    else if (how == merge::max)
        held = std::max(held, v);
}

}   // namespace

const type_entry* entry_for(runtime_type t)
{
    for (const type_entry& e : entries)
        if (e.type == t)
            return &e;
    return nullptr;
}

std::span<const type_entry> types()
{
    return entries;
}

void figures::parse(runtime_type t, std::string detail, uint64_t bytes_in, uint64_t bytes_out)
{
    m_entry = entry_for(t);
    m_text = std::move(detail);
    m_other.clear();
    m_hist.clear();
    if (!m_entry)
    {
        m_slot.clear();
        m_has.clear();
        return;
    }
    m_slot.assign(m_entry->fields.size(), 0);
    m_has.assign(m_entry->fields.size(), 0);
    // Fields of their type's own, so they never reach m_other, whose keys are places in the text.
    if (m_entry->shared_bytes)
    {
        int index = -1;
        put_field("bytes_in", bytes_in, index);
        put_field("bytes_out", bytes_out, index);
    }

    // A key comes again only in a sharded runtime's text, which labels each section, so one of one section is never
    // searched for.
    const bool sharded = m_text.find("[shard ") != std::string::npos;
    const bool histograms = index_of(*m_entry).histograms;
    socketley::stats_text::for_each_field(m_text, [&](std::string_view key, std::string_view num) {
        uint64_t v = 0;
        const auto [end, ec] = std::from_chars(num.data(), num.data() + num.size(), v);
        if (ec != std::errc{} || end != num.data() + num.size())
        {
            if (histograms)
                put_histogram(key, num);
            return;
        }
        put(key, v, sharded);
    });
}

bool figures::put_histogram(std::string_view key, std::string_view value)
{
    const int index = find_field(*m_entry, key);
    if (index < 0 || m_entry->fields[static_cast<size_t>(index)].fam.type != kind::histogram)
        return false;
    latency_histogram h;
    if (!latency_histogram::parse(value, h))
        return false;
    for (histogram_slot& s : m_hist)
        if (s.field == index)
        {
            s.h.merge(h);
            return true;
        }
    m_hist.push_back({static_cast<uint16_t>(index), h});
    return true;
}

bool figures::put_field(std::string_view key, uint64_t v, int& index)
{
    index = find_field(*m_entry, key);
    if (index < 0)
        return false;
    const auto i = static_cast<size_t>(index);
    if (m_has[i])
        fold(m_slot[i], v, m_entry->fields[i].how);
    else
    {
        m_slot[i] = v;
        m_has[i] = 1;
    }
    return true;
}

void figures::put(std::string_view key, uint64_t v, bool sharded)
{
    int index = -1;
    merge how = merge::sum;
    int16_t prefix_field = -1;
    if (put_field(key, v, index))
    {
        const field& f = m_entry->fields[static_cast<size_t>(index)];
        if (!f.fam.name.empty() && !f.also_stat)
            return;
        how = f.how;
    }
    else
        for (const uint16_t p : index_of(*m_entry).prefixes)
            if (key.starts_with(m_entry->fields[p].key))
            {
                prefix_field = static_cast<int16_t>(p);
                break;
            }
    if (sharded)
        for (other& o : m_other)
            if (key_of(o) == key)
            {
                fold(o.value, v, o.how);
                return;
            }
    m_other.push_back({static_cast<uint32_t>(key.data() - m_text.data()), static_cast<uint32_t>(key.size()), v,
                       prefix_field, how});
}

bool figures::get(std::string_view key, uint64_t& out) const
{
    if (!m_entry)
        return false;
    if (const int i = find_field(*m_entry, key); i >= 0 && m_has[static_cast<size_t>(i)])
    {
        out = m_slot[static_cast<size_t>(i)];
        return true;
    }
    for (const other& o : m_other)
        if (key_of(o) == key)
        {
            out = o.value;
            return true;
        }
    return false;
}

// A runtime's histogram as the exposition format has it: cumulative buckets in ascending `le` up to +Inf, then the sum
// in seconds and the count, which equals the +Inf bucket.
void emit_histogram(const field& f, uint16_t index, const source& r, sink_ref out)
{
    for (const figures::histogram_slot& s : r.fig->m_hist)
    {
        if (s.field != index)
            continue;
        label ls[3];
        size_t n = 0;
        ls[n++] = {"name", r.name};
        if (!f.label_name.empty())
            ls[n++] = {f.label_name, f.label_value};
        uint64_t seen = 0;
        const auto& le = f.fine ? fine_latency_histogram::le : latency_histogram::le;
        for (int b = 0; b < latency_histogram::buckets; ++b)
        {
            seen += s.h.bucket(b);
            ls[n] = {"le", le[static_cast<size_t>(b)]};
            out(series::of(f.fam, std::span<const label>(ls, n + 1), seen, "_bucket"));
        }
        const std::span<const label> plain(ls, n);
        out(series::of(f.fam, plain, static_cast<double>(s.h.sum_ns()) / 1e9, "_sum"));
        out(series::of(f.fam, plain, seen, "_count"));
    }
}

void emit(const type_entry& e, std::span<const source> runtimes, sink_ref out)
{
    // The runtime's name, a field's fixed labels (two at most), and its key's one or two.
    label ls[5];
    const auto fields = e.fields;
    for (size_t i = 0; i < fields.size();)
    {
        size_t j = i + 1;
        while (j < fields.size() && fields[j].fam.name == fields[i].fam.name)
            ++j;
        if (fields[i].fam.name.empty())
        {
            i = j;
            continue;
        }
        for (const source& r : runtimes)
        {
            if (!r.fig || r.fig->m_entry != &e)
                continue;
            ls[0] = {"name", r.name};
            for (size_t k = i; k < j; ++k)
            {
                const field& f = fields[k];
                size_t fixed = 1;
                if (!f.fixed_name.empty())
                    ls[fixed++] = {f.fixed_name, f.fixed_value};
                if (!f.fixed2_name.empty())
                    ls[fixed++] = {f.fixed2_name, f.fixed2_value};
                if (f.prefix)
                {
                    // At most max_series_per_prefix series of this runtime's, the rest one `_other`.
                    size_t written = 0;
                    uint64_t rest = 0;
                    bool any_rest = false;
                    std::string a, b;
                    for (const figures::other& o : r.fig->m_other)
                        if (o.prefix_field == static_cast<int16_t>(k))
                        {
                            if (written >= max_series_per_prefix)
                            {
                                rest += o.value;
                                any_rest = true;
                                continue;
                            }
                            ++written;
                            const std::string_view v = r.fig->key_of(o).substr(f.key.size());
                            if (f.label2_name.empty())
                            {
                                a = decode_label_value(v);
                                ls[fixed] = {f.label_name, a};
                                out(series::of(f.fam, std::span<const label>(ls, fixed + 1), o.value));
                                continue;
                            }
                            const size_t slash = v.find('/');
                            a = decode_label_value(v.substr(0, slash));
                            b = slash == std::string_view::npos ? std::string() : decode_label_value(v.substr(slash + 1));
                            ls[fixed] = {f.label_name, a};
                            ls[fixed + 1] = {f.label2_name, b};
                            out(series::of(f.fam, std::span<const label>(ls, fixed + 2), o.value));
                        }
                    if (any_rest)
                    {
                        ls[fixed] = {f.label_name, "_other"};
                        ls[fixed + 1] = {f.label2_name, "_other"};
                        out(series::of(f.fam, std::span<const label>(ls, f.label2_name.empty() ? fixed + 1 : fixed + 2), rest));
                    }
                    continue;
                }
                if (f.fam.type == kind::histogram)
                {
                    emit_histogram(f, static_cast<uint16_t>(k), r, out);
                    continue;
                }
                if (!r.fig->m_has[k])
                    continue;
                size_t n = fixed;
                if (!f.label_name.empty())
                    ls[n++] = {f.label_name, f.label_value};
                out(series::of(f.fam, std::span<const label>(ls, n), r.fig->m_slot[k]));
            }
        }
        i = j;
    }
    for (const source& r : runtimes)
    {
        if (!r.fig || r.fig->m_entry != &e)
            continue;
        ls[0] = {"name", r.name};
        for (const figures::other& o : r.fig->m_other)
            if (o.prefix_field < 0)
            {
                ls[1] = {"stat", r.fig->key_of(o)};
                out(series::of(e.stat, std::span<const label>(ls, 2), o.value));
            }
    }
}

}   // namespace socketley::metric_catalog
