#pragma once
// One run of a storage runtime, from setup() to teardown(): the store, the
// listener and every connection.
//
// It is an io_handler of its own rather than the runtime object, because a stop
// and a start in one process must leave the completions the ring still owes the
// first run somewhere to land -- a run is freed only once the loop owes it
// nothing, and the next run is a different object with a different identity.
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <list>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <sys/types.h>

#include "../../shared/ipc/runtime_ask.h"
#include "../../shared/net/read_buffer.h"
#include "../../shared/net/failure_bar.h"
#include "sync_runners.h"
#include "../../shared/storage/fs_audit.h"
#include "../../shared/net/async_resolver.h"
#include "../../shared/net/clamd.h"
#include "body_reader.h"
#include "exif.h"
#include "bucket_policy.h"
#include "checksum.h"
#include "multipart.h"
#include "../../shared/http/notifier.h"
#include "../../shared/runtime/latency_histogram.h"
#include "object_store.h"
#include "post_policy.h"
#include "cluster.h"
#include "replicator.h"
#include "compactor.h"
#include "git_mirrors.h"
#include "scrubber.h"
#include "tierer.h"
#include "name_index.h"
#include "search_feed.h"
#include "s3_federation.h"
#include "s3_auth.h"
#include "s3_users.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/http/session_verifier.h"
#include "../../shared/http/h3_endpoint.h"
#include "../../shared/storage/storage_rpc.h"
#include "shard_node.h"
#include "storage_transport.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/loop/ring_read.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/util/transparent_string.h"
#include "../../shared/storage/fs_backing.h"
#include "../../shared/persist/watched_file.h"
#include "fs_shares.h"
#include "fs_snapshots.h"
#include "nextcloud/nc_api.h"
#include "storage_dav.h"
#include "../../shared/net/mesh_whois.h"
#include "../../shared/storage/fs_handles.h"
#include "../../shared/storage/fs_locks.h"

// ngtcp2's packet header, named by an HTTP/3 member without its header.
struct ngtcp2_pkt_hd;
struct ngtcp2_cid;

class storage_instance;

// The request a multiplexed stream's head was read into, named here because h2_start_stream takes one; the
// definition is mux_head.h's, which only the files that frame a stream include.
namespace socketley::mux { struct request; }

namespace socketley::mdns { class responder; }
namespace socketley::wsd { class responder; }

namespace socketley::storage
{

// What `stats` says about the traffic, on top of what the store says about
// what it holds.
struct storage_counters
{
    // A request's first byte to its whole answer sent, refusals included and requests the client cut off not.
    socketley::latency_histogram request_latency;
    uint64_t requests{0};
    uint64_t gets{0};
    uint64_t heads{0};
    uint64_t puts{0};
    uint64_t deletes{0};
    uint64_t lists{0};
    uint64_t copies{0};
    // SelectObjectContent requests answered, and the object bytes they scanned.
    uint64_t selects{0};
    uint64_t select_scanned{0};
    uint64_t client_errors{0};
    uint64_t server_errors{0};
    // Body bytes sent to clients, and the part of them that never entered this
    // process: they went file to pipe to socket inside the kernel.
    uint64_t bytes_out{0};
    uint64_t zero_copy_bytes{0};
    uint64_t zero_copy_gets{0};
    uint64_t copied_gets{0};
    // GETs answered from the hot small-object copy, with no file opened.
    uint64_t hot_gets{0};
    // Body bytes taken in from clients.
    uint64_t bytes_in{0};
    uint64_t timeouts{0};
    // Multipart: uploads begun, parts taken, uploads completed and aborted.
    uint64_t mpu_created{0};
    // Changes of buckets and locks another node of the cluster sent here.
    uint64_t cluster_in{0};
    // Renames another node sent that were made here without its bytes, and those whose bytes had to be asked for.
    uint64_t cluster_moves_in{0};
    uint64_t cluster_moves_fetched{0};
    // Opens of a bucket whose lock home did not answer, decided on this node instead.
    uint64_t lock_home_unreached{0};
    // The network drives (share_P76 8.7): commits of a staging by how they ended, renames of files and of folders.
    uint64_t drive_commits_ok{0};
    // A commit's time from the close that asked it to the bytes being the object's, whatever it ended in.
    socketley::latency_histogram drive_commit_latency;
    uint64_t drive_commits_conflict{0};
    uint64_t drive_commits_quota{0};
    uint64_t drive_commits_failed{0};
    // How they were made: written in place (an apply journal), the file renamed into place, streamed into a put; and
    // why one that could have gone in place was a rename: no object below to write into (nobase), the rule (versioned,
    // shrunk, more than a third changed), the shape (a header of another length, too many ranges), the journal (not written), the owner (refused).
    uint64_t drive_commits_in_place{0};
    uint64_t drive_commits_rename{0};
    uint64_t drive_commits_stream{0};
    uint64_t drive_rename_rule{0};
    uint64_t drive_rename_nobase{0};
    uint64_t drive_rename_shape{0};
    uint64_t drive_rename_journal{0};
    uint64_t drive_rename_refused{0};
    // Appends to a durable journal (make_durable: an NFS COMMIT or FILE_SYNC WRITE made durable, no version made).
    uint64_t drive_durable_journaled{0};
    uint64_t drive_moves_file{0};
    uint64_t drive_moves_dir{0};
    // Folder renames whose listings stopped waiting for them past their time: where a listing may have seen both
    // halves.
    uint64_t drive_moves_dir_unheld{0};
    // Objects streamed to clamd after they were written (--clamav), by what it said; files waiting past the queue.
    uint64_t av_clean{0};
    uint64_t av_found{0};
    uint64_t av_unscanned{0};
    // Lines the audit took, and changes a share's `worm` refused.
    uint64_t audit_lines{0};
    uint64_t worm_refused{0};
    // Corrupt copies the scrub had another node send again, and those no node held a good copy of.
    uint64_t scrub_heals{0};
    uint64_t scrub_unhealed{0};
    uint64_t mpu_parts{0};
    uint64_t mpu_completed{0};
    uint64_t mpu_aborted{0};
    // Objects a lifecycle rule expired and incomplete uploads one aborted.
    uint64_t lifecycle_expired{0};
    uint64_t lifecycle_aborted{0};
    // TLS handshakes that completed and that did not.
    uint64_t tls_handshakes{0};
    uint64_t tls_failures{0};
    // HTTP/2 connections and streams opened, streams refused for the concurrency limit, reset by the peer and by
    // this side, and connections ended with GOAWAY.
    uint64_t h2_conns{0};
    uint64_t h2_streams{0};
    uint64_t h2_refused{0};
    uint64_t h2_resets_in{0};
    uint64_t h2_resets_out{0};
    // HTTP/3 connections and streams opened.
    uint64_t h3_conns{0};
    uint64_t h3_streams{0};
    // Retries sent, asking a new client to prove its address.
    uint64_t h3_retries{0};
    // Packets of a connection another shard holds, handed to it.
    uint64_t h3_forwarded{0};
    uint64_t h2_goaways{0};
    // Receives that found the buffer ring empty and were taken by the connection's own buffer instead.
    uint64_t recv_fallbacks{0};
    // Recvs withdrawn, because the phase wanted a buffer of its own or what they brought had piled up.
    uint64_t recv_cancels{0};
    // Body bytes received straight into a put's staging buffer, without passing through one the ring lent.
    uint64_t recv_direct_bytes{0};
    // Receives that brought bytes of a body being streamed into an object.
    uint64_t body_recvs{0};
    // Bodies written encrypted, and GETs answered by opening an encrypted object's chunks.
    uint64_t sse_puts{0};
    uint64_t sse_gets{0};
    // GETs of a compressed body that its chunks were opened for, beyond the ones from memory.
    uint64_t compressed_gets{0};
    // GETs of a version moved to a tier, read from there.
    uint64_t tier_gets{0};
    // Media ffmpeg made and failed to make, and the answers served from what it made.
    uint64_t media_made{0};
    uint64_t media_failed{0};
    uint64_t media_served{0};
    // Jobs that read the object's file directly rather than over the listener, and jobs encoded on the GPU.
    uint64_t media_direct{0};
    uint64_t media_hw{0};
    // S3 errors answered, by the code in the XML.
    std::map<std::string, uint64_t, std::less<>> errors;
};

// The request as parsed: its head is kept whole and the fields are views into
// it, so an asynchronous step still finds them after the next read reused the
// input, and its buffers are reused by the next request on the connection.
struct s3_request
{
    s3_request() = default;
    // The views point into `head`, which a copy or a move would leave behind.
    s3_request(const s3_request&)            = delete;
    s3_request& operator=(const s3_request&) = delete;

    // Empties every field and keeps the buffers.
    void reset();

    // The head as it arrived, with the header names lowercased.
    std::string      head;
    std::string_view method;
    std::string_view version;
    std::string_view raw_path;
    std::string_view raw_query;
    std::string_view host;
    std::string_view payload_hash;
    std::string bucket;
    std::string key;
    std::vector<header_ref> headers;
    std::vector<std::pair<std::string, std::string>> query;
    std::string request_id;

    bool   has_content_length{false};
    uint64_t content_length{0};
    bool   chunked{false};
    bool   keep_alive{true};
    bool   expect_continue{false};
    // A WebDAV `._name` looked at as AppleDouble already (fell through to the object of that name).
    bool   apple_seen{false};
    // The bucket came from the Host header and the whole path is the key.
    bool   vhost{false};
    // The Host header named a bucket's website, which serves its objects to anyone a policy lets read them.
    bool   website{false};
    // The client asked with HEAD, whatever an application rewrote the method to since: its answer carries no body.
    bool   head_request{false};
    // The path began with a name no bucket can have (~dav, ~share, ~ui): the runtime's own applications.
    uint8_t app{0};
    // A browser's upload by form, whose fields became the key and the headers of a PutObject.
    std::unique_ptr<post_form> form;

    std::string_view header(std::string_view lower) const
    {
        for (const auto& h : headers)
            if (h.name == lower)
                return h.value;
        return {};
    }
    bool has_header(std::string_view lower) const
    {
        for (const auto& h : headers)
            if (h.name == lower)
                return true;
        return false;
    }
    bool has_query(std::string_view name) const
    {
        for (const auto& q : query)
            if (q.first == name)
                return true;
        return false;
    }
    std::string_view get_query(std::string_view name) const
    {
        for (const auto& q : query)
            if (q.first == name)
                return q.second;
        return {};
    }
};

// The checksum a request asks to be taken of its body: named by a header that
// carries the value, by a trailer that will, or by the SDK's algorithm header.
struct checksum_request
{
    checksum_algo algo{checksum_algo::none};
    // The base64 the request gave ahead of the body, empty when it did not.
    std::string   expected_b64;
    // The trailer that will carry the value after the body, empty when none.
    std::string   trailer_name;
};

// False with `err` when the request names a checksum the runtime cannot take
// or names two that disagree.
bool parse_checksum_request(const s3_request& r, checksum_request& out, s3_error& err);

// The algorithm x-amz-checksum-algorithm names, none without it; false with `err` for one the runtime cannot take.
bool checksum_algorithm_header(const s3_request& r, checksum_algo& out, s3_error& err);

// Whether the request writes or deletes a replica for another runtime's replication, which it says with its
// x-amz-replication-status header and is judged for as s3:ReplicateObject or s3:ReplicateDelete.
bool replica_request(const s3_request& r);

// The tags an x-amz-tagging header names, put into `m`; false with `err` when S3 would refuse them.
bool tagging_from_header(const s3_request& r, object_meta& m, s3_error& err);

// False with `err` when the request carries a Content-MD5 its body does not match.
bool body_md5_ok(const s3_request& r, std::string_view body, s3_error& err);
// The same for an x-amz-checksum-* header too, and false when the request carries neither, as S3 requires of some.
bool body_integrity_ok(const s3_request& r, std::string_view body, s3_error& err);

// The encryption a request names for what it writes, or the one its bucket gives it.
struct sse_ask
{
    sse_mode mode{sse_mode::none};
    std::optional<sse_key> customer;
    // The KMS key id an SSE-KMS write is sealed under.
    std::string kms_key;
    // The request said so itself, which lets a copy of an object onto itself change nothing else.
    bool     named{false};
};

// The prefixes of the SSE-C headers that name the key of what a request writes or reads, and of its copy source.
inline constexpr std::string_view sse_c_prefix      = "x-amz-server-side-encryption-customer-";
inline constexpr std::string_view sse_c_copy_prefix = "x-amz-copy-source-server-side-encryption-customer-";

// The headers that tell a client how `m` is encrypted, its key's MD5 as the request gave it under `prefix`.
void sse_headers(const s3_request& r, const object_meta& m, std::vector<std::pair<std::string, std::string>>& out,
                 std::string_view prefix = sse_c_prefix);

// The bucket and key an x-amz-copy-source header names, decoded; false with
// `err` when it names neither or is not one.
bool parse_copy_source(std::string_view header, std::string& bucket, std::string& key, s3_error& err,
                       std::string* version_id = nullptr);

enum class phase : uint8_t
{
    // Reading a request head, the state a connection rests in.
    head,
    // Collecting a small body the operation needs whole.
    body_small,
    // Streaming a body into an object.
    body_put,
    // Reading and discarding what is left of a body whose answer is already decided.
    body_discard,
    // The answer is being sent, and nothing is read until it is.
    respond,
    // A script's on_request has the request and has not answered yet; nothing is
    // read until it does.
    hook_wait,
    // Reading a browser's form up to its file, whose fields say what the upload is.
    form_head,
    // The connection speaks HTTP/2: what it reads is frames, and its requests are its streams, each a conn of its own.
    h2,
};

class storage_run;
class storage_backing;
namespace smb { class listener; struct smb_counters; }
namespace nfs { class listener; }
class storage_ssh_users;
struct sftp_side;
namespace ftp { class listener; }
struct iam_state;

struct response;
struct select_job;
struct zip_job;
struct h2_session;
struct h2_stream;
struct h2_session_free { void operator()(h2_session* s) const; };
struct h2_stream_free { void operator()(h2_stream* s) const; };


// What of a bucket's ACL, and of an object's own, a request of action `a` needs, none for one they say nothing to.
uint8_t bucket_acl_need(s3_action a);
uint8_t object_acl_need(s3_action a);
struct share_link;

// Whom a share link acts for: its maker, as a request of the maker's own would be judged.
struct link_maker
{
    std::shared_ptr<const user_identity> user;
    std::string principal;
    // A runtime that holds no users judges a link as a request with no credentials.
    bool        anonymous{false};
};

// What ffprobe said of an object: a stream's ladder, playlists and filters are made from it.
struct media_probe
{
    double  duration{0};
    double  fps{0};
    int64_t width{0}, height{0}, bitrate{0}, vlevel{0}, achannels{0};
    std::string vcodec, vprofile, transfer, acodec, format;
    bool    audio{false};
    struct subtitle
    {
        int64_t     index{0};
        std::string codec, lang, title;
    };
    // Text subtitles only, which WebVTT carries; pictures of text are not.
    std::vector<subtitle> subtitles;
    // The first picture carries HDR10's mastering display metadata, which the GPU's tone mapping cannot do without.
    bool    mastering{false};
    // Every sound track, in the order 0:a:<n> names them; the first is the one above.
    struct audio_track
    {
        int64_t     channels{0};
        std::string codec, lang, title;
        bool        main{false};
    };
    std::vector<audio_track> tracks;
    struct chapter
    {
        double      start{0}, end{0};
        std::string title;
    };
    std::vector<chapter> chapters;
    // A song's tags, the container's or else its sound's.
    std::string title, artist, album, album_artist, genre, date;
    int64_t     track{0}, disc{0};
    bool hdr() const { return transfer == "smpte2084" || transfer == "arib-std-b67"; }
};

// How a film's web copy is made: its picture copied as it is, or made H.264 of `width` by `height`, of at most `rate`
// bits a second, so that it fits what a chat embeds.
struct web_plan
{
    int64_t rate{0}, lines{0}, width{0}, height{0};
    bool    copies{false};
};
web_plan web_plan_of(const media_probe& p);

struct conn
{
    conn() = default;
    conn(const conn&)            = delete;
    conn& operator=(const conn&) = delete;
    ~conn()
    {
        if (ssl)
            tls_context::free_ssl(ssl);
    }

    storage_run* run{nullptr};
    uint64_t     id{0};
    int          fd{-1};
    // An identity for callbacks that outlive a close.
    bool         dead{false};

    // ── HTTP/2 ──────────────────────────────────────────────────────────────
    // A connection that speaks it holds its session; each of its streams is a conn with no socket of its own, whose
    // request is read from DATA frames and whose answer is framed onto `h2_parent`, which a parent's close clears.
    std::unique_ptr<h2_session, h2_session_free> h2;
    std::unique_ptr<h2_stream, h2_stream_free>   h2s;
    conn*        h2_parent{nullptr};
    // A request was read on the connection, so it is HTTP/1 and a preface is no longer looked for.
    bool         any_request{false};
    // ── HTTP/3 ──────────────────────────────────────────────────────────────
    // A stream of a QUIC connection, a conn with no socket like an HTTP/2 stream's; its connection's TLS session.
    // Non-null only on a stream of an HTTP/3 connection, and not owned: the endpoint holds the stream's own
    // state and tells this runtime when it has let go of it.
    h3::stream* h3s{nullptr};
    SSL*         quic_ssl{nullptr};
    // The socket and the TLS session the request came in on, the parent's for a stream.
    int  sock() const { return h2_parent ? h2_parent->fd : fd; }
    SSL* tls() const { return quic_ssl ? quic_ssl : (h2_parent ? h2_parent->ssl : ssl); }
    // A stream of HTTP/2 or HTTP/3: no socket of its own.
    bool stream() const { return h2s || h3s; }

    // ── TLS ─────────────────────────────────────────────────────────────────
    // Null on a cleartext connection.  With a session, what a recv brings is
    // ciphertext, `wq` holds plaintext waiting for the record layer and `wbuf`
    // the ciphertext the kernel is reading.
    SSL*            ssl{nullptr};
    tls_conn_state  tls_state{tls_conn_none};
    bool            pulling{false};
    std::chrono::steady_clock::time_point accepted{};

    socketley::ring_read rd;
    io_request wr_req{};
    bool       wr_pending{false};
    // A read of the object's file into sbuf the ring has not answered, which the conn must outlive.
    bool       file_rd_pending{false};
    // A wait for room on the socket while the object is sent from its file.
    bool       poll_pending{false};
    bool       closing{false};

    // A recv lands in a buffer the ring lends for the length of the completion, and for a body
    // with nothing to decode straight in the put's staging buffer instead.
    bool        rd_direct{false};
    // The last recv took what the socket had and left it empty, so the next one waits for data instead of trying first.
    bool        rd_drained{true};
    // The body is trickling in, judged by what arrived since `rate_since`, and its next recv waits for the pace tick.
    bool        trickle{false};
    std::chrono::steady_clock::time_point rate_since{};
    uint64_t    rate_bytes{0};
    // Waiting for the tick, and armed by it, which the next recv is then not held from.
    bool        paced{false};
    bool        pace_due{false};
    // The peer will send no more, which a connection still answering does not act on until it is done.
    bool        peer_eof{false};
    // Read into by a recv the ring could not serve, and only then allocated.
    std::unique_ptr<char[]> fbuf;
    // A TLS body's ciphertext, 16 KiB a read and growing while it streams (shared/net/read_buffer.h): the ring's 16 KiB
    // buffers took one recv, one wakeup and one record per read; the last read's size is told to it at the next arm.
    socketley::read_buffer<16384> tls_rbuf;
    uint32_t    tls_last{0};
    bool        rd_tls{false};

    phase       ph{phase::head};
    // Bytes read and not yet consumed: a head being assembled, or the start of
    // the next request behind this one.
    std::string in;
    s3_request  req;
    // The ETags the If header's conditions name of keys other shards own, fetched before the request is judged
    // (bucket, NUL, key to the quoted ETag, empty when there is no such object).
    std::map<std::string, std::string> dav_if_etags;
    bool        dav_if_fetched{false};
    std::chrono::steady_clock::time_point last_progress{};
    std::chrono::steady_clock::time_point request_began{};

    // The response on its way out: `wbuf` is what the kernel is reading and
    // `wq` what waits behind it.
    std::string wbuf;
    size_t      woff{0};
    std::string wq;
    // How much of `wq` the record layer has already taken.
    size_t      wq_off{0};
    // What is done once everything queued has been written.
    // close: a TLS connection's close_notify has gone, and its FIN follows.
    enum class after_kind : uint8_t { none, finish, pump, close };
    after_kind  after_write{after_kind::none};
    bool        close_after_write{false};

    // ── A body being collected ──────────────────────────────────────────────
    std::string body;
    uint64_t    body_limit{0};
    uint64_t    body_left{0};        // bytes of Content-Length still to come
    http_chunked_decoder chunk;
    std::string chunk_in;            // chunked framing waiting for the rest of a line
    bool        on_body{false};      // the small body is routed when it is complete

    // ── A body streaming into an object ─────────────────────────────────────
    std::shared_ptr<put_op>    put;
    // Shared with the job that is feeding it on a helper thread, which may outlive the request.
    std::shared_ptr<body_hook> hook;
    // A recv for a body whose hook is heavy lands here, in a buffer that the
    // hook's job then owns until it reports.
    std::shared_ptr<char[]> hbuf;
    // What `hbuf` holds that the hook has not been given, gathered so a trickling body is not handed over per segment.
    size_t      hfill{0};
    bool        rd_hook{false};
    bool        hook_busy{false};
    uint32_t    hash_lane{0};
    bool        has_lane{false};
    // What the hook or the chunk decoder produced that the put could not take.
    std::string park;
    size_t      park_off{0};
    bool        put_fin_called{false};
    st          put_failed{st::ok};
    bool        has_expected_md5{false};
    md5_t       expected_md5{};
    s3_error    body_error;
    bool        body_refused{false};
    uint64_t    decoded_total{0};
    // The trailer a checksum will arrive in after the body, when it does.
    std::string ck_trailer;

    // ── A file being sent ───────────────────────────────────────────────────
    // The chunks of an encrypted object, opened a window at a time, which the file's bytes are sent through.
    std::shared_ptr<body_reader> dec;
    // A SelectObjectContent streaming its answer, which the pump feeds instead of a file's bytes.
    std::shared_ptr<select_job> sel;
    // A folder streamed as a ZIP, which the pump feeds entry by entry instead of a file's bytes.
    std::shared_ptr<zip_job> zip;
    int         file_fd{-1};
    uint64_t    file_off{0};
    uint64_t    file_left{0};
    std::string sbuf;
    // Sent from its file by the kernel (shared/net/file_send.h), the socket's own flags read once.
    bool        spliced{false};
    int         sock_flags{-1};
    // The response is for a range or a whole object, kept for the counters.
    uint64_t    sent_body{0};

    // The address of the peer, read the first time a script asks for it.
    std::string peer;
    // Who the authenticator said made the request, for the script.
    std::string principal;
    // The Basic credentials this connection was last let in with by a key, its verdict and the authenticator's
    // generation then: the same header under the same keys is that key again, not decoded and checked again.
    std::string basic_cred;
    std::string basic_principal;
    std::shared_ptr<const user_identity> basic_user;
    uint64_t    basic_gen{0};
    // The user its key signs for, null for a request with no credentials.
    std::shared_ptr<const user_identity> user;
    // The CORS header lines every answer to this request carries, empty unless a rule allows its origin.
    std::string cors_head;
    // The client's address as a policy condition compares it, read the first time one does (client_address).
    client_ip   ip;
    bool        ip_known{false};
    // `ip` was a proxy's X-Forwarded-For, the request's own and read again for the next; the peer is a proxy
    // --tls-offloaded names.
    bool        ip_forwarded{false};
    bool        via_offloader{false};
    // The request carried no credentials, and was let in by a bucket policy rather than by the runtime.
    bool        anonymous{false};
    // A drive's stand-in for a sign-in the user table takes no more (no user here, disabled, its key gone): let do nothing.
    bool        refused{false};
    // Another node of the cluster sent it, to write what that node made, which no policy judges.
    bool        cluster{false};
    // A replication's write, carrying the REPLICA status, by a user the policies let replicate the key.
    bool        replica{false};
    bool        policy_admitted{false};
    // What the network drive's share the request came through grants its user (fs::grant_*): an action of them that
    // nothing allows is let in, one a policy denies is not (share_P76 6.3.10); only on the share's bucket, under its
    // folder, so a request through one share reaches nothing else by its rights.
    uint8_t     share_grants{0};
    // The drive's share is read only for this request (`read_only`, or a guest where no `write = *`): it changes nothing.
    bool        share_read_only{false};
    // The request whose WebDAV change has been through the drives' open table (dav_drive_gate) and goes on.
    std::string drive_gated;
    // A WebDAV COPY or MOVE whose Destination held a file or a folder it replaces: 204, not 201 (RFC 4918 9.8.5).
    bool        dav_replaced{false};
    std::string share_bucket, share_prefix;
    // A drive's request: the directory lease of its own client its changes leave unbroken (fs::who::parent_lease).
    std::string parent_lease;
    // The share a WebDAV request's path named, whose folder it is in and whose names its answers give.
    std::shared_ptr<const dav_view> dav_share;
    // Where a WebDAV request's hrefs begin: /~dav/, or a Nextcloud client's /remote.php/dav/files/<user>/, set for
    // each request.
    std::string dav_root{"/~dav/"};
    // The request came by a Nextcloud path: its answers carry oc: properties; the user its path names.
    bool        nextcloud{false};
    std::string nc_user;
    // A missing key is answered AccessDenied, for a requester a policy lets read and not list, as S3 does.
    bool        hide_missing{false};
    // The grants the object's own ACL must give, the bucket's having left the request to them.
    uint8_t     acl_need{0};
    // An ACL's grant admitted the request, which its access log line says.
    bool        by_acl{false};
    // Signed in by the --idp runtime's cookie rather than this storage's own.
    bool        by_idp{false};
    bool        by_idp_refused{false};
    // The Basic credentials (their hash) the idp refused as a drive password, for this request's second dispatch.
    std::string idp_refused_basic;
    // The same for a name and password this storage's own users were asked for on a digest thread.
    std::string password_refused;
    // The S3 error code the answer carries, for the access log.
    std::string error_code;
    // Given the answer before it is sent, by an application that turns an S3 answer into its own; it sends it on.
    std::function<void(const std::shared_ptr<conn>&, response&)> on_answer;
    // What a header an application added to the request points into.
    std::string app_header;
    // The copy an application forwards is a drive's (WebDAV's COPY), which keeps its source's parts: taken by the copy.
    bool        drive_copy{false};
    // The share a request to ~share was let in by, for what it may still do.
    std::string share_id;
    // Its download counted already, off the loop, and the request taken up again.
    bool share_counted{false};
    // The key a website request asked for, before its index document was added.
    std::string website_key;
    // The failure a website request is serving its error document for, and its status.
    s3_error    website_error;
    int         website_status{0};
};

// An object's metadata as a script sees it: the user metadata without its
// header prefix, and the fields S3 reports.
storage_rpc::object_info rpc_info_of(const object_meta& m, std::string key = {});


// A pass of the lifecycle sweep over every bucket with rules, which keeps its place between steps.
struct lifecycle_pass
{
    uint64_t id{0};
    std::vector<std::string> buckets;
    size_t   bucket{0};
    // The rules of the bucket being walked, null until its walk begins.
    std::shared_ptr<const lifecycle_config> cfg;
    bool     uploads_done{false};
    size_t   rule{0};
    // The rule's walk of the keys' versions, after its walk of their latest objects.
    bool     versions_phase{false};
    std::string resume;
    bool     has_resume{false};
    // Found due and not yet removed, each with the rules that found it.
    struct due_key
    {
        std::string bucket;
        // The object's key, or the upload's id when `upload`.
        std::string key;
        std::shared_ptr<const lifecycle_config> cfg;
        size_t      rule{0};
        bool        upload{false};
        // A version removed for good, rather than the latest object expired.
        std::string version_id{};
        // The tier the version moves to, rather than being removed.
        std::string tier{};
    };
    std::deque<due_key> due;
    uint32_t inflight{0};
    // Entries looked at since the step began, which a step does not exceed.
    size_t   scanned{0};
    bool     pumping{false};
    uint64_t expired{0};
    uint64_t aborted{0};
    uint64_t moved{0};
};

// One request's result, which every operation ends by giving to respond().
struct response
{
    int         status{200};
    std::string reason;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    // A body the caller holds until send_response returns, sent instead of `body`.
    std::string_view body_view;
    // Header lines already rendered, "Name: value\r\n" each, sent after `headers`.
    std::string_view headers_raw;
    // A HEAD or a 304 carries the headers a body would have and no body.
    bool        head_only{false};
    // The Content-Length to send when it is not the body's own.
    bool        has_length_override{false};
    uint64_t    length_override{0};
    bool        close{false};
    // The body follows in chunks of a length not known when the head is sent.
    bool        chunked{false};
};

class storage_run : public io_handler, public change_sink
{
public:
    storage_run(storage_instance& owner, event_loop& loop, store_options opts, authenticator* auth);
    ~storage_run() override;

    storage_run(const storage_run&)            = delete;
    storage_run& operator=(const storage_run&) = delete;

    // Opens the store, which blocks and so runs before anything is bound.
    bool open(std::string& err);
    // The file protocols' ports (--smb), started once the store is open; false with `err` when one cannot be had.
    bool fs_start(std::string& err);
    // --nfs's port and its filehandle key, on shard 0.
    bool nfs_start(std::string& err);
    // --sftp's port on every shard, its host keys, and its turn, sweep and stop.
    bool sftp_start(std::string& err);
    void sftp_sweep(int64_t now, int64_t idle);
    // The host certificate asked of the idp, and asked again before it runs out.
    void sftp_host_cert();
    void sftp_turn();
    void sftp_stop();
    size_t sftp_drain_step();
    size_t sftp_connections() const;
    // --ftp's and --ftps's ports, on shard 0.
    bool ftp_start(std::string& err);
    bool listen_on(int fd);
    // A descriptor accepted somewhere else (the companion node), which becomes a
    // connection exactly as one of this run's own accepts does.
    bool adopt_external(int fd);
    // The context every accepted connection's session is made from; none means
    // cleartext.
    void set_tls(std::unique_ptr<tls_context> ctx) { m_tls = std::move(ctx); }
    bool tls_enabled() const { return m_tls != nullptr; }
    bool h3_enabled() const { return m_h3 != nullptr; }
    // QUIC connections open now, their handshakes done or not.
    size_t h3_open_conns() const;
    // The HTTP/3 endpoint's socketley_quic_* figures.
    socketley::quic::counters h3_quic_counted() const;
    // The domains a Host of `<bucket>.<domain>` addresses a bucket under; none serves path style only.
    void set_website_domains(std::vector<std::string> d) { m_website_domains = std::move(d); }
    void set_domains(std::vector<std::string> d) { m_domains = std::move(d); }

    void on_cqe(struct io_uring_cqe* cqe) override;

    // Everything is closed and the run is left for the loop to finish with.
    // The folders' moments a stop has not written into their markers, in <dir>/.fs/folder-times.<shard> (one line a
    // folder: the bucket, the folder in hex, the moment), and given back to the store at the next start.
    void keep_folder_times();
    void restore_folder_times();
    void drain_answers();
    void stop();
    // Nothing is owed to this run any more, so it can be freed.
    bool drained() const;


    size_t connection_count() const { return m_conns.size(); }
    const storage_counters& counters() const { return m_c; }
    object_store& store() { return m_store; }
    uint64_t hot_bytes() const { return m_store.hot_bytes(); }
    // Pieces of digest work handed to the helper threads.
    uint64_t hash_handoffs() const { return m_hash.submitted(); }
    // The blocking-call thread (m_blocking), attached on first use; null where it cannot be waited for, and the caller
    // then takes its fallback through the loop's ring.
    hash_pool* blocking_pool();
    // A drive's sign-in by name and password -- an access key and its secret, or a user and its login profile's
    // password -- answered once, the scrypt on a digest thread and not on the loop.
    void drive_login(std::string user, std::string password, std::function<void(auth_verdict)> cb);
    // A file-layer action into this shard's audit ring (fs_audit.h), appended on the blocking-call thread, and sent to
    // the share file's audit_targets and the bucket's access log; in storage_protect.cpp.
    void audit(const fs::who& w, fs::audit_record r);
    // The audit lines not yet appended, written by one blocking-call job at a time, every line queued meanwhile in
    // the next one: a line each was a stat, an open, a write and a close for each of the two lines a small file's
    // save makes (10,000 files through SFTP). A job starts audit_gather_ms after the first line it takes, so the
    // lines of a client's files one after another go in one job, not a job (two thread switches) a line.
    static constexpr int64_t audit_gather_ms = 20;
    void audit_soon();
    void audit_flush();
    std::string audit_ring_path() const;
    std::string m_audit_queue;
    // The session as an audit line names it, its strings' room kept from line to line.
    fs::who m_audit_who;
    bool        m_audit_writing{false};
    bool        m_audit_armed{false};

    // --clamav (share_P76 6.9), in storage_protect.cpp: the clamd every object written is streamed to after its write
    // was answered, live; empty for none.
    void set_clamav(std::string where) { m_clamav = std::move(where); }
    const std::string& clamav() const { return m_clamav; }
    // The object `m` written as `key` queued for clamd, unless a share it was written through says `av = off`.
    void av_put(std::string_view bucket, std::string_view key, const object_meta& m);
    // What clamd found in the version `m`, its tag socketley-av; empty for nothing or a file it did not scan.
    static std::string av_found(const object_meta& m);
    // Whether the request may read what clamd found something in: an admin's, or one through a share that makes its
    // user one.
    static bool av_admits(const conn& c);
    // The tags `m` has, with socketley-av set to `value` (none for empty), in the encoding of tags_of().
    static std::string av_tags(const object_meta& m, std::string_view value);
    // Bytes [off, off + len) of the object `m`, whose file `fd` holds its body from `data_off`, as their plaintext into
    // `dst`; `fd` stays the caller's. In storage_fs.cpp.
    void read_object_bytes(int fd, uint64_t data_off, const object_meta& m, uint64_t off, uint32_t len, char* dst,
                           std::function<void(fs::fs_err, uint32_t)> cb);
    // A file's named stream written, or removed with `remove`, and sent to the cluster's other nodes (up to
    // cluster_stream_max); in storage_cluster.cpp.
    void stream_put(std::string_view bucket, uint64_t fid, std::string name, std::string data, bool remove,
                    std::function<void(st)> cb);
    // A share's `quota`: the bytes under its folder, counted over every shard by a listing kept 30 seconds and moved by
    // the drives' own commits meanwhile; in storage_protect.cpp.
    void share_usage(const fs::share& s, std::function<void(uint64_t)> cb);
    void share_used_add(const fs::share& s, int64_t delta);
    // The share file's `recycle`: each bucket's lifecycle rules socketley-recycle-<share> made to match it, the ones
    // of shares gone or without it taken away; in storage_protect.cpp.
    void recycle_apply(const share_set& shares);
    void recycle_tick();
    // A share's `worm`: the version just committed through `s` held unchangeable by a COMPLIANCE retention.
    void worm_hold(const fs::share& s, std::string key, const object_meta& m);
    // Whether the version `m` cannot be changed through a share with `worm` now; audited as refused when it cannot.
    bool worm_refuses(const fs::who& w, const fs::share& s, std::string_view key, const object_meta& m,
                      std::string_view action);
    shard_node& node() { return m_node; }
    file_io& io() { return m_io; }
    // An authenticator the run keeps for as long as it lives, because a
    // request in flight when a stop came is still asking it.
    void adopt_authenticator(std::unique_ptr<authenticator> a)
    {
        m_auth_owned = std::move(a);
        m_auth       = m_auth_owned.get();
    }
    multipart_store& multipart() { return m_mpu; }
    notifier& notifications() { return m_notify; }
    const notifier& notifications() const { return m_notify; }
    replicator& replication() { return m_repl; }
    const replicator& replication() const { return m_repl; }
    // Makes this runtime a node of the cluster `cfg` names, before open().
    void set_cluster(cluster_config cfg);
    // A whole scrub in `secs`, 0 for none.
    void set_scrub_secs(uint32_t secs)
    {
        m_scrub.set_period(secs);
        if (secs)
            arm_sweep();
    }
    const scrubber& scrub() const { return m_scrub; }
    // Versions unwritten for `secs` are compressed, 0 for none.
    void set_compress_secs(uint32_t secs)
    {
        m_compact.set_age(secs);
        if (secs)
            arm_sweep();
    }
    const compactor& compaction() const { return m_compact; }
    const name_index& names() const { return m_names; }
    name_index& names() { return m_names; }
    // The tiers a bucket's lifecycle may move versions to, each named as the storage class its rules give.
    void set_tiers(std::vector<replication_target> tiers)
    {
        m_tier.set_tiers(std::move(tiers));
        if (m_tier.enabled())
            arm_sweep();
    }
    const tierer& tiers() const { return m_tier; }
    // The addresses whose connections arrive from a proxy that terminated TLS for them (--tls-offloaded).
    void set_tls_offloaded(std::vector<bucket_policy::cidr> from) { m_tls_offloaded = std::move(from); }
    // The client's address: the socket's peer, or behind a proxy --tls-offloaded names, the address that proxy put
    // last in X-Forwarded-For.
    const client_ip& client_address(conn& c);
    // Whether the client reached the runtime over TLS, here or at a proxy --tls-offloaded trusts.
    bool secure(conn& c);
    // The OIDC provider and LDAP directory STS takes identities from (--federation).
    void set_federation(federation_config cfg)
    {
        m_fed  = std::make_unique<federation_config>(std::move(cfg));
        m_oidc = m_fed->oidc.enabled() ? std::make_unique<oidc_verifier>(m_fed->oidc) : nullptr;
    }
    // A version the scrub found corrupt: logged, and in a cluster taken away and sent again by a node that holds it.
    void scrub_found(scrubber::finding f);
    // Reads the id of this node's data, or makes it; blocking, so it runs at open().
    bool load_cluster_id(std::string& err);
    // Uploads left open this many seconds are aborted; zero keeps them until they are.
    void set_mpu_expire_secs(uint32_t s)
    {
        m_mpu_expire_secs = s;
        if (s != 0)
            arm_sweep();
    }
    void on_turn();

    // Called by the object store's callbacks through a captured id.
    std::shared_ptr<conn> find(uint64_t id);

    // ── The wire ────────────────────────────────────────────────────────────
    void accept_done(struct io_uring_cqe* cqe);
    void arm_accept();
    void adopt(int fd);
    void arm_read(const std::shared_ptr<conn>& c);
    // What the next recv on a connection should be, or that none should be.
    struct read_plan
    {
        enum class kind : uint8_t { none, ring, own };
        kind     k{kind::none};
        char*    buf{nullptr};
        uint32_t len{0};
        bool     direct{false};
        bool     hook{false};
        // A TLS body's ciphertext, read into the connection's own growing buffer.
        bool     tls{false};
    };
    read_plan plan_read(const conn& c) const;
    // Withdraws the recv that is armed, whose last completion says -ECANCELED.
    void cancel_read(const std::shared_ptr<conn>& c);
    // Arms the recvs that waited for this tick.
    void pace_tick();
    void read_done(const std::shared_ptr<conn>& c, struct io_uring_cqe* cqe);
    void write_done(const std::shared_ptr<conn>& c, struct io_uring_cqe* cqe);
    // Plaintext, wherever it came from: the socket's bytes or a session's.
    void plain_in(const std::shared_ptr<conn>& c, const char* p, size_t n);
    void tls_in(const std::shared_ptr<conn>& c, const char* data, size_t n);
    void tls_pull(const std::shared_ptr<conn>& c);
    // Moves what the record layer has to say and what waits in `wq` into `wbuf`.
    bool tls_encrypt(const std::shared_ptr<conn>& c);
    // HTTP/2, in storage_h2.cpp: a connection turned over to frames, by ALPN or by the cleartext preface; the frames
    // it reads; a stream's DATA handed to its phase as a recv's would be; what a stream writes, framed and sent as the
    // windows let it; the parent's write done, which refills it and tells the streams whose bytes left; and a stream
    // ended, by its answer or by a close.
    void h2_start(const std::shared_ptr<conn>& c);
    void h2_in(const std::shared_ptr<conn>& c, const char* p, size_t n);
    void h2_pull(const std::shared_ptr<conn>& c, std::string_view fresh = {});
    void h2_stream_out(const std::shared_ptr<conn>& c, std::string data);
    void h2_written(const std::shared_ptr<conn>& c);
    void h2_schedule(const std::shared_ptr<conn>& parent);
    void h2_stream_end(const std::shared_ptr<conn>& c);
    void h2_stream_gone(const std::shared_ptr<conn>& c);
    void h2_parent_gone(const std::shared_ptr<conn>& c);
    void h2_goaway(const std::shared_ptr<conn>& c, uint32_t code, bool now);
    bool h2_preface_in(const std::shared_ptr<conn>& c, const char* p, size_t n);
    std::shared_ptr<conn> h2_make_stream(const std::shared_ptr<conn>& c);
    void h2_start_stream(const std::shared_ptr<conn>& sc, mux::request& mr, int answer_status);
    void h2_sweep(const std::shared_ptr<conn>& c, std::chrono::steady_clock::time_point now);

    // HTTP/3, in storage_h3.cpp: a UDP socket beside the TCP listener when --tls is on; datagrams in and out through
    // the ring, each QUIC connection's streams conns as HTTP/2's are; a stream's DATA, its answer, its end.
    // `smb` puts SMB on the same endpoint by its own ALPN (--smb ...,quic), the drive's port started already.
    bool h3_open(uint16_t port, uint16_t advertise, uint32_t shard, uint32_t shards, const std::string& cert,
                 const std::string& key, const std::string& ca, bool smb);
    bool h3_owns(io_request* req) const;
    void h3_cqe(io_request* req, int res);
    void h3_pull(const std::shared_ptr<conn>& c, std::string_view fresh = {});
    void h3_stream_out(const std::shared_ptr<conn>& c, std::string data);
    void h3_stream_end(const std::shared_ptr<conn>& c);
    void h3_stream_gone(const std::shared_ptr<conn>& c);
    bool h3_stream_drained(const conn& c) const;
    void h3_flush_dirty();
    void h3_stop();
#if SOCKETLEY_HTTP3
    // What the shared endpoint asks of this runtime, in storage_h3.cpp.
    uint64_t h3_make_stream(h3::stream& st);
    void h3_start_stream(h3::stream& st, mux::request& mr, int answer_status);
    bool h3_can_take(h3::stream& st);
    void h3_take(h3::stream& st, const char* d, size_t n);
    void h3_write_done(h3::stream& st);
    void h3_host_stream_gone(h3::stream& st);
    void h3_count(h3::event e);
    void h3_sent(size_t n);
    uint32_t h3_shards() const;
    // The machinery between a datagram and a stream's bytes -- the socket, the packets, the handshakes, the
    // timers and the congestion control -- is shared/http/h3_endpoint.cpp's; what stays here is what only this
    // runtime can say about a stream, declared above.
#endif
    void close_conn(const std::shared_ptr<conn>& c);
    void maybe_release(const std::shared_ptr<conn>& c);
    void queue_write(const std::shared_ptr<conn>& c, std::string data);
    void pump_write(const std::shared_ptr<conn>& c);
    void sweep();
    // Once a day: the streams of files that are gone (a removal that crashed before its streams went, a file removed
    // by a node that never saw them), looked up on every shard first and kept when any does not answer.
    void sweep_orphan_streams();
    int64_t m_orphan_sweep_ms{0};
    // How old a stream whose file is gone must be before the sweep takes it (a staging may still be making the file).
    int64_t m_orphan_age_ms{24ll * 3600 * 1000};
    void arm_sweep();
    void arm_orphan_wake();

    // ── HTTP ────────────────────────────────────────────────────────────────
    void process_in(const std::shared_ptr<conn>& c);
    bool parse_head(const std::shared_ptr<conn>& c, std::string_view head);
    void send_response(const std::shared_ptr<conn>& c, response r);
    void send_error(const std::shared_ptr<conn>& c, const s3_error& e, bool close = false,
                    std::string_view extra_name = {}, std::string_view extra_value = {});
    void send_error_st(const std::shared_ptr<conn>& c, st s);
    // Sets the bucket's document of `kind`, or removes it for an empty `xml`, and answers `status` with no body.
    void store_doc(const std::shared_ptr<conn>& c, bucket_doc kind, std::string bucket, std::string xml, int status);
    // One more answered with this S3 error code, for `stats` and the metrics, and `c`'s for its access log.
    void count_error(conn& c, std::string_view code);
    void finish_request(const std::shared_ptr<conn>& c);
    void reset_request(const std::shared_ptr<conn>& c);
    // The status line and headers, with room reserved for `room` more bytes behind them.
    std::string response_head(const conn& c, const response& r, size_t room = 0) const;
    void response_head_into(std::string& out, const conn& c, const response& r, size_t room) const;

    // A body of known small size, gathered whole and then routed.
    void collect_body(const std::shared_ptr<conn>& c, uint64_t limit);
    // The operation a request with its small body in hand asks for.
    void route_small(const std::shared_ptr<conn>& c);
    void feed_small_body(const std::shared_ptr<conn>& c, const char* p, size_t n);

    // ── Streaming a body in ─────────────────────────────────────────────────
    void begin_put_body(const std::shared_ptr<conn>& c, std::shared_ptr<put_op> op);
    void put_body_bytes(const std::shared_ptr<conn>& c, const char* p, size_t n);
    void put_drain_park(const std::shared_ptr<conn>& c);
    void put_body_complete(const std::shared_ptr<conn>& c);
    void put_failed(const std::shared_ptr<conn>& c, st why);
    void put_refused(const std::shared_ptr<conn>& c, const s3_error& e);
    // A heavy hook is fed the `n` bytes just received into the connection's hook buffer on a
    // helper thread, and what it decoded goes to the put when it reports.
    struct hook_job;
    void hook_async(const std::shared_ptr<conn>& c, size_t n);
    void hook_async_done(uint64_t id, const std::shared_ptr<hook_job>& job);
    std::shared_ptr<char[]> take_hook_buffer();
    void give_hook_buffer(std::shared_ptr<char[]> b);
    // Answers a request that is refused before its body was read, after reading
    // and dropping the body when it is small enough, so the client hears the
    // answer and not a reset.
    void deny_request(const std::shared_ptr<conn>& c, const s3_error& e);
    // Whether the buckets a request names belong to the owners its x-amz-expected-bucket-owner headers name.
    bool expected_owner_ok(const s3_request& r) const;

    // ── Sending a file out ──────────────────────────────────────────────────
    void send_file(const std::shared_ptr<conn>& c, response head, int fd, uint64_t off, uint64_t len);
    void file_pump(const std::shared_ptr<conn>& c);
    void file_done(const std::shared_ptr<conn>& c);
    void stream_read_done(const std::shared_ptr<conn>& c, int64_t res);

    // ── Scripts ─────────────────────────────────────────────────────────────
    // Asks on_request whether the request goes on, then routes it or refuses.
    void hook_request(const std::shared_ptr<conn>& c);
    // Whether a script's on_request judges requests, which a drive's rename must then go through as a copy.
    bool request_hooked();
    // The hook has answered: `deny` refuses the request with that error, and null lets it go on.
    void hook_done(uint64_t id, const s3_error* deny);
    // Told after the commit: the media cache, and the script if it has the hook.
    void notify_put(std::string_view bucket, std::string_view key, const object_meta& m);
    // A copy's extended attributes past its header's room (xattr_stream) given to the new file, as its header's
    // x-amz-meta-* are; `then` once they are, or there were none.
    void copy_xattr_stream(const std::string& src_bucket, uint64_t src_fid, const std::string& dst_bucket,
                           uint64_t dst_fid, std::function<void()> then);
    void notify_delete(std::string_view bucket, std::string_view key);
    // What another runtime's script asked of this one, answered on a later turn
    // through the ticket; false means it was not taken.
    bool serve_rpc(uint64_t ticket, std::string_view payload);
    // A search runtime's call (source=storage://): `cdc` for a bucket's names on this shard, `rights` for the buckets
    // an account lists, `check` for which of a bucket's keys it may read; from `asker`, answered under `ticket`.
    void search_call(uint64_t ticket, std::string_view asker, std::string_view call);
    // storage_rpc version 5's operations (move ... disconnect), asked by the runtime `from` (empty: the daemon); in
    // storage_rpc_drive.cpp.
    // The runtime a bucket is the own of (its tag socketley:runtime, set by the first make_bucket through storage_rpc),
    // empty for none.
    static constexpr std::string_view rpc_runtime_tag = "socketley:runtime";
    std::string rpc_runtime_of(std::string_view bucket) const;
    // changes_since (share_P76 8.2.7): every shard's changes of `bucket` under `prefix` after `token` (empty: none, only
    // where things stand), each with whether it is gone, and the token to ask from next; ExpiredToken where a shard
    // no longer keeps all of them or started again since.
    void changes_everywhere(const std::string& bucket, const std::string& prefix, const std::string& token,
                            std::function<void(const storage_rpc::reply&)> say);
    // One shard's part of that, from a message changes_everywhere makes.
    std::string changes_part(std::string_view body);
    void serve_rpc_drive(storage_rpc::request rq, std::string from,
                         std::function<void(storage_rpc::op, const storage_rpc::reply&)> answer);
    void stop_rpc();
    // The operation an S3 request is, by the name S3 gives it.
    static std::string_view operation_name(const s3_request& r);

    // ── S3 ──────────────────────────────────────────────────────────────────
    void dispatch(const std::shared_ptr<conn>& c);
    // From the request's head as far as the operation, after auth and the hook.
    void route(const std::shared_ptr<conn>& c);
    // A browser's upload by form (POST Object), in storage_post.cpp: its fields are read, its policy and
    // signature checked, and it goes on as the PutObject its fields describe.
    void begin_post_form(const std::shared_ptr<conn>& c);
    void post_form_more(const std::shared_ptr<conn>& c);
    void post_form_ready(const std::shared_ptr<conn>& c);
    void send_post_result(const std::shared_ptr<conn>& c, const object_meta& m);
    void op_list_buckets(const std::shared_ptr<conn>& c);
    void op_create_bucket(const std::shared_ptr<conn>& c);
    void op_delete_bucket(const std::shared_ptr<conn>& c);
    void op_head_bucket(const std::shared_ptr<conn>& c);
    // False with `err` S3's refusal of a write's ACL headers, `bucket` for a bucket being made.
    bool acl_headers_ok(const std::shared_ptr<conn>& c, bool bucket, s3_error& err);
    // The bucket's ownership, its default when it was given none: ObjectWriter under --acls, else BucketOwnerEnforced.
    object_ownership bucket_ownership(std::string_view bucket) const;
    // Who an ACL's grant may name.
    acl_resolver acl_users() const;
    // Makes `m`, a new object's, hold the owner and grants its write asks for where the bucket takes ACLs.
    bool object_acl_stamp(const std::shared_ptr<conn>& c, object_meta& m, s3_error& err);
    // Whether the object's own grants give the requester what its request needs of them, when the bucket left that
    // to them.
    bool acl_admits(const std::shared_ptr<conn>& c, const object_meta& m);
    // Makes a new bucket's ownership and ACL what its CreateBucket asked for, then runs `then`.
    void create_bucket_docs(const std::shared_ptr<conn>& c, const std::string& name, std::function<void(st)> then);
    // ACLs are taken by every bucket that was given no ownership controls (--acls).
    void set_acls_default(bool on) { m_acls_default = on; }
    // False with `err` when a write asks for a storage class S3 does not have.
    static bool storage_class_ok(const s3_request& r, s3_error& err);
    void op_get_acl(const std::shared_ptr<conn>& c);
    void op_put_acl(const std::shared_ptr<conn>& c);
    void op_ownership_controls(const std::shared_ptr<conn>& c);
    void op_bucket_location(const std::shared_ptr<conn>& c);
    // PutBucketCors, GetBucketCors and DeleteBucketCors, and the OPTIONS preflight, in storage_cors.cpp.
    void op_put_cors(const std::shared_ptr<conn>& c);
    void op_get_cors(const std::shared_ptr<conn>& c);
    void op_delete_cors(const std::shared_ptr<conn>& c);
    void op_preflight(const std::shared_ptr<conn>& c);
    // Fills the connection's CORS lines for an actual request from an origin a rule of its bucket allows.
    void cors_actual(const std::shared_ptr<conn>& c);
    // PutBucketPolicy, GetBucketPolicy, DeleteBucketPolicy and GetBucketPolicyStatus, in storage_policy.cpp.
    void op_put_policy(const std::shared_ptr<conn>& c);
    void op_get_policy(const std::shared_ptr<conn>& c);
    void op_delete_policy(const std::shared_ptr<conn>& c);
    void op_get_policy_status(const std::shared_ptr<conn>& c);
    // Whether a request by `user` (null for none) is judged by more than its signature: a bucket has a policy, or
    // the user is not an admin free of an identity policy.
    bool needs_judging(const user_identity* user) const
    {
        if (user && user->cluster)
            return false;
        return m_store.any_policy() || m_store.any_acls() || m_acls_default || (user && !user->unrestricted());
    }
    // Judges an authenticated or anonymous request by ownership and the policies of the buckets it touches,
    // changing `v`.
    void apply_policy(const std::shared_ptr<conn>& c, const request_view& rv, auth_verdict& v);
    // What ownership and every policy say to `q` by `user` (null for no credentials) on `bucket`: deny when a Deny
    // matches, allow when the user owns the bucket, is an admin or is let by a policy, and none otherwise.
    policy_effect access_of(const std::shared_ptr<conn>& c, std::string_view bucket, const policy_request& q,
                            const user_identity* user);
    // What a user's own policies say to IAM action `action`, its place in iam_action_names, on `resource`.
    policy_effect iam_access(const std::shared_ptr<conn>& c, const user_identity& u, std::string_view principal,
                             int action, std::string_view resource);
    // The id of the user that owns `bucket`, the default owner for one that names none.
    std::string_view owner_of(std::string_view bucket) const
    {
        const std::string_view o = m_store.bucket_owner(bucket);
        return o.empty() ? default_owner : o;
    }
    // The display name an Owner element gives user `id`.
    std::string display_of(std::string_view id) const { return m_auth->display_name(id); }
    // Whether this request's policies let it remove version `version_id`'s key, which DeleteObjects names only in its body.
    bool policy_allows_version_delete(const std::shared_ptr<conn>& c, std::string_view key);
    // Whether the bucket's policy lets this request do `action` to `key` as well as what it was judged for.
    bool policy_allows(const std::shared_ptr<conn>& c, s3_action action, std::string_view key);

    // Event notifications, in storage_notify.cpp: the configuration's two operations, and the events of a change.
    void op_put_notification(const std::shared_ptr<conn>& c);
    void op_get_notification(const std::shared_ptr<conn>& c);
    // The events of a change, one `{target, json}` for every rule of its bucket that asks for it.
    std::vector<std::pair<std::string, std::string>> change_events(const change_note& n);
    // The store's sink for the events and copies of the changes the owner of their key makes.
    uint64_t stage(const change_note& n) override;
    void touched(const change_note& n) override
    {
        // A drive's own commit ends no client's lease: its writer's breaks went with each WRITE. Its folder's
        // directory leases see any change of a name in it, a drive's too.
        const fs::break_cause why = n.lock_change ? fs::break_cause::setinfo
                                    : n.has_object ? fs::break_cause::write : fs::break_cause::remove;
        const auto spoke = static_cast<fs::break_proto>(n.who.spoke < fs::break_protos ? n.who.spoke : 0);
        if (!n.who.drive && !n.who.drive_move)
            fs_touched(n.bucket, n.key, why, spoke);
        fs_folder_touched(n.bucket, n.key, n.who.parent_lease, n.who.drive_move ? fs::break_cause::rename : why, spoke);
        fs_changed(n);
    }
    void staged(uint64_t ticket, std::function<void()> then) override;
    void settle(uint64_t ticket, bool made, std::function<void()> then) override;
    void made(change_note n, std::function<void()> answer) override;
    // What a staged change's outbox record keeps of it, for the start that asks the files whether it was made.
    static std::string encode_change_check(const change_note& n);
    static bool decode_change_check(std::string_view b, change_note& n);

    // Replication, in storage_replication.cpp: the configuration's three operations, the status a new version is
    // written with, and the copies a change queues.
    void op_put_replication(const std::shared_ptr<conn>& c);
    // A bucket's website, in storage_website.cpp: the configuration's three operations, and a request to the website.
    void op_put_website(const std::shared_ptr<conn>& c);
    void op_get_website(const std::shared_ptr<conn>& c);
    void op_get_logging(const std::shared_ptr<conn>& c);
    void op_put_logging(const std::shared_ptr<conn>& c);
    // Notes the answer to `c`'s request, `status` with `bytes` of body, in its bucket's access log when it has one.
    // `op`, `key` and `error`, when given, stand for the request's own, as for each key of a DeleteObjects.
    void access_log(const std::shared_ptr<conn>& c, int status, uint64_t bytes, std::string_view op = {},
                    std::string_view key = {}, std::string_view error = {});
    // A network drive's action in its bucket's access log, when it has one.
    void drive_access_log(const fs::who& w, const fs::audit_record& ar);
    // `line` held for the access log of `bucket` that `cfg` configures, delivered once enough is held.
    void log_line_to(std::string_view bucket, const logging_config& cfg, std::string_view line);
    // Delivers the access logs held longer than the delivery interval, or every one when `all`.
    void flush_access_logs(bool all);
    void deliver_access_log(const std::string& target, std::string key, bool partitioned, const std::string& acl,
                            std::string data);
    void op_get_public_access(const std::shared_ptr<conn>& c);
    void op_put_public_access(const std::shared_ptr<conn>& c);
    void op_delete_public_access(const std::shared_ptr<conn>& c);
    // The runtime's own applications under the paths no bucket can have, in storage_dav.cpp and its neighbours:
    // true when the request was one, and is answered or under way.
    bool app_request(const std::shared_ptr<conn>& c);
    // A request whose body the application read whole, given on from route_small.
    void app_body(const std::shared_ptr<conn>& c);
    void op_dav(const std::shared_ptr<conn>& c);
    void dav_body(const std::shared_ptr<conn>& c);
    // Nextcloud's clients (storage_nextcloud.cpp): true when the path is one of theirs and the request is taken.
    bool nc_request(const std::shared_ptr<conn>& c);
    void nc_body(const std::shared_ptr<conn>& c);
    void nc_history(const std::shared_ptr<conn>& c, const nextcloud::target& t);
    // The bucket of the user's that holds the file of id `fid` and its key there, both empty when none does.
    void nc_find_id(const std::shared_ptr<conn>& c, uint64_t fid, std::function<void(std::string, std::string)> cb);
    // A file's earlier versions as the versions view lists them (`base` the user's root of it).
    void nc_versions(const std::shared_ptr<conn>& c, std::string base, uint64_t fid);
    // The user's deleted files in every bucket it lists that keeps versions, as the trash view lists them; with
    // `purge`, each of them removed with all its versions instead (an emptied trash).
    void nc_trash(const std::shared_ptr<conn>& c, std::string base, bool purge);
    // Every version of `key` removed, a file in the trash deleted for good.
    void nc_purge_key(const std::shared_ptr<conn>& c, std::string bucket, std::string key,
                      std::function<void(int)> done);
    void nc_upload(const std::shared_ptr<conn>& c, std::string user, std::string rest);
    // The chunks under `chunks` of `bucket`, in order, made the file `key` by the file layer, then removed.
    void nc_assemble(const std::shared_ptr<conn>& c, std::string bucket, std::string chunks, std::string key);
    // The chunks of `bucket`'s uploads under `prefix` (one user's, `.socketley-uploads/<user>-`) whose newest chunk is
    // older than SOCKETLEY_STORAGE_NC_UPLOAD_TTL (a day), but the upload `keep`: removed, as Nextcloud's cleanup does.
    void nc_expire_uploads(std::string bucket, std::string prefix, std::string keep);
    std::string nc_base(const std::shared_ptr<conn>& c) const;
    std::string nc_login_path(std::string_view token) const;
    // The app kinds of /~dav/ and of Nextcloud's paths, whose bodies app_body hands on.
    static constexpr uint8_t app_dav_kind = 1, app_nextcloud_kind = 5;
    // A macOS AppleDouble `._name` over WebDAV as the streams of `name` (AFP_AfpInfo, AFP_Resource), so S3 and
    // Windows see no `._` files.
    void dav_apple(const std::shared_ptr<conn>& c, std::string bucket, std::string key);
    void dav_propfind(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key);
    // PROPPATCH kept (share_P76 13, WebDAV): Windows' Win32 times and attributes into the header's fs part, every
    // other property as text in the file's stream dav:props, which PROPFIND of the file gives back.
    void dav_proppatch(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key);
    void dav_collection(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key);
    void dav_tree(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix, std::string dst_bucket,
                  std::string dst_prefix, bool keep_source);
    // Calls `then` once a COPY's or MOVE's Destination may be written: with Overwrite: F only when nothing is there,
    // answering 412 otherwise.
    // A file's COPY, or a MOVE as the copy and the removal, through S3's CopyObject.
    void dav_copy_file(const std::shared_ptr<conn>& c, std::string b, std::string k, std::string dst_b,
                       std::string dst_k, bool move);
    // A MOVE of a file within its bucket by renaming it in the store, a copy where the store cannot.
    void dav_rename(const std::shared_ptr<conn>& c, std::string b, std::string k, std::string dst_k);
    // What a COPY or MOVE with Overwrite: T finds at `name`, a file and a folder of it, taken away first; `then` with
    // false when a key of it may not be removed.
    void dav_clear(const std::shared_ptr<conn>& c, std::string bucket, std::string name, std::function<void(bool)> then);

    // A file's PUT through the drive, once its locks let it, and then down the S3 path as it arrives.
    void dav_put(const std::shared_ptr<conn>& c, std::string bucket, std::string key);
    void dav_put_now(const std::shared_ptr<conn>& c, std::string bucket, std::string key);
    // A WebDAV change of a file asked of the drives' open table first (fs_handles), as an open that writes (or
    // removes) and lets others do anything: refused (423) where an SMB client's share mode denies it, and every SMB
    // lease that caches the file broken before it lands. `then` goes on with the request.
    void dav_drive_gate(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key, bool remove,
                        std::function<void(const std::shared_ptr<conn>&)> then);
    // The drive's locks, in storage_dav_locks.cpp. Whether the request may change `path` (with `tree`, all under a
    // folder; with `binding`, its name in its folder) by its If header and the locks; false after answering it. The If
    // header is judged where `path` is the request's own (RFC 4918 10.4.1); a Destination only gives its tokens.
    bool dav_may_change(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& path, bool tree,
                        bool binding, bool request_uri = true);
    // Whether the request's If header holds, `path` being its own resource; false after answering 400 or 412.
    bool dav_if_holds(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& path);
    // True when the If header's ETags are all at hand; otherwise false, and `again` once they are.
    bool dav_if_fetch(const std::shared_ptr<conn>& c, std::function<void(const std::shared_ptr<conn>&)> again);
    void dav_lock(const std::shared_ptr<conn>& c, std::string bucket, std::string key);
    void dav_unlock(const std::shared_ptr<conn>& c, std::string bucket, std::string key);
    // The locks rooted at `path`, or under it with `tree`, go with what was removed or moved there; `then` once every
    // shard has let them go, so the answer after it finds none.
    void dav_locks_gone(const std::string& bucket, const std::string& path, bool tree, std::function<void()> then);
    // A PROPFIND's lockdiscovery and supportedlock of `path`.
    std::string dav_lockdiscovery(const std::string& bucket, const std::string& path, const dav_view* v = nullptr);
    std::string lock_principal(const conn& c) const;
    void fs_setup();
    void fs_tick();
    void fs_serve(std::string_view body, shard_node::fs_reply reply);
    // Shard 0 decides a lock request: a lock, a refresh, an unlock or a drop, told to every shard before `answer`.
    void lock_decide(std::string body, std::function<void(std::string)> answer);
    // A lock request run by shard 0, from wherever it is asked.
    void lock_op(std::string body, std::function<void(fs::fs_err, fs::lock_entry)> cb);
    // The same in this node's own table, whatever node keeps the bucket's locks.
    void lock_op_here(std::string body, std::function<void(fs::fs_err, fs::lock_entry)> cb);
    // 503 with Retry-After: a lock request the bucket's lock home did not answer.
    void dav_try_again(const std::shared_ptr<conn>& c, std::string why);
    // An open's share modes, byte-range locks and lease, decided in shard 0's table: H admits one, G gives one up, N
    // follows a rename, Z drops every open of a shard that started again, B locks or unlocks ranges, k takes a
    // break's acknowledgment, Y breaks the leases a write or a removal makes stale; I asks whether an address may try
    // a password and counts the try, J takes it back when it held.
    void handle_op(std::string body, std::function<void(fs::fs_err)> cb);
    // The same, for an answer that carries more than its status.
    void handle_call(std::string body, std::function<void(fs::fs_err, std::string_view)> cb);
    // The body of an open's handle_call ('H'), as its case in handle_op reads it: one writer for every caller.
    static std::string open_call(std::string_view bucket_key, uint64_t id, const fs::open_ask& ask);
    // Shard 0 enters an open of the table's `key` ('H' read, or an open of its own) and answers once it may go on.
    void open_decide(std::string key, uint64_t id, const fs::open_ask& ask,
                     std::function<void(fs::fs_err, const fs::open_got&)> answer);
    // What an open's answer carries past its status, written and read.
    static std::string open_answer(const fs::open_got& got);
    static bool open_answer_read(std::string_view more, fs::open_got& got);
    // Shard 0 tells every shard the locks and leases of `keys` as they now are, itself first, and then calls `then`.
    void state_told(std::span<const std::string> keys, std::function<void()> then);
    void state_told(const std::string& key, std::function<void()> then);
    // A key's locks and leases as this shard knows them, each waiting lock and open woken to try again.
    void state_apply(const std::string& key, std::vector<fs::range_lock> held, std::vector<fs::lease_entry> leases,
                     uint64_t epoch);
    bool ranges_blocked(const std::string& key, uint64_t id, uint64_t off, uint64_t len, bool write) const;
    // Whether a write to `key` through lease `mine` has another client's cache to break, as this shard knows them.
    bool leases_stale_on_write(const std::string& key, std::string_view mine) const;
    // Whether a drive's client caches `key` (bucket '\0' key) so that a write of another must wait for it to give
    // that up: a SMB lease with W, whose break is acknowledged, and any NFS delegation, which is recalled before a
    // conflicting write (RFC 8881 10.4.1). A SMB read lease is broken as the write goes on.
    bool writes_cached(const std::string& key) const;
    // `then` once no drive's client caches writes of `key` in `bucket` any more: an S3 or WebDAV write over it asks the
    // open table, which breaks those caches, and waits for their acknowledgement (RFC 8881 10.4.1, MS-SMB2 3.3.4.7)
    // -- at most recall_wait, as long as a SMB client is given to acknowledge a break. A key nobody caches writes of
    // costs nothing: the shard's own copy of the table says so.
    static constexpr std::chrono::seconds recall_wait{35};
    void recall_writes(const std::string& bucket, const std::string& key, fs::break_proto proto,
                       std::function<void()> then);
    // A starting shard asks shard 0 for every key's locks and leases; a starting shard 0 tells its siblings there
    // are none.
    void state_sync();
    // Each a page at a time, since an answer holds less than a table may: shard 0's range locks and leases after key
    // `after`, and sibling `peer`'s WebDAV locks after token `after`, counted off `left` at its last page.
    void state_page(std::string after);
    void locks_page(uint32_t peer, std::string after, std::shared_ptr<bool> all, std::shared_ptr<uint32_t> left);
    // Shard 0's breaks told each to the shard of the open that holds the lease, which tells its client.
    void breaks_sent(std::vector<fs::lease_break> breaks);
    void break_delivered(const fs::lease_break& b);
    // A change to an object of a bucket (an S3 or WebDAV write or removal, a drive's rename or removal) that ends the
    // caches of the drive's clients; a drive's own commit of a key is none.
    void fs_touched(const std::string& bucket, const std::string& key, fs::break_cause cause, fs::break_proto proto);
    // The breaks a table call made, marked with why and by which protocol before they are sent.
    static void caused(std::vector<fs::lease_break>& breaks, fs::break_cause cause, fs::break_proto proto)
    {
        for (fs::lease_break& b : breaks)
        {
            b.cause = cause;
            b.proto = proto;
        }
    }
    // A child of a folder changed: its directory leases broken, but for `spared`, the changer's own (ParentLeaseKey);
    // `spared` fs_folder_told (no lease key, which is 32 bytes) for a commit whose change they were broken for already.
    static constexpr std::string_view fs_folder_told = "told";
    void fs_folder_touched(const std::string& bucket, const std::string& key, const std::string& spared,
                           fs::break_cause cause, fs::break_proto proto);
    void dav_unless_taken(const std::shared_ptr<conn>& c, const std::string& bucket, const std::string& key, bool folder,
                          std::function<void()> then);
    // A versioned bucket's deleted files under a folder, and one of them brought back by removing its delete marker.
    void dav_trash(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix);
    // A library emptied of every version of every file and then removed, as its owner asks from the UI.
    void dav_purge(const std::shared_ptr<conn>& c, std::string bucket);
    void dav_restore(const std::shared_ptr<conn>& c, std::string bucket, std::string key);
    // A folder's listing as compact JSON for the web interface, with an ETag of its own (?list).
    void dav_list(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix);
    // Turns the request into the S3 operation `method` on `bucket`/`key` and sends it down the S3 path, after the
    // policy has had its say; `extra` is a header to add, name and value, and `query` the S3 query it carries.
    void app_forward(const std::shared_ptr<conn>& c, std::string_view method, std::string bucket, std::string key,
                     std::string_view extra_name = {}, std::string extra_value = {},
                     std::vector<std::pair<std::string, std::string>> query = {});
    // Whether the request's user may do `method` to `bucket`/`key` as S3 would judge it; an object's own grants
    // admit only with its `m`, and without it what they alone would let in is refused.
    bool app_allowed(const std::shared_ptr<conn>& c, std::string_view method, std::string_view bucket,
                     std::string_view key, std::string_view query = {}, const object_meta* m = nullptr);
    // Whether the user may list `bucket` under `prefix`, judged with the prefix and delimiter as S3 would see them.
    bool app_lists(const std::shared_ptr<conn>& c, std::string_view bucket, std::string_view prefix, bool delimited);
    bool app_judged(const std::shared_ptr<conn>& c, std::string_view method, std::string_view bucket, std::string_view key,
                    std::vector<std::pair<std::string, std::string>> query, const object_meta* m = nullptr);
    // Whether the user lists bucket `b` among its own: one it owns, one a policy lets it list, every one for an admin.
    bool lists_bucket(const std::shared_ptr<conn>& c, const bucket_info& b);
    // Every page of a listing as one, up to the bound an application lists to.
    void app_list(std::string bucket, list_query q, std::function<void(st, list_page)> done);
    // HTTP Basic credentials, the web interface's session cookie, or none on a runtime that takes none; false after
    // answering 401.
    bool app_login(const std::shared_ptr<conn>& c, std::string_view realm);
    // A Basic sign-in with a drive password of the --idp runtime, which only the idp can check: taken from an
    // answer of the last few minutes, or the request waits for one and is dispatched again (pending).
    enum class idp_basic_verdict : uint8_t { taken, refused, pending };
    idp_basic_verdict idp_basic(const std::shared_ptr<conn>& c, std::string_view user, std::string_view password,
                                auth_verdict& v);
    // A user's name and its login profile's password from a Basic header, the scrypt off the loop: pending while a
    // digest thread runs it, after which the request is dispatched again and finds it settled.
    idp_basic_verdict password_basic(const std::shared_ptr<conn>& c, std::string_view user, std::string_view password,
                                     auth_verdict& v);
    // A WebDAV path that begins with a share's name made the share's view (conn::dav_share), false when it was
    // answered: a share not offered to this request. A Destination's share is the request's own, or refused.
    bool dav_route(const std::shared_ptr<conn>& c);
    // Whether share `r` is offered over WebDAV to the request (its protocols, from, guest, rights or the bucket's
    // listing), with what it grants the request's user.
    bool dav_offers(const std::shared_ptr<conn>& c, const share_rule& r, uint8_t& grants);
    // The shares the root of /~dav/ lists to the request, and whether a name is a share's, which no bucket listing
    // under it repeats.
    std::vector<std::string> dav_listed_shares(const std::shared_ptr<conn>& c);
    bool names_a_share(std::string_view name);
    bool dav_destination(const std::shared_ptr<conn>& c, std::string_view rest);
    // Failed sign-ins counted by the client's address, an IPv6 one by its /64, in this shard's memory: past
    // ten within a quarter hour a sign-in from there is refused until the quarter hour ends. Shard 0's also counts
    // every shard's SMB sign-ins (I and J of lock_decide).
    socketley::failure_bar m_misses{10, std::chrono::minutes(15)};
    std::string miss_key(conn& c);
    static std::string miss_key_of(const client_ip& ip);
    // Answers 429 and is true while the client's address may not sign in.
    bool login_barred(const std::shared_ptr<conn>& c);
    void login_missed(conn& c);
    // The web interface's session cookie judged into `v`; false when the request carries none.
    bool ui_cookie(const std::shared_ptr<conn>& c, auth_verdict& v);
    // A sign-in of the --idp runtime, the user of the account's name here; false when the request carries none.
    bool idp_cookie(const std::shared_ptr<conn>& c, auth_verdict& v);
    static bool has_ui_cookie(const conn& c);
    // Whether the browser reached this runtime over HTTPS, for the interface cookie's name and Secure.
    bool ui_https(conn& c);
    // A Content-Disposition that saves `key` under its last name, as ?download asks.
    static std::string attachment_of(std::string_view key);
    // A ZIP of what is under `prefix` in `bucket` (only the names in `only` and what is under them, when it names
    // any), saved as `archive`.zip, with an exact Content-Length; storage_zip.cpp.
    // `maker` for a share link's folder, whose maker each file is judged for rather than the visitor.
    void zip_start(const std::shared_ptr<conn>& c, std::string bucket, std::string prefix, std::vector<std::string> only,
                   std::string archive, const link_maker* maker);
    void zip_pump(const std::shared_ptr<conn>& c);
    // Lets go of an archive's open object, at a close or the next request.
    void zip_end(conn& c);
    // A ZIP object opened into the folder `dst_prefix` of its bucket, one object per file in it, answered once all are
    // written with what was made and what was not; storage_unzip.cpp.
    struct unzip_job;
    // ZIPs being unpacked now, each holding up to its directory's 64 MiB, so only a few at once.
    size_t m_unzips{0};
    static constexpr size_t max_unzips = 4;
    // The bytes the jobs under way unpack to, which the next one's must fit the disk beside.
    uint64_t m_unzip_pledged{0};
    // The folders' renames written down before this start and not ended yet (storage_backing::resume_tree_moves).
    std::vector<std::string> m_tree_moves_pending;
    void unzip_start(const std::shared_ptr<conn>& c, std::string bucket, std::string key, std::string dst_prefix);
    // The interface's sign-in (/~ui/session) and the films a user has part watched (/~ui/progress).
    void ui_session(const std::shared_ptr<conn>& c);
    // The time before which a user's sessions are no longer let in, set by signing out everywhere into
    // <dir>/.ui/sessions/ and read from there again after a second, so the other shards follow.
    struct session_floor
    {
        int64_t ms{0};
        std::chrono::steady_clock::time_point at{};
    };
    std::unordered_map<std::string, session_floor, string_hash, string_equal> m_floors;
    int64_t sessions_since(const std::string& who);
    void ui_progress(const std::shared_ptr<conn>& c);
    void ui_progress_body(const std::shared_ptr<conn>& c);
    // What a user is told: GET and POST /~ui/notifications, and news added for one by the runtime itself.
    void ui_inbox(const std::shared_ptr<conn>& c);
    void ui_inbox_body(const std::shared_ptr<conn>& c);
    std::string inbox_path(std::string_view user) const;
    void inbox_add(const std::string& user, std::string_view kind, std::string title, std::string text = {},
                   std::string link = {});
    // Who else a library is shared with, /~ui/access, as statements of the bucket's policy.
    void ui_access(const std::shared_ptr<conn>& c);
    void ui_library(const std::shared_ptr<conn>& c);
    // Files and folders whose name holds a text, in every library the user lists, /~ui/search.
    void ui_search(const std::shared_ptr<conn>& c);
    // ?versions: every version whose name holds the text, the older ones and delete markers too, bucket by bucket.
    void ui_search_versions(const std::shared_ptr<conn>& c, std::string q, std::vector<std::string> buckets);
    // How full each library the user lists is, and an admin's quota on one, /~ui/usage.
    void ui_usage(const std::shared_ptr<conn>& c);
    // When and where the photos directly in a folder were taken, as their EXIF says, /~ui/taken; what was read is kept
    // by bucket, key and ETag, a shard's own.
    void ui_taken(const std::shared_ptr<conn>& c);
    std::unordered_map<std::string, photo_facts, string_hash, string_equal> m_taken;
    void ui_usage_body(const std::shared_ptr<conn>& c);
    // A library's size summed from its listing, kept a minute: the bytes, the objects, and whether it was too large
    // to list whole.
    struct usage_count
    {
        uint64_t bytes{0}, objects{0};
        bool     partial{false};
        std::chrono::steady_clock::time_point at{};
    };
    std::unordered_map<std::string, usage_count, string_hash, string_equal> m_usage;
    void ui_access_body(const std::shared_ptr<conn>& c);
    void ui_library_body(const std::shared_ptr<conn>& c);
    // GET lists the git repositories the user keeps here (an admin: all), each with how its last run ended, whether
    // the account has a GitHub token, and whether git is available; POST {action: add | remove | sync | token, ...}.
    void ui_git(const std::shared_ptr<conn>& c);
    void ui_git_body(const std::shared_ptr<conn>& c);
    void ui_body(const std::shared_ptr<conn>& c);
    // POST /~ui/iam: an IAM action as the signed-in user, {"Action": ..., its fields}, answered as IAM answers it.
    void ui_iam(const std::shared_ptr<conn>& c);
    void ui_iam_body(const std::shared_ptr<conn>& c);
    // GET /~ui/users: the users, each one's name to anyone signed in, and to an admin all of it with the invitations.
    void ui_users(const std::shared_ptr<conn>& c);
    // GET /~ui/invite?token=: whether an invitation holds; POST {token, user, password, name, email} takes it, and makes
    // the user it lets in, with no sign-in.
    void ui_invite(const std::shared_ptr<conn>& c);
    void ui_invite_body(const std::shared_ptr<conn>& c);
    void app_reply(const std::shared_ptr<conn>& c, int status, std::string body = {},
                   std::string_view type = "text/plain; charset=utf-8");
    void op_share(const std::shared_ptr<conn>& c);
    void share_body(const std::shared_ptr<conn>& c);
    // The link `id` names, once it is current and its password given; false after answering.
    bool share_open(const std::shared_ptr<conn>& c, std::string_view id, share_link& s);
    // Whether `maker` may do `method` to `key` in `bucket`, as app_allowed judges the request standing in its place.
    bool link_allows(const std::shared_ptr<conn>& c, const link_maker& maker, std::string_view method,
                     std::string_view bucket, std::string_view key);
    // The bucket and key a link and the path under it name, as share_open admits them; false after answering.
    bool share_target(const std::shared_ptr<conn>& c, std::string_view id, std::string_view rel, std::string& bucket,
                      std::string& key);
    void op_ui(const std::shared_ptr<conn>& c);
    // Thumbnails and HLS made by ffmpeg and kept under <dir>/.media/, in storage_media.cpp.
    struct media_want
    {
        std::string bucket, key, variant, dir, file;
        // The path after the variant as asked for, which a master playlist names its streams by.
        std::string source;
        // Where the object's ffprobe is kept, which a stream's playlists and filters are made from.
        std::string probe_dir;
        uint8_t     kind{0};
        bool        image{false};
        bool        head{false};
        // The segment asked for, -1 for a stream's init segment.
        int64_t     seg{-1};
        // The sound track a stream carries, 0:a:<audio>, named by a variant's -a<n>.
        int64_t     audio{0};
        int64_t     deadline_ms{0};
        int64_t     asked_ms{0};
        // Asked to have it made and not to wait for it, as a share link of a film asks for its web copy.
        bool        prepare{false};
        // The object as one string, bucket, key and ETag, which its open file is kept under; and the version the
        // URLs of its playlists carry.
        std::string object, version;
    };
    void op_media(const std::shared_ptr<conn>& c);
    // A media request once its object is known, and its file open where ffmpeg may read it directly.
    void media_continue(const std::shared_ptr<conn>& c, media_want w);
    std::shared_ptr<const media_probe> media_probe_of(const std::string& probe_dir);
    // What is known of an object's film without making anything: its probe if one was made, and whether its web copy
    // is whole.
    void media_known(const std::string& bucket, const std::string& key, const std::string& etag,
                     std::shared_ptr<const media_probe>& probe, bool& web_made);
    // Whether the media cache's folder is there, made at the first medium.
    bool media_dir_made();
    // Names the medium `w` asks of the object as it is now: its folder, its probe's, and the versions URLs carry.
    void media_name(media_want& w, const object_meta& m);
    // Starts the object's probe unless it is made or being made, here or on another shard; false when its folder
    // cannot be made.
    bool media_probe_begin(const media_want& w);
    // A film put into a library that makes web copies of its films has its copy made, in its turn, for no request.
    void media_put(std::string_view bucket, std::string_view key, const object_meta& m);
    // One film's copy made for no request a step further; true once nothing more is left to do for it.
    bool media_unasked(const media_want& w);
    // Whether a library makes a web copy of every film put into it, which its tag socketley:web-copies says.
    bool makes_web_copies(std::string_view bucket) const;
    // A medium's use, written to its lock's time at most once a minute, which eviction orders by.
    void media_touch(const std::string& dir);
    // Ends the rendition job at `i`: killed when running, its files cleared, the rendition marked done when whole.
    void media_end_rendition(size_t i, bool kill);
    void media_source(const std::shared_ptr<conn>& c, std::string_view rest);
    // Answers from the cache, or starts the making when no shard is at it; false while the request must wait.
    bool media_try(const std::shared_ptr<conn>& c, const media_want& w);
    // A stream's segment: served, or waited for while a job nears it, or a job (re)started at it.
    bool media_segment(const std::shared_ptr<conn>& c, const media_want& w);
    // The job that makes `w`, from segment `from` for a stream; false when ffmpeg could not be started.
    bool media_start(const media_want& w, int lock_fd, int64_t from);
    bool media_serve(const std::shared_ptr<conn>& c, const media_want& w, bool growing);
    void media_tick();
    void media_arm();
    // Evicts the least recently used media past the cache's size, never `keep`, the medium just made.
    void media_evict(const std::string& keep);
    void media_stop();
    // STS's GetSessionToken and AssumeRole, POST / with a form, answered with temporary credentials.
    void op_sts(const std::shared_ptr<conn>& c);
    // AssumeRoleWithWebIdentity and AssumeRoleWithLDAPIdentity, which carry no signature: an outside provider vouches
    // for the caller, and the session signs as the user the provider file maps it to.
    void op_sts_federated(const std::shared_ptr<conn>& c, const std::vector<std::pair<std::string, std::string>>& fields,
                          std::string_view action);
    void sts_fail(const std::shared_ptr<conn>& c, int status, std::string_view code, std::string_view message);
    // Mints the session of a federated caller mapped to `user`, as `action` answers it.
    void sts_federated_session(const std::shared_ptr<conn>& c, std::string_view action, const std::string& user,
                               const std::string& role_arn, const std::string& session_name, int64_t duration,
                               const std::string& policy);
    // IAM's users, keys, groups, roles and their policies, in storage_iam.cpp, for an admin, or a user its policies
    // allow.
    void op_iam(const std::shared_ptr<conn>& c, const std::vector<std::pair<std::string, std::string>>& fields,
                std::string_view action, const auth_verdict& v, bool system = false);
    // A request to a bucket's website: an object, its index document, a redirect, or an error page.
    void op_website(const std::shared_ptr<conn>& c);
    // A website request that failed with `e`: a redirect, the error document, or an HTML page.
    void website_failure(const std::shared_ptr<conn>& c, const s3_error& e);
    void website_error_page(const std::shared_ptr<conn>& c, const s3_error& e);
    void website_redirect_to(const std::shared_ptr<conn>& c, int status, std::string location);
    // Whether a website request with no credentials may read `c->req.key`, as GetObject.
    bool website_readable(const std::shared_ptr<conn>& c);
    void op_delete_website(const std::shared_ptr<conn>& c);
    // A bucket's quota, in storage_quota.cpp: its three operations, which only an admin may ask.
    void op_put_quota(const std::shared_ptr<conn>& c);
    void op_get_quota(const std::shared_ptr<conn>& c);
    void op_delete_quota(const std::shared_ptr<conn>& c);
    bool quota_admin(const std::shared_ptr<conn>& c);
    void op_get_replication(const std::shared_ptr<conn>& c);
    void op_delete_replication(const std::shared_ptr<conn>& c);
    // Puts into `m` the status a new version of `key` is written with: REPLICA for a replica a replication wrote,
    // PENDING when a rule of `bucket` copies it, and none for an SSE-C version, which is never copied.
    void replication_mark(std::string_view bucket, std::string_view key, object_meta& m, bool sse_c, bool replica);
    // Puts into `m` the version id a replica's source gave it, which the store gives the replica when it can.
    void replica_source(const conn& c, object_meta& m);
    // Queues the copies a change already made makes, true when any was.
    bool replicate_change(const change_note& n);
    // Stages the copies of a change about to be made, its ticket in the replication outbox or 0, and says in
    // `copied` whether the bucket's replication copies it.
    uint64_t stage_copies(const change_note& n, std::string_view check, bool& copied);
    // What the other nodes of the cluster are sent of a change this node made, false for nothing.
    bool node_change(const change_note& n, cluster_change& out) const;
    // Puts into `m` the stamp and the lock another node's write was made with, in storage_cluster.cpp; false with
    // `err` for a write that names none, or a version this node cannot keep until it hears of the bucket's versioning.
    bool cluster_mark(const std::shared_ptr<conn>& c, object_meta& m, s3_error& err);
    // Applies a record of a bucket's or a version's change another node sent.
    void op_cluster(const std::shared_ptr<conn>& c);

    // ---- lock homes (storage_lock_home.cpp): a bucket whose opens for writing another node's table decides ----
    struct lock_link;
    // The node that keeps `bucket`'s locks where that is another node the cluster file names; null otherwise.
    const replication_target* lock_home_elsewhere(const std::string& bucket);
    // An open for writing asked of `home`: `cb` with ok and its token there, its refusal, or ok and no token where the
    // home did not answer (decided here, counted and logged).
    void lock_home_open(const replication_target& home, const std::string& bucket, const std::string& key,
                        const fs::open_ask& ask, const std::string& principal, bool dav_locks,
                        std::function<void(fs::fs_err, uint64_t)> cb);
    // A WebDAV LOCK, refresh, UNLOCK or drop of a removed path (lock_op's `body`) of a bucket another node keeps the
    // locks of, decided there and put in this node's table before `cb`; false where the bucket's locks are kept here.
    bool lock_home_dav(const std::string& body, const std::function<void(fs::fs_err, fs::lock_entry)>& cb);
    // On the home: a change of a bucket's WebDAV locks ("a" and an entry, "f" and a token) sent every other node, so
    // its table, which its WebDAV writes and drive opens check at once, holds the home's locks.
    void lock_home_push(const std::string& bucket, std::vector<std::string> msgs);
    // `msgs` put in this node's table on every shard, then `then`.
    void lock_mirror(std::vector<std::string> msgs, std::function<void()> then);
    // One on this shard: "a" an entry (unless its token was given up), "f" a token given up, "r" a token the home no
    // longer has as a resync finds.
    void lock_mirror_here(std::string_view msg);
    // Shard 0 asks each home for its buckets' locks, so a node that missed a change or started late has them.
    void lock_home_resync();
    std::unordered_set<std::string> m_lock_forgotten;
    std::deque<std::string> m_lock_forgotten_order;
    // An open's byte-range locks taken or given up at its home too.
    void lock_home_ranges(const std::string& home, uint64_t token, const std::vector<fs::range_req>& ranges,
                          bool unlock, std::function<void(fs::fs_err)> cb);
    void lock_home_release(const std::string& home, uint64_t token);
    // Renews this shard's tokens at their homes, and on a home's shard 0 drops other nodes' opens not renewed.
    void lock_home_tick();
    // A request of another node's lock link: an open, its close, its byte-range locks, its renewal, a WebDAV lock
    // request, a home's change of its WebDAV locks, or the locks of buckets a resync asks for.
    void op_cluster_lock(const std::shared_ptr<conn>& c);
    void lock_home_send(const replication_target& home, std::string body, std::function<void(bool, std::string)> done);
    void lock_home_pump(lock_link& l);
    void lock_home_unreached(const std::string& home, const std::string& why);
    std::map<std::string, std::shared_ptr<lock_link>> m_lock_links;
    hash_pool m_lock_resolver{1};
    bool m_lock_resolver_attached{false};
    std::vector<replication_target> m_cluster_nodes;
    // The tokens this shard's opens hold at each home.
    std::map<std::string, std::set<uint64_t>> m_lock_tokens;
    int64_t m_lock_renewed_ms{0};
    int64_t m_lock_home_warned_ms{0};
    // A home's shard 0: the opens other nodes hold in its table, by when each was last renewed.
    std::unordered_map<uint64_t, int64_t> m_remote_opens;
    uint64_t m_next_remote_open{1};
    // The IAM document as a record for another node, empty for none, and one another node sent taken when it is the
    // newer, in storage_iam.cpp; blocking, as an IAM change is.
    std::string iam_record();
    // The IAM file as it is now; false when it is there and cannot be read.
    bool iam_read(iam_state& out);
    st iam_take(int64_t rev, const std::string& json);
    // A share link made, counted or revoked (`json` empty) told to the other nodes, `then` once that is durable when
    // given; one another node told taken, its downloads the larger count; and every link as records, in
    // storage_share.cpp.
    void share_sent(const std::string& id, std::string json, std::function<void()> then);
    void share_take(const std::string& id, std::string json, std::function<void(st)> then);
    // Links that burn what they name, ended at their expiry or after their last download: looked over by the sweep.
    void share_burn_tick();
    bool mark_link(const share_link& s);
    std::string owner_marks(std::string_view owner) const;
    void share_burn(std::string id, std::string bucket, std::string key, bool folder);
    // A link's webhook told of a download or of its files' removal, in order, one exchange at a time per URL, and
    // again until it takes it, across a restart.
    static bool notify_allowed(std::string_view url);
    void share_tell(const std::string& url, std::string_view what, const std::string& bucket, const std::string& key,
                    uint64_t downloads, uint64_t max_downloads, int64_t expires_ms, bool burn);
    // The links' webhooks' outbox opened, at start when it has anything and else at the first message; false when it
    // cannot be.
    bool share_hooks_open();
    bool m_share_hooks_open{false};
    std::vector<std::string> share_records();
    // Who a request's change is told as: its user or "anonymous", and the client's address, left empty for a
    // bucket that sends no events.
    change_origin origin_of(const conn& c) const;
    // A lifecycle rule's expiry, which S3's records name as S3 itself.
    static change_origin lifecycle_origin() { return {"s3.amazonaws.com", {}}; }

    // Object lock, in storage_object_lock.cpp.
    void op_put_object_lock_config(const std::shared_ptr<conn>& c);
    void op_get_object_lock_config(const std::shared_ptr<conn>& c);
    // PutObjectRetention and PutObjectLegalHold, and the two Gets.
    void op_put_lock_attr(const std::shared_ptr<conn>& c, bool legal_hold);
    void op_get_lock_attr(const std::shared_ptr<conn>& c, bool legal_hold);
    // Whether the request asks to go past a GOVERNANCE retention of `key` and may.
    bool bypass_allowed(const std::shared_ptr<conn>& c, std::string_view key);
    // The retention and legal hold a write's headers ask for, or its bucket's default, put into `m`; false with
    // `err` when S3 would refuse them.
    bool lock_from_headers(const std::shared_ptr<conn>& c, object_meta& m, s3_error& err);
    // False, with the request refused, while a bucket it touches is waiting to learn of a change to its documents.
    bool docs_settled(const std::shared_ptr<conn>& c);
    void op_list_objects(const std::shared_ptr<conn>& c, bool v2);
    void op_copy_from(const std::shared_ptr<conn>& c, std::string src_bucket, std::string src_key,
                      std::string src_version, bool replace, const object_meta& src_meta);
    void op_delete_objects(const std::shared_ptr<conn>& c);
    void op_put_object(const std::shared_ptr<conn>& c);
    // ?x-socketley-delta (storage_delta.cpp, shared/storage/s3_delta.h): whether an object's blocks can be had, its
    // signature, and an object rebuilt from literals and the blocks of the one it replaces.
    void op_delta(const std::shared_ptr<conn>& c);
    void op_delta_head(const std::shared_ptr<conn>& c);
    void op_delta_signature(const std::shared_ptr<conn>& c);
    void op_delta_put(const std::shared_ptr<conn>& c);
    void start_put(const std::shared_ptr<conn>& c, std::string key, object_meta meta,
                   put_op::committer committer, checksum_algo forced_algo = checksum_algo::none,
                   const put_condition& cond = {}, const part_place& place = {}, const sse_seal_spec* seal = nullptr);
    // The size the body will have, and whether the request says it.
    static bool body_length(const conn& c, uint64_t& expected);
    void op_copy_object(const std::shared_ptr<conn>& c);

    // Server-side encryption, in storage_sse.cpp.
    void set_sse_master(const sse_key& k);
    bool has_sse_master() const { return m_has_master; }
    // PutBucketEncryption, GetBucketEncryption and DeleteBucketEncryption.
    void op_put_encryption(const std::shared_ptr<conn>& c);
    void op_get_encryption(const std::shared_ptr<conn>& c);
    void op_delete_encryption(const std::shared_ptr<conn>& c);
    // What a new object of `bucket` is encrypted with; false with `err` once the request is refused.
    bool sse_for_write(const std::shared_ptr<conn>& c, std::string_view bucket, sse_ask& out, s3_error& err);
    // A fresh data key for a new object or upload, wrapped into the record `meta` is given.
    bool sse_new_key(const sse_ask& ask, bool per_part, object_meta& meta, sse_seal_spec& seal, s3_error& err);
    // The key a part of an upload is sealed with, from the upload's `record`, which the part's `meta` is given too;
    // an empty record seals nothing.
    bool sse_part_key(const std::shared_ptr<conn>& c, const std::string& record, uint32_t number, object_meta& meta,
                      sse_seal_spec& seal, s3_error& err);
    // Binds a completed upload's part list to its data key: wrapped again with it under the key at hand, or for an
    // SSE-C upload begun with an upload's wrap and completed without its client's key, MACed under the master key;
    // refused when neither can be.
    s3_error sse_bind_parts(object_meta& m, const std::optional<sse_key>& customer) const;
    // Whether an SSE-C object's part list MAC is there and holds, false with `err` when it does not.
    bool sse_parts_mac_ok(const object_meta& m, const std::string& record, const sse_digest& parts,
                          s3_error& err) const;
    // The key the SSE-C headers under `prefix` give, none when they are absent; false with `err` when they are refused.
    bool sse_customer(const std::shared_ptr<conn>& c, std::string_view prefix, std::optional<sse_key>& out,
                      s3_error& err);
    // The data key of `m`, opened with the master key or with `customer`, whichever its record names.
    bool sse_data_key(const object_meta& m, const std::optional<sse_key>& customer, sse_key& out, s3_error& err) const;
    // Both, for a read of `m` whose key headers are under `prefix`; an object stored in the clear takes none, and
    // one under the master key is not opened unless `need_key`, since only its bytes need it.
    bool sse_read_key(const std::shared_ptr<conn>& c, const object_meta& m, std::string_view prefix, sse_key& out,
                      s3_error& err, bool need_key = true);
    // Sends [first, first + len) of an encrypted object through its chunks, as send_file sends a clear one.
    // Reads the part list `m` keeps after its body, from `fd` or from the file opened again when it is -1, and
    // hands `then` the header of the file it came from, the file still open for a GET, and the list.
    void read_part_list(const std::shared_ptr<conn>& c, const object_meta& m, int fd, uint64_t data_off, bool head,
                        std::function<void(const object_meta&, int, uint64_t, bool, const part_list&)> then);
    // A body that is sealed, opened with `key`, or compressed, opened with none.
    void send_sealed(const std::shared_ptr<conn>& c, response head, int fd, uint64_t data_off, const object_meta& m,
                     const sse_key* key, uint64_t first, uint64_t len);
    // A body `reader` brings from elsewhere, a version moved to a tier.
    void send_reader(const std::shared_ptr<conn>& c, response head, std::shared_ptr<body_reader> reader, uint64_t len);
    void sealed_pump(const std::shared_ptr<conn>& c);
    // SelectObjectContent: a SQL expression run over a CSV or JSON object, answered as an event stream.
    void op_select(const std::shared_ptr<conn>& c);
    void select_pump(const std::shared_ptr<conn>& c);
    void select_feed(const std::shared_ptr<conn>& c);
    void select_resume();
    // Feeds [first, first + len) of a source object's plaintext into `op`, opening it with the key `customer`
    // or the master gives, and runs `done` with the put's result; a failure on the way is answered here.
    struct copy_feed;
    void feed_copy(const std::shared_ptr<conn>& c, std::shared_ptr<put_op> op, const std::string& src_bucket,
                   const std::string& src_key, const std::string& src_version, std::optional<sse_key> customer,
                   uint64_t first, uint64_t len, std::function<void(const std::shared_ptr<conn>&, put_result)> done);
    // CopyObject when the source or the copy is encrypted, which a copy of the bytes cannot be.
    void copy_sealed(const std::shared_ptr<conn>& c, std::string src_bucket, std::string src_key,
                     std::string src_version, object_meta meta, const object_meta& src, const sse_ask& dst,
                     std::optional<sse_key> src_customer, std::string source_id, checksum_algo algo);

    // Multipart, in storage_multipart.cpp.
    void op_create_multipart(const std::shared_ptr<conn>& c);
    void op_upload_part(const std::shared_ptr<conn>& c);
    void op_upload_part_copy(const std::shared_ptr<conn>& c);
    void op_complete_multipart(const std::shared_ptr<conn>& c);
    // The answer to a completion, for the object it made.
    void send_completed(const std::shared_ptr<conn>& c, const object_meta& m, const std::string& checksum_b64);
    // A completion of an upload that is gone, answered as before when the key still holds what it made.
    void completed_before(const std::shared_ptr<conn>& c, const std::string& id, s3_error missing);
    void op_abort_multipart(const std::shared_ptr<conn>& c);
    void op_list_parts(const std::shared_ptr<conn>& c);
    void op_list_uploads(const std::shared_ptr<conn>& c);
    // `number` and its body's size ask for a place in the upload's data file, which `go` is given.
    void with_open_upload(const std::shared_ptr<conn>& c, uint32_t number,
                          std::function<void(checksum_algo, part_place)> go);
    void op_upload_part_copy_from(const std::shared_ptr<conn>& c, uint32_t number, checksum_algo algo,
                                  const std::string& src_bucket, const std::string& src_key,
                                  const std::string& src_version, const object_meta& src_meta,
                                  const std::string& record);
    bool part_number_of(const std::shared_ptr<conn>& c, uint32_t& number);
    void reap_uploads();

    // Lifecycle: the configuration's three operations, and the sweep that carries it out, in storage_lifecycle.cpp.
    void op_put_lifecycle(const std::shared_ptr<conn>& c);
    void op_get_lifecycle(const std::shared_ptr<conn>& c);
    void op_delete_lifecycle(const std::shared_ptr<conn>& c);
    // Starts a pass when one is due, from the sweep's tick.
    void lifecycle_tick();
    // --sync: which runtimes pull the users' git repositories.  Not changed under a running storage: `edit` refuses
    // it, as it refuses the storage's other settings, so a new value arrives with a restart.
    void set_sync_runners(sync_runners r) { m_sync_runners = r; }
    // The sync runtimes --sync asks for: none, one for the whole storage that pulls every user's repositories, or
    // one per user that pulls theirs.  Made by the first shard, owned by this runtime, handed fresh temporary
    // credentials before the last run out, and taken away again when the setting no longer wants them.
    void tend_sync_runners();
    std::string sync_runner_name(std::string_view user) const;
    std::string sync_runner_file(std::string_view user) const;
    // The one file --sync active hands its runtime, with every user's credentials in it.
    std::string sync_runner_file_all() const;
    // The runtime that pulls `user`'s repositories under the current --sync, empty under never.
    std::string sync_runtime_for(std::string_view user) const;
    sync_runners m_sync_runners{sync_runners::never};
    int64_t m_runners_at{0};
    std::string m_git_endpoint;
    std::unordered_map<std::string, std::string, string_hash, string_equal> m_runners;
    // Moves the pass on by a bounded step: deletes up to the in-flight cap, and a bounded walk to find more.
    void lifecycle_pump();
    // A bucket's rules changed, so a pass runs soon.
    void lifecycle_changed();
    void lifecycle_issue(lifecycle_pass& p);
    // False when the pass has nothing left to walk.
    bool lifecycle_walk(lifecycle_pass& p);
    void lifecycle_done(uint64_t pass_id);
    // A HEAD finds the object as GetObjectAttributes does, which `attributes` answers instead.
    void op_get_object(const std::shared_ptr<conn>& c, bool head, bool attributes = false);
    void op_get_object_now(const std::shared_ptr<conn>& c, bool head, bool attributes);
    // x-amz-expiration for the latest object `key`, when a lifecycle rule of its bucket will expire it.
    void expiration_header(std::string_view bucket, std::string_view key, const object_meta& m,
                           std::vector<std::pair<std::string, std::string>>& headers) const;
    void op_delete_object(const std::shared_ptr<conn>& c);
    // Versioning, in storage_versioning.cpp: the bucket's configuration, ListObjectVersions, and the
    // answers a request naming a version or meeting a delete marker is given.
    void op_get_versioning(const std::shared_ptr<conn>& c);
    void op_put_versioning(const std::shared_ptr<conn>& c);
    void op_list_versions(const std::shared_ptr<conn>& c);
    // The request's versionId, empty when it names none; false once it has been refused as malformed.
    bool version_param(const std::shared_ptr<conn>& c, std::string& out);
    // A 404 for a key whose latest is the delete marker `m`, or a 405 for the marker asked for by its id.
    void send_delete_marker(const std::shared_ptr<conn>& c, const object_meta& m, bool by_version);
    // PutObjectTagging, GetObjectTagging and DeleteObjectTagging, in storage_tagging.cpp.
    void op_put_object_tagging(const std::shared_ptr<conn>& c);
    void op_get_object_tagging(const std::shared_ptr<conn>& c);
    // A bucket's own tags, in storage_tagging.cpp, kept as a bucket document like its CORS rules.
    void op_put_bucket_tagging(const std::shared_ptr<conn>& c);
    void op_get_bucket_tagging(const std::shared_ptr<conn>& c);
    void op_delete_bucket_tagging(const std::shared_ptr<conn>& c);
    void op_delete_object_tagging(const std::shared_ptr<conn>& c);
    bool object_meta_from_headers(const std::shared_ptr<conn>& c, object_meta& m, s3_error& err);
    void new_request_id(std::string& id);

    storage_instance& owner() { return m_owner; }

private:
    storage_instance& m_owner;
    // What a stranger must name to be answered: over cleartext, a request's Host (TLS asks its server name).
    std::shared_ptr<socketley::net::name_gate> m_gate;
    // Questions to other runtimes by name (the idp's people search for the share dialog), made on first use.
    std::unique_ptr<socketley::runtime_asker> m_asker;
    event_loop&       m_loop;
    file_io           m_io;
    // Helper threads that take the digests of large bodies; declared before
    // the store, which holds a pointer to it.
    hash_pool         m_hash;
    object_store      m_store;
    multipart_store   m_mpu;
    // The staging the opens of each key on this shard write, while any open has it; before the drive servers, whose
    // opens' stagings erase themselves from it as the servers go.
    std::unordered_map<std::string, std::weak_ptr<fs::staging>> m_live_stagings;
    // The key live_staging looks up, kept for its room.
    mutable std::string m_live_probe;
    notifier          m_notify;
    // The links' webhooks, each made by the first message for its URL.
    notifier          m_share_hooks;
    replicator        m_repl;
    scrubber          m_scrub;
    git_mirrors       m_git;
    compactor         m_compact;
    tierer            m_tier;
    // The names of this shard's keys, for the web interface's search.
    name_index        m_names;
    // The names' change stream where --search names a search runtime (and --search-builtin is not given).
    std::unique_ptr<search_feed> m_feed;
    std::vector<bucket_policy::cidr> m_tls_offloaded;
    bool              m_acls_default{false};
    std::unique_ptr<federation_config> m_fed;
    std::unique_ptr<oidc_verifier> m_oidc;
    // The thread an LDAP bind waits on, apart from the digests', since a bind may take seconds.
    hash_pool         m_ldap_pool{1};
    // The thread for file calls that block and have no io_uring op: a clone (FICLONE, FICLONERANGE), a copy in the
    // kernel by ranges (copy_file_range), SEEK_DATA/SEEK_HOLE. Never a lane of m_hash, whose threads compute: a clone of
    // a large file on a slow disk holds its thread for seconds, and a digest behind it would wait as long.
    hash_pool         m_blocking{1};
    // --clamav: where clamd is, the files waiting to be streamed to it and the scans under way.
    struct av_job
    {
        std::string bucket, key, version_id, etag;
    };
    std::string       m_clamav;
    std::deque<av_job> m_av_queue;
    uint32_t          m_av_running{0};
    bool              m_av_full_said{false};
    std::unique_ptr<socketley::async_resolver> m_av_resolver;
    // ETags of bytes clamd found clean lately, which a rename or a copy of them does not stream again.
    std::unordered_set<std::string> m_av_clean;
    struct share_used
    {
        uint64_t bytes{0};
        int64_t  at_ms{0};
        bool     counting{false};
        std::vector<std::function<void(uint64_t)>> waiting;
    };
    std::unordered_map<std::string, share_used> m_share_used;
    std::deque<std::string> m_av_clean_order;
    void av_next();
    void av_scan(av_job j);
    void av_verdict(const av_job& j, const socketley::virus_verdict& v);
    bool              m_blocking_attached{false};
    bool              m_ldap_attached{false};
    // Passwords the directory refused, by client address, on the bar every other sign-in keeps.
    socketley::failure_bar m_ldap_misses{10, std::chrono::minutes(15)};
    // The name the cluster file gives this node, empty for a runtime that is no node of one, and the id of its data.
    std::string       m_cluster_self;
    std::string       m_cluster_id;
    // Each change staged and not yet settled, by the ticket the store holds: its tickets in the two outboxes, and the
    // change itself when it was written PENDING and nothing was staged to copy it, which settle() then marks FAILED.
    struct staged_change
    {
        uint64_t notify{0};
        uint64_t copies{0};
        std::optional<change_note> uncopied;
        // Its answer began to wait, which a commit begins after it settled.
        bool     answered{false};
    };
    // The copies of changes settled before their answer, by ticket, which that answer waits for when sync asks it to.
    std::unordered_map<uint64_t, uint64_t> m_settled_copies;
    std::unordered_map<uint64_t, staged_change> m_staged;
    uint64_t          m_next_ticket{1};
    // The last sequencer an event was given, which only grows.
    uint64_t          m_notify_seq{0};
    // What carries a request to a sibling shard, and the logic that makes one
    // and answers one; a runtime of one shard never calls the transport.
    channel_transport m_transport;
    // What waits for the transport to have room for a protocol's new requests (storage_backing::congested).
    std::vector<std::function<void()>> m_uncongested;
    shard_node        m_node;
    // The network drives: the store as the file layer sees it, and SMB's port.
    std::shared_ptr<storage_backing> m_fs_backing;
    // Drive passwords the --idp runtime took over Basic, by the hash of user and password: the account's username and
    // until when the answer stands (five minutes, so a revoked device is out within them).
    std::unordered_map<std::string, std::pair<std::string, int64_t>> m_idp_basic;
    std::shared_ptr<smb::listener>   m_smb;
    std::shared_ptr<smb::smb_counters> m_smb_counters;
    // NFS's port, on shard 0 (nfs/nfs_listener.h).
    std::shared_ptr<nfs::listener>   m_nfs;
    // SFTP's port with its host keys and SSH users (storage_sftp.cpp).
    std::shared_ptr<sftp_side>       m_sftp;
    std::shared_ptr<ftp::listener>   m_ftp;
    // The drive told on the local link (mDNS/DNS-SD), on shard 0.
    std::unique_ptr<socketley::mdns::responder> m_mdns;
    // The drive shown in Windows' "Network" (WS-Discovery), on shard 0.
    std::unique_ptr<socketley::wsd::responder> m_wsd;
    std::string cfg_name_for_mdns() const;
    // The drives' services as unicast DNS-SD records in the zone of the first --domain, for a dns runtime (dns_feed);
    // whether they were written, so a stop takes them back.
    void publish_dns_sd();
    bool m_dns_sd{false};
    // The hosts of the cluster's other nodes (set_cluster), each share's DFS targets beside this node.
    std::vector<std::string> m_cluster_hosts;
public:
    // --shares: the share file, looked at again at most once a second and read when it changed; a version refused
    // keeps the shares before it, and the log says why once.
    void set_shares_file(std::string path) { m_shares.set_path(std::move(path)); }
    const socketley::watched<share_set>& shares_file() const { return m_shares; }
    // The shares as the file says now, true when there is a file.
    const share_set* current_shares();
    // The drives' series for stats (8.7): `key:value` lines.
    std::string drive_stats();
    // The script's on_session(s) and on_file(f) for the network drives: whether it has the hook, and its verdict
    // (nil or true allows; false, a raise or any other value refuses), on a coroutine like on_request.
    bool drive_hooked(const char* hook) const;
    void drive_hook_session(const fs::who& w, std::function<void(bool)> cb);
    void drive_hook_file(const fs::who& w, const fs::share& s, const fs::backing::file_ask& a, std::function<void(bool)> cb);
    // `socketley <storage> shares|sessions|opens|disconnect <who>`: this shard's rows (fields split by 0x1f, one a
    // line; disconnect's a count), and the CLI's answer made of every shard's.
    std::string drive_verb_part(const std::vector<std::string>& words);
    static std::string drive_verb_join(const std::vector<std::string>& words, const std::vector<std::string>& parts);
    // `socketley <storage> audit [count] [--user u] [--action a] [--json]`: every shard's latest audit lines, newest
    // last, as a table or as the JSON lines themselves; in storage_protect.cpp.
    static std::string audit_join(const std::vector<std::string>& words, const std::vector<std::string>& parts);
    const std::vector<share_snapshot>& current_snapshots();
    // `snapshot <share> <name> [remove]`, on shard 0: an error's text, empty when it was made (or removed).
    std::string snapshot_verb(const std::vector<std::string>& words);
    // The whois file of the mesh runtime `node` (`from = mesh:<node>`, share_P76 5.4), looked at again at most once a
    // second; null while no good one was read.
    const socketley::net::mesh_whois* mesh_whois_of(const std::string& node);
    // Why the share file cannot be served as it is: a mesh node it names whose whois file is not there. Empty when it
    // can.
    std::string mesh_refusal(const share_set& shares);
private:
    socketley::watched<share_set> m_shares;
    struct mesh_seen
    {
        explicit mesh_seen(const std::string& node) : file(node) {}
        socketley::net::mesh_whois file;
        uint64_t looked{0};
        bool said{false};
        // A good file was read once: its table stands until another reads.
        bool present{false};
    };
    std::unordered_map<std::string, std::unique_ptr<mesh_seen>> m_mesh_whois;
    // The shares' snapshots (fs_snapshots.h), <dir>/.fs/snapshots, looked at again at most once a second.
    socketley::watched<std::vector<share_snapshot>> m_snapshots;
    uint64_t m_snapshots_looked{0};
    uint64_t m_shares_looked{0};
    // When recycle_apply last ran on a share file that did not change, and the buckets it told were keeping nothing.
    uint64_t m_recycle_looked{0};
    std::set<std::string> m_recycle_unkept;
    authenticator*    m_auth;
    // The --idp runtime's sessions, verified here against the key it publishes.
    socketley::idp::session_verifier m_idp;
    std::unique_ptr<authenticator> m_auth_owned;
    anonymous_authenticator m_anon;
    uint32_t          m_mpu_expire_secs{0};
    std::chrono::steady_clock::time_point m_last_reap{};
    // How many links that burn the last look found, the ones this shard is removing for, and the next look.
    size_t            m_burns{0};
    std::unordered_set<std::string, string_hash, string_equal> m_burning;
    std::chrono::steady_clock::time_point m_burn_next{};
    // Whether every link has been looked over once for one with no marks, as an older build made them.
    bool              m_links_marked{false};
    // What a lifecycle day is, shorter only under SOCKETLEY_STORAGE_LIFECYCLE_DAY_SECS, a test aid.
    int64_t           m_lc_day_ms{0};
    std::unique_ptr<lifecycle_pass> m_lc;
    uint64_t          m_lc_passes{0};
    std::chrono::steady_clock::time_point m_lc_next{};
    // The rules changed during a pass, so the next starts when it ends.
    bool              m_lc_again{false};
    std::unique_ptr<tls_context> m_tls;
    std::vector<std::string> m_domains;
    // The domains under which a Host names a bucket's website.
    std::vector<std::string> m_website_domains;
    // The key every SSE-S3 data key is wrapped with, and its name, when the runtime was given one.
    bool        m_has_master{false};
    sse_key     m_master{};
    std::array<uint8_t, 4> m_master_kid{};
    // The key an SSE-C part list is MACed with when its completion did not carry the client's key.
    sse_key     m_parts_mac_key{};

    int         m_listen_fd{-1};
    io_request  m_accept_req{};
    bool        m_accept_pending{false};
    std::unordered_map<uint64_t, std::shared_ptr<conn>> m_conns;
    // The streams of HTTP/2 connections, conns with no socket, kept apart so a count of connections is of sockets.
    std::unordered_map<uint64_t, std::shared_ptr<conn>> m_streams;
    // HTTP/2 is offered unless SOCKETLEY_STORAGE_HTTP2=0.
    bool        m_h2{true};
    // Streams whose bytes have all gone into their connection's queue, told so at the end of the turn so the next
    // piece of a file is read while the connection is still writing the last.
    std::vector<std::weak_ptr<conn>> m_h2_due;
    void h2_turn();
    void h2_go_on(const std::shared_ptr<conn>& sc);
    // The HTTP/3 endpoint, when one is open, and the Alt-Svc line every answer over TCP then carries.
    // The endpoint, and the object it is told about this runtime's streams through; both live for as long as
    // HTTP/3 is open on this runtime.
    std::unique_ptr<h3::endpoint, h3::endpoint_free> m_h3;
    std::unique_ptr<h3::host> m_h3_host;
    std::string m_alt_svc;
    uint64_t    m_next_id{1};

    // Connections whose kernel operations have not all reported, kept so the
    // memory the ring writes into outlives the close.
    std::vector<std::shared_ptr<conn>> m_closing;

    std::vector<std::shared_ptr<char[]>> m_hook_buffers;

    struct timer
    {
        io_request req{};
        struct __kernel_timespec ts{};
        bool armed{false};
    };
    timer       m_sweep_timer;
    // The group-commit window of changes answered before their syncs (object_store::sync_names): a few milliseconds
    // after the first, one syncfs for all that came meanwhile.
    timer       m_names_timer;
    void arm_names_sync();
    // Wakes the sweep for the orphan streams' pass, which the sweep's own timer, armed only while there is work, misses.
    timer       m_orphan_timer;
    timer       m_accept_backoff;
    // The pause between the steps of a lifecycle pass.
    timer       m_lc_timer;
    // One timer for every trickling body, and the connections waiting for it.
    timer       m_pace_timer;
    std::vector<uint64_t> m_paced;
    // One zero timer for every select whose turn ran out, and the connections waiting for it.
    timer       m_select_timer;
    std::vector<uint64_t> m_select_waiting;

    struct media_job
    {
        pid_t       pid{-1};
        int         lock_fd{-1};
        media_want  want;
        int64_t     started_ms{0};
        bool        seeked{false};
        // A rendition's job, one of several over one film: where it began, the next segment it writes, the film's
        // segments, the furthest one its players asked for and when, and whether it is held still for being ahead.
        int64_t     from{0}, next{0}, total{0}, wanted{0}, asked_ms{0};
        bool        paused{false};
        // Encoded on the GPU, whose failure at its start sends the rendition back to x264.
        bool        gpu{false};
        // A shared hold on the rendition, which keeps its eviction off while any of its jobs runs.
        int         share_fd{-1};
        int64_t     playlist_mtime{0}, want_mtime{0};
    };
    std::vector<media_job> m_media_jobs;
    // Killed jobs not yet reaped, asked again at each tick.
    std::vector<pid_t> m_media_unreaped;
    void reap_later(pid_t pid);
    std::vector<std::pair<std::weak_ptr<conn>, media_want>> m_media_waits;
    // Web copies of films just put, waiting for their probe or for the shard's one web copy at a time.
    std::vector<media_want> m_media_unasked;
    timer       m_media_timer;
    // A poll of each running job's pidfd, which completes when its process ends; a list, so each stays where the
    // ring was told it is.
    struct media_exit
    {
        io_request req{};
        int        fd{-1};
    };
    std::list<media_exit> m_media_exits;
    void media_watch_exit(pid_t pid);
    bool media_exit_done(io_request* req);
    // What this shard knows of the cache without asking the disk again: probes, renditions whole, uses written.
    std::unordered_map<std::string, std::shared_ptr<const media_probe>, string_hash, string_equal> m_media_probes;
    std::unordered_set<std::string, string_hash, string_equal> m_media_done;
    std::unordered_map<std::string, int64_t, string_hash, string_equal> m_media_touched;
    // An unencrypted object's open file, which ffmpeg reads as its own fd 3 rather than over the listener.
    struct media_src
    {
        int      fd{-1};
        uint64_t off{0}, len{0};
        int64_t  used_ms{0};
    };
    std::unordered_map<std::string, media_src, string_hash, string_equal> m_media_srcs;
    int64_t     m_media_evicted_ms{0};
    bool        m_media_dir_ready{false};
    // ffmpeg's path, looked up at the first media request; empty when there is none.
    std::string m_ffmpeg;
    bool        m_ffmpeg_known{false};
    // The GPU's encoder, found by a one-second test run: unknown, being tested, none, or VAAPI with or without the
    // low-power encoder; and the render node it is on.
    enum class media_hw : uint8_t { unknown, testing, none, vaapi, vaapi_lp };
    media_hw    m_hw{media_hw::unknown};
    std::string m_hw_device;
    void media_hw_detect();
    // The streams this shard makes at once, more where renditions are made on a GPU.
    int streams_max() const;
    bool media_hw_test(bool low_power);
    // The key that signs ffmpeg's reads of an object, shared by every shard through the cache's directory.
    std::string m_media_key;

    // Asked again at each sweep until every sibling has heard this shard started, or it gave up.
    void tell_started();
    enum class start_note : uint8_t { untold, telling, told };
    start_note  m_start_note{start_note::untold};
    uint32_t    m_start_tries{0};
    // The drive's locks, the same on every shard, and whether this one has taken in its siblings' since it started.
    fs::lock_table m_locks;
    // The share modes of every shard's opens, shard 0's alone in use, and whether this shard has had its old ones
    // dropped there.
    fs::handle_table m_handles;
    // The table key a WebDAV change is looked up by in dav_drive_gate, kept for its room.
    std::string m_gate_key;
    // Every key's byte-range locks and leases as shard 0 last told them, what wakes a lock or an open that waits, and
    // whether this shard has taken in all of them since it started (the keys told meanwhile are newer than that dump).
    struct key_state
    {
        std::vector<fs::range_lock>  ranges;
        std::vector<fs::lease_entry> leases;
        // The start of shard 0 that told it (m_table_epoch there): a shard 0 that started again forgets the entries of
        // the one before ('W'), and only those.
        uint64_t                     epoch{0};
    };
    // This shard's start, as shard 0 tells its siblings of its table's entries.
    uint64_t m_table_epoch{0};
    std::unordered_map<std::string, key_state> m_key_state;
    // Where a break of an open's lease is told: its handle's sink, by the open's id, while the handle lives.
    std::unordered_map<uint64_t, std::weak_ptr<std::function<void(const fs::lease_break&)>>> m_break_sinks;
    // Where an ask to commit an open's writes is told, by the open's id, while its handle lives.
    std::unordered_map<uint64_t, std::weak_ptr<std::function<void(std::function<void()>)>>> m_flush_sinks;
    // The ids and creation times CREATEs answered for files they made with no object yet, by bucket '\0' key, until a
    // staging takes them.
    std::unordered_map<std::string, std::pair<uint64_t, int64_t>> m_new_ids;
    // Where each handle of a key on this shard pins the key's object anew, while the handle lives.
    std::unordered_multimap<std::string, std::weak_ptr<std::function<void(std::function<void()>)>>> m_pin_sinks;
    // Every handle of `key` on this shard pins the object it now is, then `then`.
    void repin(const std::string& key, std::function<void()> then);
    // Where each handle of a key on this shard lets go of the object file it pinned, while the handle lives.
    std::unordered_multimap<std::string, std::weak_ptr<std::function<void()>>> m_unpin_sinks;
    // Every handle of `key` on this shard lets go of its object file, which a commit in place takes alone.
    void unpin(const std::string& key);

    // ── Watches of folders (SMB CHANGE_NOTIFY), in storage_dav_locks.cpp ──
    // A watch on this shard; the shards that watch each bucket, as shard 0 says; shard 0's count of each shard's
    // watches of a bucket; and the keys a rename took away lately, whose removal the rename has told already.
    struct fs_watch
    {
        std::string bucket;
        std::string folder;
        bool        tree{false};
        std::function<void(const fs::key_change&)> sink;
    };
    std::unordered_map<uint64_t, fs_watch> m_watches;
    uint64_t m_watch_next{1};
    std::unordered_map<std::string, std::vector<uint32_t>> m_watch_shards;
    std::unordered_map<std::string, std::map<uint32_t, uint32_t>> m_watch_counts;
    std::unordered_map<std::string, uint32_t> m_renamed_away;
    uint64_t watch(std::string bucket, std::string folder, bool tree, std::function<void(const fs::key_change&)> sink,
                   std::function<void()> ready);
    void unwatch(uint64_t id);
    // A change the owner of its key made, sent to every shard that watches its bucket.
    void fs_changed(const change_note& n);
    // A key's header changed (times, attributes, a modify time set) without its bytes: told to the watches as such.
    void fs_attrs_changed(const std::string& bucket, const std::string& key,
                          fs::change_action action = fs::change_action::attributes);
    // A change to the watches of `bucket` on each shard named.
    void fs_send(const std::string& bucket, const fs::key_change& c, const std::vector<uint32_t>& shards);
    // A change told to this shard's watches of its bucket.
    void changed_here(const std::string& bucket, const fs::key_change& c);
    // This shard's watches of a bucket went from none to some or from some to none, which shard 0 is told, and
    // `then` once every shard knows.
    void watching(const std::string& bucket, bool on, std::function<void()> then);
    // Shard 0's word of the shards that watch a bucket.
    void watch_told(std::string_view body);
    // Each of `opens` has its writes committed, on whichever shard it is, and then `then`.
    void flushes_sent(const std::vector<uint64_t>& opens, std::function<void()> then);
    void flush_delivered(uint64_t open, std::function<void()> done);
    // A file of `bucket` renamed from `from` to `to` by another shard (storage_backing::move): before the move
    // (`after` false) this shard's staging of `from` commits the bytes it holds, so what is moved is the file as it
    // is; after it, the staging takes the new name, so its later writes and its close land there (xfstests
    // generic/001 with the writer and the renamer on two shards). `done` once that is so.
    void moved_elsewhere(const std::string& bucket, const std::string& from, const std::string& to, bool after,
                         std::function<void()> done);
    // `versions`: per bucket and key, who made its latest version through the file layer on this shard, which one,
    // and when the stretch of that writer's commits began.
    struct drive_version
    {
        std::string writer;
        std::string version;
        int64_t     at_ms{0};
    };
    std::unordered_map<std::string, drive_version> m_drive_versions;
    std::shared_ptr<fs::staging> live_staging(const std::string& bucket, const std::string& key) const;

public:
    // ── Folders being renamed (8.2.3: atomic to the file protocols) ─────────
    // A folder's rename moves its keys one by one; a listing of either folder or of the one they are in, or a stat
    // of a name under them, waits until it is over, so a READDIR or QUERY_DIRECTORY sees each name once -- under the
    // old folder or the new one, never half of each. Every shard is told of the rename before its first key moves; a
    // listing or stat that was under way when it was told is made again once the rename is over, since what it read
    // may be of both halves. S3 lists both halves meanwhile.
    struct tree_rename
    {
        std::string bucket, from, to;
        uint64_t    told{0};
        // When it is taken as over without its end being told: 120 s past the last word of it (its shard says it
        // again every 30 s while its keys move).
        int64_t     until_ms{0};
    };
    std::vector<tree_rename> m_tree_renames;
    // The renames told here, the last of them, by the count each was told at: what a listing that ran across one is
    // judged by after it answered.
    std::deque<tree_rename> m_tree_told;
    uint64_t m_tree_told_count{0};
    // The listings and stats that wait for a rename to end, run again (and waiting again for another) when one does.
    std::vector<std::function<void()>> m_tree_waiters;
    // Whether a listing of `path` (a folder, "" or ending in '/') or a stat of it (a key) is covered by the rename.
    static bool tree_covers(const tree_rename& t, const std::string& bucket, const std::string& path, bool listing);
    // `again` once the renames `path` waits for are over (and false, nothing kept, when there are none).
    bool after_tree_rename(const std::string& bucket, const std::string& path, bool listing,
                           std::function<void()> again);
    // A listing or stat begun at `since` (m_tree_told_count then): whether a rename covering it was told meanwhile,
    // so that it is made again.
    bool tree_crossed(uint64_t since, const std::string& bucket, const std::string& path, bool listing) const;
    // A rename of `from` to `to` in `bucket` known here, until tree_rename_over or past its time; told again, it
    // has that much time again.
    void tree_rename_told(std::string bucket, std::string from, std::string to);
    void tree_rename_watch(uint64_t told, int64_t wait_ms);
    void tree_rename_over(const std::string& bucket, const std::string& from, const std::string& to);
    // Every shard told of a rename, or of its end: `ready` once all are.
    void tree_rename_tell(const std::string& bucket, const std::string& from, const std::string& to, bool begun,
                          std::function<void()> ready);

private:
    std::vector<std::weak_ptr<std::function<void()>>> m_state_watchers;
    bool        m_state_wake_due{false};
    bool        m_state_synced{false};
    bool        m_state_syncing{false};
    std::unordered_set<std::string> m_state_told_since;
    bool        m_handles_dropped{false};
    uint64_t    m_next_handle{1};
    // This start's, in every handle id between the shard's 16 bits and the counter's 32.
    uint32_t    m_handle_epoch{0};
    bool        m_locks_synced{false};
    bool        m_locks_syncing{false};
    uint32_t    m_locks_sync_tries{0};

    storage_counters m_c;
    uint64_t    m_rid_seq{0};
    // The decoded path of the request being parsed, kept for its capacity.
    std::string m_path_scratch;
    bool        m_stopped{false};

    // A put of a body held whole in memory, fed to the store as it takes it.
    struct whole_put
    {
        std::shared_ptr<put_op> put;
        std::string data;
        size_t      off{0};
        bool        finishing{false};
        bool        done{false};

        // Removes what was written, and tells nobody.
        void abort();
    };
    // A put of `size` bytes the runtime makes itself, begun as a client's is: encrypted when the bucket encrypts,
    // marked for replication, with S3's default checksum and pooled when small unless not `poolable`; null with
    // `err` when it cannot start.
    std::shared_ptr<put_op> begin_own_put(const std::string& bucket, const std::string& key, object_meta meta,
                                          uint64_t size, s3_error& err, bool poolable = true);
    // Writes `data` as the object, encrypted when the bucket encrypts, marked for replication and with S3's default
    // checksum as a client's put is, telling `done` once; null with `err` when it cannot start.
    std::shared_ptr<whole_put> put_whole(const std::string& bucket, const std::string& key, object_meta meta,
                                         std::string data, std::function<void(st, const put_result*)> done,
                                         s3_error& err, put_condition cond = {});

    // Server access logging, in storage_logging.cpp: lines held per destination until they are delivered as one
    // object, and the deliveries in flight, so a stop can drop them.
    struct access_log_buffer
    {
        std::string target;
        // The key in front of the object's name, the date partition excepted.
        std::string prefix;
        bool        partitioned{false};
        // The ACL each log object is written with, empty for its owner's full control.
        std::string acl;
        std::string data;
        std::chrono::steady_clock::time_point since{};
    };
    // The ACL TargetGrants give a log object in `target`, false with `err` for a grantee that is no one.
    bool logging_acl(const logging_config& cfg, std::string& out, s3_error& err) const;
    std::map<std::string, access_log_buffer, std::less<>> m_access_logs;
    std::vector<std::shared_ptr<whole_put>> m_log_deliveries;
    std::string m_log_line;

    // Calls from other runtimes' scripts still in flight, so a stop can answer them.
    struct rpc_state;
    std::unordered_map<uint64_t, std::shared_ptr<rpc_state>> m_rpc;
    // An object another runtime writes in pieces, put_begin to the last put_more: the piece being taken and the
    // request it answers.
    struct rpc_stream
    {
        std::shared_ptr<put_op> put;
        std::string bucket, key;
        std::string buf;
        size_t      off{0};
        bool        last{false};
        bool        finishing{false};
        uint64_t    ticket{0};
        int64_t     touched_ms{0};
    };
    std::unordered_map<std::string, std::shared_ptr<rpc_stream>, string_hash, string_equal> m_rpc_streams;
    void pump_stream(const std::string& id);
    void end_stream(const std::string& id, st s, const put_result* pr);
    void sweep_streams();
    // A cap on what streaming puts hold, so a thousand uploaders cannot ask for a thousand buffers.
    uint32_t    m_max_active_puts{512};
    size_t      m_zero_copy_min{64 * 1024};
    // An object over this on a TLS 1.3 connection moves its send key to the kernel and goes by sendfile, as the
    // server's files do; SOCKETLEY_KERNEL_TLS=0 keeps every record in user space.
    static constexpr uint64_t kernel_tls_min = 256u << 10;
    bool        m_kernel_tls{true};
    size_t      m_max_conns{0};
    // The buffer group a recv is lent its bytes from, and its geometry: a head is a few hundred bytes, so what one
    // buffer holds is what a small body can arrive in.
    static constexpr socketley::ring_group recv_ring{5, 64, 16 * 1024};
    socketley::ring_reader m_reads{m_loop, recv_ring};

    friend class ::storage_instance;
    friend class storage_backing;
    friend class storage_ssh_users;
    friend class storage_staging;
    friend class storage_handle;
};

}   // namespace socketley::storage
