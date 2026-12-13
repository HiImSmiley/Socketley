#pragma once
// The broker on its sockets: listeners for MQTT and for MQTT over WebSocket, TLS in memory buffers, reads from a
// buffer ring so a connection that says nothing holds no read buffer of its own, and the second tick that drives
// keep alive, wills, expiry, the files read again and the snapshot.
#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <openssl/ssl.h>

#include "../../shared/loop/ring_read.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include "mqtt_auth.h"
#include "mqtt_broker.h"
#include "../../shared/net/mesh_whois.h"
#include "mqtt_routes.h"
#include "../../shared/http/outbound_http.h"
#include "../../shared/ipc/request_channel.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/loop/file_io.h"
#include "../../shared/loop/hash_pool.h"
#include "../../shared/loop/write_queue.h"
#include "../../shared/net/failure_bar.h"
#include "../../shared/util/transparent_string.h"
#include "../../shared/util/test_access.h"

class mqtt_instance;
class tls_context;

namespace socketley::idp
{
class session_verifier;
}

namespace socketley::mqtt
{

class mqtt_lua;

class mqtt_run : public io_handler, public broker_io, public broker_hooks, public request_origin
{
    friend struct ::test_access<mqtt_run>;
public:
    mqtt_run(mqtt_instance& owner, event_loop& loop);
    ~mqtt_run() override;

    bool start(std::string& why);
    void stop();
    bool drained() const;
    void on_loop_turn();
    void on_cqe(struct io_uring_cqe* cqe) override;

    // A command of the CLI, a script or a notification, answered through the channel.
    void command(uint64_t ticket, std::string_view payload);
    // Another shard's request.
    void shard_request(uint64_t ticket, std::string_view payload);

    size_t conn_count() const { return m_conns.size(); }
    std::string stats() const;
    broker& core() { return *m_broker; }
    mqtt_instance& owner() { return m_owner; }

    // ── broker_io ───────────────────────────────────────────────────────────
    void send(uint64_t conn, std::string_view bytes) override;
    void send_control(uint64_t conn, std::string_view bytes) override;
    void send_parts(uint64_t conn, std::string_view head, const std::shared_ptr<const std::string>& owner,
                    std::string_view body) override;
    size_t backlog(uint64_t conn) const override;
    void close(uint64_t conn) override;
    int64_t now_ms() const override;
    void pause_reading(uint64_t conn, bool paused) override;

    // ── broker_hooks ────────────────────────────────────────────────────────
    void authenticate(const auth_ask& ask, std::function<void(auth_answer)> done) override;
    bool may_write(std::string_view user, std::string_view client, std::string_view topic) override;
    bool may_read(std::string_view user, std::string_view client, std::string_view topic) override;
    bool reads_checked() const override { return m_acl.value().loaded(); }
    bool may_subscribe(std::string_view user, std::string_view client, std::string_view filter) override;
    bool hooks_publish() const override;
    void on_publish(const client_info& c, const message_ptr& m, std::function<void(publish_verdict)> done) override;
    bool hooks_subscribe() const override;
    void on_subscribe(const client_info& c, const std::string& filter, uint8_t qos,
                      std::function<void(bool)> done) override;
    void on_connected(const client_info& c) override;
    void on_disconnect(const client_info& c, std::string_view why) override;
    void accepted(const message_ptr& m) override;
    void retained_changed(const std::string& topic, const message_ptr& now) override;
    bool shared_here(std::string_view key) override;
    bool publish_room(uint8_t qos, uint64_t sent_to) const override;
    uint64_t shards_reached() const override { return m_reached; }
    bool heard_elsewhere(std::string_view topic) override;
    void filter_added(const std::string& filter) override;
    void filter_removed(const std::string& filter) override;
    bool filters_heard(const std::vector<std::string>& filters, std::function<void()> ready) override;
    void session_held(const std::string& client_id, const std::string& user, uint64_t stamp, bool clean) override;
    void session_ended(const std::string& client_id) override;

    // ── request_origin ──────────────────────────────────────────────────────
    void on_request_reply(uint64_t cookie, request_status st, std::string_view reply) override;
    // This runtime's name, which the request channel stamps on what it asks.
    std::string_view request_from() const override;

private:
    // The most a fitted connection's write takes, and its chunks hold: a client's PINGRESP waits behind no more.
    static constexpr size_t fitted_batch = 64 * 1024;
    struct conn
    {
        uint64_t id{0};
        int fd{-1};
        sockaddr_storage peer{};
        socketley::ring_read rd;
        io_request wr{};
        bool wr_pending{false}, dead{false};
        // The ring had no buffer to give, or no room for a write, so it is asked again on a later turn.
        bool rearm{false};
        bool reflush{false};
        // Listed for the write at the end of the turn's dispatch.
        bool flush_due{false};
        // The broker holds its next packet, so it is not read until it may go on.
        bool paused{false};
        // Owed more than m_read_hold: a peer that does not read what it is sent is not read either until it has.
        bool write_held{false};
        // A read buffer of its own, only where the buffer ring cannot lend one.
        std::unique_ptr<char[]> rbuf;
        // Bytes not yet gone, oldest first: the ones queued since the last write, and the ones the ring is sending
        // now, which stay where they are until it has. A large payload is a slice of the message every subscriber
        // sends from, as a cache's subscribers send a PUBLISH from one segment.
        std::vector<socketley::write_chunk> queue;
        std::vector<socketley::write_chunk> sending;
        size_t sending_at{0};
        size_t sent{0};
        size_t owed{0};
        std::vector<iovec> iov;
        // The room of a sent chunk of its own, taken by the next one, as out and sending traded theirs before.
        std::string spare;
        // The broker asked it closed once what it owes has gone; the time it asked, for a peer that never reads.
        bool closing{false};
        int64_t closing_ms{0};
        // The idp account an access token let this connection in as, when it was signed in and the sign-in (sid) it
        // is of, asked again each few seconds: a connection outlives no disable, reset, removal or sign-out everywhere
        // of its account, nor the end of its own sign-in alone (its code or refresh token used again).
        std::string idp_sub;
        int64_t idp_signed_in_ms{0};
        std::string idp_sid;
        SSL* ssl{nullptr};
        bool handshaken{false};
        // The kernel holds the send key, and what is sent goes to the socket as plaintext, a payload as a slice of its
        // message as on a clear connection.  Until the key is on the socket and OpenSSL's records at their marks are
        // out, it waits in `held`; `kwait` is the write slot waiting for room for a record of a type of its own.
        bool ktls{false};
        bool kclean{false};
        bool kwait{false};
        // The kernel took no key or no record: the connection ends at the next settle, outside the broker's call.
        bool kfail{false};
        std::vector<socketley::write_chunk> held;
        // WebSocket: the upgrade request until it is whole, then frames.
        bool ws{false};
        bool ws_open{false};
        std::string ws_in;
        bool told_broker{false};
        // On a path with a round trip: a write takes at most a batch, and the kernel holds little unsent, so what
        // `urgent` holds -- a PINGRESP, an acknowledgement -- goes ahead of the PUBLISHes still queued.
        bool fitted{false};
        std::string urgent;
        size_t unsent() const { return owed; }
    };
    struct listener
    {
        int fd{-1};
        io_request req{};
        bool pending{false};
        bool ws{false};
    };
    struct tap
    {
        std::string filter;
        std::deque<std::string> lines;
        int64_t polled_ms{0};
        uint64_t dropped{0};
    };

    bool open_listener(listener& l, uint16_t port, bool ws, std::string& why);
    void arm_accept(listener& l);
    void accept_done(listener& l, struct io_uring_cqe* cqe);
    conn* conn_of(io_request* req);
    conn* find(uint64_t id);
    const conn* find(uint64_t id) const;
    void arm_read(conn& c);
    void withdraw_read(conn& c);
    void read_done(conn& c, struct io_uring_cqe* cqe);
    void bytes_in(conn& c, const char* p, size_t n);
    void tls_in(conn& c, const char* p, size_t n);
    void plain_in(conn& c, const char* p, size_t n);
    void ws_handshake(conn& c);
    void ws_frames(conn& c);
    void raw_out(conn& c, std::string_view bytes);
    // Bytes already framed, sent ahead of what is queued on a fitted clear connection.
    void urgent_out(conn& c, std::string_view framed);
    // Bytes of the connection's own at the end of what it owes.
    static void queue_owned(conn& c, std::string_view bytes);
    static void put_owned(conn& c, std::vector<socketley::write_chunk>& to, std::string_view bytes);
    // Where what the broker sends goes: the queue, or under kernel TLS `held` while OpenSSL's records go first.
    static std::vector<socketley::write_chunk>& app_out(conn& c) { return c.ktls && !c.kclean ? c.held : c.queue; }
    // A packet this large on a TLS 1.3 connection moves its send key to the kernel; SOCKETLEY_KERNEL_TLS=0 never.
    void maybe_kernel_tls(conn& c, size_t bytes);
    // Under kernel TLS with nothing of the connection's unsent: OpenSSL's records to the next mark, or the mark itself,
    // and once none is left what was held.  False when it waits for room or ended the connection.
    bool kernel_marks(conn& c);
    void kernel_room(conn& c, int res);
    void kernel_failed(conn& c);
    static constexpr size_t kernel_tls_min = 256u << 10;
    bool m_kernel_tls{true};
    // What OpenSSL has encrypted, moved to the end of what the connection owes.
    void queue_tls_out(conn& c);
    std::string m_tls_out;
    // A write is made once at the end of a turn's dispatch, so what its completions made for one connection goes in one.
    void flush(conn& c);
    void flush_now(conn& c);
    void flush_listed();
    std::vector<uint64_t> m_flush_due, m_flush_spare;
    bool m_flush_armed{false};
    void write_done(conn& c, int res);
    void close_conn(conn& c);
    void settle();
    void arm_tick();
    void tick();
    void refresh_files();
    void persist(bool now_and_wait);
    void reap_taps(int64_t now);
    void tap_message(const message& m);
    std::string sessions_json();
    std::string retained_json(std::string_view filter);
    void pump_routes();

    // ── Shards ──────────────────────────────────────────────────────────────
    bool sharded() const;
    // The largest packet of `asked` whose message every other shard can be sent the way it goes now.
    uint32_t crossing_packet(uint32_t asked) const;
    void shards_start();
    void share_message(const message_ptr& m);
    void share_retained(const std::string& topic, const message_ptr& now);
    void share_interest(uint8_t verb, const std::vector<std::string>& filters);
    bool post_shard(uint32_t to, std::string payload, uint64_t cookie);
    // A batch posted to a shard and not yet receipted: where its frames are in the queue, and the number of the
    // first.
    struct shard_batch
    {
        uint64_t cookie{0};
        size_t   at{0};
        size_t   size{0};
        uint64_t first{0};
    };
    // What waits here for one shard from `head` on, and before it what is posted to it and not yet receipted, kept
    // in place for a resend.
    struct shard_queue
    {
        std::string pending;
        size_t      head{0};
        size_t      flying{0};
        int64_t     failing_since{0};
        int64_t     retry_at{0};
        // When a receipt last came, or the first batch since the last went out.
        int64_t     heard_ms{0};
        // The number of the frame at `head`, counted from this shard's start, and of the next one queued.
        uint64_t    seq{0};
        uint64_t    queued{0};
        // The batches posted and not yet receipted, in the order they went.
        std::deque<shard_batch> sent;
        // The run frame at the end of `pending` that the next message of its publisher and topic joins, none when
        // npos: where it starts, where its topic and count sit, and the number of its last message.
        size_t   run_at{std::string::npos};
        size_t   run_topic_at{0};
        size_t   run_count_at{0};
        uint64_t run_seq{0};
        uint64_t run_taken{0};
        size_t waiting() const { return pending.size() - head; }
    };
    // A word owed only a receipt, kept for the next batch; false when it is dropped instead.
    bool queue_shard(uint32_t to, std::string_view frame, bool droppable);
    // Whether a delivery at `qos` would be kept for that shard now.
    bool deliver_room(uint32_t to, uint8_t qos) const;
    // A message for another shard, dropped where queue_shard() drops a delivery, numbered and with the shards that
    // take it.
    bool queue_deliver(uint32_t to, const message& m, const std::vector<std::string>& groups,
                       uint64_t taken);
    // What a session given up here would have had of a message, handed on to the shard it went to: `groups` are
    // the shared groups this shard was chosen for, all of them when null for one accepted here.
    void forward_moved(const message_ptr& m, uint32_t origin, uint64_t epoch, uint64_t seq, uint64_t taken,
                       const std::vector<std::string>* groups);
    // One message for the session `s` gave up, handed on to the shard it went to for `filters` of it.
    struct moved_session;
    void forward_to(const moved_session& s, std::vector<std::string> filters, bool plain, const message_ptr& m,
                    uint32_t origin, uint64_t epoch, uint64_t seq, uint64_t taken);
    // The filters the other shards are told this shard holds: its own, and those of the sessions it gave up lately.
    std::vector<std::string> told_filters() const;
    // A message the shard a session came from handed on for it, the whole frame.
    void take_forward(std::string_view frame);
    void drop_moved(const std::string& client);
    void send_shard(uint32_t to);
    void send_shards();
    bool unreachable(const shard_queue& q) const;
    // Handed batches and answered none of them for a while, as a shard that is stopped does.
    bool stalled(const shard_queue& q) const;
    // True when the cookie was a batch's, whatever its answer.
    bool shard_receipt(uint64_t cookie, request_status st, std::string_view reply);
    // One word from another shard, alone or out of a batch; `reply` is what a question is answered with, in no more
    // than the `room` the way back carries.
    void shard_frame(std::string_view payload, std::string& reply, size_t room);
    // Asks every other shard to give up the session of a client about to connect here, then answers `done`.
    void claim(const auth_ask& ask, auth_answer a, std::function<void(auth_answer)> done);
    void claim_reply(uint64_t cookie, request_status st, std::string_view reply);
    // An answer to what a starting shard asked another for; false when the cookie is no such question.
    bool dump_reply(uint64_t cookie, request_status st, std::string_view reply);
    void finish_claim(uint64_t id);
    // Shard `from` let a connection in to `client_id`: the one here is ended or refused if it is the one to give way,
    // and a session here that gives way is handed to it unless that connection began clean.
    void settle(const std::string& client_id, uint64_t stamp, const std::string& user, uint32_t from, bool clean);
    // The session of `client` given up for shard `to`, what still comes here for it handed on there for a while;
    // empty when there is none or `clean` ends it.
    std::string give_up(const std::string& client, uint32_t to, bool clean);
    // A session taken in from another shard: that shard is told what had reached this one by then.
    void took_in(const std::string& client);
    // A session another shard gave up after the connection it was for was let in here without it, taken in, or handed
    // back to `from` when it cannot be, unless it is itself one handed back.
    void absorb(const std::string& client, std::string_view bytes, uint32_t from, bool back);
    // The claim still waiting for `from` to answer, or for the session it said it sends, of `client`; 0 when none.
    uint64_t claim_awaiting(const std::string& client, uint32_t from) const;
    // The session of `client` here handed to the shard whose newer connection beat this one's claim to it.
    void pass_on(const std::string& client);
    // A session given up for shard `to`, as one frame or, past what one carries, as pieces of it.
    void hand_session(uint32_t to, const std::string& client, bool back, std::string_view bytes);
    void shard_stats(std::string& out) const;
    void sweep_claims(int64_t now);
    // Every frame before `upto` that shard has taken, or it cannot be reached.
    bool shard_took(uint32_t to, uint64_t upto) const;
    // Whether every shard knows this shard holds the filter; forgotten here once they do.
    bool heard_everywhere(const std::string& filter);
    // The SUBACKs whose filters every shard knows now, or that have waited long enough, sent.
    void release_acks();
    void arm_ack_timer();

    mqtt_instance& m_owner;
    event_loop& m_loop;
    file_io m_fio;
    hash_pool m_pool;
    std::unique_ptr<broker> m_broker;
    std::unique_ptr<tls_context> m_tls;
    std::unique_ptr<socketley::idp::session_verifier> m_idp;
    std::unique_ptr<mqtt_lua> m_lua;
    std::unique_ptr<route_table> m_routes;

    listener m_tcp, m_ws;
    std::unordered_map<uint64_t, std::unique_ptr<conn>> m_conns;
    // m_conns' entries by id again, for the lookups each delivery makes.
    key_index<conn> m_conn_index;
    // The connection find() last answered with, which only close_conn() takes out of the table.
    mutable const conn* m_last_conn{nullptr};
    std::vector<std::unique_ptr<conn>> m_closing;
    std::vector<uint64_t> m_close_soon;
    uint64_t m_next_id{1};
    socketley::ring_reader m_reads;
    bool m_stopped{false};
    bool m_in_settle{false};

    io_request m_tick_req{};
    __kernel_timespec m_tick_ts{};
    bool m_tick_armed{false};
    int64_t m_next_files_ms{0};
    int64_t m_next_standing_ms{0};
    // An accept refused with EMFILE waits a moment before the next, rather than spinning on the same failure.
    int64_t m_accept_paused_until_ms{0};
    int64_t m_next_persist_ms{0};
    bool m_persist_busy{false};
    // What the pool is writing, held here so its messages are let go on the loop's thread.
    std::shared_ptr<broker::snapshot_parts> m_writing;
    bool m_persist_failed{false};
    uint64_t m_persists{0};

    watched<user_table> m_users;
    watched<acl_rules> m_acl;

    std::unordered_map<uint64_t, tap> m_taps;
    uint64_t m_next_tap{1};

    uint64_t m_auth_refused{0};
    // Wrong passwords by address: ten within a quarter of an hour bar it for the rest of it.
    socketley::failure_bar m_misses{10, std::chrono::minutes(15)};
    // --auth mesh:<node>[/<selector>]: who an address is in that node's network, and whom of them it lets in.
    std::unique_ptr<socketley::net::mesh_whois> m_mesh;
    std::string m_mesh_selector;
    uint64_t m_tls_failures{0};
    uint64_t m_ws_refused{0};
    // Twice what deliveries stop at and a packet over, so only replies to a peer's own input can pass it.
    size_t m_read_hold{0};
    std::shared_ptr<bool> m_alive;

    // Requests the topic rules have in flight, by cookie.
    struct route_ask
    {
        size_t        index{0};
        route_request request;
    };
    std::unordered_map<uint64_t, route_ask> m_route_asks;
    // Each webhook rule's connection, null for a rule of any other kind, and the one request it has in flight, kept so
    // a snapshot holds it in its place.
    std::vector<std::unique_ptr<socketley::http_peer>> m_route_peers;
    std::vector<std::optional<route_request>>         m_route_posting;
    void post_route(size_t i);
    uint64_t m_next_cookie{1};
    bool m_routes_dirty{false};

    // What the other shards subscribe to, one tree each, and the shared groups among it.
    struct peer
    {
        std::unordered_map<std::string, size_t, string_hash, string_equal> held;
        // The clients it holds a session of, so a clean start asks only the shards that may have one to end.
        std::unordered_set<std::string, string_hash, string_equal> clients;
        bool known{false};
        // The start its batches are numbered from, and the number of the next frame owed from it.
        uint64_t epoch{0};
        uint64_t next{0};
        // The pieces of a session it is handing over, so far.
        std::string part_client;
        std::string part;
    };
    std::vector<peer> m_peers;
    // What every other shard subscribes to, in one tree whose sessions are the shards, so a message is matched once
    // for all of them.
    subscription_tree m_remote;
    // A filter a shard took up or let go, counted per shard; and all of one shard's let go.
    void peer_filter(uint32_t from, const std::string& filter, bool add);
    void forget_peer(uint32_t from);
    std::vector<shard_queue> m_squeue;
    // The shard each batch not yet receipted went to, by cookie.
    std::unordered_map<uint64_t, uint32_t> m_shard_batches;
    // Each retained topic's last change by its stamp, for as long as an older one could still be on its way.
    std::unordered_map<std::string, uint64_t, string_hash, string_equal> m_retained_stamps;
    uint64_t m_shard_dropped{0};
    uint64_t m_shard_resent{0};
    // The shared groups this message's delivery chose another shard for, filled while it is routed here.
    std::vector<std::vector<std::string>> m_assign;
    // What share_message() works in, kept from one message to the next.
    std::vector<std::vector<std::string>> m_sharing;
    std::vector<uint8_t> m_plain;
    // The shards the last message shared was handed to.
    uint64_t m_reached{0};
    std::unordered_map<std::string, uint64_t, string_hash, string_equal> m_group_turn;
    // The shards that could serve a shared group, kept from one message to the next.
    std::vector<uint32_t> m_candidates;
    // A CONNECT waiting for the other shards to give its session up.
    struct pending_claim
    {
        auth_ask    ask;
        auth_answer answer;
        std::function<void(auth_answer)> done;
        uint64_t    stamp{0};
        size_t      waiting{0};
        // Some shard was not asked, as for a clean start of a client no shard is known to hold.
        bool        skipped{false};
        bool        lost{false};
        // Another shard holds the session under another user, so this connection may not have it.
        bool        refused{false};
        // The shard holding the session sends it in its batches, since the way back would not carry it.
        bool        coming{false};
        uint32_t    coming_from{0};
        std::string session;
        uint32_t    session_from{0};
        // When the claim began, or a piece of a session coming for it last came.
        int64_t     started_ms{0};
        // What the shard the session is coming from handed on for it before it is taken in here.
        std::vector<std::string> early;
        // The shard of the newest connection this claim lost to, and its stamp, 0 when it said only that it is newer.
        uint32_t    lost_to{0};
        uint64_t    lost_stamp{0};
        void lose(uint32_t to, uint64_t stamp)
        {
            if (!lost || stamp > lost_stamp)
            {
                lost_to    = to;
                lost_stamp = stamp;
            }
            lost = true;
        }
    };
    std::unordered_map<uint64_t, pending_claim> m_claims;
    // The claim and the shard each claim's question went to, by cookie; and those whose claim was finished without
    // them, for an answer that comes late.
    std::unordered_map<uint64_t, std::pair<uint64_t, uint32_t>> m_claim_cookies;
    std::unordered_map<uint64_t, std::pair<std::string, uint32_t>> m_late_claims;
    // A client whose claim here lost to a newer connection: the shard that has it, and until when a session that still
    // comes here for it is handed there.
    std::unordered_map<std::string, std::pair<uint32_t, int64_t>, string_hash, string_equal> m_pass_on;
    // Questions a starting shard asked, by cookie: of which shard, and whether for its retained messages.
    std::unordered_map<uint64_t, std::pair<uint32_t, bool>> m_dump_asks;
    // When to ask again for the retained messages a starting shard did not get, 0 when it is not owed.
    int64_t m_retained_ask_ms{0};
    // The last topic of the retained messages a starting shard was given, the next answer starting after it.
    std::string m_retained_after;
    void ask_retained();
    uint64_t m_next_claim{1};
    // Cookies of shard requests whose answer is only a receipt.
    uint64_t m_shard_cookie_base{1ull << 62};
    // What this shard's batches are numbered under, new at each start so a peer counts them again.
    uint64_t m_shard_epoch{0};
    uint64_t m_shard_forwarded{0};
    uint64_t m_shard_received{0};
    uint64_t m_shard_unreached{0};
    uint64_t m_claims_made{0};
    uint64_t m_claim_asks{0};
    uint64_t m_claims_lost{0};
    uint64_t m_claims_refused{0};
    uint64_t m_sessions_moved{0};
    uint64_t m_sessions_late{0};
    uint64_t m_sessions_late_ended{0};
    uint64_t m_sessions_handed_back{0};
    uint64_t m_sessions_yielded{0};
    uint64_t m_sessions_pieced{0};
    // A session given up to another shard, whose messages still coming here are handed on to it there for as long as
    // one sent here before the other shards heard of the move may come; its filters are told ended only after.
    struct moved_session
    {
        std::string client;
        uint32_t    to{0};
        std::map<std::string, sub_options> subs;
        int64_t     until{0};
        // What the shard it went to had been handed by each shard when it took it in, once it says.
        std::vector<std::pair<uint64_t, uint64_t>> marks;
        // Its number in m_moved_tree, and its filters in the order of `subs`, which the tree names by place.
        uint64_t tag{0};
        std::vector<std::string> filters;
    };
    // By number, the order sessions were given up in, and by client.
    std::map<uint64_t, moved_session> m_moved;
    std::unordered_map<std::string, uint64_t, string_hash, string_equal> m_moved_of;
    // Every filter of every session given up, so a message finds the ones it matches with one walk of the tree, each
    // as (number << 16 | place), and how many such sessions hold each filter.
    std::unique_ptr<subscription_tree> m_moved_tree{std::make_unique<subscription_tree>()};
    std::unordered_map<std::string, uint32_t, string_hash, string_equal> m_moved_refs;
    uint64_t m_moved_next{1};
    std::vector<uint64_t> m_moved_hits;
    void keep_moved(moved_session s);
    std::unordered_set<std::string, string_hash, string_equal> m_unsaid;
    // Each message accepted here is numbered, under m_shard_epoch.
    uint64_t m_msg_seq{0};
    // The newest message each shard delivered here, as its start and number.
    std::vector<std::pair<uint64_t, uint64_t>> m_seen;
    // A session taken in here, with m_seen as it was then: a message handed on for it reached it directly if it was
    // delivered here after.
    struct adopted_session
    {
        std::vector<std::pair<uint64_t, uint64_t>> marks;
        int64_t until{0};
    };
    std::unordered_map<std::string, adopted_session, string_hash, string_equal> m_adopted;
    uint64_t m_moved_forwarded{0};
    // A filter this shard took up, with the frame each shard is to take for it to know, until all of them have.
    std::unordered_map<std::string, std::vector<uint64_t>, string_hash, string_equal> m_unheard;
    // A SUBACK held until the other shards know its new filters, or until `until`.
    struct held_ack
    {
        std::vector<std::string> filters;
        int64_t until{0};
        std::function<void()> ready;
    };
    std::vector<held_ack> m_held_acks;
    io_request m_ack_req{};
    __kernel_timespec m_ack_ts{};
    bool m_ack_armed{false};
    uint64_t m_acks_held{0};
    uint64_t m_acks_late{0};
};

}   // namespace socketley::mqtt
