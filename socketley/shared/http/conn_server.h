#pragma once
// The connections of a runtime that answers on a TCP port, over the ring: the listener and its accepts, every
// connection's one standing read and one write in flight, the requests it pipelines answered in order, and a connection
// let go only once the ring owes it nothing. The runtime says what a connection holds and answers what was read;
// db and idp each kept a copy of this, and a fix to one did not reach the other.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>

#include "../util/spare_buffers.h"
#include "../loop/event_loop.h"
#include "../loop/in_buffer.h"
#include "../net/read_buffer.h"
#include "../loop/event_loop_definitions.h"
#include "../loop/ring_read.h"
#include "request_head.h"
#include "../net/name_gate.h"

class runtime_instance;
class tls_context;
struct ssl_st;

namespace socketley::http
{

struct server_conn
{
    uint64_t id{0};
    int fd{-1};
    sockaddr_storage peer{};
    socketley::ring_read rd;
    io_request wr{}, cn{}, pl{};
    // pl: a TLS record of OpenSSL's own the kernel could not take yet, sent when the socket has room.
    bool wr_pending{false}, cn_pending{false}, pl_pending{false}, dead{false};
    // The far side wrote its last and this one may still write, for a runtime whose read_ended() keeps it open.
    bool read_eof{false};
    // An answer is made on a later turn, so nothing more is read off this connection meanwhile.
    bool waiting{false};
    // Nothing is read while more than conn_server::out_max is owed to the client; its going takes reading up again.
    bool held{false};
    // Its read was withdrawn by trim(), to be armed again on the first read size.
    bool trimming{false};
    // A read has brought bytes; the first is a single recv, so a client that asks once and closes owes no withdrawal.
    bool rd_heard{false};
    // The overload::reason the runtime's limits turned it away for, kept to be told so in its protocol; -1 for none.
    int8_t refused{-1};
    // Its answers are sent by the runtime itself (reads_singly()), so it reads a single read after each, into rbuf.
    bool rd_single{false};
    // The far side's end, met by the standing recv while no read was wanted, and taken up when one is.
    bool eof_seen{false};
    bool keep_alive{true};
    // `in` is read by a write in flight (conn_server::hold_in), so what arrives meanwhile goes to `in_side`.
    bool in_held{false};
    // Its read asked to end by stop_reading(), the hooks' reads_stopped() called once it has, and none armed again.
    bool stopping_reads{false};
    // A request is taken off it with consume(), which moves nothing, so pipelined requests are parsed where they lie.
    socketley::in_buffer in;
    std::string in_side;
    // in_side's size as conn_server last counted it into the total its waiting connections hold (waiting_read_total).
    size_t beside_counted{0};
    // What the runtime has answered and is not yet going out; it appends here at any time.
    std::string out;
    // Whole answers after `out`, each moved into it once it is empty rather than copied onto its end (queue_out): a
    // runtime whose answers are large (an SMB READ's MiB) copies none of them while a send is in flight.
    std::deque<std::string> out_more;
    size_t out_more_bytes{0};
    // What the ring is sending, swapped in from `out`, which nothing touches until it has gone: an append to the
    // buffer a send still reads could move it under the kernel.
    std::string sending;
    // The names a cleartext request's Host must be one of (conn_server::bound_requests), null for any; and the request
    // that named another, whose connection is closed with nothing of what was answered sent.
    const socketley::net::name_gate* gate{nullptr};
    bool turned_away{false};
    // A TLS connection's session, and the records `out` was encrypted into, which take its place in the swap.
    ssl_st* ssl{nullptr};
    bool handshaken{false};
    std::string tls_out;
    // Kernel TLS: 0 OpenSSL encrypts; 1 the key is being handed over, the records before its mark going out first and
    // `out` waiting; 2 the kernel encrypts, so `out` and a file sent by sendfile go to the socket as they are.
    uint8_t ktls{0};
    // The runtime asked for the switch at the next flush, for file bytes it would send by sendfile.
    bool ktls_wanted{false};
    size_t sent{0};
    int64_t last{0};
    // What `in` must hold before serve() is called again, for a request whose head named its body's length.
    size_t need{0};
    // The head at the front of `in` was let in by its runtime, which is asked once a request.
    bool admitted{false};
    // When the request at the front of `in` began to arrive, 0 with none, for a server that bounds its requests.
    int64_t began{0};
    // What of `in` the server's sum of unanswered input holds, and whether it is counted against its address, which
    // it is from its accept until its first request's head is whole.
    size_t counted{0};
    bool address_counted{false};
    // 16 KiB a read, growing to 256 KiB for a connection that streams (shared/net/read_buffer.h); its bytes are
    // made only for a read the ring does not lend a buffer.
    socketley::read_buffer<16384> rbuf;

    // The bytes answered and not yet gone, in flight or after it.
    size_t unsent() const { return sending.size() - sent + out.size() + out_more_bytes + tls_out.size(); }

    // An answer after every one before it: appended to `out` when it is small and nothing waits in out_more, else
    // queued whole.
    void queue_out(std::string s)
    {
        if (out_more.empty() && (out.empty() || s.size() < queue_whole_from))
        {
            if (out.empty())
            {
                // The storage `out` had goes back to the spare buffers rather than to the allocator.
                if (out.capacity())
                    spare::give_back(std::move(out));
                out = std::move(s);
            }
            else
                out += s;
            return;
        }
        out_more_bytes += s.size();
        out_more.push_back(std::move(s));
    }
    // `out` empty, the next whole answer is it.
    void take_queued()
    {
        if (!out.empty() || out_more.empty())
            return;
        if (out.capacity())
            spare::give_back(std::move(out));
        out = std::move(out_more.front());
        out_more.pop_front();
        out_more_bytes -= out.size();
    }
    // An answer at least this long is queued whole rather than appended.
    static constexpr size_t queue_whole_from = 64u << 10;

    virtual ~server_conn() = default;
};

// What the runtime decides about its connections.
class conn_hooks
{
public:
    virtual ~conn_hooks() = default;
    // A new connection of the runtime's own kind, with whatever it keeps beside the common part.
    virtual std::shared_ptr<server_conn> make_conn() = 0;
    // The requests `c->in` holds answered into `c->out`, in order, until one waits or the bytes run out.
    virtual void serve(const std::shared_ptr<server_conn>& c) = 0;
    // Whether a read of this connection is handed to take_read() where it lies rather than copied into `in` and
    // served, asked only while `in` is empty, as a relay that passes the bytes on at once wants.
    virtual bool takes_reads(const server_conn&) const { return false; }
    // One read's bytes, valid only for the call: what the runtime does not pass on now it appends to `c->in`.
    virtual void take_read(const std::shared_ptr<server_conn>&, std::string_view) {}
    // Called once a connection is open and reading.
    virtual void accepted(const std::shared_ptr<server_conn>&) {}
    // Whether a connection the runtime's limits turn away is still opened, its `refused` set, for accepted() to tell
    // the client so in its protocol and close it; false closes it before a byte is read.
    virtual bool answers_refusal() const { return false; }
    // Called when everything answered went; true when the runtime goes on writing to it itself.
    virtual bool written(const std::shared_ptr<server_conn>&) { return false; }
    // Called as each write takes `n` bytes, before written(); for a runtime that gives credit back as bytes leave.
    virtual void wrote(const std::shared_ptr<server_conn>&, size_t /*n*/) {}
    // Whether a connection stays open with nothing left to write and no keep-alive, as a stream does.
    virtual bool keeps_open(const server_conn&) const { return false; }
    // Whether the answers queued wait for the rest of theirs, which the runtime then flushes itself, as Postgres
    // sends a statement's answers at ReadyForQuery; a write already begun is never held.
    virtual bool holds_output(const server_conn&) const { return false; }
    // Whether a connection quiet for the idle time is closed; by default one that keeps_open stays.
    virtual bool closes_idle(const server_conn& c) const { return !keeps_open(c); }
    // What a connection waiting on its requests may read beside the bytes they hold (in_side, or `in` past none held)
    // before its socket keeps the rest; 0 for in_max over everything it holds. A runtime whose clients keep several
    // large requests in flight, each answered after a sync, reads the next ones meanwhile, so they join the sync after.
    virtual size_t waiting_read_max(const server_conn&) const { return 0; }
    // What all of the server's waiting connections may hold beside their requests together, 0 for no bound beyond
    // each one's: past it none reads more until its own answers go, as before waiting_read_max. Each one's bound is
    // then also this over the connections the server has (in_max at the least), since a connection keeps the room
    // its buffers grew to while it is busy.
    virtual size_t waiting_read_total() const { return 0; }
    // Called as a connection is let go, before its descriptor closes.
    virtual void closing(const std::shared_ptr<server_conn>&) {}
    // The read stop_reading() asked to end has, its bytes in `in` (or `in_side`); nothing is read until it is armed.
    virtual void reads_stopped(const std::shared_ptr<server_conn>&) {}
    // The far side wrote its last; true keeps the connection open for what is still to be written, which the runtime
    // then closes itself.
    virtual bool read_ended(const std::shared_ptr<server_conn>&) { return false; }
    // Whether a connection that is not kept alive may have its last answer sent by send() and be closed in that turn;
    // false for one whose written() still has work after its last answer.
    virtual bool fin_at_once(const server_conn&) const { return true; }
    // A dial() came to `res`: 0 connected and reading, or a negative errno, after which the connection is let go.
    virtual void connected(const std::shared_ptr<server_conn>&, int /*res*/) {}
    // What a connection waits for, as invariant (1b) reads it (AGENTS.md what_the_invariants_cannot_see): whether its
    // client has half-closed and whether this runtime still owes it an answer; false for a runtime that does not say,
    // and then (1b) is silent on its connections.
    virtual bool exchange_of(const server_conn&, bool& half_closed, bool& answer_owed) const
    {
        (void)half_closed, (void)answer_owed;
        return false;
    }
    // Whether the connection's client is still owed an answer, which a stopping runtime gives before it closes it
    // (conn_server::close_answered); by default what exchange_of says, and nothing for a runtime that does not say.
    virtual bool owes_answer(const server_conn& c) const
    {
        bool half = false, owed = false;
        return exchange_of(c, half, owed) && owed;
    }
};

// take_request() for the request at the front of `c.in`: one whose head is whole and whose body is not is shown to
// `admit` once, and false from it is the runtime's refusal, answered, so the body is never taken.
template <class F, class A>
int take_request(server_conn& c, size_t max_head, size_t max_body, request_view& out, int& status, F&& field, A&& admit,
                 std::string* dechunked = nullptr)
{
    // Over cleartext a request names the runtime by its one Host field, or it is turned away (TLS asked at the handshake).
    const socketley::net::name_gate* gate = c.ssl == nullptr && c.gate && c.gate->checking() ? c.gate : nullptr;
    std::string_view host;
    unsigned hosts = 0;
    const int r = take_request(c.in.view(), max_head, max_body, out, status,
                               [&](std::string_view line, std::string_view value) {
                                   if (gate && header_name_equals(line, "host", 4))
                                   {
                                       host = value;
                                       ++hosts;
                                   }
                                   field(line, value);
                               }, dechunked);
    if (SOCKETLEY_UNLIKELY(gate != nullptr) && (r > 0 || (r == 0 && out.head_len != 0 && !c.admitted)) &&
        (hosts != 1 || !gate->admits_host(host)))
    {
        // Refused as any request is, and the refusal never sent: conn_server::flush closes the connection instead.
        socketley::net::name_gate::count_turned_away();
        c.turned_away = true;
        c.keep_alive = false;
        c.admitted = false;
        status = 400;
        return -1;
    }
    if (r != 0)
    {
        c.admitted = false;
        return r;
    }
    if (out.head_len == 0)
        return 0;
    if (!c.admitted)
    {
        // The connection ends with a refusal, whose body is not waited for.
        c.keep_alive = false;
        if (!admit())
            return 0;
        c.keep_alive = true;
        c.admitted = true;
    }
    if (!out.chunked)
        c.need = out.head_len + out.body_len;
    return 0;
}

class conn_server
{
public:
    // What may be owed to one client before its next request waits for it to read.
    static constexpr size_t out_max = 1u << 20;
    // The requests of a bounded server that are not whole yet may hold this much together.
    static constexpr size_t unfinished_default = 256u << 20;
    // What a standing recv may bring while its connection takes no requests before it is withdrawn.
    static constexpr size_t in_max = 64u << 10;
    // The loop's buffer group for these reads, shared by every conn_server of the process, and its geometry: one
    // buffer is the first read size, so a recv that fills it is a connection that streams.
    static constexpr socketley::ring_group ring{0, 256, 16384};
    conn_server(event_loop& loop, io_handler* owner, runtime_instance& rt, conn_hooks& hooks, size_t max_conns);

    // Every connection accepted from here on speaks TLS with `ctx`'s certificate, the runtime reading and writing
    // plaintext as before; `ctx` outlives the server.
    void use_tls(const tls_context* ctx) { m_tls = ctx; }
    // For a runtime whose connections carry HTTP requests: sweep() closes one whose request is not whole within
    // http_header_deadline_secs and a second for each http_body_min_rate bytes it has brought, one address has at
    // most a sixteenth of the connections waiting to finish their first head (a connection that has, a client behind
    // a proxy or a NAT kept alive, counts for nothing), and past `unfinished_max` bytes of unanswered input the
    // slowest goes.
    // A cleartext request's Host is also held to the runtime's names (runtime_instance::name_gate), and one that names
    // another, or the address, closes its connection with no answer.
    void bound_requests(size_t unfinished_max = unfinished_default);
    // A TLS connection's send key handed to the kernel once it has `min` bytes to send at once, or its runtime asks:
    // off when SOCKETLEY_KERNEL_TLS is, or the build or the kernel has no TLS layer, said once.
    void use_kernel_tls(size_t min);
    void want_kernel_tls(server_conn& c) const
    {
        if (m_ktls && c.ssl && c.ktls == 0)
            c.ktls_wanted = true;
    }
    // Both of a TLS connection's keys put on its socket, which from then on carries plaintext both ways, and its SSL
    // freed, so the descriptor can go to another process; false leaves it a TLS connection here, as it was.
    bool kernel_tls_both(const std::shared_ptr<server_conn>& c);
    // The kernel encrypts what is written to the socket, sendfile's included.
    static bool kernel_sends(const server_conn& c) { return c.ktls == 2; }
    // The port on `addr` (network order), every shard's at once when `shared`; -1 with `why` when it cannot be.
    bool listen_tcp(uint32_t addr, uint16_t port, bool shared, std::string& why);
    // By a runtime's --bind: its IPv4 address alone (or an IPv6 one, which storage's --smb may name), or with none every
    // address of IPv4 and of IPv6 -- each family a listener of its own, IPv6's V6ONLY -- or, with `loopback`, 127.0.0.1
    // and ::1. A machine without IPv6 is served
    // over IPv4 and the log says so; false with `why` when IPv4 cannot be bound.
    // Listeners bound from here on take an address no interface has yet (IP_FREEBIND): a mesh node's, whose interface
    // may come up after the runtime (--smb mesh:<node>).
    void set_freebind(bool on) { m_freebind = on; }
    bool listen_tcp(std::string_view bind, uint16_t port, bool shared, bool loopback, std::string& why);
    // A Unix socket at `path`, made 0660 in place of whatever was there; false with `why` when it cannot be.
    bool listen_unix(const std::string& path, std::string& why);
    // A connection to `addr`, from the IPv4 source `from_v4` (network order) unless it is 0, its outcome told by the
    // hooks' connected(); null with `why` when none could be begun.
    std::shared_ptr<server_conn> dial(const sockaddr_storage& addr, socklen_t len, std::string& why, uint32_t from_v4 = 0);
    void start_accepting();
    // A connection another process accepted and handed over (conn_transfer.h, a DoH mailbox), taken as one this
    // server accepted, with `backlog` the bytes the giver already read off it -- a TLS ClientHello, say -- taken as
    // its first read. False when it was not taken: the server is full or stopped, or the bytes ended it; the
    // descriptor is closed either way it is not kept.
    bool adopt(int fd, std::string_view backlog);
    // Stops accepting and closes every connection; what the ring still owes them is waited for by drained().
    void stop();
    // Stops accepting and keeps the connections it has: a port made for one connection (FTP's passive one).
    void stop_accepting();
    // A stop's first part (storage_run::stop): no connection accepted from here on, and every one that owes its client
    // no answer (conn_hooks::owes_answer) and has nothing left to send closed; how many are still open.
    size_t close_answered();
    bool listening() const { return m_listen_fd >= 0 || m_listen6_fd >= 0; }

    // True when the completion was one of this server's, and it is taken; the owner's own requests go first.
    bool on_cqe(io_request* req, struct io_uring_cqe* cqe);
    // A listener whose accept the ring had no room for is asked again here.
    void on_loop_turn();

    // What `out` holds sent, and a connection whose answers are done closed unless it is kept alive.
    void flush(const std::shared_ptr<server_conn>& c);
    // Whether the runtime holds what it queued (conn_hooks::holds_output) and nothing of an earlier write is left.
    bool holds(const server_conn& c) const;
    // Whether a runtime's serve() takes the next request: not after one that closes the connection, nor while the
    // client owes reading more than out_max of the answers.
    static bool takes_more(const server_conn& c)
    {
        return !c.dead && !c.waiting && c.keep_alive && !c.in.empty() && c.unsent() <= out_max;
    }
    // A connection whose answer waited takes up its requests again.
    void resume(const std::shared_ptr<server_conn>& c);
    // The connection, plaintext until now, speaks TLS with `ctx` from here on (RPC-over-TLS's STARTTLS, RFC 9289):
    // `plain`, the last plaintext answer, written to the socket first and whole, and what the client sent after its
    // request taken as the handshake's. False, nothing changed, while an answer is still to go out, `in` is held, or the
    // socket would not take `plain` at once (a part taken ends the connection). `cert_optional`: a client certificate
    // the context would require is only asked for (tls_context::client_cert_optional).
    bool start_tls(const std::shared_ptr<server_conn>& c, const tls_context& ctx, std::string_view plain,
                   bool cert_optional = false);
    // `in` stays where it is, byte for byte, until release_in(): a runtime that writes a request to disk straight from
    // it holds it, and the bytes a pipelining client sends meanwhile wait beside it.
    static void hold_in(server_conn& c) { c.in_held = true; }
    // What arrived while `in` was held, after what is left of it.
    static void release_in(server_conn& c)
    {
        c.in_held = false;
        if (!c.in_side.empty())
        {
            c.in.append(c.in_side);
            c.in_side.clear();
        }
    }
    // A connection whose answers the runtime sends itself, a file at a time: every ACK of them would wake a standing
    // recv's poll, which costs more than the single recv armed after each answer that it saves.
    void reads_singly(const std::shared_ptr<server_conn>& c);
    void close_conn(const std::shared_ptr<server_conn>& c);
    // The connection given away -- its descriptor handed to another process or shard, which serves it from here on:
    // nothing more of it is read, sent, shut down or closed here; the descriptor is withdrawn from the ring and let go
    // of once the ring holds it no more.
    void give_away(const std::shared_ptr<server_conn>& c);
    // Its read ended before it is given away, so no byte the kernel hands a read the ring still holds is lost with
    // it: false where none is pending, else the hooks' reads_stopped() once that read has completed, its bytes kept.
    bool stop_reading(const std::shared_ptr<server_conn>& c);
    // Those with nothing to do for longer than `idle_secs` closed, and the rest trimmed.
    void sweep(int64_t now, int64_t idle_secs);
    // What a burst left in each connection quiet for `quiet_secs`, given back: the capacity its strings kept, and a
    // read buffer that grew, whose standing read is withdrawn and armed again on 16 KiB.  Measured on a tunnel: 856
    // KiB per connection, held for good, after each of 500 connections had carried 4 MiB.
    void trim(int64_t now, int64_t quiet_secs = 5);
    // The accept again, once one that ran out of descriptors may succeed.
    void resume_accept();

    size_t size() const { return m_conns.size(); }
    bool empty() const { return m_conns.empty(); }
    // Stopped, and nothing of it is left in the ring: a server made for a while (FTP's passive port) may be freed.
    bool quiet() const
    {
        return m_stopped && m_conns.empty() && m_closing.empty() && !m_accept_pending && !m_accept6_pending;
    }
    template <class F>
    void for_each(F&& f) const
    {
        for (const auto& [id, c] : m_conns)
            f(c);
    }

private:
    void arm_accept();
    void arm_accept6();
    void accept_done(struct io_uring_cqe* cqe, bool v6 = false);
    // A connection's state made and counted for a descriptor that is this server's now: null (and it closed) when its
    // TLS session could not be made.
    std::shared_ptr<server_conn> open_conn(int fd);
    // A connection the runtime's limits turned away, opened for answers_refusal(); false when it is closed unanswered.
    bool answer_refusal(int fd);
    bool bind_one(int family, const sockaddr* a, socklen_t len, uint16_t port, bool shared, int& out, std::string& why);
    std::shared_ptr<server_conn> conn_of(io_request* req);
    // The buffer ring, set up before the first connection so its pages are not counted against one.
    void ensure_ring();
    void arm_read(const std::shared_ptr<server_conn>& c);
    // Whether a read would be asked for now: not while an answer waits, the client owes reading, or the last answer
    // closes the connection.
    bool wants_read(const server_conn& c) const;
    // Whether a waiting connection holds as much beside its requests as it may (conn_hooks::waiting_read_max).
    bool waiting_full(const server_conn& c) const;
    // A waiting connection's next read armed, when its runtime reads beside its requests and the bound has room.
    void read_beside(const std::shared_ptr<server_conn>& c);
    // The far side wrote its last.
    void ended(const std::shared_ptr<server_conn>& c);
    void read_done(const std::shared_ptr<server_conn>& c, struct io_uring_cqe* cqe);
    void write_done(const std::shared_ptr<server_conn>& c, int res);
    void connect_done(const std::shared_ptr<server_conn>& c, int res);
    // Ciphertext read: the handshake taken a step, what it decrypts appended as the plain read would be; false when
    // the connection must end.
    bool tls_in(const std::shared_ptr<server_conn>& c, const char* p, size_t n);
    // `out` encrypted onto `tls_out`, with whatever records the handshake left.
    void tls_seal(server_conn& c);
    // What a TLS connection sends next made ready: sealed, the key handed over, or left as it is for the kernel;
    // false when nothing is to be sent now (the connection closed, or a poll waits for room).
    bool tls_ready(const std::shared_ptr<server_conn>& c);
    // OpenSSL's own records under kernel TLS sent, and a key that is due put on the socket; false as tls_ready is.
    bool kernel_steps(const std::shared_ptr<server_conn>& c);
    // After serve(): the next read, unless the connection waits, closes, or owes its client too much.
    void after_serve(const std::shared_ptr<server_conn>& c);
    // The runtime's serve(), then what it left sent and the next read armed.
    void serve(const std::shared_ptr<server_conn>& c);
    // A bounded server's connection after serve() saw `had` bytes: when the request now at its front began.
    void front_moved(server_conn& c, size_t had) const;
    // `c`'s unanswered input counted into the sum, and past the bound the slowest connection closed, or `c` itself.
    void count_unfinished(const std::shared_ptr<server_conn>& c);
    // Whether the request at the front has taken longer to arrive than its bytes allow.
    bool overdue(const server_conn& c, int64_t now) const;
    // The most connections one address may have before their first head is whole: a sixteenth of the server's, and
    // 64 at least, which a burst of new connections from one proxy stays under.
    size_t per_address_cap() const;
    // `c` has finished a head, or goes, and is counted against its address no longer.
    void uncount_address(server_conn& c);
    // A connection that is not kept alive, its last answer sent by a direct send() and closed in this turn, so the FIN
    // leaves before the client's and the TIME-WAIT is this side's; false, and nothing done, unless nothing is in flight.
    bool finish_now(const std::shared_ptr<server_conn>& c);
    // The connection let go of by the ring at last: nothing of it is in flight any more.
    void forget_if_idle(const std::shared_ptr<server_conn>& c);

    event_loop& m_loop;
    io_handler* m_owner;
    runtime_instance& m_rt;
    const tls_context* m_tls{nullptr};
    std::shared_ptr<socketley::net::name_gate> m_gate;
    bool m_ktls{false};
    // Descriptors given away that the ring still held: let go of on a later turn.
    std::vector<int> m_given;
    size_t m_ktls_min{64u << 10};
    conn_hooks& m_hooks;
#ifdef SOCKETLEY_INVARIANTS
    void check_live(const server_conn& c) const;
#endif
    size_t m_max_conns;
    // Connections open only to be told they were refused, at most refusing_max at once past which they close unanswered.
    size_t m_refusing{0};
    static constexpr size_t refusing_max = 64;
    bool m_bounded{false};
    size_t m_unfinished_max{unfinished_default};
    size_t m_unfinished{0};
    // What the connections hold beside their requests (in_side) as last counted, against waiting_read_total.
    size_t m_beside{0};
    void count_beside(server_conn& c)
    {
        m_beside = m_beside - c.beside_counted + (c.dead ? 0 : c.in_side.size());
        c.beside_counted = c.dead ? 0 : c.in_side.size();
    }
    // The connections each address holds, this machine's own aside.
    std::unordered_map<std::string, uint32_t> m_per_address;

    int m_listen_fd{-1};
    // A dial's refusal of --congestion was said, which a runtime with no listener says once.
    bool m_congestion_said{false};
    std::string m_unix_path;
    io_request m_accept_req{};
    bool m_accept_pending{false};
    // The IPv6 listener beside the IPv4 one, for a runtime without --bind.
    int m_listen6_fd{-1};
    bool m_freebind{false};
    io_request m_accept6_req{};
    bool m_accept6_pending{false};
    // The last accept failed for want of descriptors and none is armed.
    bool m_accept_starved{false};
    bool m_accept_started{false};   // start_accepting was called: no accept is armed before it
    bool m_stopped{false};
    socketley::ring_reader m_reads;
    bool m_ring_asked{false};
    std::unordered_map<uint64_t, std::shared_ptr<server_conn>> m_conns;
    // Let go, and still owed a read or a write by the ring.
    std::vector<std::shared_ptr<server_conn>> m_closing;
    uint64_t m_next_id{1};
};

}   // namespace socketley::http
