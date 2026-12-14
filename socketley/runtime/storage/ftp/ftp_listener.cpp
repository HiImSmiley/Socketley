#include "ftp_listener.h"
#include "../../../shared/util/string_fill.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <list>
#include <utility>

#include "ftp_codec.h"
#include "../../../shared/crypto/tls_context.h"
#include "../../../shared/http/conn_server.h"
#include "../../../shared/net/peer_address.h"
#include "../../../shared/storage/fs_names.h"
#include "../../../shared/util/logging.h"
#include "../../../shared/util/wall_clock.h"

namespace socketley::storage::ftp
{

namespace
{

std::string peer_text(const sockaddr_storage& ss)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET)
    {
        const auto* a = reinterpret_cast<const sockaddr_in*>(&ss);
        ::inet_ntop(AF_INET, &a->sin_addr, buf, sizeof buf);
        return std::string(buf) + ":" + std::to_string(ntohs(a->sin_port));
    }
    if (ss.ss_family == AF_INET6)
    {
        const auto* a = reinterpret_cast<const sockaddr_in6*>(&ss);
        ::inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf);
        return "[" + std::string(buf) + "]:" + std::to_string(ntohs(a->sin6_port));
    }
    return "local";
}

// Whether two addresses are the same host, whatever their ports (an IPv4 one and its mapped IPv6 form alike).
bool same_host(const sockaddr_storage& a, const sockaddr_storage& b)
{
    const auto v4 = [](const sockaddr_storage& s, in_addr& out)
    {
        if (s.ss_family == AF_INET)
        {
            out = reinterpret_cast<const sockaddr_in*>(&s)->sin_addr;
            return true;
        }
        const auto* six = reinterpret_cast<const sockaddr_in6*>(&s);
        if (s.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&six->sin6_addr))
        {
            std::memcpy(&out, six->sin6_addr.s6_addr + 12, 4);
            return true;
        }
        return false;
    };
    in_addr x{}, y{};
    if (v4(a, x) && v4(b, y))
        return x.s_addr == y.s_addr;
    if (a.ss_family == AF_INET6 && b.ss_family == AF_INET6)
        return std::memcmp(&reinterpret_cast<const sockaddr_in6*>(&a)->sin6_addr,
                           &reinterpret_cast<const sockaddr_in6*>(&b)->sin6_addr, sizeof(in6_addr)) == 0;
    return false;
}

uint16_t port_of(const sockaddr_storage& s)
{
    if (s.ss_family == AF_INET)
        return ntohs(reinterpret_cast<const sockaddr_in*>(&s)->sin_port);
    if (s.ss_family == AF_INET6)
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&s)->sin6_port);
    return 0;
}

std::string host_text(const sockaddr_storage& s)
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (s.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(&s)->sin_addr, buf, sizeof buf);
    else if (s.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&s)->sin6_addr, buf, sizeof buf);
    return buf;
}

// A control connection's token, which every session ticket it is given carries, so a data connection proves it
// resumes that session and no other.
using token = std::array<unsigned char, 16>;

int token_index()
{
    static const int index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr,
                                                  [](void*, void* p, CRYPTO_EX_DATA*, int, long, void*)
    {
        delete static_cast<token*>(p);
    });
    return index;
}

void set_token(SSL* ssl, const token& t)
{
    delete static_cast<token*>(SSL_get_ex_data(ssl, token_index()));
    SSL_set_ex_data(ssl, token_index(), new token(t));
}

int ticket_made(SSL* s, void*)
{
    const auto* t = static_cast<const token*>(SSL_get_ex_data(s, token_index()));
    SSL_SESSION* sess = SSL_get0_session(s);
    if (t && sess)
        SSL_SESSION_set1_ticket_appdata(sess, t->data(), t->size());
    return 1;
}

SSL_TICKET_RETURN ticket_read(SSL*, SSL_SESSION*, const unsigned char*, size_t, SSL_TICKET_STATUS status, void*)
{
    switch (status)
    {
        case SSL_TICKET_SUCCESS:       return SSL_TICKET_RETURN_USE;
        case SSL_TICKET_SUCCESS_RENEW: return SSL_TICKET_RETURN_USE_RENEW;
        case SSL_TICKET_EMPTY:
        case SSL_TICKET_NO_DECRYPT:    return SSL_TICKET_RETURN_IGNORE_RENEW;
        default:                       return SSL_TICKET_RETURN_ABORT;
    }
}

// Whether a data connection's TLS resumed the session of the control connection that holds `t`.
bool resumes(SSL* ssl, const token& t)
{
    if (!ssl || SSL_session_reused(ssl) != 1)
        return false;
    SSL_SESSION* sess = SSL_get0_session(ssl);
    void* data = nullptr;
    size_t len = 0;
    if (!sess || SSL_SESSION_get0_ticket_appdata(sess, &data, &len) != 1 || len != t.size())
        return false;
    return CRYPTO_memcmp(data, t.data(), t.size()) == 0;
}

int reply_of(fs::fs_err e)
{
    switch (e)
    {
        case fs::fs_err::sharing:
        case fs::fs_err::lock_conflict:
        case fs::fs_err::breaking:
        case fs::fs_err::busy:
        case fs::fs_err::delete_pending: return 450;
        case fs::fs_err::name_invalid:
        case fs::fs_err::too_long:
        case fs::fs_err::cross_share:   return 553;
        case fs::fs_err::no_space:
        case fs::fs_err::quota:
        case fs::fs_err::too_large:     return 552;
        case fs::fs_err::io:
        case fs::fs_err::conflict:      return 451;
        default:                        return 550;
    }
}

std::string text_of(fs::fs_err e)
{
    switch (e)
    {
        case fs::fs_err::not_found:     return "No such file or folder.";
        case fs::fs_err::exists:        return "It is there already.";
        case fs::fs_err::not_dir:       return "Not a folder.";
        case fs::fs_err::is_dir:        return "It is a folder.";
        case fs::fs_err::not_empty:     return "The folder is not empty.";
        case fs::fs_err::access:
        case fs::fs_err::read_only:     return "Permission denied.";
        case fs::fs_err::sharing:
        case fs::fs_err::lock_conflict:
        case fs::fs_err::breaking:
        case fs::fs_err::busy:          return "The file is in use; try again.";
        case fs::fs_err::name_invalid:  return "Not a name this share takes.";
        case fs::fs_err::too_long:      return "The name is too long.";
        case fs::fs_err::no_space:
        case fs::fs_err::quota:         return "The share has no room for it.";
        case fs::fs_err::too_large:     return "The file is larger than this server keeps.";
        case fs::fs_err::conflict:      return "Another client changed the file meanwhile; nothing was written.";
        case fs::fs_err::cross_share:   return "Not across shares.";
        case fs::fs_err::virus:         return "The file was refused by the virus scanner.";
        default:                        return std::string("The store could not (") + fs::name_of(e) + ").";
    }
}

// The ASCII-lowercase form, for matching a share's name.
std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + 32);
    return o;
}

std::string ftp_quoted(std::string_view path)
{
    // RFC 959 appendix II: a quote in the name doubled.
    std::string o = "\"";
    for (const char c : path)
    {
        o += c;
        if (c == '"')
            o += '"';
    }
    return o + "\"";
}

constexpr size_t read_piece = 256u << 10;
constexpr size_t out_window = 4u << 20;
constexpr size_t max_listing = 100000;
constexpr int64_t data_wait_secs = 60;
constexpr int max_failures = 5;
// A control connection that is not signed in ends after this long: at its start, and after a session of it ended.
constexpr int64_t signin_secs = 60;

}   // namespace

struct transfer
{
    enum class kind : uint8_t { retr, stor, appe, list, nlst, mlsd } k{kind::retr};
    fs::share share;
    std::string key;
    // A listing's whole text, sent once the data connection is there.
    std::string listing;
    // Down: the next offset read and the end; up: the next offset written.
    uint64_t pos{0}, end{0};
    std::shared_ptr<fs::handle> handle;
    std::shared_ptr<fs::staging> staging;
    bool reading{false};
    bool queued_all{false};
    int writes{0};
    bool eof{false};
    bool failed{false};
    bool done{false};
    int64_t asked{0};
    // An upload's data connection that ended by TLS's close_notify while bytes of it were still to be written: kept
    // for them (its `in`), since nothing else holds it once it closed.
    std::shared_ptr<http::server_conn> ended;
    bool down() const { return k != kind::stor && k != kind::appe; }
};

struct ctl;

struct dat : http::server_conn
{
    std::weak_ptr<ctl> owner;
    http::conn_server* srv{nullptr};
    // Connected, its TLS proven where it speaks TLS: bytes may flow.
    bool ready{false};
    bool tls{false};
};

struct data_side;

struct ctl : http::server_conn
{
    http::conn_server* srv{nullptr};
    bool implicit{false};
    std::string peer_s;
    bool in_serve{false};
    // A command waiting on the store: the next is not taken until it is answered.
    bool busy{false};
    bool auth_owed{false};
    // Sign-in.
    std::string user;
    bool user_given{false};
    bool signed_in{false};
    // Since when it is not signed in (seconds), which bounds how long it may stay so.
    int64_t unsigned_since{0};
    fs::who who;
    std::vector<fs::share> shares;
    int64_t shares_at{0};
    int failures{0};
    // State.
    std::string cwd{"/"};
    std::string rnfr;
    uint64_t rest{0};
    bool prot_p{false};
    bool pbsz{false};
    bool epsv_all{false};
    token tok{};
    // The data connection to come: a passive port's side, or the address PORT named.
    data_side* pasv{nullptr};
    bool active{false};
    sockaddr_storage active_to{};
    std::weak_ptr<dat> data;
    std::shared_ptr<transfer> xfer;
    std::weak_ptr<ctl> self;
    bool tls_on() const { return ssl != nullptr; }
};

struct listener::impl
{
    impl(listener& l, event_loop& loop, runtime_instance& rt, fs::backing& store, ftp_config cfg, size_t max_conns,
         const tls_context* tls);

    // ─── The control ports ──────────────────────────────────────────────────
    struct control_side : http::conn_hooks
    {
        impl& L;
        bool implicit;
        http::conn_server srv;
        control_side(impl& l, bool imp, size_t max_conns)
            : L(l), implicit(imp), srv(l.loop, &l.owner, l.rt, *this, max_conns) {}
        std::shared_ptr<http::server_conn> make_conn() override { return std::make_shared<ctl>(); }
        void accepted(const std::shared_ptr<http::server_conn>& c) override { L.ctl_accepted(*this, c); }
        void serve(const std::shared_ptr<http::server_conn>& c) override { L.ctl_serve(std::static_pointer_cast<ctl>(c)); }
        bool written(const std::shared_ptr<http::server_conn>& c) override
        {
            L.ctl_written(std::static_pointer_cast<ctl>(c));
            return false;
        }
        void closing(const std::shared_ptr<http::server_conn>& c) override { L.ctl_closing(std::static_pointer_cast<ctl>(c)); }
        bool exchange_of(const http::server_conn& c, bool& half_closed, bool& answer_owed) const override
        {
            const auto& x = static_cast<const ctl&>(c);
            half_closed = c.read_eof || c.eof_seen;
            // A transfer under way owes its 226 too: the control is not busy meanwhile, which takes ABOR and STAT.
            answer_owed = x.busy || x.xfer;
            return true;
        }
    };

    // ─── Data connections: a passive port's, or those PORT dials ────────────
    struct data_side_base : http::conn_hooks
    {
        impl& L;
        http::conn_server srv;
        data_side_base(impl& l) : L(l), srv(l.loop, &l.owner, l.rt, *this, 4) {}
        std::shared_ptr<http::server_conn> make_conn() override
        {
            auto d = std::make_shared<dat>();
            d->srv = &srv;
            return d;
        }
        void serve(const std::shared_ptr<http::server_conn>& c) override { L.dat_serve(std::static_pointer_cast<dat>(c)); }
        void wrote(const std::shared_ptr<http::server_conn>& c, size_t) override { L.pump(std::static_pointer_cast<dat>(c)); }
        bool written(const std::shared_ptr<http::server_conn>& c) override
        {
            L.pump(std::static_pointer_cast<dat>(c));
            return false;
        }
        bool keeps_open(const http::server_conn& c) const override
        {
            return static_cast<const dat&>(c).ready && c.keep_alive;
        }
        bool read_ended(const std::shared_ptr<http::server_conn>& c) override { return L.dat_ended(std::static_pointer_cast<dat>(c)); }
        void closing(const std::shared_ptr<http::server_conn>& c) override { L.dat_closing(std::static_pointer_cast<dat>(c)); }
    };
    struct data_side_passive;
    struct data_side_active : data_side_base
    {
        using data_side_base::data_side_base;
        void connected(const std::shared_ptr<http::server_conn>& c, int res) override
        {
            L.dat_connected(std::static_pointer_cast<dat>(c), res);
        }
    };

    listener& owner;
    event_loop& loop;
    runtime_instance& rt;
    fs::backing& store;
    ftp_config cfg;
    size_t max_conns;
    const tls_context* tls;
    std::function<void()> on_accept;
    std::shared_ptr<bool> alive{std::make_shared<bool>(true)};
    std::list<std::unique_ptr<control_side>> controls;
    std::unique_ptr<data_side_active> dialer;
    std::list<std::unique_ptr<data_side>> passives;
    bool stopped{false};

    // ─── Control ────────────────────────────────────────────────────────────
    void ctl_accepted(control_side& side, const std::shared_ptr<http::server_conn>& sc);
    void ctl_serve(const std::shared_ptr<ctl>& c);
    void ctl_written(const std::shared_ptr<ctl>& c);
    void ctl_closing(const std::shared_ptr<ctl>& c);
    void say(const std::shared_ptr<ctl>& c, std::string text);
    void say(const std::shared_ptr<ctl>& c, int code, std::string_view text) { say(c, reply(code, text)); }
    // A command that waited on the store answered: the next is taken.
    void done_waiting(const std::shared_ptr<ctl>& c);
    void run_command(const std::shared_ptr<ctl>& c, const ftp::command& q);
    void sign_in(const std::shared_ptr<ctl>& c, std::string password);
    void sign_out(ctl& c);
    void auth_tls(const std::shared_ptr<ctl>& c);
    const std::vector<fs::share>& shares_of(ctl& c);
    // Whether a share's files may go over a connection without TLS: a guest's, or one whose `from` placed the client.
    static bool plain_ok(const fs::share& s) { return s.guest_ok || s.from_named; }

    // ─── Places ─────────────────────────────────────────────────────────────
    struct place
    {
        bool root{false};
        bool share_root{false};
        fs::share share;
        std::string key;
        std::string path;
    };
    // An absolute path as the share and key it names; false with an FTP reply when it names none.
    bool place_of(ctl& c, const std::string& abs, place& p, int& code, std::string& why);
    // What a place is: its node, a share's root a folder; a missing name looked up again ignoring case.
    void stat_place(const std::shared_ptr<ctl>& c, place p, std::function<void(place, fs::node)> cb);
    // The command's path argument made absolute and placed, or an answer said and false.
    bool arg_place(const std::shared_ptr<ctl>& c, std::string_view arg, place& p);
    fs::who who_of(const ctl& c) const { return c.who; }

    // ─── Commands that move data ────────────────────────────────────────────
    void do_list(const std::shared_ptr<ctl>& c, transfer::kind k, std::string arg);
    void do_retr(const std::shared_ptr<ctl>& c, std::string arg);
    void do_stor(const std::shared_ptr<ctl>& c, std::string arg, bool append);
    void do_mlst(const std::shared_ptr<ctl>& c, std::string arg);
    void do_pasv(const std::shared_ptr<ctl>& c, bool extended);
    void do_port(const std::shared_ptr<ctl>& c, const sockaddr_storage& to);
    // A transfer begun: 150 said, the data connection awaited (accepted or dialled) and then fed.
    void begin(const std::shared_ptr<ctl>& c, std::shared_ptr<transfer> x);
    void end_transfer(const std::shared_ptr<ctl>& c, int code, std::string_view text);
    void abort_transfer(const std::shared_ptr<ctl>& c, bool told);
    void release(transfer& x);
    void drop_pasv(ctl& c);

    // ─── Data ───────────────────────────────────────────────────────────────
    void dat_accepted(data_side& side, const std::shared_ptr<dat>& d);
    void dat_connected(const std::shared_ptr<dat>& d, int res);
    // The connection is there and its TLS (when asked) proven: the transfer goes.
    void dat_ready(const std::shared_ptr<dat>& d);
    void dat_serve(const std::shared_ptr<dat>& d);
    bool dat_ended(const std::shared_ptr<dat>& d);
    void dat_closing(const std::shared_ptr<dat>& d);
    void pump(const std::shared_ptr<dat>& d);
    void take_upload(const std::shared_ptr<dat>& d);
    void finish_upload(const std::shared_ptr<ctl>& c);
};

struct data_side : listener::impl::data_side_base
{
    std::weak_ptr<ctl> owner;
    uint16_t port{0};
    sockaddr_storage local{};
    std::shared_ptr<dat> conn;
    bool stopping{false};
    data_side(listener::impl& l) : data_side_base(l) {}
    void accepted(const std::shared_ptr<http::server_conn>& c) override
    {
        L.dat_accepted(*this, std::static_pointer_cast<dat>(c));
    }
};

listener::impl::impl(listener& l, event_loop& lp, runtime_instance& r, fs::backing& s, ftp_config c, size_t mc,
                     const tls_context* t)
    : owner(l), loop(lp), rt(r), store(s), cfg(c), max_conns(mc), tls(t)
{
    dialer = std::make_unique<data_side_active>(*this);
    if (tls && tls->native())
        SSL_CTX_set_session_ticket_cb(tls->native(), ticket_made, ticket_read, nullptr);
}

// ─── Control ────────────────────────────────────────────────────────────────

void listener::impl::ctl_accepted(control_side& side, const std::shared_ptr<http::server_conn>& sc)
{
    auto c = std::static_pointer_cast<ctl>(sc);
    c->srv = &side.srv;
    c->implicit = side.implicit;
    c->self = c;
    c->peer_s = peer_text(c->peer);
    c->who.address = c->peer_s;
    c->who.protocol = "ftp";
    if (RAND_bytes(c->tok.data(), static_cast<int>(c->tok.size())) != 1)
    {
        side.srv.close_conn(sc);
        return;
    }
    if (c->ssl)
        set_token(c->ssl, c->tok);
    if (on_accept)
        on_accept();
    c->unsigned_since = socketley::wall::now_sec_coarse();
    say(c, 220, "socketley FTP ready.");
}

void listener::impl::say(const std::shared_ptr<ctl>& c, std::string text)
{
    if (c->dead)
        return;
    c->queue_out(std::move(text));
    if (!c->in_serve)
        c->srv->flush(c);
}

void listener::impl::done_waiting(const std::shared_ptr<ctl>& c)
{
    if (c->dead)
        return;
    c->busy = false;
    // Answered within serve(), whose loop takes the next command and whose flush sends this.
    if (c->in_serve)
        return;
    if (c->waiting)
        c->srv->resume(c);
    else
        c->srv->flush(c);
}

void listener::impl::ctl_written(const std::shared_ptr<ctl>& c)
{
    if (c->auth_owed && c->unsent() == 0)
    {
        c->auth_owed = false;
        auth_tls(c);
    }
}

void listener::impl::ctl_closing(const std::shared_ptr<ctl>& c)
{
    abort_transfer(c, true);
    drop_pasv(*c);
}

void listener::impl::ctl_serve(const std::shared_ptr<ctl>& c)
{
    if (c->dead)
        return;
    c->in_serve = true;
    while (!c->busy && !c->auth_owed && http::conn_server::takes_more(*c))
    {
        const std::string_view in = c->in.view();
        const size_t nl = in.find('\n');
        if (nl == std::string_view::npos)
        {
            if (in.size() > max_line)
            {
                say(c, 500, "The line is too long.");
                c->keep_alive = false;
                c->in.clear();
            }
            break;
        }
        std::string_view line = in.substr(0, nl);
        // Telnet's Interrupt Process and Synch before an ABOR (RFC 959 4.1.3), which some clients still send.
        while (line.size() >= 2 && static_cast<uint8_t>(line[0]) == 0xFF &&
               (static_cast<uint8_t>(line[1]) == 0xF4 || static_cast<uint8_t>(line[1]) == 0xF2))
            line.remove_prefix(2);
        if (!line.empty() && static_cast<uint8_t>(line[0]) == 0xF2)
            line.remove_prefix(1);
        ftp::command q;
        const bool parsed = parse_command(line, q);
        // While a transfer goes, only what may come during one is taken; the rest waits for it to end.
        if (parsed && c->xfer && q.verb != "ABOR" && q.verb != "STAT" && q.verb != "NOOP" && q.verb != "QUIT")
        {
            c->waiting = true;
            break;
        }
        c->in.consume(nl + 1);
        if (!parsed)
        {
            say(c, 500, "Not a command.");
            continue;
        }
        run_command(c, q);
        if (c->dead)
            break;
        if (c->busy)
            c->waiting = true;
    }
    c->in_serve = false;
    // An AUTH read in this loop, with nothing before it still to send: no write will end to begin it, so it begins
    // here, the ClientHello behind it in `in` going to the handshake.
    if (c->auth_owed && !c->dead && c->unsent() == 0)
    {
        c->auth_owed = false;
        auth_tls(c);
    }
}

const std::vector<fs::share>& listener::impl::shares_of(ctl& c)
{
    const int64_t now = socketley::wall::now_ms_coarse();
    if (!c.shares_at || now - c.shares_at >= 1000)
    {
        c.shares = store.shares(c.who);
        // Without TLS, only what may go in the clear.
        if (!c.tls_on())
            std::erase_if(c.shares, [](const fs::share& s) { return !plain_ok(s); });
        c.shares_at = now;
    }
    return c.shares;
}

void listener::impl::auth_tls(const std::shared_ptr<ctl>& c)
{
    if (!c->srv->start_tls(c, *tls, reply(234, "AUTH TLS: go on with the handshake.")))
    {
        say(c, 431, "TLS could not be begun.");
        return;
    }
    set_token(c->ssl, c->tok);
    // RFC 4217 4: a sign-in before the handshake is forgotten.
    c->user.clear();
    c->user_given = false;
    sign_out(*c);
    c->shares_at = 0;
    c->prot_p = false;
    c->pbsz = false;
}

void listener::impl::sign_out(ctl& c)
{
    // The minute to sign in begins where a session ends, never anew at each USER of a connection without one.
    if (c.signed_in)
        c.unsigned_since = socketley::wall::now_sec_coarse();
    c.signed_in = false;
}

void listener::impl::sign_in(const std::shared_ptr<ctl>& c, std::string password)
{
    const std::string name = c->user;
    const std::string lname = lower(name);
    // A guest, with --anonymous: any password (by custom an address).
    if (cfg.guests && (lname == "anonymous" || lname == "ftp"))
    {
        OPENSSL_cleanse(password.data(), password.size());
        c->who.user.clear();
        c->who.guest = true;
        c->signed_in = true;
        c->shares_at = 0;
        say(c, 230, "Signed in as a guest.");
        return;
    }
    // A password in the clear is taken only from this machine or a private network.
    sockaddr_storage p = c->peer;
    if (!c->tls_on() && is_public_address(reinterpret_cast<const sockaddr*>(&p)))
    {
        OPENSSL_cleanse(password.data(), password.size());
        say(c, 530, "Sign in over TLS: AUTH TLS first, or connect to the FTPS port.");
        return;
    }
    fs::who w = c->who;
    w.user = name;
    c->busy = true;
    auto alive_l = alive;
    std::weak_ptr<ctl> weak = c;
    store.may_sign_in(w, [this, alive_l, weak, w, password = std::move(password)](int64_t barred) mutable
    {
        auto c = weak.lock();
        if (!*alive_l || !c || c->dead)
        {
            OPENSSL_cleanse(password.data(), password.size());
            return;
        }
        if (barred != 0)
        {
            OPENSSL_cleanse(password.data(), password.size());
            say(c, 421, "Too many failed sign-ins from this address; try again later.");
            c->keep_alive = false;
            done_waiting(c);
            return;
        }
        store.check_password(w, w.user, std::move(password), [this, alive_l, weak, w](fs::ntlm_check got)
        {
            auto c = weak.lock();
            if (!*alive_l || !c || c->dead)
                return;
            store.signed_in(w, got.ok);
            if (!got.ok)
            {
                if (++c->failures >= max_failures)
                    c->keep_alive = false;
                say(c, 530, "Sign-in refused.");
                done_waiting(c);
                return;
            }
            fs::who who = w;
            who.guest = false;
            // A drive password of the idp signs in as the user of the account's name.
            if (!got.username.empty())
                who.user = got.username;
            who.account = got.account;
            who.sid = got.sid;
            who.issued_ms = got.issued_ms;
            const auto finish = [this, weak, who](bool ok)
            {
                auto c = weak.lock();
                if (!c || c->dead)
                    return;
                if (!ok)
                {
                    say(c, 530, "Sign-in refused by the runtime's script.");
                    done_waiting(c);
                    return;
                }
                c->who = who;
                c->signed_in = true;
                c->shares_at = 0;
                say(c, 230, "Signed in.");
                done_waiting(c);
            };
            if (store.hooks_sessions())
                store.admit_session(who, finish);
            else
                finish(true);
        });
    });
}

bool listener::impl::place_of(ctl& c, const std::string& abs, place& p, int& code, std::string& why)
{
    p = {};
    p.path = abs;
    if (abs == "/")
    {
        p.root = true;
        return true;
    }
    const size_t slash = abs.find('/', 1);
    const std::string name = abs.substr(1, slash == std::string::npos ? std::string::npos : slash - 1);
    const auto& all = shares_of(c);
    const auto s = std::find_if(all.begin(), all.end(), [&name](const fs::share& x) { return lower(x.name) == lower(name); });
    if (s == all.end())
    {
        code = 550;
        why = "No such share.";
        return false;
    }
    p.share = *s;
    const std::string rest = slash == std::string::npos ? std::string() : abs.substr(slash + 1);
    if (rest.empty())
    {
        p.share_root = true;
        p.key = s->prefix;
        return true;
    }
    if (const fs::fs_err e = fs::path_to_key(rest, '/', s->prefix, false, p.key); e != fs::fs_err::ok)
    {
        code = reply_of(e);
        why = text_of(e);
        return false;
    }
    return true;
}

bool listener::impl::arg_place(const std::shared_ptr<ctl>& c, std::string_view arg, place& p)
{
    std::string abs;
    if (!resolve_path(c->cwd, arg, abs))
    {
        say(c, 553, "Not a path.");
        return false;
    }
    int code = 550;
    std::string why;
    if (!place_of(*c, abs, p, code, why))
    {
        say(c, code, why);
        return false;
    }
    return true;
}

void listener::impl::stat_place(const std::shared_ptr<ctl>& c, place p, std::function<void(place, fs::node)> cb)
{
    if (p.root || p.share_root)
    {
        fs::node n;
        n.err = fs::fs_err::ok;
        n.directory = true;
        cb(std::move(p), n);
        return;
    }
    auto alive_l = alive;
    std::weak_ptr<ctl> weak = c;
    const fs::who w = c->who;
    store.stat(w, p.share, p.key, [this, alive_l, weak, w, p, cb](fs::node n) mutable
    {
        auto c = weak.lock();
        if (!*alive_l || !c || c->dead)
            return;
        if (n.err != fs::fs_err::not_found || p.share.case_sensitive)
        {
            cb(std::move(p), std::move(n));
            return;
        }
        store.resolve(w, p.share, p.key, [this, alive_l, weak, w, p, n, cb](std::string key) mutable
        {
            auto c = weak.lock();
            if (!*alive_l || !c || c->dead)
                return;
            if (key == p.key)
            {
                cb(std::move(p), std::move(n));
                return;
            }
            p.key = std::move(key);
            store.stat(w, p.share, p.key, [alive_l, weak, p, cb](fs::node n2) mutable
            {
                auto c = weak.lock();
                if (*alive_l && c && !c->dead)
                    cb(std::move(p), std::move(n2));
            });
        });
    });
}

void listener::impl::run_command(const std::shared_ptr<ctl>& c, const ftp::command& q)
{
    const std::string& v = q.verb;
    const std::string& a = q.arg;
    // Before a sign-in, only what a sign-in needs.
    static const char* const open_verbs[] = {"USER", "PASS", "AUTH", "PBSZ", "PROT", "FEAT", "OPTS", "SYST", "NOOP",
                                             "QUIT", "HELP", "CCC", "ABOR", "STAT"};
    const bool open_verb = std::any_of(std::begin(open_verbs), std::end(open_verbs), [&v](const char* x) { return v == x; });
    if (!c->signed_in && !open_verb)
    {
        say(c, 530, "Sign in first.");
        return;
    }
    if (v == "USER")
    {
        if (a.empty() || a.size() > 256)
        {
            say(c, 501, "USER takes a name.");
            return;
        }
        c->user = a;
        c->user_given = true;
        sign_out(*c);
        const std::string l = lower(a);
        say(c, 331, cfg.guests && (l == "anonymous" || l == "ftp") ? "Guest sign-in: any password." : "Password, please.");
        return;
    }
    if (v == "PASS")
    {
        if (!c->user_given)
        {
            say(c, 503, "USER first.");
            return;
        }
        if (c->signed_in)
        {
            say(c, 230, "Signed in already.");
            return;
        }
        sign_in(c, a);
        return;
    }
    if (v == "AUTH")
    {
        const std::string m = lower(a);
        if (!tls)
        {
            say(c, 534, "This server has no TLS certificate.");
            return;
        }
        if (c->tls_on())
        {
            say(c, 503, "TLS is on already.");
            return;
        }
        if (m != "tls" && m != "ssl" && m != "tls-c")
        {
            say(c, 504, "AUTH takes TLS.");
            return;
        }
        // The 234 goes out alone, after everything before it, and the handshake follows it.
        if (c->unsent() != 0 || c->in_serve)
        {
            c->auth_owed = true;
            if (c->unsent() == 0)
                c->srv->flush(c);
            return;
        }
        auth_tls(c);
        return;
    }
    if (v == "PBSZ")
    {
        if (!c->tls_on())
        {
            say(c, 503, "AUTH TLS first.");
            return;
        }
        c->pbsz = true;
        say(c, 200, "PBSZ=0");
        return;
    }
    if (v == "PROT")
    {
        const std::string m = lower(a);
        if (!c->tls_on() || !c->pbsz)
        {
            say(c, 503, "PBSZ after AUTH TLS first.");
            return;
        }
        if (m == "p" || m == "c")
        {
            c->prot_p = m == "p";
            say(c, 200, c->prot_p ? "Data connections are TLS." : "Data connections are in the clear.");
            return;
        }
        say(c, 536, "PROT takes P or C.");
        return;
    }
    if (v == "CCC")
    {
        say(c, 534, "The control connection stays TLS.");
        return;
    }
    if (v == "FEAT")
    {
        std::string f = "Features:\n";
        if (tls)
            f += "AUTH TLS\nPBSZ\nPROT\n";
        f += "EPRT\nEPSV\nMDTM\nMFMT\nMLST type*;size*;modify*;perm*;\nREST STREAM\nSIZE\nTVFS\nUTF8\nEnd";
        say(c, 211, f);
        return;
    }
    if (v == "OPTS")
    {
        const std::string m = lower(a);
        if (m == "utf8 on" || m == "utf8")
            say(c, 200, "UTF8 is always on.");
        else if (m.starts_with("mlst"))
            say(c, 200, "MLST OPTS type;size;modify;perm;");
        else
            say(c, 501, "No such option.");
        return;
    }
    if (v == "SYST")
    {
        say(c, 215, "UNIX Type: L8");
        return;
    }
    if (v == "NOOP")
    {
        say(c, 200, "OK.");
        return;
    }
    if (v == "HELP")
    {
        say(c, 214, "Commands: USER PASS AUTH PBSZ PROT FEAT OPTS SYST PWD CWD CDUP MKD RMD DELE RNFR RNTO SIZE\n"
                    "MDTM MFMT REST RETR STOR APPE LIST NLST MLSD MLST PASV EPSV PORT EPRT TYPE MODE STRU ABOR STAT\n"
                    "NOOP QUIT\nEnd");
        return;
    }
    if (v == "QUIT")
    {
        say(c, 221, "Goodbye.");
        abort_transfer(c, true);
        c->keep_alive = false;
        return;
    }
    if (v == "ABOR")
    {
        if (c->xfer)
        {
            abort_transfer(c, false);
            say(c, 426, "The transfer was aborted.");
        }
        say(c, 226, "ABOR done.");
        return;
    }
    if (v == "STAT")
    {
        if (!a.empty())
        {
            say(c, 504, "STAT takes no path here; use MLST.");
            return;
        }
        std::string s = "socketley FTP\n";
        s += c->signed_in ? (c->who.guest ? "Signed in as a guest\n" : "Signed in as " + c->who.user + "\n") : "Not signed in\n";
        s += c->tls_on() ? "Control connection: TLS\n" : "Control connection: clear\n";
        s += c->xfer ? "A transfer is under way\n" : "No transfer\n";
        s += "End";
        say(c, 211, s);
        return;
    }
    if (v == "TYPE")
    {
        const std::string m = lower(a);
        if (m == "i" || m == "a" || m == "l 8" || m == "a n")
            say(c, 200, m == "i" || m == "l 8" ? "Type set to I." : "Type set to A (files are sent as they are).");
        else
            say(c, 504, "TYPE takes I or A.");
        return;
    }
    if (v == "MODE")
    {
        say(c, lower(a) == "s" ? 200 : 504, lower(a) == "s" ? "Mode S." : "Only stream mode.");
        return;
    }
    if (v == "STRU")
    {
        say(c, lower(a) == "f" ? 200 : 504, lower(a) == "f" ? "Structure F." : "Only file structure.");
        return;
    }
    if (v == "ALLO")
    {
        say(c, 202, "No need to allocate.");
        return;
    }
    if (v == "SITE")
    {
        say(c, 502, "No SITE commands.");
        return;
    }
    if (v == "PWD" || v == "XPWD")
    {
        say(c, 257, ftp_quoted(c->cwd) + " is the current folder.");
        return;
    }
    if (v == "CWD" || v == "XCWD" || v == "CDUP" || v == "XCUP")
    {
        place p;
        if (!arg_place(c, v == "CDUP" || v == "XCUP" ? std::string_view("..") : std::string_view(a), p))
            return;
        c->busy = true;
        stat_place(c, p, [this, c](place p, fs::node n)
        {
            if (n.err != fs::fs_err::ok || !n.directory)
                say(c, 550, n.err == fs::fs_err::ok ? "Not a folder." : text_of(n.err));
            else
            {
                c->cwd = p.path;
                say(c, 250, "The folder is now " + ftp_quoted(p.path) + ".");
            }
            done_waiting(c);
        });
        return;
    }
    if (v == "REST")
    {
        uint64_t n = 0;
        const auto r = std::from_chars(a.data(), a.data() + a.size(), n);
        if (a.empty() || r.ec != std::errc() || r.ptr != a.data() + a.size())
        {
            say(c, 501, "REST takes an offset.");
            return;
        }
        c->rest = n;
        say(c, 350, "Restarting at " + std::to_string(n) + ".");
        return;
    }
    if (v == "PASV" || v == "EPSV")
    {
        if (v == "EPSV" && lower(a) == "all")
        {
            c->epsv_all = true;
            say(c, 200, "EPSV ALL: only EPSV from here on.");
            return;
        }
        if (v == "PASV" && c->epsv_all)
        {
            say(c, 501, "EPSV ALL was said.");
            return;
        }
        do_pasv(c, v == "EPSV");
        return;
    }
    if (v == "PORT" || v == "EPRT")
    {
        sockaddr_storage to{};
        if (c->epsv_all || !(v == "PORT" ? parse_port(a, to) : parse_eprt(a, to)))
        {
            say(c, 501, c->epsv_all ? "EPSV ALL was said." : "Not an address.");
            return;
        }
        do_port(c, to);
        return;
    }
    if (v == "LIST" || v == "NLST" || v == "MLSD")
    {
        do_list(c, v == "LIST" ? transfer::kind::list : v == "NLST" ? transfer::kind::nlst : transfer::kind::mlsd, a);
        return;
    }
    if (v == "MLST")
    {
        do_mlst(c, a);
        return;
    }
    if (v == "RETR")
    {
        do_retr(c, a);
        return;
    }
    if (v == "STOR" || v == "APPE")
    {
        do_stor(c, a, v == "APPE");
        return;
    }
    // A file's modify time set (draft-somers-ftp-mfxx MFMT, and MDTM with a time before the path as ProFTPD and
    // FileZilla's older uploads send it): FileZilla and WinSCP keep a file's time so, which the next sync compares.
    if (const bool set_form = v == "MDTM" && a.size() > 15 && a[14] == ' ' &&
                              std::all_of(a.begin(), a.begin() + 14, [](char ch) { return ch >= '0' && ch <= '9'; });
        v == "MFMT" || set_form)
    {
        const size_t sp = a.find(' ');
        int64_t ms = 0;
        if (sp == std::string::npos || !parse_mdtm_time(std::string_view(a).substr(0, sp), ms))
        {
            say(c, 501, "MFMT wants a time as YYYYMMDDHHMMSS[.sss], then the path.");
            return;
        }
        const std::string path = a.substr(sp + 1);
        place p;
        if (!arg_place(c, path, p))
            return;
        if (p.root || p.share_root)
        {
            say(c, 550, "Not the shares themselves.");
            return;
        }
        if (p.share.read_only || (c->who.guest && !p.share.guest_writes))
        {
            say(c, 550, "This share is read only.");
            return;
        }
        c->busy = true;
        auto alive_l = alive;
        std::weak_ptr<ctl> weak = c;
        const fs::who w = c->who;
        stat_place(c, p, [this, alive_l, weak, w, ms, path](place q, fs::node n)
        {
            auto c = weak.lock();
            if (!*alive_l || !c)
                return;
            if (n.err != fs::fs_err::ok || n.directory)
            {
                say(c, n.directory ? 550 : reply_of(n.err), n.directory ? "A folder keeps no time here." : text_of(n.err));
                done_waiting(c);
                return;
            }
            store.set_written(w, q.share, q.key, fs::filetime_of_ms_sub(ms), 0, [this, alive_l, weak, ms, path](fs::fs_err e)
            {
                auto c2 = weak.lock();
                if (!*alive_l || !c2)
                    return;
                if (e != fs::fs_err::ok)
                    say(c2, reply_of(e), text_of(e));
                else
                    say(c2, 213, "Modify=" + mdtm_time(ms) + "; " + path);
                done_waiting(c2);
            });
        });
        return;
    }
    if (v == "SIZE" || v == "MDTM")
    {
        place p;
        if (!arg_place(c, a, p))
            return;
        c->busy = true;
        const bool size = v == "SIZE";
        stat_place(c, p, [this, c, size](place, fs::node n)
        {
            if (n.err != fs::fs_err::ok)
                say(c, reply_of(n.err), text_of(n.err));
            else if (n.directory)
                say(c, 550, "It is a folder.");
            else
                say(c, 213, size ? std::to_string(n.size) : mdtm_time(n.mtime_ms));
            done_waiting(c);
        });
        return;
    }
    if (v == "MKD" || v == "XMKD" || v == "RMD" || v == "XRMD" || v == "DELE")
    {
        place p;
        if (!arg_place(c, a, p))
            return;
        if (p.root || p.share_root)
        {
            say(c, 550, "Not the shares themselves.");
            return;
        }
        c->busy = true;
        auto alive_l = alive;
        std::weak_ptr<ctl> weak = c;
        const fs::who w = c->who;
        const auto answered = [this, alive_l, weak](int code, std::string text)
        {
            auto c = weak.lock();
            if (!*alive_l || !c)
                return;
            say(c, code, text);
            done_waiting(c);
        };
        if (v == "MKD" || v == "XMKD")
        {
            store.make_folder(w, p.share, p.key + "/", [answered, path = p.path](fs::fs_err e)
            {
                answered(e == fs::fs_err::ok ? 257 : reply_of(e), e == fs::fs_err::ok ? ftp_quoted(path) + " made." : text_of(e));
            });
            return;
        }
        const bool folder = v != "DELE";
        stat_place(c, p, [this, w, answered, folder](place p, fs::node n)
        {
            if (n.err != fs::fs_err::ok)
            {
                answered(reply_of(n.err), text_of(n.err));
                return;
            }
            if (n.directory != folder)
            {
                answered(550, folder ? "Not a folder; DELE removes a file." : "A folder; RMD removes one.");
                return;
            }
            const auto remove = [this, w, answered, folder, p]()
            {
                store.remove(w, p.share, folder ? p.key + "/" : p.key, false, [answered](fs::fs_err e)
                {
                    answered(e == fs::fs_err::ok ? 250 : reply_of(e), e == fs::fs_err::ok ? "Removed." : text_of(e));
                });
            };
            if (folder || !store.hooks_files())
            {
                remove();
                return;
            }
            fs::backing::file_ask ask;
            ask.key = p.key;
            ask.remove = true;
            store.admit_file(w, p.share, ask, [answered, remove](bool ok)
            {
                if (ok)
                    remove();
                else
                    answered(550, "Refused by the runtime's script.");
            });
        });
        return;
    }
    if (v == "RNFR")
    {
        place p;
        if (!arg_place(c, a, p))
            return;
        if (p.root || p.share_root)
        {
            say(c, 550, "Not the shares themselves.");
            return;
        }
        c->busy = true;
        stat_place(c, p, [this, c](place p, fs::node n)
        {
            if (n.err != fs::fs_err::ok)
                say(c, reply_of(n.err), text_of(n.err));
            else
            {
                c->rnfr = p.path;
                say(c, 350, "Ready for RNTO.");
            }
            done_waiting(c);
        });
        return;
    }
    if (v == "RNTO")
    {
        if (c->rnfr.empty())
        {
            say(c, 503, "RNFR first.");
            return;
        }
        place to;
        const std::string from_path = std::exchange(c->rnfr, {});
        if (!arg_place(c, a, to))
            return;
        place from;
        int code = 550;
        std::string why;
        if (!place_of(*c, from_path, from, code, why))
        {
            say(c, code, why);
            return;
        }
        if (to.root || to.share_root)
        {
            say(c, 553, "Not onto a share.");
            return;
        }
        if (lower(to.share.name) != lower(from.share.name))
        {
            say(c, reply_of(fs::fs_err::cross_share), text_of(fs::fs_err::cross_share));
            return;
        }
        c->busy = true;
        const fs::who w = c->who;
        stat_place(c, from, [this, c, w, to](place from, fs::node n)
        {
            if (n.err != fs::fs_err::ok)
            {
                say(c, reply_of(n.err), text_of(n.err));
                done_waiting(c);
                return;
            }
            const std::string src = n.directory ? from.key + "/" : from.key, dst = n.directory ? to.key + "/" : to.key;
            auto alive_l = alive;
            std::weak_ptr<ctl> weak = c;
            store.move(w, from.share, src, dst, true, [this, alive_l, weak](fs::fs_err e)
            {
                auto c = weak.lock();
                if (!*alive_l || !c)
                    return;
                say(c, e == fs::fs_err::ok ? 250 : reply_of(e), e == fs::fs_err::ok ? "Renamed." : text_of(e));
                done_waiting(c);
            });
        });
        return;
    }
    say(c, 502, "Not a command this server takes.");
}

// ─── Data ports ─────────────────────────────────────────────────────────────

void listener::impl::drop_pasv(ctl& c)
{
    if (!c.pasv)
        return;
    c.pasv->stopping = true;
    c.pasv->srv.stop();
    c.pasv = nullptr;
}

void listener::impl::do_pasv(const std::shared_ptr<ctl>& c, bool extended)
{
    sockaddr_storage local{};
    socklen_t len = sizeof local;
    if (::getsockname(c->fd, reinterpret_cast<sockaddr*>(&local), &len) != 0)
    {
        say(c, 425, "No passive port.");
        return;
    }
    bool v4 = local.ss_family == AF_INET;
    auto* six = reinterpret_cast<sockaddr_in6*>(&local);
    if (local.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&six->sin6_addr))
    {
        sockaddr_in a{};
        a.sin_family = AF_INET;
        std::memcpy(&a.sin_addr, six->sin6_addr.s6_addr + 12, 4);
        std::memset(&local, 0, sizeof local);
        std::memcpy(&local, &a, sizeof a);
        v4 = true;
    }
    if (!extended && !v4)
    {
        say(c, 522, "PASV is IPv4's; use EPSV.");
        return;
    }
    drop_pasv(*c);
    c->active = false;
    auto side = std::make_unique<data_side>(*this);
    side->owner = c;
    side->local = local;
    const std::string host = host_text(local);
    const uint32_t span = static_cast<uint32_t>(cfg.ports_hi - cfg.ports_lo) + 1;
    uint32_t start = 0;
    RAND_bytes(reinterpret_cast<unsigned char*>(&start), sizeof start);
    std::string why;
    for (uint32_t i = 0; i < span && !side->port; ++i)
    {
        const auto port = static_cast<uint16_t>(cfg.ports_lo + (start + i) % span);
        if (side->srv.listen_tcp(host, port, false, false, why))
            side->port = port;
    }
    if (!side->port)
    {
        say(c, 425, "No passive port is free (ftp_ports " + std::to_string(cfg.ports_lo) + "-" +
                        std::to_string(cfg.ports_hi) + ").");
        side->srv.stop();
        side->stopping = true;
        passives.push_back(std::move(side));
        return;
    }
    side->srv.start_accepting();
    c->pasv = side.get();
    const uint16_t port = side->port;
    passives.push_back(std::move(side));
    if (extended)
        say(c, epsv_reply(port));
    else
        say(c, pasv_reply(reinterpret_cast<const sockaddr_in*>(&local)->sin_addr.s_addr, port));
}

void listener::impl::do_port(const std::shared_ptr<ctl>& c, const sockaddr_storage& to)
{
    // No FXP and no bounce: the client's own address, an unprivileged port.
    if (!same_host(to, c->peer) || port_of(to) < 1024)
    {
        say(c, 504, "PORT names only this client's own address, and a port of 1024 or more.");
        return;
    }
    drop_pasv(*c);
    c->active = true;
    c->active_to = to;
    say(c, 200, "PORT taken.");
}

// ─── Transfers ──────────────────────────────────────────────────────────────

void listener::impl::release(transfer& x)
{
    if (x.handle)
    {
        x.handle->closing([](bool, bool) {});
        x.handle.reset();
    }
    x.staging.reset();
}

void listener::impl::begin(const std::shared_ptr<ctl>& c, std::shared_ptr<transfer> x)
{
    x->asked = socketley::wall::now_sec_coarse();
    // The data connection goes in the clear only where the share's files may.
    if (c->tls_on() && !c->prot_p && !x->share.name.empty() && !plain_ok(x->share))
    {
        release(*x);
        say(c, 521, "This share's data connections are TLS: PROT P.");
        return;
    }
    c->xfer = x;
    if (c->active)
    {
        say(c, 150, "Opening the data connection.");
        std::string why;
        const socklen_t len = c->active_to.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
        auto d = std::static_pointer_cast<dat>(dialer->srv.dial(c->active_to, len, why));
        if (!d)
        {
            end_transfer(c, 425, "The data connection could not be made: " + why);
            return;
        }
        d->owner = c;
        d->srv = &dialer->srv;
        c->data = d;
        return;
    }
    if (!c->pasv)
    {
        c->xfer.reset();
        release(*x);
        say(c, 425, "PASV, EPSV, PORT or EPRT first.");
        return;
    }
    say(c, 150, "Opening the data connection.");
    if (auto d = c->data.lock(); d && !d->dead && d->ready)
        dat_ready(d);
}

void listener::impl::end_transfer(const std::shared_ptr<ctl>& c, int code, std::string_view text)
{
    if (auto x = c->xfer)
    {
        x->done = true;
        release(*x);
    }
    c->xfer.reset();
    c->rest = 0;
    if (auto d = c->data.lock(); d && !d->dead)
    {
        d->ready = false;
        d->keep_alive = false;
        d->waiting = false;
        // A transfer that failed ends without TLS's close_notify, which would vouch for what came as all of it.
        if (code != 226 && d->ssl)
            tls_context::withhold_close_notify(d->ssl);
        d->srv->flush(d);
        if (!d->dead && d->unsent() == 0)
            d->srv->close_conn(d);
    }
    c->data.reset();
    drop_pasv(*c);
    c->active = false;
    say(c, code, text);
    // The commands that waited for the transfer are taken now.
    if (c->waiting && !c->busy && !c->dead && !c->in_serve)
        c->srv->resume(c);
}

void listener::impl::abort_transfer(const std::shared_ptr<ctl>& c, bool told)
{
    (void)told;
    if (auto x = c->xfer)
    {
        x->failed = true;
        x->done = true;
        release(*x);
    }
    c->xfer.reset();
    c->rest = 0;
    if (auto d = c->data.lock(); d && !d->dead)
        d->srv->close_conn(d);
    c->data.reset();
    drop_pasv(*c);
    c->active = false;
}

void listener::impl::do_list(const std::shared_ptr<ctl>& c, transfer::kind k, std::string arg)
{
    // LIST's options (-a, -l, -la) are ls's; what follows them is the path.
    while (arg.starts_with('-'))
    {
        const size_t sp = arg.find(' ');
        arg = sp == std::string::npos ? std::string() : arg.substr(sp + 1);
    }
    place p;
    if (!arg_place(c, arg, p))
        return;
    c->busy = true;
    stat_place(c, p, [this, c, k](place p, fs::node n)
    {
        if (n.err != fs::fs_err::ok)
        {
            say(c, reply_of(n.err), text_of(n.err));
            done_waiting(c);
            return;
        }
        auto x = std::make_shared<transfer>();
        x->k = k;
        x->share = p.share;
        const int64_t now = socketley::wall::now_ms();
        const bool writable = !c->who.guest || p.share.guest_writes;
        const auto line = [k, now, writable](fs::share const& s, const listing_entry& e)
        {
            listing_entry f = e;
            f.writable = writable && !s.read_only;
            return k == transfer::kind::list ? list_line(f, now) : k == transfer::kind::mlsd ? mlsx_line(f)
                                                                                            : f.name + "\r\n";
        };
        // A file is its own listing.
        if (!n.directory)
        {
            if (k == transfer::kind::mlsd)
            {
                say(c, 501, "MLSD lists a folder; MLST tells of a file.");
                done_waiting(c);
                return;
            }
            listing_entry e;
            e.name = p.path.substr(p.path.rfind('/') + 1);
            e.size = n.size;
            e.mtime_ms = n.mtime_ms;
            x->listing = line(p.share, e);
            begin(c, x);
            done_waiting(c);
            return;
        }
        if (p.root)
        {
            for (const fs::share& s : shares_of(*c))
            {
                if (!s.browseable)
                    continue;
                listing_entry e;
                e.name = s.name;
                e.directory = true;
                e.mtime_ms = now;
                x->listing += line(s, e);
            }
            begin(c, x);
            done_waiting(c);
            return;
        }
        // The folder a page at a time, up to max_listing names.
        struct walk
        {
            std::function<void(std::string)> page;
        };
        auto wk = std::make_shared<walk>();
        std::weak_ptr<walk> weak_wk = wk;
        auto alive_l = alive;
        std::weak_ptr<ctl> weak = c;
        const fs::who w = c->who;
        const std::string folder = p.share_root ? p.key : p.key + "/";
        auto count = std::make_shared<size_t>(0);
        wk->page = [this, alive_l, weak, w, p, folder, x, line, weak_wk, count](std::string cursor)
        {
            auto self = weak_wk.lock();
            if (!self)
                return;
            store.list(w, p.share, folder, std::move(cursor), 1000,
                       [this, alive_l, weak, x, line, p, self, count](fs::fs_err e, std::vector<fs::entry> page,
                                                                        std::string next)
            {
                auto c = weak.lock();
                if (!*alive_l || !c || c->dead)
                    return;
                if (e != fs::fs_err::ok)
                {
                    say(c, reply_of(e), text_of(e));
                    done_waiting(c);
                    return;
                }
                for (const fs::entry& en : page)
                {
                    if (en.name.empty() || en.name == p.share.recycle)
                        continue;
                    listing_entry le;
                    le.name = en.name;
                    le.directory = en.n.directory;
                    le.size = en.n.size;
                    le.mtime_ms = en.n.mtime_ms;
                    x->listing += line(p.share, le);
                    ++*count;
                }
                if (!next.empty() && *count < max_listing)
                {
                    self->page(std::move(next));
                    return;
                }
                begin(c, x);
                done_waiting(c);
            });
        };
        wk->page({});
    });
}

void listener::impl::do_mlst(const std::shared_ptr<ctl>& c, std::string arg)
{
    place p;
    if (!arg_place(c, arg, p))
        return;
    c->busy = true;
    stat_place(c, p, [this, c](place p, fs::node n)
    {
        if (n.err != fs::fs_err::ok)
        {
            say(c, reply_of(n.err), text_of(n.err));
            done_waiting(c);
            return;
        }
        listing_entry e;
        e.name = p.path;
        e.directory = n.directory;
        e.size = n.size;
        e.mtime_ms = n.mtime_ms;
        e.writable = (!c->who.guest || p.share.guest_writes) && !p.share.read_only && !p.root;
        // RFC 3659 7.2: the facts on a line of their own, begun with a space.
        std::string line = mlsx_line(e);
        line.resize(line.size() - 2);
        say(c, "250-Listing " + p.path + "\r\n " + line + "\r\n250 End.\r\n");
        done_waiting(c);
    });
}

void listener::impl::do_retr(const std::shared_ptr<ctl>& c, std::string arg)
{
    place p;
    if (!arg_place(c, arg, p))
        return;
    c->busy = true;
    stat_place(c, p, [this, c](place p, fs::node n)
    {
        if (n.err != fs::fs_err::ok || n.directory)
        {
            say(c, n.err == fs::fs_err::ok ? 550 : reply_of(n.err), n.err == fs::fs_err::ok ? "It is a folder." : text_of(n.err));
            done_waiting(c);
            return;
        }
        auto x = std::make_shared<transfer>();
        x->k = transfer::kind::retr;
        x->share = p.share;
        x->key = p.key;
        x->pos = std::min<uint64_t>(c->rest, n.size);
        x->end = n.size;
        c->rest = 0;
        auto alive_l = alive;
        std::weak_ptr<ctl> weak = c;
        const fs::who w = c->who;
        const auto opened = [this, alive_l, weak, w, x]()
        {
            fs::open_ask ask;
            ask.uses = fs::use_read;
            ask.shares = fs::use_all;
            ask.may_wait = false;
            store.open(w, x->share, x->key, ask, [this, alive_l, weak, x](fs::fs_err e, std::shared_ptr<fs::handle> h,
                                                                          fs::open_got got)
            {
                auto c = weak.lock();
                if (!*alive_l || !c || c->dead)
                {
                    if (h)
                        h->closing([](bool, bool) {});
                    return;
                }
                if (e != fs::fs_err::ok || !h)
                {
                    say(c, reply_of(e != fs::fs_err::ok ? e : fs::fs_err::io), text_of(e != fs::fs_err::ok ? e : fs::fs_err::io));
                    done_waiting(c);
                    return;
                }
                x->handle = std::move(h);
                if (got.sized)
                    x->end = got.size;
                x->pos = std::min(x->pos, x->end);
                begin(c, x);
                done_waiting(c);
            });
        };
        if (!store.hooks_files())
        {
            opened();
            return;
        }
        fs::backing::file_ask ask;
        ask.key = p.key;
        store.admit_file(w, p.share, ask, [this, alive_l, weak, opened](bool ok)
        {
            auto c = weak.lock();
            if (!*alive_l || !c)
                return;
            if (!ok)
            {
                say(c, 550, "Refused by the runtime's script.");
                done_waiting(c);
                return;
            }
            opened();
        });
    });
}

void listener::impl::do_stor(const std::shared_ptr<ctl>& c, std::string arg, bool append)
{
    place p;
    if (!arg_place(c, arg, p))
        return;
    if (p.root || p.share_root)
    {
        say(c, 553, "Not onto a share's folder itself.");
        return;
    }
    if (p.share.read_only || (c->who.guest && !p.share.guest_writes))
    {
        say(c, 550, "This share is read only.");
        return;
    }
    c->busy = true;
    // The folder it goes in must be there (a key's own folders are not made by a STOR).
    place parent;
    int code = 550;
    std::string why;
    const std::string parent_path = p.path.substr(0, p.path.rfind('/'));
    if (!place_of(*c, parent_path.empty() ? "/" : parent_path, parent, code, why))
    {
        say(c, code, why);
        done_waiting(c);
        return;
    }
    stat_place(c, parent, [this, c, p, append](place, fs::node pn)
    {
        if (pn.err != fs::fs_err::ok || !pn.directory)
        {
            say(c, 553, "The folder it goes in is not there.");
            done_waiting(c);
            return;
        }
        stat_place(c, p, [this, c, append](place p, fs::node n)
        {
            if (n.err == fs::fs_err::ok && n.directory)
            {
                say(c, 550, "It is a folder.");
                done_waiting(c);
                return;
            }
            if (n.err != fs::fs_err::ok && n.err != fs::fs_err::not_found)
            {
                say(c, reply_of(n.err), text_of(n.err));
                done_waiting(c);
                return;
            }
            const bool exists = n.err == fs::fs_err::ok;
            auto x = std::make_shared<transfer>();
            x->k = append ? transfer::kind::appe : transfer::kind::stor;
            x->share = p.share;
            x->key = p.key;
            const uint64_t rest = std::exchange(c->rest, 0);
            const bool keep = exists && (append || rest > 0);
            auto alive_l = alive;
            std::weak_ptr<ctl> weak = c;
            const fs::who w = c->who;
            const auto staged = [this, alive_l, weak, w, x, keep, rest, append]()
            {
                store.stage(w, x->share, x->key, keep, [this, alive_l, weak, x, rest, append](
                                                           fs::fs_err e, std::shared_ptr<fs::staging> st)
                {
                    auto c = weak.lock();
                    if (!*alive_l || !c || c->dead)
                    {
                        release(*x);
                        return;
                    }
                    if (e != fs::fs_err::ok || !st)
                    {
                        release(*x);
                        say(c, reply_of(e != fs::fs_err::ok ? e : fs::fs_err::io), text_of(e != fs::fs_err::ok ? e : fs::fs_err::io));
                        done_waiting(c);
                        return;
                    }
                    x->staging = std::move(st);
                    x->pos = append ? x->staging->size() : std::min<uint64_t>(rest, x->staging->size());
                    begin(c, x);
                    done_waiting(c);
                });
            };
            const auto open_then_stage = [this, alive_l, weak, w, x, exists, staged]()
            {
                if (!exists)
                {
                    staged();
                    return;
                }
                fs::open_ask ask;
                ask.uses = fs::use_write;
                ask.shares = fs::use_read;
                ask.overwrite = true;
                ask.may_wait = false;
                store.open(w, x->share, x->key, ask, [this, alive_l, weak, x, staged](fs::fs_err e,
                                                                                      std::shared_ptr<fs::handle> h,
                                                                                      fs::open_got)
                {
                    auto c = weak.lock();
                    if (!*alive_l || !c || c->dead)
                    {
                        if (h)
                            h->closing([](bool, bool) {});
                        return;
                    }
                    if (e != fs::fs_err::ok || !h)
                    {
                        say(c, reply_of(e != fs::fs_err::ok ? e : fs::fs_err::io), text_of(e != fs::fs_err::ok ? e : fs::fs_err::io));
                        done_waiting(c);
                        return;
                    }
                    x->handle = std::move(h);
                    staged();
                });
            };
            if (!store.hooks_files())
            {
                open_then_stage();
                return;
            }
            fs::backing::file_ask ask;
            ask.key = p.key;
            ask.write = true;
            ask.create = !exists;
            store.admit_file(w, p.share, ask, [this, alive_l, weak, open_then_stage](bool ok)
            {
                auto c = weak.lock();
                if (!*alive_l || !c)
                    return;
                if (!ok)
                {
                    say(c, 550, "Refused by the runtime's script.");
                    done_waiting(c);
                    return;
                }
                open_then_stage();
            });
        });
    });
}

// ─── Data connections ───────────────────────────────────────────────────────

void listener::impl::dat_accepted(data_side& side, const std::shared_ptr<dat>& d)
{
    auto c = side.owner.lock();
    // One connection a port, from the control connection's own host.
    if (!c || c->dead || c->pasv != &side || side.conn || !same_host(d->peer, c->peer))
    {
        side.srv.close_conn(d);
        return;
    }
    side.conn = d;
    d->owner = c;
    c->data = d;
    // No more are taken on this port.
    side.srv.stop_accepting();
    if (c->prot_p)
    {
        d->tls = true;
        if (!side.srv.start_tls(d, *tls, {}))
        {
            side.srv.close_conn(d);
            return;
        }
        set_token(d->ssl, c->tok);
        return;
    }
    d->ready = true;
    if (c->xfer)
        dat_ready(d);
}

void listener::impl::dat_connected(const std::shared_ptr<dat>& d, int res)
{
    auto c = d->owner.lock();
    if (!c || c->dead)
    {
        d->srv->close_conn(d);
        return;
    }
    if (res != 0)
    {
        if (c->xfer)
            end_transfer(c, 425, "The data connection could not be made.");
        return;
    }
    if (c->prot_p)
    {
        d->tls = true;
        // Over PORT the server is still TLS's server (RFC 4217 9).
        if (!d->srv->start_tls(d, *tls, {}))
        {
            end_transfer(c, 425, "TLS could not be begun on the data connection.");
            return;
        }
        set_token(d->ssl, c->tok);
        return;
    }
    d->ready = true;
    dat_ready(d);
}

void listener::impl::dat_ready(const std::shared_ptr<dat>& d)
{
    auto c = d->owner.lock();
    if (!c || !c->xfer || d->dead)
        return;
    auto x = c->xfer;
    if (x->k == transfer::kind::list || x->k == transfer::kind::nlst || x->k == transfer::kind::mlsd)
    {
        // A connection that came, and over TLS was handshaken, before the command waits no more: its end goes as any
        // other's, after its close_notify.
        d->waiting = false;
        d->queue_out(std::move(x->listing));
        x->queued_all = true;
        d->keep_alive = false;
        d->srv->flush(d);
        return;
    }
    if (x->down())
    {
        d->waiting = false;
        pump(d);
        return;
    }
    if (d->waiting)
        d->srv->resume(d);
    else
        take_upload(d);
}

void listener::impl::dat_serve(const std::shared_ptr<dat>& d)
{
    auto c = d->owner.lock();
    if (!c || c->dead)
    {
        d->srv->close_conn(d);
        return;
    }
    if (d->tls && !d->ready)
    {
        if (!d->handshaken)
            return;
        if (!resumes(d->ssl, c->tok))
        {
            LOG_INFO(("storage: FTP refused a data connection from " + peer_text(d->peer) +
                      " that resumes no TLS session of its control connection").c_str());
            // The transfer ends first, saying why: closing the connection before would end it as cut off.
            if (c->xfer)
                end_transfer(c, 425, "The data connection must resume this control connection's TLS session.");
            if (!d->dead)
                d->srv->close_conn(d);
            return;
        }
        d->ready = true;
        if (c->xfer)
            dat_ready(d);
        else
            d->waiting = true;
        return;
    }
    if (!c->xfer || !d->ready)
    {
        // Bytes before their STOR wait in the socket.
        d->waiting = true;
        return;
    }
    if (c->xfer->down())
    {
        // A download's client has nothing to say.
        d->in.clear();
        return;
    }
    take_upload(d);
}

void listener::impl::take_upload(const std::shared_ptr<dat>& d)
{
    auto c = d->owner.lock();
    if (!c || !c->xfer)
        return;
    auto x = c->xfer;
    if (x->writes > 0 || x->failed)
    {
        d->waiting = true;
        return;
    }
    if (d->in.empty())
    {
        if (x->eof)
            finish_upload(c);
        return;
    }
    std::string bytes(d->in.view());
    d->in.clear();
    if (x->pos + bytes.size() > store.max_file_bytes())
    {
        x->failed = true;
        end_transfer(c, 552, text_of(fs::fs_err::too_large));
        return;
    }
    ++x->writes;
    d->waiting = true;
    const uint64_t at = x->pos;
    x->pos += bytes.size();
    auto alive_l = alive;
    std::weak_ptr<ctl> weak = c;
    std::weak_ptr<dat> weak_d = d;
    const size_t n = bytes.size();
    auto keep = std::make_shared<std::string>(std::move(bytes));
    x->staging->write_kept(at, *keep, keep, [this, alive_l, weak, weak_d, x, n](fs::fs_err e)
    {
        (void)n;
        --x->writes;
        auto c = weak.lock();
        if (!*alive_l || !c || c->dead || c->xfer != x)
            return;
        if (e != fs::fs_err::ok)
        {
            x->failed = true;
            end_transfer(c, reply_of(e), text_of(e));
            return;
        }
        auto d = weak_d.lock();
        if (x->eof && (!d || d->in.empty()))
        {
            finish_upload(c);
            return;
        }
        // Closed already (close_notify): what it read is taken here, as no read of it will come.
        if (x->eof && d->dead)
        {
            take_upload(d);
            return;
        }
        if (d && !d->dead)
            d->srv->resume(d);
    });
}

bool listener::impl::dat_ended(const std::shared_ptr<dat>& d)
{
    auto c = d->owner.lock();
    if (!c || !c->xfer || c->xfer->down() || !d->ready)
        return false;
    c->xfer->eof = true;
    if (c->xfer->writes == 0)
    {
        if (!d->in.empty())
            take_upload(d);
        else
            finish_upload(c);
    }
    return true;
}

void listener::impl::finish_upload(const std::shared_ptr<ctl>& c)
{
    auto x = c->xfer;
    if (!x || x->done || x->failed || !x->staging)
        return;
    x->done = true;
    auto alive_l = alive;
    std::weak_ptr<ctl> weak = c;
    x->staging->commit([this, alive_l, weak, x](fs::fs_err e)
    {
        auto c = weak.lock();
        if (!*alive_l || !c || c->dead || c->xfer != x)
        {
            release(*x);
            return;
        }
        end_transfer(c, e == fs::fs_err::ok ? 226 : reply_of(e), e == fs::fs_err::ok ? "Transfer complete." : text_of(e));
    });
}

void listener::impl::pump(const std::shared_ptr<dat>& d)
{
    auto c = d->owner.lock();
    if (!c || d->dead || !d->ready)
        return;
    auto x = c->xfer;
    if (!x || !x->down() || x->done)
        return;
    if (x->queued_all)
    {
        // Everything went: the 226 follows the data connection's close.
        if (d->unsent() == 0)
            end_transfer(c, 226, "Transfer complete.");
        return;
    }
    if (x->reading || x->k != transfer::kind::retr)
        return;
    if (x->pos >= x->end)
    {
        x->queued_all = true;
        d->keep_alive = false;
        d->srv->flush(d);
        if (!d->dead && d->unsent() == 0)
            end_transfer(c, 226, "Transfer complete.");
        return;
    }
    if (d->unsent() >= out_window)
        return;
    const auto n = static_cast<uint32_t>(std::min<uint64_t>(read_piece, x->end - x->pos));
    auto buf = std::make_shared<std::string>();
    socketley::string_room(*buf, n);
    x->reading = true;
    auto alive_l = alive;
    std::weak_ptr<ctl> weak = c;
    std::weak_ptr<dat> weak_d = d;
    x->handle->read_into(x->pos, n, buf->data(), [this, alive_l, weak, weak_d, x, buf](fs::fs_err e, uint32_t got)
    {
        x->reading = false;
        auto c = weak.lock();
        if (!*alive_l || !c || c->dead || c->xfer != x)
            return;
        auto d = weak_d.lock();
        if (!d || d->dead)
            return;
        if (e != fs::fs_err::ok)
        {
            x->failed = true;
            end_transfer(c, 451, text_of(e));
            return;
        }
        if (got == 0)
            x->end = x->pos;
        x->pos += got;
        buf->resize(got);
        if (got)
            d->queue_out(std::move(*buf));
        d->srv->flush(d);
        pump(d);
    });
}

void listener::impl::dat_closing(const std::shared_ptr<dat>& d)
{
    auto c = d->owner.lock();
    if (!c || c->dead)
        return;
    if (c->data.lock() != d)
        return;
    auto x = c->xfer;
    if (!x || x->done)
        return;
    // A download all of whose bytes left is complete; anything else was cut off.
    if (x->down() && x->queued_all && d->unsent() == 0)
    {
        end_transfer(c, 226, "Transfer complete.");
        return;
    }
    if (!x->down() && x->eof)
        return;
    // An upload over TLS that ended with close_notify ended as it should (only a FIN could be an attacker's): what
    // came before it is the file, the bytes of the last records read with it too.
    if (!x->down() && d->ready && d->ssl && (SSL_get_shutdown(d->ssl) & SSL_RECEIVED_SHUTDOWN))
    {
        x->eof = true;
        x->ended = d;
        if (x->writes == 0)
        {
            if (!d->in.empty())
                take_upload(d);
            else
                finish_upload(c);
        }
        return;
    }
    x->failed = true;
    end_transfer(c, 426, "The data connection closed; the transfer was cut off.");
}

// ─── The listener ───────────────────────────────────────────────────────────

listener::listener(event_loop& loop, runtime_instance& rt, fs::backing& store, ftp_config cfg, size_t max_conns,
                   const tls_context* tls)
    : m(std::make_unique<impl>(*this, loop, rt, store, cfg, max_conns, tls))
{
}

listener::~listener()
{
    *m->alive = false;
}

bool listener::listen(const std::string& host, uint16_t port, bool implicit, std::string& why)
{
    if (implicit && !m->tls)
    {
        why = "--ftps needs --tls";
        return false;
    }
    auto side = std::make_unique<impl::control_side>(*m, implicit, m->max_conns);
    if (implicit)
        side->srv.use_tls(m->tls);
    if (!side->srv.listen_tcp(host, port, false, false, why))
        return false;
    side->srv.start_accepting();
    m->controls.push_back(std::move(side));
    return true;
}

size_t listener::drain_step()
{
    // The control connections: one at work on a command (a transfer among them) answers it first.
    size_t open = 0;
    for (auto& s : m->controls)
        open += s->srv.close_answered();
    for (auto& p : m->passives)
        p->srv.stop_accepting();
    return open;
}

void listener::stop()
{
    m->stopped = true;
    for (auto& s : m->controls)
        s->srv.stop();
    for (auto& p : m->passives)
        p->srv.stop();
    m->dialer->srv.stop();
}

bool listener::drained() const
{
    for (const auto& s : m->controls)
        if (!s->srv.empty())
            return false;
    for (const auto& p : m->passives)
        if (!p->srv.quiet())
            return false;
    return m->dialer->srv.empty();
}

void listener::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    for (auto& s : m->controls)
        if (s->srv.on_cqe(req, cqe))
            return;
    if (m->dialer->srv.on_cqe(req, cqe))
        return;
    for (auto& p : m->passives)
        if (p->srv.on_cqe(req, cqe))
            return;
    m->loop.return_cqe_buf(cqe, req);
}

void listener::on_loop_turn()
{
    for (auto& s : m->controls)
        s->srv.on_loop_turn();
    m->dialer->srv.on_loop_turn();
    for (auto it = m->passives.begin(); it != m->passives.end();)
    {
        auto& p = *it;
        if (p->stopping && p->srv.quiet())
        {
            it = m->passives.erase(it);
            continue;
        }
        if (!p->stopping)
            p->srv.on_loop_turn();
        ++it;
    }
}

void listener::sweep(int64_t now, int64_t idle_secs)
{
    std::vector<std::shared_ptr<ctl>> late, gone, unsigned_ones;
    for (auto& s : m->controls)
    {
        s->srv.for_each([&](const std::shared_ptr<http::server_conn>& sc)
        {
            auto c = std::static_pointer_cast<ctl>(sc);
            if (c->dead)
                return;
            // A data connection never made, a minute after its transfer was asked for.
            if (c->xfer && !c->data.lock() && now - c->xfer->asked > data_wait_secs)
                late.push_back(c);
            // An idp account signed out or a device revoked ends its sessions.
            if (c->signed_in && !c->who.guest && !m->store.still_signed_in(c->who))
                gone.push_back(c);
            // Not signed in within its minute: it held a place of the listener's for as long as it sent a NOOP.
            if (!c->signed_in && !c->busy && now - c->unsigned_since > signin_secs)
                unsigned_ones.push_back(c);
        });
        // A transfer under way keeps its control connection from looking idle.
        s->srv.for_each([&](const std::shared_ptr<http::server_conn>& sc)
        {
            if (static_cast<ctl*>(sc.get())->xfer)
                sc->last = now;
        });
        s->srv.sweep(now, idle_secs);
    }
    for (auto& c : late)
        if (!c->dead && c->xfer)
            m->end_transfer(c, 425, "The data connection did not come.");
    for (auto& c : gone)
        if (!c->dead)
        {
            m->say(c, 421, "The account was signed out.");
            m->abort_transfer(c, true);
            c->srv->close_conn(c);
        }
    for (auto& c : unsigned_ones)
        if (!c->dead)
        {
            m->say(c, 421, "Not signed in within a minute.");
            c->srv->close_conn(c);
        }
    m->dialer->srv.sweep(now, idle_secs);
}

size_t listener::connections() const
{
    size_t n = 0;
    for (const auto& s : m->controls)
        n += s->srv.size();
    return n;
}

void listener::set_on_accept(std::function<void()> fn)
{
    m->on_accept = std::move(fn);
}

void listener::set_ports(uint16_t lo, uint16_t hi)
{
    if (lo && hi >= lo)
    {
        m->cfg.ports_lo = lo;
        m->cfg.ports_hi = hi;
    }
}

}   // namespace socketley::storage::ftp
