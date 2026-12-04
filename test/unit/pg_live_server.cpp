// A Postgres server of pg::server_session and the test engine on a TCP port, a thread a connection, for the real
// clients of test_sql_pg_clients.sh: `test_sql_pg_live <port>` signs in app/app-pw by SCRAM, prints "ready" and serves
// until killed.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "pg_test_engine.h"
#include "shared/crypto/sasl.h"
#include "shared/sql/pg_auth.h"
#include "shared/sql/pg_server.h"

namespace pg = socketley::sql::pg;

namespace
{

struct conn;
std::mutex g_conns_mu;
std::map<uint32_t, conn*> g_conns;
uint32_t g_next_pid = 1000;
std::string g_scram;

struct conn final : pg::server_io
{
    int fd{-1};
    uint32_t pid{0};
    std::string sec = std::string(32, 's');
    std::recursive_mutex mu;   // the session's: its own thread feeds it, a cancel from another thread stops it
    bool done{false};
    std::unique_ptr<pg::server_session> s;
    std::string in;   // what the client sent and the session has not consumed, under mu

    void send(std::string_view b) override
    {
        while (!b.empty())
        {
            const ssize_t n = ::send(fd, b.data(), b.size(), MSG_NOSIGNAL);
            if (n <= 0)
                return;
            b.remove_prefix(static_cast<size_t>(n));
        }
    }
    bool start_tls(std::string_view) override { return false; }
    bool tls_available() const override { return false; }
    bool is_tls() const override { return false; }
    bool is_local() const override { return false; }
    std::string_view alpn() const override { return {}; }
    std::string certificate_user() const override { return {}; }
    std::string_view channel_binding() const override { return {}; }
    pg::account account_of(std::string_view u) override
    {
        return u == "app" ? pg::account{true, g_scram, false} : pg::account{};
    }
    void check_password(std::string_view, std::string_view, std::function<void(bool)> done_fn) override { done_fn(false); }
    bool may_sign_in() override { return true; }
    void sign_in_failed(std::string_view, std::string_view) override {}
    void open(std::string_view, std::string_view, std::string_view,
              std::function<void(std::unique_ptr<pg::executor>, pg::sql_error)> done_fn) override
    {
        done_fn(std::make_unique<pg_test::engine>(), {});
    }
    uint32_t process_id() const override { return pid; }
    std::string_view secret() const override { return sec; }
    void cancel(uint32_t p, std::string_view secret) override
    {
        conn* target = nullptr;
        {
            std::lock_guard g(g_conns_mu);
            const auto it = g_conns.find(p);
            if (it != g_conns.end())
                target = it->second;
        }
        if (!target)
            return;
        std::lock_guard g(target->mu);
        if (!target->s || secret != std::string_view(target->sec).substr(0, target->s->key_bytes(target->sec.size())))
            return;
        target->s->cancel();
        // What the client sent behind the cancelled statement (its Sync) is read now, as the runtime's wake() would.
        target->in.erase(0, target->s->feed(target->in));
    }
    void wake() override {}
    void close() override { done = true; }
};

void serve(int fd)
{
    auto c = std::make_unique<conn>();
    c->fd = fd;
    {
        std::lock_guard g(g_conns_mu);
        c->pid = g_next_pid++;
        g_conns[c->pid] = c.get();
    }
    c->s = std::make_unique<pg::server_session>(*c);
    char buf[65536];
    while (!c->done)
    {
        const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
        if (n <= 0)
            break;
        std::lock_guard g(c->mu);
        c->in.append(buf, static_cast<size_t>(n));
        c->in.erase(0, c->s->feed(c->in));
    }
    {
        std::lock_guard g(g_conns_mu);
        g_conns.erase(c->pid);
    }
    {
        std::lock_guard g(c->mu);
        c->s.reset();
    }
    ::close(fd);
}

}   // namespace

int main(int argc, char** argv)
{
    // run_all.sh runs every test_* binary bare: without a port this server has nothing to serve and nothing failed.
    if (argc == 1)
        return 0;
    if (argc != 2)
    {
        std::printf("test_sql_pg_live <port>\n");
        return 1;
    }
    socketley::sasl::scram_credential cred;
    if (!pg::parse_verifier(pg::make_verifier("app-pw"), cred))
        return 2;
    g_scram = socketley::sasl::scram_text(cred);
    const int ls = ::socket(AF_INET, SOCK_STREAM, 0);
    const int one = 1;
    if (::setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0) {}
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<uint16_t>(std::atoi(argv[1])));
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(ls, reinterpret_cast<sockaddr*>(&a), sizeof a) < 0 || ::listen(ls, 64) < 0)
    {
        std::printf("cannot listen on %s\n", argv[1]);
        return 2;
    }
    std::printf("ready\n");
    std::fflush(stdout);
    for (;;)
    {
        const int fd = ::accept(ls, nullptr, nullptr);
        if (fd < 0)
            continue;
        if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) < 0) {}
        std::thread(serve, fd).detach();
    }
}
