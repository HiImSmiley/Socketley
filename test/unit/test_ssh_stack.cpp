// The SSH server as the SFTP port stacks it -- transport, sign-in, channels, an SFTP session over the memory backing --
// driven by a client that makes a real key exchange (ssh_test_client.h) and reads the sealed answers: the strict
// exchange refuses a message before KEXINIT; nothing of the connection protocol is taken before the sign-in; the
// sixth wrong password ends the connection, and a flood before the sign-in does; a path cannot leave `/`; and a
// client that asks for more than it reads is not answered without bound.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "fs_memory_backing.h"
#include "ssh_test_client.h"
#include "runtime/storage/sftp/rsync_server.h"
#include "runtime/storage/sftp/scp.h"
#include "runtime/storage/sftp/sftp_server.h"
#include "shared/net/ssh_auth.h"
#include "shared/net/ssh_connection.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

using namespace socketley;
using namespace socketley::ssh;
using namespace socketley::ssh::test;

namespace
{

struct one_user final : auth_backing
{
    bool user_key(std::string_view, std::string_view) override { return false; }
    void check_password(std::string_view user, std::string_view password, std::function<void(bool)> cb) override
    {
        cb(user == "ann" && password == "right");
    }
};

// A server and the client's half of its connection.
struct rig
{
    transport_config tc;
    std::unique_ptr<transport> t;
    one_user users;
    std::unique_ptr<userauth> auth;
    std::unique_ptr<connection_layer> channels;
    fs::test::memory_backing store;
    channel_out* out{nullptr};
    std::unique_ptr<packet_cipher> seal, open;
    uint32_t tx{0}, rx{0};
    bool alive{true};
    // The SFTP bytes the server's channel sent, and the other messages it sent.
    std::string sftp;
    std::vector<std::string> others;

    rig()
    {
        host_key hk;
        hk.algo = "ssh-ed25519";
        hk.key = fixed_host().key;
        hk.blob = fixed_host().blob;
        tc.host_keys.push_back(hk);
        t = std::make_unique<transport>(tc, 0);
        sockaddr_storage peer{};
        peer.ss_family = AF_INET;
        auth = std::make_unique<userauth>(*t, users, peer);
    }

    bool exchange() { return (seal = ssh::test::exchange(*t, &open)) != nullptr && open != nullptr; }

    // What sftp_listener does with the messages the transport hands up.
    void serve()
    {
        std::string payload;
        uint32_t seq = 0;
        while (!t->closed() && t->next(payload, seq))
        {
            if (static_cast<uint8_t>(payload[0]) < msg_global_request)
            {
                if (!auth->take(payload, 1700000000))
                    break;
                if (auth->done() && !channels)
                    channels = std::make_unique<connection_layer>(
                        *t, [this](std::string_view kind, std::string_view arg, channel_out& o) -> std::unique_ptr<channel_app>
                        {
                            out = &o;
                            fs::who w;
                            w.user = "ann";
                            w.protocol = "sftp";
                            // As sftp_listener makes them: the sftp subsystem, and rsync or scp for an exec.
                            if (kind == "exec")
                            {
                                if (auto r = storage::sftp::rsync_server::make(store, w, 1000, 1000, arg, o, [] {}))
                                    return r;
                                return storage::sftp::scp::make(store, w, arg, o, [] {});
                            }
                            if (kind != "subsystem" || arg != "sftp")
                                return nullptr;
                            return std::make_unique<storage::sftp::session>(store, w, 1000, 1000, o, [] {});
                        });
                continue;
            }
            if (!channels)
            {
                t->disconnect(disconnect_protocol_error, "not signed in");
                break;
            }
            if (!channels->take(payload))
                break;
        }
        if (channels)
            channels->pump();
        receive();
    }

    // The server's sealed packets opened: channel data to `sftp`, the rest to `others`.
    void receive()
    {
        std::string& o = t->out();
        size_t at = 0;
        while (o.size() - at >= 4)
        {
            uint32_t len = 0;
            if (!open->length(rx, o.data() + at, len) || o.size() - at < 4 + len + open->trailer())
                break;
            std::string payload;
            REQUIRE(open->open(rx, o.data() + at, len, payload));
            ++rx;
            at += 4 + len + open->trailer();
            if (!payload.empty() && static_cast<uint8_t>(payload[0]) == msg_channel_data)
            {
                wire_reader r(std::string_view(payload).substr(1));
                r.u32();
                sftp.append(r.string());
            }
            else
                others.push_back(std::move(payload));
        }
        o.erase(0, at);
    }

    void send(std::string_view payload)
    {
        std::string wire;
        REQUIRE(seal->seal(tx++, payload, wire));
        alive = t->feed(wire, 0) && alive;
        serve();
    }

    // The type of the last message that was not channel data, 0 for none.
    uint8_t last() const { return others.empty() ? 0 : static_cast<uint8_t>(others.back()[0]); }

    void service()
    {
        wire_writer w;
        w.byte(msg_service_request);
        w.string("ssh-userauth");
        send(w.out());
    }
    void password(std::string_view pw)
    {
        wire_writer w;
        w.byte(msg_userauth_request);
        w.string("ann");
        w.string("ssh-connection");
        w.string("password");
        w.boolean(false);
        w.string(pw);
        send(w.out());
    }
    void open_channel(uint32_t window)
    {
        wire_writer w;
        w.byte(msg_channel_open);
        w.string("session");
        w.u32(7);
        w.u32(window);
        w.u32(32768);
        send(w.out());
    }
    void subsystem()
    {
        wire_writer w;
        w.byte(msg_channel_request);
        w.u32(0);
        w.string("subsystem");
        w.boolean(true);
        w.string("sftp");
        send(w.out());
    }
    void exec(std::string_view command)
    {
        wire_writer w;
        w.byte(msg_channel_request);
        w.u32(0);
        w.string("exec");
        w.boolean(true);
        w.string(command);
        send(w.out());
    }
    // Bytes on the channel as they are, not an SFTP packet.
    void raw(std::string_view bytes)
    {
        wire_writer w;
        w.byte(msg_channel_data);
        w.u32(0);
        w.string(bytes);
        send(w.out());
    }
    void window(uint32_t more)
    {
        wire_writer w;
        w.byte(msg_channel_window_adjust);
        w.u32(0);
        w.u32(more);
        send(w.out());
    }
    // An SFTP packet (its type and what follows) on the channel.
    void fx(uint8_t type, std::string_view rest)
    {
        wire_writer p;
        p.u32(static_cast<uint32_t>(1 + rest.size()));
        p.byte(type);
        p.raw(rest);
        wire_writer w;
        w.byte(msg_channel_data);
        w.u32(0);
        w.string(p.out());
        send(w.out());
    }
    // The next whole SFTP packet the server sent: its type, and the rest of it.
    bool answer(uint8_t& type, std::string& rest)
    {
        if (sftp.size() < 5)
            return false;
        wire_reader r(sftp);
        const uint32_t len = r.u32();
        if (len < 1 || sftp.size() < 4 + len)
            return false;
        type = static_cast<uint8_t>(sftp[4]);
        rest.assign(sftp, 5, len - 1);
        sftp.erase(0, 4 + len);
        return true;
    }
    // Signed in, a session channel open and no program on it yet.
    void signed_in(uint32_t win)
    {
        REQUIRE(exchange());
        service();
        password("right");
        REQUIRE(auth->done());
        open_channel(win);
    }
    void signed_in_sftp(uint32_t win)
    {
        REQUIRE(exchange());
        service();
        password("right");
        REQUIRE(auth->done());
        open_channel(win);
        subsystem();
        wire_writer v;
        v.u32(3);
        fx(1, v.out());
        uint8_t type = 0;
        std::string rest;
        REQUIRE(answer(type, rest));
        REQUIRE(type == 2);
    }
};

}   // namespace

TEST_CASE("a message before KEXINIT ends a strict exchange")
{
    // Terrapin's prefix: an IGNORE the client slips in before its KEXINIT must not be taken and counted.
    rig a;
    wire_writer ig;
    ig.byte(msg_ignore);
    ig.string("x");
    CHECK_FALSE(a.t->feed("SSH-2.0-test\r\n" + clear_packet(ig.out()) + clear_packet(kexinit()), 0));
    CHECK(a.t->closed());
    CHECK_FALSE(a.t->established());
    // The same client without the slipped packet is served.
    rig b;
    CHECK(b.exchange());
    CHECK(b.t->established());
    CHECK(b.t->session_id().size() == 32);
}

TEST_CASE("the connection protocol is not taken before the sign-in")
{
    rig a;
    REQUIRE(a.exchange());
    a.service();
    a.open_channel(1u << 20);
    CHECK(a.t->closed());
    CHECK(a.last() == msg_disconnect);
    CHECK_FALSE(a.channels);
}

TEST_CASE("a client not signed in is not kept more than a few messages")
{
    // Sealed as one read brings them, as a client does that floods while its password is checked.
    rig a;
    REQUIRE(a.exchange());
    a.service();
    wire_writer none;
    none.byte(msg_userauth_request);
    none.string("ann");
    none.string("ssh-connection");
    none.string(std::string(60, 'm'));
    std::string wire;
    for (int i = 0; i < 40; ++i)
        REQUIRE(a.seal->seal(a.tx++, none.out(), wire));
    CHECK_FALSE(a.t->feed(wire, 0));
    CHECK(a.t->closed());
    // The same forty one after another, each answered before the next, are a slow client's and are served.
    rig b;
    REQUIRE(b.exchange());
    b.service();
    for (int i = 0; i < 40; ++i)
        b.send(none.out());
    CHECK_FALSE(b.t->closed());
    CHECK(b.last() == msg_userauth_failure);
}

TEST_CASE("the sixth wrong password ends the connection, and none of them signs in")
{
    rig a;
    REQUIRE(a.exchange());
    a.service();
    for (int i = 0; i < 5; ++i)
    {
        a.password("wrong");
        CHECK(a.last() == msg_userauth_failure);
        CHECK_FALSE(a.t->closed());
    }
    a.password("wrong");
    CHECK(a.last() == msg_disconnect);
    CHECK(a.t->closed());
    CHECK_FALSE(a.auth->done());
    // And the right one after it is not heard.
    std::string wire;
    wire_writer w;
    w.byte(msg_ignore);
    w.string("");
    REQUIRE(a.seal->seal(a.tx++, w.out(), wire));
    CHECK_FALSE(a.t->feed(wire, 0));
}

TEST_CASE("a path does not leave / and names the share's files")
{
    rig a;
    a.store.objects["notes.txt"] = "hello";
    a.signed_in_sftp(1u << 20);
    const auto realpath = [&a](std::string_view path)
    {
        wire_writer w;
        w.u32(9);
        w.string(path);
        a.fx(16, w.out());
        uint8_t type = 0;
        std::string rest;
        REQUIRE(a.answer(type, rest));
        REQUIRE(type == 104);
        wire_reader r(rest);
        r.u32();
        r.u32();
        return std::string(r.string());
    };
    CHECK(realpath("/files/../../..") == "/");
    // A file outside every share is not there, whatever the dots.
    wire_writer w;
    w.u32(10);
    w.string("/files/../../etc/passwd");
    a.fx(17, w.out());
    uint8_t type = 0;
    std::string rest;
    REQUIRE(a.answer(type, rest));
    CHECK(type == 101);
    // And the share's own file is.
    wire_writer s;
    s.u32(11);
    s.string("/files/sub/../notes.txt");
    a.fx(17, s.out());
    REQUIRE(a.answer(type, rest));
    CHECK(type == 105);
}

TEST_CASE("a client that asks for more than it reads is answered only so far")
{
    rig a;
    const size_t file = 32u << 20;
    a.store.objects["big"] = std::string(file, 'x');
    // A window of one MiB that the client never opens again.
    a.signed_in_sftp(1u << 20);
    wire_writer o;
    o.u32(20);
    o.string("/files/big");
    o.u32(1);
    o.u32(0);
    a.fx(3, o.out());
    uint8_t type = 0;
    std::string rest;
    REQUIRE(a.answer(type, rest));
    REQUIRE(type == 102);
    wire_reader hr(rest);
    hr.u32();
    const std::string handle(hr.string());
    // 120 READs of a quarter MiB each, 30 MiB of answers.
    const uint32_t chunk = storage::sftp::session::max_io;
    const int reads = 120;
    for (int i = 0; i < reads; ++i)
    {
        wire_writer r;
        r.u32(100 + static_cast<uint32_t>(i));
        r.string(handle);
        r.u64(static_cast<uint64_t>(i) * chunk);
        r.u32(chunk);
        a.fx(5, r.out());
    }
    REQUIRE(a.out != nullptr);
    // One MiB went into the window; what waits is bounded, not the other 29.
    CHECK(a.out->pending() <= (4u << 20) + chunk + 64);
    CHECK(a.out->pending() >= (1u << 20));
    // The client reads: every READ is answered, in order, with the file's bytes.
    for (int round = 0; round < 400 && !a.t->closed(); ++round)
        a.window(1u << 20);
    int got = 0;
    size_t bytes = 0;
    while (a.answer(type, rest))
    {
        REQUIRE(type == 103);
        wire_reader r(rest);
        CHECK(r.u32() == 100 + static_cast<uint32_t>(got));
        const std::string_view data = r.string();
        CHECK(data.find_first_not_of('x') == std::string_view::npos);
        bytes += data.size();
        ++got;
    }
    CHECK(got == reads);
    CHECK(bytes == static_cast<size_t>(reads) * chunk);
    CHECK(a.out->pending() == 0);
}

TEST_CASE("an SFTP channel that a bad length ended takes no request the client sends after it")
{
    rig a;
    a.store.objects["big"] = std::string(4u << 20, 'x');
    // A window of one MiB the client never opens again, and READs whose answers are more: the end waits behind what
    // the client has not read, and the channel's EOF with it, so the connection layer still hands the session data.
    a.signed_in_sftp(1u << 20);
    wire_writer o;
    o.u32(20);
    o.string("/files/big");
    o.u32(1);
    o.u32(0);
    a.fx(3, o.out());
    uint8_t type = 0;
    std::string rest;
    REQUIRE(a.answer(type, rest));
    REQUIRE(type == 102);
    wire_reader hr(rest);
    hr.u32();
    const std::string handle(hr.string());
    for (uint32_t i = 0; i < 8; ++i)
    {
        wire_writer r;
        r.u32(100 + i);
        r.string(handle);
        r.u64(uint64_t{i} * storage::sftp::session::max_io);
        r.u32(storage::sftp::session::max_io);
        a.fx(5, r.out());
    }
    // A length of zero, which no packet has: the session ends the channel.
    wire_writer bad;
    bad.byte(msg_channel_data);
    bad.u32(0);
    bad.string(std::string_view("\0\0\0\0", 4));
    a.send(bad.out());
    // A whole MKDIR after it, as a client that goes on sending would: not made.
    wire_writer w;
    w.u32(7);
    w.string("/files/after");
    w.u32(0);
    a.fx(14, w.out());
    CHECK(a.store.objects.count("after/") == 0);
    CHECK(a.store.objects.size() == 1);
    // The connection layer dropped it, not the session (the channel ended, channel_out::exit).
    CHECK(a.channels->data_after_end() == 1);
}

TEST_CASE("an SCP sink that a fatal error ended takes no file the client sends after it")
{
    rig a;
    a.signed_in(1u << 20);
    a.exec("scp -t /files");
    // The client's fatal error (\2) ends the sink, which exits.
    a.raw(std::string_view("\2no more\n", 9));
    // A whole file after it, as a client that goes on sending would: not made.
    a.raw(std::string_view("C0644 4 after\nabcd\0", 19));
    CHECK(a.store.objects.count("after") == 0);
    CHECK(a.channels->data_after_end() == 1);
}

TEST_CASE("an rsync server that refused the client's protocol is handed nothing the client sends after")
{
    rig a;
    a.signed_in(1u << 20);
    a.exec("rsync --server -vlogDtpre.iLsfxCIvu . /files/x");
    // Protocol 29, which it refuses: it ends.
    a.raw(std::string_view("\x1d\0\0\0", 4));
    a.raw("the rest of a session it does not speak");
    CHECK(a.channels->data_after_end() == 1);
    CHECK(a.store.objects.empty());
}

TEST_CASE("an SFTP SETSTAT of a size makes no file where there is none")
{
    rig a;
    a.store.objects["there"] = "0123456789";
    a.signed_in_sftp(1u << 20);
    // A size alone (SSH_FILEXFER_ATTR_SIZE), on a path with no file and on one with a file, as truncate(2) does.
    const auto setsize = [&](uint32_t id, std::string_view path, uint64_t size)
    {
        wire_writer o;
        o.u32(id);
        o.string(path);
        o.u32(1);
        o.u64(size);
        a.fx(9, o.out());
        uint8_t type = 0;
        std::string rest;
        REQUIRE(a.answer(type, rest));
        REQUIRE(type == 101);
        wire_reader r(rest);
        r.u32();
        return r.u32();
    };
    CHECK(setsize(30, "/files/none", 4096) == 2);   // SSH_FX_NO_SUCH_FILE
    CHECK(a.store.objects.count("none") == 0);
    CHECK(setsize(31, "/files/there", 4) == 0);
    CHECK(a.store.objects["there"] == "0123");
}

TEST_CASE("a backlog sent through windows of odd sizes arrives whole and in order")
{
    rig a;
    const size_t file = 2u << 20;
    std::string body(file, '\0');
    for (size_t i = 0; i < file; ++i)
        body[i] = static_cast<char>((i * 131 + i / 251) & 0xFF);
    a.store.objects["big"] = body;
    a.signed_in_sftp(64u << 10);
    wire_writer o;
    o.u32(20);
    o.string("/files/big");
    o.u32(1);
    o.u32(0);
    a.fx(3, o.out());
    uint8_t type = 0;
    std::string rest;
    REQUIRE(a.answer(type, rest));
    REQUIRE(type == 102);
    wire_reader hr(rest);
    hr.u32();
    const std::string handle(hr.string());
    const uint32_t chunk = storage::sftp::session::max_io;
    const int reads = static_cast<int>(file / chunk);
    for (int i = 0; i < reads; ++i)
    {
        wire_writer r;
        r.u32(100 + static_cast<uint32_t>(i));
        r.string(handle);
        r.u64(static_cast<uint64_t>(i) * chunk);
        r.u32(chunk);
        a.fx(5, r.out());
    }
    REQUIRE(a.out != nullptr);
    // Windows that end in the middle of packets, so every flush leaves a tail behind.
    for (int round = 0; round < 600 && !a.t->closed(); ++round)
        a.window(4999 + static_cast<uint32_t>(round % 7) * 1013);
    CHECK(a.out->pending() == 0);
    std::string got;
    int n = 0;
    while (a.answer(type, rest))
    {
        REQUIRE(type == 103);
        wire_reader r(rest);
        CHECK(r.u32() == 100 + static_cast<uint32_t>(n));
        got.append(r.string());
        ++n;
    }
    CHECK(n == reads);
    CHECK(got == body.substr(0, static_cast<size_t>(reads) * chunk));
}
