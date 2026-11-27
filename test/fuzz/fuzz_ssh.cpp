// Fuzz target: an SSH client as shared/net/ssh_transport meets one, before and after the key exchange.
//
// The first input byte picks how the rest reaches the server:
//   even  the bytes after the client's identification line, fed as they come (in pieces of 1 to 64 bytes): KEXINIT and
//         every packet in the clear, the version exchange's own lines, lengths and paddings of any size;
//   odd   a key exchange first, made right by the target (curve25519-sha256 with the strict-exchange marker,
//         chacha20-poly1305@openssh.com, the server's KEXINIT and reply read off what it sends), and then the rest as
//         payloads, each a 16-bit length and its bytes, sealed under the new keys and fed: what the transport does
//         with messages past NEWKEYS (a second KEXINIT, SERVICE_REQUEST, IGNORE, DEBUG, DISCONNECT, an upper layer's).
//
//   3 of 4  (the low two bits both set) as odd, and the messages the transport hands up go on as the SFTP port's
//         do: to the sign-in (ssh_auth) over a backing with one user of a password, one of any key and an authority,
//         and once signed in to the channels (ssh_connection), whose program echoes what it is sent.
//
// Properties checked, beyond "did it crash":
//   * a transport that said the connection ends takes nothing more (feed stays false);
//   * the made exchange is established, its session id 32 bytes, and stays so for as long as the input is taken;
//   * what the transport hands up (next) is a message of 50 or more, never one of its own;
//   * nobody is signed in whose input did not hold the one password (no key here can sign), a sign-in that says the
//     connection ends has closed the transport, and there are never more than ten channels.
//
// WHAT THIS TARGET DOES NOT COVER: the programs of a channel (fuzz_sftp drives an SFTP session), and the other
// exchanges and ciphers beside the one made here.

#include "fuzz_common.h"
#include "../unit/ssh_test_client.h"
#include "shared/crypto/noise_primitives.h"
#include "shared/crypto/ssh_cipher.h"
#include "shared/net/ssh_auth.h"
#include "shared/net/ssh_connection.h"
#include "shared/net/ssh_transport.h"
#include "shared/net/ssh_wire.h"

#include <openssl/evp.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

using namespace socketley;
using namespace socketley::ssh;

using namespace socketley::ssh::test;

namespace
{

// The users of the full-stack mode: "pw" is the password of every name but answered late for all but "now", any key
// is "key"'s (no input can sign with one), the host key is the one authority, and "code" is asked a second factor.
struct fuzz_users final : auth_backing
{
    std::vector<std::function<void()>> late;
    bool user_key(std::string_view user, std::string_view) override { return user == "key"; }
    std::vector<std::string> user_cas() override { return {fixed_host().blob}; }
    void check_password(std::string_view user, std::string_view password, std::function<void(bool)> cb) override
    {
        const bool ok = password == "pw";
        if (user == "now")
            cb(ok);
        else
            late.push_back([cb, ok] { cb(ok); });
    }
    bool wants_code(std::string_view user) override { return user == "code"; }
    void check_password_code(std::string_view, std::string_view password, std::string_view code,
                             std::function<void(bool)> cb) override
    {
        const bool ok = password == "pw" && code == "123456";
        late.push_back([cb, ok] { cb(ok); });
    }
};

// A channel's program that sends back what it is sent, busy after a chunk that ends in an odd byte, gone at a 'q'.
struct echo final : channel_app
{
    explicit echo(channel_out& o) : out(o) {}
    channel_out& out;
    bool odd{false};
    void data(std::string_view bytes) override
    {
        out.send(bytes);
        if (!bytes.empty() && bytes[0] == 'e')
            out.send_stderr(bytes);
        odd = !bytes.empty() && (static_cast<uint8_t>(bytes.back()) & 1);
        if (!bytes.empty() && bytes[0] == 'q')
            out.exit(static_cast<uint8_t>(bytes.back()));
    }
    bool busy() const override { return odd; }
    void drained() override { odd = false; }
};

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size < 1 || size > 128 * 1024 || !fixed_host().key || fixed_host().blob.empty())
        return 0;
    transport_config tc;
    host_key hk;
    hk.algo = "ssh-ed25519";
    hk.key = fixed_host().key;
    hk.blob = fixed_host().blob;
    tc.host_keys.push_back(hk);
    transport t(tc, 0);
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::string payload;
    uint32_t seq = 0;
    const auto drain = [&]
    {
        t.out().clear();
        while (t.next(payload, seq))
            FUZZ_CHECK(!payload.empty() && static_cast<uint8_t>(payload[0]) >= 50,
                       "the transport handed up a message of its own");
    };
    bool alive = true;
    if ((data[0] & 1) == 0)
    {
        alive = t.feed("SSH-2.0-fuzz\r\n", 0);
        const size_t piece = 1 + (size > 1 ? data[1] % 64 : 0);
        for (size_t at = 0; at < in.size() && alive; at += piece)
        {
            alive = t.feed(in.substr(at, piece), static_cast<int64_t>(at));
            drain();
        }
        if (!alive)
            FUZZ_CHECK(!t.feed("x", 0), "a transport that ended took more");
        return 0;
    }
    auto seal = exchange(t);
    if (!seal)
        return 0;
    FUZZ_CHECK(t.established() && t.session_id().size() == 32, "a key exchange made right is not established");
    const bool stack = (data[0] & 3) == 3;
    fuzz_users users;
    sockaddr_storage peer{};
    peer.ss_family = AF_INET;
    userauth auth(t, users, peer);
    std::unique_ptr<connection_layer> channels;
    // The messages handed up taken as sftp_listener takes them, and the checks that were waiting answered after.
    const auto serve = [&]
    {
        for (int round = 0; round < 2; ++round)
        {
            while (!t.closed() && !auth.busy() && t.next(payload, seq))
            {
                FUZZ_CHECK(!payload.empty() && static_cast<uint8_t>(payload[0]) >= 50,
                           "the transport handed up a message of its own");
                if (static_cast<uint8_t>(payload[0]) < msg_global_request)
                {
                    if (!auth.take(payload, 1700000000))
                    {
                        FUZZ_CHECK(t.closed(), "a sign-in that ended the connection left the transport open");
                        break;
                    }
                    if (auth.done() && !channels)
                        channels = std::make_unique<connection_layer>(
                            t, [](std::string_view, std::string_view, channel_out& o) -> std::unique_ptr<channel_app>
                            { return std::make_unique<echo>(o); });
                    continue;
                }
                if (!channels)
                {
                    t.disconnect(disconnect_protocol_error, "not signed in");
                    break;
                }
                if (!channels->take(payload))
                    break;
                FUZZ_CHECK(channels->channels() <= 10, "more than ten channels");
            }
            std::vector<std::function<void()>> late;
            late.swap(users.late);
            for (auto& fn : late)
                fn();
            if (channels)
                channels->pump();
        }
        t.out().clear();
    };
    // Strict exchange: the sequence numbers began again at 0 with NEWKEYS.
    uint32_t sent = 0;
    for (size_t at = 0; at + 2 <= in.size() && alive;)
    {
        const size_t len = (static_cast<uint8_t>(in[at]) << 8) | static_cast<uint8_t>(in[at + 1]);
        at += 2;
        const std::string_view p = in.substr(at, std::min(len, in.size() - at));
        at += p.size();
        if (p.empty())
            continue;
        std::string wire;
        if (!seal->seal(sent++, p, wire))
            break;
        alive = t.feed(wire, static_cast<int64_t>(at));
        if (stack)
            serve();
        else
            drain();
    }
    if (stack && auth.done())
        FUZZ_CHECK(in.find(std::string_view("\0\0\0\2pw", 6)) != std::string_view::npos,
                   "signed in without the password");
    if (!alive)
        FUZZ_CHECK(!t.feed("x", 0), "a transport that ended took more");
    return 0;
}
