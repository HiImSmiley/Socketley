#pragma once
// WireGuard's protocol (the whitepaper, revision e2da747; wireguard.com/protocol), pure: no socket and no clock of its
// own. A device holds this node's static key and its peers; the caller hands it what arrived and what is to be sent,
// and sends what it hands back. The handshake is Noise_IKpsk2 from noise_handshake.h; this file adds what WireGuard
// adds to Noise: its construction and identifier, the messages' layout, mac1/mac2 and the cookie, TAI64N, the replay
// window, the sessions and their timers.
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <sys/socket.h>

#include "ip_block.h"
#include "replay_window.h"
#include "../crypto/noise_handshake.h"

namespace socketley::wireguard
{

inline constexpr uint8_t msg_initiation = 1, msg_response = 2, msg_cookie = 3, msg_transport = 4;
inline constexpr size_t initiation_bytes = 148, response_bytes = 92, cookie_bytes = 64;
// A transport message's head (type, receiver, counter) and the tag after its payload.
inline constexpr size_t transport_head = 16, transport_overhead = transport_head + noise::tag_bytes;
inline constexpr std::string_view identifier = "WireGuard v1 zx2c4 Jason@zx2c4.com";

// The whitepaper's timers (6.1) and limits (6.1, 5.4.6), in milliseconds and messages.
inline constexpr int64_t rekey_after_ms = 120'000, reject_after_ms = 180'000, rekey_attempt_ms = 90'000,
                         rekey_timeout_ms = 5'000, keepalive_ms = 10'000, cookie_life_ms = 120'000;
inline constexpr uint64_t rekey_after_messages = uint64_t{1} << 60;
inline constexpr uint64_t reject_after_messages = UINT64_MAX - (uint64_t{1} << 13);
// Packets kept for a peer while its handshake is under way; more are dropped, as WireGuard does past its queue.
inline constexpr size_t staged_max = 128;
// Under load (whitepaper 5.3): this many initiations with a valid mac1 in a second -- wireguard-go's handshake queue an
// eighth full -- and a second after the last such second, an initiation without a valid mac2 is answered only with a
// cookie reply, no Diffie-Hellman done for it. The secret its cookies are made with lives two minutes.
inline constexpr uint64_t under_load_initiations = 128;
inline constexpr int64_t under_load_ms = 1'000, cookie_secret_ms = 120'000;

// TAI64N of a moment given as seconds and nanoseconds since 1970: what an initiation carries against its replay.
std::array<uint8_t, 12> tai64n(int64_t seconds, uint32_t nanoseconds);

// The counters of a session's received messages already taken, 2048 back from the newest.
using replay_window = net::replay_window<2048>;

// One handshake's keys and what was counted under them.
struct session
{
    noise::aead send, recv;
    // The same keys again for each lane of a parallel batch, a context a thread, lane 0 the caller's.
    std::vector<noise::aead> send_lanes, recv_lanes;
    uint32_t local{0}, remote{0};
    uint64_t sent{0};
    replay_window seen;
    int64_t born_ms{0};
    bool initiator{false};
};

struct peer
{
    noise::key pub{};
    noise::key psk{};
    std::vector<ip_block> allowed;
    sockaddr_storage endpoint{};
    socklen_t endpoint_len{0};
    // Seconds between keepalives sent while nothing else is (persistent keepalive), 0 for none.
    uint16_t keepalive_s{0};

    // The handshake this side began, by the index it gave it; and what mac1 it carried, which a cookie reply seals to.
    std::unique_ptr<noise::ik_handshake> hs;
    uint32_t hs_local{0};
    int64_t hs_sent_ms{0};
    int64_t hs_first_ms{0};
    std::array<uint8_t, 16> last_mac1{};
    std::array<uint8_t, 16> cookie{};
    int64_t cookie_ms{-1};
    // The newest timestamp of this peer's initiations: an older or equal one is a replay.
    std::array<uint8_t, 12> newest_ts{};
    int64_t last_initiation_ms{0};

    // The session in use, the one before it (still taken from), and the one a responder made and waits to see used.
    std::unique_ptr<session> current, previous, next;
    int64_t last_sent_ms{0}, last_received_ms{0}, last_handshake_ms{0}, last_data_received_ms{0};
    int64_t last_data_sent_ms{0};
    // The first data sent since anything authentic came back: fifteen seconds after it with nothing heard, a new
    // handshake (6.4), however much more is sent meanwhile.
    int64_t unanswered_since_ms{0};
    bool keepalive_owed{false};
    uint64_t rx_bytes{0}, tx_bytes{0};
    std::deque<std::string> staged;

    // HASH("mac1----" || pub) and HASH("cookie--" || pub), the keys of this peer's MAC and cookie.
    noise::hash mac1_key{}, cookie_key{};
};

// A transport message taken from a datagram and not opened yet, for a batch of them opened in parallel.
struct rx_job
{
    peer* p{nullptr};
    session* s{nullptr};
    uint64_t counter{0};
    uint8_t* body{nullptr};
    size_t sealed{0};
    const sockaddr_storage* from{nullptr};
    socklen_t len{0};
    size_t n{0};
    bool opened{false};
};

// A datagram the device wants sent, and where.
struct outgoing
{
    sockaddr_storage to{};
    socklen_t len{0};
    std::string bytes;
};

class device
{
public:
    // `s` is this node's static key; `now_ms` the caller's clock wherever one is asked for.
    explicit device(const noise::keypair& s);

    // The peer of `pub`, made with no endpoint and no addresses when there was none.
    peer& peer_of(const noise::key& pub);
    // A peer that is no longer wanted, with its sessions.
    void remove(const noise::key& pub);
    const std::vector<std::unique_ptr<peer>>& peers() const { return m_peers; }

    // The peer whose allowed addresses hold this IP packet's destination, or none.
    peer* route(const uint8_t* packet, size_t n) const;

    // One IP packet for `p`, sealed into `out` (room for n + 16 + 16 + 15 of padding) with its length in `out_len`;
    // false when there is no session, the packet then staged and a handshake asked (tick sends it).
    bool seal(peer& p, const uint8_t* packet, size_t n, uint8_t* out, size_t& out_len, int64_t now_ms);

    // A datagram that came from `from`, opened where it is a transport message: `packet` called with each IP packet
    // that came out of it (its source among the peer's allowed addresses), and datagrams to send appended to `send`.
    // `data` may be written to (transport messages are opened where they lie).
    void receive(const sockaddr_storage& from, socklen_t len, uint8_t* data, size_t n, int64_t now_ms,
                 std::vector<outgoing>& send, const std::function<void(peer&, const uint8_t*, size_t)>& packet);

    // ─── in batches, the AEAD of many messages spread over threads (parallel_batch.h) ───
    // How many lanes a batch has: each session keeps a context of its keys for each.
    void set_lanes(unsigned lanes) { m_lanes = std::max(1u, lanes); }
    // A transport message's session and counter, nothing opened: false for a datagram that is no transport message of
    // a session of this device (receive() takes the others). `data` stays the caller's until finish().
    bool take_transport(const sockaddr_storage& from, socklen_t len, uint8_t* data, size_t n, int64_t now_ms,
                        rx_job& j);
    // The message opened on lane `lane`, from any thread: the AEAD and nothing else.
    static void open_job(rx_job& j, unsigned lane);
    // What an opened message says, in the order they came: the replay window, a session confirmed, the peer's
    // address, the packet's source checked and the packet handed on.
    void finish(rx_job& j, int64_t now_ms, std::vector<outgoing>& send,
                const std::function<void(peer&, const uint8_t*, size_t)>& packet);
    // The session a packet for `p` goes under now; null with the packet staged where there is none (wake() then).
    session* sending(peer& p, const uint8_t* packet, size_t n, int64_t now_ms);
    // A transport message's head under `s` written at `out` and the packet behind it, padded: its counter taken and
    // the peer's counters moved; seal_body then seals its body on any lane.
    uint64_t frame(peer& p, session& s, uint8_t* out, const uint8_t* packet, size_t n, size_t& out_len, int64_t now_ms);
    static bool seal_body(session& s, unsigned lane, uint64_t counter, uint8_t* body, size_t padded);

    // The timers: handshakes begun or retried, keepalives owed, sessions past their life let go.
    void tick(int64_t now_ms, std::vector<outgoing>& send);

    // A handshake begun with `p` now, the initiation appended to `send` (to its endpoint, where it has one).
    void initiate(peer& p, int64_t now_ms, std::vector<outgoing>& send);
    // After a seal that staged its packet: a handshake begun now unless one is under way and not yet due again.
    void wake(peer& p, int64_t now_ms, std::vector<outgoing>& send);

    struct counters
    {
        uint64_t handshakes_sent{0}, handshakes_done{0}, bad_mac{0}, replays{0}, unknown_index{0}, not_allowed{0},
            undecryptable{0}, staged_dropped{0}, cookies{0}, dishonest{0}, initiations_read{0}, cookies_sent{0};
    } c;

private:
    uint32_t fresh_index();
    void install(peer& p, std::unique_ptr<session> s, bool as_current);
    void flush_staged(peer& p, int64_t now_ms, std::vector<outgoing>& send);
    void to(peer& p, std::string bytes, std::vector<outgoing>& send);
    void on_initiation(const sockaddr_storage& from, socklen_t len, std::string_view msg, int64_t now_ms,
                       std::vector<outgoing>& send);
    void on_response(const sockaddr_storage& from, socklen_t len, std::string_view msg, int64_t now_ms,
                     std::vector<outgoing>& send);
    void on_cookie(std::string_view msg, int64_t now_ms);
    // Whether the responder is under load now, an initiation with a valid mac1 counted first.
    bool under_load(int64_t now_ms);
    // The cookie a sender at `from` is given now: MAC(the secret of these two minutes, its address and port).
    std::array<uint8_t, 16> cookie_for(const sockaddr_storage& from, int64_t now_ms);
    void roam(peer& p, const sockaddr_storage& from, socklen_t len);
    // What an authentic transport message does: the session confirmed, the peer's address, the packet checked and
    // handed on; for the one-at-a-time path and the batch alike.
    void delivered(peer& p, session& s, const sockaddr_storage& from, socklen_t len, uint8_t* body, size_t plain,
                   size_t n, int64_t now_ms, std::vector<outgoing>& send,
                   const std::function<void(peer&, const uint8_t*, size_t)>& packet);

    noise::keypair m_static;
    unsigned m_lanes{1};
    noise::hash m_mac1_key{};
    // HASH("cookie--" || this side's public key), which the cookie replies it sends are sealed with.
    noise::hash m_cookie_key{};
    std::array<uint8_t, 32> m_cookie_secret{};
    int64_t m_cookie_secret_ms{-1};
    int64_t m_load_window_ms{0}, m_under_load_until_ms{-1};
    uint64_t m_load_count{0};
    std::vector<std::unique_ptr<peer>> m_peers;
    // Every index this side gave, to its peer and the session (or the handshake, for hs_local).
    struct slot
    {
        peer* p{nullptr};
        session* s{nullptr};
    };
    std::unordered_map<uint32_t, slot> m_index;
};

}   // namespace socketley::wireguard
