#pragma once
// A connection at a coordination's front: a request being read, a node's, relay's or coordination's link after its
// upgrade, or a Tailscale client's control connection.
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>

#include "mesh_link.h"
#include "mesh_tailscale.h"
#include "../../shared/http/conn_server.h"
#include "../../shared/http/h2_session.h"

namespace socketley::mesh
{

// A stream of a Tailscale client's HTTP/2: its request as it comes, and whether it is the one its maps go out on.
struct ts_stream
{
    std::unique_ptr<socketley::h2::stream> h2s{std::make_unique<socketley::h2::stream>()};
    std::string head;
    std::string body;
    bool asked{false};
    bool map{false};
};

struct ts_session
{
    ts::records rec;
    noise::key machine{};
    uint16_t version{0};
    socketley::h2::session<ts_stream*> s;
    // The streams by number, which own what the session holds pointers to.
    std::unordered_map<uint32_t, std::unique_ptr<ts_stream>> owned;
    // A frame cut off by the end of a record.
    std::string frag;
    // The node this client is, once it asked for its map; the stream its maps go out on, and how.
    uint32_t node_id{0};
    uint32_t map_sid{0};
    bool zstd{false};
    // The map it was last sent, as its length and hash, and when it last heard anything on the stream.
    uint64_t map_hash{0};
    size_t map_size{0};
    bool map_sent{false};
    int64_t last_sent{0};
    bool in_serve{false};
};

struct front_conn : http::server_conn
{
    std::shared_ptr<link> l;
    // A Tailscale client's connection: the records after its handshake and the HTTP/2 inside them.
    std::unique_ptr<ts_session> ts;
    // A relay's link, not a node's, and the UDP sessions it was last told, by their hash.
    bool relay{false};
    bool sessions_sent{false};
    uint64_t sessions_hash{0};
    // Whether the far end is the entrance or another process of this user, root or the daemon's account, whose
    // X-Forwarded-For is believed: -1 until its first request, then learnt once for the connection.
    int8_t forwards{-1};
    // What another local user's attempts are counted under, "uid <n>", so they bar him and not 127.0.0.1.
    std::string local_user;
};

}   // namespace socketley::mesh
