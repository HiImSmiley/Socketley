#pragma once
// Raft's wire format between daemons: a versioned binary payload carried in an ipc_frame.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "raft.h"
#include "replica_role.h"

namespace socketley::raft::wire
{

// A peer speaking another version is refused, never guessed at.
inline constexpr uint8_t version = 1;

enum class kind : uint8_t { message = 1, hello = 2, join = 3, command = 4, lease_req = 5, lease_grant = 6, refuse = 7,
                        leader = 8 };

// The first frame on every connection a node dials, naming who is speaking.
struct hello
{
    node_id     id = no_node;
    std::string name;
    std::string addr;

    bool operator==(const hello&) const = default;
};

// A node asking the leader to add it, as a learner that is promoted once it has caught up when `voter` is set.
struct join
{
    node_id     id = no_node;
    std::string name;
    std::string addr;
    bool        voter = true;

    bool operator==(const join&) const = default;
};

// An operator's cluster command, passed by a follower to the leader as the bytes it would have proposed.
struct command
{
    std::string data;

    bool operator==(const command&) const = default;
};

// The most cache replicas one node reports on a request, far above what a node holds, so a longer list is a corrupt frame.
inline constexpr size_t max_reports = 64;
// The most replicas one node names in its status, the cluster's whole set of runtimes.
inline constexpr size_t max_status_names = 1024;

// A follower asking the leader to count it alive, and the leader's answer naming the same request and carrying the leader's commit index.
struct lease
{
    uint64_t nonce = 0;
    uint64_t index = 0;
    // On a request only: what each cache replica the node runs says about its copy, which is how the leader picks the most up-to-date one to promote.
    std::vector<cluster::replica_report> reports;
    // On a request only, after the reports: the node's use and its replicas at their limit; a request of before has none.
    cluster::node_status status = {};

    bool operator==(const lease&) const = default;
};

// The leader's answer to a join it will not act on, in words the operator of the joining node can read.
struct refusal
{
    std::string why;

    bool operator==(const refusal&) const = default;
};

struct frame
{
    wire::kind    kind = wire::kind::message;
    raft::message msg;
    wire::hello   hi;
    wire::join    req;
    wire::command cmd;
    // The body of a lease_req or a lease_grant, whichever `kind` says it is.
    wire::lease   lease;
    wire::refusal no;
};

// Names and addresses are short, so a longer one is a corrupt frame rather than a long name.
inline constexpr size_t max_label = 255;
// A cluster command is a runtime's name and flags, so a longer one is a corrupt frame.
inline constexpr size_t max_command = 8192;

// Whether a member's name or address is text a log line and a terminal take as it is: no control character in it.
bool plain_label(std::string_view s);

std::string encode(const raft::message& m);
std::string encode(const hello& h);
std::string encode(const join& j);
std::string encode(const command& c);
std::string encode(kind k, const lease& l);
std::string encode(const refusal& r);
// The answer of the node a joiner dialled, written back on the joiner's own connection: who leads the cluster as that
// node knows it, id no_node and no name while it knows of none. A joiner takes the cluster's word before it is admitted
// from that node alone, so this is how it learns whose word that is; carried in frame::hi.
std::string encode_leader(const hello& h);

// False on anything but one whole, well-formed payload of this version, with the reason in `why`.
bool decode(std::string_view payload, frame& out, std::string* why = nullptr);

// Field-by-field equality, the snapshot compared by content, for round-trip checks.
bool same(const raft::message& a, const raft::message& b);

}   // namespace socketley::raft::wire
