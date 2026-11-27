#pragma once
// A mesh coordination's registry: the network's ranges, its nodes, its static members, its pre-auth keys and the
// join tokens it gave, kept in one file of lines with a version line first, rewritten whole and synced before a change
// is answered.  Pure but for load() and save().
//
// ─── THE FILE ───────────────────────────────────────────────────────────────
//   <state>/mesh/<name>/registry
//     socketley-mesh-registry 1
//     network <prefix4> <prefix6> <next id>
//     node <id> <name> <user> <machine key> <node key> <v4> <v6> <created> <expires> approved|pending <tags> <hub>
//     member <id> <name> <user> <public key> <v4> <v6> <hub node id> <keepalive> <created> <tags>
//     key <id> <sha256 hex of the secret> <reusable 0|1> <expires> <tags> <user> <used 0|1> <preapproved 0|1>
//     join <id> <sha256 hex of the token> <user> <expires>
//     released <address> <until>
//   keys Base64, times seconds since the epoch, 0 for never; an empty field is written `-`.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "../../shared/crypto/noise_primitives.h"
#include "../../shared/net/ip_block.h"
#include "../../shared/persist/durable_journal.h"

namespace socketley::mesh
{

struct node_record
{
    uint32_t id{0};
    std::string name;
    std::string user;
    noise::key machine{};
    noise::key node{};
    ip_block v4;
    ip_block v6;
    int64_t created{0};
    int64_t expires{0};
    bool approved{true};
    std::string tags;
    std::string hub;
    // The idp account and the moment of the sign-in it joined by, for a person's node: its key ends with that
    // sign-in (signed out everywhere, disabled, removed). Empty for a node a pre-auth key let in.
    std::string sub;
    int64_t signed_in_ms{0};
};

struct member_record
{
    uint32_t id{0};
    std::string name;
    std::string user;
    noise::key pub{};
    ip_block v4;
    ip_block v6;
    uint32_t hub{0};
    uint16_t keepalive{0};
    int64_t created{0};
    std::string tags;
    // The prefixes behind it, a router with a WireGuard app (a FRITZ!Box, an OpenWrt): its hub carries them to it.
    std::vector<ip_block> routes;
    // Everything it sends goes through its hub (member add --exit-node).
    bool exit{false};
};

struct preauth_key
{
    std::string id;
    std::string hash;
    bool reusable{false};
    int64_t expires{0};
    std::string tags;
    std::string user;
    bool used{false};
    bool preapproved{false};
    // The nodes it lets in are gone half an hour after they were last linked (CI runs, containers).
    bool ephemeral{false};
    // It lets another coordination in as a replica, which is handed the network's key, and lets in nothing else.
    bool control{false};
};

struct join_token
{
    std::string id;
    std::string hash;
    std::string user;
    int64_t expires{0};
    std::string sub;
    int64_t signed_in_ms{0};
};

// A prefix a node offers to route, and whether an admin let the network use it.
struct route_record
{
    uint32_t node{0};
    ip_block prefix;
    bool approved{false};
    // An address an app connector resolved a name of its app to: its hello does not offer it, and it stays.
    bool app{false};
};

// A service with an address and a name of its own, on a port of the node that hosts it: what a rule names instead of
// the whole node.
struct service_record
{
    uint32_t id{0};
    std::string name;
    uint32_t host{0};
    uint16_t port{0};
    ip_block v4;
    ip_block v6;
    std::string tags;
};

// A name of the network an admin gave an address that is no member's: a printer behind a router.
struct name_record
{
    std::string name;
    ip_block addr;
};

// A relay of its own that joined the coordination: where nodes reach it and the key it proves.
struct relay_record
{
    uint32_t id{0};
    std::string name;
    noise::key machine{};
    std::string region;
    std::string url;
    int64_t created{0};
};

// A coordination of the network, where there is more than one: its number in their Raft group and where it is reached.
struct replica_record
{
    uint32_t id{0};
    std::string url;
};

struct released_address
{
    ip_block addr;
    int64_t until{0};
};

// How long an address freed by a removal stays unused, so a rule or a cache that still names it reaches nobody else.
inline constexpr int64_t release_hold_s = 30 * 86400;

class registry
{
public:
    ip_block prefix4;
    ip_block prefix6;
    uint32_t next_id{1};
    std::vector<node_record> nodes;
    std::vector<member_record> members;
    std::vector<preauth_key> keys;
    std::vector<join_token> joins;
    std::vector<released_address> released;
    std::vector<relay_record> relays;
    std::vector<name_record> names;
    std::vector<service_record> services;
    std::vector<replica_record> replicas;

    // A network of its own: a random /16 in 100.64.0.0/10 without Tailscale's 100.100/16 and ChromeOS' 100.115/16,
    // and a random /64 in fd7a:115c:a1e0::/48; or the ranges `prefixes` names.  False with `why`.
    bool create(std::string_view prefixes, std::string& why);

    // The next free address of each range, none of them a node's, a member's or held after a removal.
    bool allocate(ip_block& v4, ip_block& v6, int64_t now) const;
    // A name no node or member has, `want` made a DNS label and numbered when it is taken.
    std::string free_name(std::string_view want, uint32_t except_id = 0) const;
    // An address the operator chose, checked: within the range and nobody's.
    bool address_free(const ip_block& a, uint32_t except_id) const;

    node_record* node_by_id(uint32_t id);
    const node_record* node_by_id(uint32_t id) const { return const_cast<registry*>(this)->node_by_id(id); }
    node_record* node_by_machine(const noise::key& machine);
    node_record* node_by_name(std::string_view name);
    relay_record* relay_by_machine(const noise::key& machine);
    const relay_record* relay_by_id(uint32_t id) const;
    member_record* member_by_name(std::string_view name);

    // A node's or member's removal, its addresses held for release_hold_s.
    bool remove_node(std::string_view name, int64_t now);
    bool remove_member(std::string_view name, int64_t now);
    // What has expired forgotten: join tokens, held addresses, used one-time keys.
    void prune(int64_t now);

    std::vector<route_record> routes;
    // The ids of the nodes an ephemeral key let in.
    std::vector<uint32_t> ephemeral;

    std::string render() const;
    // The registry of `text`; false with `why` naming the line, and for a newer version than this build reads.
    bool parse(std::string_view text, std::string& why);

    bool load(const std::string& path, bool& existed, std::string& why);
    bool save(const std::string& path, std::string& why) const;
};

// The registry on the disk: its text as the snapshot (`registry`, the file a build before this one kept whole), and
// beside it a journal (`registry.journal`, shared/persist/durable_journal) of the lines each change took away and
// added, synced before the change is answered. A record sets a line or takes it away, so a journal replayed over a
// snapshot that holds its records already leaves the same registry. Past `compact_after` records the journal is folded
// into the snapshot.
class registry_store
{
public:
    static constexpr uint64_t compact_after = 512;

    // The registry of `dir`, its journal replayed and opened for the next change; `existed` false, and nothing
    // opened, where there is none yet. False with `why` for files that do not read.
    bool open(const std::string& dir, registry& out, bool& existed, std::string& why);
    // A registry just made, written whole as the first snapshot, its journal begun.
    bool create(const std::string& dir, const registry& r, std::string& why);
    // What changed in `r` since the last save, in the journal and on the disk before this returns.
    // `record`, where given, is the change as lines taken away (-) and added (+), a newline after each; empty for none.
    bool save(const registry& r, std::string& why, std::string* record = nullptr);
    // The registry's lines as last saved: what a snapshot of it is.
    std::string text() const;
    // `lines` with a change's record laid over them, in place; the same record twice leaves the same lines.
    static void lay(std::vector<std::string>& lines, std::string_view record);
    static std::vector<std::string> lines_in(std::string_view text);
    // The registry `lines` are, its nodes and members in the order they joined; false with `why`, `out` untouched.
    static bool read(const std::vector<std::string>& lines, registry& out, std::string& why);
    static std::string text_of(const std::vector<std::string>& lines);
    uint64_t journal_records() const { return m_journal.records(); }

private:
    bool begin(const std::string& dir, uint64_t records, std::string& why);

    durable_journal m_journal;
    // The registry's lines as last saved, the version line apart, sorted.
    std::vector<std::string> m_lines;
};

// Text forms shared with the CLI's answers.
std::string block_text(const ip_block& b, bool with_bits = true);
std::string key_text(const noise::key& k);
bool key_of_text(std::string_view b64, noise::key& out);
// A DNS label from any text: lower case letters, digits and hyphens, at most 63, never empty.
std::string label_of(std::string_view s);

}   // namespace socketley::mesh
