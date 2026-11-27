#pragma once
// Who may do what to which topic, group or the cluster, in Kafka's own words, a rule a line:
//
//   allow  User:shop        write     topic:orders
//   allow  User:billing     read      group:billing
//   allow  User:kunde-a     all       topic:kunde-a.*
//   deny   User:*           delete    topic:audit
//   allow  User:ops         all       cluster          10.0.0.0/8
//
// A name ending in '*' is a prefix (Kafka's PREFIXED), '*' alone any; a deny beats every allow; read, write, delete
// and alter imply describe, and alter-configs implies describe-configs, as they do in Kafka; the host is an address
// or a block, any when left out.
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <sys/socket.h>

#include "../../shared/net/ip_block.h"

namespace socketley::stream
{

enum class acl_op : uint8_t
{
    read, write, create, del, alter, describe, cluster_action, describe_configs, alter_configs, idempotent_write, all
};
enum class acl_resource : uint8_t { topic, group, cluster, transactional_id, delegation_token, user };

struct acl_rule
{
    bool operator==(const acl_rule& o) const
    {
        return allow == o.allow && principal == o.principal && op == o.op && resource == o.resource && name == o.name &&
               prefixed == o.prefixed && any_host == o.any_host && host_text == o.host_text;
    }
    bool allow{true};
    std::string principal;
    acl_op op{acl_op::all};
    acl_resource resource{acl_resource::topic};
    std::string name;
    bool prefixed{false};
    bool any_host{true};
    socketley::ip_block host;
    std::string host_text;
};

class acl_table
{
public:
    // The rules of `text`; false with `why` naming the line that is not one, and the rules kept as they were.
    bool parse(std::string_view text, std::string& why);
    // Whether `principal` from `peer` may do `op` to the resource `name` of `kind`.
    bool allows(std::string_view principal, acl_op op, acl_resource kind, std::string_view name, const sockaddr* peer) const;
    // The same for a principal that is also each of `groups` (Group:<name>): a deny of any of them wins, an allow of
    // any of them allows.
    bool allows(std::string_view principal, const std::vector<std::string>& groups, acl_op op, acl_resource kind,
                std::string_view name, const sockaddr* peer) const;
    // Whether a deny of `op` for the principal from `peer` names a resource of `kind` that `covers` says is reached:
    // what a pattern (a NATS wildcard) asks for is refused whole when one of the names it reaches is denied.
    template <class Covers>
    bool denies_within(std::string_view principal, acl_op op, acl_resource kind, const sockaddr* peer, Covers covers) const
    {
        for (const auto& r : m_rules)
            if (!r.allow && r.resource == kind && (r.op == op || r.op == acl_op::all) && principal_is(r.principal, principal) &&
                (r.any_host || (peer && r.host.contains(peer))) && covers(r))
                return true;
        return false;
    }
    // Whether a rule's principal names `who`: itself, or its type's wildcard (User:*).
    static bool principal_is(std::string_view rule, std::string_view who);
    const std::vector<acl_rule>& rules() const { return m_rules; }
    bool empty() const { return m_rules.empty(); }
    void assign(std::vector<acl_rule> rules) { m_rules = std::move(rules); }
    // The rules as the file has them, a line each, which parse() reads back to the same rules.
    std::string text() const;
    static std::string line(const acl_rule& r);

    // Kafka's numbers for these, as DescribeAcls carries them.
    static int8_t kafka_op(acl_op op);
    static int8_t kafka_resource(acl_resource r);
    // And back; false for a number that names no operation or resource a rule can name.
    static bool from_kafka_op(int8_t code, acl_op& out);
    static bool from_kafka_resource(int8_t code, acl_resource& out);

private:
    std::vector<acl_rule> m_rules;
};

}   // namespace socketley::stream
