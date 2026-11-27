#include "stream_acl.h"

namespace socketley::stream
{

namespace
{
bool op_of(std::string_view w, acl_op& out)
{
    static constexpr std::pair<std::string_view, acl_op> ops[] = {
        {"read", acl_op::read},
        {"write", acl_op::write},
        {"create", acl_op::create},
        {"delete", acl_op::del},
        {"alter", acl_op::alter},
        {"describe", acl_op::describe},
        {"cluster-action", acl_op::cluster_action},
        {"describe-configs", acl_op::describe_configs},
        {"alter-configs", acl_op::alter_configs},
        {"idempotent-write", acl_op::idempotent_write},
        {"all", acl_op::all},
    };
    for (const auto& [name, op] : ops)
        if (w == name)
        {
            out = op;
            return true;
        }
    return false;
}

bool resource_of(std::string_view w, acl_resource& out, std::string& name)
{
    static constexpr std::pair<std::string_view, acl_resource> kinds[] = {
        {"topic", acl_resource::topic},
        {"group", acl_resource::group},
        {"transactional-id", acl_resource::transactional_id},
        {"delegation-token", acl_resource::delegation_token},
        {"user", acl_resource::user},
    };
    if (w == "cluster")
    {
        out = acl_resource::cluster;
        name = "kafka-cluster";
        return true;
    }
    const size_t colon = w.find(':');
    if (colon == std::string_view::npos || colon + 1 == w.size())
        return false;
    for (const auto& [kind, r] : kinds)
        if (w.substr(0, colon) == kind)
        {
            out = r;
            name = std::string(w.substr(colon + 1));
            return true;
        }
    return false;
}

// The operations a rule for `granted` lets through besides itself.
bool implies(acl_op granted, acl_op asked)
{
    if (granted == asked || granted == acl_op::all)
        return true;
    if (asked == acl_op::describe)
        return granted == acl_op::read || granted == acl_op::write || granted == acl_op::del || granted == acl_op::alter;
    if (asked == acl_op::describe_configs)
        return granted == acl_op::alter_configs;
    return false;
}

bool principal_matches(std::string_view rule, std::string_view who)
{
    if (rule == who)
        return true;
    // "User:*" is every user, as Kafka's wildcard principal.
    const size_t colon = rule.find(':');
    return colon != std::string_view::npos && rule.substr(colon + 1) == "*" && who.starts_with(rule.substr(0, colon + 1));
}
}   // namespace

bool acl_table::principal_is(std::string_view rule, std::string_view who) { return principal_matches(rule, who); }

bool acl_table::parse(std::string_view text, std::string& why)
{
    std::vector<acl_rule> rules;
    size_t n = 0;
    while (!text.empty())
    {
        ++n;
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        std::vector<std::string_view> f;
        for (size_t i = 0; i < line.size();)
        {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
                ++i;
            size_t e = i;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t' && line[e] != '\r')
                ++e;
            if (e > i)
                f.push_back(line.substr(i, e - i));
            i = e;
        }
        if (f.empty())
            continue;
        const std::string where = "line " + std::to_string(n) + ": ";
        if (f.size() < 4 || f.size() > 5 || (f[0] != "allow" && f[0] != "deny"))
        {
            why = where + "a rule is allow|deny <principal> <operation> <resource> [host]";
            return false;
        }
        acl_rule r;
        r.allow = f[0] == "allow";
        r.principal = std::string(f[1]);
        if (r.principal.find(':') == std::string::npos)
        {
            why = where + "a principal is User:<name>, User:* or Runtime:<name>";
            return false;
        }
        if (!op_of(f[2], r.op))
        {
            why = where + std::string(f[2]) + " is no operation: read, write, create, delete, alter, describe, "
                                              "describe-configs, alter-configs, idempotent-write, cluster-action, all";
            return false;
        }
        if (!resource_of(f[3], r.resource, r.name) || r.name.empty())
        {
            why = where + std::string(f[3]) + " is no resource: topic:<name>, group:<name>, transactional-id:<name>, "
                                              "user:<name> or cluster";
            return false;
        }
        if (r.name.size() > 1 && r.name.back() == '*')
        {
            r.prefixed = true;
            r.name.pop_back();
        }
        if (f.size() == 5 && f[4] != "*")
        {
            if (!socketley::ip_block::parse(f[4], r.host))
            {
                why = where + std::string(f[4]) + " is no address or block of them";
                return false;
            }
            r.any_host = false;
            r.host_text = std::string(f[4]);
        }
        rules.push_back(std::move(r));
    }
    m_rules = std::move(rules);
    return true;
}

bool acl_table::allows(std::string_view principal, acl_op op, acl_resource kind, std::string_view name,
                       const sockaddr* peer) const
{
    bool allowed = false;
    for (const auto& r : m_rules)
    {
        if (r.resource != kind || !principal_matches(r.principal, principal))
            continue;
        if (!(r.name == "*" || (r.prefixed ? name.starts_with(r.name) : name == r.name)))
            continue;
        if (!r.any_host && (!peer || !r.host.contains(peer)))
            continue;
        // A deny of an operation takes away everything it would imply; a deny of describe does not take read.
        if (!r.allow && (r.op == op || r.op == acl_op::all))
            return false;
        if (r.allow && implies(r.op, op))
            allowed = true;
    }
    return allowed;
}

bool acl_table::allows(std::string_view principal, const std::vector<std::string>& groups, acl_op op,
                       acl_resource kind, std::string_view name, const sockaddr* peer) const
{
    if (groups.empty())
        return allows(principal, op, kind, name, peer);
    bool allowed = false;
    const auto is_one = [&](const std::string& p) {
        if (principal_matches(p, principal))
            return true;
        for (const auto& g : groups)
            if (principal_matches(p, "Group:" + g))
                return true;
        return false;
    };
    for (const auto& r : m_rules)
    {
        if (r.resource != kind || !is_one(r.principal))
            continue;
        if (!(r.name == "*" || (r.prefixed ? name.starts_with(r.name) : name == r.name)))
            continue;
        if (!r.any_host && (!peer || !r.host.contains(peer)))
            continue;
        if (!r.allow && (r.op == op || r.op == acl_op::all))
            return false;
        if (r.allow && implies(r.op, op))
            allowed = true;
    }
    return allowed;
}

int8_t acl_table::kafka_op(acl_op op)
{
    switch (op)
    {
        case acl_op::all: return 2;
        case acl_op::read: return 3;
        case acl_op::write: return 4;
        case acl_op::create: return 5;
        case acl_op::del: return 6;
        case acl_op::alter: return 7;
        case acl_op::describe: return 8;
        case acl_op::cluster_action: return 9;
        case acl_op::describe_configs: return 10;
        case acl_op::alter_configs: return 11;
        case acl_op::idempotent_write: return 12;
    }
    return 0;
}

int8_t acl_table::kafka_resource(acl_resource r)
{
    switch (r)
    {
        case acl_resource::topic: return 2;
        case acl_resource::group: return 3;
        case acl_resource::cluster: return 4;
        case acl_resource::transactional_id: return 5;
        case acl_resource::delegation_token: return 6;
        case acl_resource::user: return 7;
    }
    return 0;
}

bool acl_table::from_kafka_op(int8_t code, acl_op& out)
{
    for (const acl_op op : {acl_op::all, acl_op::read, acl_op::write, acl_op::create, acl_op::del, acl_op::alter,
                            acl_op::describe, acl_op::cluster_action, acl_op::describe_configs, acl_op::alter_configs,
                            acl_op::idempotent_write})
        if (kafka_op(op) == code)
        {
            out = op;
            return true;
        }
    return false;
}

bool acl_table::from_kafka_resource(int8_t code, acl_resource& out)
{
    for (const acl_resource r : {acl_resource::topic, acl_resource::group, acl_resource::cluster,
                                 acl_resource::transactional_id, acl_resource::delegation_token, acl_resource::user})
        if (kafka_resource(r) == code)
        {
            out = r;
            return true;
        }
    return false;
}

std::string acl_table::line(const acl_rule& r)
{
    static constexpr std::string_view ops[] = {"read", "write", "create", "delete", "alter", "describe", "cluster-action",
                                               "describe-configs", "alter-configs", "idempotent-write", "all"};
    static constexpr std::string_view kinds[] = {"topic", "group", "cluster", "transactional-id", "delegation-token", "user"};
    std::string out = r.allow ? "allow " : "deny ";
    out.append(r.principal).append(" ").append(ops[static_cast<size_t>(r.op)]).append(" ");
    if (r.resource == acl_resource::cluster)
        out += "cluster";
    else
        out.append(kinds[static_cast<size_t>(r.resource)]).append(":").append(r.name).append(r.prefixed ? "*" : "");
    if (!r.any_host)
        out.append(" ").append(r.host_text);
    return out;
}

std::string acl_table::text() const
{
    std::string out;
    for (const auto& r : m_rules)
        out += line(r) + "\n";
    return out;
}

}   // namespace socketley::stream
