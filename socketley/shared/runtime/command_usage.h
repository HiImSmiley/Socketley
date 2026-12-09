#pragma once
// The usage line for a daemon verb, in one place because the CLI answers
// `<verb> --help` without a daemon and the daemon answers a short argv, and two
// copies of the same sentence drift.
#include <string>
#include <string_view>

namespace command_usage {

// Empty for a verb that has no usage line of its own, which the caller reads as
// "not a daemon verb" rather than as an empty answer.
//
// ─── EVERY VERB THE CLI FORWARDS, NOT A SELECTION ───────────────────────────
// A verb missing from this list does not fall back to anything: `<verb>
// --help` is forwarded instead, and the daemon answers it by running the
// command.  `ls --help` listed the runtimes, `ping --help` pinged, and stats,
// reload, reload-lua and restart exited 0 with nothing at all.  So the list is
// the dispatch table in cli.cpp, and a verb added there belongs here.
inline constexpr std::string_view for_verb(std::string_view verb)
{
    if (verb == "create") return "create <type> <name> [flags]";
    if (verb == "attach") return "attach <type> <name> <port> [--owner <name>] [--pid <pid>]";
    if (verb == "add")    return "add <path> [--name <name>] [-s]";
    if (verb == "start")  return "start <name|pattern>... [-i]";
    if (verb == "stop")   return "stop <name|pattern>...";
    if (verb == "restart") return "restart <name> [edit flags] [-i]";
    if (verb == "remove") return "remove <name|pattern>...";
    if (verb == "owner")  return "owner <name>";
    if (verb == "send")
        return "send <name> <message> | send <mail> --to <address> [--cc|--bcc <address>] [--from <address>] "
               "[--reply-to <address>] [--subject <text>] [--text <text>] [--html <file>] [--attach <file>[:type]] "
               "[--inline <image>] [--header 'Name: value'] [--raw] | send <mail> --template <file> "
               "--to <address>|idp:<idp>[/<group>]|db:<db>/<collection>|json:<file> [--set name=value] [--lua <file>] [--ad] "
               "[--no-check] [--rate-limit <n>[/m|/h]] [--test] [--test-to <address>]";
    if (verb == "edit")   return "edit <name> [flags]";
    if (verb == "show")   return "show <name|pattern>... [--secrets]";
    if (verb == "import") return "import <name> <json>";
    if (verb == "stats")  return "stats <name|pattern>...";
    if (verb == "reload") return "reload <name|pattern>...";
    if (verb == "reload-lua") return "reload-lua <name|pattern>...";
    if (verb == "ls")     return "ls [--json|-j|--format json] [--silent|-s] [columns...]";
    if (verb == "ps")     return "ps [-a|--all] [--json|-j|--format json] [--silent|-s] [columns...]";
    if (verb == "ping")   return "ping";
    if (verb == "dashboard") return "dashboard";
    if (verb == "settings") return "settings [-a|--all] [--json|-j]";
    if (verb == "idp-user")
        return "idp-user <idp> add <user> [--password <pw>|-] [--name ..] [--email ..] [--groups a,b] [--set k=v] "
               "[--reset] | passwd <user> --password <pw>|- [--reset] | set <user> k=v... | disable|enable|logout|"
               "remove|show <user> | list | import <storage> | totp <user> on|off | "
               "app-password <user> add <label>|remove <label>|list";
    if (verb == "db-backup")  return "db-backup <db> <file>";
    if (verb == "db-restore") return "db-restore <db> <file>";
    if (verb == "search")        return "search <search> <index> [query] [--filter <f>] [--limit <n>] [--json]";
    if (verb == "search-drop")   return "search-drop <search> <index>";
    if (verb == "search-repair") return "search-repair <search> <index>";
    if (verb == "search-repartition") return "search-repartition <search> <index> <partitions>";
    if (verb == "search-reindex") return "search-reindex <mail|storage> [user]";
    if (verb == "db-query")   return "db-query <db> <collection> ['{\"where\":..,\"sort\":..,\"limit\":..,\"skip\":..}']";
    if (verb == "mqtt-pub")      return "mqtt-pub <mqtt> [--qos 0|1|2] [--retain] <topic> [payload]";
    if (verb == "mqtt-sub")      return "mqtt-sub <mqtt> <filter> [--count <n>]";
    if (verb == "mqtt-sessions") return "mqtt-sessions <mqtt>";
    if (verb == "mqtt-kick")     return "mqtt-kick <mqtt> <client> [--end]";
    if (verb == "mqtt-retained") return "mqtt-retained <mqtt> [filter] | --clear <topic>";
    if (verb == "sql-query") return "<sql> query '<statement>' [--db <database>] [--user <user>] [--json]";
    if (verb == "sql-restore") return "<sql> restore <archive url> [--at <time>]";
    if (verb == "dnssec")        return "dnssec <dns>";
    if (verb == "tunnel")
        return "tunnel <edge> invite|set <agent> [--http <name>[=<auth>],...] [--tcp <name>:<port>,...] "
               "[--udp <name>:<port>,...] | list | shares | revoke <agent> | tunnel join <edge address> [--name <agent>] "
               "[--http <service>=<host>:<port>,...] [--tcp <service>:<port>=<host>:<port>,...] "
               "[--udp <service>:<port>=<host>:<port>,...] | tunnel connect <edge address> <host>:<port>|<agent>/<service> "
               "[--idp <idp address>] | tunnel ssh <edge address> [--agent <agent>] [--idp <idp address>] | tunnel share "
               "<edge address> <port>|<address>:<port> [--public] [--for <1m to 24h>] [--idp <idp address>]";
    if (verb == "mail")
        return "mail [<mail>] [queue [filter] | show <id> | flush [id] | drop <id> | dns [--check] | suppressed | forgive <address> | "
               "unsubscribed | resubscribe <address> | learn <user>/<folder> --as spam|ham | trace <address> | usage [user] | "
               "export <user> [dir] | import <user> <file.mbox|dir> | "
               "sieve <user> list|get <name>|put <name> <file|->|check <file|->|activate <name>|deactivate|delete <name>]";
    if (verb == "metrics")
        return "metrics <metrics> query '<promql>' [--at <time>] | query_range '<promql>' [--start <time>] "
               "[--end <time>] [--step <duration>] | series '<selector>' | targets | rules | alerts [--recent] | logs ['<logql>'] [--since <duration>] [--limit <n>] | stats  [--json]";
    if (verb == "stream")
        return "stream <stream> topics | topic create <topic> [--partitions <n>] [--replicas <n>] [--keep <duration>|forever] "
               "[--compact] [--config <key>=<value>]... | topic alter <topic> [--partitions <n>] [--config <key>=[<value>]]... | "
               "topic show|delete <topic> | produce <topic> [--key <key>] [--partition <n>] [--header <key>=<value>]... "
               "[--format raw|json] [<value>] | consume <topic> [--partition <n>] [--from earliest|latest|<offset>|<time>] "
               "[--to <offset>|<time>|latest] [--group <group>] [--count <n>] [--follow] [--format raw|json] "
               "[--print key,headers,offset,time] | tail <topic> | groups | group show|delete <group> | group reset <group> "
               "--topic <topic> --to earliest|latest|<offset>|<time> | --shift <n> | --by <duration> [--execute] | lag [group] | "
               "acl list|add|remove | user add|del|list | records delete <topic>/<partition> --before <offset> | partitions | "
               "nodes | move | elect | routes | route retry <n> | dlq <topic> list|replay | replay | export | import | verify "
               "[topic] | tier status|restore | mirror list|add|promote | checkpoint [--hold <seconds>] | check | passwd";
    if (verb == "stream-check") return "stream-check <stream>";
    if (verb == "mesh")
        return "mesh <mesh> nodes | show <node> | approve <node> | expire <node> | forget <node> | rename <node> <name> | "
               "tag <node> <tags> | address <node> <address> | audit [--since <duration>] | routes [<node> --approve|--reject "
               "<prefixes or all>] | key create "
               "[--reusable] [--preapproved] [--expires <duration>] [--tags <tags>] [--user <name>] | key list | key revoke "
               "<id> | member add <name> [--hub <node>] [--public-key <key>] [--format conf|qr] [--link] [--keepalive "
               "<seconds>] [--tags <tags>] [--user <name>] | member list | member remove <name> | peers | policy set <file> | "
               "policy check <file> | policy test <source> <destination>:<port> [proto] | policy show | policy clear | mesh join "
               "<coordination address> [--name <runtime>] [--hostname <name>] [--hub <host:port>] [--key <pre-auth key>]";
    if (verb == "verb")         return "verb <name> <verb> [arguments]";
    if (verb == "cluster")
        return "cluster [ls|ps|group <name>|stats|watch|show <daemon>|raft-status|placement|"
               "create <type> <name> [flags] [--replicas <n>]|scale <name> <n>|remove <name>]";
    return {};
}

// The verb that also reads its message from a pipe, and the two whose
// argument is a set of column names -- said here so the short form and
// `--help` cannot answer with different halves of it.
inline constexpr std::string_view second_line(std::string_view verb)
{
    if (verb == "send") return "       echo 'msg' | socketley send <name>";
    if (verb == "mqtt-pub") return "       echo 'msg' | socketley mqtt-pub <mqtt> <topic>";
    if (verb == "mqtt-passwd" || verb == "stream-passwd" || verb == "sql-passwd") return "       the password is read from stdin, or asked for on a terminal";
    if (verb == "ls")
        return "       columns: --id --name --type --port --status --conn "
               "--owner --created --group";
    if (verb == "ps")
        return "       columns: --id --name --type --port --uptime --conn "
               "--owner --created";
    return {};
}

// The whole answer, so a call site spells the verb once and neither end owns
// the wording.
inline std::string line(std::string_view verb)
{
    std::string out = "usage: " + std::string(for_verb(verb)) + "\n";
    if (const std::string_view s = second_line(verb); !s.empty())
        out += std::string(s) + "\n";
    return out;
}

// ─── `socketley <type> <word> ...`: a type's own commands ───────────────────
// What a runtime type offers besides its runtimes' verbs, run without a
// runtime's name.  One table for the three that say it: the command's own
// usage line when its arguments are wrong, `socketley <name> help`, and the
// docs' CLI tab (gen.py reads this table).  A second copy for `help`, written
// before this table, lacked mesh join's --tags and --idp, sql passwd's
// --ed25519 and tunnel ssh altogether by the time it was read against these.
struct type_command
{
    std::string_view type, word, args, about;
};

inline constexpr type_command type_commands[] = {
    {"sql", "passwd", "<file> <user> [--admin] [--ed25519] | --delete",
     "Writes an account into a --users file (made if missing), asking for the password; --admin makes it a superuser, --ed25519 adds the key MariaDB clients sign in with, --delete removes it. The runtime reads the file again by itself."},
    {"mqtt", "passwd", "<file> <user> [--admin|--delete]",
     "Writes an account into a --users file for the broker, asking for the password; --delete removes it."},
    {"stream", "passwd", "<file> <user> [--admin|--delete]",
     "Writes an account into a --users file (the same format mqtt and mail read), asking for the password."},
    {"stream", "dump", "<segment file> [--records]",
     "Reads a segment file without a daemon and prints each batch, or each record with --records; exits 2 on a damaged batch."},
    {"mesh", "join", "<coordination address> [--name <runtime>] [--hostname <name>] [--hub <host:port>] [--tags <tags>] [--key <pre-auth key>] [--idp <idp address>]",
     "Makes this machine a node of a mesh network: you sign in through the coordination's idp (or use a pre-auth --key), and the node runtime is created and links."},
    {"mesh", "login", "[<node runtime>] [--idp <idp address>]",
     "Signs a node whose key expired in again at the coordination's idp; it keeps its address and name."},
    {"mesh", "status", "[--node <runtime>]",
     "Asks this machine's node (mesh, unless --node names another) for its peers, rules, firewall, DNS stub and NAT."},
    {"mesh", "netcheck", "[--node <runtime>]",
     "Asks this machine's node what its network allows: UDP, the address the internet sees, the kind of NAT, each peer's path."},
    {"mesh", "whois", "<address or name> [--node <runtime>]",
     "Asks this machine's node which node and user an address or name of the network belongs to."},
    {"mesh", "ping", "<peer> [--node <runtime>]",
     "Pings a peer from this machine's node and says which way the answer came (direct or relayed)."},
    {"tunnel", "join", "<edge address> [--name <agent>] [--http <service>=<host>:<port>,...] [--tcp <service>:<edge port>=<host>:<port>,...] [--udp <service>:<edge port>=<host>:<port>,...] [--replace] [--idp <idp address>]",
     "Makes this machine an agent of a tunnel edge, offering the services named, authorized by an admin of the edge's idp."},
    {"tunnel", "connect", "<edge address> <host>:<port>|<agent>/<service> [--idp <idp address>]",
     "Connects stdin and stdout to a service behind an edge, for ssh's ProxyCommand and the like."},
    {"tunnel", "ssh", "<edge address> [--agent <agent>] [--idp <idp address>]",
     "Connects stdin and stdout to ssh on the edge's own machine, or on an agent with --agent: ssh's ProxyCommand, through port 443."},
    {"tunnel", "share", "<edge address> <port>|<address>:<port> [--public] [--for <1m to 24h>] [--idp <idp address>]",
     "Shares a local port through an edge under a short random name, for people you choose or, with --public, for anyone, until it ends."},
};

inline constexpr const type_command* for_type(std::string_view type, std::string_view word)
{
    for (const type_command& c : type_commands)
        if (c.type == type && c.word == word)
            return &c;
    return nullptr;
}

// `socketley <type> <word> <args>`, the line a usage answer and `help` print.
inline std::string type_line(std::string_view type, std::string_view word)
{
    const type_command* c = for_type(type, word);
    return c ? "socketley " + std::string(type) + " " + std::string(word) + " " + std::string(c->args) : std::string();
}

}  // namespace command_usage
