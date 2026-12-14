// `socketley <runtime> <verb> ...`: whatever belongs to one runtime said with its name first, the verb read against
// its type and the command it has always been run as. The older forms (`db-query <db>`, `mqtt-pub <mqtt>`,
// `tunnel <edge> invite`, `metrics <metrics> query`, ...) stay, so a script and the dashboard keep working.
#include <algorithm>
#include "../shared/net/bind_address.h"
#include "cli.h"

#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <thread>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>

#include "../daemon/ipc_client.h"
#include "../shared/ipc/ipc_framing.h"
#include "../shared/json/json_doc.h"
#include "../shared/net/ip_block.h"
#include "../shared/net/mesh_whois.h"
#include "../shared/net/unix_listener.h"
#include "../shared/util/base64.h"
#include "../shared/util/byte_codec.h"
#include "../shared/ipc/stream_command.h"
#include "../shared/runtime/command_usage.h"

namespace
{

// How a verb becomes the command it stands for: `<cmd> <name> <rest>`, `<cmd> <name> <verb> <rest>`, or
// `<cmd> <name> <word> <rest>`.
enum class shape : uint8_t { name_rest, name_verb_rest, name_word_rest };

struct verb
{
    std::string_view type, name, cmd;
    shape how;
    std::string_view word, help;
    // What it does, a sentence or two: `help` prints it under the verb, and the docs' CLI tab of the runtime type
    // (gen.py reads this table).
    std::string_view about;
};

constexpr verb verbs[] = {
    {"db", "query", "db-query", shape::name_rest, {}, "query <collection> ['<query json>']",
     "Prints the documents of a collection that a query finds, as the db API answers them; without a query, every document."},
    {"db", "backup", "db-backup", shape::name_rest, {}, "backup <file>",
     "Writes every document of the runtime into one file, off its event loop, while it keeps serving."},
    {"db", "restore", "db-restore", shape::name_rest, {}, "restore <file>",
     "Replaces the runtime's documents with those of a backup file, which is read whole and checked first."},
    {"search", "search", "search", shape::name_rest, {}, "search <index> [query] [--filter <f>] [--limit <n>] [--json]",
     "Searches an index and prints each hit's document on a line, then how many matched; --json prints the API's answer."},
    {"search", "drop", "search-drop", shape::name_rest, {}, "drop <index>",
     "Deletes an index and its documents, and waits until it is gone."},
    {"search", "repair", "search-repair", shape::name_rest, {}, "repair <index>",
     "Rewrites an index's segment files into one, and waits until that is done."},
    {"search", "repartition", "search-repartition", shape::name_rest, {}, "repartition <index> <partitions>",
     "Builds the index again in another number of partitions (1 to 64) from its documents, then swaps it in."},
    {"mqtt", "pub", "mqtt-pub", shape::name_rest, {}, "pub [--qos 0|1|2] [--retain] <topic> [payload]",
     "Publishes a message as the broker's own, with a QoS and retained if asked."},
    {"mqtt", "sub", "mqtt-sub", shape::name_rest, {}, "sub <filter> [--count <n>]",
     "Prints every message whose topic matches the filter, one JSON line each, until ^C or --count messages."},
    {"mqtt", "sessions", "mqtt-sessions", shape::name_rest, {}, "sessions",
     "Lists the broker's sessions on every shard as JSON: client id, whether connected, subscriptions and what is queued."},
    {"mqtt", "kick", "mqtt-kick", shape::name_rest, {}, "kick <client> [--end]",
     "Disconnects a client without sending its will; the session stays for it to come back to, unless --end."},
    {"mqtt", "retained", "mqtt-retained", shape::name_rest, {}, "retained [filter] | --clear <topic>",
     "Lists the retained messages under a topic filter (# for all), or with --clear removes the one on a topic."},
    {"idp", "user", "idp-user", shape::name_rest, {}, "user add|set|del|list|show|reset ...",
     "Manages the provider's accounts: add, change, disable, delete, list, show, or make a one-time reset link."},
    {"idp", "provider", "idp-provider", shape::name_rest, {},
     "provider ls|add [provider]|update|remove|enable|disable <provider>|export|import|export-to <idp,...>",
     "Sets up the providers a person signs in through (google, outlook, apple, github, discord, steam, email, oidc:<name>), "
     "turns them on and off, and copies them, secrets with them, to another idp."},
    {"idp", "ssh-ca", "idp-ssh", shape::name_word_rest, "ca", "ssh-ca",
     "Prints the public key of the provider's SSH certificate authority, for sshd's TrustedUserCAKeys."},
    {"idp", "login", "login", shape::name_rest, {}, "login [--client <id>]",
     "Signs you in at this provider with a code you approve in a browser (the device grant), for the commands that need you."},
    {"idp", "logout", "logout", shape::name_rest, {}, "logout",
     "Signs you out of this provider on this machine and forgets the kept login."},
    {"idp", "ssh-cert", "ssh-cert", shape::name_rest, {}, "ssh-cert [--key <file.pub>]",
     "Gets an SSH certificate for your key from the provider you signed in to, written where ssh finds it."},
    {"idp", "kerberos", "verb", shape::name_verb_rest, {}, "kerberos",
     "Shows the Kerberos KDC of --kerberos: realm, port, keytab, requests answered and refused, and each service principal."},
    {"dns", "dnssec", "dnssec", shape::name_rest, {}, "dnssec",
     "Prints the DS records each signed zone needs at its parent (the registrar), making the keys first if there are none yet."},
    {"shield", "bans", "verb", shape::name_verb_rest, {}, "bans [--json]",
     "Lists the bans, newest first: prefix, reason, time left and where each came from, then each block list's size."},
    {"shield", "ban", "verb", shape::name_verb_rest, {}, "ban <address or network> [<duration>]",
     "Bans an address or a network by hand, until it is lifted or for a duration such as 1d; never one that is never banned."},
    {"shield", "unban", "verb", shape::name_verb_rest, {}, "unban <address or network>",
     "Lifts the ban of exactly that address or network, forgets its history, and tells the other shields of --nodes."},
    {"shield", "why", "verb", shape::name_verb_rest, {}, "why <address>",
     "Says what holds for one address now: never banned and by which rule, banned and by what, or free."},
    {"sql", "query", "sql-query", shape::name_rest, {}, "query '<statement>' [--db <database>] [--user <user>] [--json]",
     "Runs one SQL statement as an account and prints the rows as a table, or as JSON with --json."},
    {"sql", "restore", "sql-restore", shape::name_rest, {}, "restore <archive url> [--at <time>]",
     "Fills an empty runtime from an --archive: each database from its newest base backup and the log after it, or as it was --at a time."},
    {"sql", "backup", "verb", shape::name_verb_rest, {}, "backup [database]",
     "Starts a base backup of every database, or of one, into --archive."},
    {"sql", "backups", "verb", shape::name_verb_rest, {}, "backups [database]",
     "Shows each database's archive: its newest base backup, the one being taken, and how far the log is archived."},
    {"sql", "nodes", "verb", shape::name_verb_rest, {}, "nodes",
     "On a node of --nodes: each database's term, whether this node leads or follows it, its leader, and the log committed and applied here."},
    {"sql", "psql", "psql", shape::name_rest, {}, "psql [database] [user]",
     "Opens psql (or the mysql client under --protocol mysql) on the runtime's own address."},
    {"sql", "sessions", "verb", shape::name_verb_rest, {}, "sessions",
     "Lists every connection: id, user, database, application, state, address, TLS and age."},
    {"sql", "kill-session", "verb", shape::name_verb_rest, {}, "kill-session <id>",
     "Ends one session by the id sessions shows; its client gets SQLSTATE 57P01."},
    {"sql", "top", "verb", shape::name_verb_rest, {}, "top [--by time|calls|p99|errors] [n]",
     "Lists the statements that cost the most, by normalized text: calls, total and mean time, p99, rows and errors."},
    {"sql", "slow", "verb", shape::name_verb_rest, {}, "slow",
     "Shows the last hundred statements that took longer than --slow."},
    {"sql", "databases", "verb", shape::name_verb_rest, {}, "databases",
     "Lists each database: its shard, sessions, size on disk and in cache, its log, commits, and whether it is ok or read-only."},
    {"sql", "checkpoint", "verb", shape::name_verb_rest, {}, "checkpoint [database]",
     "Starts a checkpoint of every database, or of one: dirty pages written out and the log trimmed."},
    {"sql", "locks", "verb", shape::name_verb_rest, {}, "locks",
     "Lists every lock held or waited for, as pg_locks does: database, session, what is locked, the mode and whether it waits."},
    {"storage", "shares", "verb", shape::name_verb_rest, {}, "shares",
     "Lists the network drives' shares: each name, its bucket and folder, and the settings that differ from the defaults."},
    {"storage", "sessions", "verb", shape::name_verb_rest, {}, "sessions",
     "Lists the signed-in SMB sessions of every shard: user, address, dialect, encryption, open files and since when."},
    {"storage", "opens", "verb", shape::name_verb_rest, {}, "opens",
     "Lists the files and folders open over SMB right now, with who has them open and their leases."},
    {"storage", "disconnect", "verb", shape::name_verb_rest, {}, "disconnect <session id|user|address>",
     "Ends every SMB connection of a session, of a user or from an address at once."},
    {"storage", "audit", "verb", shape::name_verb_rest, {}, "audit [count] [--user <name>] [--action <action>] [--json]",
     "Prints the latest lines of the drives' audit (sign-ins, writes, renames, deletes, refusals), filtered by user or action."},
    {"storage", "share-file", "verb", shape::name_verb_rest, {}, "share-file [--set <text>]",
     "Prints the --shares file, or with --set replaces it with new text after checking that it is valid."},
    {"storage", "snapshot", "verb", shape::name_verb_rest, {}, "snapshot <share> <name> [remove]",
     "Names this moment as a snapshot of a share, so every file's version of now is kept; with remove, lets it go."},
    {"storage", "snapshots", "verb", shape::name_verb_rest, {}, "snapshots [share]",
     "Lists the snapshots of one share or all, with their time, bucket and folder."},
    {"dns", "lookup", "verb", shape::name_verb_rest, {}, "lookup <name> [type] [--client <address>] [--trace]",
     "Shows what a client is answered for a name and why: resolved, cached, blocked (by which list or line) or refused, and how long it took."},
    {"dns", "flush", "verb", shape::name_verb_rest, {}, "flush [name]",
     "Empties the resolver's cache for one name, or the whole cache on every shard."},
    {"dns", "top", "verb", shape::name_verb_rest, {}, "top [--clients] [--blocked] [--count <n>] [--since <duration>]",
     "Lists the names asked most, the most blocked ones, or the busiest clients, with their counts."},
    {"dns", "lists", "verb", shape::name_verb_rest, {}, "lists [--update]",
     "Shows each blocklist with its rules and when it was last compiled or fetched; --update fetches the URLs now."},
    {"dns", "log", "verb", shape::name_verb_rest, {},
     "log [--follow] [--client <address>] [--blocked] [--name <glob>] [--since <duration>] [--limit <n>]",
     "Prints the query log of every shard in time order, filtered by client, name or blocked; --follow keeps printing."},
    {"dns", "block", "verb", shape::name_verb_rest, {},
     "block [<name> [--for <duration>] [--group <group>]] | block --remove <name> [--group <group>]",
     "Blocks a name (and everything below it), for a while or a group if asked; alone, lists the block lines; --remove takes one away."},
    {"dns", "allow", "verb", shape::name_verb_rest, {},
     "allow [<name> [--for <duration>] [--group <group>]] | allow --remove <name> [--group <group>]",
     "Never blocks a name (and everything below it), for a while or a group if asked; alone, lists the allow lines; --remove takes one away."},
    {"dns", "pause", "verb", shape::name_verb_rest, {}, "pause [--for <duration>] [--group <group>]",
     "Pauses all blocking, for every client or one group, for a while or until resume."},
    {"dns", "resume", "verb", shape::name_verb_rest, {}, "resume [--group <group>]",
     "Ends a pause, so blocking applies again."},
    {"dns", "group", "verb", shape::name_verb_rest, {},
     "group add <name> [log=full|hash|none] [block-answer=<answer>] [block-rebinding] [no-aaaa] | "
     "group set <name> <key=value or switch>... | group unset <name> <key or switch>... | group del <name> | group list",
     "Makes, changes or removes a group of clients with its own logging, block answer and forwarding."},
    {"dns", "client", "verb", shape::name_verb_rest, {}, "client set <address or block> <group> | client del <address or block> | client list",
     "Puts an address, a network or a device's MAC into a group, takes it out, or lists who is in which group."},
    {"dns", "record", "verb", shape::name_verb_rest, {},
     "record add <name> <type> <value> [--ttl <seconds>] [--clients <who>,...] | record del <name> [type [value]] | record list",
     "Adds, removes or lists a local record (A, AAAA, CNAME, PTR or TXT) the resolver answers itself, for everyone or chosen clients."},
    {"dns", "device", "verb", shape::name_verb_rest, {}, "device add <name> [--group <group>] | device del <name> | device show <name> | device list",
     "Adds, removes, shows or lists a device that gets its own encrypted DNS address (DoT name and DoH URL, with a QR code)."},
    {"dns", "profile", "verb", shape::name_verb_rest, {}, "profile <device> [--dot]",
     "Prints a link to an Apple configuration profile that sets a device's DNS to this resolver (DoH, or DoT with --dot)."},
    {"dns", "anchors", "verb", shape::name_verb_rest, {}, "anchors",
     "Shows the DNSSEC trust anchors in force: the root's keys with their state, your own, and the negative ones."},
    {"dns", "cache", "verb", shape::name_verb_rest, {}, "cache <name>",
     "Shows what the cache holds for a name: each type, the answer, the seconds left and whether it was validated."},
    {"dns", "check", "verb", shape::name_verb_rest, {}, "check",
     "Checks each zone from outside, now: its delegation, NS set, glue, DS, chain of trust, every name server on its serial, and its signatures' time left."},
    {"dns", "nta", "verb", shape::name_verb_rest, {}, "nta add <zone> [--for <duration>] | nta del <zone> | nta list",
     "Adds, removes or lists a negative trust anchor: a zone answered unvalidated for a while, while its broken keys are fixed."},
    {"tunnel", "invite", "tunnel", shape::name_verb_rest, {}, "invite <agent> [--http ..] [--tcp ..] [--udp ..]",
     "Prints a one-time invitation for an agent, naming the HTTP, TCP and UDP services it may offer through this edge."},
    {"tunnel", "set", "tunnel", shape::name_verb_rest, {}, "set <agent> [--http ..] [--tcp ..] [--udp ..]",
     "Changes the services an agent that already joined may offer."},
    {"tunnel", "list", "tunnel", shape::name_verb_rest, {}, "list",
     "Lists the agents of this edge, whether each is connected, and its services."},
    {"tunnel", "shares", "tunnel", shape::name_verb_rest, {}, "shares",
     "Lists the shares open on this edge: their names, where they lead, who may use them and when they end."},
    {"tunnel", "revoke", "tunnel", shape::name_verb_rest, {}, "revoke <agent>",
     "Takes an agent's right away; its connection ends and its invitation no longer works."},
    {"mail", "reindex", "verb", shape::name_verb_rest, {}, "reindex [user]",
     "Builds the search index of every user's mailbox, or of one user's, again in the background."},
    {"storage", "reindex", "verb", shape::name_verb_rest, {}, "reindex",
     "Builds the name index of every library again from what the buckets hold, in the background."},
    {"mail", "send", "send", shape::name_rest, {}, "send --to <address> [--subject ..] [--text ..] | --template <file> ..",
     "Writes a message and queues it for delivery: text from --text or stdin, with HTML, attachments, or a template per recipient."},
    {"mail", "queue", "mail", shape::name_verb_rest, {}, "queue [filter]",
     "Lists the messages waiting to be delivered: id, size, sender, the recipients still waiting and the tries."},
    {"mail", "show", "mail", shape::name_verb_rest, {}, "show <id>",
     "Shows one queued message's envelope and the last answer each recipient's server gave."},
    {"mail", "flush", "mail", shape::name_verb_rest, {}, "flush [id]",
     "Tries to deliver every waiting message now, or the one named."},
    {"mail", "drop", "mail", shape::name_verb_rest, {}, "drop <id>",
     "Deletes a waiting message without telling anyone."},
    {"mail", "dns", "mail", shape::name_verb_rest, {}, "dns [--check]",
     "Prints the MX, SPF, DKIM, DMARC and SRV records the domains need; --check asks DNS whether each is there."},
    {"mail", "trace", "mail", shape::name_verb_rest, {}, "trace <address>",
     "Tells what became of the latest mail from or to an address: delivered, deferred (why), bounced or refused."},
    {"mail", "usage", "mail", shape::name_verb_rest, {}, "usage [user]",
     "Shows what each user's mailboxes hold against their quota, or one user's."},
    {"mail", "suppressed", "mail", shape::name_verb_rest, {}, "suppressed",
     "Lists the addresses bounces reported as dead, which are not mailed again until forgiven."},
    {"mail", "forgive", "mail", shape::name_verb_rest, {}, "forgive <address>",
     "Takes an address off the suppressed list, so it is mailed again."},
    {"mail", "unsubscribed", "mail", shape::name_verb_rest, {}, "unsubscribed",
     "Lists the addresses that unsubscribed from advertisements."},
    {"mail", "resubscribe", "mail", shape::name_verb_rest, {}, "resubscribe <address>",
     "Takes an address off the unsubscribed list."},
    {"mail", "learn", "mail", shape::name_verb_rest, {}, "learn <user>/<folder> --as spam|ham",
     "Teaches the spam filter one of a user's folders, as spam or as not spam."},
    {"mail", "export", "mail", shape::name_verb_rest, {}, "export <user> [dir]",
     "Writes a user's mailbox out as mbox files, one per folder."},
    {"mail", "import", "mail", shape::name_verb_rest, {}, "import <user> <file.mbox|dir>",
     "Reads an mbox file, or a folder of them (as export, Thunderbird or a Google Takeout write them), into a user's folders."},
    {"mail", "sieve", "mail", shape::name_verb_rest, {}, "sieve <user> list|get|put|check|activate|deactivate|delete ..",
     "Manages a user's Sieve filter scripts: list, print, store, check, activate or delete one."},
    {"metrics", "query", "metrics", shape::name_verb_rest, {}, "query '<promql>' [--at <time>]",
     "Evaluates a PromQL expression at one moment, as Grafana asks the Prometheus API."},
    {"metrics", "query_range", "metrics", shape::name_verb_rest, {}, "query_range '<promql>' [--start] [--end] [--step]",
     "Evaluates a PromQL expression over a time range, a point per step."},
    {"metrics", "series", "metrics", shape::name_verb_rest, {}, "series '<selector>'",
     "Lists the series a selector matches, with their labels."},
    {"metrics", "targets", "metrics", shape::name_verb_rest, {}, "targets",
     "Lists the scrape targets with their health, last scrape and its error."},
    {"metrics", "rules", "metrics", shape::name_verb_rest, {}, "rules",
     "Lists the recording and alerting rules with their state and last evaluation."},
    {"metrics", "alerts", "metrics", shape::name_verb_rest, {}, "alerts [--recent]",
     "Lists the alerts firing or pending now; --recent also those that ended lately."},
    {"metrics", "logs", "metrics", shape::name_verb_rest, {}, "logs ['<logql>'] [--since <duration>] [--limit <n>]",
     "Prints log lines (with --logs) that a LogQL query selects, newest last."},
    {"metrics", "stats", "metrics", shape::name_verb_rest, {}, "stats",
     "Shows what the store holds: series, samples, blocks, bytes, and how much was refused."},
    {"stream", "topics", "stream", shape::name_verb_rest, {}, "topics",
     "Lists the topics with their partitions, size and retention."},
    {"stream", "topic", "stream", shape::name_verb_rest, {},
     "topic create <topic> [--partitions <n>] [--replicas 1] [--keep <duration>|forever] [--compact] "
     "[--config <key>=<value>]... | alter <topic> [--partitions <n>] [--config <key>=<value>|<key>=]... | "
     "show <topic> | delete <topic>",
     "Creates, changes (more partitions, settings), shows or deletes a topic."},
    {"stream", "produce", "stream", shape::name_verb_rest, {},
     "produce <topic> [--key <key>] [--partition <n>] [--header <key>=<value>]... [--format raw|json] [value] "
     "(no value: each line of stdin)",
     "Writes a record to a topic, or each line of stdin as one, with a key, partition and headers if given."},
    {"stream", "consume", "stream", shape::name_verb_rest, {},
     "consume <topic> [--partition <n>] [--from earliest|latest|<offset>|<time>] [--to <offset>|<time>] [--group <g>] "
     "[--count <n>] [--follow] [--format raw|json] [--print key,headers,offset,time]",
     "Reads records of a topic from a position to another, as a group if asked; --follow keeps reading as they come."},
    {"stream", "tail", "stream", shape::name_verb_rest, {}, "tail <topic> [--partition <n>] [--format raw|json]",
     "Prints a topic's new records as they arrive (consume --from latest --follow)."},
    {"stream", "acl", "stream", shape::name_verb_rest, {}, "acl list | add <rule> | remove <rule>",
     "Lists the access rules, or adds or removes one, in Kafka's terms."},
    {"stream", "routes", "stream", shape::name_verb_rest, {}, "routes",
     "Lists the --routes rules with what each delivered, retried, gave up on and has left to send."},
    {"stream", "records", "stream", shape::name_verb_rest, {}, "records delete <topic>/<partition> --before <offset>",
     "Deletes a partition's records before an offset, so its log starts there."},
    {"stream", "user", "stream", shape::name_verb_rest, {}, "user add <name> | del <name> | list",
     "Adds, removes or lists the SCRAM accounts clients sign in with; the password is asked for, never given on the line."},
    {"stream", "partitions", "stream", shape::name_verb_rest, {}, "partitions [--offline | --under-replicated]",
     "Lists the partitions this node keeps, their leader, replicas and in-sync set; or only offline or under-replicated ones."},
    {"stream", "nodes", "stream", shape::name_verb_rest, {}, "nodes [promote|reload|drain <node> [--throttle <bytes/s>]|undrain <node>|remove <node>|balance [--dry-run] [--throttle <bytes/s>]]",
     "Shows the cluster's nodes and controller, or promotes, reloads, drains, removes a node, or balances the partitions."},
    {"stream", "move", "stream", shape::name_verb_rest, {}, "move <topic>/<partition> --to <broker>[,<broker>...]",
     "Moves a partition's replicas to other brokers (or another shard), copying until they are in sync."},
    {"stream", "elect", "stream", shape::name_verb_rest, {}, "elect [<topic>[/<partition>]] [--unclean]",
     "Gives leadership back to each partition's preferred replica; --unclean lets any live replica lead, at the risk of losing data."},
    {"stream", "tier", "stream", shape::name_verb_rest, {}, "tier status | restore [<topic>] | replica <cluster id> [<topic>]",
     "Shows what is tiered into the bucket, restores topics from it, or serves another cluster's tiered topics read-only."},
    {"stream", "mirror", "stream", shape::name_verb_rest, {}, "mirror list | add <topic> --from <source>[:<topic>] | promote <topic>",
     "Lists the mirrored topics and their lag, mirrors a topic of another cluster, or promotes a mirror into a topic of its own."},
    {"stream", "replay", "stream", shape::name_verb_rest, {},
     "replay <topic> --from <position> [--to <position>] --into <topic>",
     "Copies a range of a topic into another topic, to process those records again."},
    {"stream", "export", "stream", shape::name_verb_rest, {},
     "export <topic> --to <storage>/<bucket>[/<prefix>] [--from <position>] [--to-offset <n>]",
     "Writes a topic's records as NDJSON into a storage runtime's bucket."},
    {"stream", "import", "stream", shape::name_verb_rest, {}, "import <file.ndjson> --into <topic>",
     "Produces the records of an NDJSON file (as export or kcat -J write it) into a topic."},
    {"stream", "route", "stream", shape::name_verb_rest, {}, "route retry <n>",
     "Retries a --routes rule now that was waiting after failures (its number as routes lists it)."},
    {"stream", "dlq", "stream", shape::name_verb_rest, {}, "dlq <topic> list | replay [--to <topic>]",
     "Lists a topic's dead letters with why each was given up, or sends them again to their topic or another."},
    {"stream", "verify", "stream", shape::name_verb_rest, {}, "verify [topic]",
     "Reads every sealed segment and checks each batch's CRC; exits 1 naming each batch that fails."},
    {"stream", "checkpoint", "stream", shape::name_verb_rest, {}, "checkpoint [--hold <seconds>]",
     "Writes indexes and checkpoints on every shard; --hold keeps segments and compactions still that many seconds, so the files copy consistently."},
    {"stream", "groups", "stream", shape::name_verb_rest, {}, "groups",
     "Lists the consumer groups with their state and members."},
    {"stream", "share-groups", "stream", shape::name_verb_rest, {}, "share-groups [group]",
     "Lists the share groups and the records each has in flight, locked and archived."},
    {"stream", "check", "stream-check", shape::name_rest, {}, "check",
     "Dials every address clients are given, as a client would, and says which one does not answer Kafka."},
    {"stream", "lag", "stream", shape::name_verb_rest, {}, "lag [group]",
     "Shows how far behind each group is on each partition."},
    {"stream", "group", "stream", shape::name_verb_rest, {},
     "group show <group> | delete <group> | reset <group> --topic <t> --to earliest|latest|<offset>|<time> | "
     "--shift <n> | --by <duration> [--execute]",
     "Shows a group, deletes one without members, or resets its offsets to a position (a dry run unless --execute)."},
    {"mesh", "nodes", "mesh", shape::name_verb_rest, {}, "nodes",
     "Lists every node of the network with its address, user, state, days left on its key, and tags."},
    {"mesh", "show", "mesh", shape::name_verb_rest, {}, "show <node>",
     "Shows one node: its addresses, user, tags, key expiry and the endpoints it last reported."},
    {"mesh", "audit", "mesh", shape::name_verb_rest, {}, "audit [--since <duration>]",
     "Prints the audit log: who did what to the network, a JSON line each."},
    {"mesh", "routes", "mesh", shape::name_verb_rest, {}, "routes [<node> --approve|--reject <prefixes or all>]",
     "Lists the subnet routes nodes offer and who carries them, or approves or rejects a node's routes."},
    {"mesh", "relays", "mesh", shape::name_verb_rest, {}, "relays [remove <relay>]",
     "Lists the relays nodes can fall back on, or removes one."},
    {"mesh", "coordinations", "mesh", shape::name_verb_rest, {}, "coordinations [remove <number>]",
     "Lists the network's coordinations (voters, joining, linked) and which leads, or removes one."},
    {"mesh", "service", "mesh", shape::name_verb_rest, {}, "service list | add <name> --host <node> --port <port> [--tags <tags>] | del <name>",
     "Lists, adds or removes a named service of the network (a node and port), which nodes find by name."},
    {"mesh", "dns-record", "mesh", shape::name_verb_rest, {}, "dns-record list | add <name> <address> | del <name> [<address>]",
     "Lists, adds or removes a name the network's DNS answers with an address."},
    {"mesh", "approve", "mesh", shape::name_verb_rest, {}, "approve <node>",
     "Lets a pending node into the network."},
    {"mesh", "expire", "mesh", shape::name_verb_rest, {}, "expire <node>",
     "Ends a node's key now; it must sign in again."},
    {"mesh", "forget", "mesh", shape::name_verb_rest, {}, "forget <node>",
     "Removes a node from the network."},
    {"mesh", "rename", "mesh", shape::name_verb_rest, {}, "rename <node> <name>",
     "Gives a node another name."},
    {"mesh", "tag", "mesh", shape::name_verb_rest, {}, "tag <node> <tags>",
     "Sets a node's tags, which the policy's rules refer to."},
    {"mesh", "address", "mesh", shape::name_verb_rest, {}, "address <node> <address>",
     "Gives a node another address in the network."},
    {"mesh", "key", "mesh", shape::name_verb_rest, {},
     "key create [--reusable] [--preapproved] [--ephemeral] [--control] [--expires <duration>] [--tags <tags>] [--user <name>] | list | revoke <id>",
     "Creates a pre-auth key for servers to join with (printed once), lists the keys, or revokes one."},
    {"mesh", "member", "mesh", shape::name_verb_rest, {},
     "member add <name> [--hub <node>] [--public-key <key>] [--format conf|qr] [--link] [--keepalive <seconds>] "
     "[--tags <tags>] [--user <name>] | find <text> | list | remove <name>",
     "Adds a static WireGuard member (a phone, a router) and prints its configuration or QR code; finds, lists or removes members."},
    {"mesh", "peers", "mesh", shape::name_verb_rest, {}, "peers",
     "On a node: its state and address, and each peer with its path (direct, relay), endpoint, last handshake and traffic."},
    {"mesh", "wireguard", "mesh", shape::name_verb_rest, {}, "wireguard",
     "On a node: its WireGuard state as wg show prints it, without the private key."},
    {"mesh", "status", "mesh", shape::name_verb_rest, {}, "status",
     "On a node: as peers, plus whether its rules are in place, a firewall in the way, its DNS stub and its NAT."},
    {"mesh", "netcheck", "mesh", shape::name_verb_rest, {}, "netcheck",
     "On a node: what its network allows: UDP, the address the internet sees, the kind of NAT, and each peer's path."},
    {"mesh", "cert", "mesh", shape::name_verb_rest, {}, "cert",
     "On a node: gets an HTTPS certificate for the node's name in the network."},
    {"mesh", "whois", "mesh", shape::name_verb_rest, {}, "whois <address or name>",
     "Says which node and user an address or name of the network belongs to."},
    {"mesh", "ping", "mesh", shape::name_verb_rest, {}, "ping <peer>",
     "Pings a peer through the mesh and says which way the answer came (direct or relayed)."},
    {"mesh", "policy", "mesh", shape::name_verb_rest, {},
     "policy set <file> | check <file> | test <source> <destination>:<port> [proto] | show | clear",
     "Shows, sets, checks or clears the network's access policy, or tests whether one node may reach another's port."},
    {"server", "send", "send", shape::name_rest, {}, "send <message>",
     "Sends a message to every client connected to the server."},
    {"client", "send", "send", shape::name_rest, {}, "send <message>",
     "Sends a message to the server the client is connected to."},
};

// What every runtime answers to, whatever its type, run as the command of the same name.
constexpr std::string_view lifecycle[] = {"start", "stop", "restart", "remove", "show", "stats", "edit", "reload",
                                          "reload-lua", "owner"};

// A cache's own verbs, which the daemon's `action` reads; the list `help` gives.
constexpr std::string_view cache_verbs[] = {
    "get", "set", "del", "exists", "incr", "decr", "incrby", "decrby", "append", "mget", "mset", "keys", "size",
    "expire", "ttl", "persist", "lpush", "rpush", "lpop", "rpop", "llen", "lrange", "lindex", "sadd", "srem",
    "sismember", "scard", "smembers", "hset", "hget", "hdel", "hlen", "hgetall", "publish", "flush", "load",
    "memory"};

// The type of the runtime `name`, empty when the daemon has none of that name.
std::string type_of(std::string_view name)
{
    std::string listing;
    if (ipc_send("ls --json", listing) != 0)
        return {};
    while (!listing.empty() && std::isspace(static_cast<unsigned char>(listing.back())))
        listing.pop_back();
    socketley::json::json_policy any;
    any.object_root = false;
    socketley::json::jvalue all;
    if (!socketley::json::json_reader(listing, any).document(all))
        return {};
    for (const auto& r : all.items)
        if (socketley::json::string_of(r, "name") == name)
            return std::string(socketley::json::string_of(r, "type"));
    return {};
}

// `log --follow`: the newest lines, then every second what came after the last one shown, until interrupted.
int follow_log(const std::string& name, int argc, char** argv)
{
    std::vector<std::string> flags;
    for (int i = 3; i < argc; ++i)
        if (std::string_view(argv[i]) != "--follow")
            flags.emplace_back(argv[i]);
    const auto now_ms = [] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
            .count();
    };
    long long cursor = now_ms() - 3600 * 1000;
    for (;;)
    {
        std::string command = "verb";
        ipc_frame::append_arg(command += ' ', name);
        command += " log";
        for (const auto& f : flags)
            ipc_frame::append_arg(command += ' ', f);
        command += " --after " + std::to_string(cursor);
        std::string reply;
        if (const int rc = ipc_send(command, reply); rc != 0)
        {
            std::cout << reply;
            return rc < 0 ? ipc_report_failure(rc) : rc;
        }
        for (std::string_view rest = reply; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            if (line.starts_with("# "))
                cursor = std::strtoll(std::string(line.substr(2)).c_str(), nullptr, 10);
            else if (!line.empty())
                std::cout << line << "\n";
        }
        std::cout.flush();
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

// `socketley <stream> consume <topic> --follow` and `tail <topic>`: the daemon asked again every 100 ms from where
// the last answer left off, as mqtt-sub polls, because a worker holding the daemon's loop for a wait would hold every
// other command too. Records on stdout, errors on stderr; ends on --count, at --to, or on ^C.
volatile std::sig_atomic_t g_follow_stop = 0;

int follow_stream(const std::string& name, int argc, char** argv, bool tail, bool follow = true)
{
    if (argc < 4)
    {
        std::cerr << "usage: socketley " << name << " " << (tail ? "tail" : "consume") << " <topic> ...\n";
        return 1;
    }
    const std::string topic = argv[3];
    std::vector<std::string> flags;
    std::string from = tail ? "latest" : "earliest";
    long long want = 0, seen = 0;
    for (int i = 4; i < argc; ++i)
    {
        const std::string_view f = argv[i];
        if (f == "--follow")
            continue;
        if (f == "--from" && i + 1 < argc)
        {
            from = argv[++i];
            continue;
        }
        if (f == "--count" && i + 1 < argc)
        {
            want = std::strtoll(argv[++i], nullptr, 10);
            continue;
        }
        flags.emplace_back(f);
    }
    struct sigaction sa{};
    sa.sa_handler = [](int) { g_follow_stop = 1; };
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    std::string offsets;
    while (!g_follow_stop)
    {
        std::string command = "stream";
        ipc_frame::append_arg(command += ' ', name);
        command += " consume";
        ipc_frame::append_arg(command += ' ', topic);
        for (const auto& f : flags)
            ipc_frame::append_arg(command += ' ', f);
        if (offsets.empty())
            ipc_frame::append_arg(command += " --from ", from);
        else
            ipc_frame::append_arg(command += " --from-offsets ", offsets);
        if (want > 0)
            command += " --count " + std::to_string(want - seen);
        command += " --cursor";
        std::string reply;
        if (const int rc = ipc_send(command, reply); rc != 0)
        {
            std::cerr << reply;
            return rc < 0 ? ipc_report_failure(rc) : rc;
        }
        bool any = false, done = false;
        for (std::string_view rest = reply; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            if (line.starts_with('\x1e'))
            {
                if (line.substr(1) == "done")
                    done = true;
                else if (line.size() > 1)
                    offsets = std::string(line.substr(1));
                continue;
            }
            std::cout << line << "\n";
            any = true;
            ++seen;
        }
        std::cout.flush();
        // Without --follow the end of what is there is the end.
        if (done || (want > 0 && seen >= want) || (!follow && !any))
            break;
        if (!any)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return 0;
}

// `replay` and `dlq`: the daemon copies or lists a round's worth a command and says where it stopped, so it is asked
// again from there until nothing is left, and no command holds it for the length of a topic.
int stream_rounds(const std::string& name, int argc, char** argv, int first)
{
    std::string cursor, total_tail;
    unsigned long long total = 0;
    bool counted = false;
    for (;;)
    {
        std::string command = "stream";
        ipc_frame::append_arg(command += ' ', name);
        for (int i = first; i < argc; ++i)
            ipc_frame::append_arg(command += ' ', argv[i]);
        if (!cursor.empty())
            ipc_frame::append_arg(command += " --resume ", cursor);
        std::string reply;
        if (const int rc = ipc_send(command, reply, socketley::long_answer_s); rc != 0)
        {
            std::cout << reply;
            return rc < 0 ? ipc_report_failure(rc, socketley::long_answer_s) : rc;
        }
        cursor.clear();
        for (std::string_view rest = reply; !rest.empty();)
        {
            const size_t nl = rest.find('\n');
            const std::string_view line = rest.substr(0, nl);
            rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
            // The round's count, added up and said once at the end.
            const std::string_view counts[] = {"copied ", "sent again: "};
            const auto c = std::find_if(std::begin(counts), std::end(counts), [&](std::string_view w) { return line.starts_with(w); });
            if (line.starts_with('\x1e'))
                cursor = std::string(line.substr(1));
            else if (c != std::end(counts))
            {
                total += std::strtoull(std::string(line.substr(c->size())).c_str(), nullptr, 10);
                const size_t tail = line.find(" records");
                total_tail = *c != "copied " ? std::string() : tail == std::string_view::npos ? " records" : std::string(line.substr(tail));
                counted = true;
            }
            else
                std::cout << line << "\n";
        }
        std::cout.flush();
        if (cursor.empty())
            break;
    }
    if (counted)
        std::cout << (total_tail.empty() ? "sent again: " : "copied ") << total << total_tail << "\n";
    return 0;
}

// `socketley <stream> produce <topic> [flags]` with no value: each line of stdin a record, its value as it stands or,
// with --format json, an object's "key", "value" and "headers" ({"k":"v",...}).
int produce_lines(const std::string& name, int argc, char** argv, std::istream& in = std::cin, bool json_in = false)
{
    const std::string topic = argv[3];
    std::vector<std::string> flags;
    bool json = json_in;
    for (int i = 4; i < argc; ++i)
    {
        const std::string_view f = argv[i];
        if (f == "--format" && i + 1 < argc)
        {
            json = std::string_view(argv[++i]) == "json";
            continue;
        }
        flags.emplace_back(f);
    }
    long long sent = 0;
    // Lines go a batch a command, the daemon publishing each batch in one ask: a command a line was two asks a record,
    // and one of them past the answer's five seconds on a busy disk cut the rest off. A --partition keeps a line each.
    std::string key, headers;
    bool keyed = false, batchable = true;
    for (size_t i = 0; i < flags.size(); ++i)
    {
        if (flags[i] == "--key" && i + 1 < flags.size())
        {
            key = flags[++i];
            keyed = true;
        }
        else if (flags[i] == "--header" && i + 1 < flags.size() && flags[i + 1].find('=') != std::string::npos)
            headers += flags[++i] + "\n";
        else
            batchable = false;
    }
    if (batchable)
    {
        constexpr uint32_t most = 500;
        constexpr size_t most_bytes = 1u << 20;
        std::string records;
        // Where each record of `records` starts, so the ones a moving partition left unwritten are sent again alone.
        std::vector<size_t> starts;
        uint32_t n = 0;
        const auto send = [&]() {
            if (n == 0)
                return 0;
            const auto until = std::chrono::steady_clock::now() + std::chrono::minutes(2);
            for (;;)
            {
                socketley::bytes::writer w;
                w.u32(n);
                std::string command = "stream";
                ipc_frame::append_arg(command += ' ', name);
                command += " produce";
                ipc_frame::append_arg(command += ' ', topic);
                command += " --batch ";
                command += socketley::base64::encode(w.take() + records);
                std::string reply;
                const int rc = ipc_send(command, reply, socketley::stream::answer_s);
                if (rc == 0)
                    break;
                constexpr std::string_view unwritten = "\nunwritten ";
                const size_t un = reply.find(unwritten);
                if (rc < 0 || un == std::string::npos || reply.find(socketley::stream::dir_moving_reply) == std::string::npos ||
                    std::chrono::steady_clock::now() >= until)
                {
                    std::cerr << reply;
                    return rc < 0 ? ipc_report_failure(rc, socketley::stream::answer_s) : rc;
                }
                std::string again;
                std::vector<size_t> again_starts;
                std::istringstream ix(reply.substr(un + unwritten.size()));
                for (size_t i = 0; ix >> i && i < starts.size();)
                {
                    again_starts.push_back(again.size());
                    again.append(records, starts[i], (i + 1 < starts.size() ? starts[i + 1] : records.size()) - starts[i]);
                }
                sent += n - again_starts.size();
                records = std::move(again);
                starts = std::move(again_starts);
                n = static_cast<uint32_t>(starts.size());
                if (n == 0)
                    break;
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            sent += n;
            records.clear();
            starts.clear();
            n = 0;
            return 0;
        };
        for (std::string line; std::getline(in, line);)
        {
            socketley::bytes::writer r;
            if (json)
            {
                socketley::json::jvalue v;
                if (!socketley::json::json_reader(line).document(v) || v.k != socketley::json::jvalue::kind::object)
                {
                    if (const int rc = send(); rc != 0)
                        return rc;
                    std::cerr << "line " << sent + 1 << " is no JSON object\n";
                    return 1;
                }
                // An empty key is a record without one, as export writes a keyless record's key.
                const auto* k = socketley::json::member(v, "key");
                const bool has_key = k && k->k == socketley::json::jvalue::kind::string && !k->s.empty();
                std::string h = headers;
                if (const auto* hs = socketley::json::member(v, "headers"); hs && hs->k == socketley::json::jvalue::kind::object)
                    for (const auto& [hk, hv] : hs->members)
                        if (hk.find_first_of("=\n") == std::string::npos && hv.s.find('\n') == std::string::npos)
                            h += hk + "=" + hv.s + "\n";
                const auto* val = socketley::json::member(v, "value");
                r.flag(has_key);
                r.bytes(has_key ? std::string_view(k->s) : std::string_view());
                r.bytes(h);
                r.bytes(val && val->k == socketley::json::jvalue::kind::string ? std::string_view(val->s) : std::string_view());
            }
            else
            {
                r.flag(keyed);
                r.bytes(key);
                r.bytes(headers);
                r.bytes(line);
            }
            starts.push_back(records.size());
            records += r.take();
            if (++n >= most || records.size() >= most_bytes)
                if (const int rc = send(); rc != 0)
                    return rc;
        }
        return send();
    }
    for (std::string line; std::getline(in, line);)
    {
        std::string command = "stream";
        ipc_frame::append_arg(command += ' ', name);
        command += " produce";
        ipc_frame::append_arg(command += ' ', topic);
        for (const auto& f : flags)
            ipc_frame::append_arg(command += ' ', f);
        std::string value = line;
        if (json)
        {
            socketley::json::jvalue v;
            if (!socketley::json::json_reader(line).document(v) || v.k != socketley::json::jvalue::kind::object)
            {
                std::cerr << "line " << sent + 1 << " is no JSON object\n";
                return 1;
            }
            // An empty key is a record without one (export writes a keyless record's key as ""), and is sent as none:
            // an empty argument travels as nothing, and `--key` would take the value for the key.
            if (const auto* k = socketley::json::member(v, "key");
                k && k->k == socketley::json::jvalue::kind::string && !k->s.empty())
                ipc_frame::append_arg(command += " --key ", k->s);
            if (const auto* h = socketley::json::member(v, "headers"); h && h->k == socketley::json::jvalue::kind::object)
                for (const auto& [hk, hv] : h->members)
                    ipc_frame::append_arg(command += " --header ", hk + "=" + hv.s);
            const auto* val = socketley::json::member(v, "value");
            value = val && val->k == socketley::json::jvalue::kind::string ? val->s : std::string();
        }
        ipc_frame::append_arg(command += ' ', value);
        std::string reply;
        if (const int rc = cli_produce_send(command, reply); rc != 0)
        {
            std::cerr << reply;
            return rc < 0 ? ipc_report_failure(rc, socketley::stream::answer_s) : rc;
        }
        ++sent;
    }
    return 0;
}

// Where a client of the runtime reaches it: a unix socket's path (mysql) or directory (psql), else a TCP host.
struct sql_address
{
    std::string socket, dir, host, port;
};

// From `show`: --listen unix:<dir or file> (shard 0's name with shards), else the --bind address, else loopback.
bool sql_address_of(const socketley::json::jvalue& doc, sql_address& a, std::string& why)
{
    a.port = "5432";
    if (const int64_t port = socketley::json::int_of(doc, "port", 0); port > 0)
        a.port = std::to_string(port);
    std::string listen(socketley::json::string_of(doc, "listen"));
    if (listen.starts_with("unix:"))
        listen.erase(0, 5);
    if (!listen.empty())
    {
        struct stat st{};
        if (::stat(listen.c_str(), &st) == 0 && S_ISDIR(st.st_mode))
        {
            a.dir = listen;
            a.socket = listen + "/.s.PGSQL." + a.port;
            return true;
        }
        const long long shards = socketley::json::int_of(doc, "shards", 1);
        a.socket = socketley::unix_sock::shard_listen_path(listen, 0, shards > 1 ? static_cast<uint32_t>(shards) : 1);
        // libpq finds a socket by the name Postgres gives it in a directory, so another name is the mysql client's.
        const size_t slash = a.socket.rfind('/');
        const std::string_view base = std::string_view(a.socket).substr(slash == std::string::npos ? 0 : slash + 1);
        if (base.starts_with(".s.PGSQL.") && base.size() > 9 &&
            base.substr(9).find_first_not_of("0123456789") == std::string_view::npos)
        {
            a.dir = slash == std::string::npos || slash == 0 ? std::string(slash == 0 ? "/" : ".") : a.socket.substr(0, slash);
            a.port = std::string(base.substr(9));
        }
        else
            why = "psql finds a unix socket only as .s.PGSQL.<port> in a directory, and the runtime listens on " +
                  a.socket + ": --listen unix:<directory> gives it that name";
        return true;
    }
    std::string bind(socketley::json::string_of(doc, "bind"));
    if (bind.starts_with("mesh:"))
    {
        socketley::ip_block v4, v6;
        char text[INET_ADDRSTRLEN] = {};
        if (!socketley::net::node_addresses(bind.substr(5), v4, v6) || v4.family != AF_INET ||
            !::inet_ntop(AF_INET, v4.addr, text, sizeof text))
        {
            why = "the runtime binds the address of mesh node " + bind.substr(5) + ", which has none on this machine";
            return false;
        }
        bind = text;
    }
    a.host = socketley::net::bind_every(bind) ? "127.0.0.1" : bind;
    return true;
}

// psql, or the mysql client for a runtime of --protocol mysql, at the runtime's own address: [database] [user].
int sql_client(const std::string& name, int argc, char** argv)
{
    std::string shown;
    if (const int rc = ipc_send("show " + name, shown); rc != 0)
        return rc < 0 ? ipc_report_failure(rc) : rc;
    socketley::json::jvalue doc;
    if (!socketley::json::json_reader(shown).document(doc))
    {
        std::cout << "the runtime's settings could not be read\n";
        return 2;
    }
    sql_address a;
    std::string why;
    if (!sql_address_of(doc, a, why))
    {
        std::cout << why << "\n";
        return 1;
    }
    const std::string db = argc >= 4 ? argv[3] : "", user = argc >= 5 ? argv[4] : "";
    std::vector<std::string> words;
    std::string client;
    if (socketley::json::string_of(doc, "protocol") == "mysql")
    {
        client = "mysql";
        words = {client};
        if (!a.socket.empty())
            words.push_back("--socket=" + a.socket);
        else
            words.insert(words.end(), {"--protocol=TCP", "--host=" + a.host, "--port=" + a.port});
        // Oracle's client fetches the RSA key for a first sign-in without TLS only when told; MariaDB's does it alone.
        std::string version;
        if (FILE* f = ::popen("mysql --version 2>/dev/null", "r"))
        {
            char buf[256];
            while (std::fgets(buf, sizeof buf, f))
                version += buf;
            if (::pclose(f) == -1) {}
        }
        if (a.socket.empty() && version.find("MariaDB") == std::string::npos && !version.empty())
            words.push_back("--get-server-public-key");
        if (!user.empty())
            words.push_back("--user=" + user);
        // The password is asked for, as psql asks once the runtime wants one; MYSQL_PWD gives it instead.
        if (!std::getenv("MYSQL_PWD"))
            words.push_back("--password");
        if (!db.empty())
            words.push_back(db);
    }
    else
    {
        if (!why.empty())
        {
            std::cout << why << "\n";
            return 1;
        }
        client = "psql";
        std::string conninfo = "host=" + (a.dir.empty() ? a.host : a.dir) + " port=" + a.port;
        if (!db.empty())
            conninfo += " dbname=" + db;
        if (!user.empty())
            conninfo += " user=" + user;
        words = {client, conninfo};
    }
    std::vector<char*> av;
    for (std::string& w : words)
        av.push_back(w.data());
    av.push_back(nullptr);
    ::execvp(client.c_str(), av.data());
    std::cout << client << " could not be run: " << std::strerror(errno)
              << (client == "psql" ? " (install postgresql-client)\n" : " (install default-mysql-client or mariadb-client)\n");
    return 2;
}

int run(std::vector<std::string> words)
{
    std::vector<char*> av;
    for (auto& w : words)
        av.push_back(w.data());
    av.push_back(nullptr);
    return cli_dispatch(static_cast<int>(words.size()), av.data());
}

void help(std::string_view name, std::string_view type)
{
    std::cout << "socketley " << name << " <verb> ... -- a " << type << " runtime's verbs:\n";
    for (const verb& v : verbs)
        if (v.type == type)
            std::cout << "  " << v.help << "\n      " << v.about << "\n";
    if (type == "cache")
    {
        std::cout << " ";
        for (const auto v : cache_verbs)
            std::cout << " " << v;
        std::cout << "\n";
    }
    bool any = false;
    for (const command_usage::type_command& c : command_usage::type_commands)
        if (c.type == type)
        {
            if (!any)
                std::cout << "for any " << type << ", without a runtime's name:\n";
            any = true;
            std::cout << "  " << command_usage::type_line(type, c.word) << "\n      " << c.about << "\n";
        }
    std::cout << "and every runtime's:";
    for (const auto v : lifecycle)
        std::cout << " " << v;
    std::cout << "\n";
}

}   // namespace

int cli_stream_rounds(int argc, char** argv)
{
    return stream_rounds(argv[2], argc, argv, 3);
}

bool cli_is_type_verb(std::string_view type, std::string_view word)
{
    for (const verb& v : verbs)
        if (v.type == type && v.name == word)
            return true;
    return false;
}

bool cli_names_runtime(std::string_view command, std::string_view word)
{
    if (cli_is_type_verb(command, word))
        return true;
    // Every runtime's verbs too, when a runtime is named as the command, so it answers `show` and `stop` as any other.
    const bool everyones = word == "help" || std::find(std::begin(lifecycle), std::end(lifecycle), word) != std::end(lifecycle);
    return everyones && !type_of(command).empty();
}

int cli_runtime_verb(int argc, char** argv)
{
    const std::string name = argv[1];
    const std::string_view word = argc >= 3 ? argv[2] : "help";
    const std::string type = type_of(name);
    // A name the daemon does not know goes on as it always did, and is answered as no such runtime.
    if (type.empty())
        return argc >= 3 ? cli_runtime_action(argc, argv) : (std::cout << "unknown command or runtime: " << name << "\n", 1);
    if (word == "help" || word == "--help" || word == "-h")
        return help(name, type), 0;
    // A user's password read here, never from the command line, and the account made with it.
    if (type == "stream" && word == "user" && argc == 5 && (std::string_view(argv[3]) == "add" || std::string_view(argv[3]) == "set"))
    {
        std::string pw;
        if (!cli_read_secret("password: ", pw) || pw.empty())
        {
            std::cout << "no password given\n";
            return 1;
        }
        return run({argv[0], "stream", name, "user", "set", argv[4], pw});
    }
    // An NDJSON file as `export` writes it (or kcat -J's): each line's key, value and headers produced again.
    if (type == "stream" && word == "import" && argc == 6 && std::string_view(argv[4]) == "--into")
    {
        std::ifstream f(argv[3]);
        if (!f)
        {
            std::cout << argv[3] << " cannot be read\n";
            return 1;
        }
        std::string topic = argv[5];
        char* av[] = {argv[0], argv[1], const_cast<char*>("produce"), topic.data(), nullptr};
        return produce_lines(name, 4, av, f, true);
    }
    // A value left out is each line of stdin, when stdin is no terminal.
    if (type == "stream" && word == "produce" && argc >= 4 && !isatty(STDIN_FILENO))
    {
        int positional = 0;
        for (int i = 4; i < argc; ++i)
        {
            const std::string_view f = argv[i];
            if (f == "--key" || f == "--partition" || f == "--header" || f == "--format")
                ++i;
            else
                ++positional;
        }
        if (positional == 0)
            return produce_lines(name, argc, argv);
    }
    if (type == "stream" && (word == "tail" || word == "consume"))
    {
        bool follow = word == "tail";
        long long count = 0;
        for (int i = 3; i < argc; ++i)
        {
            follow |= std::string_view(argv[i]) == "--follow";
            if (std::string_view(argv[i]) == "--count" && i + 1 < argc)
                count = std::strtoll(argv[i + 1], nullptr, 10);
        }
        // More than the daemon answers in one command (stream_round_records) is read in rounds as well.
        if (follow || count > 2000)
            return follow_stream(name, argc, argv, word == "tail", follow);
    }
    if (type == "stream" && (word == "replay" || word == "dlq"))
        return stream_rounds(name, argc, argv, 2);
    // The client of the runtime's protocol at its own address, whichever of the two words: psql, or mysql for
    // --protocol mysql.
    if (type == "sql" && (word == "psql" || word == "mysql"))
        return sql_client(name, argc, argv);
    if (type == "idp" && word == "provider")
        return cli_idp_provider(name, argc, argv);
    if (type == "dns" && word == "log")
        for (int i = 3; i < argc; ++i)
            if (std::string_view(argv[i]) == "--follow")
                return follow_log(name, argc, argv);
    for (const verb& v : verbs)
    {
        if (v.type != type || v.name != word)
            continue;
        std::vector<std::string> w = {argv[0], std::string(v.cmd), name};
        if (v.how == shape::name_verb_rest)
            w.emplace_back(word);
        else if (v.how == shape::name_word_rest)
            w.emplace_back(v.word);
        for (int i = 3; i < argc; ++i)
            w.emplace_back(argv[i]);
        return run(std::move(w));
    }
    for (const auto l : lifecycle)
        if (l == word)
        {
            std::vector<std::string> w = {argv[0], std::string(word), name};
            for (int i = 3; i < argc; ++i)
                w.emplace_back(argv[i]);
            return run(std::move(w));
        }
    if (type == "cache")
        return cli_runtime_action(argc, argv);
    std::cout << word << " is no verb of a " << type << " runtime; socketley " << name << " help lists them\n";
    return 1;
}
