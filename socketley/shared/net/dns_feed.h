#pragma once
// What the rest of socketley tells a dns runtime, through files in one directory of the daemon's state, which a dns
// runtime already looks at once a second:
//
//   names            the names runtimes are reached by (--domain, --acme, a storage's --domain and --website-domain),
//                    one a line, written by the daemon whenever they change; a dns runtime with --publish gives each
//                    one under its zones the addresses --publish names
//   routes-<proxy>   the table an entrance (a proxy without --backend) routes by, written by the daemon: the zones of
//                    the dns runtimes that name it with --proxy, and each name of a runtime that speaks HTTP with
//                    the addresses it listens on
//   acme-<token>     one line, "<name> <value>": an ACME DNS-01 answer, written by `socketley acme issue` while a CA
//                    checks it and removed after; served as the TXT record of _acme-challenge.<name>
//   services         "<runtime> <_type._tcp> <port>" lines: what a running runtime offers on the LAN, which a dns
//                    runtime with --mdns announces over DNS-SD (storage's WebDAV and SMB, mqtt, web)
//   records-<rt>     master-file lines with absolute owners, a runtime's records for the zones they fall in: a mail
//                    runtime's MX, SPF, DKIM and DMARC; the zone file wins where it names the type at the name
//
// Beside the directory, as .dns-zones, the daemon writes "<dns runtime> <origin> <address:port>" lines: the zones each
// dns runtime serves and where on this machine it answers them, which a mail runtime reads for its domains and a
// resolver asks directly, and which would move every serial if they lay inside.
//
// Files rather than messages because each side already has what it takes: the daemon writes its state there, and a
// dns runtime, in a worker process of its own, reads a file when it changes. The directory's own time is when the
// set last changed, a second later than the change before at least. Beside it, as .dns-changed, "<second> <name>"
// lines say the second each name a change reached last changed, "." standing for a name relative to every zone; a
// dns runtime adds to each zone's serial the latest second of the names within it, so a secondary sees every change
// to a zone and none to another, and every shard and every restart serves the same serial. Without that file, as
// a build before it left the directory, every zone takes the directory's own second.
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dns_feed
{

// The directory, created when first written.
std::string dir();

// The names, rewritten only when they differ from what is there, so the directory's time moves only on a change.
bool write_names(const std::vector<std::string>& names);

// An ACME DNS-01 answer for `name` (without "_acme-challenge."); its file, for removing it after.
bool write_challenge(std::string_view name, std::string_view value, std::string_view token, std::string& path);
void remove_challenge(const std::string& path);

// The table entrance `name` routes by (runtime_names::entrance_table), rewritten only when it changes; and those of
// entrances that are gone, removed.
bool write_routes(std::string_view entrance, std::string_view table);
void remove_routes_except(const std::vector<std::string>& entrances);
// The file entrance `name` reads.
std::string routes_path(std::string_view entrance);

// The services lines, rewritten only when they change; and read back.
bool write_services(std::string_view text);
std::string read_services();
std::string services_path();

// A runtime's records, rewritten only when they change; removed when `text` is empty.
bool write_records(std::string_view runtime, std::string_view text);
// A renamed runtime's records, kept under its new name (they name its domains, not it); false if they stayed.
bool move_records(std::string_view from, std::string_view to);
// The zones of every dns runtime, "<runtime> <origin> <address:port>" a line, rewritten only when they change.
bool write_zones(std::string_view text);
// One of those lines; `address` is empty in a line a build before it wrote.
struct zone_line
{
    std::string runtime, origin, address;
};
// Those zones read back, each runtime's origins in the order written, and the file they are in.
std::vector<zone_line> read_zones();
std::string zones_path();
// Where a dns runtime bound to `bind` on `port` is asked from this machine: its own address, or loopback for a
// wildcard, as "a.b.c.d:port" or "[v6]:port".
std::string zone_address(std::string_view bind, uint16_t port);

struct snapshot
{
    std::vector<std::string> names;
    // Every runtime's record lines.
    std::vector<std::string> records;
    // Name (the one asked about, without "_acme-challenge.") and TXT value.
    std::vector<std::pair<std::string, std::string>> challenges;
    // The directory's modification time, nanoseconds; 0 when there is none.
    int64_t stamp_ns{0};
    // Each name a change reached and the second it last did, from .dns-changed, and that file's own time; 0 and
    // none when there is no such file.
    std::vector<std::pair<std::string, int64_t>> reached;
    int64_t changed_ns{0};
};

// What the directory holds now; an absent directory is an empty snapshot.
snapshot read();

// The directory's modification time alone, for asking cheaply whether anything changed; and .dns-changed's.
int64_t stamp_ns();
int64_t changed_stamp_ns();

// Whether `name` is one a runtime may be reached by: labels of letters, digits and hyphens, optionally led by "*.",
// relative (no dot) or absolute; false with the reason.
bool valid_name(std::string_view name, std::string& why);

}   // namespace dns_feed
