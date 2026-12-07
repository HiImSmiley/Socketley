// The verbs of a resolving dns runtime, `socketley <name> <verb> ...`: what it would answer a client and why, its cache
// emptied, the names asked most, its lists, its query log, and its policy file edited a line at a time.
//
// Every shard is asked (worker_proto::verb_call): each flushes the cache it reads, the one they share or, under a daemon
// that handed none, its own, and its tops are counted on each, while what lives in
// files of the resolver's directory -- the logs of every shard, the policy, the lists -- is shard 0's to read or edit,
// and the other shards say nothing. A file is read and written on a thread, never on the loop.
#include "dns_resolve.h"
#include "dns_instance.h"

#include "../../shared/dns/text.h"
#include "../../shared/dns/validator.h"
#include "../../shared/dns/wire.h"
#include "../../shared/ipc/worker_protocol.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/net/ip_block.h"
#include "../../shared/persist/paths.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/crc.h"
#include "../../shared/util/duration_parse.h"
#include "../../shared/util/qr_code.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/wall_clock.h"

#include <algorithm>
#include <arpa/inet.h>
#include <charconv>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fnmatch.h>
#include <map>
#include <sstream>
#include <unordered_map>

namespace socketley::dns
{

namespace
{

namespace wp = worker_proto;

// Every flag a resolver's verbs take; which verb takes which is args::unknown()'s to say.
bool known_flag(std::string_view f)
{
    return f == "--client" || f == "--trace" || f == "--clients" || f == "--blocked" || f == "--count" ||
           f == "--since" || f == "--update" || f == "--name" || f == "--limit" || f == "--after" || f == "--for" ||
           f == "--group" || f == "--remove" || f == "--ttl" || f == "--dot";
}

// The words of a verb after its name, the flags taken out by name as they are asked for.
struct args
{
    std::vector<std::string> plain;
    std::vector<std::pair<std::string, std::string>> flags;   // value empty for a switch

    args(const std::vector<std::string>& words, std::initializer_list<std::string_view> valued)
    {
        for (size_t i = 1; i < words.size(); ++i)
        {
            const std::string& w = words[i];
            if (!w.starts_with("--"))
            {
                plain.push_back(w);
                continue;
            }
            const bool takes = std::find(valued.begin(), valued.end(), std::string_view(w)) != valued.end();
            if (takes && i + 1 < words.size())
                flags.emplace_back(w, words[++i]);
            else
                flags.emplace_back(w, takes ? std::string("\x01") : std::string());
        }
    }
    bool has(std::string_view f) const
    {
        return std::any_of(flags.begin(), flags.end(), [&](const auto& p) { return p.first == f; });
    }
    std::string get(std::string_view f) const
    {
        for (const auto& [k, v] : flags)
            if (k == f)
                return v;
        return {};
    }
    // The first flag none of `known` names, empty when every one is known; a valued flag given no value too.
    std::string unknown(std::initializer_list<std::string_view> known) const
    {
        for (const auto& [k, v] : flags)
            if (!known_flag(k) || std::find(known.begin(), known.end(), std::string_view(k)) == known.end() ||
                v == "\x01")
                return k;
        return {};
    }
};

std::vector<std::string_view> words_of(std::string_view line)
{
    if (const size_t h = line.find('#'); h != std::string_view::npos)
        line = line.substr(0, h);
    std::vector<std::string_view> out;
    size_t i = 0;
    while (i < line.size())
    {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r'))
            ++i;
        size_t j = i;
        while (j < line.size() && line[j] != ' ' && line[j] != '\t' && line[j] != '\r')
            ++j;
        if (j > i)
            out.push_back(line.substr(i, j - i));
        i = j;
    }
    return out;
}

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t'))
        s.remove_suffix(1);
    return s;
}

std::string lower(std::string_view s)
{
    std::string o(s);
    for (char& c : o)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c | 0x20);
    return o;
}

// A name as the policy writes it: lower case, without a trailing dot.
std::string policy_name(std::string_view s)
{
    std::string n = lower(s);
    while (!n.empty() && n.back() == '.')
        n.pop_back();
    return n;
}

std::string iso_ms(int64_t ms)
{
    const time_t t = static_cast<time_t>(ms / 1000);
    tm g{};
    gmtime_r(&t, &g);
    char buf[96];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", g.tm_year + 1900, g.tm_mon + 1, g.tm_mday,
                  g.tm_hour, g.tm_min, g.tm_sec, static_cast<int>(ms % 1000));
    return buf;
}

// The until= of a --for: the next whole second on, so a rule is in force for `secs` at least.
int64_t until_after(uint64_t secs)
{
    return (wall::now_ms() + 999) / 1000 + static_cast<int64_t>(secs);
}

// How long until `until` (unix seconds), as people say it.
std::string remaining(int64_t until, int64_t now)
{
    if (until <= now)
        return "over";
    const int64_t s = until - now;
    if (s >= 86400)
        return std::to_string(s / 86400) + "d" + std::to_string((s % 86400) / 3600) + "h";
    if (s >= 3600)
        return std::to_string(s / 3600) + "h" + std::to_string((s % 3600) / 60) + "m";
    if (s >= 60)
        return std::to_string(s / 60) + "m" + std::to_string(s % 60) + "s";
    return std::to_string(s) + "s";
}

bool address_of(std::string_view text, sockaddr_storage& out)
{
    out = sockaddr_storage{};
    const std::string s(text);
    if (auto* a = reinterpret_cast<sockaddr_in*>(&out); ::inet_pton(AF_INET, s.c_str(), &a->sin_addr) == 1)
    {
        a->sin_family = AF_INET;
        return true;
    }
    if (auto* a = reinterpret_cast<sockaddr_in6*>(&out); ::inet_pton(AF_INET6, s.c_str(), &a->sin6_addr) == 1)
    {
        a->sin6_family = AF_INET6;
        return true;
    }
    return false;
}

std::string address_text(const sockaddr_storage& a)
{
    char buf[INET6_ADDRSTRLEN] = "?";
    if (a.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(a).sin_addr, buf, sizeof buf);
    else if (a.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(a).sin6_addr, buf, sizeof buf);
    else if (a.ss_family == AF_UNIX)
        return "unix";
    return buf;
}

// The lines of every shard's query log under `dir` from `from_ms` on (and after `after_ms`), in the order they were
// written, through `each`; a record whose checksum does not hold ends its file, as a torn tail does.
void scan_logs(const std::string& dir, int64_t from_ms, int64_t after_ms,
               const std::function<void(int64_t, std::string_view)>& each)
{
    struct line
    {
        int64_t ms;
        std::string text;
    };
    // Every shard's log read whole from `from_ms` on, then put in time order across the shards.
    std::vector<line> lines;
    std::error_code ec;
    for (const auto& shard : std::filesystem::directory_iterator(dir, ec))
    {
        if (!shard.path().filename().string().starts_with("queries-"))
            continue;
        query_log::read(shard.path().string(), from_ms, [&](int64_t ms, std::string_view, std::string_view text) {
            if (ms > after_ms)
                lines.push_back({ms, std::string(text)});
            return true;
        });
    }
    std::stable_sort(lines.begin(), lines.end(), [](const line& x, const line& y) { return x.ms < y.ms; });
    for (const auto& l : lines)
        each(l.ms, l.text);
}

// The value of `key=` in a log line, empty when it has none.
std::string_view field(std::string_view text, std::string_view key)
{
    for (size_t at = 0; at < text.size();)
    {
        const size_t sp = text.find(' ', at);
        const std::string_view w = text.substr(at, sp == std::string_view::npos ? std::string_view::npos : sp - at);
        if (w.size() > key.size() && w.starts_with(key) && w[key.size()] == '=')
            return w.substr(key.size() + 1);
        if (sp == std::string_view::npos)
            break;
        at = sp + 1;
    }
    return {};
}

// The policy file read, edited by `edit` and written back whole if what it makes still reads; the answer to give.
std::string edit_policy(const std::string& path, const std::function<bool(std::vector<std::string>&, std::string&)>& edit,
                        bool& changed)
{
    std::string text;
    if (!socketley::read_file(path, text, socketley::read_options{true, size_t(64) << 20, false}))
        return "error: " + path + " could not be read";
    std::vector<std::string> lines;
    for (std::string_view rest = text; !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        lines.emplace_back(rest.substr(0, nl));
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
    }
    std::string answer;
    if (!edit(lines, answer))
        return answer;
    std::string out;
    for (const auto& l : lines)
        out += l + "\n";
    policy check;
    std::string why;
    if (!check.parse(out, std::filesystem::path(path).parent_path().string(), why))
        return "error: the policy would not read: " + why;
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    if (!socketley::replace_file(path, out, socketley::durability::data_and_dir, &why))
        return "error: " + why;
    changed = true;
    return answer;
}

// The policy's lines whose keyword is one of `kinds`, numbered, the time left on an until= said.
std::string list_lines(const std::string& path, std::initializer_list<std::string_view> kinds)
{
    std::string text;
    if (!socketley::read_file(path, text, socketley::read_options{true, size_t(64) << 20, false}))
        return "error: " + path + " could not be read";
    std::string out;
    int n = 0;
    const int64_t now = wall::now_sec();
    for (std::string_view rest = text; !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        ++n;
        const auto w = words_of(line);
        if (w.empty() || std::find(kinds.begin(), kinds.end(), w[0]) == kinds.end())
            continue;
        std::string shown;
        for (const auto& x : w)
        {
            if (!shown.empty())
                shown += ' ';
            int64_t until = 0;
            if (x.starts_with("until=") &&
                std::from_chars(x.data() + 6, x.data() + x.size(), until).ec == std::errc{})
                shown += "for " + remaining(until, now);
            else
                shown += x;
        }
        out += std::to_string(n) + "\t" + shown + "\n";
    }
    return out;
}

bool has_option(const std::vector<std::string_view>& w, std::string_view key, std::string_view value)
{
    for (size_t i = 1; i < w.size(); ++i)
        if (w[i].size() == key.size() + 1 + value.size() && w[i].starts_with(key) && w[i][key.size()] == '=' &&
            w[i].substr(key.size() + 1) == value)
            return true;
    return false;
}

bool has_any_option(const std::vector<std::string_view>& w, std::string_view key)
{
    for (size_t i = 1; i < w.size(); ++i)
        if (w[i].starts_with(key) && w[i].size() > key.size() && w[i][key.size()] == '=')
            return true;
    return false;
}

// Whether a line names `group`, or names none when `group` is empty.
bool of_group(const std::vector<std::string_view>& w, const std::string& group)
{
    return group.empty() ? !has_any_option(w, "group") : has_option(w, "group", group);
}

std::string usage(std::string_view verb)
{
    if (verb == "lookup")
        return "usage: lookup <name> [type] [--client <address>] [--trace]";
    if (verb == "flush")
        return "usage: flush [name]";
    if (verb == "top")
        return "usage: top [--clients] [--blocked] [--count <n>] [--since <duration>]";
    if (verb == "lists")
        return "usage: lists [--update]";
    if (verb == "log")
        return "usage: log [--follow] [--client <address>] [--blocked] [--name <glob>] [--since <duration>] [--limit <n>]";
    if (verb == "block" || verb == "allow")
        return "usage: " + std::string(verb) + " [<name> [--for <duration>] [--group <group>]] | " + std::string(verb) +
               " --remove <name> [--group <group>]";
    if (verb == "pause")
        return "usage: pause [--for <duration>] [--group <group>]";
    if (verb == "resume")
        return "usage: resume [--group <group>]";
    if (verb == "group")
        return "usage: group add <name> [log=full|hash|none] [block-answer=<answer>] [block-rebinding] [no-aaaa] | "
               "group set <name> <key=value or switch>... | group unset <name> <key or switch>... | group del <name> | "
               "group list";
    if (verb == "client")
        return "usage: client set <address or block> <group> | client del <address or block> | client list";
    if (verb == "record")
        return "usage: record add <name> <type> <value> [--ttl <seconds>] [--clients <who>,...] | "
               "record del <name> [type [value]] | record list";
    if (verb == "device")
        return "usage: device add <name> [--group <group>] | device del <name> | device show <name> | device list";
    if (verb == "profile")
        return "usage: profile <device> [--dot]";
    if (verb == "anchors")
        return "usage: anchors";
    if (verb == "cache")
        return "usage: cache <name>";
    if (verb == "stats")
        return "usage: stats";
    if (verb == "nta")
        return "usage: nta add <zone> [--for <duration>] | nta del <zone> | nta list";
    return {};
}

constexpr std::string_view shard0_verbs[] = {"lookup", "lists", "log", "block", "allow", "pause", "resume",
                                             "group", "client", "record", "device", "profile", "anchors", "nta", "cache"};

// 128 random bits in the 32 letters and digits of base32 (lower case), 26 of them: a label of a DoT name, a segment of
// a DoH path, a token of a link. Empty when the system has no randomness to give.
std::string random_label()
{
    uint8_t raw[16];
    if (!socketley::random_bytes(raw, sizeof raw))
        return {};
    std::string id;
    static constexpr char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint32_t acc = 0;
    int bits = 0;
    for (const uint8_t b : raw)
    {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5)
        {
            id += alphabet[(acc >> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0)
        id += alphabet[(acc << (5 - bits)) & 31];
    return id;
}

}   // namespace

std::string resolve_role::resolver_dir() const
{
    return std::filesystem::path(m_lists_image).parent_path().string();
}

void resolve_role::off_loop(std::function<std::string(bool&)> work, verb_done then)
{
    auto job = std::make_unique<verb_job>();
    verb_job* j = job.get();
    j->then = std::move(then);
    j->th = std::thread([j, work = std::move(work)] {
        j->out = work(j->policy_changed);
        j->done.store(true, std::memory_order_release);
    });
    m_jobs.push_back(std::move(job));
}

void resolve_role::finish_jobs()
{
    hand_root_answers();
    if (m_doq_up)
        m_doq_up->flush();
    if (m_h3_up)
        m_h3_up->flush();
    for (size_t i = 0; i < m_jobs.size();)
    {
        verb_job& j = *m_jobs[i];
        if (!j.done.load(std::memory_order_acquire))
        {
            ++i;
            continue;
        }
        j.th.join();
        if (j.policy_changed)
            load_policy();
        if (!m_stopped && j.then)
            j.then(std::move(j.out));
        m_jobs.erase(m_jobs.begin() + static_cast<long>(i));
    }
}

bool resolve_role::run_verb(const wp::verb_call& call, verb_done done)
{
    const std::string& verb = call.words[0];
    const bool mine = verb == "flush" || verb == "top" || verb == "stats" ||
                      std::find(std::begin(shard0_verbs), std::end(shard0_verbs), verb) != std::end(shard0_verbs);
    if (!mine)
        return false;
    if (call.words.size() > 1 && (call.words[1] == "--help" || call.words[1] == "help"))
    {
        done(usage(verb));
        return true;
    }
    // The flags that take a value, each verb's own: top's --clients is a switch, record's takes a list.
    const args a = verb == "top"      ? args(call.words, {"--count", "--since"})
                   : verb == "log"    ? args(call.words, {"--client", "--name", "--since", "--limit", "--after"})
                   : verb == "record" ? args(call.words, {"--ttl", "--clients"})
                                      : args(call.words, {"--client", "--for", "--group", "--remove"});
    const bool top_of_all = verb == "top" && !a.has("--since");
    if (call.pass == wp::verb_pass::join)
    {
        if (!top_of_all)
        {
            done(wp::join_parts(call));
            return true;
        }
    }
    // What lives in the resolver's files is shard 0's alone to say.
    const bool first = m_owner.get_shard_index() == 0;
    if (call.pass == wp::verb_pass::part && !first && verb != "flush" && verb != "stats" && !top_of_all)
    {
        done({});
        return true;
    }
    const std::string policy_path = m_policy_path;
    const auto refuse = [&](std::string why) { done("error: " + why + "\n" + usage(verb)); };

    if (verb == "lookup")
    {
        lookup(call.words, std::move(done));
        return true;
    }
    // Each shard's figures, joined in shard order, for socketley.dns.stats to add up.
    if (verb == "stats")
    {
        const uint32_t shards = std::max<uint32_t>(m_owner.get_shards(), 1);
        if (call.pass != wp::verb_pass::whole || shards == 1 || !m_owner.get_runtime_manager())
        {
            done(stats_lines());
            return true;
        }
        // A script's question reaches one shard alone (the CLI's goes to each through the daemon): the siblings' shares
        // asked here, over the shard mesh, and every shard's lines answered under its own heading.
        if (!m_siblings)
            m_siblings = std::make_unique<ipc::channel_transport>(&m_owner.get_runtime_manager()->requests(),
                                                                  std::string(m_owner.get_name()));
        const uint32_t me = m_owner.get_shard_index();
        auto parts = std::make_shared<std::vector<std::string>>(shards);
        auto left = std::make_shared<uint32_t>(shards - 1);
        auto out = std::make_shared<verb_done>(std::move(done));
        (*parts)[me] = stats_lines();
        wp::verb_call part;
        part.pass = wp::verb_pass::part;
        part.words = {"stats"};
        const std::string asked = wp::encode_verb(part);
        for (uint32_t s = 0; s < shards; ++s)
        {
            if (s == me)
                continue;
            m_siblings->call(s, asked, [parts, left, out, s](bool ok, std::string_view reply) {
                if (ok && !reply.starts_with("error"))
                    (*parts)[s].assign(reply);
                if (--*left != 0)
                    return;
                std::string all;
                for (size_t i = 0; i < parts->size(); ++i)
                    all += "[shard " + std::to_string(i) + "]\n" + (*parts)[i];
                (*out)(std::move(all));
            });
        }
        return true;
    }
    if (verb == "flush")
    {
        if (a.plain.size() > 1 || !a.flags.empty())
            return refuse("flush takes one name at most"), true;
        if (a.plain.empty())
            m_cache.flush_all();
        else
        {
            std::string w;
            if (!host_to_wire(policy_name(a.plain[0]), w))
                return refuse("'" + a.plain[0] + "' is not a name"), true;
            m_cache.flush_name(w);
        }
        done({});
        return true;
    }
    if (verb == "top")
    {
        if (const std::string u = a.unknown({"--clients", "--blocked", "--count", "--since"}); !u.empty())
            return refuse("top does not take " + u), true;
        size_t count = 10;
        if (a.has("--count"))
        {
            const std::string c = a.get("--count");
            if (std::from_chars(c.data(), c.data() + c.size(), count).ec != std::errc{} || count == 0 || count > 1000)
                return refuse("--count is a number from 1 to 1000"), true;
        }
        const std::string section = a.has("--clients") ? "client" : a.has("--blocked") ? "blocked" : "name";
        const auto format = [section, count](const std::string& raw) {
            std::unordered_map<std::string, uint64_t> sum;
            for (std::string_view rest = raw; !rest.empty();)
            {
                const size_t nl = rest.find('\n');
                const std::string_view l = rest.substr(0, nl);
                rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
                const size_t t1 = l.find('\t'), t2 = l.rfind('\t');
                if (t1 == std::string_view::npos || t2 == t1 || l.substr(0, t1) != section)
                    continue;
                uint64_t n = 0;
                std::from_chars(l.data() + t2 + 1, l.data() + l.size(), n);
                sum[std::string(l.substr(t1 + 1, t2 - t1 - 1))] += n;
            }
            std::vector<std::pair<std::string, uint64_t>> v(sum.begin(), sum.end());
            std::sort(v.begin(), v.end(), [](const auto& x, const auto& y) {
                return x.second != y.second ? x.second > y.second : x.first < y.first;
            });
            if (v.size() > count)
                v.resize(count);
            std::string out;
            for (const auto& [k, n] : v)
                out += std::to_string(n) + "\t" + k + "\n";
            return out;
        };
        if (a.has("--since"))
        {
            uint64_t since = 0;
            if (parse_duration_seconds(a.get("--since"), 366ull * 86400, since) != duration_parse::ok || since == 0)
                return refuse("--since is a duration such as 1h"), true;
            const std::string dir = resolver_dir();
            off_loop(
                [dir, since, format](bool&) {
                    std::string raw;
                    std::unordered_map<std::string, uint64_t> names, blocked, clients;
                    scan_logs(dir, wall::now_ms() - static_cast<int64_t>(since) * 1000, -1,
                              [&](int64_t, std::string_view text) {
                                  const std::string q(field(text, "q"));
                                  ++names[q];
                                  if (field(text, "st") == "blocked")
                                      ++blocked[q];
                                  ++clients[std::string(field(text, "client"))];
                              });
                    for (const auto& [k, n] : names)
                        raw += "name\t" + k + "\t" + std::to_string(n) + "\n";
                    for (const auto& [k, n] : blocked)
                        raw += "blocked\t" + k + "\t" + std::to_string(n) + "\n";
                    for (const auto& [k, n] : clients)
                        raw += "client\t" + k + "\t" + std::to_string(n) + "\n";
                    return format(raw);
                },
                std::move(done));
            return true;
        }
        if (call.pass == wp::verb_pass::join)
        {
            done(format(wp::join_parts(call)));
            return true;
        }
        done(call.pass == wp::verb_pass::part ? top_lines() : format(top_lines()));
        return true;
    }
    if (verb == "lists")
    {
        if (const std::string u = a.unknown({"--update"}); !u.empty() || !a.plain.empty())
            return refuse("lists takes --update alone"), true;
        if (!a.has("--update") || m_list_sources.empty())
        {
            done(lists_text());
            return true;
        }
        // Fetched again, whatever their age, and compiled again; the answer once the new lists are in force.
        fetch_lists(true);
        m_lists_from.clear();
        m_lists_waiters.push_back(std::move(done));
        return true;
    }
    if (verb == "log")
    {
        if (const std::string u = a.unknown({"--client", "--blocked", "--name", "--since", "--limit", "--after"});
            !u.empty() || !a.plain.empty())
            return refuse(u.empty() ? "log takes no words but its flags" : "log does not take " + u), true;
        uint64_t since = 3600, limit = 100;
        int64_t after = -1;
        if (a.has("--since") &&
            (parse_duration_seconds(a.get("--since"), 366ull * 86400, since) != duration_parse::ok || since == 0))
            return refuse("--since is a duration such as 1h"), true;
        if (a.has("--limit"))
        {
            const std::string l = a.get("--limit");
            if (std::from_chars(l.data(), l.data() + l.size(), limit).ec != std::errc{} || limit == 0 || limit > 100000)
                return refuse("--limit is a number from 1 to 100000"), true;
        }
        if (a.has("--after"))
        {
            const std::string l = a.get("--after");
            if (std::from_chars(l.data(), l.data() + l.size(), after).ec != std::errc{})
                return refuse("--after is a time in unix milliseconds"), true;
        }
        const std::string client = a.get("--client"), glob = lower(a.get("--name"));
        const bool blocked_only = a.has("--blocked");
        const std::string dir = resolver_dir();
        // A follow asks for what came after the last line it was given.
        const int64_t from = after >= 0 ? after : wall::now_ms() - static_cast<int64_t>(since) * 1000;
        flush_log();
        off_loop(
            [dir, from, after, limit, client, glob, blocked_only](bool&) {
                std::deque<std::pair<int64_t, std::string>> kept;
                int64_t last = after;
                scan_logs(dir, from, after, [&](int64_t ms, std::string_view text) {
                    last = std::max(last, ms);
                    if (!client.empty() && field(text, "client") != client)
                        return;
                    if (blocked_only && field(text, "st") != "blocked")
                        return;
                    if (!glob.empty())
                    {
                        std::string q(field(text, "q"));
                        const std::string bare = q.size() > 1 && q.back() == '.' ? q.substr(0, q.size() - 1) : q;
                        if (fnmatch(glob.c_str(), bare.c_str(), 0) != 0 && fnmatch(glob.c_str(), q.c_str(), 0) != 0)
                            return;
                    }
                    kept.emplace_back(ms, std::string(text));
                    if (kept.size() > limit)
                        kept.pop_front();
                });
                std::string out;
                for (const auto& [ms, text] : kept)
                    out += iso_ms(ms) + " " + text + "\n";
                if (after >= 0)
                    out += "# " + std::to_string(last) + "\n";
                return out;
            },
            std::move(done));
        return true;
    }
    if (verb == "block" || verb == "allow")
    {
        const std::string kw = verb == "block" ? "deny" : "allow";
        if (const std::string u = a.unknown({"--for", "--group", "--remove"}); !u.empty())
            return refuse(verb + " does not take " + u), true;
        if (a.plain.empty() && a.flags.empty())
        {
            off_loop([policy_path, kw](bool&) { return list_lines(policy_path, {std::string_view(kw)}); },
                     std::move(done));
            return true;
        }
        const bool remove = a.has("--remove");
        const std::string name = policy_name(remove ? a.get("--remove") : a.plain.empty() ? std::string() : a.plain[0]);
        std::string wire;
        if (name.empty() || (remove ? !a.plain.empty() : a.plain.size() != 1) ||
            !host_to_wire(name.starts_with("*.") ? name.substr(2) : name, wire))
            return refuse("a name to " + verb), true;
        const std::string group = a.get("--group");
        bool known = group.empty();
        for (size_t g = 0; g < m_policy.groups() && !known; ++g)
            known = m_policy.group(g).name == group;
        if (!known)
            return refuse("no group is called '" + group + "'; socketley <name> group add " + group + " makes one"),
                   true;
        int64_t until = 0;
        if (a.has("--for"))
        {
            uint64_t secs = 0;
            if (remove || parse_duration_seconds(a.get("--for"), 366ull * 86400, secs) != duration_parse::ok || secs == 0)
                return refuse("--for is a duration such as 1h"), true;
            until = until_after(secs);
        }
        off_loop(
            [policy_path, kw, name, group, until, remove](bool& changed) {
                return edit_policy(
                    policy_path,
                    [&](std::vector<std::string>& lines, std::string& answer) {
                        size_t gone = 0;
                        // A name's earlier allow or deny for the same clients makes way for this one.
                        std::erase_if(lines, [&](const std::string& l) {
                            const auto w = words_of(l);
                            const bool same = w.size() >= 2 && (w[0] == "allow" || w[0] == "deny") &&
                                              policy_name(w[1]) == name && of_group(w, group) &&
                                              (!remove || w[0] == kw);
                            gone += same;
                            return same;
                        });
                        if (remove)
                        {
                            if (gone == 0)
                            {
                                answer = "error: the policy does not " + std::string(kw == "deny" ? "block " : "allow ") +
                                         name + (group.empty() ? std::string() : " for " + group);
                                return false;
                            }
                            return true;
                        }
                        std::string line = kw + " " + name;
                        if (!group.empty())
                            line += " group=" + group;
                        if (until)
                            line += " until=" + std::to_string(until);
                        lines.push_back(line);
                        return true;
                    },
                    changed);
            },
            std::move(done));
        return true;
    }
    // pause blocks nothing for a while (or until resume); resume blocks again.
    if (verb == "pause" || verb == "resume")
    {
        const bool off = verb == "resume";
        if (std::string u = a.unknown({"--for", "--group"}); !u.empty() || (off && a.has("--for")))
            return refuse(std::string(verb) + " does not take " + (u.empty() ? std::string("--for") : u)), true;
        if (!a.plain.empty())
            return refuse(std::string(verb) + " takes no words but its flags"), true;
        const std::string group = a.get("--group");
        int64_t until = 0;
        if (a.has("--for"))
        {
            uint64_t secs = 0;
            if (off || parse_duration_seconds(a.get("--for"), 366ull * 86400, secs) != duration_parse::ok || secs == 0)
                return refuse("--for is a duration such as 5m"), true;
            until = until_after(secs);
        }
        off_loop(
            [policy_path, group, until, off](bool& changed) {
                return edit_policy(
                    policy_path,
                    [&](std::vector<std::string>& lines, std::string&) {
                        std::erase_if(lines, [&](const std::string& l) {
                            const auto w = words_of(l);
                            return !w.empty() && w[0] == "pause" && of_group(w, group);
                        });
                        if (!off)
                            lines.push_back("pause" + (group.empty() ? std::string() : " group=" + group) +
                                            (until ? " until=" + std::to_string(until) : std::string()));
                        return true;
                    },
                    changed);
            },
            std::move(done));
        return true;
    }
    if (verb == "cache")
    {
        if (a.plain.size() != 1 || !a.flags.empty())
            return refuse("cache and one name"), true;
        std::string w;
        if (!host_to_wire(policy_name(a.plain[0]), w))
            return refuse("'" + a.plain[0] + "' is not a name"), true;
        // Each type a client asks for, with and without DO: what the shared cache holds, its time left and verdict.
        std::string out;
        std::vector<uint8_t> buf(max_message);
        static constexpr uint16_t types[] = {type::A,     type::AAAA,   type::CNAME, type::MX,     type::TXT,
                                             type::NS,    type::SOA,    type::SRV,   type::PTR,    type::HTTPS,
                                             type::SVCB,  type::CAA,    type::DS,    type::DNSKEY, type::DNAME};
        for (const uint16_t t : types)
            for (const uint8_t flags : {uint8_t(0), cache::key_do})
            {
                cache::hit_info info;
                std::memset(buf.data(), 0, 12);
                const size_t n = m_cache.lookup(cache::key{w, t, rclass::IN, flags}, buf.data(), 12, buf.size(),
                                                cache::now(), info, true);
                if (n == 0 && !info.too_large)
                    continue;
                out += to_text(w) + "\t" + type_text(t) + (flags ? " +do" : "") + "\t" + rcode_text(info.rcode) +
                       "\t" + std::to_string(info.an) + " answer(s)\t" +
                       (info.how == cache::found::stale ? std::string("stale") : std::to_string(info.ttl_left) + " s left") +
                       "\t" + std::string(security_name(static_cast<security>(info.status))) + (info.ad ? " ad" : "") +
                       "\n";
            }
        done(out.empty() ? "nothing for " + to_text(w) + " in the cache\n" : out);
        return true;
    }
    if (verb == "anchors")
    {
        if (!a.plain.empty() || !a.flags.empty())
            return refuse("anchors takes nothing"), true;
        done(anchors_text());
        return true;
    }
    if (verb == "nta")
    {
        if (const std::string u = a.unknown({"--for"}); !u.empty())
            return refuse("nta does not take " + u), true;
        const std::string sub = a.plain.empty() ? std::string("list") : a.plain[0];
        if (sub == "list")
        {
            std::string out;
            for (const auto& [zone, until] : m_ntas)
                out += to_text(zone) + "\tuntil " + std::to_string(until) + "\n";
            done(out);
            return true;
        }
        if ((sub != "add" && sub != "del") || a.plain.size() != 2)
            return refuse("nta add or del and a zone"), true;
        std::string wire;
        const std::string zone_text = a.plain[1];
        if (!host_to_wire(zone_text, wire))
            return refuse("'" + zone_text + "' is not a zone's name"), true;
        // An hour unless said, a week at most: a negative anchor is a stopgap while a zone's keys are mended (RFC 7646).
        uint64_t secs = 3600;
        if (a.has("--for") &&
            (parse_duration_seconds(a.get("--for"), 7ull * 86400, secs) != duration_parse::ok || secs == 0))
            return refuse("--for takes how long, at most 7d, as 1h"), true;
        const std::string path = nta_path();
        const bool add = sub == "add";
        const int64_t until = wall::now_sec() + static_cast<int64_t>(secs);
        off_loop(
            [path, wire, zone_text, add, until](bool&) -> std::string {
                std::string text;
                socketley::read_file(path, text, socketley::read_options{true, size_t(1) << 20, false});
                std::string out;
                bool found = false;
                const int64_t now = wall::now_sec();
                for (std::string_view rest = text; !rest.empty();)
                {
                    const size_t nl = rest.find('\n');
                    const std::string line(rest.substr(0, nl));
                    rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
                    std::istringstream w(line);
                    std::string z, zw;
                    int64_t u = 0;
                    if (!(w >> z >> u) || !host_to_wire(z, zw) || (u && u <= now))
                        continue;   // a line that does not read, or one past its time, is dropped
                    if (zw == wire)
                    {
                        found = true;
                        continue;
                    }
                    out += line + "\n";
                }
                if (add)
                    out += zone_text + " " + std::to_string(until) + "\n";
                else if (!found)
                    return "error: no negative trust anchor for " + zone_text + "\n";
                std::string why;
                if (!socketley::replace_file(path, out, socketley::durability::data, &why))
                    return "error: " + why + "\n";
                return std::string();
            },
            std::move(done));
        return true;
    }
    if (verb == "profile")
    {
        if (const std::string u = a.unknown({"--dot"}); !u.empty())
            return refuse("profile does not take " + u), true;
        if (a.plain.size() != 1)
            return refuse("profile and a device's name"), true;
        const std::string dev = a.plain[0];
        const socketley::dns::policy_device* d = nullptr;
        for (const auto& x : m_policy.device_list())
            if (x.name == dev)
                d = &x;
        if (!d)
            return refuse("no device is called " + dev + "; device add " + dev + " makes one"), true;
        std::string domain(m_owner.get_domains().substr(0, m_owner.get_domains().find(',')));
        if (domain.starts_with("*."))
            domain.erase(0, 2);
        if (domain.empty())
            return refuse("profile names the resolver by its --domain, the name its certificate is for"), true;
        // The link is fetched from the DoH listener, through the entrance or on its own TLS.
        if (!m_owner.serves_doh())
            return refuse("profile's link is fetched over DoH, and this resolver has no --doh"), true;
        const bool dot = a.has("--dot");
        if (dot && !m_owner.get_dot_port())
            return refuse("profile --dot sets DoT, and this resolver has no --dot"), true;
        const std::string port = m_owner.doh_own_tls() && m_owner.get_doh_port() != 443
                                     ? ":" + std::to_string(m_owner.get_doh_port())
                                     : std::string();
        const std::string server = dot ? d->id + "." + domain : "https://" + domain + port + "/dns-query/" + d->id;
        const std::string token = random_label();
        if (token.empty())
            return refuse("no randomness for a link"), true;
        const std::string link = "https://" + domain + port + "/profile/" + token;
        const std::string dir = profiles_dir();
        off_loop(
            [dir, token, dev, dot, server, link](bool&) -> std::string {
                std::error_code ec;
                std::filesystem::create_directories(dir, ec);
                ::chmod(dir.c_str(), 0700);
                // Links not fetched within their day are swept as the next is made.
                const auto now = std::filesystem::file_time_type::clock::now();
                for (std::filesystem::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec))
                    if (std::error_code t; now - it->last_write_time(t) > std::chrono::hours(24) && !t)
                        std::filesystem::remove(it->path(), t);
                const std::string body = dev + "\n" + (dot ? "tls" : "https") + "\n" + server + "\n";
                std::string why;
                if (!socketley::replace_file(dir + "/" + token, body, socketley::durability::data, &why, 0600))
                    return "error: the link could not be stored: " + why + "\n";
                return "profile of " + dev + " (" + (dot ? "DoT" : "DoH") + "), a link that works once, for a day:\n" +
                       link + "\n" + socketley::qr::terminal(link);
            },
            std::move(done));
        return true;
    }
    if (verb == "group" || verb == "client" || verb == "record" || verb == "device")
    {
        const std::string sub = a.plain.empty() ? std::string() : a.plain[0];
        std::vector<std::string> rest(a.plain.begin() + (a.plain.empty() ? 0 : 1), a.plain.end());
        if (sub == "list" || (sub.empty() && a.flags.empty()))
        {
            const std::string kind = verb == "record" ? "record" : verb;
            if (verb == "device")
            {
                // Its id is said by show, which a person asks for one device at a time.
                std::string out;
                for (const auto& d : m_policy.device_list())
                    out += d.name + "\t" + m_policy.group(d.group).name + "\n";
                done(out);
                return true;
            }
            off_loop([policy_path, kind](bool&) {
                return kind == "record" ? list_lines(policy_path, {"record", "rewrite", "hosts"})
                                        : list_lines(policy_path, {std::string_view(kind)});
            }, std::move(done));
            return true;
        }
        if (verb == "group")
        {
            if (!a.flags.empty())
                return refuse("group takes its settings as key=value"), true;
            if (rest.empty() || (sub == "del" && rest.size() != 1))
                return refuse("a group's name"), true;
            const std::string g = rest[0];
            const bool name_ok = !g.empty() && std::all_of(g.begin(), g.end(), [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            });
            if (!name_ok)
                return refuse("a group's name is letters, digits, - and _"), true;
            if (sub != "add" && sub != "set" && sub != "unset" && sub != "del")
                return refuse("group add, set, unset, del or list"), true;
            std::vector<std::string> kv(rest.begin() + 1, rest.end());
            off_loop(
                [policy_path, sub, g, kv](bool& changed) {
                    return edit_policy(
                        policy_path,
                        [&](std::vector<std::string>& lines, std::string& answer) {
                            auto at = std::find_if(lines.begin(), lines.end(), [&](const std::string& l) {
                                const auto w = words_of(l);
                                return w.size() >= 2 && w[0] == "group" && w[1] == g;
                            });
                            if (sub == "add" && at != lines.end())
                                return answer = "error: group " + g + " is there already; group set changes it", false;
                            if (sub != "add" && at == lines.end() && !(sub == "set" && g == "default"))
                                return answer = "error: no group is called " + g, false;
                            if (sub == "del")
                            {
                                // A group a line still names stays, or that line would no longer read.
                                for (size_t i = 0; i < lines.size(); ++i)
                                {
                                    const auto w = words_of(lines[i]);
                                    const bool names = !w.empty() && w[0] != "group" &&
                                                       (has_option(w, "group", g) || (w[0] == "client" && w.size() >= 3 && w[2] == g) ||
                                                        std::any_of(w.begin(), w.end(), [&](std::string_view x) {
                                                            return x.starts_with("clients=") &&
                                                                   ("," + std::string(x.substr(8)) + ",").find("," + g + ",") != std::string::npos;
                                                        }));
                                    if (names)
                                        return answer = "error: line " + std::to_string(i + 1) + " names group " + g +
                                                        ": " + lines[i],
                                               false;
                                }
                                lines.erase(at);
                                return true;
                            }
                            // The settings given replace those of the same key, the rest kept.
                            std::vector<std::string> keep;
                            if (at != lines.end())
                                for (const auto& x : words_of(*at))
                                    keep.emplace_back(x);
                            else
                                keep = {"group", g};
                            // A key=value replaces that key's; a switch (a bare word) is put in once; unset takes
                            // either away, by its key or its word. What the line then says is the parser's to judge.
                            for (const auto& s : kv)
                            {
                                const size_t eq = s.find('=');
                                const std::string key = eq == std::string::npos ? s : s.substr(0, eq);
                                std::vector<std::string> kept(keep.begin(), keep.begin() + 2);   // "group" and its name
                                for (size_t i = 2; i < keep.size(); ++i)
                                    if (keep[i] != key && !keep[i].starts_with(key + "="))
                                        kept.push_back(keep[i]);
                                if (sub != "unset")
                                    kept.push_back(s);
                                keep = std::move(kept);
                            }
                            std::string line;
                            for (const auto& x : keep)
                                line += (line.empty() ? "" : " ") + x;
                            if (at != lines.end())
                                *at = line;
                            else
                                lines.insert(lines.begin(), line);
                            return true;
                        },
                        changed);
                },
                std::move(done));
            return true;
        }
        if (verb == "client")
        {
            if (!a.flags.empty() || !((sub == "set" && rest.size() == 2) || (sub == "del" && rest.size() == 1)))
                return refuse("client set <address or block> <group> or client del <address or block>"), true;
            ip_block b;
            if (!ip_block::parse(rest[0], b))
                return refuse("'" + rest[0] + "' is not an address or block"), true;
            const std::string who = rest[0], g = sub == "set" ? rest[1] : std::string();
            off_loop(
                [policy_path, who, g](bool& changed) {
                    return edit_policy(
                        policy_path,
                        [&](std::vector<std::string>& lines, std::string& answer) {
                            size_t gone = 0;
                            std::erase_if(lines, [&](const std::string& l) {
                                const auto w = words_of(l);
                                const bool same = w.size() >= 2 && w[0] == "client" && w[1] == who;
                                gone += same;
                                return same;
                            });
                            if (g.empty())
                                return gone ? true : (answer = "error: no line names the client " + who, false);
                            lines.push_back("client " + who + " " + g);
                            return true;
                        },
                        changed);
                },
                std::move(done));
            return true;
        }
        if (verb == "record")
        {
            if (sub == "add")
            {
                if (rest.size() < 3)
                    return refuse("a record's name, type and value"), true;
                std::string line = "record " + rest[0] + " " + rest[1];
                for (size_t i = 2; i < rest.size(); ++i)
                    line += " " + rest[i];
                if (a.has("--ttl"))
                    line += " ttl=" + a.get("--ttl");
                if (a.has("--clients"))
                    line += " clients=" + a.get("--clients");
                if (const std::string u = a.unknown({"--ttl", "--clients"}); !u.empty())
                    return refuse("record add does not take " + u), true;
                off_loop(
                    [policy_path, line](bool& changed) {
                        return edit_policy(
                            policy_path,
                            [&](std::vector<std::string>& lines, std::string&) {
                                lines.push_back(line);
                                return true;
                            },
                            changed);
                    },
                    std::move(done));
                return true;
            }
            if (sub == "del")
            {
                if (rest.empty() || rest.size() > 3 || !a.flags.empty())
                    return refuse("record del <name> [type [value]]"), true;
                const std::string name = policy_name(rest[0]), type = rest.size() > 1 ? lower(rest[1]) : std::string(),
                                  value = rest.size() > 2 ? rest[2] : std::string();
                off_loop(
                    [policy_path, name, type, value](bool& changed) {
                        return edit_policy(
                            policy_path,
                            [&](std::vector<std::string>& lines, std::string& answer) {
                                size_t gone = 0;
                                std::erase_if(lines, [&](const std::string& l) {
                                    const auto w = words_of(l);
                                    const bool same = w.size() >= 4 && w[0] == "record" && policy_name(w[1]) == name &&
                                                      (type.empty() || lower(w[2]) == type) &&
                                                      (value.empty() || w[3] == value);
                                    gone += same;
                                    return same;
                                });
                                return gone ? true : (answer = "error: no record of " + name + " is in the policy", false);
                            },
                            changed);
                    },
                    std::move(done));
                return true;
            }
            return refuse("record add, del or list"), true;
        }
        // device
        if (const std::string u = a.unknown({"--group"}); !u.empty())
            return refuse("device does not take " + u), true;
        if (rest.size() != 1 || (sub != "add" && sub != "del" && sub != "show"))
            return refuse("device add, del or show and a device's name"), true;
        const std::string dev = rest[0];
        if (dev.empty() || dev.find_first_of(" \t#=") != std::string::npos)
            return refuse("a device's name is one word"), true;
        const std::string domain(m_owner.get_domains().substr(0, m_owner.get_domains().find(',')));
        const auto show = [domain](const std::string& name, const std::string& id, const std::string& group) {
            std::string out = "device " + name + ", group " + group + "\n";
            out += "id\t" + id + "\n";
            if (domain.empty())
            {
                out += "DoT\t" + id + ".<the name of the resolver's certificate>\n";
                out += "DoH\thttps://<the resolver's name>/dns-query/" + id + "\n";
                return out;
            }
            const std::string url = "https://" + domain + "/dns-query/" + id;
            out += "DoT\t" + id + "." + domain + "\n";
            out += "DoH\t" + url + "\n";
            out += socketley::qr::terminal(url);
            return out;
        };
        if (sub == "show")
        {
            for (const auto& d : m_policy.device_list())
                if (d.name == dev)
                {
                    done(show(d.name, d.id, m_policy.group(d.group).name));
                    return true;
                }
            return refuse("no device is called " + dev), true;
        }
        if (sub == "del")
        {
            off_loop(
                [policy_path, dev](bool& changed) {
                    return edit_policy(
                        policy_path,
                        [&](std::vector<std::string>& lines, std::string& answer) {
                            size_t gone = 0;
                            std::erase_if(lines, [&](const std::string& l) {
                                const auto w = words_of(l);
                                const bool same = w.size() >= 3 && w[0] == "device" && w[1] == dev;
                                gone += same;
                                return same;
                            });
                            return gone ? true : (answer = "error: no device is called " + dev, false);
                        },
                        changed);
                },
                std::move(done));
            return true;
        }
        const std::string group = a.get("--group");
        // 128 bits, in the 26 letters and digits of a name's label, so it fits a DoT name and a DoH path alike.
        const std::string id = random_label();
        if (id.empty())
            return refuse("no randomness for a device's id"), true;
        off_loop(
            [policy_path, dev, id, group, show](bool& changed) {
                std::string out = edit_policy(
                    policy_path,
                    [&](std::vector<std::string>& lines, std::string& answer) {
                        for (const auto& l : lines)
                            if (const auto w = words_of(l); w.size() >= 2 && w[0] == "device" && w[1] == dev)
                                return answer = "error: device " + dev + " is there already", false;
                        lines.push_back("device " + dev + " " + id + (group.empty() ? std::string() : " group=" + group));
                        return true;
                    },
                    changed);
                return changed ? show(dev, id, group.empty() ? std::string("default") : group) : out;
            },
            std::move(done));
        return true;
    }
    return false;
}

std::string resolve_role::top_lines() const
{
    std::string out;
    for (const auto& e : m_top_names.top(0))
        out += "name\t" + to_text(e.item) + "\t" + std::to_string(e.count) + "\n";
    for (const auto& e : m_top_blocked.top(0))
        out += "blocked\t" + to_text(e.item) + "\t" + std::to_string(e.count) + "\n";
    for (const auto& e : m_top_clients.top(0))
    {
        sockaddr_storage a{};
        if (e.item.size() == 4)
        {
            a.ss_family = AF_INET;
            std::memcpy(&reinterpret_cast<sockaddr_in&>(a).sin_addr, e.item.data(), 4);
        }
        else if (e.item.size() == 16)
        {
            a.ss_family = AF_INET6;
            std::memcpy(&reinterpret_cast<sockaddr_in6&>(a).sin6_addr, e.item.data(), 16);
        }
        else
            a.ss_family = AF_UNIX;
        out += "client\t" + address_text(a) + "\t" + std::to_string(e.count) + "\n";
    }
    return out;
}

std::string resolve_role::lists_text() const
{
    std::string out;
    const std::string blocks(m_owner.get_blocklist()), allows(m_owner.get_allowlist());
    size_t i = 0;
    const auto one = [&](std::string_view source, bool allowing) {
        out += std::string(source) + "\t" + (allowing ? "allow" : "block");
        if (i < m_list_state.size())
        {
            const list_state& s = m_list_state[i];
            out += "\t" + std::to_string(s.rules) + " rules";
            if (s.unsupported)
                out += ", " + std::to_string(s.unsupported) + " not supported";
            if (s.extended)
                out += ", " + std::to_string(s.extended) + " with modifiers or patterns";
            if (s.untrusted_rewrites)
                out += ", " + std::to_string(s.untrusted_rewrites) + " $dnsrewrite addresses dropped (not trusted)";
            if (s.invalid)
                out += ", " + std::to_string(s.invalid) + " not names";
            if (s.compiled_ms)
                out += "\tcompiled " + iso_ms(s.compiled_ms);
            if (!s.why.empty())
                out += "\terror: " + s.why;
        }
        else
            out += "\tnot compiled yet";
        for (const auto& f : m_fetches)
            if (f.url == source && !f.status.empty())
                out += "\t" + f.status + " " + iso_ms(f.asked_ms);
        out += "\n";
        ++i;
    };
    for (std::string_view rest = blocks; !rest.empty();)
        if (const std::string_view item = trim(take_item(rest)); !item.empty())
            one(item, false);
    for (std::string_view rest = allows; !rest.empty();)
        if (const std::string_view item = trim(take_item(rest)); !item.empty())
            one(item, true);
    return out;
}

void resolve_role::lookup(const std::vector<std::string>& words, verb_done done)
{
    const args a(words, {"--client"});
    if (const std::string u = a.unknown({"--client", "--trace"}); !u.empty() || a.plain.empty() || a.plain.size() > 2)
    {
        done("error: " + (u.empty() ? std::string("lookup asks one name") : "lookup does not take " + u) + "\n" +
             usage("lookup"));
        return;
    }
    std::string wire;
    if (!host_to_wire(policy_name(a.plain[0]), wire))
    {
        done("error: '" + a.plain[0] + "' is not a name");
        return;
    }
    const uint16_t qtype = a.plain.size() > 1 ? type_code(a.plain[1]) : type::A;
    if (qtype == 0)
    {
        done("error: '" + a.plain[1] + "' is not a type");
        return;
    }
    sockaddr_storage peer{};
    if (const std::string c = a.get("--client"); !c.empty())
    {
        if (!address_of(c, peer))
        {
            done("error: --client is an address, not '" + c + "'");
            return;
        }
    }
    else
        address_of("127.0.0.1", peer);
    // The question a stub would send, with DO so the answer says whether it was validated.
    std::string q(12, '\0');
    uint16_t id = 0;
    socketley::random_bytes(&id, sizeof id);
    q[0] = static_cast<char>(id >> 8);
    q[1] = static_cast<char>(id);
    q[2] = 0x01;
    q[5] = 1;
    q[11] = 1;
    q += wire;
    q += static_cast<char>(qtype >> 8);
    q += static_cast<char>(qtype);
    q += std::string("\0\x01\0\0\x29\x10\0\0\0\x80\0\0\0", 13);
    const std::string head = ";; " + to_text(wire) + " " + type_text(qtype) + ", as " + address_text(peer) +
                             " asks it (group " + m_policy.group(m_policy.group_of(peer)).name + ")\n";
    if (!m_access.admits(peer))
    {
        done(head + ";; REFUSED: " + address_text(peer) + " is not among the clients --recursion admits\n");
        return;
    }
    const auto said = [head](const uint8_t* m, size_t n, std::string how, int64_t ms,
                             const std::shared_ptr<std::vector<std::string>>& trace) {
        std::string out = head;
        if (trace)
            for (const auto& l : *trace)
                out += ";; " + l + "\n";
        if (n < header_len)
            return out + ";; no answer (" + how + ")\n";
        uint16_t code = 0;
        std::string text;
        const bool has_ede = ede_of(m, n, code, text);
        if (how == "resolved" && has_ede && code == ede::blocked)
            how = "blocked";
        else if (how == "resolved" && has_ede && (code == ede::stale_answer || code == ede::stale_nxdomain))
            how = "stale, from the cache";
        out += ";; " + rcode_text(m[3] & 0x0F) + ", " + how + ", " + ((m[3] & 0x20) ? "secure (AD)" : "not validated") +
               ", " + std::to_string(ms) + " ms\n";
        if (has_ede)
            out += ";; EDE " + std::to_string(code) + (text.empty() ? std::string() : ": " + text) + "\n";
        record_reader rr(m, n);
        record_view r;
        while (rr.next(r))
            if (r.type != type::OPT && r.section == 0)
                out += record_text(rr, r) + "\n";
        return out;
    };
    std::vector<uint8_t> out(max_message);
    size_t n = 0;
    const int64_t t0 = now_ms();
    const auto* qb = reinterpret_cast<const uint8_t*>(q.data());
    const outcome o = serve(qb, q.size(), peer, transport::tcp, out.data(), out.size(), n);
    if (o != outcome::miss)
    {
        static const std::unordered_map<std::string_view, std::string> hows = {
            {"hit", "from the cache"},   {"local", "answered here"},        {"blocked", "blocked"},
            {"script", "by the script"}, {"refused", "refused"},            {"limited", "rate limited"},
            {"error", "not a question"}, {"dropped", "dropped"}};
        const auto it = hows.find(m_how);
        done(said(out.data(), o == outcome::answered ? n : 0, it == hows.end() ? std::string(m_how) : it->second, 0,
                  nullptr));
        return;
    }
    const bool trace = a.has("--trace");
    if (trace)
        m_trace = std::make_shared<std::vector<std::string>>();
    auto kept = m_trace;
    resolve(qb, q.size(), peer, transport::tcp,
            [this, said, done = std::move(done), t0, kept, trace](const uint8_t* m, size_t len) {
                if (trace && m_trace == kept)
                    m_trace.reset();
                done(said(m, len, "resolved", now_ms() - t0, kept));
            });
}

}   // namespace socketley::dns
