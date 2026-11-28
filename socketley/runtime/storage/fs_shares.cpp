// The share file of --shares, parsed: see fs_shares.h.
#include "fs_shares.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <unordered_set>

#include "s3_names.h"
#include "../../shared/storage/fs_backing.h"
#include "../../shared/persist/read_file.h"

namespace socketley::storage
{

namespace
{

std::string_view trim(std::string_view s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t'))
        s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r'))
        s.remove_suffix(1);
    return s;
}

std::string lower(std::string_view s)
{
    std::string out(s);
    for (char& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

// A name a client types after \\server\: up to 80 characters, none Windows keeps out of share names, and not IPC$,
// which the server answers itself.
bool valid_share_name(std::string_view n)
{
    if (n.empty() || n.size() > 80 || lower(n) == "ipc$")
        return false;
    for (const char c : n)
        if (static_cast<unsigned char>(c) < 0x20 || std::strchr("\\/:*?\"<>|[]", c))
            return false;
    return true;
}

// A value our syntax has none of (CLAUDE.md "flags"): a switch is a bare word, given for on and left out for off.
bool switch_value(std::string_view v)
{
    return v == "on" || v == "yes" || v == "true" || v == "off" || v == "no" || v == "false";
}

bool switch_on(std::string_view v)
{
    return v == "on" || v == "yes" || v == "true";
}

// The switches a share takes as a bare word: those off unless named, and those on unless named as `no-<key>`.
constexpr std::string_view switches_off[] = {"read_only", "guest", "persistent", "hide_dot", "home", "mesh_login"};
constexpr std::string_view switches_on[] = {"browseable", "av", "recycle_name", "audit"};

// A block that lies inside one of the ranges SMB is served to: this machine, private networks, carrier and mesh
// addresses, link-local (as the listener admits them; a block's two ends alone would let 0.0.0.0/0 through).
bool block_is_private(const ip_block& b)
{
    static const char* const ranges[] = {"127.0.0.0/8",    "10.0.0.0/8",  "172.16.0.0/12", "192.168.0.0/16",
                                         "100.64.0.0/10",  "169.254.0.0/16", "::1/128",    "fc00::/7",
                                         "fe80::/10"};
    for (const char* text : ranges)
    {
        ip_block r;
        if (!ip_block::parse(text, r) || r.family != b.family || b.bits < r.bits)
            continue;
        const size_t full = r.bits / 8, rest = r.bits % 8;
        if (std::memcmp(b.addr, r.addr, full) != 0)
            continue;
        const auto mask = static_cast<uint8_t>(0xFF << (8 - rest));
        if (rest == 0 || (b.addr[full] & mask) == (r.addr[full] & mask))
            return true;
    }
    return false;
}

// Settings of 8.3.2 that no network drive here acts on yet: refused by name, so a file never seems to do what it does
// not.
constexpr std::string_view not_yet[] = {"encrypt"};

// A size: a number and K, M, G or T (powers of 1024); 0 for none.
uint64_t size_of(std::string_view value)
{
    uint64_t n = 0;
    size_t i = 0;
    while (i < value.size() && value[i] >= '0' && value[i] <= '9' && n < (1ull << 40))
        n = n * 10 + static_cast<uint64_t>(value[i++] - '0');
    const std::string_view unit = value.substr(i);
    const uint64_t mult = unit == "K" ? 1ull << 10 : unit == "M" ? 1ull << 20 : unit == "G" ? 1ull << 30
                        : unit == "T" ? 1ull << 40 : 0;
    if (i == 0 || !mult || n == 0 || n >= (1ull << 40) || n > UINT64_MAX / mult)
        return 0;
    return n * mult;
}

// A comma list's names, trimmed; false for an empty one or one with a space inside.
bool name_list(std::string_view value, std::vector<std::string>& out)
{
    out.clear();
    size_t pos = 0;
    while (pos <= value.size())
    {
        const size_t comma = value.find(',', pos);
        std::string_view one = value.substr(pos, comma == std::string_view::npos ? value.size() - pos : comma - pos);
        while (!one.empty() && (one.front() == ' ' || one.front() == '\t'))
            one.remove_prefix(1);
        while (!one.empty() && (one.back() == ' ' || one.back() == '\t'))
            one.remove_suffix(1);
        if (one.empty() || one.find_first_of(" \t") != std::string_view::npos)
            return false;
        out.emplace_back(one);
        if (comma == std::string_view::npos)
            break;
        pos = comma + 1;
    }
    return true;
}

}   // namespace

bool parse_shares(std::string_view text, share_set& out, std::string& why)
{
    out = {};
    std::unordered_set<std::string> names;
    share_rule* cur = nullptr;
    size_t line_no = 0;
    // A share without `bucket` is the bucket of its name, which must then be one S3 can name: checked at its end.
    size_t cur_line = 0;
    bool cur_bucket = false;
    // The share said `case` itself; one that did not and offers no SMB takes names as written (ended).
    bool cur_case = false;
    // The line each share named its lock_home on (0: none), by its place in out.shares, for the refusal below.
    std::vector<size_t> lock_line;
    const auto ended = [&]() -> bool
    {
        if (!cur)
            return true;
        // Ignoring case is for SMB's clients (Windows, macOS); a share none of them reaches is Linux's and its
        // programs', which take two names that differ only in case for two files (a kernel tree has such).
        if (!cur_case && !(cur->protocols & share_smb))
            cur->case_sensitive = true;
        // squash names who AUTH_SYS clients are, and only from the addresses `from` names: without them it would be
        // anyone's.
        if (!cur->squash.empty() && cur->from.empty() && cur->from_mesh.empty())
        {
            why = "line " + std::to_string(cur_line) + ": the share " + cur->name +
                  " has squash without from: NFS's AUTH_SYS proves nothing, so squash needs from = <addresses> to say "
                  "whose it is (a client with a certificate needs neither)";
            return false;
        }
        // Whose mesh address a session is comes from the mesh node from names.
        if ((cur->bind_user_mesh || cur->mesh_login) && cur->from_mesh.empty())
        {
            why = "line " + std::to_string(cur_line) + ": the share " + cur->name + " has " +
                  (cur->bind_user_mesh ? "bind_user = mesh" : "mesh_login = on") +
                  " without from = mesh:<node>, which names the mesh node that says whose an address is";
            return false;
        }
        if (cur_bucket || valid_bucket_name(cur->bucket))
            return true;
        why = "line " + std::to_string(cur_line) + ": the share " + cur->name +
              " names no bucket, and its name is none (3 to 63 of a-z, 0-9, . and -): give it bucket = ...";
        return false;
    };
    const auto fail = [&why, &line_no](std::string what)
    {
        why = "line " + std::to_string(line_no) + ": " + std::move(what);
        return false;
    };
    while (!text.empty())
    {
        ++line_no;
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text.remove_prefix(nl == std::string_view::npos ? text.size() : nl + 1);
        if (const size_t hash = line.find('#'); hash != std::string_view::npos)
            line = line.substr(0, hash);
        line = trim(line);
        if (line.empty())
            continue;
        if (line.front() == '[')
        {
            if (line.back() != ']')
                return fail("a share begins with [name]");
            const std::string_view name = trim(line.substr(1, line.size() - 2));
            if (!valid_share_name(name))
                return fail("\"" + std::string(name) + "\" is no share name: 1 to 80 characters, none of \\ / : * ? \" < > | [ ], not IPC$");
            if (!names.insert(lower(name)).second)
                return fail("the share " + std::string(name) + " is named twice (share names are the same in any case)");
            if (!ended())
                return false;
            cur_line = line_no;
            cur_bucket = false;
            cur_case = false;
            out.shares.push_back({});
            cur = &out.shares.back();
            cur->name = std::string(name);
            cur->bucket = lower(name);
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string_view::npos)
        {
            // A switch: given is on; `no-<key>` turns off one that is on unless named.
            const std::string word = lower(trim(line));
            const bool neg = word.starts_with("no-");
            const std::string_view sw = neg ? std::string_view(word).substr(3) : std::string_view(word);
            const bool is_off = std::find(std::begin(switches_off), std::end(switches_off), sw) != std::end(switches_off);
            const bool is_on = std::find(std::begin(switches_on), std::end(switches_on), sw) != std::end(switches_on);
            if (!cur && (is_off || is_on))
                return fail(word + " is no setting before the first [share]");
            if (!neg && is_off)
            {
                (sw == "read_only"  ? cur->read_only
                 : sw == "guest"    ? cur->guest
                 : sw == "persistent" ? cur->persistent
                 : sw == "hide_dot" ? cur->hide_dot
                 : sw == "home"     ? cur->home
                                    : cur->mesh_login) = true;
                continue;
            }
            if (neg && is_on)
            {
                if (sw == "browseable")
                    cur->browseable = false;
                else if (sw == "av")
                    cur->av = false;
                else if (sw == "recycle_name")
                    cur->recycle_name.clear();
                else
                    cur->audit = share_audit_off;
                continue;
            }
            if (neg && is_off)
                return fail(word + " is how a share is without " + std::string(sw) + ": leave it out");
            if (!neg && is_on)
                return fail(word + " is how a share is unless it says no-" + word + ": leave it out, or write no-" + word);
            return fail("a line is [name], a switch (such as guest, read_only or no-av) or setting = value");
        }
        const std::string key = lower(trim(line.substr(0, eq)));
        const std::string_view value = trim(line.substr(eq + 1));
        if (std::find(std::begin(not_yet), std::end(not_yet), key) != std::end(not_yet))
            return fail(key + " is not taken yet by this socketley's network drives");
        if (!cur && key == "audit_targets")
        {
            if (!name_list(value, out.audit_targets))
                return fail("audit_targets is a list of --notify-targets names separated by commas");
            continue;
        }
        if (!cur && key == "ftp_ports")
        {
            // A span of ports, such as 40000-40099, that FTP's passive data connections are offered on.
            const size_t dash = value.find('-');
            uint32_t lo = 0, hi = 0;
            const std::string_view a = trim(value.substr(0, dash)), b = dash == std::string_view::npos ? a : trim(value.substr(dash + 1));
            const auto num = [](std::string_view t, uint32_t& n)
            {
                const auto r = std::from_chars(t.data(), t.data() + t.size(), n);
                return !t.empty() && r.ec == std::errc() && r.ptr == t.data() + t.size();
            };
            if (!num(a, lo) || !num(b, hi) || lo < 1024 || hi > 65535 || lo > hi)
                return fail("ftp_ports is a span of ports from 1024 to 65535, such as 40000-40099, not " + std::string(value));
            out.ftp_ports_lo = static_cast<uint16_t>(lo);
            out.ftp_ports_hi = static_cast<uint16_t>(hi);
            continue;
        }
        if (!cur && key == "keytab")
        {
            if (value.empty() || value.front() != '/')
                return fail("keytab is the absolute path of a keytab, such as /etc/socketley/ad.keytab");
            out.keytab = std::string(value);
            continue;
        }
        if (!cur)
            return fail(key + " is no setting before the first [share]");
        if (key == "bucket")
        {
            if (!valid_bucket_name(value))
                return fail("\"" + std::string(value) + "\" is no bucket name");
            cur->bucket = std::string(value);
            cur_bucket = true;
        }
        else if (key == "prefix")
        {
            if (value.empty() || value.front() == '/' || value.back() != '/' || value.find("//") != std::string_view::npos)
                return fail("prefix is a folder of the bucket, such as scans/ or team/docs/, ending in / and not beginning with it");
            cur->prefix = std::string(value);
        }
        else if (key == "comment")
            cur->comment = std::string(value);
        else if (key == "time_machine")
        {
            // A size: a number and K, M, G or T (powers of 1024), at least 1G.
            uint64_t n = 0;
            size_t i = 0;
            while (i < value.size() && value[i] >= '0' && value[i] <= '9' && n < (1ull << 40))
                n = n * 10 + static_cast<uint64_t>(value[i++] - '0');
            const std::string_view unit = value.substr(i);
            const uint64_t mult = unit == "K" ? 1ull << 10 : unit == "M" ? 1ull << 20 : unit == "G" ? 1ull << 30
                                : unit == "T" ? 1ull << 40 : 0;
            if (i == 0 || !mult || n == 0 || n >= (1ull << 40) || n * mult < (1ull << 30) || n > UINT64_MAX / mult)
                return fail("time_machine is the size the backups may take, 1G or more, such as 2T, not " + std::string(value));
            cur->time_machine_bytes = n * mult;
        }
        else if (key == "commit_after")
        {
            // 100ms to 1h: ms, s, m or h.
            int64_t n = 0;
            size_t i = 0;
            while (i < value.size() && value[i] >= '0' && value[i] <= '9' && n < 10000000)
                n = n * 10 + (value[i++] - '0');
            const std::string_view unit = value.substr(i);
            const int64_t ms = unit == "ms" ? n : unit == "s" ? n * 1000 : unit == "m" ? n * 60000
                             : unit == "h" ? n * 3600000 : -1;
            if (i == 0 || ms < 100 || ms > 3600000)
                return fail("commit_after is a time from 100ms to 1h, such as 2s, not " + std::string(value));
            cur->commit_after_ms = ms;
        }
        else if (key == "versions")
        {
            // A duration: a number and s, m, h or d; 0 for every commit its own version. `off` (the null version, for
            // Time Machine) is not taken yet.
            if (switch_value(value))
                return fail("versions takes a duration such as 10m, or 0 for every commit its own version, not " +
                            std::string(value));
            int64_t n = 0;
            size_t i = 0;
            while (i < value.size() && value[i] >= '0' && value[i] <= '9' && n < 1000000)
                n = n * 10 + (value[i++] - '0');
            const std::string_view unit = value.substr(i);
            const int64_t mult = unit == "s" ? 1000 : unit == "m" ? 60000 : unit == "h" ? 3600000 : unit == "d" ? 86400000
                               : unit.empty() && n == 0 ? 1 : 0;
            if (i == 0 || !mult || n >= 1000000)
                return fail("versions is a duration such as 10m, 1h or 0, not " + std::string(value));
            cur->versions_ms = n * mult;
        }
        else if (key == "recycle_name")
        {
            if (switch_value(value))
                return fail("recycle_name = " + std::string(value) + " is written as no-recycle_name now, a bare word on "
                            "its own line");
            if (value.empty() || value.size() > 255 || value == "." || value == ".." ||
                value.find_first_of("\\/:*?\"<>|") != std::string_view::npos)
                return fail("recycle_name is a folder name (no \\ / : * ? \" < > |), not " + std::string(value));
            cur->recycle_name = std::string(value);
        }
        else if (key == "case")
        {
            if (value != "sensitive" && value != "insensitive")
                return fail("case is sensitive or insensitive, not " + std::string(value));
            cur->case_sensitive = value == "sensitive";
            cur_case = true;
        }
        else if (key == "read_only" || key == "guest" || key == "browseable" || key == "persistent" ||
                 key == "hide_dot" || key == "home" || key == "mesh_login" || key == "av")
        {
            // A switch is a bare word (CLAUDE.md "flags"), its value said where the old form was written.
            const bool on_by_default = key == "browseable" || key == "av";
            if (!switch_value(value))
                return fail(key + " is a switch written as a bare word" +
                            (on_by_default ? " (no-" + key + " to turn it off)" : " (" + key + " to turn it on)") +
                            ", not " + key + " = " + std::string(value));
            const bool want = switch_on(value);
            if (want == on_by_default)
                return fail(key + " = " + std::string(value) + " is written as nothing now: leave the line out");
            return fail(key + " = " + std::string(value) + " is written as " + (on_by_default ? "no-" + key : key) +
                        " now, a bare word on its own line");
        }
        else if (key == "read" || key == "write" || key == "admin")
        {
            auto& who = key == "read" ? cur->read : key == "write" ? cur->write : cur->admin;
            who.clear();
            size_t pos = 0;
            while (pos <= value.size())
            {
                const size_t comma = value.find(',', pos);
                const std::string_view one = trim(value.substr(pos, comma == std::string_view::npos ? value.size() - pos : comma - pos));
                if (one == "group:")
                    return fail(key + " names a group without its name, such as group:familie");
                if (one.empty() || one.find_first_of(" \t") != std::string_view::npos)
                    return fail(key + " is a list of users, or *, separated by commas");
                who.emplace_back(one);
                if (comma == std::string_view::npos)
                    break;
                pos = comma + 1;
            }
        }
        else if (key == "protocols")
        {
            cur->protocols = 0;
            size_t pos = 0;
            while (pos <= value.size())
            {
                const size_t comma = value.find(',', pos);
                const std::string p = lower(trim(value.substr(pos, comma == std::string_view::npos ? value.size() - pos : comma - pos)));
                if (p == "smb")
                    cur->protocols |= share_smb;
                else if (p == "webdav")
                    cur->protocols |= share_webdav;
                else if (p == "nfs")
                    cur->protocols |= share_nfs;
                else if (p == "sftp")
                    cur->protocols |= share_sftp;
                else if (p == "ftp")
                    cur->protocols |= share_ftp;
                else
                    return fail("protocols is a list of smb, nfs, sftp, ftp and webdav, not " + (p.empty() ? std::string("an empty name") : p));
                if (comma == std::string_view::npos)
                    break;
                pos = comma + 1;
            }
        }
        else if (key == "from")
        {
            // Addresses and blocks, and mesh:<node>[/tag:<t>], in any order.
            std::string blocks;
            cur->from.clear();
            cur->from_mesh.clear();
            for (size_t pos = 0; pos <= value.size();)
            {
                const size_t comma = std::min(value.find(',', pos), value.size());
                std::string_view item = value.substr(pos, comma - pos);
                while (!item.empty() && (item.front() == ' ' || item.front() == '\t'))
                    item.remove_prefix(1);
                while (!item.empty() && (item.back() == ' ' || item.back() == '\t'))
                    item.remove_suffix(1);
                pos = comma + 1;
                if (!item.starts_with("mesh:"))
                {
                    if (!item.empty())
                        blocks += (blocks.empty() ? "" : ",") + std::string(item);
                    continue;
                }
                share_rule::mesh_from m;
                const std::string_view rest = item.substr(5);
                const size_t slash = rest.find('/');
                m.node = std::string(rest.substr(0, slash));
                if (slash != std::string_view::npos)
                    m.tag = std::string(rest.substr(slash + 1));
                const bool node_ok = !m.node.empty() && m.node.size() <= 63 &&
                    std::all_of(m.node.begin(), m.node.end(), [](char ch)
                                { return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'; });
                if (!node_ok || (slash != std::string_view::npos && (!m.tag.starts_with("tag:") || m.tag.size() < 5)))
                    return fail("a mesh entry of from is mesh:<node> or mesh:<node>/tag:<tag>, the node a mesh "
                                "runtime of this daemon, not " + std::string(item));
                cur->from_mesh.push_back(std::move(m));
            }
            std::string bad;
            if (!blocks.empty() && !ip_block::parse_list(blocks, cur->from, bad))
                return fail("from is a list of addresses and blocks such as 192.168.1.0/24, or mesh:<node>, not " + bad);
            for (const ip_block& b : cur->from)
                if (!block_is_private(b))
                    return fail("from names addresses on the internet, which SMB is not served to; name this machine "
                                "or private networks");
        }
        else if (key == "bind_user")
        {
            if (value != "mesh")
                return fail("bind_user is mesh (a session only by the user its mesh address belongs to), not " +
                            std::string(value) + (switch_value(value) ? "; without it, leave the line out" : ""));
            cur->bind_user_mesh = true;
        }
        else if (key == "tls_user")
        {
            cur->tls_user.clear();
            size_t pos = 0;
            while (pos <= value.size())
            {
                const size_t comma = value.find(',', pos);
                const std::string_view one = trim(value.substr(pos, comma == std::string_view::npos ? value.size() - pos : comma - pos));
                const size_t colon = one.find(':');
                if (colon == std::string_view::npos || colon == 0 || colon + 1 == one.size() ||
                    one.find_first_of(" \t") != std::string_view::npos)
                    return fail("tls_user is a list of name:user pairs, a certificate's name and the user it is, such "
                                "as node1.lab:k8s-volumes or *:backup");
                cur->tls_user.emplace_back(std::string(one.substr(0, colon)), std::string(one.substr(colon + 1)));
                if (comma == std::string_view::npos)
                    break;
                pos = comma + 1;
            }
        }
        else if (key == "veto")
        {
            // Names or globs separated by commas or, as Samba writes them, by slashes (/*.tmp/.DS_Store/).
            cur->veto.clear();
            std::string_view rest = value;
            while (!rest.empty())
            {
                const size_t cut = rest.find_first_of(",/");
                const std::string_view one = trim(rest.substr(0, cut));
                rest = cut == std::string_view::npos ? std::string_view{} : rest.substr(cut + 1);
                if (!one.empty())
                    cur->veto.emplace_back(one);
            }
            if (cur->veto.empty())
                return fail("veto is a list of names or globs, such as *.tmp, .DS_Store, Thumbs.db");
        }
        else if (key == "extensions_denied")
        {
            if (!name_list(value, cur->extensions_denied))
                return fail("extensions_denied is a list of endings, such as exe, js, scr");
            for (std::string& e : cur->extensions_denied)
            {
                while (!e.empty() && e.front() == '.')
                    e.erase(0, 1);
                e = lower(e);
                if (e.empty() || e.find_first_of("/\\*?") != std::string::npos)
                    return fail("extensions_denied is a list of endings, such as exe, js, scr");
            }
        }
        else if (key == "recycle")
        {
            // Days: a number and d, 1 to 36500; left out for none.
            uint32_t n = 0;
            size_t i = 0;
            while (i < value.size() && value[i] >= '0' && value[i] <= '9' && n < 100000)
                n = n * 10 + static_cast<uint32_t>(value[i++] - '0');
            if (switch_value(value))
                return fail("recycle = " + std::string(value) + ": a share without it keeps nothing; leave the line out");
            if (i == 0 || value.substr(i) != "d" || n == 0 || n > 36500)
                return fail("recycle is how many days what was removed is kept, such as 30d, not " + std::string(value));
            cur->recycle_days = n;
        }
        else if (key == "quota")
        {
            cur->quota_bytes = size_of(value);
            if (cur->quota_bytes < (1ull << 20))
                return fail("quota is the share's size, 1M or more, such as 500G, not " + std::string(value));
        }
        else if (key == "max_file")
        {
            cur->max_file = size_of(value);
            if (!cur->max_file)
                return fail("max_file is the largest file, such as 10G or 500M, not " + std::string(value));
        }
        else if (key == "audit")
        {
            if (value == "off")
                return fail("audit = off is written as no-audit now, a bare word on its own line");
            if (value != "writes" && value != "all")
                return fail("audit is writes or all (no-audit for none), not " + std::string(value));
            cur->audit = value == "all" ? share_audit_all : share_audit_writes;
        }
        else if (key == "worm")
        {
            // A duration from a minute to a hundred years: a number and m, h, d or y (365 days); left out for none.
            int64_t n = 0;
            size_t i = 0;
            while (i < value.size() && value[i] >= '0' && value[i] <= '9' && n < 10000000)
                n = n * 10 + (value[i++] - '0');
            const std::string_view unit = value.substr(i);
            const int64_t mult = unit == "m" ? 60000ll : unit == "h" ? 3600000ll : unit == "d" ? 86400000ll
                               : unit == "y" ? 365ll * 86400000ll : 0;
            if (switch_value(value))
                return fail("worm = " + std::string(value) + ": a share without it holds nothing; leave the line out");
            if (i == 0 || !mult || n == 0 || n * mult < 60000 || n * mult > 100ll * 365 * 86400000ll)
                return fail("worm is how long a file stays unchangeable, from 1m to 100y, such as 30d or 10y, not " +
                            std::string(value));
            cur->worm_ms = n * mult;
        }
        else if (key == "lock_home")
        {
            if (value.empty() || value.size() > 128 ||
                value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") !=
                    std::string_view::npos)
                return fail("lock_home names one node of the cluster file: letters, digits, '-', '_' and '.'");
            cur->lock_home = std::string(value);
            lock_line.resize(out.shares.size(), 0);
            lock_line[out.shares.size() - 1] = line_no;
        }
        else if (key == "squash")
        {
            if (value.empty() || value.size() > 128 || value.find_first_of(" \t,") != std::string_view::npos)
                return fail("squash names one user, the access key every NFS client of the share is");
            cur->squash = std::string(value);
        }
        else
            return fail(key + " is no share setting");
    }
    if (!ended())
        return false;
    // A bucket's locks are kept at one node, whichever of its shares says so: the second share that names another is
    // refused at its lock_home's line, as every refusal names one.
    lock_line.resize(out.shares.size(), 0);
    for (size_t j = 0; j < out.shares.size(); ++j)
        for (size_t i = 0; i < j; ++i)
        {
            const share_rule& a = out.shares[i];
            const share_rule& b = out.shares[j];
            if (a.bucket == b.bucket && !a.lock_home.empty() && !b.lock_home.empty() && a.lock_home != b.lock_home)
            {
                why = "line " + std::to_string(lock_line[j]) + ": the shares " + a.name + " and " + b.name +
                      " of bucket " + a.bucket + " name two lock homes; a bucket's locks are kept at one node";
                return false;
            }
        }
    return true;
}

std::string lock_home_of(const share_set& s, std::string_view bucket)
{
    for (const share_rule& r : s.shares)
        if (r.bucket == bucket && !r.lock_home.empty())
            return r.lock_home;
    return {};
}

std::string tls_user_of(const share_rule& r, std::string_view cn)
{
    for (const auto& [name, user] : r.tls_user)
        if (name == cn)
            return user;
    for (const auto& [name, user] : r.tls_user)
        if (name == "*")
            return user;
    return std::string(cn);
}

bool address_is_private(const sockaddr* sa)
{
    static const std::vector<ip_block> ranges = []
    {
        std::vector<ip_block> v;
        for (const char* text : {"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                 "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"})
            if (ip_block b; ip_block::parse(text, b))
                v.push_back(b);
        return v;
    }();
    return sa && ip_block::any_contains(ranges, sa);
}

uint8_t grants_of(const share_rule& r, std::string_view user, const std::vector<std::string>& groups)
{
    if (user.empty())
        return 0;
    const auto names = [user, &groups](const std::vector<std::string>& who)
    {
        return std::any_of(who.begin(), who.end(), [user, &groups](const std::string& w)
        {
            if (w.starts_with("group:"))
                return std::find(groups.begin(), groups.end(), std::string_view(w).substr(6)) != groups.end();
            return w == "*" || w == user;
        });
    };
    uint8_t g = 0;
    if (names(r.read))
        g |= fs::grant_read;
    if (names(r.write))
        g |= fs::grant_read | fs::grant_write;
    if (names(r.admin))
        g |= fs::grant_read | fs::grant_write | fs::grant_admin;
    return g;
}

bool load_shares(const std::string& path, share_set& out, std::string& why)
{
    std::string text;
    if (!socketley::read_file(path, text, {.missing_ok = false, .max_bytes = 16u << 20}, &why))
        return false;
    if (!parse_shares(text, out, why))
    {
        why = path + ": " + why;
        return false;
    }
    return true;
}

}   // namespace socketley::storage
