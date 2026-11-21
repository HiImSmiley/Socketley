#include "public_suffix.h"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <string_view>
#include <vector>

#include <arpa/inet.h>
#include <sys/stat.h>

#include "idna.h"
#include "../persist/read_file.h"
#include "../util/ascii.h"
#include "../util/logging.h"
#include "../util/settings.h"

namespace socketley::public_suffix
{
// embedded_version, embedded_commit, embedded_rules and embedded_list: the snapshot scripts/update-public-suffix.sh
// writes, pinned by the list's VERSION and COMMIT lines.
#include "public_suffix_list.inc"
}

namespace socketley::public_suffix
{

namespace
{

// A name as the rules and the headers compare: lower case, its labels past ASCII as A-labels, no trailing dot.
std::string lower(std::string_view s)
{
    std::string out(s);
    if (std::any_of(out.begin(), out.end(), [](char c) { return static_cast<unsigned char>(c) >= 0x80; }))
        out = socketley::idna::to_ascii(out);
    socketley::ascii::lower_in_place(out);
    while (!out.empty() && out.back() == '.')
        out.pop_back();
    return out;
}

}   // namespace

void list::load(std::string_view text)
{
    while (!text.empty())
    {
        const size_t nl = text.find('\n');
        std::string_view line = text.substr(0, nl);
        text = nl == std::string_view::npos ? std::string_view{} : text.substr(nl + 1);
        // A rule is the line up to its first white space; "//" begins a comment.
        if (const size_t ws = line.find_first_of(" \t\r"); ws != std::string_view::npos)
            line = line.substr(0, ws);
        if (line.empty() || line.starts_with("//"))
            continue;
        if (line.starts_with("!"))
            m_except.insert(lower(line.substr(1)));
        else if (line.starts_with("*."))
            m_wild.insert(lower(line.substr(2)));
        else
            m_rules.insert(lower(line));
    }
}

std::string list::registrable(std::string_view name) const
{
    const std::string n = lower(name);
    // Longer than a name may be (RFC 1035 2.3.4), it is no registered one, and stays itself; the walk below copies
    // every suffix of it, which for a stranger's DKIM d= of 100,000 labels was time of their count times its length.
    if (n.size() > 253)
        return n;
    std::vector<size_t> starts;   // where each label begins, from the left
    starts.push_back(0);
    for (size_t i = 0; i < n.size(); ++i)
        if (n[i] == '.')
            starts.push_back(i + 1);
    const size_t labels = starts.size();
    // The suffix is the longest rule that matches, one label where none does, and an exception's rule less its
    // first label wherever one matches (publicsuffix.org's algorithm).
    size_t best = 1;
    bool excepted = false;
    for (size_t k = 1; k <= labels && !excepted; ++k)
    {
        const std::string_view s = std::string_view(n).substr(starts[labels - k]);
        if (m_except.count(std::string(s)))
        {
            best = k - 1;
            excepted = true;
        }
        else if (m_rules.count(std::string(s)))
            best = k;
        else if (k >= 2 && m_wild.count(std::string(std::string_view(n).substr(starts[labels - k + 1]))))
            best = k;
    }
    if (best >= labels)
        return n;
    return n.substr(starts[labels - best - 1]);
}

bool list::same_owner(std::string_view a, std::string_view b) const
{
    // An address names no registrable domain: by the unlisted-suffix rule 10.0.0.1 and 192.168.0.1 would be one.
    in_addr v4{};
    const auto address = [&v4](std::string_view n) {
        return n.find(':') != std::string_view::npos || ::inet_pton(AF_INET, std::string(n).c_str(), &v4) == 1;
    };
    if (empty() || a.empty() || b.empty() || address(a) || address(b))
        return false;
    return registrable(a) == registrable(b);
}

namespace
{

// The VERSION a list says of itself ("2026-11-20_10-39-09_UTC"), or for one that says none, as Debian's copy did not,
// the time its file was last written in the same form; empty when neither is known.
std::string version_of(std::string_view text, const char* path)
{
    if (const size_t at = text.find("// VERSION: "); at != std::string_view::npos)
    {
        const size_t from = at + 12, end = text.find('\n', from);
        return std::string(text.substr(from, end == std::string_view::npos ? std::string_view::npos : end - from));
    }
    struct stat st{};
    if (::stat(path, &st) != 0)
        return {};
    std::tm tm{};
    ::gmtime_r(&st.st_mtime, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d_%H-%M-%S_UTC", &tm);
    return buf;
}

}   // namespace

const list& list_in_force()
{
    static const list l = [] {
        // The system's list where it is newer than the one built in: a distribution keeps it current between releases
        // of this program, which the built-in one cannot be. Said once either way, never left to guess.
        const char* path = settings::text("SOCKETLEY_PUBLIC_SUFFIX_LIST");
        if (!path)
            path = "/usr/share/publicsuffix/public_suffix_list.dat";
        list out;
        std::string text;
        const bool read = socketley::read_file(path, text);
        const std::string system = read ? version_of(text, path) : std::string();
        if (read && system > embedded_version)
        {
            out.load(text);
            if (!out.empty())
            {
                LOG_INFO((std::string("public suffix list: ") + path + " (" + system + ")").c_str());
                return out;
            }
        }
        out = list{};
        out.load(embedded_list);
        LOG_INFO((std::string("public suffix list: the one built in (") + std::string(embedded_version) + ", " +
                  std::to_string(embedded_rules) + " rules), " + path +
                  (read ? " being older (" + system + ")" : std::string(" not being there")))
                     .c_str());
        return out;
    }();
    return l;
}

std::string registrable(std::string_view name)
{
    const list& l = list_in_force();
    if (!l.empty())
        return l.registrable(name);
    // The built-in list is never empty; were it, no two names would be known to be one organization's, so relaxed
    // alignment would be strict: the last two labels would make bank.co.uk and attacker.co.uk one.
    [[maybe_unused]] static const bool told = [] {
        LOG_ERROR("no public suffix list, not even the built-in one: DMARC aligns names strictly");
        return true;
    }();
    return lower(name);
}

}   // namespace socketley::public_suffix
