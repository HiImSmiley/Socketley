// Fuzz target: the sql runtime's regular expressions (socketley/runtime/sql/db_regex.h, Postgres' ARE engine).
//
// The first byte picks the mode: even, the rest is a pattern and a subject split at the first NUL, flags from the
// first byte's bits; odd, the bytes drive a small grammar (literals, ., brackets, groups, alternation, the greedy
// quantifiers, anchors) whose patterns read the same in Postgres' syntax and in shared/util/regex's, over a subject
// of a, b, c and newlines.
//
// Properties checked, beyond "did it crash" (ASan, UBSan):
//   * every pattern compiles or is refused with a text, and every match ends: a clock counting its polls stops one
//     that runs past a bound, which is the answer a statement_timeout gives;
//   * a match's groups lie inside the subject, each begin at or before its end, and group 0 inside it;
//   * a grammar pattern (no back reference, no lookaround, no non-greedy quantifier) is found exactly where the
//     linear engine finds it: the same answer to whether it matches, and the same leftmost start.
//
// WHAT THIS TARGET DOES NOT COVER: which end and which groups a match takes (the two engines prefer differently;
// that is compared against Postgres itself in test_sql_pg_probes.sh), the SQL functions around the engine.

#include "fuzz_common.h"
#include "runtime/sql/db_regex.h"
#include "shared/util/regex.h"

#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace are = socketley::sql::db::are;

namespace
{

struct reader
{
    const uint8_t* p;
    size_t n;
    uint8_t take() { return n ? (--n, *p++) : 0; }
};

bool atom(reader& r, std::string& out, int depth, int& groups);

void branch(reader& r, std::string& out, int depth, int& groups)
{
    const int count = 1 + r.take() % 3;
    for (int i = 0; i < count; ++i)
    {
        // An anchor takes no quantifier.
        if (!atom(r, out, depth, groups))
            continue;
        switch (r.take() % 8)
        {
        case 0: out += '*'; break;
        case 1: out += '+'; break;
        case 2: out += '?'; break;
        case 3: out += "{1,2}"; break;
        case 4: out += "{2}"; break;
        default: break;
        }
    }
}

void alternation(reader& r, std::string& out, int depth, int& groups)
{
    branch(r, out, depth, groups);
    if (r.take() % 4 == 0)
    {
        out += '|';
        branch(r, out, depth, groups);
    }
}

bool atom(reader& r, std::string& out, int depth, int& groups)
{
    const uint8_t k = r.take() % (depth > 2 ? 7 : 10);
    switch (k)
    {
    case 0: out += 'a'; break;
    case 1: out += 'b'; break;
    case 2: out += 'c'; break;
    case 3: out += '.'; break;
    case 4: out += "[ab]"; break;
    case 5: out += "[^a]"; break;
    case 6: out += r.take() % 2 ? "^" : "$"; return false;
    case 7:
    case 8:
        out += '(';
        ++groups;
        alternation(r, out, depth + 1, groups);
        out += ')';
        break;
    default:
        out += "(?:";
        alternation(r, out, depth + 1, groups);
        out += ')';
        break;
    }
    return true;
}

// A clock that moves one tick per poll, so a match is stopped after a bounded number of steps.
uint64_t ticks = 0;
const std::function<uint64_t()> clock_fn = [] { return ++ticks; };

bool run(const are::program& p, std::string_view s, std::vector<int>& g, are::status& st)
{
    ticks = 0;
    are::limits lim{4000, &clock_fn};
    st = are::exec(p, s, 0, g, -1, lim);
    if (st != are::status::match)
        return false;
    if (g.size() < 2 || g[0] < 0 || g[0] > g[1] || static_cast<size_t>(g[1]) > s.size())
        __builtin_trap();
    for (size_t k = 2; k + 1 < g.size(); k += 2)
        if ((g[k] < 0) != (g[k + 1] < 0) || (g[k] >= 0 && (g[k] > g[k + 1] || static_cast<size_t>(g[k + 1]) > s.size())))
            __builtin_trap();
    return true;
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2 || size > 4096)
        return 0;
    fuzz::set_current(data, size);
    const uint8_t mode = data[0];
    std::string pattern, subject;
    are::flags f;
    if (!(mode & 1))
    {
        const std::string_view rest(reinterpret_cast<const char*>(data + 1), size - 1);
        const size_t nul = rest.find('\0');
        pattern = std::string(rest.substr(0, nul));
        subject = nul == std::string_view::npos ? std::string() : std::string(rest.substr(nul + 1));
        f.icase = mode & 2;
        f.nlstop = f.nlanch = mode & 4;
        f.expanded = mode & 8;
        if (mode & 16)
        {
            f.quote = true;
            f.advanced = f.extended = f.expanded = f.nlstop = f.nlanch = false;
        }
        f.nosub = mode & 32;
        std::shared_ptr<const are::program> p;
        std::string why;
        if (!are::compile(pattern, f, p, why))
        {
            if (why.empty())
                __builtin_trap();
            return 0;
        }
        std::vector<int> g;
        are::status st;
        run(*p, subject, g, st);
        return 0;
    }
    reader r{data + 1, size - 1};
    int groups = 0;
    alternation(r, pattern, 0, groups);
    const size_t len = r.take() % 24;
    for (size_t i = 0; i < len; ++i)
        subject += "abc\n"[r.take() % 4];
    std::shared_ptr<const are::program> p;
    std::string why;
    if (!are::compile(pattern, f, p, why))
        __builtin_trap();
    if (are::group_count(*p) != static_cast<size_t>(groups))
        __builtin_trap();
    std::vector<int> g;
    are::status st;
    const bool found = run(*p, subject, g, st);
    if (st == are::status::timed_out || st == are::status::too_complex)
        return 0;
    socketley::regex old;
    if (!old.compile(pattern, why, socketley::regex::syntax::re2, true))
        return 0;
    std::vector<int> og;
    const bool ofound = old.matches(subject, og, 1);
    if (found != ofound || (found && og[0] != g[0]))
        __builtin_trap();
    return 0;
}
