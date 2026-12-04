// Postgres' ARE engine (src/backend/regex: regc_lex.c, regcomp.c, regc_nfa.c, regexec.c, rege_dfa.c) rebuilt on code
// points and character sets instead of the color map: the same tokens, the same subre tree with its greediness
// flags, the same NFA construction, and regexec's find and dissect over NFA simulation.
#include "db_regex.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace socketley::sql::db::are
{

namespace
{

// ── characters ──────────────────────────────────────────────────────────────

using chr = uint32_t;
constexpr chr chr_max = 0x7ffffffe;
constexpr int dup_max = 255;
constexpr int dup_inf = dup_max + 1;

// UTF-8 to code points, with each code point's byte offset (and one past the end).
void decode(std::string_view s, std::vector<chr>& out, std::vector<int>* at)
{
    out.clear();
    if (at)
        at->clear();
    for (size_t i = 0; i < s.size();)
    {
        const auto c = static_cast<unsigned char>(s[i]);
        int len = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
        if (i + static_cast<size_t>(len) > s.size())
            len = 1;
        chr v = len == 1 ? c : len == 2 ? c & 0x1f : len == 3 ? c & 0x0f : c & 0x07;
        for (int k = 1; k < len; ++k)
            v = (v << 6) | (static_cast<unsigned char>(s[i + static_cast<size_t>(k)]) & 0x3f);
        if (at)
            at->push_back(static_cast<int>(i));
        out.push_back(v);
        i += static_cast<size_t>(len);
    }
    if (at)
        at->push_back(static_cast<int>(s.size()));
}

// A set of code points as sorted, disjoint, inclusive ranges.
struct charset
{
    std::vector<std::pair<chr, chr>> r;

    void add(chr lo, chr hi) { r.emplace_back(lo, hi); }
    void add(chr c) { r.emplace_back(c, c); }
    void add(const charset& o) { r.insert(r.end(), o.r.begin(), o.r.end()); }
    void normalize()
    {
        std::sort(r.begin(), r.end());
        std::vector<std::pair<chr, chr>> o;
        for (const auto& [lo, hi] : r)
            if (!o.empty() && lo <= o.back().second + 1)
                o.back().second = std::max(o.back().second, hi);
            else
                o.emplace_back(lo, hi);
        r = std::move(o);
    }
    charset complement() const
    {
        charset c;
        chr next = 0;
        for (const auto& [lo, hi] : r)
        {
            if (lo > next)
                c.add(next, lo - 1);
            next = hi + 1;
        }
        if (next <= chr_max)
            c.add(next, chr_max);
        return c;
    }
    bool has(chr c) const
    {
        auto it = std::upper_bound(r.begin(), r.end(), std::pair<chr, chr>{c, chr_max});
        return it != r.begin() && std::prev(it)->second >= c;
    }
};

// The C locale's classes (regc_pg_locale.c's PG_REGEX_STRATEGY_C): ASCII alone.
enum class cclass : uint8_t { alnum, alpha, ascii, blank, cntrl, digit, graph, lower, print, punct, space, upper,
                              xdigit, word };

bool in_class(cclass k, chr c)
{
    if (c > 127)
        return false;
    const int x = static_cast<int>(c);
    const bool lower = x >= 'a' && x <= 'z', upper = x >= 'A' && x <= 'Z', digit = x >= '0' && x <= '9';
    switch (k)
    {
    case cclass::alnum: return lower || upper || digit;
    case cclass::alpha: return lower || upper;
    case cclass::ascii: return true;
    case cclass::blank: return x == ' ' || x == '\t';
    case cclass::cntrl: return x < 32 || x == 127;
    case cclass::digit: return digit;
    case cclass::graph: return x > 32 && x < 127;
    case cclass::lower: return lower;
    case cclass::print: return x >= 32 && x < 127;
    case cclass::punct: return x > 32 && x < 127 && !lower && !upper && !digit;
    case cclass::space: return x == ' ' || (x >= 9 && x <= 13);
    case cclass::upper: return upper;
    case cclass::xdigit: return digit || (x >= 'a' && x <= 'f') || (x >= 'A' && x <= 'F');
    case cclass::word: return lower || upper || digit || x == '_';
    }
    return false;
}

charset class_set(cclass k)
{
    charset s;
    for (chr c = 0; c < 128; ++c)
        if (in_class(k, c))
            s.add(c);
    s.normalize();
    return s;
}

chr fold_other(chr c)
{
    if (c >= 'a' && c <= 'z')
        return c - 32;
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    return c;
}

// ── the NFA (regc_nfa.c) ────────────────────────────────────────────────────

// PLAIN: a character of set `val`; EMPTY; '^' and '$' (val 0: string start/end, 1: line, which at the string's own
// ends holds too); AHEAD/BEHIND: the next/previous character in set `val` (a '^'/'$' arc covers the string's end);
// LACON: lookaround constraint number `val`.
enum class at : uint8_t { plain, empty, bol, eol, ahead, behind, lacon };

struct arc
{
    at type;
    int val;
    int from, to;
    bool live{true};
};

struct state
{
    std::vector<int> ins, outs;
    int tmp{-1};
    bool live{true};
};

struct too_big {};

// A pattern's NFA grows no further than this, as REG_MAX_COMPILE_SPACE bounds Postgres' (E_ETOOBIG past it).
constexpr size_t max_states = 200000, max_arcs = 800000;

struct nfa
{
    std::vector<state> st;
    std::vector<arc> arcs;
    std::vector<charset> sets;
    int init{-1}, final{-1};
    size_t live_states{0}, live_arcs{0};

    int new_state()
    {
        if (++live_states > max_states)
            throw too_big{};
        st.emplace_back();
        return static_cast<int>(st.size()) - 1;
    }
    int set_of(charset c)
    {
        c.normalize();
        for (size_t i = 0; i < sets.size(); ++i)
            if (sets[i].r == c.r)
                return static_cast<int>(i);
        sets.push_back(std::move(c));
        return static_cast<int>(sets.size()) - 1;
    }
    state& S(int s) { return st[static_cast<size_t>(s)]; }
    arc& A(int a) { return arcs[static_cast<size_t>(a)]; }
    bool has_arc(at t, int v, int from, int to)
    {
        for (const int a : S(from).outs)
            if (A(a).type == t && A(a).val == v && A(a).to == to)
                return true;
        return false;
    }
    // newarc: a duplicate is not added.
    void new_arc(at t, int v, int from, int to)
    {
        if (has_arc(t, v, from, to))
            return;
        if (++live_arcs > max_arcs)
            throw too_big{};
        arcs.push_back({t, v, from, to});
        const int id = static_cast<int>(arcs.size()) - 1;
        S(from).outs.push_back(id);
        S(to).ins.push_back(id);
    }
    void empty(int from, int to) { new_arc(at::empty, 0, from, to); }
    static void unlink(std::vector<int>& v, int id) { v.erase(std::find(v.begin(), v.end(), id)); }
    void free_arc(int id)
    {
        arc& a = A(id);
        unlink(S(a.from).outs, id);
        unlink(S(a.to).ins, id);
        a.live = false;
        --live_arcs;
    }
    void free_state(int s)
    {
        while (!S(s).ins.empty())
            free_arc(S(s).ins.back());
        while (!S(s).outs.empty())
            free_arc(S(s).outs.back());
        S(s).live = false;
        --live_states;
    }
    // moveins/moveouts: the arcs into (out of) `old` now go into (out of) `to`.
    void move_ins(int old, int to)
    {
        const std::vector<int> ins = S(old).ins;
        for (const int id : ins)
        {
            const arc a = A(id);
            free_arc(id);
            new_arc(a.type, a.val, a.from, to);
        }
    }
    void move_outs(int old, int from)
    {
        const std::vector<int> outs = S(old).outs;
        for (const int id : outs)
        {
            const arc a = A(id);
            free_arc(id);
            new_arc(a.type, a.val, from, a.to);
        }
    }
    // The states reachable from `from` without leaving `stop`, `from` first (stop itself not included).
    std::vector<int> region(int from, int stop)
    {
        std::vector<int> out, todo{from};
        S(from).tmp = 1;
        S(stop).tmp = 1;
        while (!todo.empty())
        {
            const int s = todo.back();
            todo.pop_back();
            if (s == stop)
                continue;
            out.push_back(s);
            for (const int a : S(s).outs)
                if (S(A(a).to).tmp == -1)
                {
                    S(A(a).to).tmp = 1;
                    todo.push_back(A(a).to);
                }
        }
        if (from == stop)
            out.clear();
        for (const int s : out)
            S(s).tmp = -1;
        S(stop).tmp = -1;
        S(from).tmp = -1;
        return out;
    }
    // delsub: everything between lp and rp goes (deltraverse, without its recursion).
    void del_sub(int lp, int rp)
    {
        const std::vector<int> r = region(lp, rp);
        for (const int s : r)
            while (!S(s).outs.empty())
                free_arc(S(s).outs.back());
        for (const int s : r)
            if (s != lp && S(s).live && S(s).ins.empty())
                free_state(s);
    }
    // dupnfa: a copy of the sub-NFA from start to stop, hung between from and to.
    void dup(int start, int stop, int from, int to)
    {
        if (start == stop)
        {
            empty(from, to);
            return;
        }
        const std::vector<int> r = region(start, stop);
        std::vector<int> copy(st.size(), -1);
        copy[static_cast<size_t>(stop)] = to;
        for (const int s : r)
            copy[static_cast<size_t>(s)] = s == start ? from : new_state();
        for (const int s : r)
        {
            const std::vector<int> outs = S(s).outs;
            for (const int id : outs)
            {
                const arc a = A(id);
                new_arc(a.type, a.val, copy[static_cast<size_t>(s)], copy[static_cast<size_t>(a.to)]);
            }
        }
    }
    // removeconstraints: a back reference's copy matches any text the group could, whatever surrounds it.
    void remove_constraints(int start, int stop)
    {
        for (const int s : region(start, stop))
        {
            const std::vector<int> outs = S(s).outs;
            for (const int id : outs)
            {
                const arc a = A(id);
                if (a.type != at::plain && a.type != at::empty)
                {
                    free_arc(id);
                    new_arc(at::empty, 0, s, a.to);
                }
            }
        }
    }
};

// ── the subre tree (regguts.h) ──────────────────────────────────────────────

constexpr int LONGER = 01, SHORTER = 02, MIXED = 04, CAP = 010, BACKR = 020, BRUSE = 040;
constexpr int UPPROP = MIXED | CAP | BACKR;
constexpr int up(int f) { return (f & UPPROP) | ((f << 2) & (f << 1) & MIXED); }
constexpr int messy(int f) { return f & (MIXED | CAP | BACKR); }
constexpr int pref(int f) { return f & (LONGER | SHORTER); }
constexpr int pref2(int f1, int f2) { return pref(f1) != 0 ? pref(f1) : pref(f2); }
constexpr int combine(int f1, int f2) { return up(f1 | f2) | pref2(f1, f2); }

struct subre
{
    char op;   // '=' plain, 'b' backref, '(' capture wrapper, '.' concat, '|' alternation, '*' iteration
    int flags;
    int capno{0}, backno{0};
    int min{1}, max{1};
    int begin, end;
    int child{-1}, sibling{-1};
};

enum class lat : uint8_t { ahead_pos, ahead_neg, behind_pos, behind_neg };

struct lacon
{
    int begin, end;
    lat type;
};

// ── tokens (regc_lex.c) ─────────────────────────────────────────────────────

enum tok : int
{
    EOS = 256, PLAIN, DIGIT, BACKREF, COLLEL, ECLASS, CCLASS, END, RANGE, LACON_T, AHEAD_T, BEHIND_T, SBEGIN, SEND,
    WBDRY, NWBDRY, CCLASSS, CCLASSC, EMPTY_T
};

enum class lexcon : uint8_t { ere, bre, q, ebnd, bbnd, brack, cel, ecl, ccl };

struct regerr
{
    const char* text;
};

const regerr E_BADPAT{"invalid regexp (reg version 0.8)"}, E_ECOLLATE{"invalid collating element"},
    E_ECTYPE{"invalid character class"}, E_EESCAPE{"invalid escape \\ sequence"},
    E_ESUBREG{"invalid backreference number"}, E_EBRACK{"brackets [] not balanced"},
    E_EPAREN{"parentheses () not balanced"}, E_EBRACE{"braces {} not balanced"},
    E_BADBR{"invalid repetition count(s)"}, E_ERANGE{"invalid character range"},
    E_BADRPT{"quantifier operand invalid"}, E_BADOPT{"invalid embedded option"},
    E_ETOOBIG{"regular expression is too complex"};

struct failure
{
    const char* text;
};

// ── colors, compact NFAs and their lazy DFAs (regc_color.c, compact(), rege_dfa.c) ──

// The code points split into colors: two code points share one when every set of the pattern holds both or neither.
struct colormap
{
    std::vector<chr> cuts;           // interval i is [cuts[i], cuts[i + 1])
    std::vector<int> of_interval;
    int ascii[128]{};
    int n{1};
    size_t words{1};
    std::vector<uint64_t> bits;      // set s's colors at [s * words, (s + 1) * words)

    int color(chr c) const
    {
        if (c < 128)
            return ascii[c];
        const auto it = std::upper_bound(cuts.begin(), cuts.end(), c);
        return of_interval[static_cast<size_t>(it - cuts.begin()) - 1];
    }
    bool in(int set, int c) const
    {
        return (bits[static_cast<size_t>(set) * words + static_cast<size_t>(c >> 6)] >> (c & 63)) & 1;
    }

    void build(const std::vector<charset>& sets)
    {
        cuts = {0};
        for (const auto& s : sets)
            for (const auto& [lo, hi] : s.r)
            {
                cuts.push_back(lo);
                if (hi < chr_max)
                    cuts.push_back(hi + 1);
            }
        std::sort(cuts.begin(), cuts.end());
        cuts.erase(std::unique(cuts.begin(), cuts.end()), cuts.end());
        std::vector<std::vector<int>> members(cuts.size());
        for (size_t k = 0; k < sets.size(); ++k)
            for (const auto& [lo, hi] : sets[k].r)
            {
                auto i = static_cast<size_t>(std::lower_bound(cuts.begin(), cuts.end(), lo) - cuts.begin());
                for (; i < cuts.size() && cuts[i] <= hi; ++i)
                    members[i].push_back(static_cast<int>(k));
            }
        std::map<std::vector<int>, int> ids;
        of_interval.resize(cuts.size());
        for (size_t i = 0; i < cuts.size(); ++i)
            of_interval[i] = ids.emplace(members[i], static_cast<int>(ids.size())).first->second;
        n = static_cast<int>(ids.size());
        words = static_cast<size_t>(n + 63) / 64;
        bits.assign(sets.size() * words, 0);
        for (size_t i = 0; i < cuts.size(); ++i)
            for (const int k : members[i])
                bits[static_cast<size_t>(k) * words + static_cast<size_t>(of_interval[i] >> 6)] |=
                    uint64_t{1} << (of_interval[i] & 63);
        for (chr c = 0; c < 128; ++c)
        {
            const auto it = std::upper_bound(cuts.begin(), cuts.end(), c);
            ascii[c] = of_interval[static_cast<size_t>(it - cuts.begin()) - 1];
        }
    }
};

// One subre's (or lookaround's) part of the NFA on its own: the states from its begin up to its end, numbered from 0.
struct cnfa
{
    struct carc
    {
        at type;
        int val;
        int to;
    };
    std::vector<int> first;   // state s's arcs are arcs[first[s] .. first[s + 1])
    std::vector<carc> arcs;
    int n{1}, final{-1};
    bool lacon{false}, behind{false}, bos{false};

    void build(const nfa& g, int begin, int end)
    {
        std::vector<int> id(g.st.size(), -1), order{begin};
        id[static_cast<size_t>(begin)] = 0;
        for (size_t k = 0; k < order.size(); ++k)
        {
            const int s = order[k];
            if (s == end)
                continue;
            for (const int a : g.st[static_cast<size_t>(s)].outs)
            {
                const int to = g.arcs[static_cast<size_t>(a)].to;
                if (id[static_cast<size_t>(to)] < 0)
                {
                    id[static_cast<size_t>(to)] = static_cast<int>(order.size());
                    order.push_back(to);
                }
            }
        }
        n = static_cast<int>(order.size());
        final = id[static_cast<size_t>(end)];
        for (const int s : order)
        {
            first.push_back(static_cast<int>(arcs.size()));
            if (s == end)
                continue;
            for (const int a : g.st[static_cast<size_t>(s)].outs)
            {
                const arc& x = g.arcs[static_cast<size_t>(a)];
                arcs.push_back({x.type, x.val, id[static_cast<size_t>(x.to)]});
                lacon |= x.type == at::lacon;
                behind |= x.type == at::behind;
                bos |= x.type == at::bol;
            }
        }
        first.push_back(static_cast<int>(arcs.size()));
    }
};

// The sets of NFA states met so far, each with the transitions found from it; `search` starts a match at every
// position, as makesearch's NFA does.  A state's closure reads the previous character's color (or the string's start)
// and the next one's (or its end); one with a lookaround in it reads the position too and is not kept.
struct dfa
{
    const cnfa* nf{nullptr};
    bool search{false};
    int ncol{0};   // the colors; ncol stands for the string's end as a next color and its start as a previous one

    struct dstate
    {
        size_t at;
        int len;
        int prev;
    };
    std::vector<int> pool;
    std::vector<dstate> ds;
    std::vector<int> next;      // per state and color (and the end): the state after it, -1 not yet known
    std::vector<int8_t> acc;    // per state and next color: whether the NFA's final state is in its closure
    std::unordered_map<std::string, int> index;
    uint64_t epoch{0};

    std::vector<uint32_t> mark;
    uint32_t gen{0};
    std::vector<int> work, closure, kernel;
    std::string key;

    // The bytes the cache may take before it starts over.
    static constexpr size_t cap = size_t{4} << 20;

    void clear()
    {
        pool.clear();
        ds.clear();
        next.clear();
        acc.clear();
        index.clear();
        ++epoch;
    }
    int intern(const std::vector<int>& k, int prev)
    {
        key.assign(reinterpret_cast<const char*>(&prev), sizeof prev);
        key.append(reinterpret_cast<const char*>(k.data()), k.size() * sizeof(int));
        if (const auto it = index.find(key); it != index.end())
            return it->second;
        if ((pool.size() + k.size()) * sizeof(int) + (ds.size() + 1) * (static_cast<size_t>(ncol) + 1) * 5 +
                index.size() * 64 > cap)
        {
            clear();
            key.assign(reinterpret_cast<const char*>(&prev), sizeof prev);
            key.append(reinterpret_cast<const char*>(k.data()), k.size() * sizeof(int));
        }
        ds.push_back({pool.size(), static_cast<int>(k.size()), prev});
        pool.insert(pool.end(), k.begin(), k.end());
        next.resize(next.size() + static_cast<size_t>(ncol) + 1, -1);
        acc.resize(acc.size() + static_cast<size_t>(ncol) + 1, -1);
        const int id = static_cast<int>(ds.size()) - 1;
        index.emplace(key, id);
        return id;
    }
    uint32_t fresh()
    {
        if (++gen == 0)
        {
            std::fill(mark.begin(), mark.end(), 0);
            gen = 1;
        }
        return gen;
    }
};

}   // namespace

struct program
{
    nfa n;
    std::vector<subre> tree;
    int root{-1};
    std::vector<lacon> lacons;
    size_t nsub{0};
    bool backrefs{false};
    bool icase{false};
    colormap cm;
    // A pattern that is one string of ASCII characters (or one anchored at the start) is found by a byte search.
    bool literal{false}, anchored{false};
    std::string text;
    // Per subre, then per lookaround (and last the search's DFA): built at their first use, kept across matches.
    mutable std::vector<std::unique_ptr<cnfa>> cn;
    mutable std::vector<std::unique_ptr<dfa>> df;
};

namespace
{

// The parser's and dissect's recursion follows the pattern's nesting, which this bounds as STACK_TOO_DEEP does.
constexpr int max_depth = 20000;

struct depth_guard
{
    int& d;
    explicit depth_guard(int& depth) : d(depth)
    {
        if (++d > max_depth)
            throw failure{E_ETOOBIG.text};
    }
    ~depth_guard() { --d; }
    depth_guard(const depth_guard&) = delete;
    depth_guard& operator=(const depth_guard&) = delete;
};

class compiler
{
public:
    compiler(std::string_view pattern, const flags& f, program& p) : m_p(p), m_n(p.n)
    {
        decode(pattern, m_s, nullptr);
        m_advanced = f.advanced;
        m_extended = f.extended;
        m_icase = f.icase;
        m_nlstop = f.nlstop;
        m_nlanch = f.nlanch;
        m_expanded = f.expanded;
        m_quote = f.quote;
        m_nosub = f.nosub;
    }

    void run()
    {
        m_n.init = m_n.new_state();
        m_n.final = m_n.new_state();
        prefixes();
        m_con = m_quote ? lexcon::q : (m_extended ? lexcon::ere : lexcon::bre);
        m_next = EMPTY_T;
        next();
        m_p.root = parse(EOS, false, m_n.init, m_n.final);
        if (m_next != EOS)
            throw failure{E_EPAREN.text};
        m_p.nsub = static_cast<size_t>(m_nsubexp);
        m_p.icase = m_icase;
        if (m_nosub)
            remove_captures(m_p.root);
        check_size();
        m_p.cm.build(m_n.sets);
    }

    // Postgres' fixempties gives each state the other arcs of every state its empty arcs reach, once per color and
    // target, a state passing straight on through one empty arc merged into the next; a pattern whose arcs would pass
    // REG_MAX_COMPILE_SPACE is refused.  The same count, against the bound it observably has.
    void check_size()
    {
        constexpr size_t max_moved = 1160000, max_visits = 20000000;
        const auto canon = [&](int x)
        {
            for (int hops = 0; hops < 64 && m_n.S(x).outs.size() == 1; ++hops)
            {
                const arc& y = m_n.A(m_n.S(x).outs[0]);
                if (y.type != at::empty || y.to == x)
                    break;
                x = y.to;
            }
            return x;
        };
        std::vector<char> source(m_n.st.size(), 0);
        source[static_cast<size_t>(canon(m_n.init))] = 1;
        for (const arc& y : m_n.arcs)
            if (y.live && y.type != at::empty)
                source[static_cast<size_t>(canon(y.to))] = 1;
        size_t moved = 0, visits = 0;
        std::vector<int> mark(m_n.st.size(), -1), todo;
        std::unordered_set<uint64_t> seen;
        for (size_t s = 0; s < m_n.st.size(); ++s)
        {
            if (!source[s] || !m_n.st[s].live)
                continue;
            seen.clear();
            todo.assign(1, static_cast<int>(s));
            mark[s] = static_cast<int>(s);
            while (!todo.empty())
            {
                const int x = todo.back();
                todo.pop_back();
                ++visits;
                for (const int a : m_n.S(x).outs)
                {
                    const arc& y = m_n.A(a);
                    if (y.type != at::empty)
                        seen.insert((static_cast<uint64_t>(canon(y.to)) << 24) ^
                                    (static_cast<uint64_t>(y.type) << 21) ^ static_cast<uint64_t>(y.val));
                    else if (mark[static_cast<size_t>(y.to)] != static_cast<int>(s))
                    {
                        mark[static_cast<size_t>(y.to)] = static_cast<int>(s);
                        todo.push_back(y.to);
                    }
                }
            }
            moved += seen.size();
            if (moved > max_moved || visits > max_visits)
                throw failure{E_ETOOBIG.text};
        }
    }

private:
    // ── lexing ──
    bool ateos() const { return m_at >= m_s.size(); }
    bool have(size_t n) const { return m_s.size() - m_at >= n; }
    bool next1(chr c) const { return !ateos() && m_s[m_at] == c; }
    static bool calpha(chr c) { return in_class(cclass::alpha, c); }

    void prefixes()
    {
        if (m_quote)
            return;
        if (have(4) && m_s[0] == '*' && m_s[1] == '*' && m_s[2] == '*')
        {
            switch (m_s[3])
            {
            case '?': throw failure{E_BADPAT.text};
            case '=':
                m_quote = true;
                m_advanced = m_expanded = m_nlstop = m_nlanch = false;
                m_at = 4;
                return;
            case ':':
                m_advanced = m_extended = true;
                m_at = 4;
                break;
            default: throw failure{E_BADRPT.text};
            }
        }
        if (!m_advanced)
            return;
        if (have(3) && m_s[m_at] == '(' && m_s[m_at + 1] == '?' && calpha(m_s[m_at + 2]))
        {
            m_at += 2;
            for (; !ateos() && calpha(m_s[m_at]); ++m_at)
                switch (m_s[m_at])
                {
                case 'b': m_advanced = m_extended = m_quote = false; break;
                case 'c': m_icase = false; break;
                case 'e':
                    m_extended = true;
                    m_advanced = m_quote = false;
                    break;
                case 'i': m_icase = true; break;
                case 'm':
                case 'n': m_nlstop = m_nlanch = true; break;
                case 'p':
                    m_nlstop = true;
                    m_nlanch = false;
                    break;
                case 'q':
                    m_quote = true;
                    m_advanced = false;
                    break;
                case 's': m_nlstop = m_nlanch = false; break;
                case 't': m_expanded = false; break;
                case 'w':
                    m_nlstop = false;
                    m_nlanch = true;
                    break;
                case 'x': m_expanded = true; break;
                default: throw failure{E_BADOPT.text};
                }
            if (!next1(')'))
                throw failure{E_BADOPT.text};
            ++m_at;
            if (m_quote)
                m_expanded = m_nlstop = m_nlanch = false;
        }
    }

    void ret(int t, chr v = 0)
    {
        m_next = t;
        m_value = v;
    }

    // skip: blanks and #-comments in expanded mode.
    void skip()
    {
        while (!ateos())
        {
            const chr c = m_s[m_at];
            if (c == ' ' || (c >= 9 && c <= 13))
                ++m_at;
            else if (c == '#')
            {
                while (!ateos() && m_s[m_at] != '\n')
                    ++m_at;
            }
            else
                break;
        }
    }

    chr lexdigits(int base, int minlen, int maxlen)
    {
        uint32_t n = 0;
        int len = 0;
        for (; len < maxlen && !ateos(); ++len)
        {
            const chr c = m_s[m_at++];
            int d = -1;
            if (c >= '0' && c <= '9')
                d = static_cast<int>(c - '0');
            else if (c >= 'a' && c <= 'f')
                d = static_cast<int>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                d = static_cast<int>(c - 'A' + 10);
            if (d >= base)
                d = -1;
            if (d < 0)
            {
                --m_at;
                break;
            }
            n = n * static_cast<uint32_t>(base) + static_cast<uint32_t>(d);
        }
        if (len < minlen)
            throw failure{E_EESCAPE.text};
        return n;
    }

    void lexescape()
    {
        const chr c = m_s[m_at++];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
            return ret(PLAIN, c);
        switch (c)
        {
        case 'a': return ret(PLAIN, 7);
        case 'A': return ret(SBEGIN);
        case 'b': return ret(PLAIN, '\b');
        case 'B': return ret(PLAIN, '\\');
        case 'c':
            if (ateos())
                throw failure{E_EESCAPE.text};
            return ret(PLAIN, m_s[m_at++] & 037);
        case 'd': return ret(CCLASSS, static_cast<chr>(cclass::digit));
        case 'D': return ret(CCLASSC, static_cast<chr>(cclass::digit));
        case 'e': return ret(PLAIN, 033);
        case 'f': return ret(PLAIN, '\f');
        case 'm': return ret('<');
        case 'M': return ret('>');
        case 'n': return ret(PLAIN, '\n');
        case 'r': return ret(PLAIN, '\r');
        case 's': return ret(CCLASSS, static_cast<chr>(cclass::space));
        case 'S': return ret(CCLASSC, static_cast<chr>(cclass::space));
        case 't': return ret(PLAIN, '\t');
        case 'u':
        case 'U':
        case 'x':
        {
            const chr v = c == 'u' ? lexdigits(16, 4, 4) : c == 'U' ? lexdigits(16, 8, 8) : lexdigits(16, 1, 255);
            if (v > chr_max)
                throw failure{E_EESCAPE.text};
            return ret(PLAIN, v);
        }
        case 'v': return ret(PLAIN, '\v');
        case 'w': return ret(CCLASSS, static_cast<chr>(cclass::word));
        case 'W': return ret(CCLASSC, static_cast<chr>(cclass::word));
        case 'y': return ret(WBDRY);
        case 'Y': return ret(NWBDRY);
        case 'Z': return ret(SEND);
        case '0': break;
        default:
        {
            if (!(c >= '1' && c <= '9'))
                throw failure{E_EESCAPE.text};
            const size_t save = m_at;
            --m_at;
            const chr v = lexdigits(10, 1, 255);
            if (m_at == save || (static_cast<int>(v) > 0 && static_cast<int>(v) <= m_nsubexp))
                return ret(BACKREF, v);
            m_at = save;
            break;
        }
        }
        // An octal escape: \0 and the digits after it, or a number past the groups so far.
        --m_at;
        chr v = lexdigits(8, 1, 3);
        if (v > 0xff)
        {
            --m_at;
            v >>= 3;
        }
        ret(PLAIN, v);
    }

    void next()
    {
        m_last = m_next;
        for (;;)
        {
            if (m_expanded && (m_con == lexcon::ere || m_con == lexcon::bre || m_con == lexcon::ebnd ||
                               m_con == lexcon::bbnd))
                skip();
            if (ateos())
            {
                switch (m_con)
                {
                case lexcon::ere:
                case lexcon::bre:
                case lexcon::q: return ret(EOS);
                case lexcon::ebnd:
                case lexcon::bbnd: throw failure{E_EBRACE.text};
                default: throw failure{E_EBRACK.text};
                }
            }
            const chr c = m_s[m_at++];
            switch (m_con)
            {
            case lexcon::bre: return brenext(c);
            case lexcon::q: return ret(PLAIN, c);
            case lexcon::ebnd:
            case lexcon::bbnd:
                if (c >= '0' && c <= '9')
                    return ret(DIGIT, c - '0');
                if (c == ',')
                    return ret(',');
                if (c == '}' && m_con == lexcon::ebnd)
                {
                    m_con = lexcon::ere;
                    if (m_advanced && next1('?'))
                    {
                        ++m_at;
                        return ret('}', 0);
                    }
                    return ret('}', 1);
                }
                if (c == '\\' && m_con == lexcon::bbnd && next1('}'))
                {
                    ++m_at;
                    m_con = lexcon::bre;
                    return ret('}', 1);
                }
                throw failure{E_BADBR.text};
            case lexcon::brack:
                switch (c)
                {
                case ']':
                    if (m_last == '[')
                        return ret(PLAIN, c);
                    m_con = m_extended ? lexcon::ere : lexcon::bre;
                    return ret(']');
                case '\\':
                    if (!m_advanced)
                        return ret(PLAIN, c);
                    if (ateos())
                        throw failure{E_EESCAPE.text};
                    lexescape();
                    if (m_next == PLAIN || m_next == CCLASSS || m_next == CCLASSC)
                        return;
                    throw failure{E_EESCAPE.text};
                case '-':
                    if (m_last == '[' || next1(']'))
                        return ret(PLAIN, c);
                    return ret(RANGE, c);
                case '[':
                    if (ateos())
                        throw failure{E_EBRACK.text};
                    switch (m_s[m_at++])
                    {
                    case '.': m_con = lexcon::cel; return ret(COLLEL);
                    case '=': m_con = lexcon::ecl; return ret(ECLASS);
                    case ':': m_con = lexcon::ccl; return ret(CCLASS);
                    default: --m_at; return ret(PLAIN, c);
                    }
                default: return ret(PLAIN, c);
                }
            case lexcon::cel:
            case lexcon::ecl:
            case lexcon::ccl:
            {
                const chr end = m_con == lexcon::cel ? '.' : m_con == lexcon::ecl ? '=' : ':';
                if (c == end && next1(']'))
                {
                    ++m_at;
                    m_con = lexcon::brack;
                    return ret(END, end);
                }
                return ret(PLAIN, c);
            }
            case lexcon::ere: break;
            }
            switch (c)
            {
            case '|': return ret('|');
            case '*':
            case '+':
            case '?':
                if (m_advanced && next1('?'))
                {
                    ++m_at;
                    return ret(static_cast<int>(c), 0);
                }
                return ret(static_cast<int>(c), 1);
            case '{':
                if (m_expanded)
                    skip();
                if (ateos() || !(m_s[m_at] >= '0' && m_s[m_at] <= '9'))
                    return ret(PLAIN, c);
                m_con = lexcon::ebnd;
                return ret('{');
            case '(':
                if (m_advanced && next1('?'))
                {
                    ++m_at;
                    if (ateos())
                        throw failure{E_BADRPT.text};
                    switch (m_s[m_at++])
                    {
                    case ':': return ret('(', 0);
                    case '#':
                        while (!ateos() && m_s[m_at] != ')')
                            ++m_at;
                        if (!ateos())
                            ++m_at;
                        continue;
                    case '=': return ret(LACON_T, static_cast<chr>(lat::ahead_pos));
                    case '!': return ret(LACON_T, static_cast<chr>(lat::ahead_neg));
                    case '<':
                        if (ateos())
                            throw failure{E_BADRPT.text};
                        switch (m_s[m_at++])
                        {
                        case '=': return ret(LACON_T, static_cast<chr>(lat::behind_pos));
                        case '!': return ret(LACON_T, static_cast<chr>(lat::behind_neg));
                        default: throw failure{E_BADRPT.text};
                        }
                    default: throw failure{E_BADRPT.text};
                    }
                }
                return ret('(', 1);
            case ')': return ret(')', c);
            case '[':
                if (have(6) && m_s[m_at] == '[' && m_s[m_at + 1] == ':' && (m_s[m_at + 2] == '<' || m_s[m_at + 2] == '>') &&
                    m_s[m_at + 3] == ':' && m_s[m_at + 4] == ']' && m_s[m_at + 5] == ']')
                {
                    const chr k = m_s[m_at + 2];
                    m_at += 6;
                    return ret(k == '<' ? '<' : '>');
                }
                m_con = lexcon::brack;
                if (next1('^'))
                {
                    ++m_at;
                    return ret('[', 0);
                }
                return ret('[', 1);
            case '.': return ret('.');
            case '^': return ret('^');
            case '$': return ret('$');
            case '\\':
                if (ateos())
                    throw failure{E_EESCAPE.text};
                break;
            default: return ret(PLAIN, c);
            }
            if (!m_advanced)
                return ret(PLAIN, m_s[m_at++]);
            return lexescape();
        }
    }

    // brenext: a BRE's token ((?b) only), its specials behind backslashes.
    void brenext(chr c)
    {
        switch (c)
        {
        case '*':
            if (m_last == EMPTY_T || m_last == '(' || m_last == '^')
                return ret(PLAIN, c);
            return ret('*', 1);
        case '[':
            if (have(6) && m_s[m_at] == '[' && m_s[m_at + 1] == ':' && (m_s[m_at + 2] == '<' || m_s[m_at + 2] == '>') &&
                m_s[m_at + 3] == ':' && m_s[m_at + 4] == ']' && m_s[m_at + 5] == ']')
            {
                const chr k = m_s[m_at + 2];
                m_at += 6;
                return ret(k == '<' ? '<' : '>');
            }
            m_con = lexcon::brack;
            if (next1('^'))
            {
                ++m_at;
                return ret('[', 0);
            }
            return ret('[', 1);
        case '.': return ret('.');
        case '^':
            if (m_last == EMPTY_T)
                return ret('^');
            if (m_last == '(')
                return ret('^');
            return ret(PLAIN, c);
        case '$':
            if (ateos() || (have(2) && m_s[m_at] == '\\' && (m_s[m_at + 1] == '|' || m_s[m_at + 1] == ')')))
                return ret('$');
            return ret(PLAIN, c);
        case '\\': break;
        default: return ret(PLAIN, c);
        }
        if (ateos())
            throw failure{E_EESCAPE.text};
        const chr d = m_s[m_at++];
        switch (d)
        {
        case '{':
            m_con = lexcon::bbnd;
            return ret('{');
        case '(': return ret('(', 1);
        case ')': return ret(')', d);
        case '<': return ret('<');
        case '>': return ret('>');
        case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
            return ret(BACKREF, d - '0');
        default: return ret(PLAIN, d);
        }
    }

    bool see(int t) const { return m_next == t; }
    bool eat(int t)
    {
        if (!see(t))
            return false;
        next();
        return true;
    }

    // ── the tree ──
    int sub(char op, int flags, int begin, int end)
    {
        m_p.tree.push_back(subre{op, flags, 0, 0, 1, 1, begin, end, -1, -1});
        return static_cast<int>(m_p.tree.size()) - 1;
    }
    subre& t(int i) { return m_p.tree[static_cast<size_t>(i)]; }

    int parse(int stopper, bool la, int init, int final)
    {
        const depth_guard g(m_depth);
        int branches = sub('|', LONGER, init, final);
        int last = -1;
        do
        {
            const int left = m_n.new_state(), right = m_n.new_state();
            m_n.empty(init, left);
            m_n.empty(right, final);
            const int branch = parsebranch(stopper, la, left, right, false);
            if (last >= 0)
                t(last).sibling = branch;
            else
                t(branches).child = branch;
            t(branches).flags |= up(t(branches).flags | t(branch).flags);
            last = branch;
        } while (eat('|'));
        if (!see(stopper))
            throw failure{E_EPAREN.text};
        if (last == t(branches).child)
            branches = last;
        else if (!messy(t(branches).flags))
        {
            t(branches).child = -1;
            t(branches).op = '=';
        }
        return branches;
    }

    int parsebranch(int stopper, bool la, int left, int right, bool partial)
    {
        const depth_guard g(m_depth);
        int lp = left;
        bool seen = false;
        int top = sub('=', 0, left, right);
        while (!see('|') && !see(stopper) && !see(EOS))
        {
            if (seen)
            {
                lp = m_n.new_state();
                m_n.move_ins(right, lp);
            }
            seen = true;
            top = parseqatom(stopper, la, lp, right, top);
        }
        if (!seen)
        {
            (void)partial;
            m_n.empty(left, right);
        }
        return top;
    }

    // onechr and its case variants; a bracket's or class's set.
    void one_chr(chr c, int lp, int rp)
    {
        charset s;
        s.add(c);
        if (m_icase)
            s.add(fold_other(c));
        m_n.new_arc(at::plain, m_n.set_of(std::move(s)), lp, rp);
    }

    void add_range(charset& s, chr lo, chr hi)
    {
        s.add(lo, hi);
        if (m_icase)
            for (chr c = std::max<chr>(lo, 'A'); c <= std::min<chr>(hi, 'z'); ++c)
                if (fold_other(c) != c)
                    s.add(fold_other(c));
    }

    cclass class_named(const std::vector<chr>& name)
    {
        static const char* const names[] = {"alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph",
                                            "lower", "print", "punct", "space", "upper", "xdigit", "word"};
        std::string n;
        for (const chr c : name)
            n += c < 128 ? static_cast<char>(c) : '?';
        for (size_t i = 0; i < std::size(names); ++i)
            if (n == names[i])
            {
                auto k = static_cast<cclass>(i);
                if (m_icase && (k == cclass::lower || k == cclass::upper))
                    k = cclass::alpha;
                return k;
            }
        throw failure{E_ECTYPE.text};
    }

    // scanplain: the PLAIN tokens of a [. .], [= =] or [: :] up to its END.
    std::vector<chr> scanplain()
    {
        std::vector<chr> out;
        next();
        while (see(PLAIN))
        {
            out.push_back(m_value);
            next();
        }
        if (!see(END))
            throw failure{E_EBRACK.text};
        return out;
    }

    // element: one character names itself, a longer name is looked up in regc_locale.c's table of POSIX names.
    chr element(const std::vector<chr>& name)
    {
        if (name.size() == 1)
            return name[0];
    static const std::pair<const char*, chr> names[] = {
        {"NUL", 0}, {"SOH", 1}, {"STX", 2}, {"ETX", 3}, {"EOT", 4}, {"ENQ", 5}, {"ACK", 6}, {"BEL", 7}, {"alert", 7},
        {"BS", 8}, {"backspace", 8}, {"HT", 9}, {"tab", 9}, {"LF", 10}, {"newline", 10}, {"VT", 11},
        {"vertical-tab", 11}, {"FF", 12}, {"form-feed", 12}, {"CR", 13}, {"carriage-return", 13}, {"SO", 14},
        {"SI", 15}, {"DLE", 16}, {"DC1", 17}, {"DC2", 18}, {"DC3", 19}, {"DC4", 20}, {"NAK", 21}, {"SYN", 22},
        {"ETB", 23}, {"CAN", 24}, {"EM", 25}, {"SUB", 26}, {"ESC", 27}, {"IS4", 28}, {"FS", 28}, {"IS3", 29},
        {"GS", 29}, {"IS2", 30}, {"RS", 30}, {"IS1", 31}, {"US", 31}, {"space", 32}, {"exclamation-mark", 33},
        {"quotation-mark", 34}, {"number-sign", 35}, {"dollar-sign", 36}, {"percent-sign", 37}, {"ampersand", 38},
        {"apostrophe", 39}, {"left-parenthesis", 40}, {"right-parenthesis", 41}, {"asterisk", 42}, {"plus-sign", 43},
        {"comma", 44}, {"hyphen", 45}, {"hyphen-minus", 45}, {"period", 46}, {"full-stop", 46}, {"slash", 47},
        {"solidus", 47}, {"zero", 48}, {"one", 49}, {"two", 50}, {"three", 51}, {"four", 52}, {"five", 53},
        {"six", 54}, {"seven", 55}, {"eight", 56}, {"nine", 57}, {"colon", 58}, {"semicolon", 59},
        {"less-than-sign", 60}, {"equals-sign", 61}, {"greater-than-sign", 62}, {"question-mark", 63},
        {"commercial-at", 64}, {"left-square-bracket", 91}, {"backslash", 92}, {"reverse-solidus", 92},
        {"right-square-bracket", 93}, {"circumflex", 94}, {"circumflex-accent", 94}, {"underscore", 95},
        {"low-line", 95}, {"grave-accent", 96}, {"left-brace", 123}, {"left-curly-bracket", 123},
        {"vertical-line", 124}, {"right-brace", 125}, {"right-curly-bracket", 125}, {"tilde", 126}, {"DEL", 127}};
        for (const auto& [n, c] : names)
            if (std::strlen(n) == name.size() && std::equal(name.begin(), name.end(), n,
                                                             [](chr x, char y) { return x == static_cast<unsigned char>(y); }))
                return c;
        throw failure{E_ECOLLATE.text};
    }

    // bracket: the set a [...] stands for (brackpart for each part).
    charset bracket_set()
    {
        charset s;
        next();
        while (!see(']') && !see(EOS))
        {
            chr lo = 0;
            switch (m_next)
            {
            case RANGE: throw failure{E_ERANGE.text};
            case PLAIN:
                lo = m_value;
                next();
                if (!see(RANGE))
                {
                    add_range(s, lo, lo);
                    continue;
                }
                break;
            case COLLEL:
            {
                const auto n = scanplain();
                if (n.empty())
                    throw failure{E_ECOLLATE.text};
                lo = element(n);
                next();
                break;
            }
            case ECLASS:
            {
                const auto n = scanplain();
                if (n.empty())
                    throw failure{E_ECOLLATE.text};
                const chr c = element(n);
                add_range(s, c, c);
                next();
                continue;
            }
            case CCLASS:
            {
                const auto n = scanplain();
                if (n.empty())
                    throw failure{E_ECTYPE.text};
                s.add(class_set(class_named(n)));
                next();
                continue;
            }
            case CCLASSS:
                s.add(class_set(static_cast<cclass>(m_value)));
                next();
                continue;
            case CCLASSC:
                s.add(class_set(static_cast<cclass>(m_value)).complement());
                next();
                continue;
            default: throw failure{E_EBRACK.text};
            }
            chr hi = lo;
            if (see(RANGE))
            {
                next();
                if (see(PLAIN) || see(RANGE))
                {
                    hi = m_value;
                    next();
                }
                else if (see(COLLEL))
                {
                    const auto n = scanplain();
                    if (n.empty())
                        throw failure{E_ECOLLATE.text};
                    hi = element(n);
                    next();
                }
                else
                    throw failure{E_ERANGE.text};
            }
            if (lo > hi)
                throw failure{E_ERANGE.text};
            add_range(s, lo, hi);
        }
        if (!see(']'))
            throw failure{E_EBRACK.text};
        return s;
    }

    void word_arc(at dir, int lp, int rp) { m_n.new_arc(dir, word_set(), lp, rp); }
    // nonword: an anchor arc for the string's end, and any character that is not a word character.
    void nonword_arc(at dir, int lp, int rp)
    {
        m_n.new_arc(dir == at::ahead ? at::eol : at::bol, 0, lp, rp);
        m_n.new_arc(dir, nonword_set(), lp, rp);
    }
    int word_set()
    {
        if (m_word < 0)
            m_word = m_n.set_of(class_set(cclass::word));
        return m_word;
    }
    int nonword_set()
    {
        if (m_nonword < 0)
            m_nonword = m_n.set_of(class_set(cclass::word).complement());
        return m_nonword;
    }
    int nl_set()
    {
        if (m_nl < 0)
        {
            charset s;
            s.add('\n');
            m_nl = m_n.set_of(std::move(s));
        }
        return m_nl;
    }

    // repeat: x{m,n} spelled out in the NFA between lp and rp.
    void repeat(int lp, int rp, int m, int n)
    {
        const auto reduce = [](int x) { return x == dup_inf ? 3 : (x > 1 ? 2 : x); };
        const int rm = reduce(m), rn = reduce(n);
        int s = 0, s2 = 0;
        switch (rm * 4 + rn)
        {
        case 0:
            m_n.del_sub(lp, rp);
            m_n.empty(lp, rp);
            break;
        case 1: m_n.empty(lp, rp); break;
        case 2:
            repeat(lp, rp, 1, n);
            m_n.empty(lp, rp);
            break;
        case 3:
            s = m_n.new_state();
            m_n.move_outs(lp, s);
            m_n.move_ins(rp, s);
            m_n.empty(lp, s);
            m_n.empty(s, rp);
            break;
        case 5: break;
        case 6:
            s = m_n.new_state();
            m_n.move_outs(lp, s);
            m_n.dup(s, rp, lp, s);
            repeat(lp, s, 1, n - 1);
            m_n.empty(lp, s);
            break;
        case 7:
            s = m_n.new_state();
            s2 = m_n.new_state();
            m_n.move_outs(lp, s);
            m_n.move_ins(rp, s2);
            m_n.empty(lp, s);
            m_n.empty(s2, rp);
            m_n.empty(s2, s);
            break;
        case 10:
            s = m_n.new_state();
            m_n.move_outs(lp, s);
            m_n.dup(s, rp, lp, s);
            repeat(lp, s, m - 1, n - 1);
            break;
        case 11:
            s = m_n.new_state();
            m_n.move_outs(lp, s);
            m_n.dup(s, rp, lp, s);
            repeat(lp, s, m - 1, n);
            break;
        default: throw failure{E_ETOOBIG.text};
        }
    }

    int scannum()
    {
        int n = 0;
        while (see(DIGIT) && n < dup_max)
        {
            n = n * 10 + static_cast<int>(m_value);
            next();
        }
        if (see(DIGIT) || n > dup_max)
            throw failure{E_BADBR.text};
        return n;
    }

    int parseqatom(int stopper, bool la, int lp, int rp, int top)
    {
        int atom = -1;
        int subno = 0;
        int atomtype = m_next;
        int s = 0, s2 = 0;
        switch (atomtype)
        {
        case '^':
            m_n.new_arc(at::bol, 1, lp, rp);
            if (m_nlanch)
                m_n.new_arc(at::behind, nl_set(), lp, rp);
            next();
            return top;
        case '$':
            m_n.new_arc(at::eol, 1, lp, rp);
            if (m_nlanch)
                m_n.new_arc(at::ahead, nl_set(), lp, rp);
            next();
            return top;
        case SBEGIN:
            m_n.new_arc(at::bol, 1, lp, rp);
            m_n.new_arc(at::bol, 0, lp, rp);
            next();
            return top;
        case SEND:
            m_n.new_arc(at::eol, 1, lp, rp);
            m_n.new_arc(at::eol, 0, lp, rp);
            next();
            return top;
        case '<':
            s = m_n.new_state();
            nonword_arc(at::behind, lp, s);
            word_arc(at::ahead, s, rp);
            next();
            return top;
        case '>':
            s = m_n.new_state();
            word_arc(at::behind, lp, s);
            nonword_arc(at::ahead, s, rp);
            next();
            return top;
        case WBDRY:
            s = m_n.new_state();
            nonword_arc(at::behind, lp, s);
            word_arc(at::ahead, s, rp);
            s = m_n.new_state();
            word_arc(at::behind, lp, s);
            nonword_arc(at::ahead, s, rp);
            next();
            return top;
        case NWBDRY:
            s = m_n.new_state();
            word_arc(at::behind, lp, s);
            word_arc(at::ahead, s, rp);
            s = m_n.new_state();
            nonword_arc(at::behind, lp, s);
            nonword_arc(at::ahead, s, rp);
            next();
            return top;
        case LACON_T:
        {
            const auto type = static_cast<lat>(m_value);
            next();
            s = m_n.new_state();
            s2 = m_n.new_state();
            parse(')', true, s, s2);
            next();
            m_p.lacons.push_back({s, s2, type});
            m_n.new_arc(at::lacon, static_cast<int>(m_p.lacons.size()) - 1, lp, rp);
            return top;
        }
        case '*':
        case '+':
        case '?':
        case '{': throw failure{E_BADRPT.text};
        case ')':
            if (m_advanced || !m_extended)
                throw failure{E_EPAREN.text};
            [[fallthrough]];
        case PLAIN:
            one_chr(m_value, lp, rp);
            next();
            break;
        case '[':
        {
            const bool positive = m_value == 1;
            charset set = bracket_set();
            if (!positive)
            {
                if (m_nlstop)
                    set.add('\n');
                set.normalize();
                set = set.complement();
            }
            m_n.new_arc(at::plain, m_n.set_of(std::move(set)), lp, rp);
            next();
            break;
        }
        case CCLASSS:
            m_n.new_arc(at::plain, m_n.set_of(class_set(static_cast<cclass>(m_value))), lp, rp);
            next();
            break;
        case CCLASSC:
            m_n.new_arc(at::plain, m_n.set_of(class_set(static_cast<cclass>(m_value)).complement()), lp, rp);
            next();
            break;
        case '.':
        {
            charset all;
            if (m_nlstop)
                all.add('\n');
            m_n.new_arc(at::plain, m_n.set_of(all.complement()), lp, rp);
            next();
            break;
        }
        case '(':
        {
            const bool cap = !la && m_value != 0;
            if (cap)
                subno = ++m_nsubexp;
            else
                atomtype = PLAIN;
            next();
            s = m_n.new_state();
            s2 = m_n.new_state();
            m_n.empty(lp, s);
            m_n.empty(s2, rp);
            atom = parse(')', la, s, s2);
            next();
            if (cap)
            {
                if (t(atom).capno == 0)
                {
                    t(atom).flags |= CAP;
                    t(atom).capno = subno;
                }
                else
                {
                    const int w = sub('(', t(atom).flags | CAP, s, s2);
                    t(w).capno = subno;
                    t(w).child = atom;
                    atom = w;
                }
                if (m_subs.size() <= static_cast<size_t>(subno))
                    m_subs.resize(static_cast<size_t>(subno) + 1, -1);
                m_subs[static_cast<size_t>(subno)] = atom;
            }
            break;
        }
        case BACKREF:
            if (la)
                throw failure{E_ESUBREG.text};
            subno = static_cast<int>(m_value);
            if (subno <= 0 || static_cast<size_t>(subno) >= m_subs.size() || m_subs[static_cast<size_t>(subno)] < 0)
                throw failure{E_ESUBREG.text};
            atom = sub('b', BACKR, lp, rp);
            t(atom).backno = subno;
            t(m_subs[static_cast<size_t>(subno)]).flags |= BRUSE;
            m_p.backrefs = true;
            m_n.empty(lp, rp);
            next();
            break;
        default: throw failure{"\"cannot happen\" -- you found a bug"};
        }

        int m = 1, n = 1, qprefer = 0;
        switch (m_next)
        {
        case '*':
        case '+':
        case '?':
            m = m_next == '+' ? 1 : 0;
            n = m_next == '?' ? 1 : dup_inf;
            qprefer = m_value ? LONGER : SHORTER;
            next();
            break;
        case '{':
            next();
            m = scannum();
            if (eat(','))
            {
                n = see(DIGIT) ? scannum() : dup_inf;
                if (m > n)
                    throw failure{E_BADBR.text};
                // {m,n} has a preference even as {m,m}; {m} passes the atom's through.
                qprefer = m_value ? LONGER : SHORTER;
            }
            else
                n = m;
            if (!see('}'))
                throw failure{E_BADBR.text};
            next();
            break;
        default: break;
        }

        // {0} or {0,0} cancels the atom, keeping a capture's subre for a later back reference.
        if (m == 0 && n == 0)
        {
            if (atom >= 0 && (t(atom).flags & CAP))
            {
                m_n.del_sub(lp, t(atom).begin);
                m_n.del_sub(t(atom).end, rp);
            }
            else
                m_n.del_sub(lp, rp);
            m_n.empty(lp, rp);
            return top;
        }

        int f = t(top).flags | qprefer | (atom >= 0 ? t(atom).flags : 0);
        if (atomtype != '(' && atomtype != BACKREF && !messy(up(f)))
        {
            if (!(m == 1 && n == 1))
                repeat(lp, rp, m, n);
            t(top).flags = f;
            return top;
        }

        if (atom < 0)
            atom = sub('=', 0, lp, rp);
        if (t(atom).begin == lp || t(atom).end == rp)
        {
            s = m_n.new_state();
            s2 = m_n.new_state();
            m_n.move_outs(lp, s);
            m_n.move_ins(rp, s2);
            t(atom).begin = s;
            t(atom).end = s2;
        }
        else
        {
            m_n.del_sub(lp, t(atom).begin);
            m_n.del_sub(t(atom).end, rp);
        }

        s = m_n.new_state();
        m_n.empty(lp, s);
        int tn = sub('.', combine(qprefer, t(atom).flags), lp, rp);
        t(tn).child = atom;
        const int pre = sub('=', t(top).flags, t(top).begin, lp);
        t(top).child = pre;
        t(top).op = '.';
        t(pre).sibling = tn;

        if (atomtype == BACKREF)
        {
            m_n.del_sub(t(atom).begin, t(atom).end);
            const int g = m_subs[static_cast<size_t>(subno)];
            m_n.dup(t(g).begin, t(g).end, t(atom).begin, t(atom).end);
            m_n.remove_constraints(t(atom).begin, t(atom).end);
            m_n.empty(s, t(atom).begin);
            repeat(t(atom).begin, t(atom).end, m, n);
            t(atom).min = m;
            t(atom).max = n;
            t(atom).flags |= combine(qprefer, t(atom).flags);
            s2 = t(atom).end;
        }
        else if (m == 1 && n == 1 &&
                 (qprefer == 0 || (t(atom).flags & (LONGER | SHORTER | MIXED)) == 0 ||
                  qprefer == (t(atom).flags & (LONGER | SHORTER | MIXED))))
        {
            m_n.empty(s, t(atom).begin);
            s2 = t(atom).end;
        }
        else if (!(t(atom).flags & (CAP | BACKR)))
        {
            m_n.empty(s, t(atom).begin);
            repeat(t(atom).begin, t(atom).end, m, n);
            f = combine(qprefer, t(atom).flags);
            const int nt = sub('=', f, t(atom).begin, t(atom).end);
            t(tn).child = nt;
            s2 = t(nt).end;
        }
        else if (m > 0 && !(t(atom).flags & BACKR))
        {
            m_n.dup(t(atom).begin, t(atom).end, s, t(atom).begin);
            repeat(s, t(atom).begin, m - 1, n == dup_inf ? n : n - 1);
            f = combine(qprefer, t(atom).flags);
            const int nt = sub('.', f, s, t(atom).end);
            const int prefix = sub('=', pref(f), s, t(atom).begin);
            t(nt).child = prefix;
            t(prefix).sibling = atom;
            t(tn).child = nt;
            s2 = t(atom).end;
        }
        else
        {
            s2 = m_n.new_state();
            m_n.move_outs(t(atom).end, s2);
            m_n.dup(t(atom).begin, t(atom).end, s, s2);
            repeat(s, s2, m, n);
            f = combine(qprefer, t(atom).flags);
            const int nt = sub('*', f, s, s2);
            t(nt).min = m;
            t(nt).max = n;
            t(nt).child = atom;
            t(tn).child = nt;
        }

        tn = t(t(top).child).sibling;
        if (!(see('|') || see(stopper) || see(EOS)))
        {
            const int rest = parsebranch(stopper, la, s2, rp, true);
            t(t(tn).child).sibling = rest;
            t(tn).flags |= combine(t(tn).flags, t(rest).flags);
            t(top).flags |= combine(t(top).flags, t(tn).flags);
            const int first = t(top).child;
            if (t(first).begin == t(first).end)
            {
                t(top).child = t(tn).child;
            }
            else
            {
                const int c = t(tn).child, r = t(c).sibling;
                if (t(c).op == '=' && t(r).op == '=' && !messy(up(t(c).flags | t(r).flags)))
                {
                    t(tn).op = '=';
                    t(tn).flags = combine(t(c).flags, t(r).flags);
                    t(tn).child = -1;
                }
            }
        }
        else
        {
            m_n.empty(s2, rp);
            const int c = t(tn).child;
            t(t(top).child).sibling = c;
            t(top).flags |= combine(t(top).flags, t(c).flags);
            const int first = t(top).child;
            if (t(first).begin == t(first).end)
            {
                t(first).sibling = -1;
                top = c;
            }
        }
        return top;
    }

    program& m_p;
    nfa& m_n;
    std::vector<chr> m_s;
    size_t m_at{0};
    bool m_advanced{true}, m_extended{true}, m_icase{false}, m_nlstop{false}, m_nlanch{false}, m_expanded{false},
        m_quote{false};
    lexcon m_con{lexcon::ere};
    int m_next{EMPTY_T}, m_last{EMPTY_T};
    chr m_value{0};
    int m_nsubexp{0};
    std::vector<int> m_subs{-1};
    int m_word{-1}, m_nonword{-1}, m_nl{-1};
    int m_depth{0};
    bool m_nosub{false};

    // removecaptures (REG_NOSUB): groups no back reference reads are no longer tracked, and a subtree with neither
    // becomes one DFA node.
    void remove_captures(int i)
    {
        subre& x = t(i);
        if (!(x.flags & BRUSE))
        {
            x.capno = 0;
            x.flags &= ~CAP;
        }
        for (int c = x.child; c >= 0; c = t(c).sibling)
        {
            remove_captures(c);
            if (t(c).flags & CAP)
                t(i).flags |= CAP;
        }
        if (!(t(i).flags & (CAP | BACKR)))
        {
            t(i).child = -1;
            t(i).op = '=';
            t(i).flags &= ~MIXED;
        }
    }
};


// ── matching (regexec.c) ────────────────────────────────────────────────────

struct timed_out {};

// One pg_regexec: the string as code points and colors, the groups so far (code point offsets), the lookarounds'
// answers per position.
class matcher
{
public:
    matcher(const program& p, const limits& lim, const std::vector<chr>& s, const std::vector<int>& col)
        : m_p(p), m_lim(lim), m_s(s), m_col(col), m_n(static_cast<int>(col.size())),
          m_pm(2 * (p.nsub + 1), -1), m_look(p.lacons.size())
    {
    }

    std::vector<int>& groups() { return m_pm; }

    // find and cfind: the leftmost match from `from`, its extent by the tree's preference, its groups by dissect.
    bool find(int from, int most)
    {
        const subre& top = m_p.tree[static_cast<size_t>(m_p.root)];
        const bool shorter = (top.flags & SHORTER) != 0;
        int cold = from;
        int close = search(from, cold);
        if (close < 0)
            return false;
        if (!m_p.backrefs)
        {
            if (most == 0)
                return true;
            int begin = cold, end = -1;
            for (; begin <= close; ++begin)
            {
                end = shorter ? shortest(m_p.root, begin, begin, m_n) : longest(m_p.root, begin, m_n);
                if (end >= 0)
                    break;
            }
            m_pm[0] = begin;
            m_pm[1] = end;
            if (most == 1)
                return true;
            return dissect(m_p.root, begin, end);
        }
        // cfindloop: a candidate's back references are checked by dissect, and a failed one tries other ends.
        for (;;)
        {
            for (int begin = cold; begin <= close; ++begin)
            {
                int estart = begin, estop = m_n;
                for (;;)
                {
                    const int end = shorter ? shortest(m_p.root, begin, estart, estop) : longest(m_p.root, begin, estop);
                    if (end < 0)
                        break;
                    if (dissect(m_p.root, begin, end))
                    {
                        m_pm[0] = begin;
                        m_pm[1] = end;
                        return true;
                    }
                    if (shorter)
                    {
                        if (end == estop)
                            break;
                        estart = end + 1;
                    }
                    else
                    {
                        if (end == begin)
                            break;
                        estop = end - 1;
                    }
                }
            }
            if (++close >= m_n)
                return false;
            cold = close;
            close = search(close, cold);
            if (close < 0)
                return false;
        }
    }

private:
    void tick()
    {
        if ((++m_steps & 1023) == 0 && m_lim.deadline_us && m_lim.now && *m_lim.now &&
            (*m_lim.now)() >= m_lim.deadline_us)
            throw timed_out{};
    }

    // The DFA of subre `k`, of lookaround k - tree.size(), or with k past both the search over the whole pattern.
    dfa& get(size_t k) const
    {
        const size_t nodes = m_p.tree.size(), all = nodes + m_p.lacons.size();
        if (m_p.df.empty())
        {
            m_p.cn.resize(all);
            m_p.df.resize(all + 1);
        }
        auto& d = m_p.df[k];
        if (!d)
        {
            const size_t c = k == all ? static_cast<size_t>(m_p.root) : k;
            auto& n = m_p.cn[c];
            if (!n)
            {
                n = std::make_unique<cnfa>();
                if (c < nodes)
                    n->build(m_p.n, m_p.tree[c].begin, m_p.tree[c].end);
                else
                    n->build(m_p.n, m_p.lacons[c - nodes].begin, m_p.lacons[c - nodes].end);
            }
            d = std::make_unique<dfa>();
            d->nf = n.get();
            d->ncol = m_p.cm.n;
            d->search = k == all || (k >= nodes && (m_p.lacons[k - nodes].type == lat::behind_pos ||
                                                    m_p.lacons[k - nodes].type == lat::behind_neg));
            d->mark.assign(static_cast<size_t>(n->n), 0);
        }
        return *d;
    }

    int color_at(int p) const { return p < m_n ? m_col[static_cast<size_t>(p)] : m_p.cm.n; }

    int initial(dfa& f, int p)
    {
        const cnfa& nf = *f.nf;
        int prev = 0;
        if (p == 0)
            prev = nf.behind || nf.bos ? f.ncol : 0;
        else if (nf.behind)
            prev = m_col[static_cast<size_t>(p - 1)];
        f.kernel.clear();
        if (!f.search)
            f.kernel.push_back(0);
        return f.intern(f.kernel, prev);
    }

    // The closure of state d's NFA states before a character of color c (at position p), in f.closure: whether it
    // holds the final state.
    bool close_over(dfa& f, int d, int c, int p)
    {
        const cnfa& nf = *f.nf;
        const uint32_t g = f.fresh();
        f.closure.clear();
        f.work.clear();
        const auto add = [&](int s)
        {
            if (f.mark[static_cast<size_t>(s)] != g)
            {
                f.mark[static_cast<size_t>(s)] = g;
                f.closure.push_back(s);
                f.work.push_back(s);
            }
        };
        const dfa::dstate D = f.ds[static_cast<size_t>(d)];
        for (int i = 0; i < D.len; ++i)
            add(f.pool[D.at + static_cast<size_t>(i)]);
        if (f.search)
            add(0);
        const int prev = D.prev, eos = f.ncol;
        while (!f.work.empty())
        {
            const int s = f.work.back();
            f.work.pop_back();
            for (int a = nf.first[static_cast<size_t>(s)]; a < nf.first[static_cast<size_t>(s) + 1]; ++a)
            {
                const cnfa::carc& x = nf.arcs[static_cast<size_t>(a)];
                bool ok = false;
                switch (x.type)
                {
                case at::plain: continue;
                case at::empty: ok = true; break;
                case at::bol: ok = prev == eos; break;
                case at::eol: ok = c == eos; break;
                case at::behind: ok = prev != eos && m_p.cm.in(x.val, prev); break;
                case at::ahead: ok = c != eos && m_p.cm.in(x.val, c); break;
                case at::lacon: ok = look(x.val, p); break;
                }
                if (ok)
                    add(x.to);
            }
        }
        return nf.final >= 0 && f.mark[static_cast<size_t>(nf.final)] == g;
    }

    bool accepts(dfa& f, int d, int c, int p)
    {
        const size_t slot = static_cast<size_t>(d) * (static_cast<size_t>(f.ncol) + 1) + static_cast<size_t>(c);
        if (!f.nf->lacon && f.acc[slot] >= 0)
            return f.acc[slot] != 0;
        const bool a = close_over(f, d, c, p);
        f.acc[slot] = a ? 1 : 0;
        return a;
    }

    // The state after a character of color c at position p, and in `acc` whether d accepts before it.
    int move(dfa& f, int d, int c, int p, bool& acc)
    {
        const bool keep = !f.nf->lacon;
        size_t slot = static_cast<size_t>(d) * (static_cast<size_t>(f.ncol) + 1) + static_cast<size_t>(c);
        if (keep && f.next[slot] >= 0)
        {
            acc = f.acc[slot] != 0;
            return f.next[slot];
        }
        acc = close_over(f, d, c, p);
        f.acc[slot] = acc ? 1 : 0;
        const cnfa& nf = *f.nf;
        const uint32_t g = f.fresh();
        f.kernel.clear();
        for (const int s : f.closure)
            for (int a = nf.first[static_cast<size_t>(s)]; a < nf.first[static_cast<size_t>(s) + 1]; ++a)
            {
                const cnfa::carc& x = nf.arcs[static_cast<size_t>(a)];
                if (x.type == at::plain && m_p.cm.in(x.val, c) && f.mark[static_cast<size_t>(x.to)] != g)
                {
                    f.mark[static_cast<size_t>(x.to)] = g;
                    f.kernel.push_back(x.to);
                }
            }
        std::sort(f.kernel.begin(), f.kernel.end());
        const uint64_t epoch = f.epoch;
        const int to = f.intern(f.kernel, nf.behind ? c : 0);
        if (keep && f.epoch == epoch)
            f.next[slot] = to;
        return to;
    }

    // The back reference's text repeated as its bounds allow, from start: the longest (or shortest) end in [min, max].
    int backref(const subre& t, int start, int min, int max, bool shortest_end) const
    {
        const int so = m_pm[static_cast<size_t>(2 * t.backno)], eo = m_pm[static_cast<size_t>(2 * t.backno + 1)];
        const int len = eo - so;
        if (len == 0)
            return min == start && t.min <= t.max ? start : -1;
        size_t minreps = min <= start ? 0 : static_cast<size_t>((min - start - 1) / len + 1);
        size_t maxreps = static_cast<size_t>((max - start) / len);
        if (minreps < static_cast<size_t>(t.min))
            minreps = static_cast<size_t>(t.min);
        if (t.max != dup_inf && maxreps > static_cast<size_t>(t.max))
            maxreps = static_cast<size_t>(t.max);
        if (maxreps < minreps)
            return -1;
        if (shortest_end && minreps == 0)
            return start;
        int p = start;
        size_t reps = 0;
        while (reps < maxreps)
        {
            if (!same(so, p, len))
                break;
            p += len;
            ++reps;
            if (shortest_end && reps >= minreps)
                break;
        }
        return reps >= minreps ? p : -1;
    }

    bool same(int a, int b, int len) const
    {
        for (int i = 0; i < len; ++i)
        {
            chr x = m_s[static_cast<size_t>(a + i)], y = m_s[static_cast<size_t>(b + i)];
            if (m_p.icase)
            {
                x = x >= 'A' && x <= 'Z' ? x + 32 : x;
                y = y >= 'A' && y <= 'Z' ? y + 32 : y;
            }
            if (x != y)
                return false;
        }
        return true;
    }

    bool known_backref(size_t k) const
    {
        return k < m_p.tree.size() && m_p.tree[k].op == 'b' && m_pm[static_cast<size_t>(2 * m_p.tree[k].backno)] >= 0;
    }

    // longest: the last end at or before stop where DFA k accepts a match begun at start, -1 for none.
    int longest(size_t k, int start, int stop)
    {
        if (known_backref(k))
            return backref(m_p.tree[k], start, start, stop, false);
        dfa& f = get(k);
        int d = initial(f, start), last = -1;
        bool acc = false;
        for (int p = start;; ++p)
        {
            tick();
            const int c = color_at(p);
            if (accepts(f, d, c, p))
                last = p;
            if (p >= stop)
                break;
            d = move(f, d, c, p, acc);
            if (f.ds[static_cast<size_t>(d)].len == 0)
                break;
        }
        return last;
    }
    int longest(int k, int start, int stop) { return longest(static_cast<size_t>(k), start, stop); }

    // shortest: the first end in [min, max] where DFA k accepts a match begun at start, -1 for none.
    int shortest(size_t k, int start, int min, int max)
    {
        if (known_backref(k))
            return backref(m_p.tree[k], start, min, max, true);
        dfa& f = get(k);
        int d = initial(f, start);
        bool acc = false;
        for (int p = start;; ++p)
        {
            tick();
            const int c = color_at(p);
            if (p >= min && accepts(f, d, c, p))
                return p;
            if (p >= max)
                break;
            d = move(f, d, c, p, acc);
            if (!f.search && f.ds[static_cast<size_t>(d)].len == 0)
                break;
        }
        return -1;
    }
    int shortest(int k, int start, int min, int max) { return shortest(static_cast<size_t>(k), start, min, max); }

    // The search: the first end of any match begun at or after from, and in `cold` the earliest begin it can have.
    int search(int from, int& cold)
    {
        dfa& f = get(m_p.tree.size() + m_p.lacons.size());
        int d = initial(f, from);
        cold = from;
        const size_t stride = static_cast<size_t>(f.ncol) + 1;
        const bool keep = !f.nf->lacon;
        for (int p = from; p < m_n; ++p)
        {
            tick();
            const int c = m_col[static_cast<size_t>(p)];
            const size_t slot = static_cast<size_t>(d) * stride + static_cast<size_t>(c);
            bool acc = false;
            if (keep && f.next[slot] >= 0)
            {
                acc = f.acc[slot] != 0;
                d = f.next[slot];
            }
            else
                d = move(f, d, c, p, acc);
            if (acc)
                return p;
            if (f.ds[static_cast<size_t>(d)].len == 0)
                cold = p + 1;
        }
        return accepts(f, d, m_p.cm.n, m_n) ? m_n : -1;
    }

    // A lookaround's answer at p: lookahead by a shortest match from p, lookbehind by one search over the whole
    // string whose accepting positions are kept.
    bool look(int j, int p)
    {
        const lacon& l = m_p.lacons[static_cast<size_t>(j)];
        auto& memo = m_look[static_cast<size_t>(j)];
        if (memo.empty())
            memo.assign(static_cast<size_t>(m_n) + 1, -1);
        const size_t k = m_p.tree.size() + static_cast<size_t>(j);
        if (memo[static_cast<size_t>(p)] < 0)
        {
            if (l.type == lat::ahead_pos || l.type == lat::ahead_neg)
                memo[static_cast<size_t>(p)] = shortest(k, p, p, m_n) >= 0 ? 1 : 0;
            else
            {
                if (++m_depth > max_depth)
                    throw too_big{};
                dfa& f = get(k);
                int d = initial(f, 0);
                for (int q = 0;; ++q)
                {
                    tick();
                    const int c = color_at(q);
                    memo[static_cast<size_t>(q)] = accepts(f, d, c, q) ? 1 : 0;
                    if (q >= m_n)
                        break;
                    bool acc = false;
                    d = move(f, d, c, q, acc);
                }
                --m_depth;
            }
        }
        const bool hit = memo[static_cast<size_t>(p)] == 1;
        return l.type == lat::ahead_pos || l.type == lat::behind_pos ? hit : !hit;
    }

    void zap(int t)
    {
        const subre& x = m_p.tree[static_cast<size_t>(t)];
        if (x.capno > 0)
            m_pm[static_cast<size_t>(2 * x.capno)] = m_pm[static_cast<size_t>(2 * x.capno + 1)] = -1;
        for (int c = x.child; c >= 0; c = m_p.tree[static_cast<size_t>(c)].sibling)
            zap(c);
    }

    // cdissect: the groups of subre t over [begin, end], which its DFA has already accepted.
    bool dissect(int t, int begin, int end)
    {
        tick();
        if (++m_depth > max_depth)
            throw too_big{};
        const subre& x = m_p.tree[static_cast<size_t>(t)];
        bool ok = true;
        switch (x.op)
        {
        case '=': break;
        case 'b': ok = brdissect(x, begin, end); break;
        case '.':
            ok = (m_p.tree[static_cast<size_t>(x.child)].flags & SHORTER) ? revcondissect(x, begin, end)
                                                                           : condissect(x, begin, end);
            break;
        case '|': ok = altdissect(x, begin, end); break;
        case '*':
            ok = (m_p.tree[static_cast<size_t>(x.child)].flags & SHORTER) ? reviterdissect(x, begin, end)
                                                                           : iterdissect(x, begin, end);
            break;
        case '(': ok = dissect(x.child, begin, end); break;
        default: ok = false; break;
        }
        --m_depth;
        if (ok && x.capno > 0)
        {
            m_pm[static_cast<size_t>(2 * x.capno)] = begin;
            m_pm[static_cast<size_t>(2 * x.capno + 1)] = end;
        }
        return ok;
    }

    bool condissect(const subre& t, int begin, int end)
    {
        const int left = t.child, right = m_p.tree[static_cast<size_t>(left)].sibling;
        int mid = longest(left, begin, end);
        if (mid < 0)
            return false;
        for (;;)
        {
            if (longest(right, mid, end) == end)
            {
                if (dissect(left, begin, mid))
                {
                    if (dissect(right, mid, end))
                        return true;
                    zap(left);
                }
            }
            if (mid == begin)
                return false;
            mid = longest(left, begin, mid - 1);
            if (mid < 0)
                return false;
        }
    }

    bool revcondissect(const subre& t, int begin, int end)
    {
        const int left = t.child, right = m_p.tree[static_cast<size_t>(left)].sibling;
        int mid = shortest(left, begin, begin, end);
        if (mid < 0)
            return false;
        for (;;)
        {
            if (longest(right, mid, end) == end)
            {
                if (dissect(left, begin, mid))
                {
                    if (dissect(right, mid, end))
                        return true;
                    zap(left);
                }
            }
            if (mid == end)
                return false;
            mid = shortest(left, begin, mid + 1, end);
            if (mid < 0)
                return false;
        }
    }

    bool brdissect(const subre& t, int begin, int end) const
    {
        const int so = m_pm[static_cast<size_t>(2 * t.backno)], eo = m_pm[static_cast<size_t>(2 * t.backno + 1)];
        if (so < 0)
            return false;
        const int len = eo - so;
        if (len == 0)
            return begin == end && t.min <= t.max;
        if (begin == end)
            return t.min == 0;
        const int tlen = end - begin;
        if (tlen % len != 0)
            return false;
        const int reps = tlen / len;
        if (reps < t.min || (reps > t.max && t.max != dup_inf))
            return false;
        for (int p = begin; p < end; p += len)
            if (!same(so, p, len))
                return false;
        return true;
    }

    bool altdissect(const subre& t, int begin, int end)
    {
        for (int c = t.child; c >= 0; c = m_p.tree[static_cast<size_t>(c)].sibling)
            if (longest(c, begin, end) == end && dissect(c, begin, end))
                return true;
        return false;
    }

    bool iterdissect(const subre& t, int begin, int end)
    {
        const int min_matches = std::max(t.min, 1);
        int max_matches = end - begin;
        if (max_matches > t.max && t.max != dup_inf)
            max_matches = t.max;
        if (max_matches < min_matches)
            max_matches = min_matches;
        std::vector<int> endpts(static_cast<size_t>(max_matches) + 1);
        endpts[0] = begin;
        const int child = t.child;
        int nverified = 0, k = 1, limit = end;
        while (k > 0)
        {
            const size_t K = static_cast<size_t>(k);
            endpts[K] = longest(child, endpts[K - 1], limit);
            if (endpts[K] < 0)
            {
                --k;
                goto backtrack;
            }
            if (nverified >= k)
                nverified = k - 1;
            if (endpts[K] != end)
            {
                if (k >= max_matches)
                {
                    --k;
                    goto backtrack;
                }
                if (endpts[K] == endpts[K - 1] && (k >= min_matches || min_matches - k < end - endpts[K]))
                    goto backtrack;
                ++k;
                limit = end;
                continue;
            }
            if (k < min_matches)
                goto backtrack;
            {
                int i = nverified + 1;
                for (; i <= k; ++i)
                {
                    zap(child);
                    if (!dissect(child, endpts[static_cast<size_t>(i) - 1], endpts[static_cast<size_t>(i)]))
                        break;
                    nverified = i;
                }
                if (i > k)
                    return true;
                k = i;
            }
        backtrack:
            while (k > 0)
            {
                const int prev_end = endpts[static_cast<size_t>(k) - 1];
                if (endpts[static_cast<size_t>(k)] > prev_end)
                {
                    limit = endpts[static_cast<size_t>(k)] - 1;
                    if (limit > prev_end || (k < min_matches && min_matches - k >= end - prev_end))
                        break;
                }
                --k;
            }
        }
        return t.min == 0 && begin == end;
    }

    bool reviterdissect(const subre& t, int begin, int end)
    {
        int min_matches = t.min;
        if (min_matches <= 0)
        {
            if (begin == end)
                return true;
            min_matches = 1;
        }
        int max_matches = end - begin;
        if (max_matches > t.max && t.max != dup_inf)
            max_matches = t.max;
        if (max_matches < min_matches)
            max_matches = min_matches;
        std::vector<int> endpts(static_cast<size_t>(max_matches) + 1);
        endpts[0] = begin;
        const int child = t.child;
        int nverified = 0, k = 1, limit = begin;
        while (k > 0)
        {
            const size_t K = static_cast<size_t>(k);
            if (limit == endpts[K - 1] && limit != end && (k >= min_matches || min_matches - k < end - limit))
                ++limit;
            if (k >= max_matches)
                limit = end;
            endpts[K] = shortest(child, endpts[K - 1], limit, end);
            if (endpts[K] < 0)
            {
                --k;
                goto backtrack;
            }
            if (nverified >= k)
                nverified = k - 1;
            if (endpts[K] != end)
            {
                if (k >= max_matches)
                {
                    --k;
                    goto backtrack;
                }
                ++k;
                limit = endpts[K];
                continue;
            }
            if (k < min_matches)
                goto backtrack;
            {
                int i = nverified + 1;
                for (; i <= k; ++i)
                {
                    zap(child);
                    if (!dissect(child, endpts[static_cast<size_t>(i) - 1], endpts[static_cast<size_t>(i)]))
                        break;
                    nverified = i;
                }
                if (i > k)
                    return true;
                k = i;
            }
        backtrack:
            while (k > 0)
            {
                if (endpts[static_cast<size_t>(k)] < end)
                {
                    limit = endpts[static_cast<size_t>(k)] + 1;
                    break;
                }
                --k;
            }
        }
        return false;
    }

    const program& m_p;
    const limits& m_lim;
    const std::vector<chr>& m_s;
    const std::vector<int>& m_col;
    int m_n;
    std::vector<int> m_pm;
    std::vector<std::vector<int8_t>> m_look;
    uint64_t m_steps{0};
    int m_depth{0};
};

}   // namespace

bool compile(std::string_view pattern, const flags& f, std::shared_ptr<const program>& out, std::string& why)
{
    // pg_regcomp's REG_INVARG: a literal pattern takes none of the syntax options, a BRE no advanced feature.
    if ((f.quote && (f.advanced || f.expanded || f.nlstop || f.nlanch)) || (!f.extended && f.advanced))
    {
        why = "invalid argument to regex function";
        return false;
    }
    auto p = std::make_shared<program>();
    try
    {
        compiler c(pattern, f, *p);
        c.run();
    }
    catch (const failure& e)
    {
        why = e.text;
        return false;
    }
    catch (const too_big&)
    {
        why = E_ETOOBIG.text;
        return false;
    }
    // Plain characters alone stand for themselves in every syntax but a BRE; case folding and line anchors aside.
    if (!f.icase && (f.quote || (f.extended && !f.expanded)) && !pattern.starts_with("***"))
    {
        std::string_view t = pattern;
        p->anchored = !f.quote && !f.nlanch && t.starts_with('^');
        if (p->anchored)
            t.remove_prefix(1);
        p->literal = std::all_of(t.begin(), t.end(), [&](char c)
                                 { return static_cast<unsigned char>(c) < 0x80 && (f.quote || !std::strchr("\\^$.[]()|*+?{}", c)); });
        if (!p->literal)
            p->anchored = false;
        else
            p->text.assign(t);
    }
    out = std::move(p);
    return true;
}

status exec(const program& p, std::string_view s, size_t from, std::vector<int>& groups, int most, const limits& lim)
{
    if (from > s.size())
        return status::no_match;
    if (p.literal && most >= 0 && most <= 1)
    {
        const size_t at = p.anchored ? (from == 0 && s.starts_with(p.text) ? 0 : std::string_view::npos)
                                     : s.find(p.text, from);
        if (at == std::string_view::npos)
            return status::no_match;
        groups.assign(static_cast<size_t>(2 * most), 0);
        if (most == 1)
        {
            groups[0] = static_cast<int>(at);
            groups[1] = static_cast<int>(at + p.text.size());
        }
        return status::match;
    }
    thread_local std::vector<chr> cps;
    thread_local std::vector<int> at, col;
    // Colors always; the code points only for back references to compare, the offsets for groups or a later start.
    const bool keep_cps = p.backrefs, keep_at = most != 0 || from != 0;
    cps.clear();
    at.clear();
    col.clear();
    for (size_t i = 0; i < s.size();)
    {
        const auto b = static_cast<unsigned char>(s[i]);
        if (keep_at)
            at.push_back(static_cast<int>(i));
        chr v = b;
        if (b < 0x80)
            ++i;
        else
        {
            int len = b < 0xe0 ? 2 : b < 0xf0 ? 3 : 4;
            if (i + static_cast<size_t>(len) > s.size())
                len = 1;
            v = len == 1 ? b : len == 2 ? b & 0x1f : len == 3 ? b & 0x0f : b & 0x07;
            for (int k = 1; k < len; ++k)
                v = (v << 6) | (static_cast<unsigned char>(s[i + static_cast<size_t>(k)]) & 0x3f);
            i += static_cast<size_t>(len);
        }
        if (keep_cps)
            cps.push_back(v);
        col.push_back(p.cm.color(v));
    }
    if (keep_at)
        at.push_back(static_cast<int>(s.size()));
    const int start =
        from == 0 ? 0 : static_cast<int>(std::lower_bound(at.begin(), at.end(), static_cast<int>(from)) - at.begin());
    matcher m(p, lim, cps, col);
    try
    {
        if (!m.find(start, most))
            return status::no_match;
    }
    catch (const timed_out&)
    {
        return status::timed_out;
    }
    catch (const too_big&)
    {
        return status::too_complex;
    }
    const auto& pm = m.groups();
    const size_t n = most < 0 ? pm.size() : std::min(pm.size(), static_cast<size_t>(2 * most));
    groups.assign(n, -1);
    for (size_t i = 0; i < n; ++i)
        if (pm[i] >= 0)
            groups[i] = at[static_cast<size_t>(pm[i])];
    return status::match;
}

size_t group_count(const program& p) { return p.nsub; }

}   // namespace socketley::sql::db::are
