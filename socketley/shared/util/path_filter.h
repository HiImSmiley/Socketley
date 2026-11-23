#pragma once
// Path patterns, as rsync matches them and as the sync runtime's --exclude has: one matcher for both.
//
// wildmatch is rsync's: "*" and "?" stop at '/', "**" does not, "[...]" a class ('!' or '^' negates it, a range, a
// [:name:] class), '\' quotes the next character.
//
// rule_list is rsync's filter rules as the receiving side of a push gets them (protocol 29 on: "- pat", "+ pat",
// "-r pat" for protect, "+r pat" for risk, with the '/', '!', 'p', 's', 'x' and 'C' modifiers), so --delete removes
// only what no rule shields (share_P76 6.7 P4): a pattern with no slash matches the last part of a name, one with a
// slash inside it as many trailing parts, one that begins with '/' from the top of the transfer, a trailing '/'
// folders alone, "dir/***" the folder and everything in it. A merge file read on the receiver is refused.
//
// exclude_list is the sync runtime's --exclude (share_P76 P4, "Pfadfilter geteilt"): each pattern as it always matched
// -- one with no slash any part of the path, at any depth; one with a slash every leading part of it, its '*', '?'
// and classes taking '/' as any other character (fnmatch with no flags) -- and, new, "/x" anchored at the top (rsync's
// meaning), "x/" folders alone, and "**" across folders in either.
#include <string>
#include <string_view>
#include <vector>

namespace socketley::path_filter
{

bool wildmatch(std::string_view pattern, std::string_view text);
// The same with '/' an ordinary character: '*' and '?' and classes take it as they take any other.
bool wildmatch_across(std::string_view pattern, std::string_view text);

class rule_list
{
public:
    // One rule as an rsync client sent it; false, with why, for a rule this side cannot apply.
    bool add(std::string_view text, std::string& why);
    // Whether a name (relative to the transfer's top, no leading '/') is shielded: -1 for an exclude or protect rule
    // the first to match, 1 for an include or risk rule, 0 for none. `abs` is the folder the transfer's top is, the
    // start of the name an absolute ('/' modifier) rule matches. A perishable rule ('p') is skipped where asked, as
    // rsync skips it inside a folder it deletes.
    int check(std::string_view name, bool dir, std::string_view abs, bool skip_perishable) const;
    bool empty() const { return m_rules.empty(); }

private:
    struct rule
    {
        std::string pattern;
        bool include{false}, negate{false}, abs_path{false}, directory{false}, perishable{false};
        bool wild{false}, wild2{false}, wild2_prefix{false}, wild3_suffix{false};
        int slash_cnt{0};
    };
    void push(rule r, std::string_view pattern);
    bool matches(const rule& r, std::string_view name, bool dir, std::string_view abs) const;
    std::vector<rule> m_rules;
};

class exclude_list
{
public:
    // One pattern, blanks around it already trimmed; an empty one is none.
    void add(std::string_view pattern);
    // Whether `rel` (relative to the synced folder, no leading '/') is out: it or a folder on the way to it matches a
    // pattern, so what is under an excluded folder is out too. `dir` says `rel` itself is a folder.
    bool excluded(std::string_view rel, bool dir = false) const;
    bool empty() const { return m_patterns.empty(); }
    size_t size() const { return m_patterns.size(); }

private:
    struct pattern
    {
        std::string text;     // without a leading '/' or a trailing '/'
        bool anchored{false}, folder{false}, slash{false};
    };
    std::vector<pattern> m_patterns;
};

}   // namespace socketley::path_filter
