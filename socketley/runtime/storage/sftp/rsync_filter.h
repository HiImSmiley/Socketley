#pragma once
// rsync's filter rules as the receiving side of a push gets them (protocol 29 on: "- pat", "+ pat", "-r pat" for
// protect, "+r pat" for risk, with the '/', '!', 'p', 's', 'x' and 'C' modifiers), so --delete removes only what no
// rule shields (share_P76 6.7 P4). A rule matches as rsync's does: a pattern with no slash the last part of a name, one
// with a slash inside it as many trailing parts, one that begins with '/' from the top of the transfer, a trailing '/'
// folders alone, "*" within one part, "**" across them, "dir/***" the folder and everything in it. What a drive cannot
// follow -- a merge file read on the receiver, a per-folder one -- is refused, and the run then deletes nothing.
#include <string>
#include <string_view>
#include <vector>

namespace socketley::storage::rsync
{

// rsync's wildmatch: "*" and "?" stop at '/', "**" does not, "[...]" a class ('!' or '^' negates it, a range, a
// [:name:] class), '\' quotes the next character.
bool wildmatch(std::string_view pattern, std::string_view text);

class filter_list
{
public:
    // One rule as the client sent it; false, with why, for a rule this side cannot apply.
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

}   // namespace socketley::storage::rsync
