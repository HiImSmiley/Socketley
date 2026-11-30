#pragma once
// --rules: a rule a line, a selection and its actions, the first that matches a statement winning (plan 6.10, 8.11).
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <sys/socket.h>

#include "../../shared/net/ip_block.h"
#include "../../shared/util/regex.h"

namespace socketley::sql
{

enum class route : uint8_t { any, primary, replica, shard };
enum class log_level : uint8_t { slow, all, none, full };

// What the rules (and later a hook) decide for one statement.
struct verdict
{
    bool refuse{false};
    std::string text;            // refuse's message, empty for the default
    route to{route::any};
    uint32_t shard{0};
    uint32_t timeout_ms{0};      // 0: --query-timeout
    log_level log{log_level::slow};
    int rule{-1};                // the line's number that decided, -1 for none
};

// What a rule is matched against: the statement's facts and who sends it.
struct rule_input
{
    uint64_t fingerprint{0};
    std::string_view text, normalized, tables, user, database, application;
    uint8_t kind{0};             // sql::kind
    size_t statements{1};
    const sockaddr* client{nullptr};
};

class rules
{
public:
    // The file's text; false with `why` (its line) for one that cannot be read, the caller then keeping the old rules.
    bool parse(std::string_view text, std::string& why);
    verdict judge(const rule_input& in) const;
    size_t size() const { return m_rules.size(); }
    bool strict() const { return m_strict; }
    // `on_hook_error refuse`: a statement on_query gave no answer for is refused rather than let pass.
    bool hook_error_refuses() const { return m_hook_refuse; }

private:
    enum class select : uint8_t { fingerprint, statement, regex, table, kind, user, db, app, client };
    struct rule
    {
        int line{0};
        select by{select::kind};
        std::string word;
        uint64_t fingerprint{0};
        uint8_t kind{0};
        std::shared_ptr<socketley::regex> re;
        socketley::ip_block block{};
        verdict v;
    };
    bool matches(const rule& r, const rule_input& in) const;
    std::vector<rule> m_rules;
    bool m_strict{false};
    bool m_hook_refuse{false};
};

// The strict profile's refusals (plan 6.10): stacked statements and the functions that reach the server's files.
// Empty when the statement passes, else why it does not.
std::string_view strict_refusal(const rule_input& in);

}   // namespace socketley::sql
