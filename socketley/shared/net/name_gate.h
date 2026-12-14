#pragma once
// Whether a stranger who names a runtime -- by TLS's server name or HTTP's Host -- is answered: a runtime with names
// answers those alone, so a scanner that knows its address and nothing else learns neither its certificate nor a page.
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::net
{

class name_gate
{
public:
    // `names` as the runtime is reached by them: "*.x" covers one label or more in front of ".x", and a name without
    // a dot covers itself and itself under any zone (an entrance puts it under its dns runtimes' zones).
    explicit name_gate(const std::vector<std::string>& names);

    // A table of names beside the fixed ones, asked of a name none of those covers: an entrance's routes.
    void also(std::function<bool(std::string_view)> knows) { m_knows = std::move(knows); }

    // Off under --no-name-check: every name is admitted, none at all and an address too.
    void set_checking(bool on) { m_on.store(on, std::memory_order_relaxed); }
    bool checking() const
    {
        return m_on.load(std::memory_order_relaxed) && (!m_names.empty() || !m_suffixes.empty() || m_knows);
    }

    // Whether a client that asked for `name` (an SNI, empty for none) is answered: an address literal is no name
    // (RFC 6066 3), and a name is compared in lower case, without a trailing dot, its labels past ASCII as A-labels.
    bool admits(std::string_view name) const;
    // admits() of a Host field's value, with its port and an IPv6 literal's brackets.
    bool admits_host(std::string_view authority) const;
    // admits_host() of an HTTP/1 request head's one Host field; a head with none or two is admitted by no name.
    bool admits_head(std::string_view head) const;
    // admits() of one name against fixed names alone, for a fuzzer and a test: `name` already normal.
    bool covers(std::string_view normal_name) const;

    // `in` as names are compared, into `out`; false for what can be no name (empty, too long, an address, a byte no
    // host name holds).
    static bool normal(std::string_view in, std::string& out);
    // An IPv4 dotted quad or anything with a colon: what a client that knows only the address sends.
    static bool is_address(std::string_view name);

    // How many strangers this process turned away for a name of none of its runtime's, by TLS and by HTTP.
    static uint64_t turned_away() { return s_turned_away.load(std::memory_order_relaxed); }
    static void count_turned_away() { s_turned_away.fetch_add(1, std::memory_order_relaxed); }

private:
    std::vector<std::string> m_names;      // exact, sorted
    std::vector<std::string> m_suffixes;   // ".x" of each "*.x"
    std::vector<std::string> m_relative;   // "x." of each name without a dot
    std::vector<std::string> m_relative_wild;   // ".x." of each "*.x" without a dot
    std::function<bool(std::string_view)> m_knows;
    std::atomic<bool> m_on{true};
    static inline std::atomic<uint64_t> s_turned_away{0};
};

}   // namespace socketley::net
