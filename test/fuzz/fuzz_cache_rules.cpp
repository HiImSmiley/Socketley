// Fuzz target: what the cache's ACL, FUNCTION and EVAL read from a client before any key is touched
// (socketley/runtime/cache/cache_core_c.cpp, through cache_core_c_rules.h).
//
// Reachable by any client of a cache: ACL SETUSER's rules, FUNCTION LOAD's "#!lua name=..." line, EVAL's
// "#!lua flags=..." line and FUNCTION RESTORE's payload are all sent as they are.
//
// The first byte picks the mode, by its value modulo 4.
//
//   0  The rest is ACL SETUSER rules, one per line.  A user they make is described as ACL LIST writes it, and that
//      description, read back as ACL SETUSER reads it, makes a user described the same: what ACL SAVE writes is what
//      ACL LOAD reads.  Rules a description cannot carry are left out, as Redis leaves them: quotes, parentheses inside
//      a rule, and a space in anything but a password.
//   1  The rest is a library: its header gives a name of letters, digits and '_', or an error in Redis's words.
//   2  The rest is a script: its shebang gives flags or an error in Redis's words.
//   3  The rest is a FUNCTION RESTORE payload: one that reads is the one FUNCTION DUMP writes of what it holds, byte
//      for byte; and the rest, cut at NUL into libraries, is dumped and read back as those libraries.

#include "fuzz_common.h"
#include "runtime/cache/cache_core_c_rules.h"

#include <string>
#include <string_view>
#include <vector>

namespace
{

bool clean(std::string_view s)
{
    return s.find_first_of("\"'()") == std::string_view::npos;
}

bool has_blank(std::string_view s)
{
    for (const char c : s)
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || c == 0) return true;
    return false;
}

// A rule a description writes back as it was given.
bool carried(std::string_view op)
{
    if (op.empty()) return false;
    if (op[0] == '>' || op[0] == '<') return true;
    if (op.size() >= 2 && op.front() == '(' && op.back() == ')') return clean(op.substr(1, op.size() - 2));
    return clean(op) && !has_blank(op);
}

// ACL LIST's words, a selector's "(...)" kept as one, as ACL SETUSER joins them.
std::vector<std::string> words_of(std::string_view d)
{
    std::vector<std::string> out;
    std::string cur;
    bool open = false;
    while (!d.empty())
    {
        const size_t sp = d.find(' ');
        const std::string_view w = d.substr(0, sp);
        d = sp == std::string_view::npos ? std::string_view{} : d.substr(sp + 1);
        if (w.empty()) continue;
        if (!open && w.front() == '(' && w.back() != ')')
        {
            cur.assign(w);
            open = true;
            continue;
        }
        if (open)
        {
            cur += ' ';
            cur.append(w);
            if (w.back() == ')')
            {
                out.push_back(std::move(cur));
                cur.clear();
                open = false;
            }
            continue;
        }
        out.emplace_back(w);
    }
    FUZZ_CHECK(!open, "a description whose selector is never closed");
    return out;
}

void run_acl(std::string_view rest)
{
    std::vector<std::string> ops;
    while (!rest.empty())
    {
        const size_t nl = rest.find('\n');
        const std::string_view op = rest.substr(0, nl);
        rest = nl == std::string_view::npos ? std::string_view{} : rest.substr(nl + 1);
        if (carried(op)) ops.emplace_back(op);
    }
    std::string first, err;
    if (!core_c_rules::acl_apply(ops, first, err))
    {
        FUZZ_CHECK(!err.empty(), "a refused rule without a reason");
        return;
    }
    std::string second;
    err.clear();
    FUZZ_CHECK(core_c_rules::acl_apply(words_of(first), second, err), "a description ACL SETUSER refuses");
    FUZZ_CHECK(second == first, "a description read back describes another user");
}

void run_library(std::string_view code)
{
    std::string name, err;
    if (!core_c_rules::lib_header(code, name, err))
    {
        FUZZ_CHECK(err.rfind("ERR ", 0) == 0, "a library refused without Redis's error prefix");
        return;
    }
    FUZZ_CHECK(!name.empty(), "a library without a name");
    for (const char c : name)
        FUZZ_CHECK((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_',
                   "a library name of a character Redis refuses");
}

void run_script(std::string_view body)
{
    uint32_t flags = 0;
    std::string err;
    if (!core_c_rules::eval_shebang(body, flags, err))
        FUZZ_CHECK(err.rfind("ERR ", 0) == 0, "a shebang refused without Redis's error prefix");
    else
        FUZZ_CHECK(body.rfind("#!", 0) == 0 || err.empty(), "a script without a shebang given an error");
    std::vector<std::string> words;
    core_c_rules::split_words(body.substr(0, body.find('\n')), words);
}

void run_payload(std::string_view rest)
{
    std::vector<std::string> codes;
    if (core_c_rules::fn_unpack(rest, codes))
        FUZZ_CHECK(core_c_rules::fn_pack(codes) == rest, "a payload that reads but is not the one its libraries dump");
    std::vector<std::string> libs;
    while (!rest.empty())
    {
        const size_t nul = rest.find('\0');
        libs.emplace_back(rest.substr(0, nul));
        rest = nul == std::string_view::npos ? std::string_view{} : rest.substr(nul + 1);
    }
    std::vector<std::string> back;
    FUZZ_CHECK(core_c_rules::fn_unpack(core_c_rules::fn_pack(libs), back), "a dump that does not restore");
    FUZZ_CHECK(back == libs, "a dump that restores other libraries");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size < 1 || size > (64u << 10)) return 0;
    const std::string_view rest(reinterpret_cast<const char*>(data) + 1, size - 1);
    switch (data[0] % 4)
    {
        case 0: run_acl(rest); break;
        case 1: run_library(rest); break;
        case 2: run_script(rest); break;
        default: run_payload(rest); break;
    }
    return 0;
}
