#pragma once

// The texts cache_core_c.cpp reads from a client without a cache around them, named here for test/fuzz/fuzz_cache_rules.cpp.

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace core_c_rules
{

// ACL SETUSER's rules applied in order to a new user: false at the first one refused, with Redis's reason in err.
bool acl_apply(const std::vector<std::string>& ops, std::string& described, std::string& err);

// Words as Redis's sdssplitargs reads them; false when a quote is left open.
bool split_words(std::string_view s, std::vector<std::string>& out);

// FUNCTION LOAD's "#!lua name=<name>" line: the library's name, or Redis's error text.
bool lib_header(std::string_view code, std::string& name, std::string& err);

// EVAL's "#!lua flags=..." line: its flags, or Redis's error text.
bool eval_shebang(std::string_view body, uint32_t& flags, std::string& err);

// FUNCTION DUMP's payload of these libraries' code.
std::string fn_pack(const std::vector<std::string>& codes);

// The libraries' code a FUNCTION RESTORE payload holds; false when it is not one FUNCTION DUMP wrote.
bool fn_unpack(std::string_view payload, std::vector<std::string>& codes);

}   // namespace core_c_rules
