#pragma once
// DNS over HTTPS in JSON, the form Google's /resolve and Cloudflare's application/dns-json share: a GET with `name=`
// and `type=` (a mnemonic or a number, A when not given), `do=1` for DNSSEC records, `cd=1` to skip validation; the
// answer an object with Status, the header's flags, Question, Answer and Authority, each record's data as dig prints
// it. For scripts and pages; a DNS client speaks RFC 8484's wire form.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::http::doh_json
{

inline constexpr std::string_view media_type = "application/dns-json";
// Google's path; Cloudflare's is /dns-query itself, told by `name=` in the query or by this type in Accept.
inline constexpr std::string_view path = "/resolve";

// Whether a GET to /dns-query is asked in JSON: a `name=` and no `dns=`, or Accept naming media_type.
bool wanted(std::string_view query_string, std::string_view accept);

// The DNS query a JSON request asks into `msg` (ID 0, RD, the CD bit for cd=1, an OPT of 1232 bytes with DO for
// do=1), and the question's name and type into `name`/`qtype` for the answer. 0 when it is one; otherwise the HTTP
// status: 400 for a name that is none or a type that is not known.
int take_query(std::string_view query_string, std::string& msg, std::string& name, uint16_t& qtype);

// The JSON of the answer `msg` to the question `name`/`qtype`; an answer that does not read is SERVFAIL (Status 2).
std::string answer(const uint8_t* msg, size_t len, std::string_view name, uint16_t qtype);

}   // namespace socketley::http::doh_json
