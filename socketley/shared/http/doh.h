#pragma once
// DNS over HTTPS (RFC 8484): the DNS message an HTTP request carries, and how long its answer may be kept. The dns
// runtime's --doh listener speaks it, and in a later phase the entrance's fast path will, so it is the codec alone.
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::http::doh
{

inline constexpr std::string_view path = "/dns-query";
inline constexpr std::string_view media_type = "application/dns-message";

// The query a request carries into `msg`: GET with `dns=` in the query string, base64url without padding (4.1), or
// POST with a body of media_type. 0 when it is one; otherwise the HTTP status to refuse it with: 400 for a message
// that does not decode or is shorter than a DNS header, 405 for another method, 413 past 65535 bytes, 415 for a POST
// of another type.
int take_query(std::string_view method, std::string_view query_string, std::string_view content_type,
               std::string_view body, std::string& msg);

// How many seconds an answer may be cached (5.1): the smallest TTL of its answer and authority records, so an
// NXDOMAIN or NODATA lives as long as its SOA; 0 for one with no records, which a cache is not to keep.
uint32_t max_age(const uint8_t* msg, size_t len);

}   // namespace socketley::http::doh
