#include "s3_client.h"

// The signed request head and an object's path, apart from the client so what signs is linked without an http_peer
// (test_s3_sigv4 checks a head signed here against the storage's own verify).
#include <ctime>

#include "s3_sigv4.h"
#include "../http/url.h"

namespace socketley::storage
{

std::string amz_date_now()
{
    const std::time_t now = std::time(nullptr);
    struct tm tm{};
    ::gmtime_r(&now, &tm);
    char buf[17];
    std::strftime(buf, sizeof(buf), "%Y%m%dT%H%M%SZ", &tm);
    return buf;
}

std::string signed_head(const socketley::http_target& t, const storage_credentials& c, std::string_view method,
                        const std::string& path, const std::string& query,
                        std::vector<std::pair<std::string, std::string>> headers, int64_t length, std::string_view agent)
{
    const std::string date = amz_date_now();
    headers.emplace_back("host", t.authority());
    headers.emplace_back("x-amz-date", date);
    headers.emplace_back("x-amz-content-sha256", "UNSIGNED-PAYLOAD");
    if (length >= 0)
        headers.emplace_back("content-length", std::to_string(length));
    if (!c.session_token.empty())
        headers.emplace_back("x-amz-security-token", c.session_token);
    std::vector<s3::header_field> fields;
    fields.reserve(headers.size());
    for (const auto& [n, v] : headers)
        fields.push_back({n, v});
    s3::sign_input in;
    in.method = method;
    in.raw_path = path;
    in.raw_query = query;
    in.headers = fields;
    in.payload_hash = "UNSIGNED-PAYLOAD";
    in.access_key = c.access_key;
    in.secret = c.secret;
    in.region = c.region;
    in.amz_date = date;
    std::string head(method);
    head += " " + path + (query.empty() ? "" : "?" + query) + " HTTP/1.1\r\n";
    for (const auto& [n, v] : headers)
        head += n + ": " + v + "\r\n";
    head += "authorization: " + s3::sign(in) + "\r\nconnection: keep-alive\r\nuser-agent: ";
    head += agent;
    head += "\r\n\r\n";
    return head;
}

std::string object_path(const socketley::http_target& t, std::string_view bucket, std::string_view key)
{
    std::string p = t.path;
    while (!p.empty() && p.back() == '/')
        p.pop_back();
    p += "/";
    p += bucket;
    if (!key.empty())
    {
        p += "/";
        socketley::http::url_encode_to(p, key, true);
    }
    return p;
}

}   // namespace socketley::storage
