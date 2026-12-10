#include "s3_client.h"

// The signed request head and an object's path, apart from the client so what signs is linked without an http_peer
// (test_s3_sigv4 checks a head signed here against the storage's own verify).
#include <charconv>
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
    const std::string host = t.authority();
    char length_buf[24];
    std::string_view length_text;
    if (length >= 0)
        length_text = std::string_view(length_buf, static_cast<size_t>(
                                           std::to_chars(length_buf, length_buf + sizeof(length_buf), length).ptr - length_buf));
    // The fields are views of the caller's headers and these locals, in a vector the thread keeps.
    thread_local std::vector<s3::header_field> fields;
    fields.clear();
    for (const auto& [n, v] : headers)
        fields.push_back({n, v});
    fields.push_back({"host", host});
    fields.push_back({"x-amz-date", date});
    fields.push_back({"x-amz-content-sha256", "UNSIGNED-PAYLOAD"});
    if (length >= 0)
        fields.push_back({"content-length", length_text});
    if (!c.session_token.empty())
        fields.push_back({"x-amz-security-token", c.session_token});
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
    // The authorization line is about 170 bytes past the scope's region and the signed names.
    size_t size = method.size() + path.size() + query.size() + agent.size() + c.access_key.size() + c.region.size() + 320;
    for (const s3::header_field& f : fields)
        size += 2 * f.name.size() + f.value.size() + 5;
    std::string head;
    head.reserve(size);
    head.append(method).push_back(' ');
    head.append(path);
    if (!query.empty())
        head.append(1, '?').append(query);
    head.append(" HTTP/1.1\r\n");
    for (const s3::header_field& f : fields)
        head.append(f.name).append(": ").append(f.value).append("\r\n");
    head.append("authorization: ");
    s3::sign_to(head, in);
    head.append("\r\nconnection: keep-alive\r\nuser-agent: ").append(agent).append("\r\n\r\n");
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
