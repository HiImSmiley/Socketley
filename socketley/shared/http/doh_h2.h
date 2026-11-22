#pragma once
// DNS over HTTPS on an HTTP/2 stream, as the resolver answers the connections its entrance hands it: the request a
// stream carries taken to its DNS message, and the answer framed onto the stream. Apart from the runtime so the fuzzer
// (test/fuzz/fuzz_doh.cpp) reads every client byte through the same code the resolver does.
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

#include "doh.h"
#include "doh_json.h"
#include "h2_driver.h"
#include "h2_session.h"
#include "hpack.h"
#include "http_framing.h"

namespace socketley::http::doh
{

// What a stream asked: its DNS message, and the device its path names (/dns-query/<device>).
struct stream_question
{
    std::string msg;
    std::string device;
    bool get{false};
    // Asked in JSON (doh_json.h): the answer is written as JSON for the question's name and type.
    bool json{false};
    std::string json_name;
    uint16_t json_type{0};
};

// One field of the head the HTTP/2 driver writes for a stream ("GET /dns-query?dns=... HTTP/1.1\r\nfield: value..."),
// without the list a parse would make.
inline std::string_view stream_field(std::string_view head, std::string_view lower)
{
    for (size_t at = head.find("\r\n"); at != std::string_view::npos && at + 2 < head.size();)
    {
        const size_t from = at + 2, e = head.find("\r\n", from);
        const std::string_view f = head.substr(from, e == std::string_view::npos ? std::string_view::npos : e - from);
        if (header_name_equals(f, lower.data(), lower.size()))
        {
            std::string_view v = f.substr(lower.size() + 1);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
                v.remove_prefix(1);
            while (!v.empty() && (v.back() == ' ' || v.back() == '\t'))
                v.remove_suffix(1);
            return v;
        }
        at = e;
    }
    return {};
}

// A stream's request taken to its DNS question: 0 with `q` filled, or the status to answer instead -- 400 for a head
// that is not a request line, 404 for another path, and take_query's 400, 405, 413 and 415.
inline int take_stream(std::string_view head, std::string_view body, stream_question& q)
{
    const size_t sp1 = head.find(' ');
    const size_t sp2 = sp1 == std::string_view::npos ? sp1 : head.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos)
        return 400;
    const std::string_view method = head.substr(0, sp1), target = head.substr(sp1 + 1, sp2 - sp1 - 1);
    const size_t qm = target.find('?');
    const std::string_view path = target.substr(0, qm);
    const std::string_view query = qm == std::string_view::npos ? std::string_view{} : target.substr(qm + 1);
    const bool ours =
        path == doh::path || (path.size() > doh::path.size() && path.substr(0, doh::path.size() + 1) == "/dns-query/");
    q.msg.clear();
    q.json = method == "GET" && (path == doh_json::path ||
                                 (ours && doh_json::wanted(query, stream_field(head, "accept"))));
    if (q.json)
    {
        q.get = true;
        q.device.assign(path.size() > doh::path.size() + 1 && ours ? path.substr(doh::path.size() + 1)
                                                                   : std::string_view{});
        return doh_json::take_query(query, q.msg, q.json_name, q.json_type);
    }
    if (!ours)
        return 404;
    if (const int status = take_query(method, query, stream_field(head, "content-type"), body, q.msg); status != 0)
        return status;
    q.get = method == "GET";
    q.device.assign(path.size() > doh::path.size() + 1 ? path.substr(doh::path.size() + 1) : std::string_view{});
    return 0;
}

// The answer framed onto stream `st` of session `s`: HEADERS with the status, type, length, Cache-Control (the
// records' max-age for a 200 when `max_age` is not negative, no-store otherwise), HSTS and the Alt-Svc given, then the
// body as DATA with END_STREAM. False, and nothing framed, for a stream already answered, reset or of a session going.
template <class S>
bool frame_stream_answer(h2::session<S>& s, h2::stream& st, int status, std::string_view type, std::string_view body,
                         int64_t max_age, std::string_view alt_svc)
{
    if (s.dying || st.reset || st.local_closed || st.end_pending)
        return false;
    std::string block;
    block.reserve(128 + alt_svc.size());
    if (s.first_block)
    {
        // The table this side's blocks could use is set to nothing, so the peer's needs no tracking.
        block += '\x20';
        s.first_block = false;
    }
    char num[24];
    const auto put_num = [&](std::string_view name, uint64_t v)
    {
        const auto r = std::to_chars(num, num + sizeof num, v);
        hpack::encode(block, name, std::string_view(num, static_cast<size_t>(r.ptr - num)));
    };
    put_num(":status", static_cast<uint64_t>(status));
    hpack::encode(block, "content-type", type);
    put_num("content-length", body.size());
    if (max_age >= 0)
    {
        // RFC 8484 5.1: an HTTP cache keeps the answer no longer than its records' smallest TTL.
        std::string cc = "max-age=";
        const auto r = std::to_chars(num, num + sizeof num, static_cast<uint64_t>(max_age));
        cc.append(num, r.ptr);
        hpack::encode(block, "cache-control", cc);
    }
    else
        hpack::encode(block, "cache-control", "no-store");
    // What the entrance adds to every answer it writes over TLS.
    hpack::encode(block, "strict-transport-security", "max-age=31536000");
    if (!alt_svc.empty())
        hpack::encode(block, "alt-svc", alt_svc);
    h2::put_header_block(st.hdr, st.sid, block, false, s.peer_max_frame);
    st.os = h2::stream::out_state::body;
    st.tx.assign(body);
    st.tx_off = 0;
    st.end_pending = true;
    h2::enqueue(s, st);
    return true;
}

}   // namespace socketley::http::doh
