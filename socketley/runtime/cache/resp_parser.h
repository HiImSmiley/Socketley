#pragma once
#include <string>
#include <string_view>
#include <vector>
#include <cstdint>
#include <cstring>
#include <charconv>

#include "../../shared/util/string_fill.h"

// RESP2 protocol encoder/decoder for Redis compatibility
// Auto-detect: first byte '*' = RESP mode, else plaintext

namespace resp {

// Safety limits to prevent resource exhaustion
constexpr int RESP_MAX_ARRAY_SIZE = 1024;
// The most elements one command may have at all, Redis's own bound; past RESP_MAX_ARRAY_SIZE they live on the heap.
constexpr int RESP_MAX_ARRAY_HARD = 1024 * 1024;

// ─── Room for one command's arguments, without the zeroing ──────────────────
// `std::string_view args[RESP_MAX_ARRAY_SIZE]` reads as a bare stack array and
// is not one: string_view has a default constructor, so declaring it
// default-constructs all 1024 of them -- sixteen kilobytes memset to use the
// first thirty-two bytes.
//
// Measured on a cache worker serving GETs one at a time, which is what a client
// without pipelining is: that memset was 3.31 per cent of its CPU, the largest
// userspace item in the profile.  With 32 commands in flight the same zeroing
// is spread over 32 of them and reads as 1.54 per cent, which is how it stayed
// unnoticed -- the earlier comment at the declaration said "16 KiB of stack,
// uninitialised", and it was neither.
//
// The parser fills `argc` of these and nothing reads past it, so they do not
// need to begin as anything.
union arg_slots
{
    std::string_view v[RESP_MAX_ARRAY_SIZE];
    arg_slots()  noexcept {}   // constructs nothing, deliberately
    ~arg_slots() noexcept {}   // and a string_view has nothing to destroy
};
// The default, and no longer the only value: a runtime passes its own, derived
// from --read-buffer.  Kept here because the decoders are free functions that a
// fuzz target calls with no runtime to ask.
constexpr int RESP_MAX_BULK_LEN = 512 * 1024; // 512 KB

// Fast \r\n scanner using memchr for the first byte, which beats a two-byte
// search on short buffers because memchr is SIMD-optimised.
inline const char* find_crlf(const char* data, size_t len) noexcept
{
    const char* end = data + len;
    while (true)
    {
        const char* p = static_cast<const char*>(std::memchr(data, '\r', static_cast<size_t>(end - data)));
        if (__builtin_expect(!p || p + 1 >= end, 0))
            return nullptr;
        if (__builtin_expect(p[1] == '\n', 1))
            return p;
        data = p + 1;
    }
}

// ─── Pre-computed constant responses (SSO-friendly, <= 22 bytes) ───
// These are used by inline fast-paths to avoid any encode overhead.
static constexpr const char RESP_OK[]     = "+OK\r\n";
static constexpr const char RESP_NULL[]   = "$-1\r\n";
static constexpr const char RESP_PONG[]   = "+PONG\r\n";
static constexpr const char RESP_ZERO[]   = ":0\r\n";
static constexpr const char RESP_ONE[]    = ":1\r\n";
static constexpr const char RESP_NEG1[]   = ":-1\r\n";
static constexpr const char RESP_NEG2[]   = ":-2\r\n";

// ─── Zero-allocation encoding (appends directly to caller's buffer) ───

inline void encode_ok_into(std::string& buf)
{
    buf.append(RESP_OK, 5);
}

inline void encode_null_into(std::string& buf)
{
    buf.append(RESP_NULL, 5);
}

// One line whatever the text holds, since an error or a status can carry a client's key, and a CR or LF in it would
// end the reply there and make the rest read as replies of their own.
inline void append_one_line(std::string& buf, std::string_view msg)
{
    const size_t at = buf.size();
    buf.append(msg.data(), msg.size());
    if (msg.find_first_of("\r\n") != std::string_view::npos)
        for (size_t i = at; i < buf.size(); ++i)
            if (buf[i] == '\r' || buf[i] == '\n')
                buf[i] = ' ';
}

inline void encode_error_into(std::string& buf, std::string_view msg)
{
    buf.append("-ERR ", 5);
    append_one_line(buf, msg);
    buf.append("\r\n", 2);
}

// MOVED and CROSSSLOT are built here, where the code is the caller's, because
// a client matches the first word of an error reply and `-ERR MOVED ...` is an
// unknown error rather than a redirect.
inline void encode_error_code_into(std::string& buf, std::string_view msg)
{
    buf += '-';
    append_one_line(buf, msg);
    buf.append("\r\n", 2);
}

inline void encode_simple_into(std::string& buf, std::string_view msg)
{
    buf += '+';
    append_one_line(buf, msg);
    buf.append("\r\n", 2);
}

inline void encode_integer_into(std::string& buf, int64_t n)
{
    // Fast-path for common small integers (avoids to_chars entirely)
    if (__builtin_expect(n >= -2 && n <= 1, 1))
    {
        switch (n)
        {
            case 0:  buf.append(RESP_ZERO, 4); return;
            case 1:  buf.append(RESP_ONE, 4); return;
            case -1: buf.append(RESP_NEG1, 5); return;
            case -2: buf.append(RESP_NEG2, 5); return;
        }
    }
    // Built whole and appended once, since each append is a capacity check and a call.
    char tmp[24];
    tmp[0] = ':';
    char* end = std::to_chars(tmp + 1, tmp + sizeof(tmp) - 2, n).ptr;
    end[0] = '\r';
    end[1] = '\n';
    buf.append(tmp, static_cast<size_t>(end + 2 - tmp));
}

inline void encode_bulk_into(std::string& buf, std::string_view str)
{
    size_t sz = str.size();
    // A value that lives in the buffer itself would move when it grows, so only one from elsewhere is written in place.
    const bool apart = reinterpret_cast<uintptr_t>(str.data()) - reinterpret_cast<uintptr_t>(buf.data()) >= buf.capacity();
    if (__builtin_expect(apart, 1))
    {
        // Header, value and end written in place behind one growth check, which three appends made three times.
        char hdr[24];
        hdr[0] = '$';
        size_t hn = 2;
        if (__builtin_expect(sz <= 9, 1))
            hdr[1] = static_cast<char>('0' + sz);
        else
            hn = static_cast<size_t>(std::to_chars(hdr + 1, hdr + sizeof(hdr) - 2, sz).ptr - hdr);
        hdr[hn] = '\r';
        hdr[hn + 1] = '\n';
        hn += 2;
        const size_t at = buf.size();
        socketley::string_fill(buf, at + hn + sz + 2, [&](char* p, size_t n) {
            if (hn == 4)
                std::memcpy(p + at, hdr, 4);
            else
                std::memcpy(p + at, hdr, hn);
            if (sz) std::memcpy(p + at + hn, str.data(), sz);
            p[n - 2] = '\r';
            p[n - 1] = '\n';
            return n;
        });
        return;
    }
    if (sz <= 9)
    {
        char hdr[4] = { '$', static_cast<char>('0' + sz), '\r', '\n' };
        buf.append(hdr, 4);
        buf.append(str.data(), sz);
        buf.append("\r\n", 2);
        return;
    }
    char tmp[24];
    auto [end, ec] = std::to_chars(tmp, tmp + sizeof(tmp), sz);
    buf += '$';
    buf.append(tmp, static_cast<size_t>(end - tmp));
    buf.append("\r\n", 2);
    buf.append(str.data(), sz);
    buf.append("\r\n", 2);
}

inline void encode_array_header_into(std::string& buf, int n)
{
    // Fast-path for single-digit array sizes (0-9)
    if (__builtin_expect(n >= 0 && n <= 9, 1))
    {
        char hdr[4] = { '*', static_cast<char>('0' + n), '\r', '\n' };
        buf.append(hdr, 4);
        return;
    }
    char tmp[16];
    auto [end, ec] = std::to_chars(tmp, tmp + sizeof(tmp), n);
    buf += '*';
    buf.append(tmp, static_cast<size_t>(end - tmp));
    buf.append("\r\n", 2);
}

// ─── Allocating encoding (kept for use in execute() / tests) ───

inline std::string encode_ok()
{
    return "+OK\r\n";
}

inline std::string encode_error(std::string_view msg)
{
    std::string out;
    out.reserve(5 + msg.size());
    out += "-ERR ";
    out.append(msg.data(), msg.size());
    out += "\r\n";
    return out;
}

inline std::string encode_integer(int64_t n)
{
    std::string out = ":";
    out += std::to_string(n);
    out += "\r\n";
    return out;
}

inline std::string encode_bulk(std::string_view str)
{
    std::string out = "$";
    out += std::to_string(str.size());
    out += "\r\n";
    out.append(str.data(), str.size());
    out += "\r\n";
    return out;
}

inline std::string encode_null()
{
    return "$-1\r\n";
}

inline std::string encode_array_header(int n)
{
    std::string out = "*";
    out += std::to_string(n);
    out += "\r\n";
    return out;
}

inline std::string encode_simple(std::string_view msg)
{
    std::string out = "+";
    out.append(msg.data(), msg.size());
    out += "\r\n";
    return out;
}

// ─── Decoding ───

// too_many_args is separated from error because the two need different words:
// one says the stream is no longer framed, the other says this command had
// more arguments than we accept and the next one would have been fine.  A
// client told "protocol error" for an over-long DEL reconnects and sends it
// again.
//
// value_too_large is the second of those and was left on the error path for as
// long as the first one was fixed: the bulk-length cap refused a perfectly
// framed `SET key <600 KB>` as a protocol error, so the client concluded its
// own framing was broken, reconnected, and sent the same oversized value
// again.  The declared length parsed cleanly -- it was simply larger than this
// build accepts, and the words have to say which of those two it was.
// inline_quoted: an inline line with quotes, whose words parse_inline_quoted() decodes into strings of their own, since
// an escape cannot be a view of the bytes it came in; `consumed` covers the line.
enum class parse_result { ok, incomplete, error, too_many_args, value_too_large, inline_quoted };

// Redis's bound on a line: an inline command, or an array's or a bulk's count, longer than this without its end is
// refused rather than waited for.
inline constexpr size_t RESP_INLINE_MAX = 64 * 1024;

// The words of an inline line, split as Redis splits them: blanks between words, and quotes only where the line has
// none -- a quoted line is parse_inline_quoted()'s.  `emit` takes each word; answers inline_quoted, or ok.
template <typename Emit>
inline parse_result split_inline_plain(const char* p, const char* end, Emit&& emit)
{
    if (std::memchr(p, '"', static_cast<size_t>(end - p)) || std::memchr(p, '\'', static_cast<size_t>(end - p)))
        return parse_result::inline_quoted;
    const auto blank = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    while (p < end)
    {
        while (p < end && blank(*p)) ++p;
        if (p >= end) break;
        const char* w = p;
        while (p < end && !blank(*p)) ++p;
        if (!emit(std::string_view(w, static_cast<size_t>(p - w)))) return parse_result::too_many_args;
    }
    return parse_result::ok;
}

// A quoted inline line's words, decoded as Redis decodes them: in double quotes \xHH, \n, \r, \t, \b, \a and a
// backslash before anything else is that thing; in single quotes only \' is an escape; a closing quote must end its
// word.  False for an unbalanced line, which Redis refuses.
inline bool parse_inline_quoted(std::string_view line, std::vector<std::string>& out)
{
    out.clear();
    const char* p = line.data();
    const char* const end = p + line.size();
    const auto hex = [](char c) -> int {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    };
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'; };
    for (;;)
    {
        while (p < end && space(*p)) ++p;
        if (p >= end) return true;
        std::string cur;
        bool dq = false, sq = false;
        for (;;)
        {
            if (dq)
            {
                if (p >= end) return false;
                if (*p == '\\' && p + 3 < end && p[1] == 'x' && hex(p[2]) >= 0 && hex(p[3]) >= 0)
                {
                    cur.push_back(static_cast<char>(hex(p[2]) * 16 + hex(p[3])));
                    p += 4;
                    continue;
                }
                if (*p == '\\' && p + 1 < end)
                {
                    const char c = p[1];
                    cur.push_back(c == 'n' ? '\n' : c == 'r' ? '\r' : c == 't' ? '\t' : c == 'b' ? '\b' : c == 'a' ? '\a' : c);
                    p += 2;
                    continue;
                }
                if (*p == '"')
                {
                    ++p;
                    if (p < end && !space(*p)) return false;
                    break;
                }
                cur.push_back(*p++);
            }
            else if (sq)
            {
                if (p >= end) return false;
                if (*p == '\\' && p + 1 < end && p[1] == '\'')
                {
                    cur.push_back('\'');
                    p += 2;
                    continue;
                }
                if (*p == '\'')
                {
                    ++p;
                    if (p < end && !space(*p)) return false;
                    break;
                }
                cur.push_back(*p++);
            }
            else
            {
                if (p >= end || space(*p)) break;
                if (*p == '"') dq = true;
                else if (*p == '\'') sq = true;
                else cur.push_back(*p);
                ++p;
            }
        }
        out.push_back(std::move(cur));
    }
}

// Parse a single RESP message from a partial buffer, filling `args` and
// setting `consumed` to how many bytes were taken.
// `max_bulk` defaults to what the constant was, which keeps every caller that
// has no runtime to ask -- the unit tests and the fuzz target -- compiling and
// testing the same limit they always did.
// The bytes of the blank lines in front of a command, which Redis skips: redis-cli --pipe puts one before its last ECHO.
inline size_t blank_lines(std::string_view buf) noexcept
{
    size_t i = 0;
    for (;;)
    {
        size_t j = i;
        while (j < buf.size() && buf[j] == ' ')
            ++j;
        if (j + 1 >= buf.size() || buf[j] != '\r' || buf[j + 1] != '\n')
            return i;
        i = j + 2;
    }
}

inline parse_result parse_message(std::string_view buf, std::vector<std::string>& args,
                                  size_t& consumed, int max_bulk = RESP_MAX_BULK_LEN)
{
    args.clear();
    consumed = 0;

    const char* data = buf.data();
    size_t sz = buf.size();

    if (__builtin_expect(sz == 0, 0))
        return parse_result::incomplete;

    if (const size_t blank = (buf[0] == ' ' || buf[0] == '\r') ? blank_lines(buf) : 0; blank > 0)
    {
        const parse_result r = parse_message(buf.substr(blank), args, consumed, max_bulk);
        if (r == parse_result::ok || r == parse_result::inline_quoted)
            consumed += blank;
        return r;
    }

    if (__builtin_expect(data[0] != '*', 0))
    {
        // Inline command format: "COMMAND arg1 arg2\r\n", ended by a newline with or without its \r, as Redis ends it.
        const char* nl = static_cast<const char*>(std::memchr(data, '\n', sz));
        if (!nl)
            return parse_result::incomplete;
        const char* end = (nl > data && nl[-1] == '\r') ? nl - 1 : nl;
        consumed = static_cast<size_t>(nl - data) + 1;
        const parse_result r = split_inline_plain(data, end, [&](std::string_view w) {
            args.emplace_back(w);
            return true;
        });
        if (r != parse_result::ok)
            args.clear();
        return r;
    }

    const char* crlf = find_crlf(data + 1, sz - 1);
    if (__builtin_expect(!crlf, 0))
        return parse_result::incomplete;

    int64_t count = 0;
    // Digits and then the CRLF, nothing between: `*3x\r\n` read as three.
    auto [ptr, ec] = std::from_chars(data + 1, crlf, count);
    if (ec != std::errc{} || ptr != crlf || count > RESP_MAX_ARRAY_HARD)
        return parse_result::error;
    // An empty or negative count is no command at all, which Redis passes over.
    if (count <= 0)
    {
        consumed = static_cast<size_t>(crlf - data) + 2;
        return parse_result::ok;
    }

    size_t offset = static_cast<size_t>(crlf - data) + 2;

    for (int i = 0; i < count; i++)
    {
        if (offset >= sz)
            return parse_result::incomplete;

        if (data[offset] != '$')
            return parse_result::error;

        const char* end_crlf = find_crlf(data + offset + 1, sz - offset - 1);
        if (!end_crlf)
            return parse_result::incomplete;

        int len = 0;
        auto [p2, e2] = std::from_chars(data + offset + 1, end_crlf, len);
        // Split, because only the first of these means the stream is lost.
        if (e2 != std::errc{} || p2 != end_crlf || len < 0)
        {
            if (e2 == std::errc::result_out_of_range && p2 == end_crlf && data[offset + 1] >= '0' && data[offset + 1] <= '9')
                return parse_result::value_too_large;
            return parse_result::error;
        }
        if (len > max_bulk)
            return parse_result::value_too_large;

        offset = static_cast<size_t>(end_crlf - data) + 2;

        if (offset + static_cast<size_t>(len) + 2 > sz)
            return parse_result::incomplete;

        // The two bytes after the payload are the frame terminator, not
        // padding: accepting anything there lets a lying length shift every
        // later frame boundary (see test: trailing CRLF is part of the frame).
        if (data[offset + static_cast<size_t>(len)] != '\r' ||
            data[offset + static_cast<size_t>(len) + 1] != '\n')
            return parse_result::error;

        args.emplace_back(data + offset, static_cast<size_t>(len));
        offset += static_cast<size_t>(len) + 2;
    }

    consumed = offset;
    return parse_result::ok;
}

// What Redis says, after "Protocol error: ", about the bytes at the front of `buf`: called when a parse failed, and when
// one is still incomplete past RESP_INLINE_MAX, where it is empty while nothing is wrong yet.
inline std::string protocol_error_text(std::string_view buf, int max_bulk = RESP_MAX_BULK_LEN)
{
    size_t i = 0;
    while (i < buf.size() && (buf[i] == ' ' || buf[i] == '\r' || buf[i] == '\n')) ++i;
    buf = buf.substr(i);
    if (buf.empty()) return {};
    if (buf[0] != '*')
    {
        const size_t nl = buf.find('\n');
        if (nl == std::string_view::npos) return buf.size() > RESP_INLINE_MAX ? "too big inline request" : "";
        std::vector<std::string> words;
        return parse_inline_quoted(buf.substr(0, nl), words) ? "" : "unbalanced quotes in request";
    }
    size_t nl = buf.find("\r\n", 1);
    if (nl == std::string_view::npos) return buf.size() > RESP_INLINE_MAX ? "too big mbulk count string" : "";
    int64_t count = 0;
    auto [cp, ce] = std::from_chars(buf.data() + 1, buf.data() + nl, count);
    if (ce != std::errc{} || cp != buf.data() + nl || count > RESP_MAX_ARRAY_HARD) return "invalid multibulk length";
    size_t pos = nl + 2;
    for (int64_t k = 0; k < count; ++k)
    {
        if (pos >= buf.size()) return {};
        if (buf[pos] != '$') return std::string("expected '$', got '") + buf[pos] + "'";
        nl = buf.find("\r\n", pos + 1);
        if (nl == std::string_view::npos) return buf.size() - pos > RESP_INLINE_MAX ? "too big bulk count string" : "";
        int64_t len = 0;
        auto [lp, le] = std::from_chars(buf.data() + pos + 1, buf.data() + nl, len);
        if (le != std::errc{} || lp != buf.data() + nl || len < 0 || len > max_bulk) return "invalid bulk length";
        pos = nl + 2 + static_cast<size_t>(len);
        if (pos + 2 > buf.size()) return {};
        if (buf[pos] != '\r' || buf[pos + 1] != '\n') return "expected '\\r\\n'";
        pos += 2;
    }
    return {};
}

// Zero-allocation RESP parser filling string_views into buf, safe in a tight
// loop, with args[] needing room for max_args entries.
inline parse_result parse_message_views(std::string_view buf,
    std::string_view* args, int max_args, int& argc, size_t& consumed,
    int max_bulk = RESP_MAX_BULK_LEN)
{
    argc = 0;
    consumed = 0;

    const char* data = buf.data();
    size_t sz = buf.size();

    if (__builtin_expect(sz == 0, 0))
        return parse_result::incomplete;

    if (const size_t blank = (buf[0] == ' ' || buf[0] == '\r') ? blank_lines(buf) : 0; blank > 0)
    {
        const parse_result r = parse_message_views(buf.substr(blank), args, max_args, argc, consumed, max_bulk);
        if (r == parse_result::ok || r == parse_result::inline_quoted)
            consumed += blank;
        return r;
    }

    if (__builtin_expect(data[0] != '*', 0))
    {
        // Inline command format: "COMMAND arg1 arg2\r\n", ended by a newline with or without its \r, as Redis ends it.
        // More words than there is room for is a refusal, as the array form of the same command answers, and not a
        // command run short.
        const char* nl = static_cast<const char*>(std::memchr(data, '\n', sz));
        if (!nl)
            return parse_result::incomplete;
        const char* end = (nl > data && nl[-1] == '\r') ? nl - 1 : nl;
        int count = 0;
        const parse_result r = split_inline_plain(data, end, [&](std::string_view w) {
            if (count >= max_args) return false;
            args[count++] = w;
            return true;
        });
        consumed = static_cast<size_t>(nl - data) + 1;
        if (r != parse_result::ok)
            return r;
        argc = count;
        return parse_result::ok;
    }

    int count = 0;
    size_t offset;

    // Fast-path: single-digit array count "*N\r\n" (covers 1-9 args — the common case)
    if (__builtin_expect(sz >= 4 && data[1] >= '1' && data[1] <= '9' && data[2] == '\r' && data[3] == '\n', 1))
    {
        count = data[1] - '0';
        offset = 4;
    }
    else
    {
        const char* crlf = find_crlf(data + 1, sz - 1);
        if (__builtin_expect(!crlf, 0))
            return parse_result::incomplete;

        int64_t wide = 0;
        auto [ptr, ec] = std::from_chars(data + 1, crlf, wide);
        // Past Redis's bound of 1024*1024 elements, or not a number, is the protocol error Redis answers.
        if (__builtin_expect(ec != std::errc{} || ptr != crlf || wide > RESP_MAX_ARRAY_HARD, 0))
            return parse_result::error;
        offset = static_cast<size_t>(crlf - data) + 2;
        // An empty or negative count is no command at all, which Redis passes over.
        if (__builtin_expect(wide <= 0, 0))
        {
            consumed = offset;
            return parse_result::ok;
        }
        count = static_cast<int>(wide);
    }

    if (__builtin_expect(count > max_args, 0))
        return parse_result::too_many_args;

    for (int i = 0; i < count; i++)
    {
        if (__builtin_expect(offset + 4 > sz, 0))  // minimum: $N\r\n
            return parse_result::incomplete;

        if (__builtin_expect(data[offset] != '$', 0))
            return parse_result::error;

        // Fast path for a length of one to nine digits and its CRLF, read in one pass without a search for the CRLF.
        const char* q = data + offset + 1;
        const char* const lim = data + sz;
        uint32_t ulen = 0;
        const char* const digits = q;
        while (q < lim && q - digits < 10 && static_cast<unsigned char>(*q - '0') < 10)
            ulen = ulen * 10 + static_cast<uint32_t>(*q++ - '0');
        if (__builtin_expect(q > digits && q - digits < 10 && q + 1 < lim && q[0] == '\r' && q[1] == '\n', 1))
        {
            const int len = static_cast<int>(ulen);
            if (__builtin_expect(len > max_bulk, 0))
                return parse_result::value_too_large;
            offset = static_cast<size_t>(q - data) + 2;
            if (__builtin_expect(offset + static_cast<size_t>(len) + 2 > sz, 0))
                return parse_result::incomplete;
            // Frame terminator check — same rule as parse_message above.
            if (__builtin_expect(data[offset + static_cast<size_t>(len)] != '\r' ||
                                 data[offset + static_cast<size_t>(len) + 1] != '\n', 0))
                return parse_result::error;
            args[i] = std::string_view(data + offset, static_cast<size_t>(len));
            offset += static_cast<size_t>(len) + 2;
        }
        else
        {
            // Slow path: multi-digit or negative length
            const char* end_crlf = find_crlf(data + offset + 1, sz - offset - 1);
            if (__builtin_expect(!end_crlf, 0))
                return parse_result::incomplete;

            int len = 0;
            auto [p2, e2] = std::from_chars(data + offset + 1, end_crlf, len);
            if (__builtin_expect(e2 != std::errc{} || p2 != end_crlf || len < 0, 0))
            {
                if (e2 == std::errc::result_out_of_range && p2 == end_crlf && data[offset + 1] >= '0' && data[offset + 1] <= '9')
                    return parse_result::value_too_large;
                return parse_result::error;
            }
            // The same split as the other decoder above; the two paths have to
            // agree or a command's answer would depend on which one read it.
            if (__builtin_expect(len > max_bulk, 0))
                return parse_result::value_too_large;

            offset = static_cast<size_t>(end_crlf - data) + 2;

            if (__builtin_expect(offset + static_cast<size_t>(len) + 2 > sz, 0))
                return parse_result::incomplete;

            // Frame terminator check — same rule as parse_message above.
            if (__builtin_expect(data[offset + static_cast<size_t>(len)] != '\r' ||
                                 data[offset + static_cast<size_t>(len) + 1] != '\n', 0))
                return parse_result::error;

            args[i] = std::string_view(data + offset, static_cast<size_t>(len));
            offset += static_cast<size_t>(len) + 2;
        }
    }

    argc = count;
    consumed = offset;
    return parse_result::ok;
}

} // namespace resp
