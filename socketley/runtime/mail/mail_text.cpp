#include "mail_text.h"

#include <unordered_set>

#include "../../shared/search/search.h"
#include "../../shared/search/text.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <utility>
#include <vector>

#include "mail_compose.h"
#include "../../shared/util/ascii.h"

namespace socketley::mail
{

namespace
{

// The ranges of `msg` that are searched as written: all of it but the bodies of parts that are not text or are
// attachments.
std::vector<std::pair<size_t, size_t>> written_ranges(std::string_view msg, const mime::part* root)
{
    std::vector<std::pair<size_t, size_t>> skip;
    const auto walk = [&](const auto& self, const mime::part& p, int depth) -> void {
        if (depth > 32)
            return;
        for (const auto& c : p.children)
            self(self, c, depth + 1);
        if (p.children.empty() && (p.type != "text" || mime::is_attachment(p)) && !p.multipart() && !p.message() &&
            p.body_off + p.body_len <= msg.size())
            skip.emplace_back(p.body_off, p.body_off + p.body_len);
    };
    if (root)
        walk(walk, *root, 0);
    std::sort(skip.begin(), skip.end());
    std::vector<std::pair<size_t, size_t>> out;
    size_t at = 0;
    for (const auto& [b, e] : skip)
    {
        if (b > at)
            out.emplace_back(at, b);
        at = std::max(at, e);
    }
    if (at < msg.size())
        out.emplace_back(at, msg.size());
    return out;
}

// Each text part's text that is no attachment, its transfer encoding and charset undone, given to `take`.
template <typename F>
void decoded_texts(std::string_view msg, const mime::part& p, F&& take, int depth = 0)
{
    if (depth > 32)
        return;
    for (const auto& c : p.children)
        decoded_texts(msg, c, take, depth + 1);
    if (!p.children.empty() || p.type != "text" || mime::is_attachment(p) || p.body_off + p.body_len > msg.size())
        return;
    std::string charset;
    for (const auto& [k, v] : p.params)
        if (socketley::ascii::iequals(k, "charset"))
            charset = v;
    take(mime::to_utf8(mime::decoded_body(msg.substr(p.body_off, p.body_len), p.encoding), charset), p);
}

bool decoded_has(std::string_view msg, const mime::part* root, std::string_view needle)
{
    if (!root)
        return false;
    bool found = false;
    decoded_texts(msg, *root, [&](const std::string& t, const mime::part&) { found = found || contains_ci(t, needle); });
    return found;
}

bool written_has(std::string_view msg, const mime::part* root, size_t from, std::string_view needle)
{
    for (const auto& [b, e] : written_ranges(msg, root))
        if (e > from && contains_ci(msg.substr(std::max(b, from), e - std::max(b, from)), needle))
            return true;
    return false;
}

// Each byte as ascii::lower makes it, looked up rather than compared in the filter's loop.
constexpr auto lower_table = [] {
    std::array<uint8_t, 256> t{};
    for (unsigned c = 0; c < 256; ++c)
        t[c] = static_cast<uint8_t>(c >= 'A' && c <= 'Z' ? c + 32 : c);
    return t;
}();

// A trigram's key, its letters of either case alike.
uint32_t trigram(unsigned char a, unsigned char b, unsigned char c)
{
    using socketley::ascii::lower;
    return static_cast<uint32_t>(static_cast<unsigned char>(lower(static_cast<char>(a)))) << 16 |
           static_cast<uint32_t>(static_cast<unsigned char>(lower(static_cast<char>(b)))) << 8 |
           static_cast<unsigned char>(lower(static_cast<char>(c)));
}

// A trigram's key mixed into the hash its bits are drawn from.
uint64_t mixed(uint32_t key)
{
    uint64_t h = key * 0x9E3779B97F4A7C15ull;
    return h ^ h >> 29;
}

// The bits a trigram of hash `h` sets in a filter of 2^`log` bits, three of them.
template <typename F>
void bits_of(uint64_t h, unsigned log, F&& each)
{
    const uint32_t mask = (1u << log) - 1;
    const uint32_t h1 = static_cast<uint32_t>(h), h2 = static_cast<uint32_t>(h >> 32) | 1;
    for (uint32_t i = 0; i < 3; ++i)
        each((h1 + i * h2) & mask);
}

// 2: the trigrams of the text folded as text::casefold folds it; a filter of 1 rules nothing out and is made again.
constexpr char filter_format = 2;
// Past this many bytes a message's filter says it may hold anything, which a search then reads.
constexpr size_t filter_most_bytes = 1u << 20;

}   // namespace

namespace
{

bool all_ascii(std::string_view s)
{
    // 64 bytes at a time, OR'd into one word and tested once, where a byte loop with an exit stayed a byte loop.
    const char* p = s.data();
    size_t n = s.size();
    for (; n >= 64; p += 64, n -= 64)
    {
        uint64_t w[8];
        std::memcpy(w, p, sizeof w);
        uint64_t any = 0;
        for (const uint64_t x : w)
            any |= x;
        if (any & 0x8080808080808080ull)
            return false;
    }
    unsigned char any = 0;
    for (size_t i = 0; i < n; ++i)
        any |= static_cast<unsigned char>(p[i]);
    return any < 0x80;
}

// `needle` in `hay` with ASCII letters of either case alike, the two compared byte for byte otherwise.
bool contains_ascii_ci(std::string_view hay, std::string_view needle)
{
    // Knuth-Morris-Pratt, so a long needle of a repeated letter costs the haystack's length and not its product.
    const size_t m = needle.size();
    if (m == 0)
        return true;
    if (hay.size() < m)
        return false;
    using socketley::ascii::lower;
    // The needle in lower case and its failure table, on the stack for a needle of the length searches have.
    constexpr size_t on_stack = 64;
    char low_here[on_stack];
    size_t fail_here[on_stack];
    std::string low_heap;
    std::vector<size_t> fail_heap;
    char* low = low_here;
    size_t* fail = fail_here;
    if (m > on_stack)
    {
        low_heap.resize(m);
        fail_heap.resize(m);
        low = low_heap.data();
        fail = fail_heap.data();
    }
    for (size_t i = 0; i < m; ++i)
        low[i] = lower(needle[i]);
    fail[0] = 0;
    for (size_t i = 1, k = 0; i < m; ++i)
    {
        while (k > 0 && low[i] != low[k])
            k = fail[k - 1];
        if (low[i] == low[k])
            ++k;
        fail[i] = k;
    }
    for (size_t i = 0, k = 0; i < hay.size(); ++i)
    {
        const char c = lower(hay[i]);
        while (k > 0 && c != low[k])
            k = fail[k - 1];
        if (c == low[k] && ++k == m)
            return true;
    }
    return false;
}

}   // namespace

bool contains_ci(std::string_view hay, std::string_view needle)
{
    if (all_ascii(needle) && all_ascii(hay))
        return contains_ascii_ci(hay, needle);
    // Either has a letter past ASCII: both folded, then compared as bytes.
    const std::string h = socketley::search::text::casefold(hay), n = socketley::search::text::casefold(needle);
    return std::string_view(h).find(n) != std::string_view::npos;
}

namespace
{

// A word's code points, for the distance below.
std::vector<uint32_t> points_of(std::string_view s)
{
    std::vector<uint32_t> out;
    for (size_t i = 0; i < s.size();)
    {
        const auto b = static_cast<unsigned char>(s[i]);
        const size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 1;
        uint32_t cp = n == 1 ? b : n == 2 ? (b & 0x1fu) : n == 3 ? (b & 0x0fu) : (b & 0x07u);
        for (size_t k = 1; k < n && i + k < s.size(); ++k)
            cp = (cp << 6) | (static_cast<unsigned char>(s[i + k]) & 0x3fu);
        out.push_back(cp);
        i += n;
    }
    return out;
}

// Restricted Damerau-Levenshtein distance (a transposition is one edit), given up past `most`.
uint32_t near(const std::vector<uint32_t>& a, const std::vector<uint32_t>& b, uint32_t most)
{
    const size_t n = a.size(), m = b.size();
    if ((n > m ? n - m : m - n) > most)
        return most + 1;
    std::vector<uint32_t> two((m + 1), 0), one(m + 1), cur(m + 1);
    for (size_t j = 0; j <= m; ++j)
        one[j] = static_cast<uint32_t>(j);
    for (size_t i = 1; i <= n; ++i)
    {
        cur[0] = static_cast<uint32_t>(i);
        uint32_t least = cur[0];
        for (size_t j = 1; j <= m; ++j)
        {
            uint32_t v = std::min({one[j] + 1, cur[j - 1] + 1, one[j - 1] + (a[i - 1] == b[j - 1] ? 0u : 1u)});
            if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                v = std::min(v, two[j - 2] + 1);
            cur[j] = v;
            least = std::min(least, v);
        }
        if (least > most)
            return most + 1;
        two.swap(one);
        one.swap(cur);
    }
    return one[m];
}

}   // namespace

int fuzzy_score(const std::vector<std::string>& texts, std::string_view query)
{
    static const socketley::search::text_cutter cutter;
    std::vector<std::string> wanted;
    cutter.cut(query, [&](const socketley::search::piece& p) {
        if (p.kind == socketley::search::piece_kind::word && !p.lemma.empty())
            wanted.push_back(p.lemma);
    });
    if (wanted.empty())
        return 0;
    std::unordered_set<std::string> words;
    for (const auto& t : texts)
        cutter.cut(t, [&](const socketley::search::piece& p) {
            if (p.kind == socketley::search::piece_kind::word && !p.lemma.empty())
                words.insert(p.lemma);
        });
    uint32_t typos = 0;
    for (const auto& w : wanted)
    {
        if (words.count(w))
            continue;
        const std::vector<uint32_t> a = points_of(w);
        const uint32_t budget = a.size() < 5 ? 0 : a.size() < 9 ? 1 : 2;
        uint32_t best = budget + 1;
        for (const auto& candidate : words)
        {
            const std::vector<uint32_t> b = points_of(candidate);
            if (b.empty())
                continue;
            const uint32_t first = b[0] != a[0] ? 1 : 0;
            if (first > budget)
                continue;
            best = std::min(best, near(a, b, budget - first) + first);
            if (best == 1)
                break;
        }
        if (best > budget)
            return 0;
        typos += best;
    }
    return static_cast<int>(std::max<int64_t>(1, 100 - 25 * static_cast<int64_t>(typos)));
}

namespace
{

// A field body as a search reads it: its folds undone (RFC 5322 2.2.3, a CRLF before white space taken out, the white
// space kept), as Dovecot and Cyrus read SUBJECT, FROM, HEADER... -- "Project Phoenix" in a Subject folded between
// the two words.  The value as it is where it has no fold.
std::string_view unfolded(std::string_view v, std::string& keep)
{
    if (v.find("\r\n") == std::string_view::npos)
        return v;
    keep.clear();
    keep.reserve(v.size());
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i] == '\r' && i + 1 < v.size() && v[i + 1] == '\n')
            ++i;
        else
            keep += v[i];
    return keep;
}

}   // namespace

void header_texts(std::string_view head, std::string_view name, std::vector<std::string>& out)
{
    for (const auto& [n, v] : split_headers(head))
    {
        std::string_view nn = n;
        while (!nn.empty() && (nn.back() == ' ' || nn.back() == '\t'))
            nn.remove_suffix(1);
        if (!name.empty() && !socketley::ascii::iequals(nn, name))
            continue;
        std::string keep;
        const std::string_view u = unfolded(v, keep);
        out.push_back(u.find("=?") != std::string_view::npos ? mime::decode_words(u) : std::string(u));
    }
}

void body_texts(std::string_view msg, const mime::part* root, std::vector<std::string>& out)
{
    if (root)
        decoded_texts(msg, *root, [&](const std::string& t, const mime::part&) { out.push_back(t); });
}

bool header_has(std::string_view head, std::string_view name, std::string_view needle)
{
    for (const auto& [n, v] : split_headers(head))
    {
        std::string_view nn = n;
        while (!nn.empty() && (nn.back() == ' ' || nn.back() == '\t'))
            nn.remove_suffix(1);
        if (!name.empty() && !socketley::ascii::iequals(nn, name))
            continue;
        std::string keep;
        const std::string_view u = unfolded(v, keep);
        if (contains_ci(u, needle) || (u.find("=?") != std::string_view::npos && contains_ci(mime::decode_words(u), needle)))
            return true;
    }
    return false;
}

bool body_has(std::string_view msg, std::string_view head, const mime::part* root, std::string_view needle)
{
    return written_has(msg, root, head.size(), needle) || decoded_has(msg, root, needle);
}

bool text_has(std::string_view msg, std::string_view head, const mime::part* root, std::string_view needle)
{
    return written_has(msg, root, 0, needle) || header_has(head, {}, needle) || decoded_has(msg, root, needle);
}

std::string text_filter(std::string_view msg, std::string_view head, const mime::part* root)
{
    // What a search reads: the message as written, and what differs from it as a client reads it.
    std::vector<std::string> read_as;
    // A header's value also with its folds undone and its encoded words decoded.
    each_header(head, [&](std::string_view, std::string_view v) {
        std::string unfolded;
        if (v.find("\r\n") != std::string_view::npos)
        {
            unfolded.reserve(v.size());
            for (size_t i = 0; i < v.size(); ++i)
                if (v[i] == '\r' && i + 1 < v.size() && v[i + 1] == '\n')
                    ++i;
                else
                    unfolded += v[i];
        }
        if (v.find("=?") != std::string_view::npos)
        {
            read_as.push_back(mime::decode_words(v));
            if (!unfolded.empty())
                read_as.push_back(mime::decode_words(unfolded));
        }
        if (!unfolded.empty())
            read_as.push_back(std::move(unfolded));
        return true;
    });
    // A text part whose decoding changes nothing is read as written already.
    const auto walk = [&](const auto& self, const mime::part& p, int depth) -> void {
        if (depth > 32)
            return;
        for (const auto& c : p.children)
            self(self, c, depth + 1);
        if (!p.children.empty() || p.type != "text" || mime::is_attachment(p) || p.body_off + p.body_len > msg.size())
            return;
        std::string charset;
        for (const auto& [k, v] : p.params)
            if (socketley::ascii::iequals(k, "charset"))
                charset = v;
        const bool plain_bytes = p.encoding.empty() || socketley::ascii::iequals(p.encoding, "7bit") ||
                                 socketley::ascii::iequals(p.encoding, "8bit") ||
                                 socketley::ascii::iequals(p.encoding, "binary");
        const bool plain_charset = charset.empty() || socketley::ascii::iequals(charset, "us-ascii") ||
                                   socketley::ascii::iequals(charset, "utf-8");
        if (!plain_bytes || !plain_charset)
            read_as.push_back(mime::to_utf8(mime::decoded_body(msg.substr(p.body_off, p.body_len), p.encoding), charset));
    };
    if (root)
        walk(walk, *root, 0);
    // Each piece as a search folds it, a piece of ASCII alone as it is (its letters lowered by the trigram).
    std::vector<std::string_view> pieces;
    std::vector<std::string> folded;
    const auto add = [&](std::string_view p) {
        if (all_ascii(p))
            pieces.push_back(p);
        else
            folded.push_back(socketley::search::text::casefold(p));
    };
    for (const auto& [b, e] : written_ranges(msg, root))
        add(msg.substr(b, e - b));
    for (const auto& r : read_as)
        add(r);
    for (const auto& f : folded)
        pieces.push_back(f);
    size_t bytes = 0;
    for (const auto p : pieces)
        bytes += p.size();
    if (bytes > filter_most_bytes)
        return std::string{filter_format, 0};
    // One pass: the 65,536-bit map that counts the different trigrams, and the largest filter, folded down after to
    // the size the count asks for; a bit (h1 + i * h2) & mask of a smaller filter is that bit of the largest, masked.
    constexpr unsigned most_log = 15;
    std::vector<uint64_t> seen(1024, 0);
    std::vector<uint8_t> most(size_t{1} << most_log >> 3, 0);
    // The trigrams met last, one a slot by their whole key: one met again sets no bit that is not set already.
    constexpr unsigned recent_log = 11;
    std::vector<uint32_t> recent(size_t{1} << recent_log, 0);
    for (const auto p : pieces)
    {
        if (p.size() < 3)
            continue;
        // The key rolls: each byte lowered once, by a table, where a trigram of its own lowered all three again.
        const auto low = [](char c) { return static_cast<uint32_t>(lower_table[static_cast<unsigned char>(c)]); };
        uint32_t key = low(p[0]) << 8 | low(p[1]);
        for (size_t i = 2; i < p.size(); ++i)
        {
            key = (key << 8 | low(p[i])) & 0xFFFFFFu;
            const uint64_t h = mixed(key);
            uint32_t& r = recent[h >> (64 - recent_log)];
            if (r == key + 1)
                continue;
            r = key + 1;
            seen[(h >> 6) & 1023] |= uint64_t{1} << (h & 63);
            bits_of(h, most_log, [&](uint32_t bit) { most[bit >> 3] |= static_cast<uint8_t>(1u << (bit & 7)); });
        }
    }
    size_t clear = 0;
    for (const uint64_t w : seen)
        clear += 64 - static_cast<size_t>(__builtin_popcountll(w));
    const double distinct = clear ? -65536.0 * std::log(static_cast<double>(clear) / 65536.0) : 65536.0;
    // Five bits or more for each, between 1,024 and 32,768 of them: a word of eight letters the message does not hold
    // gets through about once in a million.
    unsigned log = 10;
    while (log < most_log && static_cast<double>(size_t{1} << log) < 5 * distinct)
        ++log;
    const size_t n = (size_t{1} << log) >> 3;
    for (size_t half = most.size() / 2; half >= n; half /= 2)
        for (size_t j = 0; j < half; ++j)
            most[j] |= most[half + j];
    std::string out(2 + n, '\0');
    out[0] = filter_format;
    out[1] = static_cast<char>(log);
    std::memcpy(out.data() + 2, most.data(), n);
    return out;
}

bool filter_current(std::string_view filter)
{
    return !filter.empty() && filter[0] == filter_format;
}

bool may_hold(std::string_view filter, std::string_view needle)
{
    return may_hold(filter, trigrams_of(needle));
}

std::vector<uint64_t> trigrams_of(std::string_view raw)
{
    const std::string folded = all_ascii(raw) ? std::string(raw) : socketley::search::text::casefold(raw);
    const std::string_view needle = folded;
    std::vector<uint64_t> out;
    for (size_t i = 0; i + 3 <= needle.size(); ++i)
        out.push_back(mixed(trigram(static_cast<unsigned char>(needle[i]), static_cast<unsigned char>(needle[i + 1]),
                                    static_cast<unsigned char>(needle[i + 2]))));
    return out;
}

bool may_hold(std::string_view filter, const std::vector<uint64_t>& grams)
{
    if (grams.empty() || filter.size() < 2 || filter[0] != filter_format)
        return true;
    const auto log = static_cast<unsigned>(static_cast<unsigned char>(filter[1]));
    if (log < 10 || log > 15 || filter.size() != 2 + ((size_t{1} << log) >> 3))
        return true;
    const auto* bits = reinterpret_cast<const unsigned char*>(filter.data() + 2);
    for (const uint64_t h : grams)
    {
        bool all = true;
        bits_of(h, log, [&](uint32_t bit) { all = all && (bits[bit >> 3] & (1u << (bit & 7))); });
        if (!all)
            return false;
    }
    return true;
}

void each_text(std::string_view msg, const mime::part& root,
               const std::function<void(const std::string& text, const mime::part& part)>& take)
{
    decoded_texts(msg, root, take);
}

kept_fields kept_of(std::string_view msg, const mime::part* root)
{
    kept_fields k;
    const std::string_view head = header_block(msg);
    k.head = std::string(head);
    bool first = true;
    for (const auto& [b, e] : written_ranges(msg, root))
    {
        const size_t from = std::max(b, head.size());
        if (e <= from)
            continue;
        if (!first || from != head.size())
            k.rest += '\0';
        first = false;
        k.rest.append(msg.substr(from, e - from));
    }
    for (const auto& [n, v] : split_headers(head))
        if (v.find("=?") != std::string_view::npos)
        {
            std::string keep;
            k.decoded_headers.append(mime::decode_words(unfolded(v, keep))).append("\n");
        }
    if (root)
    {
        bool any = false;
        decoded_texts(msg, *root, [&](const std::string& t, const mime::part&) {
            if (any)
                k.body += '\0';
            any = true;
            k.body += t;
        });
    }
    return k;
}

message_text message_text::kept(std::string_view head, std::string_view rest, std::string_view body)
{
    message_text t;
    t.m_head = head;
    t.m_rest = rest;
    t.m_body = body;
    t.m_kept = true;
    return t;
}

bool message_text::header_has(std::string_view name, std::string_view needle) const
{
    return mail::header_has(m_head, name, needle);
}

bool message_text::body_has(std::string_view needle) const
{
    if (!m_kept)
        return mail::body_has(m_msg, m_head, m_root, needle);
    return contains_ci(m_rest, needle) || contains_ci(m_body, needle);
}

bool message_text::text_has(std::string_view needle) const
{
    if (!m_kept)
        return mail::text_has(m_msg, m_head, m_root, needle);
    if (contains_ci(m_head, needle) || contains_ci(m_rest, needle))
        return true;
    // Where the rest goes on from the header, a needle may stand across the two.
    if (needle.size() > 1 && !m_rest.empty() && m_rest.front() != '\0')
    {
        const size_t n = needle.size() - 1;
        std::string seam(m_head.substr(m_head.size() - std::min(n, m_head.size())));
        seam.append(m_rest.substr(0, std::min(n, m_rest.size())));
        if (contains_ci(seam, needle))
            return true;
    }
    return mail::header_has(m_head, {}, needle) || contains_ci(m_body, needle);
}

void message_text::header_texts(std::string_view name, std::vector<std::string>& out) const
{
    mail::header_texts(m_head, name, out);
}

void message_text::body_texts(std::vector<std::string>& out) const
{
    if (!m_kept)
        return mail::body_texts(m_msg, m_root, out);
    if (m_body.empty())
        return;
    for (size_t at = 0;;)
    {
        const size_t nul = m_body.find('\0', at);
        out.emplace_back(m_body.substr(at, nul == std::string_view::npos ? std::string_view::npos : nul - at));
        if (nul == std::string_view::npos)
            break;
        at = nul + 1;
    }
}

namespace
{

std::string hex_of(uint64_t h)
{
    char b[17];
    std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(h));
    return b;
}

json::jvalue str(std::string s)
{
    json::jvalue v;
    v.k = json::jvalue::kind::string;
    v.s = std::move(s);
    return v;
}

}   // namespace

std::shared_ptr<const search::index_settings> kept_settings()
{
    static const auto s = [] {
        auto x = std::make_shared<search::index_settings>();
        // FUZZY forgives typos and no more: a word is no start of a longer one.
        x->prefix_search = false;
        x->roles.words = std::vector<std::string>{"head", "dh", "body"};
        x->roles.facets = std::vector<std::string>{};
        // No trigram postings: a needle's stretches between separators find its candidates through the runs.
        x->roles.grams = {};
        x->roles.runs = {"head", "rest", "dh", "body", "seam", "subject", "from", "to", "cc", "bcc"};
        // FUZZY asks only whether a word stands in a field, so a word keeps one position per field.
        x->roles.positions = false;
        // A message whose kept text passes 8 MiB is indexed whole and its text read from the bucket when a check needs it.
        x->roles.doc_limit = 8u << 20;
        return x;
    }();
    return s;
}

json::jvalue kept_document(uint64_t hash, std::string_view msg)
{
    const mime::part root = mime::parse(msg);
    kept_fields k = kept_of(msg, &root);
    json::jvalue d;
    d.k = json::jvalue::kind::object;
    d.members.emplace_back("id", str(hex_of(hash)));
    d.members.emplace_back("head", str(std::move(k.head)));
    d.members.emplace_back("rest", str(std::move(k.rest)));
    d.members.emplace_back("dh", str(std::move(k.decoded_headers)));
    d.members.emplace_back("body", str(std::move(k.body)));
    // Where the rest goes on from the header, the bytes on either side of where they meet, at least two and the whole
    // run each side ends in, so a string standing across them has its trigrams and its run in the index too.
    const std::string h = d.members[1].second.s;
    std::string seam;
    if (const std::string& r = d.members[2].second.s; !r.empty() && r.front() != '\0')
    {
        size_t back = 0, ahead = 0;
        while (back < h.size() && search::run_byte(static_cast<unsigned char>(h[h.size() - 1 - back])))
            ++back;
        while (ahead < r.size() && search::run_byte(static_cast<unsigned char>(r[ahead])))
            ++ahead;
        back = std::min(std::max<size_t>(back, 2), h.size());
        seam = h.substr(h.size() - back) + r.substr(0, std::max<size_t>(ahead, 2));
    }
    if (!seam.empty())
        d.members.emplace_back("seam", str(std::move(seam)));
    // The values of the headers IMAP searches by name, as written and decoded, a line each, so such a search is
    // answered by their runs.
    static constexpr std::string_view named[] = {"subject", "from", "to", "cc", "bcc"};
    std::string values[std::size(named)];
    for (const auto& [n, v] : split_headers(h))
    {
        std::string_view nn = n;
        while (!nn.empty() && (nn.back() == ' ' || nn.back() == '\t'))
            nn.remove_suffix(1);
        for (size_t i = 0; i < std::size(named); ++i)
            if (socketley::ascii::iequals(nn, named[i]))
            {
                std::string keep;
                const std::string_view u = unfolded(v, keep);
                values[i].append(u).append("\n");
                if (u.find("=?") != std::string_view::npos)
                    values[i].append(mime::decode_words(u)).append("\n");
            }
    }
    for (size_t i = 0; i < std::size(named); ++i)
        if (!values[i].empty())
            d.members.emplace_back(std::string(named[i]), str(std::move(values[i])));
    // A text part as written that decoding leaves as it was is kept once, as the body, the rest said to be the same:
    // the text, its runs and its trigrams are not held twice.
    if (d.members[2].second.s == d.members[4].second.s)
    {
        d.members[2].second.s.clear();
        d.members.emplace_back("rest_is_body", json::jvalue{});
        d.members.back().second.k = json::jvalue::kind::boolean;
        d.members.back().second.b = true;
    }
    return d;
}

bool kept_head(std::string_view json_text, std::string& head)
{
    // The header is the member after the id, so its string is read alone, up to the quote no backslash escapes.
    constexpr std::string_view mark = "\"head\":\"";
    const size_t at = json_text.substr(0, 64).find(mark);
    if (at == std::string_view::npos)
        return false;
    const size_t open = at + mark.size() - 1;
    size_t close = open + 1;
    for (; close < json_text.size(); ++close)
    {
        if (json_text[close] == '\\')
            ++close;
        else if (json_text[close] == '"')
            break;
    }
    if (close >= json_text.size())
        return false;
    std::string one = "[";
    one.append(json_text.substr(open, close - open + 1)).append("]");
    json::json_policy p;
    p.check_utf8 = false;
    json::jvalue v;
    if (!json::json_reader(one, p).document(v) || v.items.size() != 1 || v.items[0].k != json::jvalue::kind::string)
        return false;
    head = std::move(v.items[0].s);
    return true;
}

bool kept_doc::read(std::string_view json_text)
{
    json::json_policy p;
    p.check_utf8 = false;
    if (json_text.empty() || !json::json_reader(json_text, p).document(doc))
        return false;
    bool same = false;
    for (const auto& [n, v] : doc.members)
        if (n == "_cut")
            return false;
        else if (n == "head")
            head = v.s;
        else if (n == "rest")
            rest = v.s;
        else if (n == "body")
            body = v.s;
        else if (n == "rest_is_body")
            same = v.k == json::jvalue::kind::boolean && v.b;
    if (same)
        rest = body;
    return true;
}

search::bitmap fuzzy_candidates(const search::view& v, std::string_view query, const std::vector<std::string>& fields)
{
    search::bitmap out = v.live;
    std::vector<search::piece> pieces;
    v.cutter->cut_into(query, pieces);
    for (const search::piece& p : pieces)
    {
        if (p.kind != search::piece_kind::word || p.lemma.empty() || out.empty())
            continue;
        search::search_request r;
        r.q = std::string(query.substr(p.start, p.len));
        r.limit = 0;
        r.strategy = search::matching::all;
        r.search_on = fields;
        search::search_result res;
        search::search_error err;
        if (!search::run_search(v, r, res, err, "mail"))
            return v.live;
        out &= res.candidates;
    }
    return out;
}

bool fuzzy_typos(const search::view& v, std::string_view query, const std::vector<std::string>& fields,
                 search::bitmap& docs, std::vector<uint8_t>& typos, search::bitmap& unsure)
{
    constexpr uint8_t none = 255;
    docs.clear();
    typos.clear();
    std::vector<std::string> wanted;
    v.cutter->cut(query, [&](const search::piece& p) {
        if (p.kind == search::piece_kind::word && !p.lemma.empty())
            wanted.push_back(p.lemma);
    });
    // A word near the longest the index keeps may be within reach of one it left out.
    for (const auto& w : wanted)
        if (w.size() > 240)
            return false;
    if (wanted.empty() || v.live.empty())
        return true;
    std::vector<uint16_t> fids;
    for (const auto& f : fields)
        if (const int id = v.fields->find(f); id >= 0)
            fids.push_back(static_cast<uint16_t>(id));
    for (size_t i = 0; i < v.segs.size(); ++i)
    {
        const search::segment& s = *v.segs[i];
        if (!s.has_runs)
            unsure |= s.all() - *v.deleted[i];
        else if (!s.cut.empty())
            unsure |= search::bitmap::from_sorted(s.cut) - *v.deleted[i];
    }
    // Per ordinal, the typos the words so far spent, and those of the word now walked.
    const size_t n = static_cast<size_t>(v.live.max()) + 1;
    typos.assign(n, 0);
    std::vector<uint8_t> cur;
    std::vector<std::pair<const std::string*, uint32_t>> found;
    for (size_t wi = 0; wi < wanted.size(); ++wi)
    {
        const std::vector<uint32_t> a = points_of(wanted[wi]);
        const uint32_t budget = a.size() < 5 ? 0 : a.size() < 9 ? 1 : 2;
        cur.assign(n, none);
        for (size_t i = 0; i < v.segs.size(); ++i)
        {
            const search::segment& s = *v.segs[i];
            if (!s.has_runs)
                continue;
            found.clear();
            search::typo_walk_segment(s, a, budget, false, found);
            for (const auto& [word, dist] : found)
            {
                const auto b0 = static_cast<unsigned char>((*word)[0]);
                // A first code point other than the word's spends a typo, as fuzzy_score() counts it.
                const uint32_t t = dist + (points_of(std::string_view(*word).substr(0, b0 < 0x80 ? 1 : 4))[0] != a[0]);
                const auto k = static_cast<size_t>(word - s.words.data());
                const search::segment::posting pv = s.posting_of(k);
                for (size_t e = 0; e < pv.docs.size(); ++e)
                {
                    const search::ordinal o = pv.docs[e];
                    if (o >= n || cur[o] <= t)
                        continue;
                    // An occurrence counts where one of its positions is in a field asked for.
                    bool in = false;
                    for (const uint32_t* q = pv.pos_begin(e); q != pv.pos_end(e) && !in; ++q)
                        in = std::find(fids.begin(), fids.end(), search::pos_fid(*q)) != fids.end();
                    if (in && !v.deleted[i]->contains(o))
                        cur[o] = static_cast<uint8_t>(t);
                }
            }
        }
        for (size_t o = 0; o < n; ++o)
            typos[o] = cur[o] == none || typos[o] == none ? none : static_cast<uint8_t>(std::min(254, typos[o] + cur[o]));
    }
    std::vector<search::ordinal> in;
    for (size_t o = 0; o < n; ++o)
        if (typos[o] != none)
            in.push_back(static_cast<search::ordinal>(o));
    docs = search::bitmap::from_sorted(in);
    return true;
}

const std::vector<std::string>& fuzzy_fields(std::string_view key)
{
    static const std::vector<std::string> head{"head", "dh"}, body{"body"}, all{"head", "dh", "body"};
    return key == "BODY" ? body : key == "TEXT" ? all : head;
}

}   // namespace socketley::mail
