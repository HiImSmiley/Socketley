#include "metrics_push.h"

#include <charconv>
#include <cstring>
#include <vector>

#include "metrics_logs.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/util/protobuf_wire.h"
#include "../../shared/util/snappy.h"

namespace socketley::metrics
{

namespace
{

// The most a push opens to, a remote_write's bound.
constexpr size_t max_opened = 32u << 20;

bool name_ok(std::string_view n)
{
    if (n.empty() || n.size() > push_max_name || (n[0] >= '0' && n[0] <= '9'))
        return false;
    for (const char c : n)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    return true;
}

// The labels of a stream as the store keeps them, or empty when they are past the bounds.
std::string stream_labels(const std::vector<std::pair<std::string, std::string>>& pairs)
{
    if (pairs.size() > push_max_labels)
        return {};
    std::vector<std::pair<std::string_view, std::string_view>> v;
    v.reserve(pairs.size());
    for (const auto& [k, x] : pairs)
    {
        if (!name_ok(k))
            return {};
        for (const auto& [k2, x2] : v)
            if (k2 == k)
                return {};
        v.emplace_back(k, x);
    }
    std::string blob = log_stream_labels(std::move(v));
    return blob.size() > push_max_labels_bytes ? std::string() : blob;
}

bool ns_to_ms(std::string_view s, int64_t& ms)
{
    int64_t ns = 0;
    if (s.empty() || std::from_chars(s.data(), s.data() + s.size(), ns).ptr != s.data() + s.size() || ns < 0)
        return false;
    ms = ns / 1'000'000;
    return true;
}

}   // namespace

bool parse_label_string(std::string_view s, std::vector<std::pair<std::string, std::string>>& out)
{
    out.clear();
    size_t i = 0;
    const auto ws = [&] {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t'))
            ++i;
    };
    ws();
    if (i >= s.size() || s[i] != '{')
        return false;
    ++i;
    for (bool first = true;; first = false)
    {
        ws();
        if (i < s.size() && s[i] == '}')
        {
            ++i;
            ws();
            return i == s.size();
        }
        if (!first)
        {
            if (i >= s.size() || s[i] != ',')
                return false;
            ++i;
            ws();
            // A trailing comma before the brace, as some writers leave one.
            if (i < s.size() && s[i] == '}')
                continue;
        }
        const size_t b = i;
        while (i < s.size() && s[i] != '=' && s[i] != ' ' && s[i] != '\t')
            ++i;
        std::string name(s.substr(b, i - b));
        ws();
        if (i >= s.size() || s[i] != '=')
            return false;
        ++i;
        ws();
        if (i >= s.size() || s[i] != '"')
            return false;
        std::string value;
        for (++i;; ++i)
        {
            if (i >= s.size())
                return false;
            const char c = s[i];
            if (c == '"')
                break;
            if (c == '\\' && i + 1 < s.size())
            {
                const char e = s[++i];
                value += e == 'n' ? '\n' : e == 't' ? '\t' : e;
            }
            else
                value += c;
        }
        ++i;
        if (out.size() > push_max_labels)
            return false;
        out.emplace_back(std::move(name), std::move(value));
    }
}

bool decode_loki_push(std::string_view body, bool json, push_counts& n, std::string& why,
                      const std::function<void(std::string_view labels, int64_t ms, std::string_view line)>& each)
{
    // The lines are handed on once the whole body has been read, so one refused stores none and its retry none twice.
    struct pending
    {
        size_t blob;
        int64_t ms;
        std::string_view line;
    };
    std::vector<std::string> blobs;
    std::vector<pending> lines;
    const auto hand_on = [&] {
        for (const pending& l : lines)
            each(blobs[l.blob], l.ms, l.line);
        return true;
    };
    push_counts counted;
    std::vector<std::pair<std::string, std::string>> pairs;
    if (json)
    {
        json::jvalue doc;
        json::json_policy pol;
        if (!json::json_reader(body, pol).document(doc))
            return why = "the body is no JSON push: {\"streams\":[...]}", false;
        const json::jvalue* streams = nullptr;
        for (const auto& [k, v] : doc.members)
            if (k == "streams" && v.k == json::jvalue::kind::array)
                streams = &v;
        if (!streams)
            return why = "the body is no JSON push: {\"streams\":[...]}", false;
        for (const auto& st : streams->items)
        {
            if (st.k != json::jvalue::kind::object)
                return why = "a stream is no object", false;
            const json::jvalue* labels = nullptr;
            const json::jvalue* values = nullptr;
            for (const auto& [k, v] : st.members)
                if (k == "stream" && v.k == json::jvalue::kind::object)
                    labels = &v;
                else if (k == "values" && v.k == json::jvalue::kind::array)
                    values = &v;
            if (!values)
                return why = "a stream has no values", false;
            pairs.clear();
            if (labels)
                for (const auto& [k, v] : labels->members)
                {
                    if (v.k != json::jvalue::kind::string)
                        return why = "a stream's label " + k + " is no string", false;
                    pairs.emplace_back(k, v.s);
                }
            ++counted.streams;
            std::string blob = stream_labels(pairs);
            if (blob.empty())
            {
                ++counted.streams_refused;
                counted.lines_refused += values->items.size();
                continue;
            }
            blobs.push_back(std::move(blob));
            for (const auto& e : values->items)
            {
                int64_t ms = 0;
                if (e.k != json::jvalue::kind::array || e.items.size() < 2 ||
                    e.items[0].k != json::jvalue::kind::string || e.items[1].k != json::jvalue::kind::string ||
                    !ns_to_ms(e.items[0].s, ms))
                    return why = "a value is no [\"<nanoseconds>\", \"line\"]", false;
                ++counted.lines;
                lines.push_back({blobs.size() - 1, ms, e.items[1].s});
            }
        }
        n = counted;
        return hand_on();
    }
    std::string opened;
    if (!socketley::snappy::decompress(body, opened, max_opened))
        return why = "the body is no Snappy block", false;
    protobuf::reader r = protobuf::sub(opened);
    uint32_t field = 0, type = 0;
    while (!r.done())
    {
        if (!r.tag(field, type))
            return why = "the body is no PushRequest", false;
        if (field != 1 || type != protobuf::wire_bytes)
        {
            if (!r.skip(type))
                return why = "the body is no PushRequest", false;
            continue;
        }
        std::string_view stream;
        if (!r.bytes(stream))
            return why = "the body is no PushRequest", false;
        // A stream's labels come before its entries in every writer, but the entries are read after them anyway.
        std::string_view labels;
        std::vector<std::string_view> entries;
        protobuf::reader s = protobuf::sub(stream);
        while (!s.done())
        {
            if (!s.tag(field, type))
                return why = "a stream is no StreamAdapter", false;
            std::string_view v;
            if (type == protobuf::wire_bytes && (field == 1 || field == 2))
            {
                if (!s.bytes(v))
                    return why = "a stream is no StreamAdapter", false;
                if (field == 1)
                    labels = v;
                else
                    entries.push_back(v);
            }
            else if (!s.skip(type))
                return why = "a stream is no StreamAdapter", false;
        }
        ++counted.streams;
        std::string blob;
        if (parse_label_string(labels, pairs))
            blob = stream_labels(pairs);
        if (blob.empty())
        {
            ++counted.streams_refused;
            counted.lines_refused += entries.size();
            continue;
        }
        blobs.push_back(std::move(blob));
        for (const std::string_view e : entries)
        {
            int64_t secs = 0, nanos = 0;
            std::string_view line;
            protobuf::reader q = protobuf::sub(e);
            while (!q.done())
            {
                if (!q.tag(field, type))
                    return why = "an entry is no EntryAdapter", false;
                std::string_view v;
                if (field == 1 && type == protobuf::wire_bytes)
                {
                    if (!q.bytes(v))
                        return why = "an entry is no EntryAdapter", false;
                    protobuf::reader ts = protobuf::sub(v);
                    while (!ts.done())
                    {
                        uint64_t x = 0;
                        if (!ts.tag(field, type))
                            return why = "an entry's time is no Timestamp", false;
                        if (type == protobuf::wire_varint && (field == 1 || field == 2))
                        {
                            if (!ts.varint(x))
                                return why = "an entry's time is no Timestamp", false;
                            (field == 1 ? secs : nanos) = static_cast<int64_t>(x);
                        }
                        else if (!ts.skip(type))
                            return why = "an entry's time is no Timestamp", false;
                    }
                }
                else if (field == 2 && type == protobuf::wire_bytes)
                {
                    if (!q.bytes(line))
                        return why = "an entry is no EntryAdapter", false;
                }
                else if (!q.skip(type))
                    return why = "an entry is no EntryAdapter", false;
            }
            if (secs < 0 || secs > (int64_t{1} << 40))
                return why = "an entry's time is out of bounds", false;
            ++counted.lines;
            lines.push_back({blobs.size() - 1, secs * 1000 + (nanos >= 0 ? nanos / 1'000'000 : 0), line});
        }
    }
    n = counted;
    return hand_on();
}

// ─── The Journal Export Format ──────────────────────────────────────────────

bool journal_export_reader::fail(const char* what)
{
    m_step = step::bad;
    why = what;
    return false;
}

void journal_export_reader::begin_value()
{
    m_into = nullptr;
    m_cap = 0;
    m_cut = false;
    if (m_name == "__REALTIME_TIMESTAMP")
    {
        m_into = &m_time;
        m_cap = 20;
    }
    else
        for (const auto& k : journal::kept_fields)
            if (m_name == k.name)
            {
                m_into = &m_val[k.f];
                m_cap = k.f == journal::f_message ? log_max_text : max_label;
                break;
            }
    // A field given twice in an entry is kept as last given, as the journal shows one.
    if (m_into)
        m_into->clear();
    m_fields = true;
}

void journal_export_reader::keep(std::string_view bytes)
{
    if (!m_into)
        return;
    const size_t room = m_cap - std::min(m_cap, m_into->size());
    if (bytes.size() > room && !m_cut)
    {
        m_cut = true;
        ++cut;
    }
    m_into->append(bytes.substr(0, room));
}

void journal_export_reader::end_entry(const each_entry& got)
{
    if (m_fields)
    {
        journal::entry e;
        uint64_t t = 0;
        if (std::from_chars(m_time.data(), m_time.data() + m_time.size(), t).ec == std::errc())
            e.realtime = t;
        for (size_t i = 0; i < journal::f_count; ++i)
            e.f[i].text = m_val[i];
        ++entries;
        got(e);
    }
    for (auto& v : m_val)
        v.clear();
    m_time.clear();
    m_fields = false;
}

bool journal_export_reader::feed(std::string_view in, const each_entry& got)
{
    size_t i = 0;
    while (i < in.size())
    {
        switch (m_step)
        {
        case step::bad:
            return false;
        case step::name:
        {
            const char c = in[i++];
            if (c == '\n')
            {
                // An empty line ends the entry; a name and a line end begin a binary value.
                if (m_name.empty())
                {
                    end_entry(got);
                    break;
                }
                begin_value();
                m_step = step::size;
                m_size_have = 0;
                break;
            }
            if (c == '=')
            {
                if (m_name.empty())
                    return fail("a field without a name");
                begin_value();
                m_step = step::text;
                break;
            }
            // Field names as systemd takes them: capitals, digits and underscores, not opening with a digit.
            const bool ok = (c >= 'A' && c <= 'Z') || c == '_' || (c >= '0' && c <= '9' && !m_name.empty());
            if (!ok || m_name.size() >= max_name)
                return fail("not the journal's export format: a field name is capitals, digits and _, at most 64");
            m_name += c;
            break;
        }
        case step::text:
        {
            const void* nl = std::memchr(in.data() + i, '\n', in.size() - i);
            const size_t end = nl ? static_cast<size_t>(static_cast<const char*>(nl) - in.data()) : in.size();
            keep(in.substr(i, end - i));
            i = end;
            if (nl)
            {
                ++i;
                m_name.clear();
                m_step = step::name;
            }
            break;
        }
        case step::size:
            m_size[m_size_have++] = static_cast<uint8_t>(in[i++]);
            if (m_size_have == 8)
            {
                m_left = 0;
                for (int b = 7; b >= 0; --b)
                    m_left = (m_left << 8) | m_size[b];
                m_step = m_left ? step::binary : step::binary_end;
            }
            break;
        case step::binary:
        {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(m_left, in.size() - i));
            keep(in.substr(i, n));
            i += n;
            m_left -= n;
            if (m_left == 0)
                m_step = step::binary_end;
            break;
        }
        case step::binary_end:
            if (in[i++] != '\n')
                return fail("not the journal's export format: a binary value not followed by a line end");
            m_name.clear();
            m_step = step::name;
            break;
        }
    }
    return m_step != step::bad;
}

bool journal_export_reader::finish(const each_entry& got)
{
    if (m_step == step::bad)
        return false;
    if (m_step != step::name || !m_name.empty())
        return fail("the body ended inside a field");
    end_entry(got);
    return true;
}

}   // namespace socketley::metrics
