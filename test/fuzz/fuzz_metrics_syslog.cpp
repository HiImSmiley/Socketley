// Fuzz target: what the metrics runtime takes from anyone who reaches its ports: a syslog message and a TCP or TLS
// stream of them (socketley/runtime/metrics/metrics_syslog), a Loki push body and a journal's upload in the export
// format (metrics_push).
//
// The first byte chooses: 0 the rest is a syslog message as a datagram or a TCP frame brings it, 1 the rest is a JSON
// push body, 2 the rest is a PushRequest's protobuf, compressed here so the decoder reaches the fields, 3 the rest is a
// body as sent, a Snappy block that may not open, 4 the rest is a syslog connection's stream, 5 the rest is an upload's
// body in the journal's export format; the byte's high bits split the stream or the body into pieces.
//
// Properties checked, beyond "did it crash":
//   * every field the parser names is a view inside the message, a label bounded and printable;
//   * the structured data a line keeps is whole elements of the message's, never an IANA meta element;
//   * a pushed line's labels are as the store keeps them: names valid, sorted, none twice, within the push's bounds;
//   * the lines handed on are the lines counted, and a refused body hands on nothing;
//   * a stream's frames, and an upload's entries, are the same however its bytes come split, each frame within the
//     bound and a part of the stream, each kept value within what a line or a label holds.
#include "fuzz_common.h"
#include "runtime/metrics/metrics_logs.h"
#include "runtime/metrics/metrics_push.h"
#include "runtime/metrics/metrics_syslog.h"
#include "shared/util/snappy.h"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace m = socketley::metrics;

namespace {

bool inside(std::string_view part, std::string_view whole)
{
    return part.empty() || (part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size());
}

bool printable(std::string_view s)
{
    for (const char c : s)
        if (c < 0x21 || c > 0x7e)
            return false;
    return true;
}

bool label_name(std::string_view s)
{
    if (s.empty())
        return false;
    for (size_t i = 0; i < s.size(); ++i)
    {
        const char c = s[i];
        const bool alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        if (!alpha && !(i > 0 && c >= '0' && c <= '9'))
            return false;
    }
    return true;
}

void syslog(std::string_view in)
{
    m::syslog_message s;
    m::parse_syslog(in, s);
    for (const std::string_view v : {s.hostname, s.app, s.procid, s.msgid, s.structured, s.text})
        FUZZ_CHECK(inside(v, in), "a field outside the message");
    FUZZ_CHECK(s.hostname.size() <= m::syslog_max_host && printable(s.hostname), "a hostname label unbounded or unprintable");
    FUZZ_CHECK(s.app.size() <= m::syslog_max_app && printable(s.app), "an identifier label unbounded or unprintable");
    FUZZ_CHECK(s.severity >= 0 && s.severity <= 7, "a severity past 7");
    FUZZ_CHECK(s.facility >= -1 && s.facility <= 23, "a facility past 23");
    FUZZ_CHECK(!m::severity_name(s.severity).empty(), "a severity without its keyword");
    FUZZ_CHECK(s.facility < 0 || !m::facility_name(s.facility).empty(), "a facility without its keyword");
    FUZZ_CHECK(m::severity_level(s.severity) <= 3, "a level the store does not have");
    FUZZ_CHECK(!s.structured.empty() == (s.rfc5424 && !s.structured.empty()), "structured data outside RFC 5424");

    std::string kept;
    m::syslog_kept_structured(s.structured, kept);
    FUZZ_CHECK(kept.size() <= s.structured.size(), "more structured data kept than given");
    // Each kept element is one of the message's, in order.
    std::string_view rest = s.structured;
    for (size_t at = 0; at < kept.size();)
    {
        FUZZ_CHECK(kept[at] == '[', "a kept element that does not open with [");
        size_t end = at + 1;
        for (bool quoted = false; end < kept.size(); ++end)
        {
            const char c = kept[end];
            if (quoted && c == '\\' && end + 1 < kept.size())
                ++end;
            else if (c == '"')
                quoted = !quoted;
            else if (!quoted && c == ']')
                break;
        }
        FUZZ_CHECK(end < kept.size(), "a kept element without its ]");
        const std::string_view element(kept.data() + at, end + 1 - at);
        const std::string_view id = element.substr(1, element.find_first_of(" ]") - 1);
        FUZZ_CHECK(id != "timeQuality" && id != "origin" && id != "meta", "an IANA meta element kept");
        const size_t found = rest.find(element);
        FUZZ_CHECK(found != std::string_view::npos, "a kept element the message did not have");
        rest = rest.substr(found + element.size());
        at = end + 1;
    }
}

void push(std::string_view body, bool json)
{
    m::push_counts n;
    std::string why;
    uint64_t handed = 0;
    const bool ok = m::decode_loki_push(body, json, n, why, [&](std::string_view labels, int64_t, std::string_view line) {
        ++handed;
        FUZZ_CHECK(labels.size() <= m::push_max_labels_bytes, "a stream's labels past 4 KiB");
        FUZZ_CHECK(line.size() <= std::max(body.size(), size_t{32} << 20), "a line longer than a body may open to");
        std::string_view rest = labels, last;
        size_t count = 0;
        while (!rest.empty())
        {
            const size_t a = rest.find('\0');
            FUZZ_CHECK(a != std::string_view::npos, "a label name without its end");
            const size_t b = rest.find('\0', a + 1);
            FUZZ_CHECK(b != std::string_view::npos, "a label value without its end");
            const std::string_view name = rest.substr(0, a);
            FUZZ_CHECK(label_name(name) && name.size() <= m::push_max_name, "a label name that is none");
            FUZZ_CHECK(count == 0 || last < name, "labels unsorted, or one twice");
            last = name;
            ++count;
            rest = rest.substr(b + 1);
        }
        FUZZ_CHECK(count <= m::push_max_labels, "more labels than a push may carry");
    });
    if (!ok)
    {
        FUZZ_CHECK(!why.empty(), "a refusal without a reason");
        FUZZ_CHECK(handed == 0, "a refused body handed lines on, which its retry would store twice");
        return;
    }
    FUZZ_CHECK(n.lines == handed, "the lines handed on are not the lines counted");
    FUZZ_CHECK(n.streams_refused <= n.streams, "more streams refused than read");
}

// Piece lengths from `seed`, 1 to 64 bytes, so a stream is fed as a connection's reads would bring it.
size_t piece_len(uint32_t& seed)
{
    seed = seed * 1103515245u + 12345u;
    return 1 + (seed >> 16) % 64;
}

void frames(std::string_view in, uint8_t split)
{
    std::vector<std::string_view> whole;
    bool cut_whole = false;
    const size_t used = m::syslog_frames(in, cut_whole, [&](std::string_view f) {
        FUZZ_CHECK(inside(f, in), "a frame outside the stream");
        FUZZ_CHECK(f.size() <= m::syslog_max_frame, "a frame past the bound");
        whole.push_back(f);
    });
    FUZZ_CHECK(used <= in.size(), "more taken than the stream holds");

    // The same bytes as reads bring them: what is not taken waits for the next.
    std::vector<std::string> pieces;
    std::string buf;
    bool cut = false;
    uint32_t seed = split;
    for (size_t at = 0; at < in.size() && !cut;)
    {
        const size_t n = std::min(piece_len(seed), in.size() - at);
        buf.append(in.substr(at, n));
        at += n;
        const size_t took = m::syslog_frames(buf, cut, [&](std::string_view f) { pieces.emplace_back(f); });
        buf.erase(0, took);
    }
    FUZZ_CHECK(cut == cut_whole, "a stream cut or not by how its bytes came");
    FUZZ_CHECK(pieces.size() == whole.size(), "a stream's frames depend on how its bytes came");
    for (size_t i = 0; i < whole.size() && i < pieces.size(); ++i)
        FUZZ_CHECK(pieces[i] == whole[i], "a frame differs by how its stream's bytes came");
}

struct seen_entry
{
    uint64_t realtime;
    std::string f[socketley::metrics::journal::f_count];
};

bool upload(std::string_view body, uint32_t seed, std::vector<seen_entry>& out, uint64_t& cut)
{
    namespace j = socketley::metrics::journal;
    m::journal_export_reader r;
    const auto got = [&](const j::entry& e) {
        seen_entry s{e.realtime, {}};
        for (size_t i = 0; i < j::f_count; ++i)
        {
            const size_t most = i == j::f_message ? m::log_max_text : m::journal_export_reader::max_label;
            FUZZ_CHECK(e.f[i].text.size() <= most, "a value past what is kept of it");
            s.f[i].assign(e.f[i].text);
        }
        out.push_back(std::move(s));
    };
    bool ok = true;
    for (size_t at = 0; at < body.size() && ok;)
    {
        const size_t n = seed ? std::min(piece_len(seed), body.size() - at) : body.size();
        ok = r.feed(body.substr(at, n), got);
        at += n;
    }
    if (ok)
        ok = r.finish(got);
    FUZZ_CHECK(ok || !r.why.empty(), "a refused upload without a reason");
    FUZZ_CHECK(r.entries == out.size(), "the entries handed on are not the entries counted");
    cut = r.cut;
    return ok;
}

void uploads(std::string_view body, uint8_t split)
{
    std::vector<seen_entry> whole, pieces;
    uint64_t cut_whole = 0, cut_pieces = 0;
    const bool ok = upload(body, 0, whole, cut_whole);
    const bool ok_pieces = upload(body, split | 1u, pieces, cut_pieces);
    FUZZ_CHECK(ok == ok_pieces, "an upload read or refused by how its body came");
    FUZZ_CHECK(cut_whole == cut_pieces, "values cut by how the body came");
    FUZZ_CHECK(whole.size() == pieces.size(), "an upload's entries depend on how its body came");
    for (size_t i = 0; i < whole.size() && i < pieces.size(); ++i)
    {
        FUZZ_CHECK(whole[i].realtime == pieces[i].realtime, "an entry's time depends on how the body came");
        for (size_t k = 0; k < socketley::metrics::journal::f_count; ++k)
            FUZZ_CHECK(whole[i].f[k] == pieces[i].f[k], "an entry's field depends on how the body came");
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    if (size == 0)
        return 0;
    const std::string_view in(reinterpret_cast<const char*>(data) + 1, size - 1);
    if ((data[0] & 7) == 4)
    {
        frames(in, data[0]);
        return 0;
    }
    if ((data[0] & 7) == 5)
    {
        uploads(in, data[0]);
        return 0;
    }
    switch (data[0] & 3)
    {
    case 0:
        syslog(in);
        break;
    case 1:
        push(in, true);
        break;
    case 2:
    {
        std::string body;
        socketley::snappy::compress(in, body);
        push(body, false);
        break;
    }
    default:
        push(in, false);
        break;
    }
    return 0;
}
