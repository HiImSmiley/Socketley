#include "pg_repl.h"

#include <charconv>

#include "../util/byte_codec.h"

namespace socketley::sql::pg
{

bool parse_lsn(std::string_view text, uint64_t& out)
{
    const size_t slash = text.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 == text.size() || slash > 8 ||
        text.size() - slash - 1 > 8)
        return false;
    uint32_t hi = 0, lo = 0;
    const auto a = std::from_chars(text.data(), text.data() + slash, hi, 16);
    const auto b = std::from_chars(text.data() + slash + 1, text.data() + text.size(), lo, 16);
    if (a.ec != std::errc{} || a.ptr != text.data() + slash || b.ec != std::errc{} || b.ptr != text.data() + text.size())
        return false;
    out = uint64_t(hi) << 32 | lo;
    return true;
}

std::string format_lsn(uint64_t lsn)
{
    char buf[18];
    auto r = std::to_chars(buf, buf + 8, static_cast<uint32_t>(lsn >> 32), 16);
    *r.ptr++ = '/';
    r = std::to_chars(r.ptr, buf + sizeof buf, static_cast<uint32_t>(lsn), 16);
    std::string s(buf, r.ptr);
    for (auto& ch : s)
        if (ch >= 'a' && ch <= 'f')
            ch = static_cast<char>(ch - 'a' + 'A');
    return s;
}

bool read_repl(std::string_view body, repl_msg& out)
{
    using socketley::bytes::load_be64;
    out = repl_msg{};
    if (body.empty())
        return false;
    out.type = body[0];
    uint64_t clock = 0;
    if (out.type == 'w')
    {
        if (!load_be64(body, 1, out.wal_start) || !load_be64(body, 9, out.wal_end) || !load_be64(body, 17, clock))
            return false;
        out.clock = static_cast<int64_t>(clock);
        out.data = body.substr(25);
        return true;
    }
    if (out.type == 'k')
    {
        if (body.size() != 18 || !load_be64(body, 1, out.wal_end) || !load_be64(body, 9, clock))
            return false;
        out.clock = static_cast<int64_t>(clock);
        out.reply_now = body[17] != 0;
        return true;
    }
    return false;
}

std::string build_standby_status(uint64_t written, uint64_t flushed, uint64_t applied, int64_t clock_us,
                                 bool reply_now)
{
    std::string out(1, 'r');
    socketley::bytes::append_be64(out, written);
    socketley::bytes::append_be64(out, flushed);
    socketley::bytes::append_be64(out, applied);
    socketley::bytes::append_be64(out, static_cast<uint64_t>(clock_us));
    out += reply_now ? '\1' : '\0';
    return out;
}

namespace
{

std::string quoted(std::string_view s, char q)
{
    std::string out(1, q);
    for (const char ch : s)
    {
        if (ch == q)
            out += q;
        out += ch;
    }
    out += q;
    return out;
}

}   // namespace

std::string quote_ident(std::string_view name) { return quoted(name, '"'); }
std::string quote_literal(std::string_view text) { return quoted(text, '\''); }

std::string create_slot_command(const slot_spec& s, bool export_snapshot)
{
    std::string cmd = "CREATE_REPLICATION_SLOT " + quote_ident(s.slot) + " LOGICAL pgoutput (SNAPSHOT '" +
                      (export_snapshot ? "export" : "nothing") + "'";
    if (s.two_phase)
        cmd += ", TWO_PHASE true";
    if (s.failover)
        cmd += ", FAILOVER true";
    return cmd + ")";
}

std::string start_command(const slot_spec& s, uint64_t from)
{
    std::string pubs;
    for (const auto& p : s.publications)
        pubs += (pubs.empty() ? "" : ",") + quote_ident(p);
    std::string cmd = "START_REPLICATION SLOT " + quote_ident(s.slot) + " LOGICAL " + format_lsn(from) +
                      " (proto_version '" + std::to_string(s.proto_version) + "', publication_names " +
                      quote_literal(pubs);
    if (s.proto_version >= 2 && s.streaming != "off")
        cmd += ", streaming '" + s.streaming + "'";
    if (s.messages)
        cmd += ", messages 'true'";
    if (s.binary)
        cmd += ", binary 'true'";
    // A slot made with TWO_PHASE decodes a PREPARE only once pgoutput is asked for it too (protocol 3 and later).
    if (s.two_phase && s.proto_version >= 3)
        cmd += ", two_phase 'true'";
    return cmd + ")";
}

bool read_identify_system(const std::vector<std::string_view>& row, system_id& out)
{
    if (row.size() < 3)
        return false;
    out.systemid = std::string(row[0]);
    const auto r = std::from_chars(row[1].data(), row[1].data() + row[1].size(), out.timeline);
    if (r.ec != std::errc{} || r.ptr != row[1].data() + row[1].size() || !parse_lsn(row[2], out.xlogpos))
        return false;
    out.dbname = row.size() > 3 ? std::string(row[3]) : std::string();
    return true;
}

const std::string* repl_command::option(std::string_view name) const
{
    for (const auto& [k, v] : options)
        if (k == name)
            return &v;
    return nullptr;
}

namespace
{

// repl_scanner.l's tokens: words (folded to lower case), "identifiers", 'strings', LSNs and numbers, ( ) , ;.
struct repl_lexer
{
    std::string_view in;
    size_t at{0};
    enum class tk : uint8_t { end, word, ident, string, other, bad };
    tk t{tk::end};
    std::string text;

    void next()
    {
        while (at < in.size() && (in[at] == ' ' || in[at] == '\t' || in[at] == '\n' || in[at] == '\r'))
            ++at;
        text.clear();
        if (at >= in.size())
        {
            t = tk::end;
            return;
        }
        const char c = in[at];
        if (c == '"' || c == '\'')
        {
            ++at;
            for (;;)
            {
                if (at >= in.size())
                {
                    t = tk::bad;
                    return;
                }
                if (in[at] == c)
                {
                    if (at + 1 < in.size() && in[at + 1] == c)
                    {
                        text += c;
                        at += 2;
                        continue;
                    }
                    ++at;
                    break;
                }
                text += in[at++];
            }
            t = c == '"' ? tk::ident : tk::string;
            return;
        }
        const auto word_char = [](char x) {
            return (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9') || x == '_' || x == '/' ||
                   x == '.' || x == '-' || static_cast<unsigned char>(x) >= 0x80;
        };
        if (word_char(c))
        {
            while (at < in.size() && word_char(in[at]))
            {
                char x = in[at++];
                if (x >= 'A' && x <= 'Z')
                    x = static_cast<char>(x - 'A' + 'a');
                text += x;
            }
            t = tk::word;
            return;
        }
        text.assign(1, c);
        ++at;
        t = tk::other;
    }
    bool is(std::string_view w) const { return t == tk::word && text == w; }
    bool name() const { return t == tk::word || t == tk::ident; }
};

}   // namespace

bool read_repl_command(std::string_view text, repl_command& out, std::string& why)
{
    out = repl_command{};
    repl_lexer x{text, 0, repl_lexer::tk::end, {}};
    x.next();
    using tk = repl_lexer::tk;
    using kind = repl_command::kind;
    const auto fail = [&](std::string w) {
        why = "syntax error at or near \"" + (x.t == tk::end ? std::string("end of input") : x.text) + "\"" +
              (w.empty() ? std::string() : ": " + w);
        return false;
    };
    // The command's end: an optional semicolon and nothing after it.
    const auto end = [&] {
        if (x.t == tk::other && x.text == ";")
            x.next();
        return x.t == tk::end ? true : fail({});
    };
    const auto slot_name = [&](std::string& to) {
        if (!x.name())
            return false;
        to = x.text;
        x.next();
        return true;
    };
    // ( name [value] [, ...] ): a value is a string, a word or a number.
    const auto options = [&]() {
        if (!(x.t == tk::other && x.text == "("))
            return true;
        x.next();
        for (;;)
        {
            if (!x.name())
                return fail("an option's name");
            std::string n = x.text;
            if (x.t == tk::ident)
                for (char& ch : n)
                    ch = static_cast<char>(ch >= 'A' && ch <= 'Z' ? ch - 'A' + 'a' : ch);
            x.next();
            std::string v;
            if (x.t == tk::string || x.t == tk::word || x.t == tk::ident)
            {
                v = x.text;
                x.next();
            }
            out.options.emplace_back(std::move(n), std::move(v));
            if (x.t == tk::other && x.text == ",")
            {
                x.next();
                continue;
            }
            if (x.t == tk::other && x.text == ")")
            {
                x.next();
                return true;
            }
            return fail({});
        }
    };
    if (x.is("identify_system"))
    {
        out.k = kind::identify_system;
        x.next();
        return end();
    }
    if (x.is("base_backup") || x.is("upload_manifest"))
    {
        out.k = x.is("base_backup") ? kind::base_backup : kind::upload_manifest;
        return true;
    }
    if (x.is("timeline_history"))
    {
        out.k = kind::timeline_history;
        x.next();
        if (x.t != tk::word || std::from_chars(x.text.data(), x.text.data() + x.text.size(), out.timeline).ec != std::errc{})
            return fail("a timeline");
        x.next();
        return end();
    }
    if (x.is("read_replication_slot"))
    {
        out.k = kind::read_slot;
        x.next();
        return slot_name(out.slot) ? end() : fail("a slot's name");
    }
    if (x.is("drop_replication_slot"))
    {
        out.k = kind::drop_slot;
        x.next();
        if (!slot_name(out.slot))
            return fail("a slot's name");
        if (x.is("wait"))
        {
            out.wait = true;
            x.next();
        }
        return end();
    }
    if (x.is("alter_replication_slot"))
    {
        out.k = kind::alter_slot;
        x.next();
        if (!slot_name(out.slot))
            return fail("a slot's name");
        return options() && end();
    }
    if (x.is("create_replication_slot"))
    {
        out.k = kind::create_slot;
        x.next();
        if (!slot_name(out.slot))
            return fail("a slot's name");
        if (x.is("temporary"))
        {
            out.temporary = true;
            x.next();
        }
        if (x.is("logical"))
        {
            out.logical = true;
            x.next();
            if (!slot_name(out.plugin))
                return fail("an output plugin");
        }
        else if (x.is("physical"))
            x.next();
        else
            return fail("LOGICAL or PHYSICAL");
        // The words before options in parentheses: EXPORT_SNAPSHOT, NOEXPORT_SNAPSHOT, USE_SNAPSHOT, TWO_PHASE, RESERVE_WAL.
        while (x.t == tk::word)
        {
            if (x.text == "export_snapshot" || x.text == "noexport_snapshot" || x.text == "use_snapshot")
                out.options.emplace_back("snapshot", x.text == "export_snapshot" ? "export"
                                                     : x.text == "use_snapshot"  ? "use"
                                                                                 : "nothing");
            else if (x.text == "two_phase" || x.text == "reserve_wal")
                out.options.emplace_back(x.text, std::string());
            else
                return fail({});
            x.next();
        }
        return options() && end();
    }
    if (x.is("start_replication"))
    {
        x.next();
        if (x.is("slot"))
        {
            x.next();
            if (!slot_name(out.slot))
                return fail("a slot's name");
        }
        out.k = kind::start_physical;
        if (x.is("logical"))
        {
            out.k = kind::start_logical;
            x.next();
        }
        else if (x.is("physical"))
            x.next();
        if (x.t != tk::word || !parse_lsn(x.text, out.lsn))
            return fail("an LSN");
        x.next();
        if (out.k == kind::start_logical)
        {
            if (out.slot.empty())
                return fail("a logical start names its slot");
            return options() && end();
        }
        if (x.is("timeline"))
        {
            x.next();
            if (x.t != tk::word ||
                std::from_chars(x.text.data(), x.text.data() + x.text.size(), out.timeline).ec != std::errc{})
                return fail("a timeline");
            x.next();
        }
        return end();
    }
    return true;
}

}   // namespace socketley::sql::pg
