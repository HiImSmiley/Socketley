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

}   // namespace socketley::sql::pg
