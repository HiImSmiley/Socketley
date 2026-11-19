#include "wire.h"

#include <algorithm>
#include <cctype>

namespace socketley::dns
{

std::string to_text(std::string_view wire)
{
    std::string out;
    for (size_t i = 0; i < wire.size() && wire[i]; )
    {
        const size_t l = static_cast<uint8_t>(wire[i]);
        for (size_t k = 1; k <= l && i + k < wire.size(); ++k)
        {
            const auto c = static_cast<unsigned char>(wire[i + k]);
            if (c == '.' || c == '\\')
            {
                out += '\\';
                out += static_cast<char>(c);
            }
            else if (c <= 0x20 || c >= 0x7F)
            {
                char esc[5];
                esc[0] = '\\';
                esc[1] = static_cast<char>('0' + c / 100);
                esc[2] = static_cast<char>('0' + c / 10 % 10);
                esc[3] = static_cast<char>('0' + c % 10);
                esc[4] = 0;
                out += esc;
            }
            else
                out += static_cast<char>(c);
        }
        out += '.';
        i += 1 + l;
    }
    return out.empty() ? std::string(".") : out;
}

bool name_from_text(std::string_view text, std::string_view origin, std::string& out)
{
    out.clear();
    if (text == "@")
    {
        if (origin.empty())
            return false;
        out = origin;
        return true;
    }
    if (text == ".")
    {
        out.assign(1, '\0');
        return true;
    }
    if (text.empty())
        return false;
    std::string label;
    bool absolute = false;
    const auto push = [&]() -> bool
    {
        if (label.empty() || label.size() > max_label)
            return false;
        out += static_cast<char>(label.size());
        out += label;
        label.clear();
        return true;
    };
    for (size_t i = 0; i < text.size(); ++i)
    {
        char c = text[i];
        if (c == '.')
        {
            // An empty label is no label: a name has no ".." and begins with none.
            if (!push())
                return false;
            if (i + 1 == text.size())
                absolute = true;
            continue;
        }
        if (c == '\\')
        {
            if (i + 1 >= text.size())
                return false;
            if (i + 3 < text.size() && std::isdigit(static_cast<unsigned char>(text[i + 1])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 2])) &&
                std::isdigit(static_cast<unsigned char>(text[i + 3])))
            {
                const int v = (text[i + 1] - '0') * 100 + (text[i + 2] - '0') * 10 + (text[i + 3] - '0');
                if (v > 255)
                    return false;
                c = static_cast<char>(v);
                i += 3;
            }
            else
                c = text[++i];
        }
        label += static_cast<char>(lower(static_cast<uint8_t>(c)));
    }
    if (!absolute)
    {
        if (!push() || origin.empty())
            return false;
        out += origin;
    }
    else
        out += '\0';
    return out.size() <= max_name;
}

bool host_to_wire(std::string_view name, std::string& out)
{
    out.clear();
    for (char c : name)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '_' && c != '.')
            return false;
    return !name.empty() && name != "." && name_from_text(name, std::string_view("\0", 1), out);
}

record_reader::record_reader(const uint8_t* msg, size_t len) : m_msg(msg), m_len(len)
{
    if (len < header_len)
        return;
    for (int s = 0; s < 3; ++s)
        m_left[s] = rd16(msg + 6 + 2 * s);
    uint8_t name[max_name];
    size_t at = header_len, next = 0;
    for (uint16_t q = rd16(msg + 4); q > 0; --q)
    {
        if (read_name(msg, len, at, name, next) == 0 || next + 4 > len)
            return;
        at = next + 4;
    }
    m_at = at;
    m_ok = true;
}

bool record_reader::next(record_view& r)
{
    if (!m_ok || m_cut)
        return false;
    while (m_section < 3 && m_left[m_section] == 0)
        ++m_section;
    if (m_section == 3)
        return false;
    size_t next = 0;
    r.owner_len = read_name(m_msg, m_len, m_at, r.owner, next);
    if (r.owner_len == 0 || next + 10 > m_len)
    {
        m_cut = true;
        return false;
    }
    r.type     = rd16(m_msg + next);
    r.rclass   = rd16(m_msg + next + 2);
    r.ttl      = rd32(m_msg + next + 4);
    r.rdlen    = rd16(m_msg + next + 8);
    r.rdata_at = next + 10;
    r.section  = m_section;
    if (r.rdata_at + r.rdlen > m_len)
    {
        m_cut = true;
        return false;
    }
    m_at = r.rdata_at + r.rdlen;
    --m_left[m_section];
    return true;
}

std::string record_reader::name_text(size_t off) const
{
    uint8_t name[max_name];
    size_t next = 0;
    const size_t n = read_name(m_msg, m_len, off, name, next);
    if (n == 0)
        return {};
    return to_text(std::string_view(reinterpret_cast<const char*>(name), n));
}

std::string character_strings(const uint8_t* rd, size_t rdlen)
{
    std::string text;
    for (size_t i = 0; i < rdlen;)
    {
        const size_t n = rd[i];
        if (i + 1 + n > rdlen)
            break;
        text.append(reinterpret_cast<const char*>(rd + i + 1), n);
        i += 1 + n;
    }
    return text;
}

void write_rr(writer& w, std::string_view owner, uint16_t t, uint32_t ttl, std::string_view rd)
{
    w.name(owner);
    w.put16(t);
    w.put16(rclass::IN);
    w.put32(ttl);
    const size_t len_at = w.size();
    w.put16(0);
    const size_t start = w.size();
    const auto* p = reinterpret_cast<const uint8_t*>(rd.data());
    // The length of the uncompressed name at `off` of the data.
    const auto name_len = [&](size_t off)
    {
        size_t i = off;
        while (i < rd.size() && p[i])
            i += 1 + p[i];
        return std::min(i + 1, rd.size()) - off;
    };
    switch (t)
    {
        case type::NS:
        case type::CNAME:
        case type::PTR:
            w.name(rd);
            break;
        case type::MX:
            w.put(p, 2);
            w.name(rd.substr(2));
            break;
        case type::SOA:
        {
            const size_t a = name_len(0);
            const size_t b = name_len(a);
            w.name(rd.substr(0, a));
            w.name(rd.substr(a, b));
            w.put(p + a + b, rd.size() - a - b);
            break;
        }
        case type::SRV:
            w.put(p, 6);
            w.name(rd.substr(6), /*compress=*/false);
            break;
        default:
            w.put(p, rd.size());
            break;
    }
    if (!w.overflowed())
        w.patch16(len_at, static_cast<uint16_t>(w.size() - start));
}

bool expand_rdata(const uint8_t* msg, size_t len, uint16_t t, size_t at, uint16_t rdlen, std::string& out)
{
    out.clear();
    if (at > len || len - at < rdlen)
        return false;
    const uint8_t* rd = msg + at;
    uint8_t name[max_name];
    size_t next = 0;
    // The name at `off` of the message, uncompressed and folded; false when it does not read or leaves the data.
    const auto take_name = [&](size_t off, size_t& after) {
        const size_t n = read_name(msg, at + rdlen, off, name, next);
        if (n == 0)
            return false;
        out.append(reinterpret_cast<const char*>(name), n);
        after = next;
        return true;
    };
    size_t after = 0;
    switch (t)
    {
        case type::NS:
        case type::CNAME:
        case type::PTR:
        case type::DNAME:
            return take_name(at, after) && after == at + rdlen;
        case type::MX:
            if (rdlen < 3)
                return false;
            out.append(reinterpret_cast<const char*>(rd), 2);
            return take_name(at + 2, after) && after == at + rdlen;
        case type::SRV:
            if (rdlen < 7)
                return false;
            out.append(reinterpret_cast<const char*>(rd), 6);
            return take_name(at + 6, after) && after == at + rdlen;
        case type::SOA:
        {
            size_t mid = 0;
            if (!take_name(at, mid) || !take_name(mid, after) || at + rdlen - after != 20)
                return false;
            out.append(reinterpret_cast<const char*>(msg + after), 20);
            return true;
        }
        default:
            out.assign(reinterpret_cast<const char*>(rd), rdlen);
            return true;
    }
}

void writer::offer(std::string_view wire, size_t at)
{
    for (size_t i = 0; i < wire.size() && wire[i] && m_ndict < max_dict; i += 1 + static_cast<uint8_t>(wire[i]))
    {
        if (at + i >= 0x4000)
            break;
        m_dict[m_ndict++] = {reinterpret_cast<const uint8_t*>(wire.data()) + i, static_cast<uint8_t>(wire.size() - i),
                             static_cast<uint16_t>(at + i)};
    }
}

void writer::name(std::string_view wire, bool compress)
{
    const auto* w = reinterpret_cast<const uint8_t*>(wire.data());
    const size_t n = wire.size();
    // The longest suffix already in the message, found from the whole name down.
    size_t cut = n;
    uint16_t ptr = 0;
    if (compress)
        for (size_t i = 0; i < n && w[i]; i += 1 + w[i])
        {
            const size_t len = n - i;
            for (uint8_t d = 0; d < m_ndict; ++d)
                if (m_dict[d].len == len && std::memcmp(m_dict[d].name, w + i, len) == 0)
                {
                    cut = i;
                    ptr = m_dict[d].at;
                    break;
                }
            if (cut != n)
                break;
        }
    const size_t start = m_len;
    if (cut == n)
    {
        put(w, n);
    }
    else
    {
        put(w, cut);
        put16(static_cast<uint16_t>(0xC000 | ptr));
    }
    if (m_over)
        return;
    // The labels written here are suffixes a later name may point at.
    for (size_t i = 0; i < cut && w[i] && m_ndict < max_dict; i += 1 + w[i])
    {
        if (start + i >= 0x4000)
            break;
        m_dict[m_ndict++] = {w + i, static_cast<uint8_t>(n - i), static_cast<uint16_t>(start + i)};
    }
}

}   // namespace socketley::dns
