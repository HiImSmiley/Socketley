#pragma once
// Prometheus's text exposition format 0.0.4, written: a family's two comment lines, its series, escaped labels.
#include <charconv>
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "metric_catalog.h"

namespace socketley::metric_text
{

// Separate from json_escape_into because Prometheus takes a raw tab in a label value and rejects JSON's \t.
inline void label_escape_into(std::string& out, std::string_view s)
{
    for (char c : s)
    {
        if (c == '\\')      out += "\\\\";
        else if (c == '"')  out += "\\\"";
        else if (c == '\n') out += "\\n";
        else                out += c;
    }
}

inline void append_uint(std::string& out, uint64_t v)
{
    char buf[24];
    const auto r = std::to_chars(buf, buf + sizeof buf, v);
    out.append(buf, static_cast<size_t>(r.ptr - buf));
}

// A sample's value as the format spells it, a whole number without a fraction or an exponent.
inline void append_value(std::string& out, const metric_catalog::series& s)
{
    if (s.integral)
        return append_uint(out, s.integer);
    const double v = s.value;
    if (std::isnan(v))
        out += "NaN";
    else if (std::isinf(v))
        out += v > 0 ? "+Inf" : "-Inf";
    else if (v == std::trunc(v) && std::fabs(v) < 9.0e15)
    {
        char buf[24];
        const auto r = std::to_chars(buf, buf + sizeof buf, static_cast<int64_t>(v));
        out.append(buf, static_cast<size_t>(r.ptr - buf));
    }
    else
    {
        char buf[32];
        const auto r = std::to_chars(buf, buf + sizeof buf, v);
        out.append(buf, static_cast<size_t>(r.ptr - buf));
    }
}

// A family's two comment lines, the name said once for both.
inline void metric_head(std::string& out, std::string_view name, std::string_view type, std::string_view help)
{
    out += "# HELP ";
    out += name;
    out += ' ';
    out += help;
    out += "\n# TYPE ";
    out += name;
    out += ' ';
    out += type;
    out += '\n';
}

// One series line, its labels in the order given.
inline void append_series(std::string& out, const metric_catalog::series& s)
{
    out += s.fam->name;
    out += s.suffix;
    if (!s.labels.empty())
    {
        out += '{';
        bool first = true;
        for (const metric_catalog::label& l : s.labels)
        {
            if (!first)
                out += ',';
            first = false;
            out += l.name;
            out += "=\"";
            label_escape_into(out, l.value);
            out += '"';
        }
        out += '}';
    }
    out += ' ';
    append_value(out, s);
    out += '\n';
}

// A sink that writes each series as text, grouped by family: a family's head once, all of its series under it in the
// order they came, and a blank line after them. The format allows one head per family and Prometheus refuses a scrape
// that gives one twice, which a family two runtime types share would otherwise get, each type's series written in a
// run of their own. The text is written when the sink finishes, families in the order each was first seen.
class writer
{
public:
    explicit writer(std::string& out) : m_out(out) {}
    ~writer() { finish(); }
    writer(const writer&) = delete;
    writer& operator=(const writer&) = delete;

    void operator()(const metric_catalog::series& s)
    {
        // Most series follow one of their own family's, so the last group is looked at before the index.
        if (m_groups.empty() || m_groups.back().name != s.fam->name)
        {
            const auto it = m_index.find(std::string(s.fam->name));
            if (it == m_index.end())
            {
                m_index.emplace(std::string(s.fam->name), m_groups.size());
                m_groups.push_back(group{std::string(s.fam->name), s.fam->type, std::string(s.fam->help), {}});
                m_last = m_groups.size() - 1;
            }
            else
                m_last = it->second;
        }
        else
            m_last = m_groups.size() - 1;
        append_series(m_groups[m_last].text, s);
    }

    // Every family written, each with its head and a blank line after it; idempotent, so text written after it starts
    // a block of its own.
    void finish()
    {
        for (const group& g : m_groups)
        {
            metric_head(m_out, g.name, metric_catalog::kind_name(g.type), g.help);
            m_out += g.text;
            m_out += '\n';
        }
        m_groups.clear();
        m_index.clear();
    }

private:
    struct group
    {
        std::string name;
        metric_catalog::kind type;
        std::string help;
        std::string text;
    };
    std::string& m_out;
    std::vector<group> m_groups;
    std::unordered_map<std::string, size_t> m_index;
    size_t m_last{0};
};

}   // namespace socketley::metric_text
