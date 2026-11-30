// to_char of numbers and to_number (plan sqldb_P61 6.3), ported from Postgres 18's formatting.c: the template parsed
// into nodes and a NUMDesc as NUMDesc_prepare checks it, then NUM_processor writing or reading the number, in the C
// locale (the point '.', the group ',', the currency a blank).
#include <cctype>
#include <cfloat>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "db_funcs_registry.h"

namespace socketley::sql::db::fn
{

namespace
{

enum class key : uint8_t { comma, dec, n0, n9, B, C, D, E, FM, G, L, MI, PL, PR, RN, rn, SG, SP, S, TH, th, V };

struct keyword
{
    const char* name;
    key k;
};

// NUM_keywords, in its order: the first whose name starts the text wins (SG before SP before S).
constexpr keyword keywords[] = {
    {",", key::comma}, {".", key::dec}, {"0", key::n0},   {"9", key::n9},   {"B", key::B},    {"C", key::C},
    {"D", key::D},     {"EEEE", key::E}, {"FM", key::FM}, {"G", key::G},    {"L", key::L},    {"MI", key::MI},
    {"PL", key::PL},   {"PR", key::PR}, {"RN", key::RN},  {"SG", key::SG},  {"SP", key::SP},  {"S", key::S},
    {"TH", key::TH},   {"V", key::V},   {"b", key::B},    {"c", key::C},    {"d", key::D},    {"eeee", key::E},
    {"fm", key::FM},   {"g", key::G},   {"l", key::L},    {"mi", key::MI},  {"pl", key::PL},  {"pr", key::PR},
    {"rn", key::rn},   {"sg", key::SG}, {"sp", key::SP},  {"s", key::S},    {"th", key::th},  {"v", key::V},
};

struct node
{
    bool action{false};
    key k{key::comma};
    std::string ch;   // a literal character of the template
};

constexpr int F_DECIMAL = 1 << 1, F_LDECIMAL = 1 << 2, F_ZERO = 1 << 3, F_BLANK = 1 << 4, F_FILLMODE = 1 << 5,
              F_LSIGN = 1 << 6, F_BRACKET = 1 << 7, F_MINUS = 1 << 8, F_PLUS = 1 << 9, F_ROMAN = 1 << 10,
              F_MULTI = 1 << 11, F_PLUS_POST = 1 << 12, F_MINUS_POST = 1 << 13, F_EEEE = 1 << 14;
constexpr int LSIGN_PRE = -1, LSIGN_POST = 1, LSIGN_NONE = 0;
constexpr size_t max_item_size = 8;   // NUM_MAX_ITEM_SIZ
constexpr size_t max_roman_len = 15;

struct desc
{
    int pre{0}, post{0}, lsign{LSIGN_NONE}, flag{0}, pre_lsign_num{0}, multi{0}, zero_start{0}, zero_end{0};
    bool is(int f) const { return (flag & f) != 0; }
};

size_t mblen_at(std::string_view s, size_t i)
{
    const auto c = static_cast<unsigned char>(s[i]);
    const size_t n = c < 0x80 ? 1 : (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : (c & 0xf8) == 0xf0 ? 4 : 1;
    return std::min(n, s.size() - i);
}

bool syntax(db_error& e, std::string msg, std::string detail = {})
{
    e = db_error{"42601", std::move(msg), std::move(detail)};
    return false;
}

// NUMDesc_prepare: one action node's effect on the description, with Postgres' refusals.
bool prepare(desc& num, key k, db_error& e)
{
    if (num.is(F_EEEE) && k != key::E)
        return syntax(e, "\"EEEE\" must be the last pattern used");
    switch (k)
    {
    case key::n9:
        if (num.is(F_BRACKET))
            return syntax(e, "\"9\" must be ahead of \"PR\"");
        if (num.is(F_MULTI))
            ++num.multi;
        else if (num.is(F_DECIMAL))
            ++num.post;
        else
            ++num.pre;
        break;
    case key::n0:
        if (num.is(F_BRACKET))
            return syntax(e, "\"0\" must be ahead of \"PR\"");
        if (!num.is(F_ZERO) && !num.is(F_DECIMAL))
        {
            num.flag |= F_ZERO;
            num.zero_start = num.pre + 1;
        }
        if (!num.is(F_DECIMAL))
            ++num.pre;
        else
            ++num.post;
        num.zero_end = num.pre + num.post;
        break;
    case key::B:
        if (num.pre == 0 && num.post == 0 && !num.is(F_ZERO))
            num.flag |= F_BLANK;
        break;
    case key::D:
        num.flag |= F_LDECIMAL;
        [[fallthrough]];
    case key::dec:
        if (num.is(F_DECIMAL))
            return syntax(e, "multiple decimal points");
        if (num.is(F_MULTI))
            return syntax(e, "cannot use \"V\" and decimal point together");
        num.flag |= F_DECIMAL;
        break;
    case key::FM: num.flag |= F_FILLMODE; break;
    case key::S:
        if (num.is(F_LSIGN))
            return syntax(e, "cannot use \"S\" twice");
        if (num.is(F_PLUS) || num.is(F_MINUS) || num.is(F_BRACKET))
            return syntax(e, "cannot use \"S\" and \"PL\"/\"MI\"/\"SG\"/\"PR\" together");
        if (!num.is(F_DECIMAL))
        {
            num.lsign = LSIGN_PRE;
            num.pre_lsign_num = num.pre;
            num.flag |= F_LSIGN;
        }
        else if (num.lsign == LSIGN_NONE)
        {
            num.lsign = LSIGN_POST;
            num.flag |= F_LSIGN;
        }
        break;
    case key::MI:
        if (num.is(F_LSIGN))
            return syntax(e, "cannot use \"S\" and \"MI\" together");
        num.flag |= F_MINUS;
        if (num.is(F_DECIMAL))
            num.flag |= F_MINUS_POST;
        break;
    case key::PL:
        if (num.is(F_LSIGN))
            return syntax(e, "cannot use \"S\" and \"PL\" together");
        num.flag |= F_PLUS;
        if (num.is(F_DECIMAL))
            num.flag |= F_PLUS_POST;
        break;
    case key::SG:
        if (num.is(F_LSIGN))
            return syntax(e, "cannot use \"S\" and \"SG\" together");
        num.flag |= F_MINUS | F_PLUS;
        break;
    case key::PR:
        if (num.is(F_LSIGN) || num.is(F_PLUS) || num.is(F_MINUS))
            return syntax(e, "cannot use \"PR\" and \"S\"/\"PL\"/\"MI\"/\"SG\" together");
        num.flag |= F_BRACKET;
        break;
    case key::rn:
    case key::RN:
        if (num.is(F_ROMAN))
            return syntax(e, "cannot use \"RN\" twice");
        num.flag |= F_ROMAN;
        break;
    case key::V:
        if (num.is(F_DECIMAL))
            return syntax(e, "cannot use \"V\" and decimal point together");
        num.flag |= F_MULTI;
        break;
    case key::E:
        if (num.is(F_EEEE))
            return syntax(e, "cannot use \"EEEE\" twice");
        if (num.is(F_BLANK) || num.is(F_FILLMODE) || num.is(F_LSIGN) || num.is(F_BRACKET) || num.is(F_MINUS) ||
            num.is(F_PLUS) || num.is(F_ROMAN) || num.is(F_MULTI))
            return syntax(e, "\"EEEE\" is incompatible with other formats",
                          "\"EEEE\" may only be used together with digit and decimal point patterns.");
        num.flag |= F_EEEE;
        break;
    default: break;
    }
    if (num.is(F_ROMAN) && (num.flag & ~(F_ROMAN | F_FILLMODE)) != 0)
        return syntax(e, "\"RN\" is incompatible with other formats", "\"RN\" may only be used together with \"FM\".");
    return true;
}

// parse_format for the NUM keywords: keywords, "quoted text" (a backslash quoting the next character), \" outside
// quotes, and every other character as itself.
bool parse(std::string_view s, std::vector<node>& out, desc& num, db_error& e)
{
    size_t i = 0;
    while (i < s.size())
    {
        const keyword* hit = nullptr;
        for (const keyword& k : keywords)
            if (s.substr(i).starts_with(k.name))
            {
                hit = &k;
                break;
            }
        if (hit)
        {
            out.push_back({true, hit->k, {}});
            i += std::strlen(hit->name);
            if (!prepare(num, hit->k, e))
                return false;
            continue;
        }
        if (s[i] == '"')
        {
            ++i;
            while (i < s.size())
            {
                if (s[i] == '"')
                {
                    ++i;
                    break;
                }
                if (s[i] == '\\' && i + 1 < s.size())
                    ++i;
                const size_t l = mblen_at(s, i);
                out.push_back({false, key::comma, std::string(s.substr(i, l))});
                i += l;
            }
            continue;
        }
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '"')
            ++i;
        const size_t l = mblen_at(s, i);
        out.push_back({false, key::comma, std::string(s.substr(i, l))});
        i += l;
    }
    return true;
}

const char* th_of(std::string_view num, bool upper, db_error& e)
{
    if (num.empty() || !std::isdigit(static_cast<unsigned char>(num.back())))
    {
        e = err("22P02", "\"" + std::string(num) + "\" is not a number");
        return nullptr;
    }
    char last = num.back();
    if (num.size() > 1 && num[num.size() - 2] == '1')
        last = 0;
    switch (last)
    {
    case '1': return upper ? "ST" : "st";
    case '2': return upper ? "ND" : "nd";
    case '3': return upper ? "RD" : "rd";
    default: return upper ? "TH" : "th";
    }
}

std::string int_to_roman(int64_t number)
{
    static const char* const rm1[] = {"I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX"};
    static const char* const rm10[] = {"X", "XX", "XXX", "XL", "L", "LX", "LXX", "LXXX", "XC"};
    static const char* const rm100[] = {"C", "CC", "CCC", "CD", "D", "DC", "DCC", "DCCC", "CM"};
    if (number > 3999 || number < 1)
        return std::string(max_roman_len, '#');
    const std::string digits = std::to_string(number);
    std::string r;
    size_t len = digits.size();
    for (const char c : digits)
    {
        const int d = c - '1';
        if (d >= 0)
        {
            if (len == 4)
                r.append(static_cast<size_t>(d + 1), 'M');
            else
                r += (len == 3 ? rm100 : len == 2 ? rm10 : rm1)[d];
        }
        --len;
    }
    return r;
}

int roman_value(char c)
{
    switch (c)
    {
    case 'I': return 1;
    case 'V': return 5;
    case 'X': return 10;
    case 'L': return 50;
    case 'C': return 100;
    case 'D': return 500;
    case 'M': return 1000;
    default: return 0;
    }
}

bool valid_subtraction(char c, char n)
{
    return (c == 'I' && (n == 'V' || n == 'X')) || (c == 'X' && (n == 'L' || n == 'C')) ||
           (c == 'C' && (n == 'D' || n == 'M'));
}

// roman_to_int: the standard form only, -1 for anything else; `p` moves past what it read.
int roman_to_int(std::string_view in, size_t& p)
{
    while (p < in.size() && std::isspace(static_cast<unsigned char>(in[p])))
        ++p;
    char chars[max_roman_len];
    int values[max_roman_len];
    size_t len = 0;
    for (; len < max_roman_len && p < in.size(); ++len)
    {
        const char c = static_cast<char>(std::toupper(static_cast<unsigned char>(in[p])));
        const int v = roman_value(c);
        if (v == 0)
            break;
        chars[len] = c;
        values[len] = v;
        ++p;
    }
    if (len == 0)
        return -1;
    int result = 0, repeat = 1, vs = 0, ls = 0, ds = 0, last_subtracted = 0;
    bool subtracted = false;
    const auto count = [&](char c, int v) {
        if ((vs && v >= 5) || (ls && v >= 50) || (ds && v >= 500))
            return false;
        vs += c == 'V';
        ls += c == 'L';
        ds += c == 'D';
        return true;
    };
    for (size_t i = 0; i < len; ++i)
    {
        const char c = chars[i];
        const int v = values[i];
        if (subtracted && v >= last_subtracted)
            return -1;
        if (!count(c, v))
            return -1;
        if (i + 1 < len)
        {
            const char nc = chars[i + 1];
            const int nv = values[i + 1];
            if (v < nv)
            {
                if (!valid_subtraction(c, nc) || repeat > 1 || !count(nc, nv))
                    return -1;
                ++i;
                repeat = 1;
                subtracted = true;
                last_subtracted = v;
                result += nv - v;
            }
            else
            {
                if (c == nc)
                {
                    if (++repeat > 3)
                        return -1;
                }
                else
                    repeat = 1;
                result += v;
            }
        }
        else
            result += v;
    }
    return result;
}

// NUM_processor writing (to_char): `number` the digits (a '.' among them), or the roman numeral, or '#'s.
class writer
{
public:
    writer(desc& num, const std::string& number, int out_pre_spaces, int sign)
        : m_num(num), m_number(number), m_sign(sign), m_out_pre_spaces(out_pre_spaces)
    {
    }

    bool run(const std::vector<node>& nodes, std::string& out, db_error& e)
    {
        if (m_num.zero_start)
            --m_num.zero_start;
        if (m_num.is(F_EEEE))
        {
            out = m_number;
            return true;
        }
        if (m_num.is(F_PLUS) || m_num.is(F_MINUS))
            m_sign_wrote = !(m_num.is(F_PLUS) && !m_num.is(F_MINUS));
        else
        {
            if (m_sign != '-' && m_num.is(F_FILLMODE))
                m_num.flag &= ~F_BRACKET;
            m_sign_wrote = m_sign == '+' && m_num.is(F_FILLMODE) && !m_num.is(F_LSIGN);
            if (m_num.lsign == LSIGN_PRE && m_num.pre == m_num.pre_lsign_num)
                m_num.lsign = LSIGN_POST;
        }
        m_num_count = m_num.post + m_num.pre - 1;
        if (m_num.is(F_FILLMODE) && m_num.is(F_DECIMAL))
        {
            last_relevant_decnum();
            if (m_last_relevant >= 0 && m_num.zero_end > m_out_pre_spaces)
            {
                const long last_zero = std::min(static_cast<long>(m_number.size()) - 1,
                                                static_cast<long>(m_num.zero_end - m_out_pre_spaces));
                if (m_last_relevant < last_zero)
                    m_last_relevant = last_zero;
            }
        }
        if (!m_sign_wrote && m_out_pre_spaces == 0)
            ++m_num_count;
        for (const node& n : nodes)
        {
            if (!n.action)
            {
                m_out += n.ch;
                continue;
            }
            switch (n.k)
            {
            case key::n9:
            case key::n0:
            case key::dec:
            case key::D: numpart(n.k); break;
            case key::comma:
            case key::G:
                if (!m_num_in)
                {
                    if (!m_num.is(F_FILLMODE))
                        m_out += ' ';
                }
                else
                    m_out += ',';
                break;
            case key::L: m_out += ' '; break;
            case key::RN:
            case key::rn:
            {
                std::string r = m_number.substr(std::min(m_number_p, m_number.size()));
                if (n.k == key::rn)
                    for (char& c : r)
                        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (!m_num.is(F_FILLMODE) && r.size() < 15)
                    r.insert(0, 15 - r.size(), ' ');
                m_out += r;
                break;
            }
            case key::th:
            case key::TH:
            {
                if (m_num.is(F_ROMAN) || (!m_number.empty() && m_number[0] == '#') || m_sign == '-' ||
                    m_num.is(F_DECIMAL))
                    break;
                const char* t = th_of(m_number, n.k == key::TH, e);
                if (!t)
                    return false;
                m_out += t;
                break;
            }
            case key::MI:
                if (m_sign == '-')
                    m_out += '-';
                else if (!m_num.is(F_FILLMODE))
                    m_out += ' ';
                break;
            case key::PL:
                if (m_sign == '+')
                    m_out += '+';
                else if (!m_num.is(F_FILLMODE))
                    m_out += ' ';
                break;
            case key::SG:
                if (m_sign)
                    m_out += static_cast<char>(m_sign);
                break;
            default: break;
            }
        }
        out = m_out.substr(0, m_out.find('\0'));
        return true;
    }

private:
    char at(size_t i) const { return i < m_number.size() ? m_number[i] : '\0'; }

    // get_last_relevant_decnum: the last digit after the point that is not a zero, or the point.
    void last_relevant_decnum()
    {
        const size_t p = m_number.find('.');
        if (p == std::string::npos)
            return;
        m_last_relevant = static_cast<long>(p);
        for (size_t i = p + 1; i < m_number.size(); ++i)
            if (m_number[i] != '0')
                m_last_relevant = static_cast<long>(i);
    }

    bool predec_space() const
    {
        return !m_num.is(F_ZERO) && m_number_p == 0 && at(0) == '0' && m_num.post != 0;
    }

    bool last_is_point() const { return m_last_relevant >= 0 && at(static_cast<size_t>(m_last_relevant)) == '.'; }

    // NUM_numpart_to_char.
    void numpart(key id)
    {
        if (m_num.is(F_ROMAN))
            return;
        m_num_in = false;
        if (!m_sign_wrote &&
            (m_num_curr >= m_out_pre_spaces || (m_num.is(F_ZERO) && m_num.zero_start == m_num_curr)) &&
            (!predec_space() || last_is_point()))
        {
            if (m_num.is(F_LSIGN))
            {
                if (m_num.lsign == LSIGN_PRE)
                {
                    m_out += m_sign == '-' ? '-' : '+';
                    m_sign_wrote = true;
                }
            }
            else if (m_num.is(F_BRACKET))
            {
                m_out += m_sign == '+' ? ' ' : '<';
                m_sign_wrote = true;
            }
            else if (m_sign == '+')
            {
                if (!m_num.is(F_FILLMODE))
                    m_out += ' ';
                m_sign_wrote = true;
            }
            else if (m_sign == '-')
            {
                m_out += '-';
                m_sign_wrote = true;
            }
        }
        if (m_num_curr < m_out_pre_spaces && (m_num.zero_start > m_num_curr || !m_num.is(F_ZERO)))
        {
            if (!m_num.is(F_FILLMODE))
                m_out += ' ';
        }
        else if (m_num.is(F_ZERO) && m_num_curr < m_out_pre_spaces && m_num.zero_start <= m_num_curr)
        {
            m_out += '0';
            m_num_in = true;
        }
        else
        {
            if (at(m_number_p) == '.')
            {
                if (!last_is_point() || m_num.is(F_FILLMODE))
                    m_out += '.';
            }
            else
            {
                if (m_last_relevant >= 0 && static_cast<long>(m_number_p) > m_last_relevant && id != key::n0)
                {
                }
                else if (predec_space())
                {
                    if (!m_num.is(F_FILLMODE))
                        m_out += ' ';
                    else if (last_is_point())
                        m_out += '0';
                }
                else
                {
                    // Past the digits this writes the terminator, which ends the text there, as in Postgres.
                    m_out += at(m_number_p);
                    m_num_in = true;
                }
            }
            if (at(m_number_p))
                ++m_number_p;
        }
        int end = m_num_count + (m_out_pre_spaces ? 1 : 0) + (m_num.is(F_DECIMAL) ? 1 : 0);
        if (m_last_relevant >= 0 && m_last_relevant == static_cast<long>(m_number_p))
            end = m_num_curr;
        if (m_num_curr + 1 == end)
        {
            if (m_sign_wrote && m_num.is(F_BRACKET))
                m_out += m_sign == '+' ? ' ' : '>';
            else if (m_num.is(F_LSIGN) && m_num.lsign == LSIGN_POST)
                m_out += m_sign == '-' ? '-' : '+';
        }
        ++m_num_curr;
    }

    desc& m_num;
    const std::string& m_number;
    int m_sign;
    int m_out_pre_spaces;
    bool m_sign_wrote{false};
    bool m_num_in{false};
    int m_num_count{0};
    int m_num_curr{0};
    size_t m_number_p{0};
    long m_last_relevant{-1};
    std::string m_out;
};

// NUM_processor reading (to_number): the number's text, its first character the sign (' ', '-' or '+').
class reader
{
public:
    reader(desc& num, std::string_view in) : m_num(num), m_in(in) {}

    bool run(const std::vector<node>& nodes, size_t fmt_len, std::string& number, db_error& e)
    {
        if (m_num.zero_start)
            --m_num.zero_start;
        if (m_num.is(F_EEEE))
        {
            e = err("0A000", "\"EEEE\" not supported for input");
            return false;
        }
        m_number.assign(fmt_len * max_item_size + 2, '\0');
        m_number[0] = ' ';
        m_np = 1;
        for (const node& n : nodes)
        {
            if (overload())
                break;
            if (!n.action)
            {
                m_p += mblen_at(m_in, m_p);
                continue;
            }
            switch (n.k)
            {
            case key::n9:
            case key::n0:
            case key::dec:
            case key::D: numpart(n.k); break;
            case key::comma:
                if (m_num.is(F_FILLMODE) || cur() != ',')
                    continue;
                break;
            case key::G:
                if (m_num.is(F_FILLMODE) || !amount(1) || cur() != ',')
                    continue;
                break;
            case key::L: eat_non_data(1); continue;
            case key::RN:
            case key::rn:
            {
                const int r = roman_to_int(m_in, m_p);
                if (r < 0)
                {
                    e = err("22P02", "invalid Roman numeral");
                    return false;
                }
                const std::string d = std::to_string(r);
                for (const char c : d)
                    m_number[m_np++] = c;
                m_num.pre = static_cast<int>(d.size());
                m_num.post = 0;
                continue;
            }
            case key::th:
            case key::TH:
                if (m_num.is(F_ROMAN) || m_number[0] == '#' || m_num.is(F_DECIMAL))
                    continue;
                eat_non_data(2);
                continue;
            case key::MI:
                if (cur() == '-')
                    m_number[0] = '-';
                else
                {
                    eat_non_data(1);
                    continue;
                }
                break;
            case key::PL:
                if (cur() == '+')
                    m_number[0] = '+';
                else
                {
                    eat_non_data(1);
                    continue;
                }
                break;
            case key::SG:
                if (cur() == '-' || cur() == '+')
                    m_number[0] = cur();
                else
                {
                    eat_non_data(1);
                    continue;
                }
                break;
            default: continue;
            }
            ++m_p;
        }
        if (m_number[m_np - 1] == '.')
            m_number[m_np - 1] = '\0';
        else
            m_number[m_np] = '\0';
        m_num.post = m_read_post;
        number = m_number.substr(0, m_number.find('\0'));
        return true;
    }

private:
    bool overload() const { return m_p >= m_in.size(); }
    bool amount(size_t s) const { return m_p + s <= m_in.size(); }
    char cur() const { return m_p < m_in.size() ? m_in[m_p] : '\0'; }
    bool digit_at(size_t i) const { return i < m_in.size() && std::isdigit(static_cast<unsigned char>(m_in[i])); }

    void eat_non_data(int n)
    {
        while (n-- > 0)
        {
            if (overload() || std::strchr("0123456789.,+-", cur()) != nullptr)
                break;
            m_p += mblen_at(m_in, m_p);
        }
    }

    // NUM_numpart_from_char.
    void numpart(key id)
    {
        bool isread = false;
        if (overload())
            return;
        if (cur() == ' ')
            ++m_p;
        if (overload())
            return;
        if (m_number[0] == ' ' && (id == key::n0 || id == key::n9) && m_read_pre + m_read_post == 0)
        {
            if (m_num.is(F_LSIGN) && m_num.lsign == LSIGN_PRE)
            {
                if (cur() == '-' || cur() == '+')
                    m_number[0] = m_in[m_p++];
            }
            else if (cur() == '-' || (m_num.is(F_BRACKET) && cur() == '<'))
            {
                m_number[0] = '-';
                ++m_p;
            }
            else if (cur() == '+')
            {
                m_number[0] = '+';
                ++m_p;
            }
        }
        if (overload())
            return;
        if (digit_at(m_p))
        {
            if (m_read_dec && m_read_post == m_num.post)
                return;
            m_number[m_np++] = m_in[m_p];
            if (m_read_dec)
                ++m_read_post;
            else
                ++m_read_pre;
            isread = true;
        }
        else if (m_num.is(F_DECIMAL) && !m_read_dec && amount(1) && cur() == '.')
        {
            m_number[m_np++] = '.';
            m_read_dec = true;
            isread = true;
        }
        if (overload())
            return;
        if (m_number[0] == ' ' && m_read_pre + m_read_post > 0)
        {
            if (m_num.is(F_LSIGN) && isread && m_p + 1 < m_in.size() && !digit_at(m_p + 1))
            {
                const size_t tmp = m_p++;
                if (amount(1) && (cur() == '-' || cur() == '+'))
                    m_number[0] = cur();
                if (m_number[0] == ' ')
                    m_p = tmp;
            }
            else if (!isread && !m_num.is(F_LSIGN) && (m_num.is(F_PLUS) || m_num.is(F_MINUS)))
            {
                if (cur() == '-' || cur() == '+')
                    m_number[0] = cur();
            }
        }
    }

    desc& m_num;
    std::string_view m_in;
    size_t m_p{0};
    std::string m_number;
    size_t m_np{1};
    int m_read_pre{0}, m_read_post{0};
    bool m_read_dec{false};
};

// Postgres' own snprintf for a double: NaN and the infinities by name, anything else as C prints it.
std::string pg_printf(const char* f, int prec, double v)
{
    if (std::isnan(v))
        return "NaN";
    if (std::isinf(v))
        return v < 0 ? "-Infinity" : (std::strchr(f, '+') ? "+Infinity" : "Infinity");
    const int n = std::snprintf(nullptr, 0, f, prec, v);
    std::string s(static_cast<size_t>(n), '\0');
    std::snprintf(s.data(), s.size() + 1, f, prec, v);
    return s;
}

// numeric_out_sci: the leading digit before the point, `scale` digits after it, rounded, then e+NN.
std::string numeric_sci(const numeric& v, int scale)
{
    const numeric a = v.abs();
    int exp10 = 0;
    if (!a.zero())
    {
        const std::string txt = a.text();
        const size_t dot = txt.find('.');
        const std::string ip = dot == std::string::npos ? txt : txt.substr(0, dot);
        if (ip != "0")
            exp10 = static_cast<int>(ip.size()) - 1;
        else
        {
            size_t k = dot + 1;
            while (k < txt.size() && txt[k] == '0')
                ++k;
            exp10 = -static_cast<int>(k - dot);
        }
    }
    numeric p10 = numeric::from_int(1);
    for (int k = 0; k < std::abs(exp10); ++k)
        p10 = numeric::mul(p10, numeric::from_int(10));
    numeric q;
    if (exp10 >= 0)
    {
        if (!numeric::div_trunc(a, p10, scale + 20, q))
            q = a;
    }
    else
        q = numeric::mul(a, p10);
    char eb[16];
    std::snprintf(eb, sizeof eb, "e%c%02d", exp10 < 0 ? '-' : '+', std::abs(exp10));
    return (v.negative() ? "-" : "") + q.round(scale).text() + eb;
}

// The digits a value gives the processor: its text without the sign, padded, or '#'s when it overflows the template.
void digits_of(std::string orgnum, desc& num, std::string& numstr, int& out_pre_spaces, int& sign, bool pad_post)
{
    if (!orgnum.empty() && orgnum[0] == '-')
    {
        sign = '-';
        orgnum.erase(0, 1);
    }
    else
        sign = '+';
    size_t pre_len = orgnum.find('.');
    if (pre_len == std::string::npos)
        pre_len = orgnum.size();
    if (pad_post && num.post)
        orgnum += "." + std::string(static_cast<size_t>(num.post), '0');
    numstr = std::move(orgnum);
    if (static_cast<int>(pre_len) < num.pre)
        out_pre_spaces = num.pre - static_cast<int>(pre_len);
    else if (static_cast<int>(pre_len) > num.pre)
    {
        numstr.assign(static_cast<size_t>(num.pre + num.post + 1), '#');
        numstr[static_cast<size_t>(num.pre)] = '.';
    }
}

std::string sharp_eeee(const desc& num)
{
    std::string s(static_cast<size_t>(num.pre + num.post + 6), '#');
    s[0] = ' ';
    s[static_cast<size_t>(num.pre + 1)] = '.';
    return s;
}

// int4mul and int8mul by 10^multi through dtoi4/dtoi8, as Postgres 18 refuses the overflow.
bool scale_int(int64_t& value, int multi, bool is_int4, db_error& e)
{
    const double m = std::pow(10.0, multi);
    const char* const msg = is_int4 ? "integer out of range" : "bigint out of range";
    const double lim = is_int4 ? 2147483648.0 : 9223372036854775808.0;
    if (!(m < lim))
    {
        e = err("22003", msg);
        return false;
    }
    int64_t r = 0;
    if (__builtin_mul_overflow(value, static_cast<int64_t>(m), &r) ||
        (is_int4 && (r > INT32_MAX || r < INT32_MIN)))
    {
        e = err("22003", msg);
        return false;
    }
    value = r;
    return true;
}

template <type_oid T>
ROW_FN(to_char_num)
{
    UNUSED_ROW;
    const std::string_view fmt = sv(a[1]);
    if (fmt.empty())
    {
        o = bytes_out(cx, {});
        return true;
    }
    std::vector<node> nodes;
    desc num;
    if (!parse(fmt, nodes, num, e))
        return false;
    std::string numstr;
    int out_pre_spaces = 0, sign = 0;
    if constexpr (T == types::int4 || T == types::int8)
    {
        int64_t value = T == types::int4 ? a[0].i32 : a[0].i64;
        if (num.is(F_ROMAN))
            numstr = int_to_roman(value > INT32_MAX || value < INT32_MIN ? INT32_MAX : value);
        else if (num.is(F_EEEE))
        {
            if (T == types::int4)
            {
                numstr = pg_printf("%+.*e", num.post, static_cast<double>(value));
                if (numstr[0] == '+')
                    numstr[0] = ' ';
            }
            else
            {
                numstr = numeric_sci(numeric::from_int(value), num.post);
                if (numstr[0] != '-')
                    numstr.insert(0, 1, ' ');
            }
        }
        else
        {
            if (num.is(F_MULTI))
            {
                if (!scale_int(value, num.multi, T == types::int4, e))
                    return false;
                num.pre += num.multi;
            }
            digits_of(std::to_string(value), num, numstr, out_pre_spaces, sign, true);
        }
    }
    else if constexpr (T == types::numeric)
    {
        const numeric& value = *a[0].num;
        if (num.is(F_ROMAN))
        {
            int64_t iv = 0;
            numstr = int_to_roman(value.to_int64(iv) && iv <= INT32_MAX && iv >= INT32_MIN ? iv : INT32_MAX);
        }
        else if (num.is(F_EEEE))
        {
            if (!value.finite())
                numstr = sharp_eeee(num);
            else
            {
                numstr = numeric_sci(value, num.post);
                if (numstr[0] != '-')
                    numstr.insert(0, 1, ' ');
            }
        }
        else
        {
            numeric val = value;
            if (num.is(F_MULTI))
            {
                numeric p;
                std::string state, msg;
                if (!numeric::power(numeric::from_int(10), numeric::from_int(num.multi), p, state, msg))
                {
                    e = err(state, msg);
                    return false;
                }
                val = numeric::mul(value, p);
                num.pre += num.multi;
            }
            digits_of(val.round(num.post).text(), num, numstr, out_pre_spaces, sign, false);
        }
    }
    else
    {
        // float4 and float8: their own rounding and at most FLT_DIG or DBL_DIG digits.
        constexpr bool f4 = T == types::float4;
        const double value = f4 ? a[0].f32 : a[0].f64;
        if (num.is(F_ROMAN))
        {
            const double r = std::rint(value);
            numstr = int_to_roman(!std::isnan(r) && r >= -2147483648.0 && r < 2147483648.0 ? static_cast<int64_t>(r)
                                                                                           : INT32_MAX);
        }
        else if (num.is(F_EEEE))
        {
            if (std::isnan(value) || std::isinf(value))
                numstr = sharp_eeee(num);
            else
            {
                numstr = pg_printf("%+.*e", num.post, value);
                if (numstr[0] == '+')
                    numstr[0] = ' ';
            }
        }
        else
        {
            double val = value;
            if (num.is(F_MULTI))
            {
                if (f4)
                    val = static_cast<float>(a[0].f32 * static_cast<float>(std::pow(10.0, num.multi)));
                else
                    val = value * std::pow(10.0, num.multi);
                num.pre += num.multi;
            }
            const int dig = f4 ? FLT_DIG : DBL_DIG;
            const int pre_len = static_cast<int>(pg_printf("%.*f", 0, std::fabs(val)).size());
            if (pre_len >= dig)
                num.post = 0;
            else if (pre_len + num.post > dig)
                num.post = dig - pre_len;
            digits_of(pg_printf("%.*f", num.post, val), num, numstr, out_pre_spaces, sign, false);
        }
    }
    std::string s;
    writer w(num, numstr, out_pre_spaces, sign);
    if (!w.run(nodes, s, e))
        return false;
    o = bytes_out(cx, std::move(s));
    return true;
}

ROW_FN(to_number_fn)
{
    UNUSED_ROW;
    const std::string_view fmt = sv(a[1]);
    if (fmt.empty())
        return on = true, true;
    std::vector<node> nodes;
    desc num;
    if (!parse(fmt, nodes, num, e))
        return false;
    std::string numstr;
    reader r(num, sv(a[0]));
    if (!r.run(nodes, fmt.size(), numstr, e))
        return false;
    const int scale = num.post;
    const int precision = num.pre + num.multi + scale;
    numeric v;
    bool overflow = false;
    if (!numeric::parse(numstr, v, &overflow))
    {
        e = overflow ? err("22003", "value overflows numeric format")
                     : err("22P02", "invalid input syntax for type numeric: \"" + numstr + "\"");
        return false;
    }
    std::string why;
    if (!v.apply_typmod(precision, scale, why))
    {
        e = db_error{"22003", "numeric field overflow", why};
        return false;
    }
    if (num.is(F_MULTI))
    {
        numeric p;
        std::string state, msg;
        if (!numeric::power(numeric::from_int(10), numeric::from_int(-num.multi), p, state, msg))
        {
            e = err(state, msg);
            return false;
        }
        v = numeric::mul(v, p);
    }
    o.num = cx.out->own(std::move(v));
    return true;
}

}   // namespace

void register_numfmt(registry& g)
{
    using namespace types;
    add_fn(g, "to_char", {int4, text}, text, to_char_num<int4>, true, volatility::stable);
    add_fn(g, "to_char", {int8, text}, text, to_char_num<int8>, true, volatility::stable);
    add_fn(g, "to_char", {float4, text}, text, to_char_num<float4>, true, volatility::stable);
    add_fn(g, "to_char", {float8, text}, text, to_char_num<float8>, true, volatility::stable);
    add_fn(g, "to_char", {types::numeric, text}, text, to_char_num<types::numeric>, true, volatility::stable);
    add_fn(g, "to_number", {text, text}, types::numeric, to_number_fn, true, volatility::stable);
}

}   // namespace socketley::sql::db::fn
