#include "phonetic.h"

#include <initializer_list>

namespace socketley::search::rq
{

namespace
{

// The word being coded, upper case and followed by spaces, so a rule may look a few letters past its end.
struct dm_word
{
    std::string w;
    int n{0};

    explicit dm_word(std::string_view in)
    {
        w.reserve(in.size() + 6);
        for (const char c : in)
            w.push_back(c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c);
        n = static_cast<int>(w.size());
        w.append(6, ' ');
    }

    char at(int i) const { return i < 0 || i >= static_cast<int>(w.size()) ? '\0' : w[static_cast<size_t>(i)]; }

    bool vowel(int i) const
    {
        const char c = at(i);
        return i >= 0 && i < n && (c == 'A' || c == 'E' || c == 'I' || c == 'O' || c == 'U' || c == 'Y');
    }

    // Whether one of `alts` (all of one length) is spelled from `i` on.
    bool is(int i, std::initializer_list<std::string_view> alts) const
    {
        if (i < 0)
            return false;
        for (const std::string_view a : alts)
            if (static_cast<size_t>(i) + a.size() <= w.size() && std::string_view(w).substr(static_cast<size_t>(i), a.size()) == a)
                return true;
        return false;
    }

    bool any_of(int i, std::string_view letters) const
    {
        const char c = at(i);
        return i >= 0 && c != '\0' && letters.find(c) != std::string_view::npos;
    }
};

}   // namespace

std::string metaphone_primary(std::string_view word)
{
    const dm_word d(word);
    const int n = d.n;
    const int last = n - 1;
    std::string p;
    if (n == 0)
        return p;
    // Names from German and the Slavic languages keep some letters another word would soften.
    const bool slavo = d.w.find('W') < static_cast<size_t>(n) || d.w.find('K') < static_cast<size_t>(n) ||
                       d.w.find("CZ") < static_cast<size_t>(n) || d.w.find("WITZ") < static_cast<size_t>(n);
    const bool germanic = d.is(0, {"VAN ", "VON "}) || d.is(0, {"SCH"});
    int i = 0;
    if (d.is(0, {"GN", "KN", "PN", "WR", "PS"}))
        i = 1;
    if (d.at(0) == 'X')
    {
        p += 'S';
        i = 1;
    }
    while (i < n)
    {
        const char c = d.at(i);
        switch (c)
        {
            case 'A': case 'E': case 'I': case 'O': case 'U': case 'Y':
                if (i == 0)
                    p += 'A';
                ++i;
                break;
            case 'B':
                p += 'P';
                i += d.at(i + 1) == 'B' ? 2 : 1;
                break;
            case 'C':
                if (i > 1 && !d.vowel(i - 2) && d.is(i - 1, {"ACH"}) && d.at(i + 2) != 'I' &&
                    (d.at(i + 2) != 'E' || d.is(i - 2, {"BACHER", "MACHER"})))
                {
                    p += 'K';
                    i += 2;
                    break;
                }
                if (i == 0 && d.is(0, {"CAESAR"}))
                {
                    p += 'S';
                    i += 2;
                    break;
                }
                if (d.is(i, {"CHIA"}))
                {
                    p += 'K';
                    i += 2;
                    break;
                }
                if (d.is(i, {"CH"}))
                {
                    if (i > 0 && d.is(i, {"CHAE"}))
                        p += 'K';
                    else if (i == 0 && (d.is(i + 1, {"HARAC", "HARIS"}) || d.is(i + 1, {"HOR", "HYM", "HIA", "HEM"})) &&
                             !d.is(0, {"CHORE"}))
                        p += 'K';
                    else if (germanic || d.is(i - 2, {"ORCHES", "ARCHIT", "ORCHID"}) || d.any_of(i + 2, "TS") ||
                             ((d.any_of(i - 1, "AOUE") || i == 0) && d.any_of(i + 2, "LRNMBHFVW ")))
                        p += 'K';
                    else if (i > 0)
                        p += d.is(0, {"MC"}) ? 'K' : 'X';
                    else
                        p += 'X';
                    i += 2;
                    break;
                }
                if (d.is(i, {"CZ"}) && !d.is(i - 2, {"WICZ"}))
                {
                    p += 'S';
                    i += 2;
                    break;
                }
                if (d.is(i + 1, {"CIA"}))
                {
                    p += 'X';
                    i += 3;
                    break;
                }
                if (d.is(i, {"CC"}) && !(i == 1 && d.at(0) == 'M'))
                {
                    if (d.any_of(i + 2, "IEH") && !d.is(i + 2, {"HU"}))
                    {
                        p += (i == 1 && d.at(0) == 'A') || d.is(i - 1, {"UCCEE", "UCCES"}) ? "KS" : "X";
                        i += 3;
                    }
                    else
                    {
                        p += 'K';
                        i += 2;
                    }
                    break;
                }
                if (d.is(i, {"CK", "CG", "CQ"}))
                {
                    p += 'K';
                    i += 2;
                    break;
                }
                if (d.is(i, {"CI", "CE", "CY"}))
                {
                    p += 'S';
                    i += 2;
                    break;
                }
                p += 'K';
                if (d.is(i + 1, {" C", " Q", " G"}))
                    i += 3;
                else if (d.any_of(i + 1, "CKQ") && !d.is(i + 1, {"CE", "CI"}))
                    i += 2;
                else
                    ++i;
                break;
            case 'D':
                if (d.is(i, {"DG"}))
                {
                    if (d.any_of(i + 2, "IEY"))
                    {
                        p += 'J';
                        i += 3;
                    }
                    else
                    {
                        p += "TK";
                        i += 2;
                    }
                    break;
                }
                p += 'T';
                i += d.is(i, {"DT", "DD"}) ? 2 : 1;
                break;
            case 'F':
                p += 'F';
                i += d.at(i + 1) == 'F' ? 2 : 1;
                break;
            case 'G':
                if (d.at(i + 1) == 'H')
                {
                    if (i > 0 && !d.vowel(i - 1))
                    {
                        p += 'K';
                        i += 2;
                        break;
                    }
                    if (i == 0)
                    {
                        p += d.at(i + 2) == 'I' ? 'J' : 'K';
                        i += 2;
                        break;
                    }
                    if ((i > 1 && d.any_of(i - 2, "BHD")) || (i > 2 && d.any_of(i - 3, "BHD")) || (i > 3 && d.any_of(i - 4, "BH")))
                    {
                        i += 2;
                        break;
                    }
                    if (i > 2 && d.at(i - 1) == 'U' && d.any_of(i - 3, "CGLRT"))
                        p += 'F';
                    else if (i > 0 && d.at(i - 1) != 'I')
                        p += 'K';
                    i += 2;
                    break;
                }
                if (d.at(i + 1) == 'N')
                {
                    if (i == 1 && d.vowel(0) && !slavo)
                        p += "KN";
                    else if (!d.is(i + 2, {"EY"}) && d.at(i + 1) != 'Y' && !slavo)
                        p += 'N';
                    else
                        p += "KN";
                    i += 2;
                    break;
                }
                if (d.is(i + 1, {"LI"}) && !slavo)
                {
                    p += "KL";
                    i += 2;
                    break;
                }
                if (i == 0 && (d.at(i + 1) == 'Y' || d.is(i + 1, {"ES", "EP", "EB", "EL", "EY", "IB", "IL", "IN", "IE", "EI", "ER"})))
                {
                    p += 'K';
                    i += 2;
                    break;
                }
                if ((d.is(i + 1, {"ER"}) || d.at(i + 1) == 'Y') && !d.is(0, {"DANGER", "RANGER", "MANGER"}) &&
                    !d.any_of(i - 1, "EI") && !d.is(i - 1, {"RGY", "OGY"}))
                {
                    p += 'K';
                    i += 2;
                    break;
                }
                if (d.any_of(i + 1, "EIY") || d.is(i - 1, {"AGGI", "OGGI"}))
                {
                    p += germanic || d.is(i + 1, {"ET"}) ? 'K' : 'J';
                    i += 2;
                    break;
                }
                p += 'K';
                i += d.at(i + 1) == 'G' ? 2 : 1;
                break;
            case 'H':
                if ((i == 0 || d.vowel(i - 1)) && d.vowel(i + 1))
                {
                    p += 'H';
                    i += 2;
                }
                else
                    ++i;
                break;
            case 'J':
                if (d.is(i, {"JOSE"}) || d.is(0, {"SAN "}))
                {
                    p += (i == 0 && d.at(i + 4) == ' ') || d.is(0, {"SAN "}) ? 'H' : 'J';
                    ++i;
                    break;
                }
                if (i == 0)
                    p += 'J';
                else if (d.vowel(i - 1) && !slavo && (d.at(i + 1) == 'A' || d.at(i + 1) == 'O'))
                    p += 'J';
                else if (i == last)
                    p += 'J';
                else if (!d.any_of(i + 1, "LTKSNMBZ") && !d.any_of(i - 1, "SKL"))
                    p += 'J';
                i += d.at(i + 1) == 'J' ? 2 : 1;
                break;
            case 'K':
                p += 'K';
                i += d.at(i + 1) == 'K' ? 2 : 1;
                break;
            case 'L':
                if (d.at(i + 1) == 'L')
                {
                    // Spanish -illo, -illa and -alle, whose double L is no L at all.
                    if ((i == n - 3 && d.is(i - 1, {"ILLO", "ILLA", "ALLE"})) ||
                        ((d.is(last - 1, {"AS", "OS"}) || d.any_of(last, "AO")) && d.is(i - 1, {"ALLE"})))
                    {
                        p += 'L';
                        i += 2;
                        break;
                    }
                    i += 2;
                }
                else
                    ++i;
                p += 'L';
                break;
            case 'M':
                i += (d.is(i - 1, {"UMB"}) && (i + 1 == last || d.is(i + 2, {"ER"}))) || d.at(i + 1) == 'M' ? 2 : 1;
                p += 'M';
                break;
            case 'N':
                p += 'N';
                i += d.at(i + 1) == 'N' ? 2 : 1;
                break;
            case 'P':
                if (d.at(i + 1) == 'H')
                {
                    p += 'F';
                    i += 2;
                    break;
                }
                p += 'P';
                i += d.any_of(i + 1, "PB") ? 2 : 1;
                break;
            case 'Q':
                p += 'K';
                i += d.at(i + 1) == 'Q' ? 2 : 1;
                break;
            case 'R':
                // A French -ier at the end is not sounded.
                if (!(i == last && !slavo && d.is(i - 2, {"IE"}) && !d.is(i - 4, {"ME", "MA"})))
                    p += 'R';
                i += d.at(i + 1) == 'R' ? 2 : 1;
                break;
            case 'S':
                if (d.is(i - 1, {"ISL", "YSL"}))
                {
                    ++i;
                    break;
                }
                if (i == 0 && d.is(0, {"SUGAR"}))
                {
                    p += 'X';
                    ++i;
                    break;
                }
                if (d.is(i, {"SH"}))
                {
                    p += d.is(i + 1, {"HEIM", "HOEK", "HOLM", "HOLZ"}) ? 'S' : 'X';
                    i += 2;
                    break;
                }
                if (d.is(i, {"SIO", "SIA"}) || d.is(i, {"SIAN"}))
                {
                    p += 'S';
                    i += 3;
                    break;
                }
                if ((i == 0 && d.any_of(i + 1, "MNLW")) || d.at(i + 1) == 'Z')
                {
                    p += 'S';
                    i += d.at(i + 1) == 'Z' ? 2 : 1;
                    break;
                }
                if (d.is(i, {"SC"}))
                {
                    if (d.at(i + 2) == 'H')
                    {
                        if (d.is(i + 3, {"OO", "ER", "EN", "UY", "ED", "EM"}))
                            p += d.is(i + 3, {"ER", "EN"}) ? "X" : "SK";
                        else
                            p += 'X';
                        i += 3;
                        break;
                    }
                    p += d.any_of(i + 2, "IEY") ? "S" : "SK";
                    i += 3;
                    break;
                }
                // French -ais and -ois at the end are not sounded.
                if (!(i == last && d.is(i - 2, {"AI", "OI"})))
                    p += 'S';
                i += d.any_of(i + 1, "SZ") ? 2 : 1;
                break;
            case 'T':
                if (d.is(i, {"TION"}))
                {
                    p += 'X';
                    i += 3;
                    break;
                }
                if (d.is(i, {"TIA", "TCH"}))
                {
                    p += 'X';
                    i += 3;
                    break;
                }
                if (d.is(i, {"TH"}) || d.is(i, {"TTH"}))
                {
                    p += d.is(i + 2, {"OM", "AM"}) || germanic ? 'T' : '0';
                    i += 2;
                    break;
                }
                p += 'T';
                i += d.any_of(i + 1, "TD") ? 2 : 1;
                break;
            case 'V':
                p += 'F';
                i += d.at(i + 1) == 'V' ? 2 : 1;
                break;
            case 'W':
                if (d.is(i, {"WR"}))
                {
                    p += 'R';
                    i += 2;
                    break;
                }
                if (i == 0 && (d.vowel(i + 1) || d.is(i, {"WH"})))
                    p += 'A';
                if ((i == last && d.vowel(i - 1)) || d.is(i - 1, {"EWSKI", "EWSKY", "OWSKI", "OWSKY"}) || d.is(0, {"SCH"}))
                {
                    ++i;
                    break;
                }
                if (d.is(i, {"WICZ", "WITZ"}))
                {
                    p += "TS";
                    i += 4;
                    break;
                }
                ++i;
                break;
            case 'X':
                if (!(i == last && (d.is(i - 3, {"IAU", "EAU"}) || d.is(i - 2, {"AU", "OU"}))))
                    p += "KS";
                i += d.any_of(i + 1, "CX") ? 2 : 1;
                break;
            case 'Z':
                if (d.at(i + 1) == 'H')
                {
                    p += 'J';
                    i += 2;
                    break;
                }
                p += 'S';
                i += d.at(i + 1) == 'Z' ? 2 : 1;
                break;
            default:
                ++i;
                break;
        }
    }
    if (p.size() > 4)
        p.resize(4);
    return p;
}

}   // namespace socketley::search::rq
