#include "hujson.h"

namespace socketley::json
{

namespace
{

void place(std::string_view in, size_t at, hujson_error& err)
{
    err.line = 1;
    err.column = 1;
    for (size_t i = 0; i < at && i < in.size(); ++i)
    {
        if (in[i] == '\n')
        {
            ++err.line;
            err.column = 1;
        }
        else
            ++err.column;
    }
}

}   // namespace

std::string hujson_error::text() const
{
    return "line " + std::to_string(line) + ", column " + std::to_string(column) + ": " + why;
}

bool standardize(std::string_view in, std::string& out, size_t& at)
{
    out.assign(in);
    bool in_string = false;
    // Comments first, a string's slashes and quotes left alone.
    for (size_t i = 0; i < out.size(); ++i)
    {
        const char c = out[i];
        if (in_string)
        {
            if (c == '\\')
                ++i;
            else if (c == '"')
                in_string = false;
            continue;
        }
        if (c == '"')
            in_string = true;
        else if (c == '/' && i + 1 < out.size() && out[i + 1] == '/')
            for (; i < out.size() && out[i] != '\n'; ++i)
                out[i] = ' ';
        else if (c == '/' && i + 1 < out.size() && out[i + 1] == '*')
        {
            const size_t end = out.find("*/", i + 2);
            if (end == std::string::npos)
            {
                at = i;
                return false;
            }
            for (size_t k = i; k < end + 2; ++k)
                if (out[k] != '\n')
                    out[k] = ' ';
            i = end + 1;
        }
    }
    // Then each comma whose next byte past blanks closes its array or object.
    in_string = false;
    for (size_t i = 0; i < out.size(); ++i)
    {
        const char c = out[i];
        if (in_string)
        {
            if (c == '\\')
                ++i;
            else if (c == '"')
                in_string = false;
            continue;
        }
        if (c == '"')
            in_string = true;
        else if (c == ',')
        {
            size_t k = i + 1;
            while (k < out.size() && (out[k] == ' ' || out[k] == '\t' || out[k] == '\n' || out[k] == '\r'))
                ++k;
            if (k < out.size() && (out[k] == '}' || out[k] == ']'))
                out[i] = ' ';
        }
    }
    return true;
}

bool read_hujson(std::string_view in, jvalue& out, hujson_error& err, json_policy policy)
{
    std::string plain;
    size_t at = 0;
    if (!standardize(in, plain, at))
    {
        place(in, at, err);
        err.why = "a comment is never closed";
        return false;
    }
    json_reader r(plain, policy);
    if (!r.document(out))
    {
        place(in, r.error_at(), err);
        err.why = "not JSON here (or a name given twice, or nested past " + std::to_string(policy.max_depth) + ")";
        return false;
    }
    return true;
}

}   // namespace socketley::json
