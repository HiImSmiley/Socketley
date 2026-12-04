#include "pg_types.h"

#include "../json/json_doc.h"
#include "../json/json_escape.h"

namespace socketley::sql::pg
{

namespace
{

// A number as JSON's grammar has it: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?, with `whole` no fraction or
// exponent, so a text the server should never send (00, +1, 1., NaN) goes as a string and the line stays valid.
bool json_number(std::string_view s, bool whole)
{
    size_t i = 0;
    const auto digits = [&] {
        const size_t from = i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9')
            ++i;
        return i > from;
    };
    if (i < s.size() && s[i] == '-')
        ++i;
    if (i < s.size() && s[i] == '0')
        ++i;
    else if (!digits())
        return false;
    if (whole)
        return i == s.size();
    if (i < s.size() && s[i] == '.')
    {
        ++i;
        if (!digits())
            return false;
    }
    if (i < s.size() && (s[i] == 'e' || s[i] == 'E'))
    {
        ++i;
        if (i < s.size() && (s[i] == '+' || s[i] == '-'))
            ++i;
        if (!digits())
            return false;
    }
    return i == s.size();
}

void string_into(std::string& out, std::string_view s) { socketley::json::quote_bytes_into(out, s); }

}   // namespace

void to_json(uint32_t type_oid, std::string_view text, std::string& out)
{
    switch (type_oid)
    {
    case oid::boolean:
        if (text == "t" || text == "f")
        {
            out += text == "t" ? "true" : "false";
            return;
        }
        break;
    case oid::int2:
    case oid::int4:
    case oid::int8:
    case oid::oid:
        if (json_number(text, true))
        {
            out += text;
            return;
        }
        break;
    case oid::float4:
    case oid::float8:
        if (json_number(text, false))
        {
            out += text;
            return;
        }
        break;
    case oid::json:
    case oid::jsonb:
        // A source's text goes in as JSON only where a change line's reader takes it back, two levels down.
        {
            socketley::json::jvalue v;
            socketley::json::json_reader r(text, {.max_depth = socketley::json::document_depth - 2, .object_root = false});
            if (r.document(v))
            {
                out += text;
                return;
            }
        }
        break;
    default: break;
    }
    string_into(out, text);
}

std::string type_name(uint32_t type_oid)
{
    switch (type_oid)
    {
    case oid::boolean: return "bool";
    case oid::bytea: return "bytea";
    case oid::name: return "name";
    case oid::int8: return "int8";
    case oid::int2: return "int2";
    case oid::int4: return "int4";
    case oid::text: return "text";
    case oid::oid: return "oid";
    case oid::json: return "json";
    case oid::float4: return "float4";
    case oid::float8: return "float8";
    case oid::bpchar: return "bpchar";
    case oid::varchar: return "varchar";
    case oid::date: return "date";
    case oid::time: return "time";
    case oid::timestamp: return "timestamp";
    case oid::timestamptz: return "timestamptz";
    case oid::interval: return "interval";
    case oid::timetz: return "timetz";
    case oid::numeric: return "numeric";
    case oid::uuid: return "uuid";
    case oid::jsonb: return "jsonb";
    default: return "oid:" + std::to_string(type_oid);
    }
}

connect_type connect_schema(uint32_t type_oid)
{
    switch (type_oid)
    {
    case oid::boolean: return {"boolean", {}};
    case oid::int2: return {"int16", {}};
    case oid::int4: return {"int32", {}};
    case oid::int8:
    case oid::oid: return {"int64", {}};
    case oid::float4: return {"float", {}};
    case oid::float8: return {"double", {}};
    case oid::bytea: return {"bytes", {}};
    case oid::numeric: return {"bytes", "org.apache.kafka.connect.data.Decimal"};
    case oid::date: return {"int32", "io.debezium.time.Date"};
    case oid::time: return {"int64", "io.debezium.time.MicroTime"};
    case oid::timetz: return {"string", "io.debezium.time.ZonedTime"};
    case oid::timestamp: return {"int64", "io.debezium.time.MicroTimestamp"};
    case oid::timestamptz: return {"string", "io.debezium.time.ZonedTimestamp"};
    case oid::interval: return {"int64", "io.debezium.time.MicroDuration"};
    case oid::uuid: return {"string", "io.debezium.data.Uuid"};
    case oid::json:
    case oid::jsonb: return {"string", "io.debezium.data.Json"};
    default: return {"string", {}};
    }
}

}   // namespace socketley::sql::pg
