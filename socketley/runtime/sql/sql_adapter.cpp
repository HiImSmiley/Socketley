#include "sql_adapter.h"

namespace socketley::sql
{

const char* session_change_name(session_change c)
{
    switch (c)
    {
        case session_change::param_set:     return "param_set";
        case session_change::prepared:      return "prepared";
        case session_change::prepared_sql:  return "prepared_sql";
        case session_change::listen:        return "listen";
        case session_change::temp_table:    return "temp_table";
        case session_change::advisory_lock: return "advisory_lock";
        case session_change::with_hold:     return "with_hold";
        case session_change::role:          return "role";
        case session_change::load:          return "load";
        case session_change::other:         return "other";
    }
    return "other";
}

std::unique_ptr<adapter> make_adapter(std::string_view protocol)
{
    if (protocol == "postgres")
        return make_postgres_adapter();
    if (protocol == "mysql")
        return make_mysql_adapter();
    return nullptr;
}

}   // namespace socketley::sql
