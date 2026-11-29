// The Postgres adapter (sql-h1): its client and server sessions over shared/sql/pg_wire and pg_auth.
#include "sql_adapter.h"

namespace socketley::sql
{

std::unique_ptr<adapter> make_postgres_adapter()
{
    return nullptr;
}

}   // namespace socketley::sql
