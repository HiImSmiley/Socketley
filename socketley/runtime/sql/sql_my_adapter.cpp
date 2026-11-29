// The MySQL and MariaDB adapter (sql-h2): its client and server sessions over shared/sql/my_wire and my_auth.
#include "sql_adapter.h"

namespace socketley::sql
{

std::unique_ptr<adapter> make_mysql_adapter()
{
    return nullptr;
}

}   // namespace socketley::sql
