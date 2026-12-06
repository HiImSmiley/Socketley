#pragma once
// Privileges as Postgres keeps them (plan sqldb_P61 9.2): an object's ACL of aclitems (db_catalog's privilege_desc),
// its kind's default ACL while it has none, the owner's implicit rights and grant options, and the roles a session
// acts with -- its own and those it inherits through membership.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "db_catalog.h"

namespace socketley::sql::db
{

namespace acl
{
// Postgres' ACL bits, in the order aclitem's letters "arwdDxtXUCTcsAm" name them.
inline constexpr uint32_t insert = 1u << 0, select = 1u << 1, update = 1u << 2, delete_ = 1u << 3,
                          truncate = 1u << 4, references = 1u << 5, trigger = 1u << 6, execute = 1u << 7,
                          usage = 1u << 8, create = 1u << 9, temporary = 1u << 10, connect = 1u << 11,
                          maintain = 1u << 14;

// What an ACL is on, for its rights and its default.
enum class object : uint8_t { table, sequence, schema, database };

// Every right an object of `k` can have: ALL's meaning.
uint32_t all(object k);
// A privilege's bit by the name GRANT and has_*_privilege write ("select", "temp", "usage" ...); 0 for none.
uint32_t bit(std::string_view name);
// The rights as aclitem writes them, a `*` after each one held with its grant option.
std::string letters(uint32_t rights, uint32_t grant_options = 0);
// Postgres' name of the right for "permission denied" and the like.
std::string kind_name(object k);
}   // namespace acl

// Where a database's own ACL (CONNECT, CREATE, TEMPORARY) is kept when no socketley_global holds the databases.
inline constexpr oid database_acl_oid = 1;

// Where roles are read: socketley_global's catalog when there is one, else the database's own.
inline const catalog_view& role_catalog(const catalog_view& db, const catalog_view* global)
{
    return global ? *global : db;
}

// The bootstrap superuser, owner of the system schemas.
inline constexpr std::string_view bootstrap_role = "socketley";

// An account of --users: a role that signs in, kept by the runtime rather than the catalog; admin ones are superusers.
struct account_role
{
    std::string name;
    bool admin{false};
};

// Who a statement runs as: the current role, whether it is a superuser, and every role whose rights it uses.
struct principal
{
    std::string user;
    bool superuser{false};
    std::vector<std::string> roles;          // the user first, then what it inherits
    bool has(std::string_view role) const;
};

// The principal of `user`: a superuser by `superuser`, an admin account of `accounts`, the catalog's SUPERUSER
// attribute, or as the bootstrap role.
// `groups` are the roles an idp account is a member of by its groups, beside the catalog's memberships.
principal principal_of(const catalog_view& cat, const std::string& user, bool superuser,
                       const std::vector<account_role>* accounts = nullptr,
                       const std::vector<std::string>* groups = nullptr);
// pg_database_owner among `p`'s roles when its user is in the role owning `database` (the global catalog's), as Postgres
// makes a database's owner a member; that role owns public while the bootstrap role holds it.
void add_database_owner(principal& p, const catalog_view& global, std::string_view database);
// Whether `member` is `role` or a member of it, through any chain of memberships (pg_has_role's MEMBER), and with
// `inherit` only through those that pass rights on (USAGE).
bool member_of(const catalog_view& cat, std::string_view member, std::string_view role, bool inherit,
               const std::vector<std::string>* groups = nullptr);
// Whether `member` holds ADMIN OPTION on `role`, directly or through a role it is a member of.
bool admin_of(const catalog_view& cat, std::string_view member, std::string_view role);

// The rights `p` has on an object, owner or not; its grant options (the owner's are all of its rights).
uint32_t rights_of(const catalog_view& cat, oid object, acl::object k, std::string_view owner, const principal& p);
uint32_t grant_options_of(const catalog_view& cat, oid object, acl::object k, std::string_view owner,
                          const principal& p);
// The ACL an object has while it has no rows: the owner holds everything, PUBLIC what Postgres gives it.
std::vector<privilege_desc> default_acl(oid object, acl::object k, std::string_view owner);
// The object's ACL as it stands: its rows in their order, or its default.
std::vector<privilege_desc> acl_of(const catalog_view& cat, oid object, acl::object k, std::string_view owner);
// aclitem[]'s text, {owner=arwdDxtm/owner,=r/owner}; nullopt where Postgres shows NULL (an untouched default).
std::optional<std::string> acl_text(const catalog_view& cat, oid object, acl::object k, std::string_view owner);
// aclitem[]'s text of the items as they are.
std::string acl_items_text(const std::vector<privilege_desc>& items);

}   // namespace socketley::sql::db
