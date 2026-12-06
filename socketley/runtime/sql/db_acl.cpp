// Privileges as Postgres' acl.c and aclchk.c decide them.
#include "db_acl.h"

#include <algorithm>
#include <cctype>

namespace socketley::sql::db
{

namespace acl
{

uint32_t all(object k)
{
    switch (k)
    {
    case object::table: return insert | select | update | delete_ | truncate | references | trigger | maintain;
    case object::sequence: return select | update | usage;
    case object::schema: return usage | create;
    case object::database: return create | temporary | connect;
    }
    return 0;
}

uint32_t bit(std::string_view name)
{
    static constexpr std::pair<std::string_view, uint32_t> names[] = {
        {"insert", insert}, {"select", select}, {"update", update}, {"delete", delete_}, {"truncate", truncate},
        {"references", references}, {"trigger", trigger}, {"execute", execute}, {"usage", usage},
        {"create", create}, {"temporary", temporary}, {"temp", temporary}, {"connect", connect},
        {"maintain", maintain}};
    for (const auto& [n, b] : names)
        if (n == name)
            return b;
    return 0;
}

std::string letters(uint32_t rights, uint32_t grant_options)
{
    static constexpr std::string_view chars = "arwdDxtXUCTcsAm";
    std::string out;
    for (size_t i = 0; i < chars.size(); ++i)
        if (rights & (1u << i))
        {
            out += chars[i];
            if (grant_options & (1u << i))
                out += '*';
        }
    return out;
}

std::string kind_name(object k)
{
    switch (k)
    {
    case object::table: return "table";
    case object::sequence: return "sequence";
    case object::schema: return "schema";
    case object::database: return "database";
    }
    return "object";
}

}   // namespace acl

bool principal::has(std::string_view role) const
{
    return std::find(roles.begin(), roles.end(), role) != roles.end();
}

namespace
{

// The roles `member` is in through memberships, transitively; with `inherit` only through ones that pass rights on.
std::vector<std::string> closure(const catalog_view& cat, std::string_view member, bool inherit,
                                 const std::vector<std::string>* groups = nullptr)
{
    std::vector<std::string> out{std::string(member)};
    // An idp group is a membership with INHERIT and SET, in a role of its name that exists.
    if (groups)
        for (const std::string& g : *groups)
            if (cat.role(g) && std::find(out.begin(), out.end(), g) == out.end())
                out.push_back(g);
    for (size_t i = 0; i < out.size(); ++i)
    {
        // A role without INHERIT uses only its own rights, as in Postgres.
        if (inherit)
            if (const role_desc* self = cat.role(out[i]); self && !self->inherit)
                continue;
        for (const role_desc& r : cat.roles())
            for (const role_desc::member& m : r.members)
                if (m.name == out[i] && (!inherit || m.inherit) &&
                    std::find(out.begin(), out.end(), r.name) == out.end())
                    out.push_back(r.name);
    }
    return out;
}

}   // namespace

principal principal_of(const catalog_view& cat, const std::string& user, bool superuser,
                       const std::vector<account_role>* accounts, const std::vector<std::string>* groups)
{
    principal p;
    p.user = user;
    const role_desc* r = cat.role(user);
    p.superuser = superuser || (r && r->superuser) || user == bootstrap_role;
    if (accounts && !p.superuser)
        for (const account_role& a : *accounts)
            if (a.name == user && a.admin)
                p.superuser = true;
    // A catalog without roles (every database before its first CREATE ROLE) has nothing to inherit.
    if (cat.roles().empty())
        p.roles = {user};
    else
        p.roles = closure(cat, user, true, groups);
    return p;
}

void add_database_owner(principal& p, const catalog_view& global, std::string_view database)
{
    const database_desc* d = global.database(database);
    if (d && !p.has("pg_database_owner") && (p.has(d->owner) || member_of(global, p.user, d->owner, true)))
        p.roles.push_back("pg_database_owner");
}

bool member_of(const catalog_view& cat, std::string_view member, std::string_view role, bool inherit,
               const std::vector<std::string>* groups)
{
    if (member == role)
        return true;
    const std::vector<std::string> c = closure(cat, member, inherit, groups);
    return std::find(c.begin(), c.end(), role) != c.end();
}

bool admin_of(const catalog_view& cat, std::string_view member, std::string_view role)
{
    const role_desc* r = cat.role(role);
    if (!r)
        return false;
    const std::vector<std::string> c = closure(cat, member, false);
    for (const role_desc::member& m : r->members)
        if (m.admin && std::find(c.begin(), c.end(), m.name) != c.end())
            return true;
    return false;
}

std::vector<privilege_desc> default_acl(oid object, acl::object k, std::string_view owner)
{
    std::vector<privilege_desc> out;
    privilege_desc o;
    o.object = object;
    o.grantee = std::string(owner);
    o.grantor = std::string(owner);
    o.rights = acl::all(k);
    out.push_back(o);
    uint32_t pub = 0;
    if (k == acl::object::database)
        pub = acl::temporary | acl::connect;
    // public gives PUBLIC USAGE alone, as since Postgres 15: CREATE there is a GRANT's.
    else if (k == acl::object::schema &&
             (object == public_namespace || object == pg_catalog_namespace || object == information_schema_namespace))
        pub = acl::usage;
    if (pub)
    {
        privilege_desc p;
        p.object = object;
        p.grantor = std::string(owner);
        p.rights = pub;
        p.order = 1;
        out.push_back(p);
        // acldefault puts PUBLIC first; the schemas' ACLs initdb writes put their owner first.
        if (k == acl::object::database)
        {
            std::swap(out[0], out[1]);
            out[0].order = 0;
            out[1].order = 1;
        }
    }
    return out;
}

std::vector<privilege_desc> acl_of(const catalog_view& cat, oid object, acl::object k, std::string_view owner)
{
    const std::vector<const privilege_desc*> rows = cat.privileges(object);
    if (rows.empty())
        return default_acl(object, k, owner);
    std::vector<privilege_desc> out;
    for (const privilege_desc* p : rows)
        out.push_back(*p);
    std::stable_sort(out.begin(), out.end(), [](const privilege_desc& a, const privilege_desc& b) {
        return a.order < b.order;
    });
    return out;
}

namespace
{

// Whether `p` holds what is granted to `grantee`: public's owner, the bootstrap role, stands for pg_database_owner.
bool holds(const principal& p, std::string_view grantee, oid object, acl::object k)
{
    return p.has(grantee) || (k == acl::object::schema && object == public_namespace && grantee == bootstrap_role &&
                              p.has("pg_database_owner"));
}

}   // namespace

uint32_t rights_of(const catalog_view& cat, oid object, acl::object k, std::string_view owner, const principal& p)
{
    if (p.superuser)
        return acl::all(k);
    const std::vector<const privilege_desc*> rows = cat.privileges(object);
    if (rows.empty())
    {
        if (holds(p, owner, object, k))
            return acl::all(k);
        uint32_t pub = 0;
        for (const privilege_desc& d : default_acl(object, k, owner))
            if (d.grantee.empty())
                pub |= d.rights;
        return pub;
    }
    uint32_t have = 0;
    for (const privilege_desc* d : rows)
        if (d->grantee.empty() || holds(p, d->grantee, object, k))
            have |= d->rights;
    return have;
}

uint32_t grant_options_of(const catalog_view& cat, oid object, acl::object k, std::string_view owner,
                          const principal& p)
{
    // The owner and a superuser grant as the owner, holding every grant option.
    if (p.superuser || holds(p, owner, object, k))
        return acl::all(k);
    uint32_t have = 0;
    for (const privilege_desc* d : cat.privileges(object))
        if (d->grantee.empty() || holds(p, d->grantee, object, k))
            have |= d->grant_options;
    return have;
}

namespace
{

// A role's name as aclitem writes it: quoted when it holds anything but letters, digits and underscores.
std::string acl_name(std::string_view n)
{
    bool plain = !n.empty();
    for (const char c : n)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || static_cast<unsigned char>(c) >= 0x80))
            plain = false;
    if (plain)
        return std::string(n);
    std::string out = "\"";
    for (const char c : n)
    {
        if (c == '"')
            out += '"';
        out += c;
    }
    return out + "\"";
}

}   // namespace

std::optional<std::string> acl_text(const catalog_view& cat, oid object, acl::object k, std::string_view owner)
{
    const bool explicit_acl = !cat.privileges(object).empty();
    // Postgres' system schemas and public carry an ACL from initdb; other objects show NULL until a GRANT.
    if (!explicit_acl && !(k == acl::object::schema && (object == public_namespace ||
                                                        object == pg_catalog_namespace ||
                                                        object == information_schema_namespace)))
        return std::nullopt;
    return acl_items_text(acl_of(cat, object, k, owner));
}

std::string acl_items_text(const std::vector<privilege_desc>& items)
{
    std::string out = "{";
    bool first = true;
    for (const privilege_desc& d : items)
    {
        if (d.rights == 0)
            continue;
        if (!first)
            out += ',';
        first = false;
        std::string item = (d.grantee.empty() ? std::string() : acl_name(d.grantee)) + "=" +
                           acl::letters(d.rights, d.grant_options) + "/" + acl_name(d.grantor);
        // An element of an array is quoted when it holds what the array's text form would split on.
        if (item.find_first_of(",{}\" \\") != std::string::npos)
        {
            std::string q = "\"";
            for (const char c : item)
            {
                if (c == '"' || c == '\\')
                    q += '\\';
                q += c;
            }
            item = q + "\"";
        }
        out += item;
    }
    return out + "}";
}

}   // namespace socketley::sql::db
