#pragma once
// GTIDs of the two server families, each in a small type of its own: MySQL's set of `uuid:interval[:interval]` per
// source (@@gtid_executed, OWN_GTID), MariaDB's position of `domain-server-seq` per domain (@@gtid_slave_pos,
// last_gtid). A replica may take a client's reads once its set holds the client's last write (plan 6.13).
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::sql::my
{

// One MySQL GTID, `uuid:n`.
struct mysql_gtid
{
    std::string uuid;   // 36 characters, lower case
    uint64_t seq{0};
};

// MySQL's GTID set: per source uuid the transaction numbers it holds, as sorted, disjoint closed intervals.
class mysql_gtid_set
{
public:
    // "uuid:1-5:7,uuid2:1-3" as @@gtid_executed prints it (newlines and spaces between entries allowed); false for
    // text that is not one, with the set left empty.
    bool parse(std::string_view text);
    void add(const mysql_gtid& g);
    bool contains(const mysql_gtid& g) const;
    // Whether every transaction of `other` is in this set.
    bool contains(const mysql_gtid_set& other) const;
    std::string text() const;
    bool empty() const { return m_sets.empty(); }

private:
    std::map<std::string, std::vector<std::pair<uint64_t, uint64_t>>> m_sets;
};

bool parse_mysql_gtid(std::string_view text, mysql_gtid& out);

// One MariaDB GTID, `domain-server-seq`.
struct mariadb_gtid
{
    uint32_t domain{0};
    uint32_t server{0};
    uint64_t seq{0};
};

bool parse_mariadb_gtid(std::string_view text, mariadb_gtid& out);

// MariaDB's position: per domain the last GTID applied; within a domain sequence numbers only grow.
class mariadb_gtid_pos
{
public:
    // "0-1-100,1-2-50" as @@gtid_slave_pos prints it; false for text that is not one.
    bool parse(std::string_view text);
    void add(const mariadb_gtid& g);
    // Whether the position has reached `g`: its domain's sequence number is at least g's.
    bool reached(const mariadb_gtid& g) const;
    std::string text() const;
    bool empty() const { return m_domains.empty(); }

private:
    std::map<uint32_t, mariadb_gtid> m_domains;
};

}   // namespace socketley::sql::my
