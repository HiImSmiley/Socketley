#pragma once
// A database's `control` file (plan sqldb_P61 8.2, 8.5): the last durable checkpoint -- its root, the LSN the log
// goes on from, the file's length in pages, the next tree number and the free pages -- written whole beside the old
// one and renamed over it, with a CRC32C so a file cut or changed is refused rather than read.
#include <cstdint>
#include <string>
#include <vector>

#include "db_pages.h"
#include "db_store.h"

namespace socketley::sql::db
{

struct control
{
    root at;                       // the catalog's root, the commit_ts and the LSN of the checkpoint
    uint32_t file_pages{0};        // pages the file holds; numbers from here on are free
    tree_id next_tree{catalog_tree + 1};
    std::vector<page_no> free;     // free pages below file_pages
};

// The file's bytes for `c`, and `c` from them; false with `why` for bytes that are no control file of this format.
std::string encode_control(const control& c);
bool decode_control(std::string_view bytes, control& out, std::string& why);

// Read from `path`: true and `exists` false for no file (a new database), false with `why` for one that does not read.
bool read_control(const std::string& path, control& out, bool& exists, std::string& why);
// Written whole and synced, directory too, before it answers.
bool write_control(const std::string& path, const control& c, std::string& why);

}   // namespace socketley::sql::db
