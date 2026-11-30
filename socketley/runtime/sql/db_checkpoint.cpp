#include "db_checkpoint.h"

#include <algorithm>
#include <cerrno>
#include <cstring>

#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/crc.h"

namespace socketley::sql::db
{

namespace
{

constexpr char magic[8] = {'S', 'K', 'L', 'S', 'Q', 'L', 'C', '1'};

}   // namespace

std::string encode_control(const control& c)
{
    std::string out(magic, sizeof magic);
    socketley::bytes::append_uvarint(out, c.at.catalog_page);
    socketley::bytes::append_uvarint(out, c.at.commit_ts);
    socketley::bytes::append_uvarint(out, c.at.lsn);
    socketley::bytes::append_uvarint(out, c.file_pages);
    socketley::bytes::append_uvarint(out, c.next_tree);
    // The free pages as runs: the start's distance from the last run's end, then the run's length.
    std::vector<page_no> f = c.free;
    std::sort(f.begin(), f.end());
    f.erase(std::unique(f.begin(), f.end()), f.end());
    std::string runs;
    uint64_t count = 0, last = 0;
    for (size_t i = 0; i < f.size();)
    {
        size_t j = i + 1;
        while (j < f.size() && f[j] == f[j - 1] + 1)
            ++j;
        socketley::bytes::append_uvarint(runs, f[i] - last);
        socketley::bytes::append_uvarint(runs, j - i);
        last = f[j - 1] + 1;
        ++count;
        i = j;
    }
    socketley::bytes::append_uvarint(out, count);
    out += runs;
    const uint32_t crc = socketley::crc::crc32c(out);
    char c4[4];
    std::memcpy(c4, &crc, 4);
    out.append(c4, 4);
    return out;
}

bool decode_control(std::string_view b, control& out, std::string& why)
{
    if (b.size() < sizeof magic + 4 || std::memcmp(b.data(), magic, sizeof magic) != 0)
        return why = "not a control file of this format", false;
    uint32_t crc;
    std::memcpy(&crc, b.data() + b.size() - 4, 4);
    if (socketley::crc::crc32c(b.substr(0, b.size() - 4)) != crc)
        return why = "its CRC32C does not hold", false;
    const std::string_view body = b.substr(0, b.size() - 4);
    size_t at = sizeof magic;
    uint64_t v[6];
    for (uint64_t& x : v)
        if (!socketley::bytes::load_uvarint(body.data(), body.size(), at, x))
            return why = "it ends early", false;
    if (v[0] > UINT32_MAX || v[3] > UINT32_MAX || v[4] > UINT32_MAX)
        return why = "a page or tree number out of range", false;
    out = control{};
    out.at = root{static_cast<uint32_t>(v[0]), v[1], v[2]};
    out.file_pages = static_cast<uint32_t>(v[3]);
    out.next_tree = static_cast<tree_id>(v[4]);
    uint64_t last = 0;
    for (uint64_t r = 0; r < v[5]; ++r)
    {
        uint64_t gap = 0, len = 0;
        if (!socketley::bytes::load_uvarint(body.data(), body.size(), at, gap) ||
            !socketley::bytes::load_uvarint(body.data(), body.size(), at, len))
            return why = "a free run ends early", false;
        const uint64_t start = last + gap;
        if (len == 0 || start + len > out.file_pages)
            return why = "a free run past the file", false;
        for (uint64_t p = start; p < start + len; ++p)
            out.free.push_back(static_cast<page_no>(p));
        last = start + len;
    }
    if (at != body.size())
        return why = "bytes after its end", false;
    if (out.at.catalog_page >= out.file_pages && out.file_pages)
        return why = "its root lies past the file", false;
    return true;
}

bool read_control(const std::string& path, control& out, bool& exists, std::string& why)
{
    std::string data, err;
    if (!socketley::read_file(path, data, {.missing_ok = true, .max_bytes = 256u << 20}, &err))
    {
        why = path + ": " + err;
        return false;
    }
    exists = !data.empty();
    if (!exists)
        return true;
    if (!decode_control(data, out, err))
    {
        why = path + " refused: " + err;
        return false;
    }
    return true;
}

bool write_control(const std::string& path, const control& c, std::string& why)
{
    return socketley::replace_file(path, encode_control(c), socketley::durability::data_and_dir, &why);
}

}   // namespace socketley::sql::db
