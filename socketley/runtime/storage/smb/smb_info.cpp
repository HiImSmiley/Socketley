#include "smb_info.h"

#include "../../../shared/util/unicode.h"

namespace socketley::storage::smb
{

namespace
{

void put16(std::string& out, uint16_t v)
{
    out += static_cast<char>(v & 0xff);
    out += static_cast<char>(v >> 8);
}

void put32(std::string& out, uint32_t v)
{
    put16(out, static_cast<uint16_t>(v));
    put16(out, static_cast<uint16_t>(v >> 16));
}

void put64(std::string& out, uint64_t v)
{
    put32(out, static_cast<uint32_t>(v));
    put32(out, static_cast<uint32_t>(v >> 32));
}

void set32(std::string& out, size_t at, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        out[at + static_cast<size_t>(i)] = static_cast<char>((v >> (8 * i)) & 0xff);
}

void put_times(std::string& out, const file_basics& b)
{
    put64(out, b.creation);
    put64(out, b.last_access);
    put64(out, b.last_write);
    put64(out, b.change);
}

std::string wide(std::string_view utf8)
{
    std::string w;
    if (!unicode::to_utf16le(utf8, w))
        w.clear();
    return w;
}

uint32_t attributes_of(const info_entry& e)
{
    const uint32_t a = e.basics.attributes ? e.basics.attributes : e.directory ? attr_directory : attr_archive;
    return e.directory ? (a | attr_directory) : a;
}

}   // namespace

bool listing_class(uint8_t c)
{
    return c == fi_directory || c == fi_full_directory || c == fi_both_directory || c == fi_names ||
           c == fi_id_both_directory || c == fi_id_full_directory;
}

bool append_entry(std::string& out, size_t& last, uint8_t c, const info_entry& e, uint32_t max)
{
    if (!listing_class(c))
        return false;
    const std::string name = wide(e.name);
    std::string one;
    put32(one, 0);
    put32(one, 0);
    if (c == fi_names)
    {
        put32(one, static_cast<uint32_t>(name.size()));
        one += name;
    }
    else
    {
        put_times(one, e.basics);
        put64(one, e.directory ? 0 : e.basics.end_of_file);
        put64(one, e.directory ? 0 : e.basics.allocation);
        put32(one, attributes_of(e));
        put32(one, static_cast<uint32_t>(name.size()));
        if (c != fi_directory)
            put32(one, 0);
        if (c == fi_both_directory || c == fi_id_both_directory)
        {
            // No 8.3 name, as a server with them off answers.
            one += '\0';
            one += '\0';
            one.append(24, '\0');
        }
        if (c == fi_id_both_directory)
        {
            put16(one, 0);
            put64(one, e.file_id);
        }
        else if (c == fi_id_full_directory)
        {
            put32(one, 0);
            put64(one, e.file_id);
        }
        one += name;
    }
    const size_t at = out.empty() ? 0 : (out.size() + 7) & ~size_t{7};
    if (at + one.size() > max)
        return false;
    if (!out.empty())
    {
        out.resize(at, '\0');
        set32(out, last, static_cast<uint32_t>(at - last));
    }
    last = at;
    out += one;
    return true;
}

std::string file_info(uint8_t c, const info_entry& e, std::string_view path)
{
    std::string out;
    const auto basic = [&out, &e]()
    {
        put_times(out, e.basics);
        put32(out, attributes_of(e));
        put32(out, 0);
    };
    const auto standard = [&out, &e]()
    {
        put64(out, e.directory ? 0 : e.basics.allocation);
        put64(out, e.directory ? 0 : e.basics.end_of_file);
        put32(out, 1);
        out += static_cast<char>(e.delete_pending ? 1 : 0);
        out += static_cast<char>(e.directory ? 1 : 0);
        put16(out, 0);
    };
    const auto name = [&out, path]()
    {
        const std::string w = wide(path);
        put32(out, static_cast<uint32_t>(w.size()));
        out += w;
    };
    switch (c)
    {
        case fi_basic:       basic(); break;
        case fi_standard:    standard(); break;
        case fi_internal:    put64(out, e.file_id); break;
        case fi_ea:          put32(out, 0); break;
        case fi_access:      put32(out, e.access); break;
        case fi_position:    put64(out, 0); break;
        case fi_mode:        put32(out, 0); break;
        case fi_alignment:   put32(out, 0); break;
        case fi_name:        name(); break;
        case fi_all:
            basic();
            standard();
            put64(out, e.file_id);
            put32(out, 0);
            put32(out, e.access);
            put64(out, 0);
            put32(out, 0);
            put32(out, 0);
            name();
            break;
        case fi_network_open:
            put_times(out, e.basics);
            put64(out, e.directory ? 0 : e.basics.allocation);
            put64(out, e.directory ? 0 : e.basics.end_of_file);
            put32(out, attributes_of(e));
            put32(out, 0);
            break;
        case fi_attribute_tag:
            put32(out, attributes_of(e));
            put32(out, 0);
            break;
        case fi_stream:
            // A file's one data stream; a folder has none.
            if (!e.directory)
            {
                const std::string s = wide("::$DATA");
                put32(out, 0);
                put32(out, static_cast<uint32_t>(s.size()));
                put64(out, e.basics.end_of_file);
                put64(out, e.basics.allocation);
                out += s;
            }
            break;
        default:
            return {};
    }
    return out;
}

std::string fs_info(uint8_t c, const volume& v)
{
    std::string out;
    switch (c)
    {
        case fs_volume:
        {
            const std::string label = wide(v.label);
            put64(out, v.created);
            put32(out, v.serial);
            put32(out, static_cast<uint32_t>(label.size()));
            out += '\0';
            out += '\0';
            out += label;
            break;
        }
        case fs_size:
            put64(out, v.total_units);
            put64(out, v.free_units);
            put32(out, 8);
            put32(out, 512);
            break;
        case fs_device:
            // FILE_DEVICE_DISK, mounted.
            put32(out, 7);
            put32(out, 0x20);
            break;
        case fs_attribute:
        {
            // Case preserved, Unicode on disk, sparse files: an NTFS that a client treats as one.
            const std::string name = wide("NTFS");
            put32(out, 0x2 | 0x4 | 0x40);
            put32(out, 255);
            put32(out, static_cast<uint32_t>(name.size()));
            out += name;
            break;
        }
        case fs_full_size:
            put64(out, v.total_units);
            put64(out, v.caller_free_units);
            put64(out, v.free_units);
            put32(out, 8);
            put32(out, 512);
            break;
        case fs_object_id:
            out.append(64, '\0');
            break;
        case fs_sector_size:
            put32(out, 512);
            put32(out, 4096);
            put32(out, 4096);
            put32(out, 4096);
            // SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE.
            put32(out, 0x3);
            put32(out, 0);
            put32(out, 0);
            break;
        default:
            return {};
    }
    return out;
}

}   // namespace socketley::storage::smb
