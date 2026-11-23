#pragma once
// FTP's words (RFC 959, 2389, 2428, 2640, 3659, 4217), read and written without a connection: a command line split
// into its verb and argument, PORT's and EPRT's addresses, a path made absolute and plain, and the lines LIST, MLSD,
// MLST and MDTM answer with. What a client says is checked here before anything acts on it.
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::storage::ftp
{

// The longest command line taken (RFC 959 sets none; a path of 4 KiB and its verb fit).
inline constexpr size_t max_line = 8192;

struct command
{
    // Upper case, three or four letters.
    std::string verb;
    // What follows the first space, as sent.
    std::string arg;
};

// One line without its CRLF (a bare LF ends one too): false for one whose verb is not three or four letters, or that
// holds a NUL or a CR before its end.
bool parse_command(std::string_view line, command& out);

// PORT's h1,h2,h3,h4,p1,p2 (RFC 959 4.1.2) and EPRT's |1|a.b.c.d|port| or |2|v6|port| (RFC 2428): false for anything
// else, a port of 0 among it.
bool parse_port(std::string_view arg, sockaddr_storage& out);
bool parse_eprt(std::string_view arg, sockaddr_storage& out);

// PASV's 227 line for an IPv4 address (network order) and a port.
std::string pasv_reply(uint32_t addr_be, uint16_t port);
// EPSV's 229 line.
std::string epsv_reply(uint16_t port);

// `arg` against the working folder `cwd` (absolute, "/" or "/a/b"): an absolute path with "." and ".." taken away and
// no "//", never above "/"; false for a NUL or a name of more than 255 bytes. Empty `arg` is `cwd`.
bool resolve_path(std::string_view cwd, std::string_view arg, std::string& out);

// A reply: "<code> <text>\r\n", or several lines as RFC 959 4.2 writes them when `text` holds '\n'.
std::string reply(int code, std::string_view text);

// A file's or folder's facts for listings.
struct listing_entry
{
    std::string name;
    bool        directory{false};
    uint64_t    size{0};
    int64_t     mtime_ms{0};
    // What the user may do: read, write (and remove).
    bool        readable{true};
    bool        writable{false};
};

// LIST's line, as ls -l writes it (the form every client parses): mode, links, owner, group, size, date, name.
std::string list_line(const listing_entry& e, int64_t now_ms);
// MLSD's and MLST's facts (RFC 3659 7): type, size, modify, perm, then a space and the name; `kind` "cdir" or "pdir"
// for the folder itself and its parent in place of "dir".
std::string mlsx_line(const listing_entry& e, std::string_view kind = {});
// MDTM's time, YYYYMMDDHHMMSS in UTC.
std::string mdtm_time(int64_t ms);
// The same read back (MFMT, and MDTM with a time, RFC 3659 3 and draft-somers-ftp-mfxx): false for any other form.
bool parse_mdtm_time(std::string_view s, int64_t& ms);

}   // namespace socketley::storage::ftp
