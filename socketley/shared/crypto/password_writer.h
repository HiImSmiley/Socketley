#pragma once
// The one writer of --users lines, `name:<scrypt hash> scram-sha-256=… scram-sha-512=… [admin]`, which user_table
// (password_file.h) reads for mqtt, mail and the stream: `socketley mqtt passwd` and `socketley stream passwd` both
// write through it, so the two never disagree about a line.
#include <string>
#include <string_view>

namespace socketley
{

// Why `user` is no name a users file can hold (empty, or holding ':', '#' or whitespace); empty when it is one.
std::string user_name_refusal(std::string_view user);

// The line for `user` with `password`: its scrypt hash and the SCRAM-SHA-256 and -512 credentials of the same
// password beside it. Empty with `why` when no random salt could be drawn.
// With `mysql_native`, also the mysql-native= field (SHA1(SHA1(password))) old MySQL clients sign in with.
std::string user_line(std::string_view user, std::string_view password, std::string& why, bool mysql_native = false);

// `path` with `user`'s line set to `line` where it stood (or added at the end), an admin's kept an admin's and
// `make_admin` making it one; with `line` empty the user's line taken out, false when there was none. The file
// written whole and renamed in with the old file's owner, group and mode; a new one 0600, and socketley's where root
// makes it and that user exists.
bool set_user_line(const std::string& path, std::string_view user, std::string_view line, bool make_admin,
                   std::string& why);

}   // namespace socketley
