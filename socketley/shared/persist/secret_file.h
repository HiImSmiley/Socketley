#pragma once
// A file holding a secret, read whole: refused when it is no regular file or when its group or others may read it,
// judged on the descriptor read so the file judged is the file whose secret is used.
#include <string>

namespace socketley::persist
{

// The file's bytes in `out`; false with `why` ("<path> may be read by other users; chmod 600 it") when refused.
bool read_secret_file(const std::string& path, std::string& out, std::string& why);

}   // namespace socketley::persist
