#pragma once
// The SHA-256 of a file, which a release package and a fleet's update are both checked by.
#include <string>

namespace socketley::crypto
{

// In hex; empty when the file cannot be read.
std::string sha256_file(const std::string& path);
// The same of an open file from its start, so what was checked is what is then run from the same descriptor.
std::string sha256_fd(int fd);

}   // namespace socketley::crypto
