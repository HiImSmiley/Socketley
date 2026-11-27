#pragma once
// What `tunnel join` and `mesh join` share: the address of the edge or coordination taken apart, http:// only to this
// machine, the runtime's name free here and in the system daemon's state, the idp asked of the far side and held to
// being beside it, a sign-in kept here or one for this join alone, and the runtime made through the CLI.
#include <string>
#include <string_view>
#include <vector>

#include "../shared/http/http_url.h"

namespace socketley::cli_join
{

// `address` as a join takes it: https:// when it names no scheme, no trailing slash; false with `err` for one that is
// no URL, or for http:// to another machine, which `plain_refusal` says why not.
bool parse(std::string address, http_target& out, std::string& url, std::string_view plain_refusal, std::string& err);

// Whether a runtime of this name is here, in this daemon's state or in the system daemon's; said when it is.
bool name_taken(const std::string& name);

// Whether an idp a far side names is beside it, auth.example.com for mesh.example.com, or the same host.
bool beside(std::string_view host, std::string_view issuer);

// The idp `url` takes sign-ins of, asked at its `info_path` (the idp's address, or JSON naming it as "issuer") when
// `idp` is empty, and then only one beside it, since a far side could name any idp to be handed a person's token.
// 0 with `idp` set; 1 with `err` for a refusal (`none_said` when it names none), 2 for one that could not be asked.
int idp_of(const std::string& url, const http_target& t, std::string_view info_path, std::string_view what,
           std::string_view none_said, std::string& idp, std::string& err);

// A sign-in kept here for `idp`, else one for this join alone, kept nowhere; 0 with `token`, else the exit code.
int sign_in(const std::string& idp, std::string& token);

// `words` run as the CLI runs them, `socketley create ...` most often; their exit code.
int run(std::vector<std::string> words);

}   // namespace socketley::cli_join
