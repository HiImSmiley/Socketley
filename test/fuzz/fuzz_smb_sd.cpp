// Fuzz target: the Security Descriptor an SMB client sends in SET_INFO SECURITY or a CREATE's SecD context, read by
// runtime/storage/smb/smb_info's parse_security and compared by same_security.
//
// Properties checked, beyond "did it crash":
//   * a descriptor read has SIDs of at most 15 sub-authorities;
//   * built again of the parts it had, it reads back, says the same as the one read, and builds to the same bytes;
//   * same_security is reflexive and symmetric, and a descriptor with one ACE's mask changed is not the same.

#include "fuzz_common.h"
#include "runtime/storage/smb/smb_info.h"

#include <string>
#include <string_view>

using namespace socketley::storage::smb;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    data = ::fuzz::never_null(data);
    ::fuzz::set_current(data, size);
    if (size > 64 * 1024)
        return 0;
    security_desc d;
    if (!parse_security(std::string_view(reinterpret_cast<const char*>(data), size), d))
        return 0;
    FUZZ_CHECK(d.owner.subs.size() <= 15 && d.group.subs.size() <= 15, "a SID of more than 15 sub-authorities");
    for (const ace& a : d.dacl)
        FUZZ_CHECK(a.who.subs.size() <= 15, "an ACE's SID of more than 15 sub-authorities");
    const uint32_t parts = (d.has_owner ? sec_owner : 0) | (d.has_group ? sec_group : 0) | (d.has_dacl ? sec_dacl : 0);
    const std::string built = build_security(d, parts);
    security_desc back;
    FUZZ_CHECK(parse_security(built, back), "a descriptor built of one read does not read back");
    FUZZ_CHECK(same_security(d, back, parts) && same_security(back, d, parts),
               "a descriptor built of one read says something else");
    FUZZ_CHECK(build_security(back, parts) == built, "a descriptor built twice gives other bytes");
    FUZZ_CHECK(same_security(d, d, parts), "a descriptor is not the same as itself");
    // Only an allowed or denied ACE is kept with its mask; another type is kept by its type alone.
    if (d.has_dacl && !d.dacl.empty() && d.dacl[0].type <= ace_denied)
    {
        security_desc changed = d;
        changed.dacl[0].mask ^= 0x00010000;   // DELETE
        FUZZ_CHECK(!same_security(d, changed, sec_dacl), "a changed ACE mask is the same descriptor");
    }
    return 0;
}
