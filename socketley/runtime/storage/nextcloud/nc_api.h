#pragma once
// What the Nextcloud clients ask of a server besides WebDAV (share_P76 6.11): status.php, OCS's capabilities and user,
// Login Flow v2, and the paths of remote.php that are WebDAV of a user's files, chunked uploads, the trash and the
// versions. Written and read here without a connection; storage_nextcloud.cpp serves them on the file layer.
#include <cstdint>
#include <string>
#include <string_view>

namespace socketley::storage::nextcloud
{

enum class route : uint8_t
{
    none,
    status,        // GET /status.php
    capabilities,  // GET /ocs/v{1,2}.php/cloud/capabilities
    user,          // GET /ocs/v{1,2}.php/cloud/user
    login_start,   // POST /index.php/login/v2
    login_flow,    // GET|POST /index.php/login/v2/flow/<token>
    login_poll,    // POST /index.php/login/v2/poll
    files,         // /remote.php/dav/files/<user>/<rest>, /remote.php/webdav/<rest>
    uploads,       // /remote.php/dav/uploads/<user>/<id>[/<chunk>]
    trashbin,      // /remote.php/dav/trashbin/<user>/...
    versions,      // /remote.php/dav/versions/<user>/...
    preview,       // GET /index.php/core/preview
    dav_root,      // PROPFIND /remote.php/dav/ and the like a client probes
};

struct target
{
    route       r{route::none};
    // The user the path names (files/<user>/...), empty where none; and what follows it, percent-decoded, without
    // a leading slash ("" for the user's root).
    std::string user;
    std::string rest;
    // OCS v1 (statuscode 100) or v2 (200).
    bool        ocs_v1{false};
};

// The path (without its query) as the client asks it; route::none for one that is no Nextcloud path. A name that does
// not decode, or holds a NUL, is route::none too.
target classify(std::string_view path);

// status.php's JSON.
std::string status_json();
// An OCS document: `data` (JSON, already written) under ocs.data with ocs.meta; XML when `json` is off holds the data
// as given (XML).
std::string ocs(bool json, bool v1, std::string_view data, int status = 200, std::string_view message = "OK");
// The capabilities' data (JSON or XML).
std::string capabilities_data(bool json);
// cloud/user's data.
std::string user_data(bool json, std::string_view id, std::string_view display, uint64_t total, uint64_t used);
// Login Flow v2: the client's first answer, naming where the browser signs in and where the client polls.
std::string login_start_json(std::string_view base, std::string_view token);
// The poll's answer once a browser signed in.
std::string login_poll_json(std::string_view server, std::string_view login, std::string_view password);

// The oc: and nc: properties of a file or folder, as a PROPFIND's prop holds them: oc:id (the file id and this
// instance), oc:fileid, oc:permissions, oc:size, nc:has-preview; `etag` the quoted ETag (a folder's recursive one).
std::string oc_props(uint64_t file_id, bool directory, bool writable, uint64_t size, bool preview);
// RGDNVW for a writable file, RGDNVCK for a writable folder, G or G with nothing else read only (Nextcloud's
// permission letters).
std::string permissions(bool directory, bool writable);
// The id Nextcloud's clients know a server instance by, in oc:id.
inline constexpr std::string_view instance_id = "ocsocketley";

// A key's file id in oc:id form: eight digits at least, then the instance.
std::string oc_id(uint64_t file_id);

}   // namespace socketley::storage::nextcloud
