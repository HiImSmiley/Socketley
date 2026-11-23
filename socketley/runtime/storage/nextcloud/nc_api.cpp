#include "nc_api.h"

#include <cstdio>

#include "../../../shared/json/json_escape.h"

namespace socketley::storage::nextcloud
{

namespace
{

// The version clients are told, one they all take (the desktop client refuses servers older than 20).
constexpr std::string_view nc_version = "30.0.0.0", nc_version_string = "30.0.0";

bool decode(std::string_view in, std::string& out)
{
    out.clear();
    for (size_t i = 0; i < in.size(); ++i)
    {
        const char c = in[i];
        if (c == '%')
        {
            if (i + 2 >= in.size())
                return false;
            const auto hex = [](char h) -> int
            {
                return h >= '0' && h <= '9' ? h - '0' : h >= 'a' && h <= 'f' ? h - 'a' + 10 : h >= 'A' && h <= 'F' ? h - 'A' + 10 : -1;
            };
            const int a = hex(in[i + 1]), b = hex(in[i + 2]);
            if (a < 0 || b < 0)
                return false;
            out += static_cast<char>(a << 4 | b);
            i += 2;
        }
        else
            out += c;
    }
    return out.find('\0') == std::string::npos;
}

// "<user>/<rest>" split; false for no user.
bool user_and_rest(std::string_view s, target& t)
{
    const size_t slash = s.find('/');
    std::string user;
    if (!decode(s.substr(0, slash), user) || user.empty())
        return false;
    t.user = std::move(user);
    return slash == std::string_view::npos || decode(s.substr(slash + 1), t.rest);
}

}   // namespace

target classify(std::string_view p)
{
    target t;
    // Some clients put the instance under a folder; the paths below it are the same.
    if (p == "/status.php")
    {
        t.r = route::status;
        return t;
    }
    for (const std::string_view v : {"/ocs/v1.php/cloud/", "/ocs/v2.php/cloud/"})
        if (p.starts_with(v))
        {
            t.ocs_v1 = v[6] == '1';
            const std::string_view what = p.substr(v.size());
            t.r = what == "capabilities" ? route::capabilities : what == "user" ? route::user : route::none;
            return t;
        }
    if (p == "/index.php/login/v2")
    {
        t.r = route::login_start;
        return t;
    }
    if (p == "/index.php/login/v2/poll")
    {
        t.r = route::login_poll;
        return t;
    }
    if (p.starts_with("/index.php/login/v2/flow/"))
    {
        t.r = decode(p.substr(25), t.rest) && !t.rest.empty() ? route::login_flow : route::none;
        return t;
    }
    if (p == "/index.php/core/preview" || p == "/index.php/core/preview.png")
    {
        t.r = route::preview;
        return t;
    }
    if (p == "/remote.php/webdav" || p.starts_with("/remote.php/webdav/"))
    {
        t.r = decode(p.substr(std::min<size_t>(p.size(), 19)), t.rest) ? route::files : route::none;
        return t;
    }
    // The roots a client probes, before the prefixes they begin (files/ with no user is the root, not a user's).
    if (p == "/remote.php/dav" || p == "/remote.php/dav/" || p == "/remote.php/dav/files" ||
        p == "/remote.php/dav/files/")
    {
        t.r = route::dav_root;
        return t;
    }
    static constexpr struct
    {
        std::string_view prefix;
        route r;
    } dav[] = {{"/remote.php/dav/files/", route::files}, {"/remote.php/dav/uploads/", route::uploads},
               {"/remote.php/dav/trashbin/", route::trashbin}, {"/remote.php/dav/versions/", route::versions}};
    for (const auto& d : dav)
        if (p.starts_with(d.prefix))
        {
            if (user_and_rest(p.substr(d.prefix.size()), t))
                t.r = d.r;
            return t;
        }
    return t;
}

std::string status_json()
{
    return "{\"installed\":true,\"maintenance\":false,\"needsDbUpgrade\":false,\"version\":\"" + std::string(nc_version) +
           "\",\"versionstring\":\"" + std::string(nc_version_string) +
           "\",\"edition\":\"\",\"productname\":\"socketley\",\"extendedSupport\":false}";
}

std::string ocs(bool json, bool v1, std::string_view data, int status, std::string_view message)
{
    const int code = status == 200 ? (v1 ? 100 : 200) : status;
    if (json)
        return "{\"ocs\":{\"meta\":{\"status\":\"" + std::string(status == 200 ? "ok" : "failure") +
               "\",\"statuscode\":" + std::to_string(code) + ",\"message\":" + socketley::json::quote(message) +
               "},\"data\":" + std::string(data.empty() ? "[]" : data) + "}}";
    return "<?xml version=\"1.0\"?>\n<ocs><meta><status>" + std::string(status == 200 ? "ok" : "failure") +
           "</status><statuscode>" + std::to_string(code) + "</statuscode><message>" + std::string(message) +
           "</message></meta><data>" + std::string(data) + "</data></ocs>\n";
}

std::string capabilities_data(bool json)
{
    if (!json)
        return "<version><major>30</major><minor>0</minor><micro>0</micro><string>30.0.0</string></version>"
               "<capabilities><core><pollinterval>60</pollinterval><webdav-root>remote.php/webdav</webdav-root>"
               "</core><dav><chunking>1.0</chunking></dav></capabilities>";
    return "{\"version\":{\"major\":30,\"minor\":0,\"micro\":0,\"string\":\"30.0.0\",\"edition\":\"\","
           "\"extendedSupport\":false},\"capabilities\":{\"core\":{\"pollinterval\":60,"
           "\"webdav-root\":\"remote.php/webdav\",\"reference-api\":false},"
           "\"dav\":{\"chunking\":\"1.0\",\"bulkupload\":\"\"},"
           "\"files\":{\"bigfilechunking\":true,\"undelete\":true,\"versioning\":true,\"blacklisted_files\":[\".htaccess\"]},"
           "\"checksums\":{\"supportedTypes\":[],\"preferredUploadType\":\"\"},"
           "\"files_sharing\":{\"api_enabled\":false},\"notifications\":{\"ocs-endpoints\":[]},"
           "\"theming\":{\"name\":\"socketley\",\"url\":\"\",\"color\":\"#0082c9\"}}}";
}

std::string user_data(bool json, std::string_view id, std::string_view display, uint64_t total, uint64_t used)
{
    const uint64_t free = total > used ? total - used : 0;
    if (!json)
        return "<id>" + std::string(id) + "</id><display-name>" + std::string(display) + "</display-name>";
    std::string q = total ? "{\"free\":" + std::to_string(free) + ",\"used\":" + std::to_string(used) + ",\"total\":" +
                                std::to_string(total) + ",\"relative\":" +
                                std::to_string(total ? static_cast<double>(used) * 100.0 / static_cast<double>(total) : 0.0) +
                                ",\"quota\":" + std::to_string(total) + "}"
                          : "{\"free\":-3,\"used\":" + std::to_string(used) + ",\"total\":-3,\"relative\":0,\"quota\":-3}";
    return "{\"enabled\":true,\"id\":" + socketley::json::quote(id) + ",\"display-name\":" + socketley::json::quote(display) +
           ",\"displayname\":" + socketley::json::quote(display) + ",\"email\":null,\"groups\":[],\"quota\":" + q +
           ",\"language\":\"en\",\"locale\":\"\"}";
}

std::string login_start_json(std::string_view base, std::string_view token)
{
    return "{\"poll\":{\"token\":" + socketley::json::quote(token) + ",\"endpoint\":" +
           socketley::json::quote(std::string(base) + "/index.php/login/v2/poll") + "},\"login\":" +
           socketley::json::quote(std::string(base) + "/index.php/login/v2/flow/" + std::string(token)) + "}";
}

std::string login_poll_json(std::string_view server, std::string_view login, std::string_view password)
{
    return "{\"server\":" + socketley::json::quote(server) + ",\"loginName\":" + socketley::json::quote(login) +
           ",\"appPassword\":" + socketley::json::quote(password) + "}";
}

std::string permissions(bool directory, bool writable)
{
    if (!writable)
        return "G";
    return directory ? "RGDNVCK" : "RGDNVW";
}

std::string oc_id(uint64_t file_id)
{
    char b[32];
    std::snprintf(b, sizeof b, "%08llu", static_cast<unsigned long long>(file_id));
    return std::string(b) + std::string(instance_id);
}

std::string oc_props(uint64_t file_id, bool directory, bool writable, uint64_t size, bool preview)
{
    std::string x = "<oc:id xmlns:oc=\"http://owncloud.org/ns\">" + oc_id(file_id) + "</oc:id>";
    x += "<oc:fileid xmlns:oc=\"http://owncloud.org/ns\">" + std::to_string(file_id) + "</oc:fileid>";
    x += "<oc:permissions xmlns:oc=\"http://owncloud.org/ns\">" + permissions(directory, writable) + "</oc:permissions>";
    x += "<oc:size xmlns:oc=\"http://owncloud.org/ns\">" + std::to_string(size) + "</oc:size>";
    x += "<nc:has-preview xmlns:nc=\"http://nextcloud.org/ns\">" + std::string(preview ? "true" : "false") +
         "</nc:has-preview>";
    return x;
}

}   // namespace socketley::storage::nextcloud
