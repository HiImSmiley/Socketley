// What the Nextcloud clients' paths name (nextcloud::classify) and what OCS answers: the routes, the user a path
// names, the OCS version (v1's statuscode 100, v2's 200), and the paths that are none.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>

#include "runtime/storage/nextcloud/nc_api.h"

using namespace socketley::storage::nextcloud;

TEST_CASE("status.php, OCS v1 and v2, Login Flow v2 and the previews are their routes")
{
    CHECK(classify("/status.php").r == route::status);
    const target v1 = classify("/ocs/v1.php/cloud/capabilities");
    CHECK(v1.r == route::capabilities);
    CHECK(v1.ocs_v1);
    const target v2 = classify("/ocs/v2.php/cloud/user");
    CHECK(v2.r == route::user);
    CHECK_FALSE(v2.ocs_v1);
    CHECK(classify("/ocs/v2.php/cloud/users").r == route::none);
    CHECK(classify("/index.php/login/v2").r == route::login_start);
    CHECK(classify("/index.php/login/v2/poll").r == route::login_poll);
    const target f = classify("/index.php/login/v2/flow/ab12");
    CHECK(f.r == route::login_flow);
    CHECK(f.rest == "ab12");
    CHECK(classify("/index.php/login/v2/flow/").r == route::none);
    CHECK(classify("/index.php/core/preview").r == route::preview);
}

TEST_CASE("remote.php's paths name the user and what follows, percent-decoded")
{
    const target t = classify("/remote.php/dav/files/ann/fotos/Urlaub%202026/a.txt");
    CHECK(t.r == route::files);
    CHECK(t.user == "ann");
    CHECK(t.rest == "fotos/Urlaub 2026/a.txt");
    const target root = classify("/remote.php/dav/files/ann");
    CHECK(root.r == route::files);
    CHECK(root.rest.empty());
    const target w = classify("/remote.php/webdav/fotos/x");
    CHECK(w.r == route::files);
    CHECK(w.user.empty());
    CHECK(w.rest == "fotos/x");
    const target up = classify("/remote.php/dav/uploads/ann/web-file-upload-1/00001");
    CHECK(up.r == route::uploads);
    CHECK(up.rest == "web-file-upload-1/00001");
    CHECK(classify("/remote.php/dav/trashbin/ann/trash").r == route::trashbin);
    CHECK(classify("/remote.php/dav/versions/ann/versions").r == route::versions);
    // The roots a client probes, files/ without a user among them.
    for (const char* p : {"/remote.php/dav", "/remote.php/dav/", "/remote.php/dav/files", "/remote.php/dav/files/"})
        CHECK(classify(p).r == route::dav_root);
}

TEST_CASE("a name that does not decode, holds a NUL or names no user is no route")
{
    CHECK(classify("/remote.php/dav/files/ann/a%2").r == route::none);
    CHECK(classify("/remote.php/dav/files/ann/a%zz").r == route::none);
    CHECK(classify("/remote.php/dav/files/ann/a%00b").r == route::none);
    CHECK(classify("/remote.php/dav/files//a").r == route::none);
    CHECK(classify("/remote.php/dav/files/%00/a").r == route::none);
    CHECK(classify("/fotos/status.php").r == route::none);
    CHECK(classify("").r == route::none);
}

TEST_CASE("OCS's statuscode is 100 in v1 and 200 in v2, the failure's own otherwise")
{
    CHECK(ocs(true, true, "{}").find("\"statuscode\":100") != std::string::npos);
    CHECK(ocs(true, false, "{}").find("\"statuscode\":200") != std::string::npos);
    CHECK(ocs(true, false, {}, 997, "Unauthorised").find("\"statuscode\":997,\"message\":\"Unauthorised\"") != std::string::npos);
    CHECK(ocs(false, true, "<x/>").find("<statuscode>100</statuscode>") != std::string::npos);
    CHECK(permissions(false, true) == "RGDNVW");
    CHECK(permissions(true, true) == "RGDNVCK");
}

TEST_CASE("the trash's and the versions' paths: an item names where it was and when, a version its file id")
{
    using k = history_path::kind;
    CHECK(parse_history(true, "trash").k == k::trash);
    CHECK(parse_history(true, "trash/").k == k::trash);
    // An item's name as trash_item_name writes it, decoded as classify gives it.
    const std::string name = trash_item_name("fotos", "Urlaub 2026/a.d1.txt", 1764000000);
    CHECK(name == "fotos%2FUrlaub%202026%2Fa.d1.txt.d1764000000");
    const target t = classify("/remote.php/dav/trashbin/ann/trash/" + name);
    REQUIRE(t.r == route::trashbin);
    const history_path item = parse_history(true, t.rest);
    CHECK(item.k == k::trash_item);
    CHECK(item.place == "fotos");
    CHECK(item.key == "Urlaub 2026/a.d1.txt");
    CHECK(item.deleted == 1764000000);
    CHECK(parse_history(true, "restore/a.txt").k == k::trash_restore);
    for (const char* bad : {"trash/fotos.d5", "trash/fotos/a", "trash/fotos/a.dx", "trash//a.d5", "other", "restore/"})
        CHECK_MESSAGE(parse_history(true, bad).k == k::none, bad);

    const history_path vs = parse_history(false, "versions/12345");
    CHECK(vs.k == k::versions);
    CHECK(vs.file_id == 12345);
    const history_path v = parse_history(false, "versions/12345/3f2a");
    CHECK(v.k == k::version);
    CHECK(v.version == "3f2a");
    CHECK(parse_history(false, "restore/target").k == k::version_restore);
    for (const char* bad : {"versions", "versions/x", "versions/0", "versions/1/a/b", "versions/99999999999999999999999"})
        CHECK_MESSAGE(parse_history(false, bad).k == k::none, bad);
}

TEST_CASE("a trash item's properties name the file, where it was and when; a version's its size, time and ETag")
{
    const std::string p = trash_props("fotos", "a/b<c>.txt", 1764000000, 5, 42, false);
    CHECK(p.find("<nc:trashbin-filename xmlns:nc=\"http://nextcloud.org/ns\">b&lt;c&gt;.txt</nc:trashbin-filename>") !=
          std::string::npos);
    CHECK(p.find(">fotos/a/b&lt;c&gt;.txt</nc:trashbin-original-location>") != std::string::npos);
    CHECK(p.find(">1764000000</nc:trashbin-deletion-time>") != std::string::npos);
    CHECK(p.find("<D:getcontentlength>5</D:getcontentlength>") != std::string::npos);
    CHECK(p.find(">42</oc:fileid>") != std::string::npos);
    const std::string v = version_props(7, 1764000000000, "\"e1\"", "");
    CHECK(v.find("<D:getlastmodified>Mon, 24 Nov 2025 16:00:00 GMT</D:getlastmodified>") != std::string::npos);
    CHECK(v.find("<D:getetag>&quot;e1&quot;</D:getetag>") != std::string::npos);
    CHECK(v.find("application/octet-stream") != std::string::npos);
}

TEST_CASE("a picture or a video has a preview, as wide as the smallest still that covers what is asked")
{
    CHECK(previewable("image/jpeg"));
    CHECK(previewable("video/mp4"));
    CHECK_FALSE(previewable("text/plain"));
    CHECK_FALSE(previewable(""));
    CHECK(preview_width(0, 0) == 256);
    CHECK(preview_width(32, 32) == 64);
    CHECK(preview_width(250, 300) == 320);
    CHECK(preview_width(1280, 720) == 1280);
    CHECK(preview_width(4000, 10) == 1920);
}
