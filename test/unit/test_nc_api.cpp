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
