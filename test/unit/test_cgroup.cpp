#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "../../socketley/shared/runtime/cgroup.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

#include <sys/wait.h>
#include <unistd.h>

// The cgroup tree a daemon is delegated, against a copy of one in a temporary directory: what it writes where, what it
// reads back, and what it refuses.  The kernel's own behaviour is test_runtime_cgroup_limits.sh's.

namespace cg = socketley::cgroup;
namespace fs = std::filesystem;

namespace {

struct image
{
    fs::path mount;
    std::string own = "/user.slice/svc";

    explicit image(const std::string& controllers = "cpuset cpu io memory pids", const std::string& procs = "")
    {
        char tmpl[] = "/tmp/socketley-cgroup-XXXXXX";
        mount = ::mkdtemp(tmpl);
        fs::create_directories(mount / "user.slice/svc");
        put("cgroup.controllers", controllers + "\n");
        put("cgroup.subtree_control", "");
        put("cgroup.procs", procs.empty() ? std::to_string(::getpid()) + "\n" : procs);
    }
    ~image() { std::error_code ec; fs::remove_all(mount, ec); }

    fs::path at(const std::string& rel) const { return mount / ("user.slice/svc/" + rel); }
    void put(const std::string& rel, const std::string& text) const { std::ofstream(at(rel)) << text; }
    std::string get(const std::string& rel) const
    {
        std::ifstream in(at(rel));
        std::stringstream ss;
        ss << in.rdbuf();
        return ss.str();
    }
};

}   // namespace

TEST_CASE("--memory and --cpu values")
{
    uint64_t b = 0;
    uint32_t m = 0;
    std::string err;
    CHECK(cg::parse_memory("256M", b, err));
    CHECK(b == 256ull << 20);
    CHECK(cg::parse_memory("2G", b, err));
    CHECK(b == 2ull << 30);
    CHECK_FALSE(cg::parse_memory("1M", b, err));
    CHECK(err.find("below 16M") != std::string::npos);
    CHECK_FALSE(cg::parse_memory("256MB", b, err));
    CHECK_FALSE(cg::parse_memory("", b, err));

    CHECK(cg::parse_cpu("0.5", m, err));
    CHECK(m == 500);
    CHECK(cg::parse_cpu("2", m, err));
    CHECK(m == 2000);
    CHECK(cg::parse_cpu("1.25", m, err));
    CHECK(m == 1250);
    CHECK(cg::parse_cpu("0.01", m, err));
    CHECK(m == 10);
    CHECK_FALSE(cg::parse_cpu("0.001", m, err));
    CHECK_FALSE(cg::parse_cpu("0.0001", m, err));
    CHECK_FALSE(cg::parse_cpu(".5", m, err));
    CHECK_FALSE(cg::parse_cpu("1.", m, err));
    CHECK_FALSE(cg::parse_cpu("half", m, err));
    CHECK_FALSE(cg::parse_cpu("-1", m, err));
    CHECK_FALSE(cg::parse_cpu("5000", m, err));

    CHECK(cg::format_cpu(500) == "0.5");
    CHECK(cg::format_cpu(2000) == "2");
    CHECK(cg::format_cpu(1250) == "1.25");
    CHECK(cg::format_cpu(10) == "0.01");
    CHECK(cg::format_memory(256ull << 20) == "256M");
    CHECK(cg::format_memory(2ull << 30) == "2G");
    CHECK(cg::format_memory(1000) == "1000");
}

TEST_CASE("the cgroup a process is in, and a runtime's directory")
{
    CHECK(cg::own_path("0::/system.slice/socketley.service\n") == "/system.slice/socketley.service");
    CHECK(cg::own_path("12:cpu:/x\n0::/a/b\n") == "/a/b");
    CHECK(cg::own_path("1:name=systemd:/x\n").empty());
    CHECK(cg::runtime_dir("web1") == "rt-web1");
    CHECK(cg::runtime_dir("a b/../c") == "rt-a_b_.._c");
    CHECK(cg::is_runtime_cgroup("/system.slice/socketley.service/rt-web1", "web1"));
    CHECK(cg::is_runtime_cgroup("/system.slice/socketley.service/rt-web1/shard-3", "web1"));
    CHECK_FALSE(cg::is_runtime_cgroup("/system.slice/socketley.service", "web1"));
    CHECK_FALSE(cg::is_runtime_cgroup("/user.slice/user-1000.slice/session-2.scope", "web1"));
    CHECK_FALSE(cg::is_runtime_cgroup("/system.slice/socketley.service/rt-web10", "web1"));
    CHECK_FALSE(cg::is_runtime_cgroup("/system.slice/socketley.service/rt-xweb1/shard-0", "web1"));
    CHECK_FALSE(cg::is_runtime_cgroup("", "web1"));
}

TEST_CASE("the least memory.max from a process's cgroup up to the root")
{
    image img;
    fs::create_directories(img.at("rt-bk/shard-0"));
    // max below, a bound on the scope (svc) and a looser one above it on user.slice
    img.put("rt-bk/shard-0/memory.max", "max\n");
    img.put("rt-bk/memory.max", "max\n");
    img.put("memory.max", "1073741824\n");
    std::ofstream(img.mount / "user.slice/memory.max") << "4294967296\n";
    CHECK(cg::memory_max_above(img.mount.string(), "/user.slice/svc/rt-bk/shard-0") == (1ull << 30));
    // tighter below wins
    img.put("rt-bk/memory.max", "536870912\n");
    CHECK(cg::memory_max_above(img.mount.string(), "/user.slice/svc/rt-bk/shard-0") == (512ull << 20));
    // none set anywhere: 0
    img.put("rt-bk/memory.max", "max\n");
    img.put("memory.max", "max\n");
    std::ofstream(img.mount / "user.slice/memory.max") << "max\n";
    CHECK(cg::memory_max_above(img.mount.string(), "/user.slice/svc/rt-bk/shard-0") == 0);
    CHECK(cg::memory_max_above(img.mount.string(), "/") == 0);
}

TEST_CASE("a delegated cgroup: the daemon moves down, and its children get the controllers")
{
    image img;
    cg::tree t;
    REQUIRE(t.open(img.mount.string(), img.own, ::getpid(), true));
    CHECK(t.active());
    CHECK(t.refusal().empty());
    CHECK(t.has_cpuset());
    CHECK(img.get("daemon/cgroup.procs") == std::to_string(::getpid()));
    CHECK(img.get("cgroup.subtree_control") == "+memory +cpu +pids +cpuset");
}

TEST_CASE("refusals: no controllers, the root cgroup, other processes")
{
    {
        image img("io pids");
        cg::tree t;
        CHECK_FALSE(t.open(img.mount.string(), img.own, ::getpid(), true));
        CHECK(t.refusal().find("memory and cpu controllers") != std::string::npos);
        CHECK(t.refusal().find("Delegate=") != std::string::npos);
    }
    {
        image img;
        cg::tree t;
        CHECK_FALSE(t.open(img.mount.string(), "", ::getpid(), true));
        CHECK(t.refusal().find("cgroup v1") != std::string::npos);
    }
    {
        // Not pid 1 where the test is that itself, as in the process namespace run_all.sh gives each binary.
        const pid_t other = ::getpid() == 1 ? 2 : 1;
        image img("cpu memory pids", std::to_string(::getpid()) + "\n" + std::to_string(other) + "\n");
        cg::tree t;
        CHECK_FALSE(t.open(img.mount.string(), img.own, ::getpid(), true));
        CHECK(t.refusal().find("other processes") != std::string::npos);
        CHECK_FALSE(fs::exists(img.at("daemon")));
    }
    {
        cg::tree t;
        CHECK_FALSE(t.open("/nonexistent-cgroup-mount", "/x", ::getpid(), true));
        CHECK_FALSE(t.active());
        std::string err;
        CHECK(t.place("web", -1, err) < 0);
        CHECK_FALSE(err.empty());
    }
}

TEST_CASE("a daemon already in daemon/ takes the cgroup above it")
{
    image img;
    img.put("cgroup.subtree_control", "memory cpu pids\n");
    fs::create_directories(img.at("daemon"));
    img.put("daemon/cgroup.controllers", "cpu memory pids\n");
    img.put("daemon/cgroup.procs", std::to_string(::getpid()) + "\n");
    cg::tree t;
    REQUIRE(t.open(img.mount.string(), img.own + "/daemon", ::getpid(), true));
    CHECK(t.path() == img.mount.string() + img.own);
}

TEST_CASE("limits written, and lifted again")
{
    image img("cpu memory pids");
    cg::tree t;
    REQUIRE(t.open(img.mount.string(), img.own, ::getpid(), true));
    CHECK_FALSE(t.has_cpuset());
    std::string err;
    cg::limits l;
    l.memory_bytes = 256ull << 20;
    l.cpu_milli    = 500;
    l.cpus         = "0-1";
    REQUIRE(t.apply("web1", l, err));
    CHECK(img.get("rt-web1/memory.max") == std::to_string(256ull << 20));
    CHECK(img.get("rt-web1/memory.high") == "max");
    CHECK(img.get("rt-web1/memory.swap.max") == "0");
    CHECK(img.get("rt-web1/cpu.max") == "50000 100000");
    CHECK(img.get("rt-web1/pids.max") == "4096");
    // No cpuset controller, so the ring's own affinity is all --cpus does.
    CHECK_FALSE(fs::exists(img.at("rt-web1/cpuset.cpus")));

    REQUIRE(t.apply("web1", cg::limits{}, err));
    CHECK(img.get("rt-web1/memory.max") == "max");
    CHECK(img.get("rt-web1/memory.high") == "max");
    CHECK(img.get("rt-web1/cpu.max") == "max 100000");
}

TEST_CASE("cpuset where the controller is given")
{
    image img;
    cg::tree t;
    REQUIRE(t.open(img.mount.string(), img.own, ::getpid(), true));
    std::string err;
    cg::limits l;
    l.cpus = "2,3";
    REQUIRE(t.apply("c", l, err));
    CHECK(img.get("rt-c/cpuset.cpus") == "2,3");
}

TEST_CASE("a sharded runtime's shards under it, and back to one process")
{
    image img("cpu memory pids");
    cg::tree t;
    REQUIRE(t.open(img.mount.string(), img.own, ::getpid(), true));
    std::string err;
    int s0 = t.place("cache1", 0, err);
    int s1 = t.place("cache1", 1, err);
    REQUIRE(s0 >= 0);
    REQUIRE(s1 >= 0);
    ::close(s0);
    ::close(s1);
    CHECK(fs::is_directory(img.at("rt-cache1/shard-0")));
    CHECK(fs::is_directory(img.at("rt-cache1/shard-1")));
    CHECK(img.get("rt-cache1/cgroup.subtree_control") == "+memory +cpu +pids");

    int one = t.place("cache1", -1, err);
    REQUIRE(one >= 0);
    ::close(one);
    CHECK_FALSE(fs::exists(img.at("rt-cache1/shard-0")));
    CHECK(img.get("rt-cache1/cgroup.subtree_control") == "-memory -cpu -pids");

    t.remove("cache1");
    CHECK_FALSE(fs::exists(img.at("rt-cache1")));
}

TEST_CASE("usage read back")
{
    image img;
    cg::tree t;
    REQUIRE(t.open(img.mount.string(), img.own, ::getpid(), true));
    CHECK_FALSE(t.read("web1").present);
    std::string err;
    int fd = t.place("web1", -1, err);
    REQUIRE(fd >= 0);
    ::close(fd);
    img.put("rt-web1/memory.current", "123456\n");
    img.put("rt-web1/memory.max", "268435456\n");
    img.put("rt-web1/cpu.stat", "usage_usec 2500000\nuser_usec 2000000\nsystem_usec 500000\nnr_periods 40\nnr_throttled 7\nthrottled_usec 900000\n");
    img.put("rt-web1/memory.events", "low 0\nhigh 12\nmax 3\noom 1\noom_kill 1\noom_group_kill 0\n");
    img.put("rt-web1/memory.pressure", "some avg10=12.50 avg60=1.00 avg300=0.00 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
    img.put("rt-web1/pids.current", "9\n");
    const cg::usage u = t.read("web1");
    CHECK(u.present);
    CHECK(u.memory_bytes == 123456);
    CHECK(u.memory_limit == 268435456);
    CHECK(u.cpu_usage_usec == 2500000);
    CHECK(u.cpu_throttled_usec == 900000);
    CHECK(u.nr_throttled == 7);
    CHECK(u.events_high == 12);
    CHECK(u.events_max == 3);
    CHECK(u.events_oom == 1);
    CHECK(u.events_oom_kill == 1);
    CHECK(u.pids == 9);
    CHECK(u.memory_pressure == doctest::Approx(0.125));
    // A kernel without PSI has no pressure file.
    CHECK(u.cpu_pressure < 0);
    img.put("rt-web1/memory.max", "max\n");
    CHECK(t.read("web1").memory_limit == 0);
}

TEST_CASE("fork_into without a cgroup is fork")
{
    const pid_t p = cg::fork_into(-1);
    REQUIRE(p >= 0);
    if (p == 0)
        _exit(7);
    int st = 0;
    REQUIRE(::waitpid(p, &st, 0) == p);
    CHECK(WIFEXITED(st));
    CHECK(WEXITSTATUS(st) == 7);
}

TEST_CASE("a size no flag gave is shown to the megabyte below it")
{
    CHECK(cg::format_memory(7064141415ull) == "6736M");
    CHECK(cg::format_memory(1536ull << 10) == "1536K");
}
