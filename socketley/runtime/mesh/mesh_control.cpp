#include "mesh_control.h"
#include "../../shared/net/bind_address.h"
#include "mesh_instance.h"
#include "mesh_join.h"
#include "mesh_lua.h"
#include "mesh_control_conn.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <charconv>
#include <cstring>

#include "../../shared/http/session_verifier.h"
#include "../../shared/ipc/call_markers.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/crypto/enrollment.h"
#include "../../shared/crypto/noise_handshake.h"
#include "../../shared/crypto/key_file.h"
#include "../../shared/crypto/cert_keeper.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/net/address_key.h"
#include "../../shared/net/mesh_whois.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/peer_uid.h"
#include "../../shared/net/stun_codec.h"
#include "../../shared/net/wg_config.h"
#include "../../shared/persist/paths.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/persist/replaced_file.h"
#include "../../shared/persist/private_dir.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/util/ascii.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/duration_parse.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/number_parse.h"
#include "../../shared/util/version.h"
#include "../../shared/util/qr_code.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/settings.h"
#include "../../shared/util/text_list.h"
#include "../../shared/util/wall_clock.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>

namespace socketley::mesh
{

namespace
{

// Whether two prefixes of one family share an address.
bool overlaps(const ip_block& a, const ip_block& b)
{
    if (!a.family || a.family != b.family)
        return false;
    const int bits = std::min<int>(a.bits, b.bits);
    for (int i = 0; i < bits; ++i)
        if ((a.addr[i / 8] ^ b.addr[i / 8]) & (0x80 >> (i % 8)))
            return false;
    return true;
}

}   // namespace

namespace
{

constexpr size_t max_front = 4096;
constexpr size_t max_head = 16 * 1024;
// A join token and a member's one-time link hold this long.
constexpr int64_t one_time_s = 600;


EVP_PKEY* make_x25519()
{
    return EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
}

// The raw pair of an X25519 key a key file holds.
bool raw_pair(EVP_PKEY* k, noise::keypair& out)
{
    size_t n = out.priv.size(), m = out.pub.size();
    return k && EVP_PKEY_get_raw_private_key(k, out.priv.data(), &n) == 1 && n == out.priv.size() &&
           EVP_PKEY_get_raw_public_key(k, out.pub.data(), &m) == 1 && m == out.pub.size();
}

std::string key_b64url(const noise::key& k)
{
    return base64url::encode(std::string_view(reinterpret_cast<const char*>(k.data()), k.size()));
}

bool tags_ok(std::string_view tags)
{
    std::string_view list = tags;
    while (!list.empty())
    {
        const std::string_view t = trim_blanks(take_item(list));
        if (!t.starts_with("tag:") || t.size() < 5 || t.size() > 64)
            return false;
        for (const char c : t.substr(4))
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
                return false;
    }
    return true;
}

// The first of a comma list of names, empty for none.
std::string first_of(std::string_view list)
{
    return std::string(trim_blanks(take_item(list)));
}

// A user's name as the registry keeps it: no blank, no control character.
std::string user_of(std::string_view name)
{
    std::string out;
    for (const char c : name.substr(0, 64))
        out += (static_cast<unsigned char>(c) <= ' ' || c == 0x7f) ? '_' : c;
    return out;
}

}   // namespace

std::string state_dir(std::string_view runtime)
{
    const auto root = socketley_paths::resolve().state_dir / "mesh";
    private_dir(root.string(), true);
    const std::string dir = (root / std::string(runtime)).string();
    private_dir(dir, true);
    return dir;
}

// ─── the front ──────────────────────────────────────────────────────────────

control_front::control_front(control_run& r) : run(r), srv(r.m_loop, &r, r.m_owner, *this, max_front) {}

std::shared_ptr<http::server_conn> control_front::make_conn()
{
    return std::make_shared<front_conn>();
}

void control_front::serve(const std::shared_ptr<http::server_conn>& c)
{
    if (static_cast<front_conn&>(*c).ts)
        run.ts_bytes(c);
    else if (static_cast<front_conn&>(*c).l)
        run.link_bytes(c);
    else
        run.request(c);
}

bool control_front::keeps_open(const http::server_conn& c) const
{
    return static_cast<const front_conn&>(c).l != nullptr || static_cast<const front_conn&>(c).ts != nullptr;
}

bool control_front::written(const std::shared_ptr<http::server_conn>&)
{
    return false;
}

void control_front::closing(const std::shared_ptr<http::server_conn>& c)
{
    auto& f = static_cast<front_conn&>(*c);
    if (f.ts)
        run.ts_offline(c);
    if (f.l)
    {
        std::shared_ptr<link> l = std::move(f.l);
        run.link_gone(*l);
    }
}

// ─── the run ────────────────────────────────────────────────────────────────

control_run::control_run(mesh_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_io(loop, this), m_udp(loop, *this)
{
}

control_run::~control_run()
{
    m_loop.deregister_owner(this);
}

bool control_run::start(std::string& why)
{
    m_loop.register_owner(this);
    // An address barred for failed sign-ins is told to the runtime's --shield.
    m_misses.reports_to(m_owner.shield_link());
    m_dir = state_dir(m_owner.get_name());
    if (!private_dir(m_dir, false))
    {
        why = m_dir + " is not a directory of this user's alone";
        return false;
    }
    // A coordination given --to that holds no key yet joins that network as a replica, and begins once it holds its key.
    struct stat st{};
    if (!m_owner.get_to().empty() && ::lstat((m_dir + "/control.key").c_str(), &st) != 0)
    {
        if (own_url().empty())
        {
            why = "a coordination that joins another needs --domain or --bind, the address the others reach it at";
            return false;
        }
        EVP_PKEY* shown = make_x25519();
        const bool made = raw_pair(shown, m_join_key);
        EVP_PKEY_free(shown);
        if (!made || !load_pin(m_dir, m_owner.get_join(), m_owner.get_to(), m_pin, why))
        {
            if (why.empty())
                why = "no key could be made";
            return false;
        }
        m_join_dial = std::make_unique<net::upgrade_dial>(m_loop, this, m_owner, *this);
        if (!m_join_dial->target(m_pin.to, why))
            return false;
        m_joining = true;
        dial_join();
        arm_tick();
        return true;
    }
    return begin(why);
}

bool control_run::begin(std::string& why)
{
    EVP_PKEY* k = key_file::load_or_make(m_dir + "/control.key", "the mesh coordination's key", make_x25519, why);
    const bool ok = raw_pair(k, m_key);
    EVP_PKEY_free(k);
    if (!ok)
    {
        if (why.empty())
            why = "the coordination's key is not an X25519 key";
        return false;
    }
    m_registry_path = m_dir + "/registry";
    bool existed = false;
    if (!m_store.open(m_dir, m_reg, existed, why))
        return false;
    // The replica this coordination is, where it is one, and the voters it was told of when it joined.
    std::vector<uint32_t> voters;
    {
        std::string text;
        if (read_file(m_dir + "/replica", text, {.missing_ok = true}, nullptr))
            for (std::string_view rest = text; !rest.empty();)
            {
                const size_t nl = rest.find('\n');
                std::string_view line = rest.substr(0, nl);
                rest.remove_prefix(nl == std::string_view::npos ? rest.size() : nl + 1);
                uint32_t n = 0;
                if (line.starts_with("id ") && parse_whole(line.substr(3), n))
                    m_replica_id = n;
                else if (line.starts_with("peer "))
                {
                    // The replicas it was told of when it joined: who it answers before the log has named anyone.
                    line.remove_prefix(5);
                    const size_t sp = line.find(' ');
                    if (sp != std::string_view::npos && parse_whole(line.substr(0, sp), n))
                    {
                        m_told.push_back({n, std::string(line.substr(sp + 1))});
                        voters.push_back(n);
                    }
                }
            }
    }
    // A replica that joined and was not sent the network yet has none, and makes none of its own.
    m_have_registry = existed || m_replica_id == 0;
    if (!existed && m_replica_id == 0)
    {
        if (!m_reg.create(m_owner.get_prefixes(), why) || !m_store.create(m_dir, m_reg, why))
            return false;
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a new network, " + block_text(m_reg.prefix4) + " and " +
                  block_text(m_reg.prefix6)).c_str());
    }
    if (const auto v = settings::number<uint32_t>("SOCKETLEY_MESH_EPHEMERAL_S"))
        ephemeral_s = *v;
    if (const std::string path(m_owner.get_notify_targets()); !path.empty())
    {
        std::vector<socketley::notify_target> targets;
        if (!socketley::load_notify_targets(path, targets, why))
            return false;
        for (const auto& t : targets)
            m_notify_names.push_back(t.name);
        m_notify = std::make_unique<socketley::notifier>(m_loop, m_io, this, "mesh " + std::string(m_owner.get_name()));
        m_notify->set_targets(std::move(targets));
        m_notify->set_runtimes(m_owner.get_runtime_manager(), std::string(m_owner.get_name()));
        if (!m_notify->open(m_dir, ".notify", 0, [](std::string_view) { return true; }, why))
            return false;
    }
    m_audit.set_label("the audit log");
    m_audit.set_path(m_dir + "/audit.log");
    load_policy();
    if (!m_owner.get_idp().empty())
    {
        m_idp = std::make_unique<socketley::idp::session_verifier>();
        const std::string_view audience = m_owner.get_idp_audience();
        m_idp->configure(m_owner.get_idp(), audience.empty() ? socketley::idp::cli_client : audience);
    }
    m_front = std::make_unique<control_front>(*this);
    // Behind the entrance by default, which ends TLS before it.
    if (!m_front->srv.listen_tcp(m_owner.get_bind_address(), m_owner.get_port(), false, /*loopback=*/true, why))
        return false;
    m_front->srv.start_accepting();
    if (!open_stun(why))
        return false;
    if (m_replica_id && !open_replicas(m_replica_id, voters, why))
        return false;
    // Certificates asked for before are kept renewed: each directory under certs/ whose node is still there.
    if (!m_owner.get_domains().empty())
    {
        std::error_code ec;
        for (const auto& e : std::filesystem::directory_iterator(m_dir + "/certs", ec))
        {
            uint32_t id = 0;
            std::string name;
            if (!parse_whole(e.path().filename().string(), id) ||
                !read_file(e.path().string() + "/name", name, {.missing_ok = true}, nullptr) || name.empty())
                continue;
            name = std::string(trim_blanks(name));
            const node_record* n = m_reg.node_by_id(id);
            std::string ignored;
            if (n && name == n->name + "." + first_of(m_owner.get_domains()) &&
                cert_keeper::prepare_acme({name}, {}, e.path().string() + "/cert.pem", e.path().string() + "/key.pem",
                                          false, ignored, {first_of(m_owner.get_domains())}))
                m_certs[id] = {name, {}};
        }
    }
    arm_tick();
    return true;
}

// ─── the coordinations of one network ───────────────────────────────────────

std::string control_run::own_url() const
{
    if (!m_owner.get_domains().empty())
    {
        std::string_view all = m_owner.get_domains();
        return "https://" + std::string(trim_blanks(all.substr(0, all.find(','))));
    }
    const std::string_view bind = m_owner.get_bind_address();
    if (socketley::net::bind_every(bind) || socketley::net::bind_loopback(bind))
        return {};
    return "http://" + socketley::net::bind_authority(bind, m_owner.get_port());
}

bool control_run::serving() const
{
    return !m_joining && m_have_registry && (!m_replicas || (m_replicas->leads() && m_ready));
}

std::string control_run::leader_url() const
{
    const uint32_t leader = m_replicas ? m_replicas->leader() : 0;
    for (const replica_record& r : m_reg.replicas)
        if (r.id == leader)
            return r.url;
    return "-";
}

void control_run::follow(const std::shared_ptr<http::server_conn>& c)
{
    answer(c, 503, "text/plain", "follows " + leader_url() + "\n", "Retry-After: 1\r\n");
}

bool control_run::open_replicas(uint32_t self, const std::vector<uint32_t>& voters, std::string& why)
{
    m_replica_id = self;
    m_replicas = std::make_unique<replica_set>(m_loop, this, m_owner, *this, m_key,
                                               "mesh " + std::string(m_owner.get_name()) + ": ");
    if (!m_replicas->open(m_dir + "/raft", self, voters, why))
    {
        m_replicas.reset();
        return false;
    }
    m_replicas->peers(m_reg.replicas.empty() ? m_told : m_reg.replicas);
    arm_raft();
    return true;
}

void control_run::arm_raft()
{
    if (m_raft_armed || m_stopped || !m_replicas)
        return;
    m_raft_req = io_request{};
    m_raft_req.owner = this;
    m_raft_req.type = op_timeout;
    m_raft_ts = {0, 100'000'000};
    m_raft_armed = m_loop.submit_timeout(&m_raft_ts, &m_raft_req);
}

std::string control_run::policy_form() const
{
    std::string text;
    if (!m_owner.get_acl().empty() || !read_file(m_dir + "/policy.hujson", text, {.missing_ok = true}, nullptr) ||
        !file_stamp::of(m_dir + "/policy.hujson").exists())
        return "0";
    return "1" + text;
}

namespace
{

// A snapshot of the replicas' state: the policy's form with its length before it, then the registry's text.
std::string state_of(const std::string& policy, const std::vector<std::string>& lines)
{
    return std::to_string(policy.size()) + "\n" + policy + registry_store::text_of(lines);
}

}   // namespace

std::string control_run::replica_state()
{
    return state_of(m_committed_policy, m_committed);
}

void control_run::replica_restore(std::string_view state)
{
    const size_t nl = state.find('\n');
    size_t n = 0;
    if (nl == std::string_view::npos || !parse_whole(state.substr(0, nl), n) || state.size() - nl - 1 < n)
    {
        LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": a snapshot of the replicas' log does not read").c_str());
        return;
    }
    m_committed_policy = std::string(state.substr(nl + 1, n));
    m_committed = registry_store::lines_in(state.substr(nl + 1 + n));
    m_adopt_due = true;
    if (!(m_replicas && m_replicas->leads() && m_ready))
        adopt();
}

void control_run::replica_entry(std::string_view record)
{
    if (record.starts_with('R'))
        registry_store::lay(m_committed, record.substr(1));
    else if (record.starts_with('P'))
        m_committed_policy = std::string(record.substr(1));
    m_adopt_due = true;
}

void control_run::replica_applied(uint64_t term)
{
    if (!m_replicas)
        return;
    if (!m_replicas->leads())
    {
        adopt();
        return;
    }
    if (m_ready || term != m_replicas->term())
        return;
    // Everything committed before this term is applied: from here this coordination answers.
    if (m_committed.empty() && m_have_registry)
    {
        // The founder's first record is the whole of what it held, so every replica begins from the same nothing.
        std::string record = "R";
        for (const std::string& l : registry_store::lines_in(m_reg.render()))
            record += "+" + l + "\n";
        if (!m_replicas->propose(std::move(record)))
            return;
        m_adopt_due = false;
    }
    else
        adopt();
    m_ready = true;
    m_policy_proposed = m_committed_policy;
    choose_routers();
    m_netmap_due = true;
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": this coordination answers the network's nodes").c_str());
}

void control_run::replica_leads(bool leader)
{
    if (leader)
        return;
    // What this coordination changed and the others never held is gone with its term; the nodes go to who leads now.
    const bool was = m_ready;
    m_ready = false;
    if (was)
    {
        drop_links();
        m_adopt_due = true;
        adopt();
    }
}

void control_run::adopt()
{
    if (!m_adopt_due || m_committed.empty())
        return;
    m_adopt_due = false;
    std::string why;
    registry r;
    if (!registry_store::read(m_committed, r, why))
    {
        LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the replicas' log holds a registry that does not read: " + why).c_str());
        return;
    }
    m_reg = std::move(r);
    const bool kept = m_have_registry ? m_store.save(m_reg, why) : m_store.create(m_dir, m_reg, why);
    if (!kept)
        LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the registry could not be written: " + why).c_str());
    else if (!m_have_registry)
    {
        m_have_registry = true;
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a replica of the network " + block_text(m_reg.prefix4) +
                  " and " + block_text(m_reg.prefix6)).c_str());
    }
    // The rules follow the log where no --acl names this machine's own file.
    if (m_owner.get_acl().empty() && !m_committed_policy.empty() && m_committed_policy != policy_form())
    {
        const std::string path = m_dir + "/policy.hujson";
        if (m_committed_policy == "0")
            ::unlink(path.c_str());
        else if (!replace_file(path, m_committed_policy.substr(1), durability::data_and_dir, &why, 0600))
            LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the policy could not be kept: " + why).c_str());
        load_policy();
    }
    if (m_replicas)
        m_replicas->peers(m_reg.replicas.empty() ? m_told : m_reg.replicas);
    m_policy.set_network(m_reg.prefix4, m_reg.prefix6);
    m_netmap_due = true;
}

void control_run::drop_links()
{
    if (!m_front)
        return;
    std::vector<std::shared_ptr<http::server_conn>> conns;
    m_front->srv.for_each([&](const std::shared_ptr<http::server_conn>& c) {
        const auto& f = static_cast<front_conn&>(*c);
        if ((f.l && !f.l->replica_id) || f.ts)
            conns.push_back(c);
    });
    for (const auto& c : conns)
    {
        if (const auto& l = static_cast<front_conn&>(*c).l)
        {
            l->goaway("another coordination leads the network now");
            flush(*l);
        }
        m_front->srv.close_conn(c);
    }
}

void control_run::dial_join()
{
    if (m_stopped || !m_joining || !m_join_dial->idle())
        return;
    m_join_hs = std::make_unique<noise::ik_handshake>(noise::ik_handshake::initiator(m_join_key, m_pin.control, upgrade_token));
    hello h;
    h.credential = m_pin.credential;
    h.node_key = m_join_key.pub;
    h.hostname = std::string(m_owner.get_name());
    h.control = true;
    h.url = own_url();
    std::string msg1;
    if (!m_join_hs->write_message(encode(h), msg1))
        return;
    m_join_dial->dial("GET /.mesh HTTP/1.1\r\nUpgrade: " + std::string(upgrade_token) +
                      "\r\nConnection: Upgrade\r\nUser-Agent: socketley/" + std::string(SOCKETLEY_VERSION) +
                      "\r\nMesh-Handshake: " + base64::encode(msg1) + "\r\n");
}

void control_run::upgraded(std::string_view head, std::string_view)
{
    const std::string me = "mesh " + std::string(m_owner.get_name()) + ": ";
    std::string msg2, payload;
    welcome w;
    if (!m_joining || !m_join_hs || !base64::decode(header_of(head, "mesh-handshake"), msg2) ||
        !m_join_hs->read_message(msg2, payload) || !decode(payload, w) || w.replicas.empty() || w.id == 0)
    {
        m_join_why = "the coordination's answer is not one that lets a replica in";
        LOG_WARN((me + m_join_why).c_str());
        m_join_dial->close();
        return;
    }
    m_join_hs.reset();
    // The network's key, kept as this coordination's own from here on, and checked against the one --join named.
    std::string why, pem;
    EVP_PKEY* k = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, w.secret.data(), w.secret.size());
    noise::keypair pair;
    if (BIO* b = k ? BIO_new(BIO_s_mem()) : nullptr)
    {
        if (PEM_write_bio_PrivateKey(b, k, nullptr, nullptr, 0, nullptr, nullptr) == 1)
        {
            char* p = nullptr;
            const long n = BIO_get_mem_data(b, &p);
            pem.assign(p, static_cast<size_t>(n));
        }
        BIO_free(b);
    }
    const bool ours = raw_pair(k, pair) && pair.pub == m_pin.control;
    EVP_PKEY_free(k);
    std::string replica = "id " + std::to_string(w.id) + "\n";
    for (const std::string& r : w.replicas)
        if (uint32_t id = 0; parse_whole(std::string_view(r).substr(0, r.find(' ')), id) && id != w.id)
            replica += "peer " + r + "\n";
    if (!ours || pem.empty() || !replace_file(m_dir + "/replica", replica, durability::data_and_dir, &why, 0600) ||
        !replace_file(m_dir + "/control.key", pem, durability::data_and_dir, &why, 0600))
    {
        m_join_why = ours ? "the network's key could not be kept: " + why : std::string("the key handed over is not the network's");
        LOG_ERROR((me + m_join_why).c_str());
        m_join_dial->close();
        return;
    }
    m_joining = false;
    m_join_dial->stop();
    LOG_INFO((me + "joined " + w.network + " as replica " + std::to_string(w.id)).c_str());
    if (!begin(why))
    {
        LOG_ERROR((me + "the replica could not begin: " + why).c_str());
        m_have_registry = false;
    }
}

void control_run::refused(std::string_view status_line, std::string_view body)
{
    const std::string text = std::string(trim_blanks(body.substr(0, body.find('\n'))));
    const std::string why = std::string(status_line) + (text.empty() ? "" : ": " + text);
    if (why != m_join_why)
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the coordination did not let this one in: " + why).c_str());
    m_join_why = why;
    // A replica that follows says who leads: that one is asked next.
    std::string no;
    if (text.starts_with("follows http"))
        m_join_dial->target(text.substr(8), no);
}

void control_run::gone(std::string_view why)
{
    m_join_hs.reset();
    if (m_join_why.empty())
        m_join_why = std::string(why);
    m_join_next_ms = wall::now_ms() + 2000;
}

welcome control_run::admit_control(const hello& h, std::string& refusal)
{
    welcome w;
    w.network = std::string(m_owner.get_name());
    const int64_t now = wall::now_sec();
    const std::string mine = own_url();
    if (mine.empty())
    {
        refusal = "this coordination has no address another could reach it at: give it --domain or --bind";
        return w;
    }
    if (!(h.url.starts_with("https://") || h.url.starts_with("http://")) || h.url.size() > 255 ||
        h.url.find_first_of(" \t\r\n") != std::string::npos || h.url == mine)
    {
        refusal = "the coordination names no address of its own the others could reach it at";
        return w;
    }
    std::string id, secret;
    preauth_key* k = nullptr;
    if (split_ours(h.credential, id, secret))
        for (preauth_key& x : m_reg.keys)
            if (x.id == id && crypto::enrollment::credential_matches(x.hash, secret))
                k = &x;
    if (!k || !k->control || (k->used && !k->reusable) || (k->expires && k->expires <= now))
    {
        refusal = "a coordination joins with a key made by `key create --control`, and this is none, or it was used, "
                  "revoked or expired";
        return w;
    }
    if (m_reg.replicas.size() >= 7)
    {
        refusal = "the network has seven coordinations, and takes no more";
        return w;
    }
    k->used = true;
    m_reg.prune(now);
    if (m_reg.replicas.empty())
        m_reg.replicas.push_back({1, mine});
    uint32_t number = 0;
    for (const replica_record& r : m_reg.replicas)
    {
        if (r.url == h.url)
            w.id = r.id;
        number = std::max(number, r.id);
    }
    if (!w.id)
    {
        w.id = number + 1;
        m_reg.replicas.push_back({w.id, h.url});
    }
    std::string why;
    if (!save(why))
    {
        refusal = "the registry could not be written";
        return w;
    }
    // The first to join makes this coordination a replica too, the only voter until the other is added.
    if (!m_replicas)
    {
        if (!replace_file(m_dir + "/replica", "id 1\n", durability::data_and_dir, &why, 0600) || !open_replicas(1, {1}, why))
        {
            LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the replicas' log could not be begun: " + why).c_str());
            refusal = "the replicas' log could not be begun";
            return w;
        }
    }
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the coordination at " + h.url + " joined as replica " +
              std::to_string(w.id)).c_str());
    audit("replica.join", {{"replica", std::to_string(w.id)}, {"url", h.url}});
    w.st = status::registered;
    w.secret = m_key.priv;
    for (const replica_record& r : m_reg.replicas)
        w.replicas.push_back(std::to_string(r.id) + " " + r.url);
    return w;
}

void control_run::upgrade_control(const std::shared_ptr<http::server_conn>& c, noise::ik_handshake& hs, const hello& h,
                                  const std::string& client)
{
    // Whoever proves the network's key is one of its coordinations.
    const noise::key shown = hs.remote_static();
    const bool member = h.replica != 0 && m_replicas &&
                        crypto::secure_equal(std::string_view(reinterpret_cast<const char*>(shown.data()), shown.size()),
                                             std::string_view(reinterpret_cast<const char*>(m_key.pub.data()), m_key.pub.size()));
    welcome w;
    w.network = std::string(m_owner.get_name());
    if (member)
    {
        w.st = status::registered;
        w.id = h.replica;
    }
    else
    {
        if (!serving())
        {
            follow(c);
            return;
        }
        std::string refusal;
        w = admit_control(h, refusal);
        if (!refusal.empty())
        {
            ++m_c.refused;
            missed(client, "a coordination that would join (" + refusal + ")");
            answer(c, 403, "text/plain", refusal + "\n");
            return;
        }
    }
    std::string msg2;
    noise::cipher_state send, recv;
    if (!hs.write_message(encode(w), msg2) || !hs.split(send, recv))
    {
        answer(c, 500, "text/plain", "the handshake could not be answered\n");
        return;
    }
    auto& f = static_cast<front_conn&>(*c);
    c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + std::string(upgrade_token) +
              "\r\nConnection: Upgrade\r\nMesh-Handshake: " + base64::encode(msg2) + "\r\n\r\n";
    f.l = std::make_shared<link>(false, noise::transport(std::move(send), std::move(recv)), *this);
    // A coordination's link is no node's: 0 here keeps it out of everything a node's link is looked up for.
    f.l->node_id = 0;
    f.l->replica_id = member ? h.replica : UINT32_MAX;
    // The link this replica dialled last is the one its pings are answered on.
    m_replica_links[f.l->replica_id] = c;
    f.l->last_heard = wall::now_sec();
    if (!c->in.empty())
        link_bytes(c);
    else
        flush(*f.l);
}

void control_run::cert_asked(const node_record& n)
{
    const auto refuse = [&](std::string why) {
        member_cert c;
        c.refusal = std::move(why);
        if (const auto it = m_links.find(n.id); it != m_links.end())
            if (const auto conn = it->second.lock(); conn && static_cast<front_conn&>(*conn).l)
            {
                static_cast<front_conn&>(*conn).l->send(kind::member_cert, encode(c));
                flush(*static_cast<front_conn&>(*conn).l);
            }
    };
    if (m_owner.get_domains().empty())
        return refuse("the coordination has no --domain, the public zone a member's name is proven in");
    const std::string zone = first_of(m_owner.get_domains());
    const std::string name = n.name + "." + zone;
    const std::string dir = m_dir + "/certs/" + std::to_string(n.id);
    std::string why;
    if (!private_dir(m_dir + "/certs", true) || !private_dir(dir, true) ||
        !replace_file(dir + "/name", name + "\n", durability::data, &why, 0600))
        return refuse("the certificate's directory could not be made: " + why);
    // Over DNS-01 always: a member's name has no public address an HTTP-01 check could reach.
    if (!cert_keeper::prepare_acme({name}, {}, dir + "/cert.pem", dir + "/key.pem", false, why, {zone}))
        return refuse(why);
    m_certs[n.id] = {name, {}};
    audit("cert.ask", {{"node", n.name}, {"name", name}, {"by", n.name}});
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": a certificate for " + name + " asked of the CA, its "
              "DNS-01 answer published by this daemon's dns runtime for " + zone).c_str());
}

void control_run::send_certs(int64_t now)
{
    if (m_certs.empty() || now - m_last_cert_look < 5)
        return;
    m_last_cert_look = now;
    for (auto& [id, want] : m_certs)
    {
        const std::string dir = m_dir + "/certs/" + std::to_string(id);
        const file_stamp stamp = file_stamp::of(dir + "/cert.pem");
        cert_keeper::cert_facts facts;
        // The stand-in the CA's certificate replaces is nobody's to have.
        if (stamp == want.sent || !cert_keeper::read_cert(dir + "/cert.pem", facts) || facts.self_signed)
            continue;
        const auto it = m_links.find(id);
        const auto conn = it == m_links.end() ? nullptr : it->second.lock();
        if (!conn || !static_cast<front_conn&>(*conn).l)
            continue;
        member_cert c;
        c.name = want.name;
        if (!read_file(dir + "/cert.pem", c.cert, {.max_bytes = 64 * 1024}, nullptr) ||
            !read_file(dir + "/key.pem", c.key, {.max_bytes = 64 * 1024}, nullptr))
            continue;
        link& l = *static_cast<front_conn&>(*conn).l;
        l.send(kind::member_cert, encode(c));
        flush(l);
        want.sent = stamp;
    }
}

std::string control_run::verb_replicas(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    if (a.size() == 1)
    {
        if (!m_replicas)
            return "this coordination is the network's only one\n";
        return m_replicas->describe(m_reg.replicas);
    }
    if (a.size() == 3 && a[1] == "remove")
    {
        if (!serving())
            return refuse("this coordination follows " + leader_url() + ": ask there");
        uint32_t id = 0;
        if (!parse_whole(a[2], id) || std::none_of(m_reg.replicas.begin(), m_reg.replicas.end(),
                                                    [&](const replica_record& r) { return r.id == id; }))
            return refuse("no coordination " + std::string(a[2]));
        if (id == m_replica_id)
            return refuse("a coordination does not remove itself: stop it, and ask the one that leads then");
        std::erase_if(m_reg.replicas, [&](const replica_record& r) { return r.id == id; });
        std::string why;
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        audit("replica.remove", {{"replica", std::string(a[2])}, {"by", "admin"}});
        return "coordination " + std::string(a[2]) + " is none of the network's any more\n";
    }
    return refuse("coordinations lists the network's coordinations; coordinations remove <number> takes one out");
}

bool control_run::open_stun(std::string& why)
{
    const int32_t asked = m_owner.get_stun();
    const uint16_t port = asked < 0 ? default_stun_port : static_cast<uint16_t>(asked);
    if (port == 0)
        return true;
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
        list = nullptr;
    std::string taken;
    for (const ifaddrs* a = list; a && m_stun.size() < 16; a = a->ifa_next)
    {
        // A mesh's own interface is no way to ask what a NAT gives.
        if (!a->ifa_addr || !(a->ifa_flags & IFF_UP) || std::string_view(a->ifa_name).starts_with("sl-") ||
            (a->ifa_addr->sa_family != AF_INET && a->ifa_addr->sa_family != AF_INET6))
            continue;
        sockaddr_storage on{};
        socklen_t len = 0;
        if (a->ifa_addr->sa_family == AF_INET)
        {
            std::memcpy(&on, a->ifa_addr, sizeof(sockaddr_in));
            reinterpret_cast<sockaddr_in&>(on).sin_port = htons(port);
            len = sizeof(sockaddr_in);
        }
        else
        {
            std::memcpy(&on, a->ifa_addr, sizeof(sockaddr_in6));
            auto& in6 = reinterpret_cast<sockaddr_in6&>(on);
            // A link-local address is no one's way in from beyond the link.
            if (IN6_IS_ADDR_LINKLOCAL(&in6.sin6_addr))
                continue;
            in6.sin6_port = htons(port);
            len = sizeof(sockaddr_in6);
        }
        std::string no;
        auto p = net::open_udp(on, len, false, 576, no);
        if (!p)
        {
            char host[INET6_ADDRSTRLEN] = {};
            ::inet_ntop(on.ss_family,
                        on.ss_family == AF_INET ? static_cast<const void*>(&reinterpret_cast<sockaddr_in&>(on).sin_addr)
                                                : static_cast<const void*>(&reinterpret_cast<sockaddr_in6&>(on).sin6_addr),
                        host, sizeof host);
            if (taken.empty())
                taken = std::string(host) + ": " + no;
            continue;
        }
        p->got = [this](net::udp_port& u, std::string_view bytes) { stun_request(u, bytes); };
        m_udp.arm(*p);
        m_stun.push_back(std::move(p));
    }
    if (list)
        ::freeifaddrs(list);
    // A port given is had on every address or refused, so a second coordination does not answer on some of them.
    if (asked > 0 && !taken.empty())
    {
        for (auto& p : m_stun)
            m_udp.retire(std::move(p));
        m_stun.clear();
        why = "STUN's UDP port " + std::to_string(port) + " is not to be had on " + taken + " (--stun 0 for none)";
        return false;
    }
    if (m_stun.empty())
    {
        const std::string what = "STUN's UDP port " + std::to_string(port) + " is not to be had" +
                                 (taken.empty() ? std::string() : ": " + taken);
        // The default's port taken is no reason not to coordinate; one given is.
        if (asked > 0)
        {
            why = what + " (--stun 0 for none)";
            return false;
        }
        LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": " + what + "; nodes learn no address from this "
                  "coordination (--stun <port> for another)").c_str());
        return true;
    }
    m_stun_port = port;
    m_stun_all.start(2000, 4000, rate_clock_ms());
    return true;
}

void control_run::stun_request(net::udp_port& p, std::string_view bytes)
{
    stun::message_view m;
    const std::span<const uint8_t> in(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
    if (stun::read(in, m) != stun::parse::ok || m.type != stun::binding_request)
        return;
    sockaddr_storage seen = p.from;
    // An IPv4 client on an IPv6 socket is answered as the IPv4 address it is.
    if (seen.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6&>(seen).sin6_addr))
    {
        const auto in6 = reinterpret_cast<const sockaddr_in6&>(seen);
        seen = sockaddr_storage{};
        auto& in = reinterpret_cast<sockaddr_in&>(seen);
        in.sin_family = AF_INET;
        in.sin_port = in6.sin6_port;
        std::memcpy(&in.sin_addr, in6.sin6_addr.s6_addr + 12, 4);
    }
    client_key who = client_key::of(seen);
    // By the /24 or the /48, which one sender holds as easily as one address.
    uint8_t b[8];
    std::memcpy(b, &who.bits, 8);
    if (who.family == AF_INET)
        b[3] = 0;
    else
        b[6] = b[7] = 0;
    std::memcpy(&who.bits, b, 8);
    const int64_t now = rate_clock_ms();
    if (!m_stun_rates.take(who, 20, 40, now) || !m_stun_all.take(now))
    {
        ++m_stun_limited;
        return;
    }
    uint8_t out[64];
    const size_t n = stun::write_binding_answer(out, sizeof out, m, seen);
    if (n && ::sendto(p.fd, out, n, MSG_DONTWAIT, reinterpret_cast<const sockaddr*>(&p.from),
                      p.from.ss_family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6)) > 0)
        ++m_stun_answers;
}

void control_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    if (m_join_dial)
        m_join_dial->stop();
    if (m_replicas)
        m_replicas->stop();
    if (m_front)
        m_front->srv.stop();
    for (auto& p : m_stun)
        m_udp.retire(std::move(p));
    m_stun.clear();
    if (m_notify)
        m_notify->stop();
}

bool control_run::drained() const
{
    return m_loop.owner_drained(this) && m_udp.drained();
}

void control_run::on_loop_turn()
{
    if (m_front)
        m_front->srv.on_loop_turn();
    if (m_join_dial)
        m_join_dial->on_loop_turn();
    if (m_replicas)
        m_replicas->on_loop_turn();
    if (m_netmap_due && m_front)
        send_netmaps();
    else if (!m_endpoints_moved.empty() && m_front && socketley::rate_clock_ms() - m_patched_ms >= 100)
        ts_patch_round();
}

void control_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        tick();
        return;
    }
    if (req == &m_raft_req)
    {
        m_raft_armed = false;
        if (m_replicas)
            m_replicas->tick();
        arm_raft();
        return;
    }
    if (m_join_dial && m_join_dial->on_cqe(req, cqe))
        return;
    if (m_replicas && m_replicas->on_cqe(req, cqe))
        return;
    if (m_udp.on_cqe(req, cqe->res, m_stopped))
        return;
    if (m_notify && m_notify->owns(req))
    {
        m_notify->on_timer();
        return;
    }
    if (file_io::owns_type(req->type))
    {
        m_io.on_cqe(cqe);
        return;
    }
    if (m_front)
        m_front->srv.on_cqe(req, cqe);
}

void control_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {1, 0};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void control_run::tick()
{
    if (m_stopped)
        return;
    if (m_joining)
    {
        if (m_join_dial->idle() && wall::now_ms() >= m_join_next_ms)
            dial_join();
        m_join_dial->trim(wall::now_sec());
        arm_tick();
        return;
    }
    if (!m_front)
        return;
    load_policy();
    const int64_t now = wall::now_sec();
    std::vector<std::shared_ptr<http::server_conn>> conns;
    std::vector<std::shared_ptr<http::server_conn>> clients;
    m_front->srv.for_each([&](const std::shared_ptr<http::server_conn>& c) {
        if (static_cast<front_conn&>(*c).l)
            conns.push_back(c);
        else if (static_cast<front_conn&>(*c).ts)
            clients.push_back(c);
    });
    for (const auto& c : clients)
        ts_tick(c, now);
    for (const auto& c : conns)
    {
        link& l = *static_cast<front_conn&>(*c).l;
        if (now - l.last_heard > silent_limit_s)
        {
            m_front->srv.close_conn(c);
            continue;
        }
        // A node whose key ran out is told so and let go; it comes back with `socketley mesh login`.
        if (const node_record* n = m_reg.node_by_id(l.node_id); n && n->expires && n->expires <= now)
        {
            l.goaway("the node's key expired");
            flush(l);
            c->keep_alive = false;
            m_front->srv.close_conn(c);
            m_netmap_due = true;
            continue;
        }
        if (now - l.last_ping >= ping_every_s)
        {
            l.last_ping = now;
            l.ping();
            flush(l);
        }
    }
    std::erase_if(m_one_time, [&](const auto& kv) { return kv.second.until <= now; });
    if (m_replicas)
    {
        m_replicas->second(now);
        if (serving())
        {
            m_replicas->reconcile(m_reg.replicas);
            // The rules an admin set here go to the other coordinations with the log.
            if (const std::string form = policy_form(); m_owner.get_acl().empty() && form != m_policy_proposed &&
                                                        m_replicas->propose("P" + form))
                m_policy_proposed = form;
        }
    }
    if (!serving())
    {
        // A replica that follows keeps its links to the others and nothing of the nodes.
        m_front->srv.sweep(now, 30);
        m_front->srv.trim(now);
        arm_tick();
        return;
    }
    // An edit's --forward goes to the nodes with the next netmaps.
    if (m_forward_sent != m_owner.get_forward())
    {
        m_forward_sent = std::string(m_owner.get_forward());
        m_netmap_due = true;
    }
    if (!m_sessions.empty())
        tend_sessions(now);
    send_certs(now);
    look_dns(now);
    m_front->srv.sweep(now, 30);
    m_front->srv.trim(now);
    // A person's node ends with the sign-in it joined by: signed out everywhere, disabled, reset or removed at the
    // idp. Looked at every five seconds, the idp's standing being a file read when it changes.
    if (m_idp && now - m_last_holds >= 5)
    {
        m_last_holds = now;
        bool changed = false;
        for (node_record& n : m_reg.nodes)
        {
            bool admin = false;
            if (n.sub.empty() || (n.expires && n.expires <= now) || m_idp->holds(n.sub, n.signed_in_ms, admin))
                continue;
            n.expires = now;
            changed = true;
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the sign-in of \"" + n.user + "\" no longer holds, and " +
                      "its node \"" + n.name + "\" waits for a new one").c_str());
            audit("node.expire", {{"node", n.name}, {"by", "idp"}, {"user", n.user}});
            hook_event(m_owner, "on_mesh_node", n.name, "expired");
        }
        std::string why;
        if (changed && save(why))
            m_netmap_due = true;
    }
    // An ephemeral node, a CI run's or a container's, is gone half an hour after it was last linked, and its addresses
    // are another's to have at once: nothing outlives it that could still name them.
    if (!m_reg.ephemeral.empty() && now - m_last_ephemeral >= 5)
    {
        m_last_ephemeral = now;
        std::vector<std::string> gone;
        for (const uint32_t id : m_reg.ephemeral)
        {
            const auto link = m_links.find(id);
            if (link != m_links.end() && !link->second.expired())
                m_seen[id] = now;
            else if (const node_record* n = m_reg.node_by_id(id); n && now - m_seen.try_emplace(id, now).first->second >= ephemeral_s)
                gone.push_back(n->name);
        }
        for (const std::string& name : gone)
        {
            const node_record* n = m_reg.node_by_name(name);
            const ip_block v4 = n->v4, v6 = n->v6;
            m_seen.erase(n->id);
            m_reg.remove_node(name, now);
            std::erase_if(m_reg.released, [&](const released_address& r) {
                return block_text(r.addr) == block_text(v4) || block_text(r.addr) == block_text(v6);
            });
            audit("node.forget", {{"node", name}, {"by", "ephemeral"}});
            hook_event(m_owner, "on_mesh_node", name, "removed");
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": ephemeral node \"" + name + "\" is gone").c_str());
        }
        std::string why;
        if (!gone.empty() && save(why))
            m_netmap_due = true;
    }
    // A key that ends within a week is said once, so its person signs in again before the node drops out.
    if (m_notify && now - m_last_expiry_look >= 60)
    {
        m_last_expiry_look = now;
        for (const node_record& n : m_reg.nodes)
            if (n.expires > now && n.expires - now <= 7 * 86400 && m_warned_expiry[n.id] != n.expires)
            {
                m_warned_expiry[n.id] = n.expires;
                notify("key.expiring", {{"node", n.name}, {"user", n.user}, {"in_seconds", std::to_string(n.expires - now)}});
            }
    }
    // A router gone for fifteen seconds gives its prefixes to the next that offers them.
    for (auto it = m_gone_at.begin(); it != m_gone_at.end();)
        if (now - it->second >= 15)
        {
            for (const auto& [prefix, router] : m_route_primary)
                if (router == it->first)
                    if (const node_record* r = m_reg.node_by_id(router))
                        notify("router.gone", {{"node", r->name}, {"route", prefix}});
            m_netmap_due = true;
            it = m_gone_at.erase(it);
        }
        else
            ++it;
    // Endpoints alone moved: a round of patches, no map built for a Tailscale client.
    if (m_endpoints_due && !m_netmap_due)
        send_netmaps(true);
    // A link that was owed a netmap while its last one waited for credit gets the one of now, once it took the last.
    for (const auto& [id, weak] : m_links)
        if (const auto c = weak.lock(); c && static_cast<front_conn&>(*c).l)
            if (link& l = *static_cast<front_conn&>(*c).l; l.netmap_owed && l.queued() == 0)
                m_netmap_due = true;
    if (m_netmap_due)
        send_netmaps();
    arm_tick();
}

size_t control_run::conn_count() const
{
    return m_front ? m_front->srv.size() : 0;
}

bool control_run::node_live(const node_record& n, int64_t now) const
{
    return n.approved && (n.expires == 0 || n.expires > now);
}

std::string control_run::stats() const
{
    const int64_t now = wall::now_sec();
    size_t online = 0, pending = 0, expired = 0;
    for (const node_record& n : m_reg.nodes)
    {
        pending += !n.approved;
        expired += n.expires && n.expires <= now;
        if (const auto it = m_links.find(n.id); it != m_links.end() && !it->second.expired())
            ++online;
    }
    return std::string("mode:control\nnodes:") + std::to_string(m_reg.nodes.size()) +
           "\nnodes_online:" + std::to_string(online) + "\nnodes_pending:" + std::to_string(pending) +
           "\nnodes_expired:" + std::to_string(expired) + "\nmembers_static:" + std::to_string(m_reg.members.size()) +
           "\npreauth_keys:" + std::to_string(m_reg.keys.size()) + "\nmap_sessions:" + std::to_string(m_links.size()) +
           "\nmap_updates:" + std::to_string(m_c.netmaps) + "\nmap_bytes:" + std::to_string(m_c.netmap_bytes) +
           "\nmap_unchanged:" + std::to_string(m_c.netmaps_unchanged) +
           "\nts_map_whole:" + std::to_string(m_c.ts_whole) + "\nts_map_whole_bytes:" + std::to_string(m_c.ts_whole_bytes) +
           "\nts_peers_changed:" + std::to_string(m_c.ts_peers_changed) + "\nmap_rounds:" + std::to_string(m_c.map_rounds) +
           "\nmap_round_us:" + std::to_string(m_c.map_round_us) + "\nmap_build_us:" + std::to_string(m_c.map_build_us) +
           "\nmap_encode_us:" + std::to_string(m_c.map_encode_us) +
           "\nregistrations:" + std::to_string(m_c.registrations) + "\nregistrations_refused:" +
           std::to_string(m_c.refused) + "\nhandshakes_failed:" + std::to_string(m_c.handshakes_failed) +
           "\ntailscale_clients:" + std::to_string(m_c.ts_clients) +
           "\nrelays:" + std::to_string(m_relay_links.size()) + "\nudp_sessions:" + std::to_string(m_sessions.size()) + "\nrelay_packets:" + std::to_string(m_c.relay_packets) + "\nrelay_bytes:" + std::to_string(m_c.relay_bytes) +
           "\nrelay_dropped:" + std::to_string(m_c.relay_dropped) + "\njoins:" + std::to_string(m_c.joins) + "\nbarred:" + std::to_string(m_c.barred) + "\nbusy:" + std::to_string(m_c.busy) +
           "\nprefix4:" + block_text(m_reg.prefix4) + "\nprefix6:" + block_text(m_reg.prefix6) +
           "\naudit_events:" + std::to_string(m_audit_events) + "\nevents:" + std::to_string(m_events) +
           "\npolicy:" + (m_policy.in_force() ? "in-force" : "none") +
           "\nstun:" + (m_stun_port ? std::to_string(m_stun_port) : std::string("off")) +
           "\nstun_answers:" + std::to_string(m_stun_answers) + "\nstun_limited:" + std::to_string(m_stun_limited) +
           (m_policy_error.empty() ? std::string() : "\npolicy_error:" + m_policy_error) + "\n";
}

bool control_run::save(std::string& why)
{
    std::string record;
    if (m_store.save(m_reg, why, m_replicas ? &record : nullptr))
    {
        // The change goes to the other coordinations; one that stopped leading has it taken back with its term.
        if (m_replicas && !record.empty())
        {
            if (!m_replicas->propose("R" + record))
                LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": a change was not taken by the replicas' log").c_str());
            m_replicas->peers(m_reg.replicas.empty() ? m_told : m_reg.replicas);
        }
        return true;
    }
    LOG_ERROR(("mesh " + std::string(m_owner.get_name()) + ": the registry could not be written: " + why).c_str());
    return false;
}

std::string control_run::credential(std::string_view id, std::string_view secret) const
{
    return std::string(id) + "." + std::string(secret) + "." + key_b64url(m_key.pub);
}

bool control_run::split_ours(std::string_view cred, std::string& id, std::string& secret) const
{
    const size_t last = cred.rfind('.');
    if (last == std::string_view::npos)
        return false;
    // The key the credential names must be this coordination's, so one of another network is told so.
    return crypto::secure_equal(cred.substr(last + 1), key_b64url(m_key.pub)) &&
           crypto::enrollment::split_credential(cred.substr(0, last), id, secret);
}

// ─── HTTP ───────────────────────────────────────────────────────────────────

void control_run::answer(const std::shared_ptr<http::server_conn>& c, int status, std::string_view type,
                         std::string_view body, std::string_view headers)
{
    http_answer(*c, status, type, body, headers);
}

std::string control_run::client_of(http::server_conn& c, std::string_view head) const
{
    char buf[INET6_ADDRSTRLEN] = {};
    if (c.peer.ss_family == AF_INET)
        ::inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in&>(c.peer).sin_addr, buf, sizeof buf);
    else if (c.peer.ss_family == AF_INET6)
        ::inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6&>(c.peer).sin6_addr, buf, sizeof buf);
    std::string ip = buf;
    // Only the entrance on this machine is trusted to name the client: a process of this user, root or the daemon's
    // account (peer_uid.h), not any local user who connects to the port and writes the header himself.
    if (socketley::is_entrance_hop(c.peer))
    {
        auto& f = static_cast<front_conn&>(c);
        if (f.forwards < 0)
        {
            uid_t uid = 0;
            const bool known = socketley::local_peer_uid(c.fd, c.peer, uid);
            f.forwards = known && socketley::peer_trusted(uid) ? 1 : 0;
            if (known && f.forwards == 0)
                f.local_user = "uid " + std::to_string(uid);
        }
        // Another user of this machine is a client of his own, or his refusals would bar everyone on 127.0.0.1.
        if (!f.local_user.empty())
            return f.local_user;
        std::string_view xff = header_of(head, "x-forwarded-for");
        if (const size_t comma = xff.rfind(','); comma != std::string_view::npos)
            xff = xff.substr(comma + 1);
        ip_block b;
        if (const std::string_view named = trim_blanks(xff); f.forwards == 1 && !named.empty() && ip_block::parse(named, b))
            ip = std::string(named);
    }
    return address_key(ip);
}

void control_run::missed(const std::string& client, std::string_view what)
{
    m_misses.missed(client, failure_bar::clock::now());
    uint64_t since = 0;
    if (!m_said.due(client, wall::now_sec_coarse(), since))
        return;
    std::string line = "mesh " + std::string(m_owner.get_name()) + ": refused " + std::string(what) + " from " + client;
    if (since)
        line += ", and " + std::to_string(since) + " refusal(s) more since it was last said";
    LOG_INFO(line.c_str());
}

bool control_run::may_try(const std::shared_ptr<http::server_conn>& c, const std::string& client, bool handshake)
{
    if (const int64_t wait = m_misses.barred_for(client, failure_bar::clock::now()); wait > 0)
    {
        ++m_c.barred;
        answer(c, 429, "text/plain", "too many refused attempts from this address\n",
               "Retry-After: " + std::to_string(wait) + "\r\n");
        return false;
    }
    sockaddr_storage key_of{};
    ip_block b;
    const std::string_view ip = std::string_view(client).substr(0, client.find('/'));
    if (ip_block::parse(ip, b))
    {
        key_of.ss_family = b.family;
        if (b.family == AF_INET)
            std::memcpy(&reinterpret_cast<sockaddr_in&>(key_of).sin_addr, b.addr, 4);
        else
            std::memcpy(&reinterpret_cast<sockaddr_in6&>(key_of).sin6_addr, b.addr, 16);
    }
    const int64_t now_ms = socketley::rate_clock_ms();
    if (!m_attempts.take(client_key::of(key_of), 5, 20, now_ms))
    {
        ++m_c.barred;
        answer(c, 429, "text/plain", "too many attempts from this address\n", "Retry-After: 1\r\n");
        return false;
    }
    if (handshake)
    {
        if (!m_dh_budget.limited())
            m_dh_budget.start(500, 1000, now_ms);
        if (!m_dh_budget.take(now_ms))
        {
            ++m_c.busy;
            answer(c, 503, "text/plain", "the coordination is busy; try again in a second\n", "Retry-After: 1\r\n");
            return false;
        }
    }
    return true;
}

void control_run::request(const std::shared_ptr<http::server_conn>& c)
{
    const size_t end = c->in.find("\r\n\r\n");
    if (end == std::string::npos)
    {
        if (c->in.size() > max_head)
            answer(c, 400, "text/plain", "the request head is too long\n");
        return;
    }
    const std::string head(c->in.view(0, end + 2));
    c->in.consume(end + 4);
    const std::string_view line = std::string_view(head).substr(0, head.find("\r\n"));
    if (line.starts_with("GET /.mesh/info "))
    {
        std::string body = "{\"network\":";
        json::quote_into(body, m_owner.get_name());
        body += ",\"key\":";
        json::quote_into(body, key_text(m_key.pub));
        body += ",\"issuer\":";
        json::quote_into(body, m_idp ? m_idp->issuer() : std::string());
        body += ",\"version\":" + std::to_string(protocol_version) + "}\n";
        answer(c, 200, "application/json", body);
        return;
    }
    // An unchanged Tailscale client: the key it makes its handshake to, and the handshake.
    if (line.starts_with("GET /key?") || line.starts_with("GET /key "))
    {
        answer(c, 200, "application/json", ts::key_answer(m_key.pub));
        return;
    }
    if (line.starts_with("POST /ts2021 ") || line.starts_with("POST /ts2021?"))
    {
        if (!serving())
            follow(c);
        else
            ts_upgrade(c, head);
        return;
    }
    if (line.starts_with("POST /.mesh/join "))
    {
        if (!serving())
        {
            follow(c);
            return;
        }
        join(c, head);
        return;
    }
    if (line.starts_with("GET /.mesh/wg/"))
    {
        std::string_view token = line.substr(14);
        token = token.substr(0, token.find(' '));
        const std::string client = client_of(*c, head);
        if (!may_try(c, client, false))
            return;
        const auto it = m_one_time.find(crypto::enrollment::hash_secret(token));
        if (it == m_one_time.end() || it->second.until <= wall::now_sec())
        {
            missed(client, "a member's link that is none");
            answer(c, 404, "text/plain", "no configuration waits under this link, or it was fetched\n");
            return;
        }
        const std::string config = std::move(it->second.config);
        m_one_time.erase(it);
        answer(c, 200, "text/plain", config);
        return;
    }
    if (line.starts_with("GET /.mesh ") || line.starts_with("GET /.mesh/relay "))
    {
        upgrade(c, head);
        return;
    }
    answer(c, 404, "text/plain", "this is a socketley mesh coordination: nodes join at /.mesh/join\n");
}

void control_run::join(const std::shared_ptr<http::server_conn>& c, std::string_view head)
{
    const std::string client = client_of(*c, head);
    if (!may_try(c, client, false))
        return;
    const std::string_view auth = header_of(head, "authorization");
    socketley::idp::session_verifier::who who;
    if (!m_idp || !auth.starts_with("Bearer ") || !m_idp->check_bearer(trim_blanks(auth.substr(7)), who))
    {
        ++m_c.refused;
        missed(client, "a join with an access token it does not take");
        answer(c, 401, "text/plain", "the access token is not one this coordination takes\n");
        return;
    }
    const std::string secret = random_b64url(32);
    join_token j;
    j.id = "j" + random_hex(6);
    j.hash = crypto::enrollment::hash_secret(secret);
    j.user = user_of(who.username.empty() ? who.sub : who.username);
    if (!m_policy.may_join(j.user, this->who()))
    {
        ++m_c.refused;
        answer(c, 403, "text/plain", "the policy's socketley:join does not let " + j.user + " join\n");
        return;
    }
    j.expires = wall::now_sec() + one_time_s;
    // An account's sign-in, not a service's token: the node it makes ends with it.
    if (!who.service)
    {
        j.sub = who.sub;
        j.signed_in_ms = who.issued_ms;
    }
    if (secret.empty() || j.hash.empty())
    {
        answer(c, 500, "text/plain", "no randomness for a token\n");
        return;
    }
    m_reg.prune(wall::now_sec());
    m_reg.joins.push_back(j);
    std::string why;
    if (!save(why))
    {
        m_reg.joins.pop_back();
        answer(c, 500, "text/plain", "the registry could not be written\n");
        return;
    }
    ++m_c.joins;
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": \"" + j.user + "\" asked to join a machine").c_str());
    audit("join.token", {{"by", j.user}});
    answer(c, 200, "text/plain", credential(j.id, secret) + "\n");
}

welcome control_run::admit(const hello& h, const noise::key& machine, std::string& refusal)
{
    welcome w;
    w.network = std::string(m_owner.get_name());
    w.stun = m_stun_port;
    w.prefix4 = m_reg.prefix4;
    w.prefix6 = m_reg.prefix6;
    const int64_t now = wall::now_sec();
    node_record* n = m_reg.node_by_machine(machine);
    const bool fresh = n == nullptr;
    // What a node says of itself goes into the registry and into members' configurations: a hub that is a host:port
    // and nothing else, and a WireGuard key no other node, member or this coordination holds.
    if (!h.hub.empty() && !wg::is_endpoint(h.hub))
    {
        refusal = "the hub is not a host:port";
        return w;
    }
    if (std::all_of(h.node_key.begin(), h.node_key.end(), [](uint8_t b) { return b == 0; }) || h.node_key == m_key.pub ||
        std::any_of(m_reg.nodes.begin(), m_reg.nodes.end(),
                    [&](const node_record& o) { return o.node == h.node_key && o.machine != machine; }) ||
        std::any_of(m_reg.members.begin(), m_reg.members.end(), [&](const member_record& o) { return o.pub == h.node_key; }))
    {
        refusal = "the node key is another's";
        return w;
    }
    std::string user, tags, sub;
    int64_t signed_in_ms = 0;
    bool preapproved = false, ephemeral = false;
    bool credited = false;
    if (!h.credential.empty())
    {
        std::string id, secret;
        if (!split_ours(h.credential, id, secret))
        {
            refusal = "the credential is not one this coordination gave";
            return w;
        }
        m_reg.prune(now);
        if (id.starts_with('j'))
        {
            const auto it = std::find_if(m_reg.joins.begin(), m_reg.joins.end(), [&](const join_token& j) {
                return j.id == id && crypto::enrollment::credential_matches(j.hash, secret);
            });
            if (it == m_reg.joins.end())
            {
                refusal = "the join token is not one this coordination gave, or it was used or expired";
                return w;
            }
            user = it->user;
            sub = it->sub;
            signed_in_ms = it->signed_in_ms;
            m_reg.joins.erase(it);
        }
        else
        {
            preauth_key* k = nullptr;
            for (preauth_key& x : m_reg.keys)
                if (x.id == id && crypto::enrollment::credential_matches(x.hash, secret))
                    k = &x;
            if (!k || k->control || (k->used && !k->reusable) || (k->expires && k->expires <= now))
            {
                refusal = "the pre-auth key is not one this coordination gave, or it was used, revoked or expired";
                return w;
            }
            user = k->user;
            tags = k->tags;
            preapproved = k->preapproved;
            ephemeral = k->ephemeral;
            k->used = true;
            // A one-time key, spent, is no credential any more and is not listed as one.
            m_reg.prune(now);
        }
        credited = true;
    }
    if (!n && !credited)
    {
        refusal = "this machine is not a node of the network; join it with a token or a pre-auth key";
        return w;
    }
    const uint64_t life = m_owner.get_key_expiry();
    // The tags a joining node asks for beside its key's, each one its user may give (tagOwners).
    if (!n && !h.tags.empty())
    {
        if (!tags_ok(h.tags))
        {
            refusal = "the tags are not tag:<name>, a comma between each";
            return w;
        }
        std::string_view list = h.tags;
        while (!list.empty())
        {
            const std::string_view t = trim_blanks(take_item(list));
            if (t.empty())
                continue;
            // A tag its key carries is the admin's who made the key, and asked for again is no new tag.
            if (("," + tags + ",").find("," + std::string(t) + ",") != std::string::npos)
                continue;
            if (!m_policy.may_own(t, user, who()))
            {
                refusal = "the policy's tagOwners do not let \"" + user + "\" give a node " + std::string(t);
                return w;
            }
            if (("," + tags + ",").find("," + std::string(t) + ",") == std::string::npos)
                tags += (tags.empty() ? "" : ",") + std::string(t);
        }
    }
    if (!n)
    {
        node_record r;
        if (!m_reg.allocate(r.v4, r.v6, now))
        {
            refusal = "the network's range has no address left";
            return w;
        }
        r.id = m_reg.next_id++;
        r.name = m_reg.free_name(h.hostname.empty() ? std::string("node") : h.hostname);
        r.user = user;
        r.machine = machine;
        r.created = now;
        r.tags = tags;
        // A tagged node is a server's and does not expire, as a person's device does.
        r.expires = (life == 0 || !tags.empty()) ? 0 : now + static_cast<int64_t>(life);
        r.approved = !m_owner.get_device_approval() || preapproved;
        // A tagged node is a server's, whoever signed it in; an untagged one is its person's.
        if (tags.empty())
        {
            r.sub = sub;
            r.signed_in_ms = signed_in_ms;
        }
        // The script's word on a new machine, where it has one.
        switch (hook_register(m_owner, r.name, r.user, r.tags, block_text(r.v4, false)))
        {
            case admission::allow: r.approved = true; break;
            case admission::pending: r.approved = false; break;
            case admission::deny:
                refusal = "the coordination's script (on_mesh_register) refused this machine";
                audit("node.join.refused", {{"node", r.name}, {"by", r.user}});
                return w;
            case admission::as_configured: break;
        }
        m_reg.nodes.push_back(r);
        n = &m_reg.nodes.back();
        if (ephemeral)
            m_reg.ephemeral.push_back(n->id);
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": node \"" + n->name + "\" of \"" + n->user + "\" joined as " +
                  block_text(n->v4, false) + (n->approved ? "" : ", waiting to be approved")).c_str());
        if (!n->approved)
            notify("node.pending", {{"node", n->name}, {"user", n->user}, {"address", block_text(n->v4, false)}});
        audit(n->approved ? "node.join" : "node.join.pending",
              {{"node", n->name}, {"address", block_text(n->v4, false)}, {"by", n->user}, {"tags", n->tags}});
    }
    else if (credited)
    {
        // A known machine that signs in again keeps its address and name, its key's time starting anew.
        n->expires = (life == 0 || !n->tags.empty()) ? 0 : now + static_cast<int64_t>(life);
        // The sign-in it holds by from now on.
        if (!sub.empty() && n->tags.empty())
        {
            n->sub = sub;
            n->signed_in_ms = signed_in_ms;
        }
        audit("node.login", {{"node", n->name}, {"by", user}});
    }
    else if (n->expires && n->expires <= now)
    {
        refusal = "the node's key expired; sign in again with `socketley mesh login`";
        return w;
    }
    // A node the coordination knows asks for another name or other tags only where its operator set them anew.
    if (!fresh && (h.sets & 1) && !h.hostname.empty() && label_of(h.hostname) != n->name)
    {
        const std::string before = n->name;
        n->name = m_reg.free_name(h.hostname, n->id);
        audit("node.rename", {{"node", before}, {"to", n->name}, {"by", before}});
    }
    if (!fresh && (h.sets & 2) && h.tags != n->tags)
    {
        if (!h.tags.empty() && !tags_ok(h.tags))
        {
            refusal = "the tags are not tag:<name>, a comma between each";
            return w;
        }
        for (std::string_view list = h.tags; !list.empty();)
        {
            const std::string_view t = trim_blanks(take_item(list));
            if (t.empty() || ("," + n->tags + ",").find("," + std::string(t) + ",") != std::string::npos)
                continue;
            if (!m_policy.may_own(t, n->user, who()))
            {
                refusal = "the policy's tagOwners do not let \"" + n->user + "\" give a node " + std::string(t);
                return w;
            }
        }
        audit("node.tag", {{"node", n->name}, {"tags", h.tags.empty() ? "-" : h.tags}, {"before", n->tags}, {"by", n->name}});
        n->tags = h.tags;
        n->expires = (life == 0 || !n->tags.empty()) ? 0 : now + static_cast<int64_t>(life);
    }
    // A node the coordination knows that comes with another WireGuard key has made itself a new one: its peers are
    // given the new key for the old, and the key's time begins anew -- for a person's node only while the sign-in it
    // joined by still holds at the idp.
    if (!fresh && n->node != h.node_key && n->expires > now && life != 0)
    {
        bool admin = false;
        if (n->sub.empty() || !m_idp || m_idp->holds(n->sub, n->signed_in_ms, admin))
        {
            n->expires = now + static_cast<int64_t>(life);
            audit("node.rekey", {{"node", n->name}, {"by", n->name}});
        }
    }
    n->node = h.node_key;
    n->hub = h.hub;
    // What it offers to route now: a prefix it no longer offers goes, a new one waits for an admin unless its key was
    // made preapproved.
    std::erase_if(m_reg.routes, [&](const route_record& r) {
        return r.node == n->id && !r.app && std::none_of(h.routes.begin(), h.routes.end(), [&](const ip_block& x) {
                   return block_text(x) == block_text(r.prefix);
               });
    });
    for (const ip_block& r : h.routes)
    {
        const bool known = std::any_of(m_reg.routes.begin(), m_reg.routes.end(), [&](const route_record& x) {
            return x.node == n->id && block_text(x.prefix) == block_text(r);
        });
        // Everything is an exit node's offer; any other prefix that lies in the network's own range is no route.
        if (known || (r.bits != 0 && (overlaps(r, m_reg.prefix4) || overlaps(r, m_reg.prefix6))))
            continue;
        const bool by_policy = m_policy.auto_approves(r, n->user, n->tags, who());
        m_reg.routes.push_back({n->id, r, preapproved || by_policy, false});
        audit(preapproved || by_policy ? "route.approve" : "route.offer",
              {{"node", n->name}, {"route", block_text(r)}, {"by", by_policy ? "policy" : n->name}});
    }
    std::string why;
    if (!save(why))
    {
        refusal = "the registry could not be written";
        return w;
    }
    w.st = n->approved ? status::registered : status::pending;
    w.id = n->id;
    w.expires = n->expires > 0 ? static_cast<uint64_t>(n->expires) : 0;
    w.key_life = n->expires > 0 ? life : 0;
    w.v4 = n->v4;
    w.v6 = n->v6;
    w.name = n->name;
    return w;
}

void control_run::upgrade(const std::shared_ptr<http::server_conn>& c, std::string_view head)
{
    if (header_of(head, "upgrade") != upgrade_token)
    {
        answer(c, 426, "text/plain", "a node upgrades to " + std::string(upgrade_token) + "\n");
        return;
    }
    const std::string client = client_of(*c, head);
    if (!may_try(c, client, true))
        return;
    std::string msg1;
    if (!base64::decode(header_of(head, "mesh-handshake"), msg1))
    {
        missed(client, "an upgrade with no handshake");
        answer(c, 400, "text/plain", "no Noise handshake in Mesh-Handshake\n");
        return;
    }
    noise::ik_handshake hs = noise::ik_handshake::responder(m_key, upgrade_token);
    std::string payload;
    hello h;
    if (!hs.read_message(msg1, payload) || !decode(payload, h))
    {
        ++m_c.handshakes_failed;
        missed(client, "a handshake that is not one of this network's");
        answer(c, 401, "text/plain", "the handshake is not one this coordination takes: is the node joining the right "
                                     "network?\n");
        return;
    }
    if (h.version != protocol_version)
    {
        answer(c, 400, "text/plain", "this coordination speaks socketley-mesh version " +
                                         std::to_string(protocol_version) + "\n");
        return;
    }
    if (h.control)
    {
        upgrade_control(c, hs, h, client);
        return;
    }
    if (!serving())
    {
        follow(c);
        return;
    }
    std::string refusal;
    const welcome w = h.relay ? admit_relay(h, hs.remote_static(), refusal) : admit(h, hs.remote_static(), refusal);
    if (!refusal.empty())
    {
        ++m_c.refused;
        // The name as the registry would write it, since a stranger's hostname is any bytes, said as missed() says.
        missed(client, "a registration of \"" + label_of(h.hostname) + "\" (" + refusal + ")");
        answer(c, 403, "text/plain", refusal + "\n");
        return;
    }
    std::string msg2;
    noise::cipher_state send, recv;
    if (!hs.write_message(encode(w), msg2) || !hs.split(send, recv))
    {
        answer(c, 500, "text/plain", "the handshake could not be answered\n");
        return;
    }
    ++m_c.registrations;
    auto& f = static_cast<front_conn&>(*c);
    c->out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + std::string(upgrade_token) +
              "\r\nConnection: Upgrade\r\nMesh-Handshake: " + base64::encode(msg2) + "\r\n\r\n";
    f.l = std::make_shared<link>(false, noise::transport(std::move(send), std::move(recv)), *this);
    f.l->node_id = w.id;
    f.l->last_heard = wall::now_sec();
    if (h.relay)
    {
        // A relay's link carries the list of nodes one way and nothing else.
        f.relay = true;
        if (const auto old = m_relay_links[w.id].lock(); old && old != c)
            m_front->srv.close_conn(old);
        m_relay_links[w.id] = c;
        m_relay_peers_sent.erase(w.id);
        if (h.udp_first && h.udp_last > h.udp_first)
            m_relay_udp[w.id] = {h.udp_first, h.udp_last};
        else
            m_relay_udp.erase(w.id);
        m_netmap_due = true;
        return;
    }
    // A second link of the same node takes over; the first is told and closed.
    if (const auto old = m_links[w.id].lock(); old && old != c)
    {
        if (auto& ol = static_cast<front_conn&>(*old).l)
        {
            ol->goaway("another link of this node took over");
            flush(*ol);
        }
        m_front->srv.close_conn(old);
    }
    m_links[w.id] = c;
    if (const node_record* on = m_reg.node_by_id(w.id); on && w.st == status::registered)
        hook_event(m_owner, "on_mesh_node", on->name, "online");
    m_disco[w.id] = h.disco_key;
    // The address the link came from with the node's WireGuard port, IPv4's, since a NAT maps that one.
    ip_block at;
    if (h.wg_port && ip_block::parse(client, at) && at.family == AF_INET && client != "127.0.0.1")
        m_observed[w.id] = client + ":" + std::to_string(h.wg_port);
    else
        m_observed.erase(w.id);
    m_netmap_due = true;
    if (!c->in.empty())
        link_bytes(c);
    else
        flush(*f.l);
}

void control_run::link_bytes(const std::shared_ptr<http::server_conn>& c)
{
    std::shared_ptr<link> l = static_cast<front_conn&>(*c).l;
    l->last_heard = wall::now_sec();
    if (!l->feed(c->in))
    {
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": node " + std::to_string(l->node_id) +
                  " broke the protocol: " + l->error()).c_str());
        c->in.clear();
        m_front->srv.close_conn(c);
        return;
    }
    c->in.clear();
    flush(*l);
}

bool control_run::relay_linked(uint32_t id) const
{
    const auto it = m_relay_links.find(id);
    const auto c = it == m_relay_links.end() ? nullptr : it->second.lock();
    return c && !c->dead && static_cast<front_conn&>(*c).l;
}

void control_run::flush(link& l)
{
    auto it = l.replica_id ? m_replica_links.find(l.replica_id) : m_links.find(l.node_id);
    if (l.replica_id ? it == m_replica_links.end()
                     : it == m_links.end() && (it = m_relay_links.find(l.node_id)) == m_relay_links.end())
        return;
    const auto c = it->second.lock();
    if (!c || c->dead || static_cast<front_conn&>(*c).l.get() != &l)
        return;
    if (!l.has_output())
        return;
    if (!l.take(c->out))
    {
        m_front->srv.close_conn(c);
        return;
    }
    m_front->srv.flush(c);
}

void control_run::link_gone(link& l)
{
    if (const auto it = m_relay_links.find(l.node_id); it != m_relay_links.end())
    {
        const auto c = it->second.lock();
        if (!c || static_cast<front_conn&>(*c).l.get() == &l || static_cast<front_conn&>(*c).l == nullptr)
        {
            // Its nodes are told it is gone, and send through the coordination until it is back.
            m_relay_peers_sent.erase(l.node_id);
            m_relay_links.erase(it);
            m_netmap_due = true;
        }
        return;
    }
    if (const auto it = m_links.find(l.node_id); it != m_links.end())
    {
        const auto c = it->second.lock();
        if (!c || static_cast<front_conn&>(*c).l.get() == &l || static_cast<front_conn&>(*c).l == nullptr)
        {
            m_links.erase(it);
            m_gone_at[l.node_id] = wall::now_sec();
            m_netmap_due = true;
            if (const node_record* off = m_reg.node_by_id(l.node_id); off && !m_stopped)
                hook_event(m_owner, "on_mesh_node", off->name, "offline");
        }
    }
}

void control_run::message(link& l, kind k, std::string& body)
{
    if (l.replica_id)
    {
        if (k == kind::raft && m_replicas && l.replica_id != UINT32_MAX)
            m_replicas->step(l.replica_id, body);
        return;
    }
    if (k == kind::raft || !serving())
        return;
    const node_record* from = m_reg.node_by_id(l.node_id);
    if (k == kind::cert_ask)
    {
        if (from && node_live(*from, wall::now_sec()))
            cert_asked(*from);
        return;
    }
    if (k == kind::app_addresses)
    {
        // Addresses a connector's app resolved to become routes through it: only from a node the rules name a
        // connector, only single addresses outside the network's own range, and no more than it may hold.
        std::vector<ip_block> addresses;
        if (!from || !node_live(*from, wall::now_sec()) || !decode(body, addresses))
            return;
        const std::vector<device> all = devices();
        const identities ids = who();
        const auto me = std::find_if(all.begin(), all.end(), [&](const device& d) { return d.id == from->id; });
        bool connector = false;
        for (const policy::app& a : m_policy.apps())
            for (const std::string& sel : a.connectors)
                connector = connector || (me != all.end() && m_policy.names(sel, *me, ids));
        if (!connector)
            return;
        size_t held = 0;
        for (const route_record& r : m_reg.routes)
            held += r.node == from->id && r.app;
        bool changed = false;
        for (ip_block a : addresses)
        {
            a.bits = a.family == AF_INET ? 32 : 128;
            if ((a.family != AF_INET && a.family != AF_INET6) || overlaps(a, m_reg.prefix4) || overlaps(a, m_reg.prefix6) ||
                held >= 512 ||
                std::any_of(m_reg.routes.begin(), m_reg.routes.end(), [&](const route_record& r) {
                    return r.node == from->id && block_text(r.prefix) == block_text(a);
                }))
                continue;
            route_record r{from->id, a, true, true};
            m_reg.routes.push_back(r);
            ++held;
            changed = true;
        }
        std::string why;
        if (changed && save(why))
            m_netmap_due = true;
        return;
    }
    if (k == kind::relay_ask)
    {
        uint32_t peer = 0;
        if (from && decode_ask(body, peer))
            relay_ask(l, peer);
        return;
    }
    if (k == kind::home)
    {
        // The relay a node listens at, which its peers are told; one the coordination does not know is none.
        uint32_t relay = 0;
        if (!from || !decode_home(body, relay) || (relay && !m_reg.relay_by_id(relay)))
            return;
        if (m_home[l.node_id] != relay)
        {
            m_home[l.node_id] = relay;
            m_netmap_due = true;
        }
        return;
    }
    if (k != kind::report)
        return;
    report r;
    // A node not in the network yet, pending or expired, is no peer of anyone, and its endpoints change nothing.
    if (!from || !node_live(*from, wall::now_sec()) || !decode(body, r))
        return;
    // Only what could be a way to it: host:port each, no more than a handful.
    std::vector<std::string> eps;
    for (const std::string& e : r.endpoints)
        if (wg::is_endpoint(e) && eps.size() < 16)
            eps.push_back(e);
    auto& have = m_endpoints[l.node_id];
    if (have != eps)
    {
        have = std::move(eps);
        // Sent with the next tick, so a node that reports in every turn costs the netmaps once a second.
        m_endpoints_due = true;
        m_endpoints_moved.push_back(l.node_id);
    }
}

void control_run::datagram(link& l, uint32_t flow, std::string_view bytes)
{
    const auto it = m_links.find(flow);
    const auto c = it == m_links.end() ? nullptr : it->second.lock();
    auto* dl = c ? static_cast<front_conn&>(*c).l.get() : nullptr;
    const node_record* from = m_reg.node_by_id(l.node_id);
    // Only between live nodes of the network, a pending or expired one carrying nothing.
    if (!dl || !from || !node_live(*from, wall::now_sec()) || !dl->send_datagram(l.node_id, bytes, c->unsent()))
    {
        ++m_c.relay_dropped;
        return;
    }
    ++m_c.relay_packets;
    m_c.relay_bytes += bytes.size();
    if (dl != &l)
        flush(*dl);
}

// ─── netmaps ────────────────────────────────────────────────────────────────

void control_run::ts_patch_round()
{
    m_patched_ms = socketley::rate_clock_ms();
    std::sort(m_endpoints_moved.begin(), m_endpoints_moved.end());
    m_endpoints_moved.erase(std::unique(m_endpoints_moved.begin(), m_endpoints_moved.end()), m_endpoints_moved.end());
    std::vector<std::pair<uint32_t, std::vector<std::string>>> moved;
    std::vector<uint32_t> later;
    for (const uint32_t id : m_endpoints_moved)
    {
        // A node patched within the second waits for the next round that may: no client is told one node more often.
        if (!m_move_pacer.due(id, m_patched_ms))
        {
            later.push_back(id);
            continue;
        }
        moved.emplace_back(id, endpoints_of(id));
        // No endpoint left is nothing a patch says: a whole round, now.
        if (moved.back().second.empty())
        {
            m_netmap_due = true;
            return;
        }
    }
    m_endpoints_moved = std::move(later);
    if (moved.empty())
        return;
    for (const auto& [id, weak] : m_links)
    {
        const auto c = weak.lock();
        if (!c || !static_cast<front_conn&>(*c).ts)
            continue;
        node_record* n = m_reg.node_by_id(id);
        if (!n)
            continue;
        if (std::any_of(moved.begin(), moved.end(), [&](const auto& x) { return x.first == id; }))
            ts_send_map(c, *n);
        else if (const std::string patch = ts::encode_moved(moved, static_cast<front_conn&>(*c).ts->map); !patch.empty())
            ts_push(c, patch);
    }
}

std::vector<std::string> control_run::endpoints_of(uint32_t id) const
{
    std::vector<std::string> out;
    if (const auto it = m_observed.find(id); it != m_observed.end())
        out.push_back(it->second);
    if (const auto it = m_endpoints.find(id); it != m_endpoints.end())
        for (const std::string& e : it->second)
            if (std::find(out.begin(), out.end(), e) == out.end())
                out.push_back(e);
    return out;
}

netmap control_run::netmap_for(const node_record& self) const
{
    const int64_t now = wall::now_sec();
    netmap m;
    m.serial = m_serial;
    if (m_reg.replicas.size() > 1)
        for (const replica_record& r : m_reg.replicas)
            m.controls.push_back(r.url);
    // Under a policy a node sees only the peers it may reach or that may reach it, and is told what it lets in.
    const std::vector<device> all = m_policy.in_force() ? devices() : std::vector<device>{};
    const identities ids = who();
    // A device by its id in one step, since a map asks it of every node.
    std::unordered_map<uint32_t, size_t> at;
    at.reserve(all.size());
    for (size_t i = 0; i < all.size(); ++i)
        at.emplace(all[i].id, i);
    const auto as_device = [&](uint32_t id) -> const device& {
        static const device none{};
        const auto it = at.find(id);
        return it == at.end() ? none : all[it->second];
    };
    const device& me = as_device(self.id);
    const auto visible = [&](uint32_t id) {
        if (!m_policy.in_force())
            return true;
        const device& other = as_device(id);
        return m_policy.reaches(me, other, all, ids) || m_policy.reaches(other, me, all, ids);
    };
    if (m_policy.in_force())
    {
        m.filtered = true;
        for (const allowance& a : m_policy.inbound(me, all, ids))
            m.inbound.push_back({a.src, a.ports.proto, a.ports.lo, a.ports.hi, 0, {}});
        // A static member filters nothing itself: its hub is told what the member lets in, and holds it for it.
        for (const member_record& mem : m_reg.members)
            if (mem.hub == self.id)
                for (const allowance& a : m_policy.inbound(as_device(mem.id), all, ids))
                    m.inbound.push_back({a.src, a.ports.proto, a.ports.lo, a.ports.hi, mem.id, {}});
        // A connector's stub is asked for its apps' names by every member, whatever else the rules let them reach.
        bool connector = false;
        for (const policy::app& a : m_policy.apps())
            for (const std::string& sel : a.connectors)
                connector = connector || m_policy.names(sel, me, ids);
        if (connector)
            for (const device& d : all)
                for (const ip_block* a : {&d.v4, &d.v6})
                    if (a->family && d.id != self.id && m.inbound.size() < 65000)
                        for (const uint8_t proto : {uint8_t{17}, uint8_t{6}})
                            m.inbound.push_back({*a, proto, 53, 53, 0, {}});
        // A service this node hosts lets in on its own address what the rules give the service, on its port alone.
        for (const service_record& s : m_reg.services)
            if (s.host == self.id)
                for (const allowance& a : m_policy.inbound(as_device(s.id), all, ids))
                    if (a.ports.lo <= s.port && s.port <= a.ports.hi)
                        m.inbound.push_back({a.src, a.ports.proto, s.port, s.port, s.id, {}});
        // What this node carries on to the ranges behind it -- the routes it has approved, everything where it is an
        // exit node, and its members' ranges -- by port, as the rules say for those addresses.
        std::vector<ip_block> behind;
        for (const route_record& r : m_reg.routes)
            if (r.node == self.id && r.approved && !r.app)
                behind.push_back(r.prefix);
        for (const member_record& mem : m_reg.members)
            if (mem.hub == self.id)
                behind.insert(behind.end(), mem.routes.begin(), mem.routes.end());
        // An app's addresses are the internet's: a rule for autogroup:internet lets its sources through to them.
        for (const route_record& r : m_reg.routes)
            if (r.node == self.id && r.approved && r.app)
                for (const allowance& a : m_policy.routed(r.prefix, all, ids, true))
                    if (m.inbound.size() < 65000)
                        m.inbound.push_back({a.src, a.ports.proto, a.ports.lo, a.ports.hi, 0, a.dst});
        for (const ip_block& prefix : behind)
            for (const allowance& a : m_policy.routed(prefix, all, ids))
                if (m.inbound.size() < 65000)
                    m.inbound.push_back({a.src, a.ports.proto, a.ports.lo, a.ports.hi, 0, a.dst});
    }
    m.domain = m_owner.get_domains().empty() ? std::string(m_owner.get_name()) + ".internal"
                                             : first_of(m_owner.get_domains());
    for (const node_record& n : m_reg.nodes)
    {
        // A hub stays the way to its members, whom another node may reach though it reaches no port of the hub.
        const bool hub_of_reached = std::any_of(m_reg.members.begin(), m_reg.members.end(),
                                                [&](const member_record& mem) { return mem.hub == n.id && visible(mem.id); });
        // And a hub is given every node one of its own members reaches or is reached by, since it carries that.
        const bool for_a_member = std::any_of(m_reg.members.begin(), m_reg.members.end(), [&](const member_record& mem) {
            if (mem.hub != self.id || !m_policy.in_force())
                return false;
            const device& d = as_device(mem.id);
            const device& other = as_device(n.id);
            return m_policy.reaches(d, other, all, ids) || m_policy.reaches(other, d, all, ids);
        });
        // A router is given whoever the rules let reach a range behind it, and they it: the range's packets are
        // WireGuard's between the two, whether either may reach the other's own ports or not.
        const auto range_between = [&](const node_record& router, const device& user) {
            if (!m_policy.in_force())
                return false;
            for (const route_record& r : m_reg.routes)
                if (r.node == router.id && r.approved && !m_policy.routed(r.prefix, std::vector<device>{user}, ids).empty())
                    return true;
            return false;
        };
        // A host is given whoever may reach a service of it, and they it.
        const bool via_service = std::any_of(m_reg.services.begin(), m_reg.services.end(), [&](const service_record& s) {
            if (!m_policy.in_force())
                return false;
            return (s.host == n.id && visible(s.id)) ||
                   (s.host == self.id && m_policy.reaches(as_device(n.id), as_device(s.id), all, ids));
        });
        // A connector and the nodes that use its apps are peers: names are asked of it, and their packets go through it.
        const auto connector_of = [&](uint32_t id) {
            for (const policy::app& a : m_policy.apps())
                for (const std::string& sel : a.connectors)
                    if (m_policy.names(sel, as_device(id), ids))
                        return true;
            return false;
        };
        const bool via_app = m_policy.in_force() && n.id != self.id && (connector_of(n.id) || connector_of(self.id));
        const bool via_range = via_service || via_app || (n.id != self.id && (range_between(n, me) || range_between(self, as_device(n.id))));
        if (n.id == self.id || !node_live(n, now) || (!visible(n.id) && !hub_of_reached && !for_a_member && !via_range))
            continue;
        peer_info p;
        p.id = n.id;
        p.name = n.name;
        p.key = n.node;
        p.v4 = n.v4;
        p.v6 = n.v6;
        p.hub = n.hub;
        p.user = n.user;
        p.tags = n.tags;
        // The groups of a person's node, for the runtimes that let in by them (--auth mesh:<node>/group:<name>).
        if (n.tags.empty() && !n.user.empty())
        {
            std::vector<std::string> groups = m_policy.groups_of(n.user, ids);
            bool admin = false;
            std::vector<std::string> named;
            if (m_idp && m_idp->groups_of(n.user, admin, named))
            {
                for (const std::string& g : named)
                    if (std::find(groups.begin(), groups.end(), "group:" + g) == groups.end())
                        groups.push_back("group:" + g);
                if (admin)
                    groups.push_back("autogroup:admin");
            }
            for (const std::string& g : groups)
                if (g.find_first_of(", \t\r\n") == std::string::npos && p.groups.size() + g.size() < 4000)
                    p.groups += (p.groups.empty() ? "" : ",") + g;
        }
        p.endpoints = endpoints_of(n.id);
        if (const auto it = m_disco.find(n.id); it != m_disco.end())
            p.disco = it->second;
        if (const auto it = m_links.find(n.id); it != m_links.end())
            p.online = !it->second.expired();
        if (const auto it = m_home.find(n.id); it != m_home.end() && relay_linked(it->second))
            p.home = it->second;
        // An exit node is every node approved as one: each node chooses its own, so none is the one router of it.
        p.exit = std::any_of(m_reg.routes.begin(), m_reg.routes.end(), [&](const route_record& r) {
            return r.node == n.id && r.approved && r.prefix.bits == 0;
        });
        // The prefixes this node is the router of now, one router a prefix.
        for (const auto& [prefix, router] : m_route_primary)
            if (router == n.id)
                for (const route_record& r : m_reg.routes)
                    if (r.node == n.id && r.approved && block_text(r.prefix) == prefix)
                        p.routes.push_back(r.prefix);
        // And the way to the services it hosts, each an address of its own, for a node that may reach the service.
        for (const service_record& s : m_reg.services)
            if (s.host == n.id && visible(s.id))
            {
                p.routes.push_back(s.v4);
                p.routes.push_back(s.v6);
            }
        // A hub is the way to its members for every other node that may reach them.
        for (const member_record& mem : m_reg.members)
            if (mem.hub == n.id && visible(mem.id))
            {
                p.routes.push_back(mem.v4);
                p.routes.push_back(mem.v6);
                p.routes.insert(p.routes.end(), mem.routes.begin(), mem.routes.end());
            }
        m.peers.push_back(std::move(p));
    }
    for (const member_record& mem : m_reg.members)
    {
        if (mem.hub != self.id)
            continue;
        peer_info p;
        p.id = mem.id;
        p.name = mem.name;
        p.key = mem.pub;
        p.v4 = mem.v4;
        p.v6 = mem.v6;
        p.user = mem.user;
        p.tags = mem.tags;
        p.member = true;
        p.keepalive = mem.keepalive;
        p.routes = mem.routes;
        p.exit = mem.exit;
        m.peers.push_back(std::move(p));
    }
    // --dns's resolver first, the server for every name the network and --forward's zones do not answer.
    m.forward = m_dns_server.empty() ? std::string(m_owner.get_forward())
                                     : m_dns_server + (m_owner.get_forward().empty() ? "" : "," + std::string(m_owner.get_forward()));
    // The apps of the rules, each with the connectors that are in the network now.
    for (const policy::app& a : m_policy.apps())
    {
        netmap::app out;
        out.domains = a.domains;
        for (const device& d : all)
            for (const std::string& sel : a.connectors)
                if (m_policy.names(sel, d, ids))
                {
                    if (d.id == self.id)
                        out.self = true;
                    else if (const node_record* c = m_reg.node_by_id(d.id); c && node_live(*c, now) &&
                             std::none_of(out.connectors.begin(), out.connectors.end(),
                                          [&](const ip_block& x) { return block_text(x) == block_text(d.v4); }))
                        out.connectors.push_back(d.v4);
                    break;
                }
        if (out.self || !out.connectors.empty())
            m.apps.push_back(std::move(out));
    }
    for (const service_record& s : m_reg.services)
    {
        if (s.host == self.id)
            m.services.push_back({s.id, s.v4, s.v6, s.port});
        // Its name is answered with its own address for every node that may reach it.
        if (s.host == self.id || visible(s.id))
        {
            m.records.emplace_back(s.name, s.v4);
            m.records.emplace_back(s.name, s.v6);
        }
    }
    for (const name_record& r : m_reg.names)
        m.records.emplace_back(r.name, r.addr);
    for (const relay_record& r : m_reg.relays)
        if (relay_linked(r.id))
            m.relays.push_back({r.id, r.name, r.region, r.url, r.machine, m_relay_udp.contains(r.id)});
    return m;
}

void control_run::send_members()
{
    const int64_t now = wall::now_sec();
    std::vector<relay_member> members;
    for (const node_record& n : m_reg.nodes)
        if (node_live(n, now))
            members.push_back({n.id, n.machine, n.node});
    const std::string body = encode(members);
    const uint64_t hash = keyed_hash(body);
    for (const auto& [id, weak] : m_relay_links)
    {
        const auto c = weak.lock();
        if (!c || !static_cast<front_conn&>(*c).l)
            continue;
        link& l = *static_cast<front_conn&>(*c).l;
        if (l.netmap_sent && l.netmap_size == body.size() && l.netmap_hash == hash)
            continue;
        l.netmap_sent = true;
        l.netmap_size = body.size();
        l.netmap_hash = hash;
        l.send(kind::members, body);
        flush(l);
    }
    // Each relay the others of its region, which it links to and forwards packets between (derper's --mesh-with).
    for (const auto& [id, weak] : m_relay_links)
    {
        const auto c = weak.lock();
        if (!c || !static_cast<front_conn&>(*c).l)
            continue;
        const auto self = std::find_if(m_reg.relays.begin(), m_reg.relays.end(), [&](const relay_record& r) { return r.id == id; });
        netmap peers;
        if (self != m_reg.relays.end() && !self->region.empty())
            for (const relay_record& r : m_reg.relays)
                if (r.id != id && r.region == self->region && relay_linked(r.id))
                    peers.relays.push_back({r.id, r.name, r.region, r.url, r.machine, false});
        const std::string text = encode(peers);
        const uint64_t h = keyed_hash(text);
        if (const auto it = m_relay_peers_sent.find(id); it != m_relay_peers_sent.end() && it->second == h)
            continue;
        m_relay_peers_sent[id] = h;
        link& l = *static_cast<front_conn&>(*c).l;
        l.send(kind::relay_peers, text);
        flush(l);
    }
}

void control_run::offer(const udp_given& s, bool to_a, bool ended)
{
    const auto it = m_links.find(to_a ? s.a : s.b);
    const auto c = it == m_links.end() ? nullptr : it->second.lock();
    if (!c || !static_cast<front_conn&>(*c).l)
        return;
    session_offer o;
    o.peer = to_a ? s.b : s.a;
    o.relay = s.relay;
    o.port = ended ? 0 : (to_a ? s.port_a : s.port_b);
    o.id = s.id;
    o.expires = static_cast<uint64_t>(s.expires);
    link& l = *static_cast<front_conn&>(*c).l;
    l.send(kind::relay_session, encode(o));
    flush(l);
}

void control_run::relay_ask(link& l, uint32_t peer)
{
    const int64_t now = wall::now_sec();
    const node_record* a = m_reg.node_by_id(l.node_id);
    const node_record* b = m_reg.node_by_id(peer);
    // Only between two live nodes that are linked now and, under a policy, may reach one another.
    if (!a || !b || a == b || !node_live(*a, now) || !node_live(*b, now) || !m_links.contains(peer))
        return;
    if (m_policy.in_force())
    {
        const std::vector<device> all = devices();
        const identities ids = who();
        const auto as = [&](uint32_t id) {
            const auto it = std::find_if(all.begin(), all.end(), [&](const device& d) { return d.id == id; });
            return it == all.end() ? device{} : *it;
        };
        if (!m_policy.reaches(as(a->id), as(b->id), all, ids) && !m_policy.reaches(as(b->id), as(a->id), all, ids))
            return;
    }
    for (udp_given& s : m_sessions)
        if ((s.a == a->id && s.b == b->id) || (s.a == b->id && s.b == a->id))
        {
            // The pair has one: it holds two hours more, and both are told it again.
            s.expires = now + 7200;
            offer(s, true, false);
            offer(s, false, false);
            m_netmap_due = true;
            return;
        }
    // The asker's home first, then any relay that gives sessions, each with the first two ports no session has.
    std::vector<uint32_t> relays;
    if (const auto h = m_home.find(a->id); h != m_home.end())
        relays.push_back(h->second);
    for (const auto& [id, range] : m_relay_udp)
        relays.push_back(id);
    for (const uint32_t id : relays)
    {
        const auto range = m_relay_udp.find(id);
        if (range == m_relay_udp.end() || !relay_linked(id))
            continue;
        for (uint32_t p = range->second.first; p + 1 <= range->second.second; p += 2)
        {
            if (std::any_of(m_sessions.begin(), m_sessions.end(), [&](const udp_given& s) { return s.relay == id && s.port_a == p; }))
                continue;
            udp_given s;
            if (!random_bytes(s.id.data(), s.id.size()))
                return;
            s.relay = id;
            s.a = a->id;
            s.b = b->id;
            s.port_a = static_cast<uint16_t>(p);
            s.port_b = static_cast<uint16_t>(p + 1);
            s.expires = now + 7200;
            m_sessions.push_back(s);
            // The relay first, then the nodes, so a node's first bind finds the session there.
            tend_sessions(now);
            offer(s, true, false);
            offer(s, false, false);
            audit("relay.session", {{"node", a->name}, {"peer", b->name}, {"by", a->name}});
            return;
        }
    }
}

void control_run::tend_sessions(int64_t now)
{
    for (auto it = m_sessions.begin(); it != m_sessions.end();)
    {
        const node_record* a = m_reg.node_by_id(it->a);
        const node_record* b = m_reg.node_by_id(it->b);
        if (it->expires > now && relay_linked(it->relay) && m_relay_udp.contains(it->relay) && a && b && node_live(*a, now) &&
            node_live(*b, now))
        {
            ++it;
            continue;
        }
        offer(*it, true, true);
        offer(*it, false, true);
        it = m_sessions.erase(it);
    }
    for (const auto& [id, weak] : m_relay_links)
    {
        const auto c = weak.lock();
        if (!c || !static_cast<front_conn&>(*c).l || !m_relay_udp.contains(id))
            continue;
        std::vector<udp_session> list;
        for (const udp_given& s : m_sessions)
            if (s.relay == id)
            {
                udp_session u;
                u.id = s.id;
                u.port_a = s.port_a;
                u.port_b = s.port_b;
                if (const auto d = m_disco.find(s.a); d != m_disco.end())
                    u.disco_a = d->second;
                if (const auto d = m_disco.find(s.b); d != m_disco.end())
                    u.disco_b = d->second;
                u.expires = static_cast<uint64_t>(s.expires);
                list.push_back(u);
            }
        const std::string body = encode(list);
        const uint64_t hash = keyed_hash(body);
        auto& f = static_cast<front_conn&>(*c);
        if (f.sessions_sent && f.sessions_hash == hash)
            continue;
        f.sessions_sent = true;
        f.sessions_hash = hash;
        f.l->send(kind::sessions, body);
        flush(*f.l);
    }
}

welcome control_run::admit_relay(const hello& h, const noise::key& machine, std::string& refusal)
{
    welcome w;
    w.network = std::string(m_owner.get_name());
    const int64_t now = wall::now_sec();
    if (m_reg.node_by_machine(machine))
    {
        refusal = "this machine is a node of the network, not a relay";
        return w;
    }
    if (!(h.url.starts_with("https://") || h.url.starts_with("http://")) || h.url.size() > 255 ||
        h.url.find_first_of(" \t\r\n") != std::string::npos)
    {
        refusal = "the relay names no address nodes could reach it at";
        return w;
    }
    relay_record* r = m_reg.relay_by_machine(machine);
    if (!r)
    {
        // A relay joins with a pre-auth key, as a server does: no person signs it in.
        std::string id, secret;
        preauth_key* k = nullptr;
        if (split_ours(h.credential, id, secret))
            for (preauth_key& x : m_reg.keys)
                if (x.id == id && crypto::enrollment::credential_matches(x.hash, secret))
                    k = &x;
        if (!k || k->control || (k->used && !k->reusable) || (k->expires && k->expires <= now))
        {
            refusal = "a relay joins with a pre-auth key of this coordination, and this is none, or it was used, revoked "
                      "or expired";
            return w;
        }
        k->used = true;
        m_reg.prune(now);
        relay_record made;
        made.id = m_reg.next_id++;
        made.name = m_reg.free_name(h.hostname.empty() ? std::string("relay") : h.hostname);
        made.machine = machine;
        made.created = now;
        m_reg.relays.push_back(std::move(made));
        r = &m_reg.relays.back();
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": relay \"" + r->name + "\" joined at " + h.url).c_str());
        audit("relay.join", {{"relay", r->name}, {"url", h.url}, {"region", label_of(h.region)}});
    }
    r->region = h.region.empty() ? std::string() : label_of(h.region);
    r->url = h.url;
    std::string why;
    if (!save(why))
    {
        refusal = "the registry could not be written";
        return w;
    }
    w.st = status::registered;
    w.id = r->id;
    w.name = r->name;
    return w;
}

std::string control_run::verb_service(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    const int64_t now = wall::now_sec();
    std::string why;
    // service list | service add <name> --host <node> --port <port> [--tags <tags>] | service del <name>
    if (a.size() == 2 && a[1] == "list")
    {
        std::string out = "NAME\tADDRESS\tHOST\tPORT\tTAGS\n";
        for (const service_record& s : m_reg.services)
        {
            const node_record* host = m_reg.node_by_id(s.host);
            out += s.name + "\t" + block_text(s.v4, false) + "\t" + (host ? host->name : std::string("-")) + "\t" +
                   std::to_string(s.port) + "\t" + (s.tags.empty() ? "-" : s.tags) + "\n";
        }
        return out;
    }
    if (a.size() >= 3 && a[1] == "add")
    {
        service_record s;
        s.name = std::string(a[2]);
        if (label_of(s.name) != s.name)
            return refuse("a service's name is lower-case letters, digits and -");
        if (m_reg.free_name(s.name) != s.name)
            return refuse("a node, member, relay or service is named " + s.name + " already");
        std::string_view host_name;
        for (size_t i = 3; i < a.size(); ++i)
        {
            const std::string_view f = a[i];
            const std::string_view next = i + 1 < a.size() ? a[i + 1] : std::string_view{};
            uint32_t n = 0;
            if (f == "--host" && !next.empty())
                host_name = a[++i];
            else if (f == "--port" && !next.empty() &&
                     std::from_chars(next.data(), next.data() + next.size(), n).ptr == next.data() + next.size() && n >= 1 && n <= 65535)
            {
                s.port = static_cast<uint16_t>(n);
                ++i;
            }
            else if (f == "--tags" && !next.empty() && tags_ok(next))
                s.tags = std::string(a[++i]);
            else
                return refuse("service add takes --host <node>, --port <port> and --tags <tags>: " + std::string(f));
        }
        const node_record* host = m_reg.node_by_name(host_name);
        if (!host)
            return refuse(host_name.empty() ? std::string("service add needs --host, the node the service runs on")
                                            : "no node named " + std::string(host_name));
        if (!s.port)
            return refuse("service add needs --port, the port of its host the service answers on");
        if (!m_reg.allocate(s.v4, s.v6, now))
            return refuse("the network's range has no address left");
        s.host = host->id;
        s.id = m_reg.next_id++;
        m_reg.services.push_back(s);
        if (!save(why))
        {
            m_reg.services.pop_back();
            return refuse("the registry could not be written: " + why);
        }
        m_netmap_due = true;
        audit("service.add", {{"service", s.name}, {"host", host->name}, {"address", block_text(s.v4, false)}, {"by", "admin"}});
        return block_text(s.v4, false) + "\n";
    }
    if (a.size() == 3 && a[1] == "del")
    {
        const auto it = std::find_if(m_reg.services.begin(), m_reg.services.end(), [&](const service_record& s) { return s.name == a[2]; });
        if (it == m_reg.services.end())
            return refuse("no service named " + std::string(a[2]));
        m_reg.released.push_back({it->v4, now + release_hold_s});
        m_reg.released.push_back({it->v6, now + release_hold_s});
        m_reg.services.erase(it);
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        m_netmap_due = true;
        audit("service.del", {{"service", a[2]}, {"by", "admin"}});
        return {};
    }
    return refuse("service takes list, add <name> --host <node> --port <port> [--tags <tags>], or del <name>");
}

std::string control_run::verb_dns_record(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    // dns-record list | dns-record add <name> <address> | dns-record del <name> [<address>]
    if (a.size() == 2 && a[1] == "list")
    {
        std::string out = "NAME\tADDRESS\n";
        for (const name_record& r : m_reg.names)
            out += r.name + "\t" + block_text(r.addr, false) + "\n";
        return out;
    }
    std::string why;
    if (a.size() == 4 && a[1] == "add")
    {
        name_record r;
        r.name = std::string(a[2]);
        if (label_of(r.name) != r.name)
            return refuse("a name is lower-case letters, digits and -, one label under the network's own");
        if (!ip_block::parse(a[3], r.addr) || r.addr.bits != (r.addr.family == AF_INET ? 32 : 128))
            return refuse("not an address: " + std::string(a[3]));
        // A member's name stays the member's; a name may have an address of each family, and the same one once.
        if (m_reg.node_by_name(r.name) || m_reg.member_by_name(r.name) ||
            std::any_of(m_reg.relays.begin(), m_reg.relays.end(), [&](const relay_record& x) { return x.name == r.name; }))
            return refuse(r.name + " is a node's, a member's or a relay's name");
        if (std::any_of(m_reg.names.begin(), m_reg.names.end(), [&](const name_record& x) {
                return x.name == r.name && block_text(x.addr) == block_text(r.addr);
            }))
            return {};
        if (m_reg.names.size() >= 4096)
            return refuse("the network holds 4096 such names, and that is all it takes");
        m_reg.names.push_back(r);
        if (!save(why))
        {
            m_reg.names.pop_back();
            return refuse("the registry could not be written: " + why);
        }
        m_netmap_due = true;
        audit("dns.record.add", {{"name", r.name}, {"address", block_text(r.addr, false)}, {"by", "admin"}});
        return {};
    }
    if ((a.size() == 3 || a.size() == 4) && a[1] == "del")
    {
        ip_block which;
        if (a.size() == 4 && !ip_block::parse(a[3], which))
            return refuse("not an address: " + std::string(a[3]));
        const size_t before = m_reg.names.size();
        std::erase_if(m_reg.names, [&](const name_record& x) {
            return x.name == a[2] && (a.size() == 3 || block_text(x.addr) == block_text(which));
        });
        if (m_reg.names.size() == before)
            return refuse("no such name: " + std::string(a[2]));
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        m_netmap_due = true;
        audit("dns.record.del", {{"name", a[2]}, {"by", "admin"}});
        return {};
    }
    return refuse("dns-record takes list, add <name> <address>, or del <name> [<address>]");
}

std::string control_run::verb_relays(std::vector<std::string_view>& a, bool& ok)
{
    if (a.size() == 1)
    {
        std::string out = "NAME\tREGION\tURL\tSTATE\tNODES\n";
        for (const relay_record& r : m_reg.relays)
        {
            size_t homes = 0;
            for (const auto& [node, relay] : m_home)
                homes += relay == r.id && m_links.contains(node);
            out += r.name + "\t" + (r.region.empty() ? "-" : r.region) + "\t" + r.url + "\t" +
                   (relay_linked(r.id) ? "linked" : "away") + "\t" + std::to_string(homes) + "\n";
        }
        return out;
    }
    if (a.size() == 3 && a[1] == "remove")
    {
        const auto it = std::find_if(m_reg.relays.begin(), m_reg.relays.end(), [&](const relay_record& r) { return r.name == a[2]; });
        if (it == m_reg.relays.end())
        {
            ok = false;
            return "no relay named " + std::string(a[2]) + "\n";
        }
        const uint32_t id = it->id;
        m_reg.relays.erase(it);
        std::string why;
        if (!save(why))
        {
            ok = false;
            return "the registry could not be written: " + why + "\n";
        }
        if (const auto l = m_relay_links.find(id); l != m_relay_links.end())
            if (const auto c = l->second.lock())
                m_front->srv.close_conn(c);
        m_netmap_due = true;
        audit("relay.remove", {{"relay", a[2]}, {"by", "admin"}});
        return {};
    }
    ok = false;
    return "relays takes nothing, or remove <relay>\n";
}

void control_run::choose_routers()
{
    // WireGuard takes a prefix for one peer, so of the nodes that offer an approved prefix one is its router: the one
    // that was, while it is linked or has been gone for less than fifteen seconds; else the first that is linked.
    const int64_t now = wall::now_sec();
    const auto linked = [&](uint32_t id) {
        const auto it = m_links.find(id);
        return it != m_links.end() && !it->second.expired();
    };
    std::unordered_map<std::string, std::vector<uint32_t>> offered;
    for (const route_record& r : m_reg.routes)
        if (const node_record* n = m_reg.node_by_id(r.node); r.approved && r.prefix.bits != 0 && n && node_live(*n, now))
            offered[block_text(r.prefix)].push_back(r.node);
    std::unordered_map<std::string, uint32_t> next;
    for (auto& [prefix, ids] : offered)
    {
        std::sort(ids.begin(), ids.end());
        const auto was = m_route_primary.find(prefix);
        if (was != m_route_primary.end() && std::find(ids.begin(), ids.end(), was->second) != ids.end())
        {
            const auto gone = m_gone_at.find(was->second);
            if (linked(was->second) || (gone != m_gone_at.end() && now - gone->second < 15))
            {
                next[prefix] = was->second;
                continue;
            }
        }
        for (const uint32_t id : ids)
            if (linked(id))
            {
                next[prefix] = id;
                break;
            }
    }
    m_route_primary = std::move(next);
}

void control_run::write_names()
{
    netmap names;
    names.domain = m_owner.get_domains().empty() ? std::string(m_owner.get_name()) + ".internal"
                                                 : first_of(m_owner.get_domains());
    const int64_t now = wall::now_sec();
    for (const node_record& n : m_reg.nodes)
        if (node_live(n, now))
        {
            peer_info p;
            p.id = n.id;
            p.name = n.name;
            p.v4 = n.v4;
            p.v6 = n.v6;
            names.peers.push_back(std::move(p));
        }
    for (const member_record& m : m_reg.members)
    {
        peer_info p;
        p.id = m.id;
        p.name = m.name;
        p.v4 = m.v4;
        p.v6 = m.v6;
        p.member = true;
        names.peers.push_back(std::move(p));
    }
    for (const name_record& r : m_reg.names)
        names.records.emplace_back(r.name, r.addr);
    const std::string text = encode(names);
    if (text == m_names_written)
        return;
    std::string why;
    if (replace_file(m_dir + "/names", text, durability::none, &why, 0600))
        m_names_written = text;
}

void control_run::look_dns(int64_t now)
{
    if (now - m_dns_looked < 5)
        return;
    m_dns_looked = now;
    std::string server;
    const std::string name(m_owner.get_dns());
    if (!name.empty())
    {
        // The runtime as its daemon keeps it: a resolver of the mesh, and where it listens.
        std::string state;
        json::jvalue d;
        const auto root = socketley_paths::resolve().state_dir;
        if (read_file((root / (name + ".json")).string(), state, {.missing_ok = true, .max_bytes = 1 << 20}, nullptr) &&
            !state.empty() && json::json_reader(state).document(d) && json::string_of(d, "type") == "dns")
        {
            const std::string_view recursion = json::string_of(d, "recursion");
            std::string bind(json::string_of(d, "bind"));
            ip_block v4, v6;
            if (bind.starts_with("mesh:") && net::node_addresses(bind.substr(5), v4, v6))
                bind = block_text(v4, false);
            const int64_t port = json::int_of(d, "port", 53);
            ip_block at;
            if (("," + std::string(recursion) + ",").find(",mesh,") != std::string::npos && ip_block::parse(bind, at) &&
                at.family == AF_INET && m_reg.prefix4.family == AF_INET && port > 0 && port < 65536)
            {
                sockaddr_in sa{};
                sa.sin_family = AF_INET;
                std::memcpy(&sa.sin_addr, at.addr, 4);
                if (m_reg.prefix4.contains(reinterpret_cast<const sockaddr*>(&sa)))
                    server = block_text(at, false) + ":" + std::to_string(port);
            }
        }
        if (server.empty() && m_dns_server.empty() && !m_dns_said)
        {
            m_dns_said = true;
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": --dns " + name + " is no dns runtime of this daemon "
                      "with --recursion mesh and a --bind on the network (mesh:<node>); the members are told no server of "
                      "it").c_str());
        }
    }
    if (server != m_dns_server)
    {
        m_dns_server = server;
        if (!server.empty())
            LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the members ask " + name + " at " + server +
                      " for the names that are not the network's").c_str());
        m_netmap_due = true;
    }
}

void control_run::send_netmaps(bool moved_only)
{
    const auto began = std::chrono::steady_clock::now();
    ++m_c.map_rounds;
    choose_routers();
    write_names();
    // A whole round tells the Tailscale clients every move too.
    if (!moved_only)
        m_endpoints_moved.clear();
    m_netmap_due = false;
    m_endpoints_due = false;
    ++m_serial;
    const int64_t now = wall::now_sec();
    for (const auto& [id, weak] : m_links)
    {
        const auto c = weak.lock();
        node_record* n = m_reg.node_by_id(id);
        if (c && n && static_cast<front_conn&>(*c).ts)
        {
            if (!moved_only)
                ts_send_map(c, *n);
            continue;
        }
        if (!c || !n || !static_cast<front_conn&>(*c).l)
            continue;
        link& l = *static_cast<front_conn&>(*c).l;
        // A link that has not taken its last netmap gets no second behind it; it is owed the one of the moment it has.
        if (l.queued() > 0)
        {
            l.netmap_owed = true;
            continue;
        }
        l.netmap_owed = false;
        // What it would be told, its serial apart: a change that is not this node's costs it nothing.
        netmap m = node_live(*n, now) ? netmap_for(*n) : netmap{};
        m.serial = 0;
        const std::string same = encode(m);
        const uint64_t hash = keyed_hash(same);
        if (l.netmap_sent && l.netmap_size == same.size() && l.netmap_hash == hash)
        {
            ++m_c.netmaps_unchanged;
            continue;
        }
        l.netmap_sent = true;
        l.netmap_size = same.size();
        l.netmap_hash = hash;
        m.serial = m_serial;
        const std::string body = encode(m);
        l.send(kind::netmap, body);
        ++m_c.netmaps;
        m_c.netmap_bytes += body.size();
        flush(l);
    }
    send_members();
    tend_sessions(now);
    m_c.map_round_us += static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - began).count());
}

// ─── the daemon's verbs ─────────────────────────────────────────────────────

void control_run::call(uint64_t ticket, std::string_view verb_and_args)
{
    std::vector<std::string_view> args;
    std::string_view rest = verb_and_args;
    while (!rest.empty())
    {
        const size_t nl = rest.find('\n');
        args.push_back(rest.substr(0, nl));
        rest.remove_prefix(nl == std::string_view::npos ? rest.size() : nl + 1);
    }
    if (call_people(ticket, args))
        return;
    bool ok = true;
    const std::string text = verb(args, ok);
    if (auto* mgr = m_owner.get_runtime_manager())
        mgr->requests().complete_deferred(ticket, request_status::ok, (ok ? "0\n" : "1\n") + text);
}

bool control_run::call_people(uint64_t ticket, const std::vector<std::string_view>& args)
{
    if (args.size() < 3 || args[0] != "member" || (args[1] != "find" && args[1] != "add"))
        return false;
    std::string user;
    for (size_t i = 3; args[1] == "add" && i + 1 < args.size(); ++i)
        if (args[i] == "--user")
            user = user_of(args[i + 1]);
    if (args[1] == "add" && user.empty())
        return false;
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return false;
    const auto done = [mgr, ticket](bool ok, const std::string& text) {
        mgr->requests().complete_deferred(ticket, request_status::ok, (ok ? "0\n" : "1\n") + text);
    };
    if (m_owner.get_idp().empty())
    {
        // Without an idp a --user is a name as it is, and there is no one to find.
        if (args[1] == "add")
            return false;
        done(false, "member find asks the idp of --idp, and this mesh has none\n");
        return true;
    }
    std::string q = args[1] == "find" ? std::string(args[2]) : user;
    std::replace(q.begin(), q.end(), '\n', ' ');
    if (!m_asker)
        m_asker = std::make_unique<socketley::runtime_asker>(mgr->requests(), std::string(m_owner.get_name()));
    std::vector<std::string> owned(args.begin(), args.end());
    const std::string idp(m_owner.get_idp());
    const bool asked = m_asker->ask(
        idp, std::string(socketley::idp::command_marker) + "find-users\n" + q + "\n10",
        [this, owned = std::move(owned), user, idp, done](request_status st, std::string_view reply) {
            socketley::json::jvalue d;
            if (st != request_status::ok || reply.starts_with("error") || !socketley::json::json_reader(reply).document(d))
            {
                done(false, "the idp " + idp + " did not answer\n");
                return;
            }
            struct person
            {
                std::string username, name;
                bool disabled{false}, hidden{false};
            };
            std::vector<person> found;
            if (const auto* list = socketley::json::member(d, "users"); list && list->k == socketley::json::jvalue::kind::array)
                for (const auto& u : list->items)
                {
                    const auto* dis = socketley::json::member(u, "disabled");
                    const auto* hid = socketley::json::member(u, "hidden");
                    found.push_back({std::string(socketley::json::string_of(u, "username")),
                                     std::string(socketley::json::string_of(u, "name")), dis && dis->b, hid && hid->b});
                }
            if (owned[1] == "find")
            {
                // The operator sees every account, a disabled one said so (a hidden one only hides from users).
                std::string out = "USER\tNAME\tSTATE\n";
                for (const person& p : found)
                    out += p.username + "\t" + (p.name.empty() ? "-" : p.name) + "\t" + (p.disabled ? "disabled" : "-") + "\n";
                done(true, out);
                return;
            }
            const auto it = std::find_if(found.begin(), found.end(), [&](const person& p) { return p.username == user; });
            if (it != found.end() && it->disabled)
            {
                done(false, "the account " + user + " of the idp " + idp + " is disabled\n");
                return;
            }
            if (it == found.end())
            {
                std::string near;
                for (size_t i = 0; i < found.size() && i < 5; ++i)
                    near += (near.empty() ? "" : ", ") + found[i].username;
                done(false, "the idp " + idp + " has no account " + user +
                                (near.empty() ? std::string() : "; near it: " + near) + "\n");
                return;
            }
            std::vector<std::string_view> again(owned.begin(), owned.end());
            bool ok = true;
            const std::string text = verb(again, ok);
            done(ok, text);
        });
    if (!asked)
        done(false, "the idp " + idp + " cannot be asked\n");
    return true;
}

std::string control_run::verb(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    if (a.empty())
        return refuse("no verb");
    const std::string_view v = a[0];
    const int64_t now = wall::now_sec();
    std::string why;
    if (v == "coordinations")
        return verb_replicas(a, ok);
    if (m_joining)
        return refuse("this coordination is joining " + m_pin.to + (m_join_why.empty() ? "" : " (" + m_join_why + ")"));
    if (!serving())
        return refuse("this coordination follows " + leader_url() + ": ask there");
    if (v == "nodes")
        return verb_nodes();
    if (v == "audit")
        return verb_audit(a, ok);
    if (v == "routes")
        return verb_routes(a, ok);
    if (v == "relays")
        return verb_relays(a, ok);
    if (v == "dns-record")
        return verb_dns_record(a, ok);
    if (v == "service")
        return verb_service(a, ok);
    if (v == "show" && a.size() == 2)
        return verb_show(a[1], ok);
    if (v == "key")
        return verb_key(a, ok);
    if (v == "member")
        return verb_member(a, ok);
    if (v == "policy")
        return verb_policy(a, ok);
    if ((v == "approve" || v == "expire" || v == "forget") && a.size() == 2)
    {
        node_record* n = m_reg.node_by_name(a[1]);
        if (!n)
            return refuse("no node named " + std::string(a[1]));
        const uint32_t id = n->id;
        if (v == "approve")
            n->approved = true;
        else if (v == "expire")
            n->expires = now;
        else
            m_reg.remove_node(a[1], now);
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        // Its link ends, so it comes back as what it is now: approved, expired or gone.
        if (const auto it = m_links.find(id); it != m_links.end())
            if (const auto c = it->second.lock())
            {
                if (auto& l = static_cast<front_conn&>(*c).l)
                {
                    l->goaway(v == "approve" ? "approved" : v == "expire" ? "the node's key expired" : "removed");
                    flush(*l);
                }
                c->keep_alive = false;
                m_front->srv.close_conn(c);
            }
        m_netmap_due = true;
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": node \"" + std::string(a[1]) + "\" " +
                  (v == "approve" ? "approved" : v == "expire" ? "expired" : "removed")).c_str());
        audit(v == "approve" ? "node.approve" : v == "expire" ? "node.expire" : "node.forget", {{"node", a[1]}, {"by", "admin"}});
        hook_event(m_owner, "on_mesh_node", a[1], v == "approve" ? "approved" : v == "expire" ? "expired" : "removed");
        return {};
    }
    if (v == "tag" && a.size() == 3)
    {
        // tag <node> <tags>: the tags an admin gives a node, `-` for none; a tagged node is a server's and its key
        // does not run out, an untagged one a person's whose does.
        node_record* n = m_reg.node_by_name(a[1]);
        if (!n)
            return refuse("no node named " + std::string(a[1]));
        const std::string tags = a[2] == "-" ? std::string() : std::string(a[2]);
        if (!tags.empty() && !tags_ok(tags))
            return refuse("tag takes tag:<name>, a comma between each, or - for none");
        const std::string before = n->tags;
        n->tags = tags;
        const uint64_t life = m_owner.get_key_expiry();
        n->expires = (life == 0 || !tags.empty()) ? 0 : wall::now_sec() + static_cast<int64_t>(life);
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        m_netmap_due = true;
        audit("node.tag", {{"node", a[1]}, {"tags", tags.empty() ? "-" : tags}, {"before", before}, {"by", "admin"}});
        return {};
    }
    if (v == "address" && a.size() == 3)
    {
        // address <node> <address>: an address of the network's range an admin chose, IPv4 or IPv6, nobody else's.
        node_record* n = m_reg.node_by_name(a[1]);
        ip_block want;
        if (!n)
            return refuse("no node named " + std::string(a[1]));
        if (!ip_block::parse(a[2], want) || want.bits != (want.family == AF_INET ? 32 : 128))
            return refuse("address takes one address of the network's range");
        if (!m_reg.address_free(want, n->id))
            return refuse(std::string(a[2]) + " is outside the network's range or another's");
        (want.family == AF_INET ? n->v4 : n->v6) = want;
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        // Its link ends, so it comes back with a welcome that names the new address.
        if (const auto it = m_links.find(n->id); it != m_links.end())
            if (const auto c = it->second.lock())
            {
                if (auto& l = static_cast<front_conn&>(*c).l)
                {
                    l->goaway("its address changed");
                    flush(*l);
                }
                c->keep_alive = false;
                m_front->srv.close_conn(c);
            }
        m_netmap_due = true;
        audit("node.address", {{"node", a[1]}, {"address", a[2]}, {"by", "admin"}});
        return {};
    }
    if (v == "rename" && a.size() == 3)
    {
        node_record* n = m_reg.node_by_name(a[1]);
        if (!n)
            return refuse("no node named " + std::string(a[1]));
        if (label_of(a[2]) != a[2])
            return refuse("a node's name is lower-case letters, digits and -");
        if (m_reg.free_name(a[2], n->id) != a[2])
            return refuse("a node or member is named " + std::string(a[2]) + " already");
        n->name = std::string(a[2]);
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        m_netmap_due = true;
        audit("node.rename", {{"node", a[1]}, {"to", a[2]}, {"by", "admin"}});
        return {};
    }
    return refuse("no such verb for a coordination: " + std::string(v));
}

void control_run::audit(std::string_view event,
                        std::initializer_list<std::pair<std::string_view, std::string_view>> fields)
{
    std::string line = "{\"at\":" + std::to_string(wall::now_sec()) + ",\"event\":" + json::quote(event);
    for (const auto& [k, v] : fields)
        if (!v.empty())
            line += "," + json::quote(k) + ":" + json::quote(v);
    line += "}";
    m_audit.append(line);
    ++m_audit_events;
    // And in the log, where a metrics runtime that keeps logs (--logs) has it beside every other runtime's.
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": audit " + line).c_str());
}

void control_run::notify(std::string_view event,
                         std::initializer_list<std::pair<std::string_view, std::string_view>> fields)
{
    if (!m_notify)
        return;
    std::string j = "{\"event\":" + json::quote(event) + ",\"network\":" + json::quote(m_owner.get_name()) +
                    ",\"at\":" + std::to_string(wall::now_sec());
    for (const auto& [k, v] : fields)
        if (!v.empty())
            j += "," + json::quote(k) + ":" + json::quote(v);
    j += "}";
    for (const std::string& n : m_notify_names)
        m_notify->add(n, j);
    ++m_events;
}

std::string control_run::verb_audit(std::vector<std::string_view>& a, bool& ok)
{
    // audit [--since <duration>]: the last thousand lines at most, as they were written.
    int64_t from = 0;
    if (a.size() == 3 && a[1] == "--since")
    {
        uint64_t secs = 0;
        if (parse_duration_seconds(a[2], 10ull * 365 * 86400, secs) != duration_parse::ok)
        {
            ok = false;
            return "--since takes how far back, as 1d or 90m\n";
        }
        from = wall::now_sec() - static_cast<int64_t>(secs);
    }
    else if (a.size() != 1)
    {
        ok = false;
        return "audit takes --since <duration>, or nothing for all of it\n";
    }
    std::string text;
    read_file(m_dir + "/audit.log", text, {.missing_ok = true, .max_bytes = 256u << 20}, nullptr);
    std::vector<std::string_view> lines;
    for (std::string_view rest = text; !rest.empty();)
    {
        const size_t nl = rest.find('\n');
        const std::string_view line = rest.substr(0, nl);
        rest.remove_prefix(nl == std::string_view::npos ? rest.size() : nl + 1);
        // Each line begins {"at":<seconds>, which is all that is read of it here.
        int64_t at = 0;
        if (line.starts_with("{\"at\":"))
            std::from_chars(line.data() + 6, line.data() + line.size(), at);
        if (at >= from && !line.empty())
            lines.push_back(line);
    }
    std::string out;
    for (size_t i = lines.size() > 1000 ? lines.size() - 1000 : 0; i < lines.size(); ++i)
        out += std::string(lines[i]) + "\n";
    return out;
}

std::string control_run::verb_nodes() const
{
    const int64_t now = wall::now_sec();
    std::string out = "ID\tNAME\tADDRESS\tUSER\tSTATE\tEXPIRES\tTAGS\n";
    for (const node_record& n : m_reg.nodes)
    {
        const auto it = m_links.find(n.id);
        const bool online = it != m_links.end() && !it->second.expired();
        const std::string state = !n.approved                          ? "pending"
                                  : (n.expires && n.expires <= now) ? "expired"
                                  : online                          ? "online"
                                                                    : "offline";
        out += std::to_string(n.id) + "\t" + n.name + "\t" + block_text(n.v4, false) + "\t" +
               (n.user.empty() ? "-" : n.user) + "\t" + state + "\t" +
               (n.expires ? std::to_string(std::max<int64_t>(0, n.expires - now) / 86400) + "d" : std::string("never")) +
               "\t" + (n.tags.empty() ? "-" : n.tags) + (n.hub.empty() ? "" : "\thub " + n.hub) + "\n";
    }
    for (const member_record& m : m_reg.members)
    {
        const node_record* hub = nullptr;
        for (const node_record& n : m_reg.nodes)
            if (n.id == m.hub)
                hub = &n;
        out += std::to_string(m.id) + "\t" + m.name + "\t" + block_text(m.v4, false) + "\t" +
               (m.user.empty() ? "-" : m.user) + "\tmember via " + (hub ? hub->name : std::string("no hub")) +
               "\tnever\t" + (m.tags.empty() ? "-" : m.tags) + "\n";
    }
    return out;
}

std::string control_run::verb_routes(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    // routes | routes <node> --approve <prefixes|all> | routes <node> --reject <prefixes|all>
    if (a.size() == 1)
    {
        choose_routers();
        std::string out = "NODE\tROUTE\tSTATE\tROUTER\n";
        for (const route_record& r : m_reg.routes)
        {
            const node_record* n = m_reg.node_by_id(r.node);
            const auto p = m_route_primary.find(block_text(r.prefix));
            out += (n ? n->name : std::to_string(r.node)) + "\t" + block_text(r.prefix) + "\t" +
                   (r.approved ? "approved" : "pending") + "\t" +
                   (!r.approved ? "-"
                    : r.prefix.bits == 0 ? "exit"
                    : p != m_route_primary.end() && p->second == r.node ? "yes" : "standby") + "\n";
        }
        return out;
    }
    if (a.size() != 4 || (a[2] != "--approve" && a[2] != "--reject"))
        return refuse("routes takes nothing, or <node> --approve <prefixes or all>, or <node> --reject <prefixes or all>");
    const node_record* n = m_reg.node_by_name(a[1]);
    if (!n)
        return refuse("no node named " + std::string(a[1]));
    std::vector<ip_block> which;
    std::string bad;
    if (a[3] != "all" && (!ip_block::parse_list(a[3], which, bad) || which.empty()))
        return refuse("not a prefix: " + (bad.empty() ? std::string(a[3]) : bad));
    const bool approve = a[2] == "--approve";
    size_t changed = 0;
    for (const ip_block& w : which)
        if (std::none_of(m_reg.routes.begin(), m_reg.routes.end(), [&](const route_record& r) {
                return r.node == n->id && block_text(r.prefix) == block_text(w);
            }))
            return refuse(n->name + " offers no route " + block_text(w) + "; socketley <mesh> routes lists what is offered");
    for (route_record& r : m_reg.routes)
    {
        if (r.node != n->id || (a[3] != "all" && std::none_of(which.begin(), which.end(), [&](const ip_block& w) {
                                    return block_text(w) == block_text(r.prefix);
                                })))
            continue;
        if (r.approved != approve)
        {
            r.approved = approve;
            ++changed;
            audit(approve ? "route.approve" : "route.reject", {{"node", n->name}, {"route", block_text(r.prefix)}, {"by", "admin"}});
        }
    }
    std::string why;
    if (changed && !save(why))
        return refuse("the registry could not be written: " + why);
    m_netmap_due = true;
    return {};
}

std::string control_run::verb_show(std::string_view name, bool& ok)
{
    const node_record* n = m_reg.node_by_name(name);
    if (!n)
    {
        ok = false;
        return "no node of this network is named " + std::string(name) + "\n";
    }
    const int64_t now = wall::now_sec();
    const auto link = m_links.find(n->id);
    std::string out = "id: " + std::to_string(n->id) + "\nname: " + n->name + "\naddress: " + block_text(n->v4, false) +
                      "\naddress6: " + block_text(n->v6, false) + "\nuser: " + (n->user.empty() ? "-" : n->user) +
                      "\ntags: " + (n->tags.empty() ? "-" : n->tags) + "\nstate: " +
                      (!n->approved ? "pending"
                       : (n->expires && n->expires <= now) ? "expired"
                       : link != m_links.end() && !link->second.expired() ? "online"
                                                                          : "offline") +
                      "\nexpires: " +
                      (n->expires ? std::to_string(std::max<int64_t>(0, n->expires - now) / 86400) + "d" : std::string("never")) +
                      "\nkey: " + key_text(n->node) + "\n";
    if (!n->hub.empty())
        out += "hub: " + n->hub + "\n";
    // Where it says it is reached, and where its link comes from: what a peer tries for a direct way.
    if (const auto e = m_endpoints.find(n->id); e != m_endpoints.end())
        for (const std::string& ep : e->second)
            out += "endpoint: " + ep + "\n";
    if (const auto o = m_observed.find(n->id); o != m_observed.end())
        out += "observed: " + o->second + "\n";
    return out;
}

std::string control_run::verb_key(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    const int64_t now = wall::now_sec();
    std::string why;
    if (a.size() >= 2 && a[1] == "create")
    {
        preauth_key k;
        for (size_t i = 2; i < a.size(); ++i)
        {
            const std::string_view f = a[i];
            const std::string_view next = i + 1 < a.size() ? a[i + 1] : std::string_view{};
            if (f == "--reusable")
                k.reusable = true;
            else if (f == "--preapproved")
                k.preapproved = true;
            else if (f == "--ephemeral")
                k.ephemeral = true;
            else if (f == "--control")
                k.control = true;
            else if (f == "--expires" && !next.empty())
            {
                uint64_t s = 0;
                if (parse_duration_seconds(next, 10ull * 365 * 86400, s) != duration_parse::ok || s == 0)
                    return refuse("--expires takes a duration such as 1h or 30d");
                k.expires = now + static_cast<int64_t>(s);
                ++i;
            }
            else if (f == "--tags" && !next.empty())
            {
                if (!tags_ok(next))
                    return refuse("--tags takes tag:<name>, a comma between each, the name lower-case letters, digits "
                                  "and -");
                k.tags = std::string(next);
                ++i;
            }
            else if (f == "--user" && !next.empty())
            {
                k.user = user_of(next);
                ++i;
            }
            else
                return refuse("key create takes --reusable, --preapproved, --ephemeral, --control, --expires <duration>, --tags <tags> and "
                              "--user <name>: " + std::string(f));
        }
        // A day unless asked otherwise, so a key printed into a log does not let a machine in for ever.
        if (!k.expires)
            k.expires = now + 86400;
        k.id = "k" + random_hex(6);
        const std::string secret = random_b64url(32);
        k.hash = crypto::enrollment::hash_secret(secret);
        if (secret.empty() || k.hash.empty())
            return refuse("no randomness for a key");
        m_reg.prune(now);
        m_reg.keys.push_back(k);
        if (!save(why))
        {
            m_reg.keys.pop_back();
            return refuse("the registry could not be written: " + why);
        }
        audit("key.create", {{"key", k.id}, {"tags", k.tags}, {"user", k.user}, {"reusable", k.reusable ? "yes" : ""},
                             {"by", "admin"}});
        return credential(k.id, secret) + "\n";
    }
    if (a.size() == 2 && a[1] == "list")
    {
        std::string out = "ID\tREUSABLE\tEXPIRES\tUSED\tTAGS\tUSER\n";
        for (const preauth_key& k : m_reg.keys)
            out += k.id + "\t" + (k.reusable ? "yes" : "no") + "\t" +
                   (k.expires ? std::to_string(std::max<int64_t>(0, k.expires - now) / 3600) + "h" : std::string("never")) +
                   "\t" + (k.used ? "yes" : "no") + "\t" + (k.tags.empty() ? "-" : k.tags) + "\t" +
                   (k.user.empty() ? "-" : k.user) + "\n";
        return out;
    }
    if (a.size() == 3 && a[1] == "revoke")
    {
        const size_t before = m_reg.keys.size();
        std::erase_if(m_reg.keys, [&](const preauth_key& k) { return k.id == a[2]; });
        if (m_reg.keys.size() == before)
            return refuse("no key " + std::string(a[2]));
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        audit("key.revoke", {{"key", a[2]}, {"by", "admin"}});
        return {};
    }
    return refuse("key takes create [--reusable] [--preapproved] [--ephemeral] [--expires <duration>] [--tags <tags>] "
                  "[--user <name>], list, or revoke <id>");
}

std::string control_run::member_config(const member_record& m, std::string_view private_key, bool& ok) const
{
    const node_record* hub = nullptr;
    for (const node_record& n : m_reg.nodes)
        if (n.id == m.hub)
            hub = &n;
    if (!hub || hub->hub.empty())
    {
        ok = false;
        return "the member's hub is gone or no longer takes members\n";
    }
    wg::config c;
    c.private_key = std::string(private_key);
    c.addresses = {m.v4, m.v6};
    c.mtu = static_cast<uint16_t>(default_mtu);
    // The hub's stub answers the network's names, which are searched under its suffix.
    c.dns = {block_text(hub->v4, false), m_owner.get_domains().empty() ? std::string(m_owner.get_name()) + ".internal"
                                                                       : first_of(m_owner.get_domains())};
    wg::config_peer p;
    p.public_key = key_text(hub->node);
    p.allowed = {m_reg.prefix4, m_reg.prefix6};
    if (m.exit)
    {
        // Everything through the hub: the two prefixes that hold every address.
        p.allowed.clear();
        for (const char* all : {"0.0.0.0/0", "::/0"})
            if (ip_block b; ip_block::parse(all, b))
                p.allowed.push_back(b);
    }
    p.endpoint = hub->hub;
    p.keepalive = m.keepalive;
    c.peers.push_back(p);
    return wg::write(c, m.name + " of the mesh " + std::string(m_owner.get_name()));
}

std::string control_run::verb_member(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    const int64_t now = wall::now_sec();
    std::string why;
    if (a.size() >= 3 && a[1] == "add")
    {
        member_record m;
        const std::string want = std::string(a[2]);
        if (label_of(want) != want)
            return refuse("a member's name is lower-case letters, digits and -");
        if (m_reg.free_name(want) != want)
            return refuse("a node or member is named " + want + " already");
        std::string_view hub_name, public_key, format = "conf";
        bool by_link = false;
        for (size_t i = 3; i < a.size(); ++i)
        {
            const std::string_view f = a[i];
            const std::string_view next = i + 1 < a.size() ? a[i + 1] : std::string_view{};
            uint32_t n = 0;
            if (f == "--hub" && !next.empty())
                hub_name = a[++i];
            else if (f == "--public-key" && !next.empty())
                public_key = a[++i];
            else if (f == "--format" && (next == "conf" || next == "qr"))
                format = a[++i];
            else if (f == "--link")
                by_link = true;
            else if (f == "--keepalive" && !next.empty() && std::from_chars(next.data(), next.data() + next.size(), n).ec ==
                                                               std::errc{} && n <= 65535)
            {
                m.keepalive = static_cast<uint16_t>(n);
                ++i;
            }
            else if (f == "--tags" && tags_ok(next) && !next.empty())
                m.tags = std::string(a[++i]);
            else if (f == "--user" && !next.empty())
                m.user = user_of(a[++i]);
            else if (f == "--exit-node" && !next.empty() && (hub_name.empty() || hub_name == next))
            {
                // Everything the member sends goes through this hub, which gives it its own address on the way out.
                hub_name = a[++i];
                m.exit = true;
            }
            else if (f == "--routes" && !next.empty())
            {
                // The prefixes behind a member that is a router: none of the network's own range, and not everything.
                std::string bad;
                if (!ip_block::parse_list(next, m.routes, bad) || m.routes.empty() || m.routes.size() > 16)
                    return refuse("--routes takes prefixes such as 192.168.178.0/24, a comma between each: " + bad);
                for (const ip_block& r : m.routes)
                    if (r.bits == 0 || overlaps(r, m_reg.prefix4) || overlaps(r, m_reg.prefix6))
                        return refuse("--routes takes no default route and none of the network's own range: " + block_text(r));
                ++i;
            }
            else
                return refuse("member add takes --hub <node>, --public-key <key>, --format conf|qr, --link, "
                              "--keepalive <seconds>, --tags <tags>, --user <name>, --routes <prefixes> and "
                              "--exit-node <its hub>: " + std::string(f));
        }
        const node_record* hub = nullptr;
        for (const node_record& n : m_reg.nodes)
            if (!n.hub.empty() && (hub_name.empty() || n.name == hub_name) && node_live(n, now))
            {
                hub = &n;
                break;
            }
        if (!hub)
            return refuse(hub_name.empty() ? std::string("no node is a hub: join one with --hub <its public host:port>")
                                           : "no node named " + std::string(hub_name) + " is a hub");
        m.hub = hub->id;
        std::string private_key;
        if (!public_key.empty())
        {
            if (!key_of_text(public_key, m.pub))
                return refuse("--public-key is not a WireGuard key, 32 bytes of Base64");
            // One key, one peer: a node's or another member's key would take that one off every peer list.
            if (m.pub == m_key.pub ||
                std::any_of(m_reg.nodes.begin(), m_reg.nodes.end(), [&](const node_record& o) { return o.node == m.pub; }) ||
                std::any_of(m_reg.members.begin(), m_reg.members.end(), [&](const member_record& o) { return o.pub == m.pub; }))
                return refuse("--public-key is the key of a node or member of the network already");
        }
        else
        {
            noise::keypair kp;
            if (!noise::generate(kp))
                return refuse("no key could be made");
            m.pub = kp.pub;
            private_key = key_text(kp.priv);
        }
        if (!m_reg.allocate(m.v4, m.v6, now))
            return refuse("the network's range has no address left");
        m.id = m_reg.next_id++;
        m.name = want;
        m.created = now;
        m_reg.members.push_back(m);
        if (!save(why))
        {
            m_reg.members.pop_back();
            return refuse("the registry could not be written: " + why);
        }
        m_netmap_due = true;
        bool made = true;
        const std::string config = member_config(m, private_key, made);
        noise::wipe(private_key.data(), private_key.size());
        if (!made)
            return refuse(config);
        audit("member.add", {{"member", m.name}, {"address", block_text(m.v4, false)}, {"user", m.user}, {"by", "admin"}});
        LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": member \"" + m.name + "\" added at " +
                  block_text(m.v4, false) + " via \"" + hub->name + "\"").c_str());
        if (by_link)
        {
            const std::string token = random_b64url(24);
            m_one_time[crypto::enrollment::hash_secret(token)] = {config, now + one_time_s};
            const std::string base = m_owner.get_domains().empty()
                                         ? "http://127.0.0.1:" + std::to_string(m_owner.get_port())
                                         : "https://" + first_of(m_owner.get_domains());
            return base + "/.mesh/wg/" + token + "\n";
        }
        return format == "qr" ? qr::terminal(config) : config;
    }
    if (a.size() == 2 && a[1] == "list")
    {
        std::string out = "NAME\tADDRESS\tHUB\tKEEPALIVE\tUSER\tTAGS\n";
        for (const member_record& m : m_reg.members)
        {
            const node_record* hub = nullptr;
            for (const node_record& n : m_reg.nodes)
                if (n.id == m.hub)
                    hub = &n;
            out += m.name + "\t" + block_text(m.v4, false) + "\t" + (hub ? hub->name : std::string("-")) + "\t" +
                   std::to_string(m.keepalive) + "\t" + (m.user.empty() ? "-" : m.user) + "\t" +
                   (m.tags.empty() ? "-" : m.tags) + "\n";
        }
        return out;
    }
    if (a.size() == 3 && a[1] == "rotate")
    {
        // A new key for a member whose device was lost or whose configuration was seen: the old one works no more.
        member_record* m = m_reg.member_by_name(a[2]);
        if (!m)
            return refuse("no member named " + std::string(a[2]));
        noise::keypair kp;
        if (!noise::generate(kp))
            return refuse("no key could be made");
        const noise::key before = m->pub;
        m->pub = kp.pub;
        if (!save(why))
        {
            m->pub = before;
            return refuse("the registry could not be written: " + why);
        }
        m_netmap_due = true;
        std::string private_key = key_text(kp.priv);
        bool made = true;
        const std::string config = member_config(*m, private_key, made);
        noise::wipe(private_key.data(), private_key.size());
        audit("member.rotate", {{"member", m->name}, {"by", "admin"}});
        return made ? config : refuse(config);
    }
    if (a.size() == 5 && a[1] == "set" && a[3] == "--hub")
    {
        // Another hub for a member: its app keeps its key and address, and is given the peer to name instead.
        member_record* m = m_reg.member_by_name(a[2]);
        if (!m)
            return refuse("no member named " + std::string(a[2]));
        const node_record* hub = m_reg.node_by_name(a[4]);
        if (!hub || hub->hub.empty() || !node_live(*hub, now))
            return refuse("no node named " + std::string(a[4]) + " is a hub");
        const uint32_t before = m->hub;
        m->hub = hub->id;
        if (!save(why))
        {
            m->hub = before;
            return refuse("the registry could not be written: " + why);
        }
        m_netmap_due = true;
        audit("member.hub", {{"member", m->name}, {"hub", hub->name}, {"by", "admin"}});
        return "# " + m->name + " is reached through " + hub->name + " now; in its WireGuard configuration:\n[Peer]\nPublicKey = " +
               key_text(hub->node) + "\nEndpoint = " + hub->hub + "\n";
    }
    if (a.size() == 3 && a[1] == "remove")
    {
        if (!m_reg.remove_member(a[2], now))
            return refuse("no member named " + std::string(a[2]));
        if (!save(why))
            return refuse("the registry could not be written: " + why);
        m_netmap_due = true;
        audit("member.remove", {{"member", a[2]}, {"by", "admin"}});
        return {};
    }
    return refuse("member takes add <name> [--hub <node>] [--public-key <key>] [--format conf|qr] [--link] "
                  "[--keepalive <seconds>] [--tags <tags>] [--user <name>] [--routes <prefixes>], find <text>, list, rotate <name>, set <name> "
                  "--hub <node>, or remove <name>");
}

// ─── the access rules ───────────────────────────────────────────────────────

std::string control_run::policy_path() const
{
    return m_owner.get_acl().empty() ? m_dir + "/policy.hujson" : std::string(m_owner.get_acl());
}

std::vector<device> control_run::devices() const
{
    std::vector<device> all;
    const auto tag_list = [](std::string_view tags) {
        std::vector<std::string> out;
        std::string_view list = tags;
        while (!list.empty())
            if (const std::string_view t = trim_blanks(take_item(list)); !t.empty())
                out.emplace_back(t);
        return out;
    };
    for (const node_record& n : m_reg.nodes)
        all.push_back({n.id, n.name, n.user, tag_list(n.tags), n.v4, n.v6});
    for (const member_record& m : m_reg.members)
        all.push_back({m.id, m.name, m.user, tag_list(m.tags), m.v4, m.v6});
    // A service is a device a rule can name by its tags, as a tagged node is.
    for (const service_record& s : m_reg.services)
        all.push_back({s.id, s.name, std::string(), tag_list(s.tags), s.v4, s.v6});
    return all;
}

identities control_run::who() const
{
    // The idp's groups and admins as its standing says them now, so a change there holds at the next netmap.
    identities ids;
    if (!m_idp)
        return ids;
    socketley::idp::session_verifier* v = m_idp.get();
    ids.in_group = [v](std::string_view user, std::string_view group) {
        bool admin = false;
        std::vector<std::string> groups;
        return v->groups_of(user, admin, groups) && std::find(groups.begin(), groups.end(), group) != groups.end();
    };
    ids.admin = [v](std::string_view user) {
        bool admin = false;
        std::vector<std::string> groups;
        return v->groups_of(user, admin, groups) && admin;
    };
    return ids;
}

bool control_run::take_policy(std::string_view text, std::string& why)
{
    policy p;
    if (!p.parse(text, why))
        return false;
    p.set_network(m_reg.prefix4, m_reg.prefix6);
    if (!p.run_tests(devices(), who(), why))
        return false;
    m_policy = std::move(p);
    m_netmap_due = true;
    return true;
}

void control_run::load_policy()
{
    const std::string path = policy_path();
    const file_stamp now = file_stamp::of(path);
    if (path == m_policy_from && now == m_policy_stamp)
        return;
    const bool moved = path != m_policy_from;
    m_policy_from = path;
    m_policy_stamp = now;
    if (!now.exists())
    {
        // A file named by --acl that is gone keeps the rules it gave; policy.hujson removed by `policy clear` is none.
        if (m_owner.get_acl().empty() && m_policy.in_force())
        {
            m_policy = policy{};
            m_netmap_due = true;
        }
        else if (!m_owner.get_acl().empty() && moved)
            m_policy_error = path + " is not there";
        return;
    }
    std::string text, why;
    if (!read_file(path, text, {}, &why) || !take_policy(text, why))
    {
        const std::string said = path + ": " + why;
        if (said != m_policy_error)
            LOG_WARN(("mesh " + std::string(m_owner.get_name()) + ": the policy " + said +
                      (m_policy.in_force() ? "; the rules before it stay in force" : "")).c_str());
        if (said != m_policy_error)
        {
            hook_policy(m_owner, false, said);
            notify("policy.refused", {{"why", said}});
        }
        m_policy_error = said;
        return;
    }
    m_policy_error.clear();
    hook_policy(m_owner, true, {});
    LOG_INFO(("mesh " + std::string(m_owner.get_name()) + ": the policy " + path + " is in force").c_str());
}

std::string control_run::verb_policy(std::vector<std::string_view>& a, bool& ok)
{
    const auto refuse = [&](std::string why) {
        ok = false;
        return why + "\n";
    };
    // policy set <file> | check <file> | test <src> <dst>:<port> [proto] | show | clear
    if (a.size() == 3 && (a[1] == "set" || a[1] == "check"))
    {
        if (!a[2].starts_with('/'))
            return refuse("policy " + std::string(a[1]) + " takes the policy file's absolute path");
        std::string text, why;
        if (!read_file(std::string(a[2]), text, {}, &why))
            return refuse("the policy file could not be read: " + why);
        if (a[1] == "check")
        {
            policy p;
            if (!p.parse(text, why) || !p.run_tests(devices(), who(), why))
                return refuse(why);
            return "the policy reads and its tests pass\n";
        }
        if (!m_owner.get_acl().empty())
            return refuse("this coordination reads its rules from --acl " + std::string(m_owner.get_acl()) +
                          "; change that file, or edit the runtime without --acl");
        if (!take_policy(text, why))
        {
            hook_policy(m_owner, false, why);
            notify("policy.refused", {{"why", why}});
            return refuse(why);
        }
        hook_policy(m_owner, true, {});
        if (!replace_file(m_dir + "/policy.hujson", text, durability::data_and_dir, &why, 0600))
            return refuse("the policy is in force but could not be kept: " + why);
        m_policy_from = m_dir + "/policy.hujson";
        m_policy_stamp = file_stamp::of(m_policy_from);
        m_policy_error.clear();
        audit("policy.set", {{"file", a[2]}, {"by", "admin"}});
        return "the policy is in force\n";
    }
    if (a.size() >= 4 && a[1] == "test")
    {
        uint8_t proto = 6;
        if (a.size() == 5 && !proto_of(a[4], proto))
            return refuse("not a protocol: " + std::string(a[4]));
        return m_policy.explain(a[2], a[3], proto, devices(), who()) + "\n";
    }
    if (a.size() == 2 && a[1] == "show")
    {
        std::string text;
        if (!m_policy.in_force())
            return "no policy is in force: every device reaches every other\n";
        read_file(m_policy_from, text, {.missing_ok = true}, nullptr);
        return text.empty() || text.back() == '\n' ? text : text + "\n";
    }
    if (a.size() == 2 && a[1] == "clear")
    {
        if (!m_owner.get_acl().empty())
            return refuse("this coordination reads its rules from --acl " + std::string(m_owner.get_acl()));
        if (::unlink((m_dir + "/policy.hujson").c_str()) != 0 && errno != ENOENT)
            return refuse(std::string("policy.hujson could not be removed: ") + std::strerror(errno));
        m_policy = policy{};
        m_policy_error.clear();
        m_netmap_due = true;
        audit("policy.clear", {{"by", "admin"}});
        return "no policy is in force: every device reaches every other\n";
    }
    return refuse("usage: policy set <file> | check <file> | test <source> <destination>:<port> [proto] | show | clear");
}

}   // namespace socketley::mesh
