#include "mesh_replicas.h"

#include "mesh_link.h"
#include "mesh_join.h"
#include "mesh_wire.h"
#include "../../shared/cluster/raft_codec.h"
#include "../../shared/crypto/noise_handshake.h"
#include "../../shared/util/random_id.h"
#include "../../shared/net/upgrade_dial.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/version.h"
#include "../../shared/util/wall_clock.h"

#include <algorithm>

namespace socketley::mesh
{

// One other replica: the connection this one dials to it, on which Raft's messages for it leave.
struct replica_set::peer final : net::upgrade_dial::events, link_events
{
    peer(replica_set& s, uint32_t n, std::string where) : set(s), id(n), url(std::move(where)) {}

    replica_set& set;
    uint32_t id;
    std::string url;
    std::unique_ptr<net::upgrade_dial> dial;
    std::unique_ptr<noise::ik_handshake> hs;
    std::unique_ptr<link> up;
    int64_t next_dial_ms{0};
    std::string why;

    void start()
    {
        if (set.m_stopped || !dial || !dial->idle())
            return;
        // Both ends hold the network's key: the far side takes whoever proves it for a replica.
        hs = std::make_unique<noise::ik_handshake>(noise::ik_handshake::initiator(set.m_key, set.m_key.pub, upgrade_token));
        hello h;
        h.node_key = set.m_key.pub;
        h.control = true;
        h.replica = set.m_self;
        std::string msg1;
        if (!hs->write_message(encode(h), msg1))
            return;
        dial->dial("GET /.mesh HTTP/1.1\r\nUpgrade: " + std::string(upgrade_token) +
                   "\r\nConnection: Upgrade\r\nUser-Agent: socketley/" + std::string(SOCKETLEY_VERSION) +
                   "\r\nMesh-Handshake: " + base64::encode(msg1) + "\r\n");
    }

    void flush()
    {
        if (!up || !dial || !dial->is_upgraded() || !up->has_output())
            return;
        std::string out;
        if (!up->take(out))
        {
            dial->close();
            return;
        }
        dial->send(out);
    }

    void upgraded(std::string_view head, std::string_view rest) override
    {
        std::string msg2, payload;
        welcome w;
        noise::cipher_state send, recv;
        if (!hs || !base64::decode(header_of(head, "mesh-handshake"), msg2) || !hs->read_message(msg2, payload) ||
            !decode(payload, w) || !hs->split(send, recv))
        {
            said("its answer is not the one the network's key makes");
            dial->close();
            return;
        }
        hs.reset();
        up = std::make_unique<link>(true, noise::transport(std::move(send), std::move(recv)), *this);
        up->last_heard = wall::now_sec();
        why.clear();
        LOG_INFO((set.m_label + "linked to replica " + std::to_string(id) + " at " + url).c_str());
        if (!rest.empty())
            data(rest);
        flush();
    }

    void data(std::string_view bytes) override
    {
        if (!up)
            return;
        up->last_heard = wall::now_sec();
        if (!up->feed(bytes))
        {
            dial->close();
            return;
        }
        flush();
    }

    void refused(std::string_view status_line, std::string_view) override { said("refused: " + std::string(status_line)); }

    void gone(std::string_view reason) override
    {
        const bool was = up != nullptr;
        up.reset();
        hs.reset();
        if (was)
            said("the link ended: " + std::string(reason));
        else if (why.empty())
            said(std::string(reason));
        next_dial_ms = wall::now_ms() + 500;
    }

    void message(link&, kind, std::string&) override {}
    void datagram(link&, uint32_t, std::string_view) override {}

    // Said when it changes, not with every dial that fails the same way.
    void said(std::string text)
    {
        if (text == why || set.m_stopped)
            return;
        why = std::move(text);
        LOG_INFO((set.m_label + "replica " + std::to_string(id) + " at " + url + ": " + why).c_str());
    }
};

replica_set::replica_set(event_loop& loop, io_handler* owner, runtime_instance& rt, replica_events& ev,
                         const noise::keypair& key, std::string label)
    : m_loop(loop), m_owner(owner), m_rt(rt), m_ev(ev), m_key(key), m_label(std::move(label))
{
}

replica_set::~replica_set() = default;

bool replica_set::open(const std::string& dir, uint32_t self, const std::vector<uint32_t>& voters, std::string& why)
{
    m_self = self;
    // Every replica begins from nothing and takes the network from the log, so the first record a founder writes is
    // the whole of what it held.
    raft::persisted fresh;
    for (const uint32_t v : voters)
        fresh.snap.voters.push_back(v);
    raft::options o;
    o.id = self;
    o.election_ticks = 10;
    o.heartbeat_ticks = 1;
    o.seed = socketley::random_u64();
    raft::raft_group::hooks h;
    h.send = [this](const raft::message& m) { send(m); };
    h.apply = [this](const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed) {
        if (restore)
            m_ev.replica_restore(restore->data);
        uint64_t term = 0;
        for (const raft::entry& e : committed)
        {
            if (e.type == raft::entry_type::normal && !e.data.empty())
                m_ev.replica_entry(e.data);
            term = e.term;
        }
        if (term)
            m_ev.replica_applied(term);
    };
    h.snapshot_of = [this] { return m_ev.replica_state(); };
    h.on_soft = [this](const raft::soft_state& s) {
        const bool leads = s.role == raft::role::leader;
        LOG_INFO((m_label + "term " + std::to_string(s.term) + ": " +
                  (leads ? std::string("this coordination leads")
                         : s.leader ? "replica " + std::to_string(s.leader) + " leads" : std::string("no leader known")))
                     .c_str());
        if (leads != m_led)
        {
            m_led = leads;
            m_ev.replica_leads(leads);
        }
    };
    h.on_fatal = [this](const std::string& what) {
        LOG_ERROR((m_label + "the replicas' log could not be written (" + what + "); this coordination takes no changes").c_str());
    };
    std::string data;
    if (!m_group.open(m_loop, dir, o, &fresh, std::move(h), data, why))
        return false;
    if (!data.empty())
        m_ev.replica_restore(data);
    return true;
}

void replica_set::peers(const std::vector<replica_record>& all)
{
    if (m_stopped)
        return;
    for (auto it = m_peers.begin(); it != m_peers.end();)
    {
        const auto still = std::find_if(all.begin(), all.end(),
                                        [&](const replica_record& r) { return r.id == (*it)->id && r.url == (*it)->url; });
        if (still != all.end())
        {
            ++it;
            continue;
        }
        if ((*it)->dial)
            (*it)->dial->stop();
        m_left.push_back(std::move(*it));
        it = m_peers.erase(it);
    }
    for (const replica_record& r : all)
    {
        if (r.id == m_self ||
            std::any_of(m_peers.begin(), m_peers.end(), [&](const std::unique_ptr<peer>& p) { return p->id == r.id; }))
            continue;
        auto p = std::make_unique<peer>(*this, r.id, r.url);
        p->dial = std::make_unique<net::upgrade_dial>(m_loop, m_owner, m_rt, *p);
        std::string why;
        if (!p->dial->target(r.url, why))
        {
            p->said("no address to dial: " + why);
            p->dial.reset();
        }
        else
            p->start();
        m_peers.push_back(std::move(p));
    }
}

void replica_set::tick()
{
    if (!m_stopped && m_group.is_open())
        m_group.tick();
}

void replica_set::second(int64_t now)
{
    if (m_stopped)
        return;
    for (const auto& p : m_peers)
    {
        if (!p->dial)
            continue;
        if (p->up)
        {
            if (now - p->up->last_heard > silent_limit_s)
                p->dial->close();
            else if (now - p->up->last_ping >= ping_every_s)
            {
                p->up->last_ping = now;
                p->up->ping();
                p->flush();
            }
        }
        else if (p->dial->idle() && wall::now_ms() >= p->next_dial_ms)
            p->start();
        p->dial->trim(now);
    }
}

bool replica_set::on_cqe(io_request* req, struct io_uring_cqe* cqe)
{
    for (const auto& p : m_peers)
        if (p->dial && p->dial->on_cqe(req, cqe))
            return true;
    for (const auto& p : m_left)
        if (p->dial && p->dial->on_cqe(req, cqe))
            return true;
    return false;
}

void replica_set::on_loop_turn()
{
    for (const auto& p : m_peers)
        if (p->dial)
            p->dial->on_loop_turn();
    for (const auto& p : m_left)
        if (p->dial)
            p->dial->on_loop_turn();
}

void replica_set::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    for (const auto& p : m_peers)
        if (p->dial)
            p->dial->stop();
    if (m_group.is_open())
        m_group.stop();
}

void replica_set::send(const raft::message& m)
{
    for (const auto& p : m_peers)
        if (p->id == m.to && p->up)
        {
            p->up->send(kind::raft, raft::wire::encode(m));
            p->flush();
            return;
        }
}

void replica_set::step(uint32_t from, std::string_view body)
{
    raft::wire::frame f;
    if (m_stopped || !m_group.is_open() || !raft::wire::decode(body, f) || f.kind != raft::wire::kind::message ||
        f.msg.from != from || f.msg.to != m_self)
        return;
    m_group.step(f.msg);
}

bool replica_set::leads() const
{
    return m_group.is_open() && m_group.core().current_role() == raft::role::leader;
}

uint32_t replica_set::leader() const
{
    return m_group.is_open() ? static_cast<uint32_t>(m_group.core().leader()) : 0;
}

uint64_t replica_set::term() const
{
    return m_group.is_open() ? m_group.core().term() : 0;
}

bool replica_set::propose(std::string record)
{
    return !m_stopped && leads() && m_group.propose(std::move(record)).status == raft::propose_status::ok;
}

void replica_set::reconcile(const std::vector<replica_record>& all)
{
    // One single-server change a second, as Raft takes them.
    const int64_t now = wall::now_ms();
    if (m_stopped || !leads() || now - m_last_change_ms < 1000)
        return;
    const auto& core = m_group.core();
    for (const replica_record& r : all)
        if (!core.is_voter(r.id))
        {
            if (m_group.propose_add(r.id).status == raft::propose_status::ok)
            {
                m_last_change_ms = now;
                LOG_INFO((m_label + "replica " + std::to_string(r.id) + " at " + r.url + " votes from here on").c_str());
            }
            return;
        }
    for (const raft::node_id id : core.voters())
        if (std::none_of(all.begin(), all.end(), [&](const replica_record& r) { return r.id == id; }))
        {
            if (m_group.propose_remove(id).status == raft::propose_status::ok)
            {
                m_last_change_ms = now;
                LOG_INFO((m_label + "replica " + std::to_string(id) + " is no member any more").c_str());
            }
            return;
        }
}

std::string replica_set::describe(const std::vector<replica_record>& all) const
{
    std::string out;
    const uint32_t leader_now = leader();
    for (const replica_record& r : all)
    {
        const auto p = std::find_if(m_peers.begin(), m_peers.end(), [&](const std::unique_ptr<peer>& x) { return x->id == r.id; });
        out += std::to_string(r.id) + "\t" + r.url + "\t" +
               (m_group.is_open() && m_group.core().is_voter(r.id) ? "voter" : "joining") + "\t" +
               (r.id == m_self ? "self" : p != m_peers.end() && (*p)->up ? "up" : "down") + "\t" +
               (r.id == leader_now ? "leader" : "-") + "\n";
    }
    return out;
}

}   // namespace socketley::mesh
