#include "stream_cluster.h"
#include "stream_node_frames.h"

#include <algorithm>
#include <limits>
#include <cerrno>
#include <cstring>
#include <ctime>

#include <stdio.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include "stream_instance.h"
#include "stream_run.h"
#include "../../shared/cluster/raft_codec.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/ipc/ipc_framing.h"
#include "../../shared/loop/event_loop.h"
#include "../../shared/net/endpoint.h"
#include "../../shared/net/peer_address.h"
#include "../../shared/net/socket_tuning.h"
#include "../../shared/util/byte_codec.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/random_id.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::stream
{

namespace
{
constexpr size_t outbound_cap = 16u << 20;
constexpr int64_t tick_ms = 100;
}

stream_cluster::stream_cluster(stream_run& run, event_loop& loop, const nodes_config& nodes)
    : m_run(run), m_loop(loop), m_nodes(nodes),
      m_links(loop, "socketley-stream-node", "stream " + std::string(run.m_owner.get_name()))
{
    m_self = m_nodes.self_node();
}

stream_cluster::~stream_cluster() = default;

bool stream_cluster::start(const std::string& dir, std::string& why)
{
    const std::string me = "stream " + std::string(m_run.m_owner.get_name()) + ": ";
    {
        socketley::cluster::node_links::hooks lh;
        lh.on_frame = [this](uint32_t from, char tag, std::string_view body) { return on_link_frame(from, tag, body); };
        lh.member = [this](uint32_t number) { return !m_run.node_removed(number); };
        if (!m_links.start(m_nodes, std::string(m_run.m_owner.get_cert_path()), std::string(m_run.m_owner.get_key_path()),
                           std::string(m_run.m_owner.get_bind_address()), std::move(lh), why))
            return false;
    }

    // The controller: every node's shard 0, the voters the file names, the rest learners; founded alike by each
    // node from the file, so no node joins through another.
    raft::persisted fresh;
    for (const auto& n : m_nodes.nodes)
        (m_nodes.is_voter(n.name) ? fresh.snap.voters : fresh.snap.learners).push_back(raft_id(n.number));
    fresh.snap.data = encode_snapshot({});
    raft::options o;
    o.id = raft_id(m_self->number);
    o.election_ticks = 10;
    o.heartbeat_ticks = 1;
    o.seed = socketley::random_u64();
    raft::raft_group::hooks h;
    h.send = [this](const raft::message& m) { on_raft_send(m); };
    h.apply = [this](const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed) {
        applied(restore, committed);
    };
    h.snapshot_of = [this] { return encode_snapshot(records_now ? records_now() : std::vector<std::string>{}); };
    h.on_soft = [this, me](const raft::soft_state& s) {
        const bool leader = s.role == raft::role::leader;
        LOG_INFO((me + "controller term " + std::to_string(s.term) + ": " +
                  (leader ? std::string("this node leads it")
                          : s.leader ? "node " + std::to_string(s.leader - 1) + " leads it" : std::string("no leader known")))
                     .c_str());
        if (leader != m_was_leader)
        {
            m_was_leader = leader;
            if (!leader)
            {
                // What this node proposed as leader may never commit: said so, the clients asking again.
                auto waiting = std::move(m_waiting);
                m_waiting.clear();
                for (auto& [i, fn] : waiting)
                    fn(false);
            }
            if (on_leadership)
                on_leadership(leader);
        }
    };
    h.on_fatal = [me](const std::string& why) {
        LOG_ERROR((me + "the controller's log could not be written (" + why + "); this node takes no metadata changes").c_str());
    };
    // A node that was the controller's only voter and that the nodes file no longer makes one (the other node was
    // promoted while this one was gone): its controller state moved aside, it joins as a learner and is sent the
    // controller's state by its leader.
    {
        raft::storage::recovery rec;
        std::string ignored;
        if (raft::storage::recover(dir, rec, ignored) && !rec.segment.empty())
        {
            const auto was = raft::raft_group::last_config(rec.state);
            if (was.voters == std::vector<raft::node_id>{raft_id(m_self->number)} && !m_nodes.is_voter(m_self->name))
            {
                const std::string aside = dir + ".before-demote-" + std::to_string(std::time(nullptr));
                if (::rename(dir.c_str(), aside.c_str()) != 0)
                    return why = dir + " could not be moved aside: " + std::strerror(errno), false;
                LOG_WARN((me + "this node was the controller's only voter and the nodes file names another now; it "
                               "joins as a learner, its old controller state kept in " + aside).c_str());
            }
        }
    }
    m_dir = dir;
    m_opts = o;
    std::string data;
    if (!m_group.open(m_loop, dir, o, &fresh, std::move(h), data, why))
        return false;
    if (const auto records = decode_snapshot(data); !records.empty() && on_snapshot)
        on_snapshot(records);
    m_links.dial_all();
    return true;
}

void stream_cluster::stop()
{
    m_stopped = true;
    m_group.stop();
    auto waiting = std::move(m_waiting);
    m_waiting.clear();
    for (auto& [i, fn] : waiting)
        fn(false);
    release_applied(std::numeric_limits<uint64_t>::max(), 0);
    fail_forwarded(std::numeric_limits<int64_t>::max());
    m_links.stop();
}

bool stream_cluster::drained() const
{
    return m_links.drained();
}

bool stream_cluster::on_link_frame(uint32_t from_node, char tag, std::string_view body)
{
    switch (tag)
    {
        case 'R':
        {
            raft::wire::frame f;
            if (!raft::wire::decode(body, f) || f.kind != raft::wire::kind::message || f.msg.from != raft_id(from_node))
                return false;
            m_group.step(f.msg);
            return true;
        }
        case 'P':
        {
            uint64_t cookie = 0;
            std::string record;
            if (!node_frame::decode_cookie_bytes(body, node_frame::record_cap, cookie, record))
                return false;
            const uint32_t from = from_node;
            propose(std::move(record), [this, from, cookie](bool ok) {
                m_links.send(from, 'p', node_frame::encode_verdict(cookie, ok));
            });
            return true;
        }
        case 'p':
        {
            uint64_t cookie = 0;
            bool ok = false;
            if (!node_frame::decode_verdict(body, cookie, ok))
                return false;
            if (auto it = m_forwarded.find(cookie); it != m_forwarded.end())
            {
                auto fn = std::move(it->second);
                m_forwarded.erase(it);
                m_forwarded_until.erase(cookie);
                fn(ok);
            }
            return true;
        }
        case 'K':
        {
            node_frame::kafka_ask ask;
            if (!node_frame::decode_kafka_ask(body, ask))
                return false;
            const uint64_t cookie = ask.cookie;
            const uint32_t from = from_node;
            m_run.serve_for_node(std::move(ask.principal), ask.admin, node_frame::address_of(ask.address), std::move(ask.frame),
                                 [this, from, cookie](bool ok, std::string_view answer) {
                                     m_links.send(from, 'k', node_frame::encode_answer(cookie, answer_after(), ok ? answer : std::string_view()));
                                 });
            return true;
        }
        case 'V':
        {
            uint64_t cookie = 0;
            std::string payload;
            if (!node_frame::decode_cookie_bytes(body, node_frame::payload_cap, cookie, payload))
                return false;
            const uint32_t from = from_node;
            m_run.run_verb_local(std::move(payload), [this, from, cookie](bool, std::string_view answer) {
                m_links.send(from, 'v', node_frame::encode_answer(cookie, answer_after(), answer));
            });
            return true;
        }
        case 'v':
        case 'k':
        {
            uint64_t cookie = 0, after = 0;
            std::string answer;
            if (!node_frame::decode_answer(body, cookie, after, answer))
                return false;
            if (auto it = m_asked.find(cookie); it != m_asked.end())
            {
                auto fn = std::move(it->second);
                m_asked.erase(it);
                m_asked_until.erase(cookie);
                m_asked_of.erase(cookie);
                when_applied(after, [fn = std::move(fn), answer = std::move(answer)] { fn(!answer.empty(), answer); });
            }
            return true;
        }
        default:
            return m_run.on_node_frame(from_node, tag, body);
    }
}

void stream_cluster::on_raft_send(const raft::message& m)
{
    m_links.send(static_cast<uint32_t>(m.to - 1), 'R', raft::wire::encode(m));
}

void stream_cluster::applied(const std::shared_ptr<const raft::snapshot>& restore, const std::vector<raft::entry>& committed)
{
    if (restore && on_snapshot)
        on_snapshot(decode_snapshot(restore->data));
    for (const auto& e : committed)
    {
        if (e.type == raft::entry_type::normal && !e.data.empty() && on_record)
            on_record(e.data);
        if (auto it = m_waiting.find(e.index); it != m_waiting.end())
        {
            auto fn = std::move(it->second);
            m_waiting.erase(it);
            fn(true);
        }
    }
    release_applied(applied_index(), 0);
}

uint64_t stream_cluster::answer_after() const
{
    // The leader's log as far as it is written: whatever the question changed is in it, the rest at most a moment more.
    return is_leader() ? m_group.core().last_index() : 0;
}

void stream_cluster::when_applied(uint64_t index, std::function<void()> fn)
{
    if (index <= applied_index() || !m_group.is_open() || m_stopped)
        return fn();
    m_after_applied.emplace(index, std::make_pair(socketley::wall::now_ms_coarse() + 3000, std::move(fn)));
}

void stream_cluster::release_applied(uint64_t index, int64_t due_ms)
{
    std::vector<std::function<void()>> now;
    for (auto it = m_after_applied.begin(); it != m_after_applied.end();)
    {
        if (it->first <= index || it->second.first <= due_ms)
        {
            now.push_back(std::move(it->second.second));
            it = m_after_applied.erase(it);
        }
        else
            ++it;
    }
    for (auto& fn : now)
        fn();
}

void stream_cluster::tick(int64_t now_ms)
{
    if (m_stopped)
        return;
    m_links.tick();
    // One tick however long the loop was away: ticks it missed while blocked would count its own stall against the
    // peers, whose messages are still unread, and a leader would step down for it.
    if (now_ms - m_last_tick_ms >= tick_ms)
    {
        const bool stalled = m_last_tick_ms > 0 && now_ms - m_last_tick_ms >= 2 * tick_ms;
        m_last_tick_ms = stalled || m_last_tick_ms == 0 ? now_ms : m_last_tick_ms + tick_ms;
        // The answers Raft counts as a quorum after a stall are the ones from before it, until its next check of the
        // quorum clears them: a leader paused while another was elected would renew its own lease on them.
        if (stalled)
            m_quorum_fresh_ms = now_ms + (m_opts.election_ticks + 1) * tick_ms;
        m_group.tick();
        if (m_group.is_open() && m_group.core().quorum_active() && m_last_tick_ms >= m_quorum_fresh_ms)
            m_quorum_seen_ms = m_last_tick_ms;
    }
    // An answer held for the controller's log that has not come this far in 3 s (this node cut off): given as it is.
    if (!m_after_applied.empty())
        release_applied(applied_index(), now_ms);
    // A record handed to the leader whose verdict did not come back in 3 s (the leader gone, its link dropped):
    // answered as not committed, so its asker asks again rather than waiting for good.
    fail_forwarded(now_ms);
    // Questions to a controller's leader that leads no more: answered now, their asker asking the one that does.
    if (!m_asked_of.empty())
    {
        const raft::node_id now_leader = m_group.is_open() ? m_group.core().leader() : raft::no_node;
        std::vector<std::function<void(bool, std::string_view)>> moved;
        for (auto it = m_asked_of.begin(); it != m_asked_of.end();)
        {
            auto a = m_asked.find(it->first);
            if (a == m_asked.end())
            {
                it = m_asked_of.erase(it);
                continue;
            }
            if (it->second == now_leader)
            {
                ++it;
                continue;
            }
            moved.push_back(std::move(a->second));
            m_asked.erase(a);
            m_asked_until.erase(it->first);
            it = m_asked_of.erase(it);
        }
        for (auto& fn : moved)
            fn(false, "error: the cluster's controller changed its leader while it was asked; ask again");
    }
    // Questions no answer came back to within their time, given up.
    for (auto it = m_asked_until.begin(); it != m_asked_until.end();)
    {
        if (it->second > now_ms)
        {
            ++it;
            continue;
        }
        const uint64_t cookie = it->first;
        it = m_asked_until.erase(it);
        if (auto a = m_asked.find(cookie); a != m_asked.end())
        {
            auto fn = std::move(a->second);
            m_asked.erase(a);
            fn(false, "error: the node asked did not answer within 30 s");
        }
    }
    if (now_ms - m_last_reconcile_ms >= 1000)
    {
        m_last_reconcile_ms = now_ms;
        reconcile();
    }
}

bool stream_cluster::reload(const nodes_config& file, std::string& why)
{
    if (file.self != m_nodes.self)
        return why = "the nodes file names " + file.self + " self now, and this node is " + m_nodes.self, false;
    if (file.secret != m_nodes.secret || file.key_name != m_nodes.key_name)
        return why = "the nodes file's key changed, which every node must take at once: restart them with it", false;
    if (file.nodes.size() < m_nodes.nodes.size())
        return why = "a node's line is gone; a node leaves by `nodes drain` and `nodes remove`, its line staying so the "
                     "nodes after it keep their numbers", false;
    for (size_t i = 0; i < m_nodes.nodes.size(); ++i)
    {
        const cluster_node& a = m_nodes.nodes[i];
        const cluster_node& b = file.nodes[i];
        if (a.name != b.name || a.client_host != b.client_host || a.client_port != b.client_port ||
            a.node_host != b.node_host || a.node_port != b.node_port || a.ca != b.ca)
            return why = "the line of node " + a.name + " changed; only lines after the last may be added, and a "
                         "node's addresses change by a restart", false;
    }
    if (file.voters.empty())
        return why = "the nodes file names no voter", false;
    if (!m_links.add_nodes(file, why))
        return false;
    const size_t added = file.nodes.size() - m_nodes.nodes.size();
    m_nodes = file;
    m_self = m_nodes.self_node();
    LOG_INFO(("stream " + std::string(m_run.m_owner.get_name()) + ": the nodes file was read again: " +
              std::to_string(added) + " node(s) added, voters " + [&] {
                  std::string v;
                  for (const auto& x : m_nodes.voters)
                      v += (v.empty() ? "" : ",") + x;
                  return v;
              }()).c_str());
    return true;
}

void stream_cluster::reconcile()
{
    if (!m_group.is_open() || m_stopped)
        return;
    auto& core = m_group.core();
    if (core.current_role() != raft::role::leader || core.transferee() != raft::no_node)
        return;
    std::vector<raft::node_id> voters, learners;
    for (const auto& n : m_nodes.nodes)
        if (!m_run.node_removed(n.number))
            (m_nodes.is_voter(n.name) ? voters : learners).push_back(raft_id(n.number));
    // A controller is never left without a voter.
    if (voters.empty())
        return;
    const auto in = [](const std::vector<raft::node_id>& v, raft::node_id id) {
        return std::find(v.begin(), v.end(), id) != v.end();
    };
    // Caught up: its link up and its log within 64 entries of the leader's, having taken at least one, so a node
    // whose process is not running is never made a voter on a young log.
    const auto caught_up = [&](raft::node_id id) {
        if (id == core.id())
            return true;
        return m_links.up(static_cast<uint32_t>(id - 1)) && core.match_index(id) > 0 && core.match_index(id) + 64 >= core.last_index();
    };
    const auto said = [&](const std::string& what, raft::proposal p) {
        if (p.status == raft::propose_status::ok)
            LOG_INFO(("stream " + std::string(m_run.m_owner.get_name()) + ": controller: " + what).c_str());
    };
    // 1. A node of the file not yet a member joins as a learner, sent the log or a snapshot by this leader.
    for (const auto id : voters)
        if (!core.is_member(id))
            return said("node " + std::to_string(id - 1) + " joins as a learner", m_group.propose_add_learner(id));
    for (const auto id : learners)
        if (!core.is_member(id))
            return said("node " + std::to_string(id - 1) + " joins as a learner", m_group.propose_add_learner(id));
    // 2. A learner the file makes a voter votes once it has caught up.
    for (const auto id : voters)
        if (core.is_learner(id) && caught_up(id))
            return said("node " + std::to_string(id - 1) + " votes", m_group.propose_add(id));
    // 3. A voter the file no longer makes one leaves the voters (and comes back a learner by 1); this leader hands
    // its leadership to a voter that stays first.
    for (const auto id : std::vector<raft::node_id>(core.voters()))
        if (!in(voters, id))
        {
            if (id == core.id())
            {
                for (const auto to : voters)
                    if (core.is_voter(to) && caught_up(to))
                    {
                        if (m_group.transfer_leadership(to))
                            LOG_INFO(("stream " + std::string(m_run.m_owner.get_name()) + ": controller: handed to node " +
                                      std::to_string(to - 1) + ", this node no longer votes").c_str());
                        return;
                    }
                return;
            }
            if (core.voters().size() <= 1)
                return;
            return said("node " + std::to_string(id - 1) + " no longer votes", m_group.propose_remove(id));
        }
    // 4. A removed node is no member.
    for (const auto id : std::vector<raft::node_id>(core.learners()))
        if (!in(voters, id) && !in(learners, id))
            return said("node " + std::to_string(id - 1) + " leaves", m_group.propose_remove(id));
}

std::string stream_cluster::membership_line() const
{
    if (!m_group.is_open())
        return {};
    std::string v, l;
    for (const auto id : m_group.core().voters())
        v += (v.empty() ? "" : ",") + std::to_string(id - 1);
    for (const auto id : m_group.core().learners())
        l += (l.empty() ? "" : ",") + std::to_string(id - 1);
    return "voters " + (v.empty() ? std::string("-") : v) + " learners " + (l.empty() ? std::string("-") : l);
}

void stream_cluster::fail_forwarded(int64_t due_ms)
{
    std::vector<std::function<void(bool)>> due;
    for (auto it = m_forwarded_until.begin(); it != m_forwarded_until.end();)
    {
        if (it->second > due_ms)
        {
            ++it;
            continue;
        }
        if (auto f = m_forwarded.find(it->first); f != m_forwarded.end())
        {
            due.push_back(std::move(f->second));
            m_forwarded.erase(f);
        }
        it = m_forwarded_until.erase(it);
    }
    for (auto& fn : due)
        fn(false);
}

void stream_cluster::propose(std::string record, std::function<void(bool)> done)
{
    if (m_stopped || !m_group.is_open())
        return done(false);
    if (is_leader())
    {
        if (vet && !vet(record))
            return done(false);
        const raft::proposal p = m_group.propose(std::move(record));
        if (p.status != raft::propose_status::ok)
            return done(false);
        m_waiting[p.index] = std::move(done);
        return;
    }
    const raft::node_id leader = m_group.core().leader();
    const uint64_t cookie = m_next_cookie++;
    if (leader == raft::no_node ||
        !m_links.send(static_cast<uint32_t>(leader - 1), 'P', node_frame::encode_cookie_bytes(cookie, record)))
        return done(false);
    m_forwarded[cookie] = std::move(done);
    m_forwarded_until[cookie] = socketley::wall::now_ms_coarse() + 3000;
}

bool stream_cluster::is_leader() const
{
    return m_group.is_open() && m_group.core().current_role() == raft::role::leader;
}

bool stream_cluster::hand_over()
{
    if (!is_leader())
        return false;
    const raft::node& core = m_group.core();
    if (core.transferee() != raft::no_node)
        return true;
    raft::node_id best = raft::no_node;
    for (const raft::node_id v : core.voters())
        if (v != core.id() && m_links.up(static_cast<uint32_t>(v - 1)) &&
            (best == raft::no_node || core.match_index(v) > core.match_index(best)))
            best = v;
    return best != raft::no_node && m_group.transfer_leadership(best);
}

uint64_t stream_cluster::commit_index() const
{
    return m_group.is_open() ? m_group.core().commit_index() : 0;
}

uint64_t stream_cluster::applied_index() const
{
    return m_group.is_open() ? m_group.applied() : 0;
}

bool stream_cluster::has_quorum() const
{
    // Seen within an election timeout and a half: Raft clears what it has heard at each timeout and hears it again a
    // heartbeat later, so the moment of one look may fall between the two, at the same phase every time.
    return m_group.is_open() && m_group.core().current_role() == raft::role::leader && m_quorum_seen_ms > 0 &&
           m_last_tick_ms - m_quorum_seen_ms <= 1500;
}

int32_t stream_cluster::controller_broker() const
{
    if (!m_group.is_open())
        return -1;
    const raft::node_id leader = m_group.core().leader();
    return leader == raft::no_node ? -1 : broker_of(static_cast<uint32_t>(leader - 1), 0);
}

void stream_cluster::ask_controller_verb(std::string payload, std::function<void(bool, std::string_view)> done)
{
    const raft::node_id leader = m_group.is_open() ? m_group.core().leader() : raft::no_node;
    // A leader whose link is down is not asked: a learner keeps a gone leader as its leader (it never times out), and
    // the question would wait out its 30 s for nobody.
    if (leader == raft::no_node || !m_links.up(static_cast<uint32_t>(leader - 1)))
        return done(false, "error: no node leads the cluster's controller now; ask again");
    const uint64_t cookie = m_next_cookie++;
    asked(cookie, std::move(done));
    m_asked_of[cookie] = leader;
    m_links.send(static_cast<uint32_t>(leader - 1), 'V', node_frame::encode_cookie_bytes(cookie, payload));
}

void stream_cluster::asked(uint64_t cookie, std::function<void(bool, std::string_view)> done)
{
    m_asked[cookie] = std::move(done);
    m_asked_until[cookie] = socketley::wall::now_ms_coarse() + 30000;
}

void stream_cluster::ask_node_verb(uint32_t node, std::string payload, std::function<void(bool, std::string_view)> done)
{
    // Asked over a link that is up, or not at all: one still dialling may never come up to answer.
    if (!m_links.up(node))
        return done(false, "error: no link up to node " + std::to_string(node));
    const uint64_t cookie = m_next_cookie++;
    asked(cookie, std::move(done));
    m_links.send(node, 'V', node_frame::encode_cookie_bytes(cookie, payload));
}

bool stream_cluster::send_to(uint32_t node, char tag, std::string_view body)
{
    return m_links.send(node, tag, body);
}

void stream_cluster::ask_controller(const kconn& from, std::string frame, std::function<void(bool, std::string_view)> done)
{
    const raft::node_id leader = m_group.is_open() ? m_group.core().leader() : raft::no_node;
    const uint64_t cookie = m_next_cookie++;
    if (leader == raft::no_node ||
        !m_links.send(static_cast<uint32_t>(leader - 1), 'K',
                      node_frame::encode_kafka_ask(cookie, stream_run::with_groups(from.principal, from.groups),
                                                   from.admin || from.idp_admin, node_frame::address_bytes(from.peer), frame)))
        return done(false, {});
    asked(cookie, std::move(done));
}

uint64_t stream_cluster::links_up() const
{
    return m_links.links_up();
}

bool stream_cluster::promote(const nodes_config& file, std::string& why)
{
    if (!m_group.is_open())
        return why = "the controller is not open", false;
    const raft::node_id me = raft_id(m_self->number);
    if (m_group.core().is_voter(me))
        return why = "this node already votes for the controller", false;
    if (file.voters != std::vector<std::string>{m_self->name})
        return why = "the nodes file must name this node the only voter first (a line `voters " + m_self->name +
                     "`), so a restart keeps it one", false;
    // A learner never times its leader out (only a voter campaigns), so the leader it knows stays known after that
    // node is gone: gone is its link down, which a voter that still runs never lets be for long.
    if (const raft::node_id leader = m_group.core().leader(); leader != raft::no_node)
    {
        if (m_links.up(static_cast<uint32_t>(leader - 1)))
            return why = "node " + std::to_string(leader - 1) + " leads the controller; promote only when it is gone",
                   false;
    }
    std::vector<raft::node_id> learners;
    for (const auto& n : m_nodes.nodes)
        if (n.number != m_self->number)
            learners.push_back(raft_id(n.number));
    if (!m_group.refound(m_loop, m_dir, m_opts, {me}, std::move(learners),
                         encode_snapshot(records_now ? records_now() : std::vector<std::string>{}), why))
        return false;
    m_nodes.voters = file.voters;
    LOG_WARN(("stream: node " + m_self->name + " was promoted to the controller's only voter at term " +
              std::to_string(m_group.core().term()) + "; the old controller state stays beside " + m_dir).c_str());
    return true;
}

stream_cluster::quorum_state stream_cluster::quorum() const
{
    quorum_state q;
    if (!m_group.is_open())
        return q;
    const auto& core = m_group.core();
    q.leader = core.leader() == raft::no_node ? -1 : broker_of(static_cast<uint32_t>(core.leader() - 1), 0);
    q.term = core.term();
    q.commit = core.commit_index();
    const bool leads = core.current_role() == raft::role::leader;
    for (const auto& n : m_nodes.nodes)
    {
        const raft::node_id id = raft_id(n.number);
        if (!core.is_member(id))
            continue;
        // A member's log end is the leader's to know; elsewhere only this node's own.
        int64_t end = -1;
        if (n.number == m_self->number)
            end = static_cast<int64_t>(core.last_index());
        else if (leads)
            end = static_cast<int64_t>(core.match_index(id));
        q.members.push_back({broker_of(n.number, 0), core.is_voter(id), end, -1, -1});
    }
    return q;
}

std::string stream_cluster::describe_nodes() const
{
    const raft::node_id leader = m_group.is_open() ? m_group.core().leader() : raft::no_node;
    std::string out;
    for (const auto& n : m_nodes.nodes)
    {
        const raft::node_id id = raft_id(n.number);
        const bool voter = m_group.is_open() ? m_group.core().is_voter(id) : m_nodes.is_voter(n.name);
        std::string link = "self";
        if (n.number != m_self->number)
        {
            link = m_links.up(n.number) ? "up" : "down";
        }
        const bool member = !m_group.is_open() || m_group.core().is_member(id);
        const std::string state = m_run.node_state(n.number);
        out += n.name + "\t" + std::to_string(n.number) + "\t" + n.client_host + ":" + std::to_string(n.client_port) +
               "\t" + n.node_host + ":" + std::to_string(n.node_port) + "\t" + (n.rack.empty() ? "-" : n.rack) + "\t" +
               (voter ? "voter" : member ? "learner" : "-") + "\t" + link + "\t" + (leader == id ? "controller" : "-") +
               "\t" + (state.empty() ? "serving" : state) + "\n";
    }
    return out;
}

uint64_t stream_cluster::raft_term() const
{
    return m_group.is_open() ? m_group.core().term() : 0;
}

std::string stream_cluster::encode_snapshot(const std::vector<std::string>& records)
{
    socketley::bytes::writer w;
    w.u32(static_cast<uint32_t>(records.size()));
    for (const auto& r : records)
        w.bytes(r);
    return w.take();
}

std::vector<std::string> stream_cluster::decode_snapshot(std::string_view data)
{
    std::vector<std::string> out;
    socketley::bytes::reader r(data);
    uint32_t n = 0;
    if (!r.u32(n))
        return out;
    for (uint32_t i = 0; i < n; ++i)
    {
        std::string rec;
        if (!r.bytes(rec, 16u << 20))
            break;
        out.push_back(std::move(rec));
    }
    return out;
}

}   // namespace socketley::stream
