#include "metrics_run.h"
#include "metrics_otlp.h"
#include "metrics_push.h"
#include "metrics_syslog.h"
#include "../../shared/net/bind_address.h"
#include "../../shared/persist/paths.h"
#include "../../shared/persist/private_dir.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstring>

#include "metrics_instance.h"
#include "metrics_remote.h"
#include "metrics_text.h"
#include "../../shared/crypto/mac.h"
#include "../../shared/crypto/tls_context.h"
#include "../../shared/http/http_framing.h"
#include "../../shared/http/request_head.h"
#include "../../shared/http/status.h"
#include "../../shared/http/url.h"
#include "../../shared/ipc/worker_protocol.h"
#include "../../shared/json/json_escape.h"
#include "../../shared/persist/read_file.h"
#include "../../shared/runtime/runtime_manager.h"
#include "../../shared/net/udp_gso.h"
#include "../../shared/util/base64.h"
#include "../../shared/util/logging.h"
#include "../../shared/util/wall_clock.h"

namespace socketley::metrics
{

namespace
{

constexpr int64_t idle_secs = 120;
constexpr size_t  max_head  = 16 * 1024;
constexpr size_t  max_body  = 1u << 20;
// A remote_write batch, which a Prometheus sends compressed and a few MiB at most.
constexpr size_t  max_write = 16u << 20;
constexpr size_t  max_conns = 256;
// The longest the timer sleeps, so idle connections are swept and a file changed is seen.
constexpr int64_t max_sleep_ms = 60'000;
// How often a scrape in flight is looked at for its timeout and a stalled connection.
constexpr int64_t watch_ms = 1000;
// How often the connections are looked at while there are any, for a request that takes too long to arrive.
constexpr int64_t conn_watch_ms = 5000;
// How often --rules is looked at for a change.
constexpr int64_t rules_check_ms = 10'000;

// StatsD's datagrams taken in one recvmmsg past the armed receive, each up to the 64 KiB GRO may join, and how many
// such batches a wakeup takes before the loop has its turn.
constexpr unsigned statsd_batch_n = 32;
constexpr size_t   statsd_buf = 65536;
constexpr int      statsd_rounds = 32;
// What the kernel may queue for StatsD's port before it drops, where net.core.rmem_max lets it.
constexpr int      statsd_rcvbuf = 4 << 20;

// The first time after `now` that is a whole multiple of `every`.
int64_t aligned_after(int64_t now, int64_t every)
{
    return (now / every + 1) * every;
}

}   // namespace

bool api_params::get(std::string_view name, std::string_view& out) const
{
    for (const auto& [k, v] : kv)
        if (k == name)
        {
            out = v;
            return true;
        }
    return false;
}

void api_params::all(std::string_view name, std::vector<std::string_view>& out) const
{
    for (const auto& [k, v] : kv)
        if (k == name)
            out.push_back(v);
}

bool api_params::add_form(std::string_view form)
{
    bool ok = true;
    socketley::http::for_each_pair(form, [&](std::string_view k, std::string_view v) {
        std::string dk, dv;
        if (!socketley::http::percent_decode(k, dk, true) || !socketley::http::percent_decode(v, dv, true))
        {
            ok = false;
            return;
        }
        kv.emplace_back(std::move(dk), std::move(dv));
    });
    return ok;
}

// recvmmsg's headers point at the same buffers for good; a receive rewrites only the lengths and flags of those it
// filled, which are put back before the next.
struct metrics_run::statsd_batch
{
    mmsghdr hdr[statsd_batch_n]{};
    iovec iov[statsd_batch_n]{};
    sockaddr_storage from[statsd_batch_n]{};
    alignas(cmsghdr) char ctrl[statsd_batch_n][socketley::net::udp_gso::segment_space]{};
    // Not zeroed, so the pages a quiet port never fills are never resident.
    std::unique_ptr<uint8_t[]> bufs{std::make_unique_for_overwrite<uint8_t[]>(statsd_batch_n * statsd_buf)};
    unsigned used{statsd_batch_n};

    statsd_batch()
    {
        for (unsigned i = 0; i < statsd_batch_n; ++i)
        {
            iov[i] = {bufs.get() + i * statsd_buf, statsd_buf};
            msghdr& h = hdr[i].msg_hdr;
            h.msg_name = &from[i];
            h.msg_iov = &iov[i];
            h.msg_iovlen = 1;
            h.msg_control = ctrl[i];
        }
    }
};

metrics_run::metrics_run(metrics_instance& owner, event_loop& loop)
    : m_owner(owner), m_loop(loop), m_io(loop, this), m_http(loop, this, owner, *this, max_conns), m_engine(m_store),
      m_local(m_store), m_scrape(loop, m_io, m_resolver, m_store, std::string(owner.get_name())),
      m_archive(loop, m_io, m_resolver, std::string(owner.get_name()))
{
}

metrics_run::~metrics_run()
{
    // Before m_udp, declared after it, goes: its syslog ports are retired into that set.
    m_collect.reset();
    end_sliced();
    m_scrape.stop();
    m_archive.stop();
    m_resolver.stop();
    m_loop.deregister_owner(this);
}

bool metrics_run::start(std::string& why)
{
    // A client barred for wrong keys is told to the runtime's --shield.
    m_wrong_keys.reports_to(m_owner.shield_link());
    m_every_ms = static_cast<int64_t>(m_owner.get_every()) * 1000;
    m_engine.limits().timeout_ms = static_cast<int64_t>(m_owner.get_query_timeout()) * 1000;
    store_config cfg;
    cfg.keep_raw = static_cast<int64_t>(m_owner.get_keep()) * 1000;
    std::vector<std::pair<int64_t, int64_t>> tiers;
    if (!parse_downsample(m_owner.get_downsample(), tiers, why))
        return false;
    cfg.tiers.clear();
    for (const auto& [step, keep] : tiers)
        cfg.tiers.push_back({step, keep});
    cfg.max_series = m_owner.get_max_series();
    cfg.durable = m_owner.get_durable();
    const std::string dir = metrics_data_dir(m_owner.get_name());
    // <state>/metrics/ is shared by every metrics runtime and made by the first.
    if (const std::string parent = dir.substr(0, dir.rfind('/')); !socketley::private_dir(parent, true))
        return why = parent + " is not a directory of this user's alone", false;
    if (!m_store.open(dir, cfg, why))
        return false;
    m_opened = true;

    if (const std::string keys(m_owner.get_keys_path()); !keys.empty())
    {
        m_keys.set_path(keys);
        if (!m_keys.refresh([](auto& out, std::string_view text, std::string& w) {
                return socketley::parse_service_keys(text, 16, out, w);
            }, why))
            return false;
    }
    m_idp.configure(m_owner.get_idp(), m_owner.get_idp_audience());
    if (!m_resolver.attach(m_io))
        m_resolver.stop();
    if (const std::string path(m_owner.get_scrape_path()); !path.empty() && !m_scrape.configure(path, m_every_ms, why))
        return false;
    char host[256] = {};
    if (::gethostname(host, sizeof host - 1) == 0)
        m_host = host;
    m_rules = std::make_unique<rule_engine>(m_store, rule_hooks{
        [this](const label_set& ls) { return m_store.get_or_create(ls); },
        [this](uint32_t id, int64_t t, double v) {
            if (is_stale(v))
                m_store.mark_stale(id, t);
            else
                m_store.append(id, t, v);
        },
        [this](const alert_event& e) { on_alert(e); }});
    // A rules file that does not read is said and the built-in rules run, so a typo does not stop the monitoring.
    if (std::string bad; !load_rules(bad))
    {
        LOG_ERROR(("metrics " + std::string(m_owner.get_name()) + ": " + bad + "; the built-in rules run until it reads")
                      .c_str());
        if (!m_rules->load({}, {}, why))
            return false;
    }
    if (const std::string url(m_owner.get_archive()); !url.empty())
    {
        if (!m_archive.configure(url, std::string(m_owner.get_archive_credentials()), dir, why))
            return false;
        m_archive_due = 0;
    }
    if (m_owner.get_logs())
    {
        // The machine's resolvers' query logs read beside its own lines, as job="socketley-dns".
        m_logs.follow_dns((socketley_paths::resolve().state_dir / "dns").string());
        if (!m_logs.open(dir + "/logs", static_cast<int64_t>(m_owner.get_logs_keep()) * 1000, why))
            return false;
        m_local.keep_logs(&m_logs);
    }
    if (m_owner.get_tls())
    {
        m_tls = std::make_unique<tls_context>();
        if (!m_tls->init_server(m_owner.get_cert_path(), m_owner.get_key_path(), m_owner.get_ca_path()))
            return why = "--tls: the certificate or key could not be loaded", false;
        m_tls->check_names(m_owner.name_gate());
        // HTTPS on its port, the answers' records sealed by the kernel once one is large, as sql's and nfs' are.
        m_http.use_tls(m_tls.get());
        m_http.use_kernel_tls(64u << 10);
    }
    if (!collect(why))
        return false;
    m_rules->persist_at(dir + "/alerts", wall::now_ms_coarse());

    // Loopback unless --bind names another address, which config_refusal() lets through only behind --keys or --idp.
    m_http.bound_requests();
    if (!m_http.listen_tcp(m_owner.get_bind_address(), m_owner.effective_port(), false, /*loopback=*/true, why))
        return false;
    if (m_owner.get_statsd() != 0 && !start_statsd(why))
        return false;
    m_loop.register_owner(this);
    m_http.start_accepting();
    for (auto* p : {m_statsd_port.get(), m_statsd_port6.get()})
        if (p && !m_udp.arm(*p))
            return why = "the ring took no receive for --statsd's port", false;

    const int64_t now = wall::now_ms_coarse();
    m_started_ms = now;
    m_store_due = m_store.tick(now);
    if (m_owner.get_local())
    {
        // A first look at once, so a runtime just started answers with this daemon's series rather than nothing.
        pull_local(now, true, now);
        m_local_next = aligned_after(now, m_every_ms);
    }
    else
        m_local_next = INT64_MAX;
    if (m_statsd)
        m_statsd_next = aligned_after(now, m_every_ms);
    arm_tick();
    LOG_INFO(("metrics " + std::string(m_owner.get_name()) + ": " + std::to_string(m_store.stats().series) +
              " series, " + (m_owner.get_local() ? "this daemon every " + std::to_string(m_owner.get_every()) + "s"
                                                 : std::string("no local feed")) +
              ", " + std::to_string(m_scrape.size()) + " target(s)" +
              (m_statsd ? ", StatsD on udp " + std::to_string(m_owner.get_statsd()) : std::string()))
                 .c_str());
    return true;
}

bool metrics_run::start_statsd(std::string& why)
{
    // Where the API listens (listen_dual): IPv4 and IPv6 loopback, or --bind's address of either family, a mesh
    // node's IPv6 one beside its IPv4 one; a sender of StatsD reaches it without a key.
    const uint16_t port = m_owner.get_statsd();
    in6_addr mesh{};
    socketley::net::bind_plan plan;
    if (!socketley::net::plan_bind(m_owner.get_bind_address(), port, /*loopback=*/true,
                                   m_owner.bind_mesh_v6(mesh) ? &mesh : nullptr, plan))
        return why = "--bind " + std::string(m_owner.get_bind_address()) + " is no IP address", false;
    const std::string what = "--statsd " + std::to_string(port) + ": ";
    socketley::net::planned_udp got;
    std::string err;
    if (!socketley::net::open_udp_plan(plan, statsd_buf, [this](int fd) { m_owner.prepare_bind(fd); }, got, err))
        return why = what + err, false;
    if (plan.v6 && !got.v6)
        LOG_WARN(("metrics " + std::string(m_owner.get_name()) + ": " + what + "IPv6: " + got.v6_why +
                  "; StatsD over IPv4 alone")
                     .c_str());
    m_statsd_port = std::move(got.v4);
    m_statsd_port6 = std::move(got.v6);
    for (auto* p : {m_statsd_port.get(), m_statsd_port6.get()})
        if (p)
            statsd_ready(*p);
    m_statsd = std::make_unique<statsd_agg>(m_statsd_store);
    m_statsd_rx = std::make_unique<statsd_batch>();
    return true;
}

void metrics_run::statsd_ready(socketley::net::udp_port& p)
{
    if (::setsockopt(p.fd, SOL_SOCKET, SO_RCVBUF, &statsd_rcvbuf, sizeof statsd_rcvbuf) != 0) {}
    // Datagrams of one size from one sender come joined where the card can, and are cut apart again here.
    socketley::net::udp_gso::enable_gro(p.fd);
    p.ctrl.resize(socketley::net::udp_gso::segment_space);
    p.poll_first = true;
    p.got = [this](socketley::net::udp_port& q, std::string_view d) { statsd_got(q, d); };
}

void metrics_run::statsd_take(const sockaddr_storage& from, msghdr& m, uint8_t* data, size_t n)
{
    statsd_figures& fig = m_statsd->figures();
    if (const double rate = m_owner.get_rate_limit(); rate > 0)
        if (!m_statsd_rates.take(socketley::client_key::of(from), rate, std::max(rate, 1.0), socketley::rate_clock_ms()))
        {
            ++fig.limited;
            return;
        }
    socketley::net::udp_gso::each_datagram(m, data, n, [&](uint8_t* d, size_t len) {
        m_statsd->datagram(std::string_view(reinterpret_cast<const char*>(d), len));
    });
}

void metrics_run::statsd_got(socketley::net::udp_port& p, std::string_view first)
{
    statsd_take(p.from, p.msg, reinterpret_cast<uint8_t*>(p.buf.data()), first.size());
    // What else has come is taken now, many at a time, without the ring, as a dns runtime takes its queries.
    statsd_batch& b = *m_statsd_rx;
    for (int round = 0; round < statsd_rounds; ++round)
    {
        for (unsigned i = 0; i < b.used; ++i)
        {
            msghdr& h = b.hdr[i].msg_hdr;
            h.msg_namelen = sizeof b.from[i];
            h.msg_controllen = sizeof b.ctrl[i];
            h.msg_flags = 0;
        }
        b.used = 0;
        const int n = ::recvmmsg(p.fd, b.hdr, statsd_batch_n, MSG_DONTWAIT, nullptr);
        if (n <= 0)
            break;
        b.used = static_cast<unsigned>(n);
        for (int i = 0; i < n; ++i)
        {
            if (b.hdr[i].msg_hdr.msg_flags & MSG_TRUNC)
                ++m_statsd->figures().cut;
            else
                statsd_take(b.from[i], b.hdr[i].msg_hdr, b.bufs.get() + static_cast<size_t>(i) * statsd_buf,
                            b.hdr[i].msg_len);
        }
        // A batch that came short says the queue is drained for now; the armed receive brings the next.
        if (static_cast<unsigned>(n) < statsd_batch_n)
            break;
    }
}

bool metrics_run::collect(std::string& why)
{
    const auto& sources = m_scrape.log_sources();
    m_collect_gen = m_scrape.log_sources_gen();
    if (sources.empty() && !m_collect)
        return true;
    if (!sources.empty() && !m_owner.get_logs())
        return why = m_scrape.path() + ": line " + std::to_string(sources.front().line_no) + ": " +
                     sources.front().name + " is a log source, which needs --logs",
               false;
    if (!m_collect)
        m_collect = std::make_unique<log_collector>(m_loop, m_io, *this, m_owner, m_logs, m_udp, m_tls.get());
    return m_collect->configure(sources, why);
}

void metrics_run::stop()
{
    if (m_stopped)
        return;
    m_stopped = true;
    end_sliced();
    if (m_collect)
        m_collect->stop();
    m_scrape.stop();
    m_archive.stop();
    m_http.stop();
    // What StatsD added up since the last flush is written, so a stop loses none of it.
    if (m_statsd && m_opened)
        m_statsd->flush(std::max(wall::now_ms_coarse(), m_statsd_next - m_every_ms + 1));
    m_udp.retire(std::move(m_statsd_port));
    m_udp.retire(std::move(m_statsd_port6));
    if (m_rules)
        m_rules->flush(wall::now_ms_coarse());
    m_logs.close();
    if (m_tick_armed)
        if (!m_loop.submit_timeout_remove(&m_tick_req)) {}
    if (m_opened)
        m_store.stop();
    m_opened = false;
}

bool metrics_run::drained() const
{
    return m_loop.owner_drained(this) && m_scrape.drained() && m_udp.drained() &&
           (!m_collect || m_collect->drained());
}

void metrics_run::on_loop_turn()
{
    if (m_stopped)
        return;
    m_http.on_loop_turn();
    if (m_collect)
        m_collect->on_loop_turn();
}

void metrics_run::on_cqe(struct io_uring_cqe* cqe)
{
    auto* req = static_cast<io_request*>(io_uring_cqe_get_data(cqe));
    if (!req)
        return;
    if (file_io::owns_type(req->type))
    {
        m_io.on_cqe(cqe);
        return;
    }
    if (m_udp.on_cqe(req, cqe->res, m_stopped))
        return;
    if (req == &m_tick_req)
    {
        m_tick_armed = false;
        if (!m_stopped)
            tick();
        return;
    }
    if (m_collect && m_collect->on_cqe(req, cqe))
        return;
    m_http.on_cqe(req, cqe);
}

// ─── The tick ───────────────────────────────────────────────────────────────

void metrics_run::arm_tick()
{
    if (m_tick_armed || m_stopped)
        return;
    const int64_t now = wall::now_ms_coarse();
    int64_t at = std::min({m_local_next, m_statsd_next, m_scrape.next_due(), m_store_due, m_rules_due,
                           m_archive_due, now + max_sleep_ms});
    if (m_scrape.busy() || m_store.busy())
        at = std::min(at, now + watch_ms);
    if (!m_http.empty())
        at = std::min(at, now + conn_watch_ms);
    // A collector looks at its files each second, for what inotify did not say.
    if (m_collect && m_collect->size())
        at = std::min(at, now + 1000);
    const int64_t delay = std::max<int64_t>(at - now, 1);
    m_tick_at = at;
    m_tick_req = io_request{};
    m_tick_req.owner = this;
    m_tick_req.type = op_timeout;
    m_tick_ts = {delay / 1000, (delay % 1000) * 1000000};
    m_tick_armed = m_loop.submit_timeout(&m_tick_ts, &m_tick_req);
}

void metrics_run::tick()
{
    const int64_t now = wall::now_ms_coarse();
    ++m_c.ticks;
    // A timer is a millisecond or two early by the coarse clock, which is still the same tick.
    if (m_local_next <= now + 2)
    {
        const int64_t stamp = m_local_next;
        m_local_next = aligned_after(std::max(now, stamp), m_every_ms);
        pull_local(stamp, false, now);
    }
    if (m_statsd_next <= now + 2)
    {
        const int64_t stamp = m_statsd_next;
        m_statsd_next = aligned_after(std::max(now, stamp), m_every_ms);
        m_statsd->flush(stamp);
    }
    m_scrape.refresh(m_every_ms);
    if (m_scrape.log_sources_gen() != m_collect_gen)
    {
        if (std::string why; !collect(why))
            LOG_ERROR(("metrics " + std::string(m_owner.get_name()) + ": " + why + "; the log sources before go on")
                          .c_str());
        else
            LOG_INFO(("metrics " + std::string(m_owner.get_name()) + ": " + std::to_string(m_collect->size()) +
                      " log source(s) from " + m_scrape.path()).c_str());
    }
    if (m_collect)
        m_collect->tick(now);
    m_scrape.run_due(now);
    m_scrape.tick(now);
    if (m_store_due <= now + 2 || m_store.busy())
        m_store_due = m_store.tick(now);
    if (now - m_rules_checked >= rules_check_ms)
    {
        m_rules_checked = now;
        if (std::string why; !load_rules(why))
            LOG_WARN(("metrics " + std::string(m_owner.get_name()) + ": " + why + "; the rules before stay").c_str());
    }
    if (m_rules && m_rules_due <= now + 2)
    {
        m_rules_due = m_rules->eval(now);
        m_store.forget_labels();
    }
    if (const uint64_t blocks = m_store.block_count(); m_archive.enabled() && blocks != m_blocks_seen)
    {
        m_blocks_seen = blocks;
        m_archive.poke();
        m_archive_due = now;
    }
    if (m_archive_due <= now + 2)
        m_archive_due = m_archive.tick(now);
    if (m_logs.is_open())
    {
        m_logs.flush();
        if (now - m_logs_retained >= 3'600'000)
        {
            m_logs_retained = now;
            m_logs.retain(now);
        }
    }
    m_http.sweep(now / 1000, idle_secs);
    arm_tick();
}

namespace
{

// A WriteRequest's series into the store, each refused one counted rather than failing the rest.
struct write_into final : remote::write_sink
{
    static constexpr remote::series_bounds bounds{text_limits{}.max_labels, text_limits{}.max_name,
                                                  text_limits{}.max_line};
    store& st;
    label_set ls;
    uint64_t appended{0}, refused{0};
    explicit write_into(store& s) : st(s) {}

    void on_series(const remote::series& s) override
    {
        // Held to what a scraped line may carry: its labels, a name's length and the line's bytes, so one request of
        // its 32 MiB cannot make a series of any size, nor the series bound of any memory.
        if (!remote::series_fits(s, bounds))
        {
            refused += s.samples.size();
            return;
        }
        ls.clear();
        for (const auto& l : s.labels)
            if (!l.value.empty())
                ls.push_back({std::string(l.name), std::string(l.value)});
        std::sort(ls.begin(), ls.end(), [](const label& a, const label& b) { return a.name < b.name; });
        const uint32_t id = st.get_or_create(ls);
        if (id == no_series)
        {
            refused += s.samples.size();
            return;
        }
        for (const auto& x : s.samples)
            (st.append(id, x.timestamp_ms, x.value) ? appended : refused) += 1;
    }
    void on_metadata(const remote::metadata& m) override
    {
        static constexpr metric_type types[] = {metric_type::untyped, metric_type::counter, metric_type::gauge,
                                                metric_type::histogram, metric_type::histogram, metric_type::summary};
        st.set_meta(m.family, m.type < std::size(types) ? types[m.type] : metric_type::untyped, m.help);
    }
};

}   // namespace

bool metrics_run::receive(std::string_view body, std::string& why)
{
    write_into into(m_store);
    const remote::decode_result r = m_remote.decode_snappy(body, into);
    if (!r.ok)
        return why = std::string("not a remote_write request: ") + (r.error ? r.error : "it does not read"), false;
    m_c.received += into.appended;
    m_c.received_refused += into.refused;
    // Samples of a window long past are cut at the store's next look, which a sender of old ones should not wait for.
    m_store_due = std::min(m_store_due, wall::now_ms_coarse() + 1000);
    return true;
}

bool metrics_run::push(std::string_view body, bool json, std::string& why)
{
    push_counts n;
    const int64_t now = wall::now_ms_coarse();
    // A line from a clock far ahead, or older than the log keeps, would only sit in a file no query reaches as it should.
    const int64_t oldest = now - m_logs.keep_ms(), newest = now + 600'000;
    std::string last;
    uint32_t id = 0;
    uint64_t epoch = UINT64_MAX;
    uint64_t late = 0;
    if (!decode_loki_push(body, json, n, why, [&](std::string_view labels, int64_t ms, std::string_view line) {
            if (ms < oldest || ms > newest)
            {
                ++late;
                return;
            }
            if (labels != last || epoch != m_logs.stream_epoch())
            {
                last.assign(labels);
                id = m_logs.stream(labels);
                epoch = m_logs.stream_epoch();
            }
            m_logs.append_line(ms, id, log_no_level, line);
        }))
        return false;
    m_c.pushed += n.lines - late;
    m_c.push_refused += n.lines_refused + late;
    if (m_logs.flush_due())
        m_logs.flush();
    return true;
}

void metrics_run::otlp(uint64_t ticket, std::string_view payload)
{
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    const auto done = [&](std::string_view answer) { mgr->requests().complete_deferred(ticket, request_status::ok, answer); };
    if (!m_owner.get_receive())
        return done("error: the metrics runtime takes OTLP only with --receive");
    socketley::bytes::reader r(payload);
    uint32_t n = 0;
    if (!r.u32(n) || n > 64)
        return done("error: the labels do not read");
    otlp_labels extra;
    for (uint32_t i = 0; i < n; ++i)
    {
        std::string k, v;
        if (!r.bytes(k, 256) || !r.bytes(v, 1024))
            return done("error: the labels do not read");
        extra.emplace_back(std::move(k), std::move(v));
    }
    uint64_t appended = 0, refused = 0;
    label_set ls;
    std::string why;
    const bool ok = decode_otlp_metrics(r.rest(), extra,
                                        [&](const std::string& name, const otlp_labels& labels, int64_t ts, double v) {
                                            ls.clear();
                                            ls.push_back({"__name__", name});
                                            for (const auto& [k, val] : labels)
                                                if (!val.empty() && k != "__name__")
                                                    ls.push_back({k, val});
                                            std::sort(ls.begin(), ls.end(),
                                                      [](const label& a, const label& b) { return a.name < b.name; });
                                            ls.erase(std::unique(ls.begin(), ls.end(),
                                                                 [](const label& a, const label& b) { return a.name == b.name; }),
                                                     ls.end());
                                            // Held to what a scraped line may carry, as a remote_write's series is.
                                            if (!remote::labels_fit(ls, write_into::bounds))
                                            {
                                                ++refused;
                                                return;
                                            }
                                            const uint32_t id = m_store.get_or_create(ls);
                                            if (id == no_series)
                                            {
                                                ++refused;
                                                return;
                                            }
                                            (m_store.append(id, ts ? ts : wall::now_ms(), v) ? appended : refused) += 1;
                                        },
                                        why);
    m_c.received += appended;
    m_c.received_refused += refused;
    done(ok ? "ok" : "error: " + why);
}

std::string metrics_run::alert_json(const alert_event& e) const
{
    return "{\"id\":" + socketley::json::quote(e.id()) + ",\"level\":" + socketley::json::quote(e.severity) +
           ",\"runtime\":" + socketley::json::quote(label_value(e.labels, "name")) +
           ",\"title\":" + socketley::json::quote(e.annotation("summary")) +
           ",\"detail\":" + socketley::json::quote(e.annotation("description")) +
           ",\"since\":" + std::to_string((e.fired_at ? e.fired_at : e.active_at) / 1000) +
           ",\"source\":" + socketley::json::quote(m_owner.get_name()) + "}";
}

void metrics_run::dashboard_alerts(std::string& out) const
{
    // What the page lists: firing alerts nothing inhibits, critical first and the newest first within a level.
    std::vector<std::pair<std::pair<bool, int64_t>, std::string>> active;
    if (m_rules)
        m_rules->each_alert([&](const alert_event& e) {
            if (e.to == alert_state::firing && !e.inhibited)
                active.push_back({{e.severity != "critical", -e.fired_at}, alert_json(e)});
        });
    std::sort(active.begin(), active.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
    out += "{\"active\":[";
    for (size_t i = 0; i < active.size(); ++i)
        out += (i ? "," : "") + active[i].second;
    out += "],\"recent\":[";
    for (size_t i = m_recent.size(); i-- > 0;)
    {
        const auto& r = m_recent[i];
        out += i + 1 == m_recent.size() ? "{\"at\":" : ",{\"at\":";
        out += std::to_string(r.at) + ",\"raised\":" + (r.raised ? "true" : "false") + ",\"alert\":" + r.alert + "}";
    }
    out += "]}";
}

bool metrics_run::load_rules(std::string& why)
{
    const std::string path(m_owner.get_rules_path());
    std::optional<socketley::file_stamp> st;
    if (!path.empty())
        st = socketley::file_stamp::of(path);
    if ((m_rules->rule_count() > 0 && st == m_rules_stamp) || (m_rules_refused && st == m_rules_refused))
        return true;
    // A file that did not read is said once, not again until it changes.
    m_rules_refused = st;
    std::string text;
    if (!path.empty() && !socketley::read_file(path, text))
        return why = path + " does not read", false;
    if (!m_rules->load(text, path, why))
        return why = (path.empty() ? std::string("the built-in rules") : path) + ": " + why, false;
    m_rules_stamp = st;
    m_rules_refused.reset();
    m_rules_due = 0;
    return true;
}

void metrics_run::on_alert(const alert_event& e)
{
    if (!e.notify)
        return;
    const bool raised = e.to == alert_state::firing;
    // An alert over this daemon's series is said to be from this machine, one over a target's from the target.
    const std::string_view job = label_value(e.labels, "job");
    const std::string host = job.empty() || job == "socketley" ? m_host : std::string(job);
    const std::string id = e.id();
    const std::string a = alert_json(e);
    const std::string text = notification_text(e, host);
    std::string body = "{\"content\":" + socketley::json::quote(text) + ",\"text\":" + socketley::json::quote(text) +
                       ",\"state\":" + socketley::json::quote(raised ? "firing" : "resolved") +
                       ",\"host\":" + socketley::json::quote(host) + ",\"alert\":" + a + "}";
    std::string sub = "alerts/" + id;
    std::replace_if(sub.begin(), sub.end(), [](char c) { return c == '+' || c == '#'; }, '_');
    m_recent.push_back({wall::now_ms_coarse() / 1000, raised, a});
    if (m_recent.size() > max_recent)
        m_recent.pop_front();
    if (raised)
        LOG_WARN(("metrics " + std::string(m_owner.get_name()) + ": alert: " + text).c_str());
    else
        LOG_INFO(("metrics " + std::string(m_owner.get_name()) + ": alert resolved: " + text).c_str());
    const uint8_t to = notify_mask(m_owner.get_notify());
    if (to != 0 && !m_owner.send_to_daemon(worker_proto::frame(
                       worker_proto::frame_type::alert_note,
                       worker_proto::encode_alert_note(to, sub, raised ? a : std::string(), body))))
        LOG_WARN(("metrics " + std::string(m_owner.get_name()) + ": the daemon did not take an alert's notification").c_str());
}

void metrics_run::pull_local(int64_t stamp, bool extra, int64_t now)
{
    const std::string frame = m_local.pull(stamp, extra, now);
    if (frame.empty())
    {
        if (extra)
            m_extra_owed = true;
        return;
    }
    if (!m_owner.send_to_daemon(frame))
        m_local.refused(stamp);
}

void metrics_run::on_series_feed(std::string_view payload)
{
    if (m_stopped)
        return;
    m_local.on_feed(payload);
    if (m_extra_owed)
    {
        m_extra_owed = false;
        const int64_t now = wall::now_ms_coarse();
        // Asked only away from the next tick, which would carry the change a moment later anyway.
        if (m_local_next - now > 50)
            pull_local(now, true, now);
    }
}

void metrics_run::on_runtime_map(std::string_view payload)
{
    if (m_stopped || !m_owner.get_local() || !m_local.runtimes_changed(payload))
        return;
    const int64_t now = wall::now_ms_coarse();
    // A runtime that came, went or changed state is in the store now, not at the next tick.
    if (m_local_next - now > 50)
        pull_local(now, true, now);
}

// ─── Connections ────────────────────────────────────────────────────────────

namespace
{

// A journal upload under way on a connection: its body's framing and the reader its bytes go through.
struct journal_upload
{
    bool chunked{false};
    uint64_t left{0};
    http_chunked_decoder dec;
    journal_export_reader reader;
};

struct api_conn final : socketley::http::server_conn
{
    std::unique_ptr<journal_upload> upload;
};

}   // namespace

std::shared_ptr<socketley::http::server_conn> metrics_run::make_conn()
{
    return std::make_shared_for_overwrite<api_conn>();
}

void metrics_run::accepted(const std::shared_ptr<socketley::http::server_conn>&)
{
    // The first connection after a quiet spell is looked at as soon as the rest, so the timer's long sleep ends here.
    if (m_tick_armed && m_tick_at > wall::now_ms_coarse() + conn_watch_ms && m_loop.submit_cancel_request(&m_tick_req))
        m_tick_at = 0;
}

void metrics_run::serve(const std::shared_ptr<socketley::http::server_conn>& c)
{
    auto& a = static_cast<api_conn&>(*c);
    while (socketley::http::conn_server::takes_more(*c))
    {
        if (a.upload)
        {
            if (!upload_more(c))
                break;
            continue;
        }
        if (const int u = start_upload(c); u >= 0)
        {
            if (u == 0)
                break;
            continue;
        }
        request rq;
        int refusal = 400;
        int r = take_request(c, rq, refusal);
        if (r == 0)
            break;
        // --rate-limit and --global-rate-limit, asked of each whole request and answered 429.
        if (r > 0 && !m_owner.admit_request(c->peer))
        {
            r = -1;
            refusal = 429;
        }
        if (r < 0)
        {
            c->keep_alive = false;
            respond(*c, refusal, "application/json",
                    refusal == 429 ? R"({"status":"error","errorType":"unavailable","error":"rate limited"})"
                                   : R"({"status":"error","errorType":"bad_data","error":"the request could not be read"})");
            break;
        }
        runtime_instance::stat_add(m_owner.m_stat_total_messages, 1);
        handle(c, rq);
    }
}

int metrics_run::start_upload(const std::shared_ptr<socketley::http::server_conn>& c)
{
    const std::string_view in = c->in.view();
    constexpr std::string_view line = "POST /upload";
    if (in.size() <= line.size())
        return line.starts_with(in) ? 0 : -1;
    if (!in.starts_with(line) || (in[line.size()] != ' ' && in[line.size()] != '?'))
        return -1;
    const size_t end = in.find("\r\n\r\n");
    // A head past its bound is take_request's to refuse.
    if (end == std::string_view::npos)
        return in.size() > max_head ? -1 : 0;
    request rq;
    socketley::http::request_view v;
    int status = 400;
    std::string chunked_unused;
    const int r = socketley::http::take_request(
        in.substr(0, end + 4), max_head, SIZE_MAX, v, status,
        [&rq](std::string_view f, std::string_view value) { take_field(rq, f, value); }, &chunked_unused);
    ++m_c.requests;
    // Whatever of the body follows a refusal is never read as a request.
    c->keep_alive = false;
    if (r < 0)
    {
        respond(*c, status, "text/plain; charset=utf-8", "the request could not be read\n");
        return 1;
    }
    c->in.consume(end + 4);
    if (!m_owner.admit_request(c->peer))
    {
        respond(*c, 429, "text/plain; charset=utf-8", "rate limited\n");
        return 1;
    }
    bool admin = false;
    if (!let_in(c, rq, admin))
        return 1;
    if (!m_owner.get_receive() || !m_logs.is_open())
    {
        respond(*c, 404, "text/plain; charset=utf-8", "a journal's upload is taken with --receive and --logs\n");
        return 1;
    }
    // As Loki's push: a sender this runtime trusts with what every query of the log reads.
    if (m_owner.guarded() && (!admin || rq.authorization.empty()))
    {
        ++m_c.unauthorized;
        respond(*c, 403, "text/plain; charset=utf-8",
                "an upload is taken with a key of --keys (https://<name>:<secret>@host) or the token of an admin of --idp\n");
        return 1;
    }
    if (!rq.content_type.starts_with("application/vnd.fdo.journal"))
    {
        ++m_c.refused;
        respond(*c, 415, "text/plain; charset=utf-8", "an upload is application/vnd.fdo.journal, the journal's export format\n");
        return 1;
    }
    c->keep_alive = !v.close;
    auto u = std::make_unique<journal_upload>();
    u->chunked = r == 0 && v.chunked;
    u->left = r == 0 && !v.chunked ? v.body_len : 0;
    static_cast<api_conn&>(*c).upload = std::move(u);
    if (rq.expect_continue)
        c->out += "HTTP/1.1 100 Continue\r\n\r\n";
    // A body of no bytes is answered now, as no more will come to read it by.
    if (r == 1 || (!v.chunked && v.body_len == 0))
        upload_more(c);
    return 1;
}

bool metrics_run::upload_more(const std::shared_ptr<socketley::http::server_conn>& c)
{
    auto& a = static_cast<api_conn&>(*c);
    journal_upload& u = *a.upload;
    std::string_view in = c->in.view();
    const size_t had = in.size();
    const auto got = [this](const journal::entry& e) { upload_entry(e); };
    bool done = false, ok = true;
    if (u.chunked)
        for (;;)
        {
            std::string_view piece;
            const chunk_step k = http_chunked_next(u.dec, in, piece);
            if (k == chunk_step::payload)
            {
                if (!(ok = u.reader.feed(piece, got)))
                    break;
                continue;
            }
            if (k == chunk_step::bad)
            {
                ok = false;
                u.reader.why = "the body's chunks do not read";
            }
            done = k == chunk_step::done;
            break;
        }
    else
    {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(u.left, in.size()));
        ok = u.reader.feed(in.substr(0, n), got);
        in.remove_prefix(n);
        u.left -= n;
        done = u.left == 0;
    }
    c->in.consume(had - in.size());
    if (ok && done)
        ok = u.reader.finish(got);
    if (m_logs.flush_due() || (ok && done))
        m_logs.flush();
    if (ok && !done)
        return false;
    if (!ok)
    {
        // The entries before the bytes that did not read are kept; the sender sends again from its saved cursor.
        ++m_c.refused;
        c->keep_alive = false;
        respond(*c, 400, "text/plain; charset=utf-8", u.reader.why + "\n");
    }
    else
        respond(*c, 202, "text/plain; charset=utf-8", "OK.\n");
    a.upload.reset();
    return ok;
}

void metrics_run::upload_entry(const journal::entry& e)
{
    using namespace journal;
    int prio = 6;
    if (const auto p = e.f[f_priority].text; p.size() == 1 && p[0] >= '0' && p[0] <= '7')
        prio = p[0] - '0';
    // A line from a clock far ahead, or older than the log keeps, as a push's.
    const int64_t now = wall::now_ms_coarse();
    const int64_t t = e.realtime ? static_cast<int64_t>(e.realtime / 1000) : now;
    if (t < now - m_logs.keep_ms() || t > now + 600'000)
    {
        ++m_c.upload_refused;
        return;
    }
    std::string blob = log_stream_labels({{"job", "journal-upload"},
                                          {"unit", e.f[f_unit].text},
                                          {"priority", severity_name(prio)},
                                          {"level", log_level_name(severity_level(prio))},
                                          {"hostname", e.f[f_hostname].text},
                                          {"comm", e.f[f_comm].text},
                                          {"syslog_identifier", e.f[f_identifier].text},
                                          {"container_name", e.f[f_container].text}});
    if (m_upload_epoch != m_logs.stream_epoch() || m_upload_streams.size() > 4096)
    {
        m_upload_streams.clear();
        m_upload_epoch = m_logs.stream_epoch();
    }
    auto it = m_upload_streams.find(blob);
    if (it == m_upload_streams.end())
    {
        const uint32_t id = m_logs.stream(blob);
        it = m_upload_streams.emplace(std::move(blob), id).first;
    }
    m_logs.append_line(t, it->second, severity_level(prio), e.f[f_message].text);
    ++m_c.uploaded;
}

int metrics_run::take_request(const std::shared_ptr<socketley::http::server_conn>& sc, request& rq, int& refusal)
{
    socketley::http::server_conn& c = *sc;
    socketley::http::request_view v;
    // A request without a key or a sign-in is refused by its head, before the body it would have had this side hold.
    const auto admit = [&] {
        bool admin = false;
        return v.path == "/-/healthy" || v.path == "/-/ready" || let_in(sc, rq, admin);
    };
    const int r = socketley::http::take_request(c, max_head, m_owner.get_receive() ? max_write : max_body, v, refusal,
                                                [&rq](std::string_view f, std::string_view value) {
        take_field(rq, f, value);
    }, admit);
    if (r <= 0)
        return r;
    rq.method.assign(v.method);
    rq.path.assign(v.path);
    rq.query.assign(v.query);
    rq.body.assign(c.in.view(v.head_len, v.body_len));
    c.in.consume(v.head_len + v.body_len);
    c.keep_alive = !v.close;
    return 1;
}

void metrics_run::take_field(request& rq, std::string_view f, std::string_view value)
{
    if (header_name_equals(f, "authorization", 13))
        rq.authorization.assign(value);
    else if (header_name_equals(f, "cookie", 6))
    {
        if (!rq.cookie.empty())
            rq.cookie += "; ";
        rq.cookie.append(value);
    }
    else if (header_name_equals(f, "content-type", 12))
        rq.content_type.assign(value);
    else if (header_name_equals(f, "x-forwarded-for", 15))
        rq.forwarded_for.assign(value);
    else if (header_name_equals(f, "expect", 6))
        rq.expect_continue = http_token_equals(value, "100-continue", 12);
}

void metrics_run::respond(socketley::http::server_conn& c, int status, std::string_view type, std::string_view body,
                          std::string_view extra)
{
    char num[24];
    std::string& o = c.out;
    o += "HTTP/1.1 ";
    o.append(num, static_cast<size_t>(std::to_chars(num, num + sizeof num, status).ptr - num));
    o += ' ';
    o += socketley::http::status_text(status);
    o += "\r\nContent-Type: ";
    o += type;
    o += "\r\nContent-Length: ";
    o.append(num, static_cast<size_t>(std::to_chars(num, num + sizeof num, body.size()).ptr - num));
    o += "\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n";
    if (status == 401)
        o += "WWW-Authenticate: Basic realm=\"metrics\"\r\n";
    o += extra;
    if (!c.keep_alive)
        o += "Connection: close\r\n";
    o += "\r\n";
    o += body;
}

bool metrics_run::admitted(const request& rq, bool& admin)
{
    admin = true;
    if (!m_owner.guarded())
        return true;
    if (const int64_t now = wall::now_sec_coarse(); m_keys.configured() && now != m_keys_checked)
    {
        m_keys_checked = now;
        std::string why;
        if (!m_keys.refresh([](auto& out, std::string_view text, std::string& w) {
                return socketley::parse_service_keys(text, 16, out, w);
            }, why))
            LOG_ERROR(("metrics " + std::string(m_owner.get_name()) + ": " + why + "; the keys before are kept").c_str());
    }
    std::string_view cred;
    if (http_auth_credentials(rq.authorization, "bearer", cred))
    {
        if (socketley::find_key_by_secret(m_keys.value(), cred))
            return true;
        socketley::idp::session_verifier::who w;
        const bool taken = m_idp.check_bearer(cred, w);
        admin = taken && w.admin;
        return taken;
    }
    // Basic, as Grafana's data source sends it: a key's name and its secret.
    if (http_auth_credentials(rq.authorization, "basic", cred))
    {
        std::string plain;
        if (!socketley::base64::decode(cred, plain))
            return false;
        const size_t colon = plain.find(':');
        if (colon == std::string::npos)
            return false;
        const std::string_view user = std::string_view(plain).substr(0, colon);
        const std::string_view pass = std::string_view(plain).substr(colon + 1);
        return socketley::find_key(m_keys.value(), user, pass) != nullptr;
    }
    socketley::idp::session_verifier::who w;
    const bool taken = !rq.cookie.empty() && m_idp.check(rq.cookie, w);
    admin = taken && w.admin;
    return taken;
}

bool metrics_run::let_in(const std::shared_ptr<socketley::http::server_conn>& c, const request& rq, bool& admin)
{
    // A wrong key is a guess at one of --keys, so it is counted where there is a key to guess; a cookie is no key.
    const std::string from = !m_keys.configured() || rq.authorization.empty()
                                 ? std::string()
                                 : socketley::http::key_bar::client(c->peer, rq.forwarded_for);
    if (const int64_t left = m_wrong_keys.barred_for(from))
    {
        ++m_c.unauthorized;
        respond(*c, 429, "application/json",
                R"({"status":"error","errorType":"unavailable","error":"too many wrong keys from this address"})",
                "Retry-After: " + std::to_string(left) + "\r\n");
        return false;
    }
    if (!admitted(rq, admin))
    {
        m_wrong_keys.missed(from);
        ++m_c.unauthorized;
        respond(*c, 401, "application/json",
                R"({"status":"error","errorType":"unauthorized","error":"a key of --keys, or a sign-in of --idp, is needed"})");
        return false;
    }
    return true;
}

void metrics_run::handle(const std::shared_ptr<socketley::http::server_conn>& c, request& rq)
{
    ++m_c.requests;
    api_reply out;
    if (rq.path == "/-/healthy" || rq.path == "/-/ready")
    {
        respond(*c, 200, "text/plain; charset=utf-8",
                rq.path == "/-/healthy" ? "Prometheus Server is Healthy.\n" : "Prometheus Server is Ready.\n");
        return;
    }
    if (rq.method != "GET" && rq.method != "POST")
    {
        respond(*c, 405, "application/json",
                R"({"status":"error","errorType":"bad_data","error":"the API takes GET and POST"})");
        return;
    }
    bool admin = false;
    if (!let_in(c, rq, admin))
        return;
    // The log says who signed in from where and what each runtime did for whom, which is no figure.
    if (!admin && rq.path.starts_with("/loki/"))
    {
        ++m_c.unauthorized;
        respond(*c, 403, "application/json",
                R"({"status":"error","errorType":"forbidden","error":"the log is read with a key of --keys or by an admin of --idp"})");
        return;
    }
    if (rq.path == "/loki/api/v1/push")
    {
        if (!m_owner.get_receive() || !m_logs.is_open())
            return respond(*c, 404, "text/plain; charset=utf-8", "Loki's push is taken with --receive and --logs\n");
        if (rq.method != "POST")
            return respond(*c, 405, "text/plain; charset=utf-8", "a push is a POST\n");
        // As remote_write: a sender this runtime trusts with what every query of the log reads.
        if (m_owner.guarded() && (!admin || rq.authorization.empty()))
        {
            ++m_c.unauthorized;
            return respond(*c, 403, "text/plain; charset=utf-8",
                           "a push is taken with a key of --keys or the token of an admin of --idp\n");
        }
        std::string why;
        if (!push(rq.body, rq.content_type.starts_with("application/json"), why))
        {
            ++m_c.refused;
            return respond(*c, 400, "text/plain; charset=utf-8", why + "\n");
        }
        return respond(*c, 204, {}, {});
    }
    // A checkpoint is the daemon's to ask, for an export, and no client's.
    if (rq.path.starts_with("/-/checkpoint"))
        return respond(*c, 404, "text/plain; charset=utf-8", "no such path\n");
    if (rq.path == "/api/v1/write")
    {
        if (!m_owner.get_receive())
            return respond(*c, 404, "text/plain; charset=utf-8", "remote_write is taken with --receive\n");
        if (rq.method != "POST")
            return respond(*c, 405, "text/plain; charset=utf-8", "remote_write is a POST\n");
        // Samples written are what every rule and page reads, so they are taken from a sender this runtime trusts with
        // that: a key, or an admin's token; a browser's cookie, which a sibling's page can have sent along, never.
        if (m_owner.guarded() && (!admin || rq.authorization.empty()))
        {
            ++m_c.unauthorized;
            return respond(*c, 403, "text/plain; charset=utf-8",
                           "remote_write is taken with a key of --keys or the token of an admin of --idp\n");
        }
        std::string why;
        if (!receive(rq.body, why))
        {
            ++m_c.refused;
            return respond(*c, 400, "text/plain; charset=utf-8", why + "\n");
        }
        return respond(*c, 204, {}, {});
    }
    api_params p;
    bool ok = p.add_form(rq.query);
    if (rq.method == "POST" && rq.content_type.starts_with("application/x-www-form-urlencoded"))
        ok = ok && p.add_form(rq.body);
    if (!ok)
    {
        respond(*c, 400, "application/json",
                R"({"status":"error","errorType":"bad_data","error":"a parameter's escape is no escape"})");
        return;
    }
    m_asking = &c;
    m_asking_call = false;
    api(rq.path, p, out, false);
    m_asking = nullptr;
    // A query that goes on a slice at a time answers when it is done, and nothing more is read off the connection.
    if (out.deferred)
    {
        c->waiting = true;
        return;
    }
    if (out.status >= 400)
        ++m_c.refused;
    respond(*c, out.status, out.type, out.body);
}

void metrics_run::call(uint64_t ticket, std::string_view payload)
{
    // text|json \n path \n form
    const size_t a = payload.find('\n');
    const size_t b = a == std::string_view::npos ? a : payload.find('\n', a + 1);
    auto* mgr = m_owner.get_runtime_manager();
    if (!mgr)
        return;
    if (b == std::string_view::npos)
    {
        mgr->requests().complete_deferred(ticket, request_status::ok, "400\nthe command could not be read\n");
        return;
    }
    const bool text = payload.substr(0, a) == "text";
    api_params p;
    api_reply out;
    if (!p.add_form(payload.substr(b + 1)))
        out = {400, "a parameter could not be read\n"};
    else
    {
        m_asking = nullptr;
        m_asking_ticket = ticket;
        m_asking_call = true;
        api(payload.substr(a + 1, b - a - 1), p, out, text);
        m_asking_call = false;
        if (out.deferred)
            return;
    }
    mgr->requests().complete_deferred(ticket, request_status::ok, std::to_string(out.status) + "\n" + out.body);
}

std::string metrics_run::stats() const
{
    const store_stats s = m_store.stats();
    const local_stats& l = m_local.stats();
    const scrape_figures& f = m_scrape.figures();
    std::string collected;
    if (m_collect)
    {
        const collect_figures& g = m_collect->figures();
        collected = "\nlog_sources:" + std::to_string(m_collect->size()) + "\nlog_collected:" + std::to_string(g.lines) +
                    "\nlog_collected_bytes:" + std::to_string(g.bytes) + "\nlog_collect_refused:" +
                    std::to_string(g.refused) + "\nlog_collect_cut:" + std::to_string(g.cut) +
                    "\nlog_collect_denied:" + std::to_string(g.denied) + "\nlog_collect_rotations:" +
                    std::to_string(g.rotations) + "\nlog_collect_truncations:" + std::to_string(g.truncations) +
                    "\nlog_journal_corrupt:" + std::to_string(g.corrupt) + "\nlog_journal_unopened:" +
                    std::to_string(g.unopened);
        m_collect->stats_lines(collected);
    }
    return "series:" + std::to_string(s.series) + "\nhead_series:" + std::to_string(s.head_series) +
           "\nmaintenance_held:" + std::to_string(s.held ? 1 : 0) +
           "\nlog_lines:" + std::to_string(m_logs.stats().lines) +
           "\nlog_bytes_on_disk:" + std::to_string(m_logs.stats().bytes_on_disk) +
           "\nlog_files:" + std::to_string(m_logs.stats().files) +
           "\nlog_grams_built:" + std::to_string(m_logs.grams().built) +
           "\nlog_grams_loaded:" + std::to_string(m_logs.grams().loaded) +
           "\nlog_grams_narrowed:" + std::to_string(m_logs.grams().narrowed) +
           "\nlog_grams_skipped:" + std::to_string(m_logs.grams().records_skipped) +
           "\nsamples:" + std::to_string(s.samples_appended) + "\nrefused_series:" + std::to_string(s.refused_series) +
           "\nrefused_out_of_order:" + std::to_string(s.refused_out_of_order) +
           "\nrefused_too_old:" + std::to_string(s.refused_too_old) + "\nbytes_on_disk:" + std::to_string(s.bytes_on_disk) +
           "\nbytes_in_ram:" + std::to_string(s.bytes_in_ram) + "\nblocks:" + std::to_string(s.blocks) +
           "\nhead_chunks:" + std::to_string(s.head_chunks) +
           "\nmaintenance_failures:" + std::to_string(s.maintenance_failures) +
           "\nlocal:" + (m_owner.get_local() ? "1" : "0") + "\nlocal_series:" + std::to_string(l.series) +
           "\nlocal_frames:" + std::to_string(l.frames) + "\nlocal_bytes:" + std::to_string(l.bytes) +
           "\nlocal_resyncs:" + std::to_string(l.resyncs) + "\nlocal_lost:" + std::to_string(l.lost) +
           "\nlocal_extra:" + std::to_string(l.extra) + "\ntargets:" + std::to_string(m_scrape.size()) +
           "\ntargets_up:" + std::to_string(m_scrape.up()) + "\nscrapes:" + std::to_string(f.scrapes) +
           "\nscrape_failures:" + std::to_string(f.failures) + "\nscraped_samples:" + std::to_string(f.samples) +
           "\nscrape_series_refused:" + std::to_string(f.series_refused) +
           "\nscrape_lines_refused:" + std::to_string(f.lines_refused) + "\nrequests:" + std::to_string(m_c.requests) +
           "\nqueries:" + std::to_string(m_c.queries) + "\nrefused:" + std::to_string(m_c.refused) +
           "\nunauthorized:" + std::to_string(m_c.unauthorized) + "\nticks:" + std::to_string(m_c.ticks) +
           "\nreceived_samples:" + std::to_string(m_c.received) + "\nreceived_refused:" +
           std::to_string(m_c.received_refused) + "\nrules:" + std::to_string(m_rules ? m_rules->rule_count() : 0) +
           "\nalerts_active:" + std::to_string(m_rules ? m_rules->active_alerts() : 0) +
           "\narchived_blocks:" + std::to_string(m_archive.figures().blocks) +
           "\narchived_bytes:" + std::to_string(m_archive.figures().bytes) +
           "\narchive_failures:" + std::to_string(m_archive.figures().failures) +
           "\nlog_pushed:" + std::to_string(m_c.pushed) + "\nlog_push_refused:" + std::to_string(m_c.push_refused) +
           "\nlog_uploaded:" + std::to_string(m_c.uploaded) + "\nlog_upload_refused:" + std::to_string(m_c.upload_refused) +
           collected + "\n" + statsd_stats();
}

std::string metrics_run::statsd_stats() const
{
    if (!m_statsd)
        return {};
    const statsd_figures& f = m_statsd->figures();
    return "statsd_datagrams:" + std::to_string(f.datagrams) + "\nstatsd_lines:" + std::to_string(f.lines) +
           "\nstatsd_samples:" + std::to_string(f.samples) + "\nstatsd_refused:" + std::to_string(f.refused) +
           "\nstatsd_tags_dropped:" + std::to_string(f.tags_dropped) +
           "\nstatsd_series_refused:" + std::to_string(f.series_refused) +
           "\nstatsd_limited:" + std::to_string(f.limited) +
           "\nstatsd_cut:" + std::to_string(f.cut + m_udp.cut) + "\nstatsd_series:" + std::to_string(f.series) +
           "\nstatsd_expired:" + std::to_string(f.expired) + "\n";
}

// Here rather than beside statsd_agg, so the StatsD parser and its fuzzer link without a store.
uint32_t statsd_into_store::series(const label_set& ls)
{
    return m_store.get_or_create(ls);
}

void statsd_into_store::meta(std::string_view metric, metric_type type, std::string_view help)
{
    m_store.set_meta(metric, type, help);
}

void statsd_into_store::append(uint32_t id, int64_t t, double v)
{
    if (!m_store.append(id, t, v)) {}
}

void statsd_into_store::stale(uint32_t id, int64_t t)
{
    if (!m_store.mark_stale(id, t)) {}
}

}   // namespace socketley::metrics
