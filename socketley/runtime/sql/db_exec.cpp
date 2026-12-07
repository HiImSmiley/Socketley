// db_exec's statement driver (plan sqldb_P61 8.7.4): a plan's operators run in the loop until the statement ends,
// waits for a page or a lock, spends its turn's budget, or meets a client that does not read, then go on from there.
#include "../../shared/util/small_vector.h"
#include "db_exec.h"

#include "db_exec_internal.h"

namespace socketley::sql::db
{

program::program(const program& o)
    : regs(o.regs), constants(o.constants), code(o.code), result(o.result), type(o.type), volatile_(o.volatile_),
      domains(o.domains)
{
    // Each constant by the type of the instruction that loads it.
    for (const instruction& in : code)
        if (in.op == opcode::constant && in.b < constants.size() && !constants[in.b].second)
            exec::copy_value(in.type, o.constants[in.b].first, constant_values, constants[in.b].first);
}

program& program::operator=(const program& o)
{
    if (this != &o)
    {
        program copy(o);
        *this = std::move(copy);
    }
    return *this;
}

namespace
{
struct column_pool
{
    std::vector<std::vector<column>> free;
    size_t held{0};   // the columns in `free`
};
thread_local column_pool t_columns;
constexpr size_t pool_columns = 1024;   // 4 MB a thread at most
}

std::vector<column> take_columns(size_t n)
{
    auto& f = t_columns.free;
    // Among the last few kept, one of exactly n columns, else the last one wider, else the widest one, grown.
    size_t pick = f.size(), widest = f.size();
    for (size_t i = f.size(); i-- > 0 && f.size() - i <= 8;)
    {
        if (f[i].size() == n)
        {
            pick = i;
            break;
        }
        if (f[i].size() > n && pick == f.size())
            pick = i;
        if (widest == f.size() || f[i].size() > f[widest].size())
            widest = i;
    }
    if (pick == f.size())
        pick = widest;
    std::vector<column> v;
    if (pick < f.size())
    {
        v.swap(f[pick]);
        f.erase(f.begin() + static_cast<std::ptrdiff_t>(pick));
        t_columns.held -= v.size();
    }
    v.resize(n);
    return v;
}

void give_columns(std::vector<column>& v)
{
    if (v.empty() || t_columns.held + v.size() > pool_columns)
        return;
    t_columns.held += v.size();
    t_columns.free.push_back(std::move(v));
    v.clear();
}

batch::~batch() { give_columns(cols); }

void batch::reset(size_t ncols)
{
    rows = 0;
    if (cols.empty() && ncols)
        cols = take_columns(ncols);
    else
        cols.resize(ncols);
    for (column& c : cols)
        std::fill(std::begin(c.nulls), std::end(c.nulls), 0);
    values.clear();
}

namespace exec
{

bool wait_awaiter::await_suspend(std::coroutine_handle<> h)
{
    struct flags
    {
        bool fired{false}, armed{false};
    };
    auto f = std::make_shared<flags>();
    e.resume_at = h;
    std::weak_ptr<bool> alive = e.alive;
    env* ep = &e;
    arm([f, alive, ep] {
        f->fired = true;
        if (f->armed && !alive.expired())
            ep->wake();
    });
    f->armed = true;
    if (f->fired)
    {
        // Answered while it was armed: no suspension, and no resume to come.
        e.resume_at = nullptr;
        return false;
    }
    return true;
}

bool checkpoint_awaiter::await_ready() const noexcept
{
    if (e.cancelled || (e.opt.deadline_us && e.now_us() >= e.opt.deadline_us))
        return true;
    return !e.opt.now_us || e.now_us() - e.turn_start_us < e.opt.budget_us;
}

void checkpoint_awaiter::await_suspend(std::coroutine_handle<> h)
{
    e.resume_at = h;
    e.parked = true;
}

}   // namespace exec

struct statement_run::state
{
    exec::env e;
    exec::stream root;
    sink& out;
    std::function<void(db_error, uint64_t)> done;
    uint64_t rows_sent{0};
    bool sent_columns{false}, finished{false}, running{false};
    bool parts_taken{false};   // the participants' snapshots taken (plan P3)

    state(sink& s) : out(s) {}

    void finish(db_error err)
    {
        if (finished)
            return;
        finished = true;
        if (err)
            e.t->abort_with(err);
        e.t->statement_end();
        const bool change = e.p->tag != "SELECT" && !e.p->tag.empty();
        auto d = std::move(done);
        const uint64_t n = change ? e.affected : rows_sent;
        // The env goes with the statement; nothing of it may be called once `done` ran.
        *e.alive = false;
        if (d)
            d(std::move(err), n);
    }

    // Runs until a wait, a park, a full client, or the end.
    void run()
    {
        if (finished || running)
            return;
        running = true;
        e.turn_start_us = e.now_us();
        for (;;)
        {
            if (e.interrupted() || e.failed())
                break;
            if (e.resume_at)
                std::exchange(e.resume_at, nullptr).resume();
            else if (!root.ready())
                root.resume();
            if (!root.ready())
            {
                // A wait (its callback wakes it) or the budget spent (a later turn goes on).
                running = false;
                if (e.parked)
                {
                    e.parked = false;
                    std::weak_ptr<bool> alive = e.alive;
                    const auto go = [this, alive] {
                        if (!alive.expired())
                            run();
                    };
                    if (e.opt.later)
                        e.opt.later(go);
                    else
                        go();
                }
                return;
            }
            const batch* b = nullptr;
            root.pull(b);
            if (e.failed())
                break;
            if (!b)
            {
                running = false;
                return finish({});
            }
            if (!sent_columns)
            {
                sent_columns = true;
                out.columns(e.p->names, e.p->types);
            }
            rows_sent += b->rows;
            if (!out.rows(*b))
            {
                running = false;
                std::weak_ptr<bool> alive = e.alive;
                out.when_writable([this, alive] {
                    if (!alive.expired())
                        run();
                });
                return;
            }
            if (e.opt.now_us && e.now_us() - e.turn_start_us >= e.opt.budget_us)
            {
                running = false;
                std::weak_ptr<bool> alive = e.alive;
                const auto go = [this, alive] {
                    if (!alive.expired())
                        run();
                };
                if (e.opt.later)
                    e.opt.later(go);
                else
                    go();
                return;
            }
        }
        running = false;
        finish(e.err);
    }
};

statement_run::statement_run(const plan& p, txn& t, std::vector<std::pair<datum, bool>> params, eval_context cx,
                             exec_options o, sink& out)
    : m(std::make_unique<state>(out))
{
    m->e.p = &p;
    m->e.t = t.shared_from_this();
    m->e.cx = cx;
    m->e.opt = std::move(o);
    m->e.cx.deadline_us = m->e.opt.deadline_us;
    m->e.cx.now_us = &m->e.opt.now_us;
    for (auto& [d, null] : params)
    {
        m->e.params.values.push_back(d);
        m->e.params.nulls.push_back(null);
    }
    m->e.param_types = p.params;
    state* sp = m.get();
    std::weak_ptr<bool> alive = m->e.alive;
    m->e.wake = [sp, alive] {
        if (alive.expired())
            return;
        // On a later turn of the loop: the callback may come from deep inside another transaction's step.
        if (sp->e.opt.later)
            sp->e.opt.later([sp, alive] {
                if (!alive.expired())
                    sp->run();
            });
        else
            sp->run();
    };
}

statement_run::~statement_run()
{
    if (m)
        *m->e.alive = false;
}

void session_host::part_call(uint32_t, std::string, std::string, bool, std::function<void(db_error, routine_answer)> done)
{
    done({"0A000", "a partition on another shard is reached from a session of the runtime"}, {});
}

void session_host::part_statement(std::span<const uint32_t>, std::function<void(db_error)> go)
{
    go({});
}

// A split only where nothing writes: each range's run reads the tree as the statement's snapshot holds it.
static bool split_may(const plan& p, bool analyze)
{
    return !p.writes && !analyze && p.first.empty() && p.after.empty() && p.root;
}

bool plan_splits(const plan& p, bool analyze, double min_rows)
{
    if (!split_may(p, analyze))
        return false;
    const auto sp = exec::split_of(*p.root);
    return sp && sp->scan->rows >= min_rows;
}

void statement_run::start(std::function<void(db_error, uint64_t rows)> done)
{
    m->done = std::move(done);
    // Partitions on other shards (plan P3): their snapshots first, then this statement's own at once after.
    if (m->e.cx.host && !m->parts_taken && (!m->e.p->part_slots.empty() || m->e.cx.host->part_pending()))
    {
        m->parts_taken = true;
        std::weak_ptr<bool> alive = m->e.alive;
        auto d = std::move(m->done);
        return m->e.cx.host->part_statement(m->e.p->part_slots, [this, alive, d = std::move(d)](db_error err) mutable {
            if (alive.expired())
                return;
            if (!err.sqlstate.empty())
            {
                m->finished = true;
                *m->e.alive = false;
                if (d)
                    d(std::move(err), 0);
                return;
            }
            start(std::move(d));
        });
    }
    if (db_error err = m->e.t->statement_begin())
    {
        m->finished = true;
        auto d = std::move(m->done);
        *m->e.alive = false;
        if (d)
            d(std::move(err), 0);
        return;
    }
    if (!m->e.p->root)
        return m->finish(db_error{"XX000", "a plan without a root"});
    // ExecCheckRelationsScannable: when it runs, not when it is planned (EXPLAIN without ANALYZE reads nothing).
    if (!m->e.p->unpopulated.empty())
    {
        db_error e{"55000", "materialized view \"" + m->e.p->unpopulated + "\" has not been populated"};
        e.hint = "Use the REFRESH MATERIALIZED VIEW command.";
        return m->finish(std::move(e));
    }
    // Before any row, as Postgres' ExecCheckXactReadOnly: a change that would change nothing is refused too.
    if (m->e.p->writes && m->e.t->read_only())
    {
        db_error e{"25006", "cannot execute " + (m->e.p->tag == "COPY" ? std::string("COPY FROM") : m->e.p->tag) +
                                " in a read-only transaction"};
        if (m->e.t->options().standby)
            e.hint = standby_hint(m->e.t->options().leader);
        return m->finish(std::move(e));
    }
    if (m->e.p->writes_temp)
        m->e.t->writes_checked();
    const bool may_split = split_may(*m->e.p, m->e.opt.analyze);
    if (m->e.opt.fragment)
    {
        // Another shard's range: the split's top over the range, which the shard that asked combines.
        const auto& f = *m->e.opt.fragment;
        const auto sp = may_split ? exec::split_of(*m->e.p->root) : std::nullopt;
        uint32_t ix = UINT32_MAX;
        if (!sp || plan_print(*m->e.p->root, sp->top, ix) != f.print || ix != f.top)
            return m->finish(db_error{"XX000", "a range's plan differs from the one of the shard that asked"});
        m->e.cut = exec::env::key_cut{sp->scan, f.lo, f.hi};
        ++exec::g_ranges_for_others;
        m->root = exec::build(*sp->top, m->e, nullptr);
        m->run();
        return;
    }
    if (m->e.opt.split > 1 && may_split)
        if ((m->e.split = exec::split_of(*m->e.p->root)) && m->e.split->scan->rows < m->e.opt.split_rows)
            m->e.split.reset();
    m->root = m->e.p->first.empty() && m->e.p->after.empty() ? exec::build(*m->e.p->root, m->e, nullptr) : exec::changes_then_root(m->e);
    if (!m->e.p->part_slots.empty())
        m->root = exec::parts_after_root(m->e, std::move(m->root));
    m->run();
}

namespace
{

void copy_wake(exec::env& e)
{
    auto& slot = *e.copy.slot;
    if (slot.wake)
        std::exchange(slot.wake, nullptr)();
    else
        slot.fired = true;
}

}   // namespace

void statement_run::copy_data(std::string_view bytes)
{
    m->e.copy.bytes.append(bytes);
    copy_wake(m->e);
}

bool statement_run::copy_full() const
{
    return m->e.copy.bytes.size() >= std::remove_reference_t<decltype(m->e.copy)>::room;
}

void statement_run::on_copy_drained(std::function<void()> drained)
{
    m->e.copy.drained = std::move(drained);
}

void statement_run::copy_done()
{
    m->e.copy.done = true;
    copy_wake(m->e);
}

std::vector<trigger_event> statement_run::take_events()
{
    return std::exchange(m->e.events, {});
}

uint64_t statement_run::changed() const
{
    return m->e.changed;
}

void statement_run::copy_fail(std::string message)
{
    m->e.copy.failed = true;
    m->e.copy.message = std::move(message);
    copy_wake(m->e);
}

void statement_run::cancel(bool deadline)
{
    m->e.cancelled = true;
    m->e.timed_out = m->e.timed_out || deadline;
    // A statement waiting (a lock, a page) ends now, not when its wait would have ended.
    if (!m->running && !m->finished && m->root)
        m->e.wake();
}

namespace exec
{

uint64_t g_point_statements = 0;

bool point_of_scan(const scan_node& s, const project_node* proj, point_read& r)
{
    if (!s.point || s.filter || !s.range.lists.empty() || !s.range.lower ||
        s.range.lower->columns.size() > point_key_columns)
        return false;
    r.tree = s.tree;
    for (const program& k : s.range.lower->columns)
    {
        if (k.code.size() != 1 || k.code[0].op != opcode::param || k.result != k.code[0].a)
            return false;
        r.key_desc[r.key_types.size()] = r.key_types.size() < s.range.desc.size() && s.range.desc[r.key_types.size()];
        r.key_types.push_back(k.type);
        r.key_params.push_back(k.code[0].b);
    }
    r.table_columns = s.table_columns;
    r.missing = s.missing;
    for (const uint16_t c : s.columns)
    {
        if (c == hidden_row_id || c >= s.table_columns.size())
            return false;
        r.stored.push_back(c);
    }
    const auto give = [&](size_t at, type_ref t) {
        if (at >= r.stored.size() || t.oid != s.table_columns[r.stored[at]].oid || reg_out_function(t.oid))
            return false;
        r.pick.push_back(static_cast<uint16_t>(at));
        r.types.push_back(t);
        return true;
    };
    if (proj)
    {
        for (const program& x : proj->exprs)
            if (x.code.size() != 1 || x.code[0].op != opcode::column || x.result != x.code[0].a ||
                !give(x.code[0].b, x.type))
                return false;
    }
    else
        for (size_t i = 0; i < s.out.size(); ++i)
            if (!give(i, s.out[i]))
                return false;
    return true;
}

}   // namespace exec

uint64_t point_statements_run() { return exec::g_point_statements; }

std::unique_ptr<point_read> point_read_of(const plan& p)
{
    if (!p.root || !p.subplans.empty() || p.tag != "SELECT" || !p.unpopulated.empty())
        return nullptr;
    const node* n = p.root.get();
    const project_node* proj = nullptr;
    if (n->kind == node_kind::project && n->children.size() == 1)
    {
        proj = static_cast<const project_node*>(n);
        n = n->children[0].get();
    }
    if (n->kind != node_kind::scan)
        return nullptr;
    auto r = std::make_unique<point_read>();
    if (!exec::point_of_scan(static_cast<const scan_node&>(*n), proj, *r))
        return nullptr;
    return r;
}

point_step run_point_read(const point_read& r, txn& t, std::span<const std::pair<datum, bool>> params, const zone* tz,
                          std::vector<std::string>& text, std::vector<bool>& null, db_error& err)
{
    const size_t nk = r.key_types.size();
    datum kv[point_key_columns];
    bool kn[point_key_columns]{};
    for (size_t i = 0; i < nk; ++i)
    {
        // A NULL key column names no row, as the executor's range does.
        const uint32_t at = r.key_params[i];
        if (at >= params.size() || params[at].second)
            return point_step::none;
        kv[i] = params[at].first;
    }
    std::string key, row;
    encode_key(r.key_types, std::span<const datum>(kv, nk), std::span<const bool>(kn, nk),
               std::span<const bool>(r.key_desc, nk), key);
    switch (t.get(r.tree, key, row, [] {}))
    {
    case step::wait: return point_step::wait;
    case step::end: return point_step::none;
    case step::error:
        err = t.read_error().sqlstate.empty() ? db_error{"XX000", "a read failed"} : t.read_error();
        return point_step::error;
    case step::row: break;
    }
    arena a;
    socketley::small_vector<datum, 32> vals(r.stored.size());
    socketley::small_vector<bool, 32> nulls(r.stored.size());
    if (!decode_row(r.table_columns, row, r.stored, a, std::span<datum>(vals.data(), vals.size()),
                    std::span<bool>(nulls.data(), nulls.size()), r.missing.get()))
    {
        err = db_error{"XX001", "a stored row that does not decode"};
        return point_step::error;
    }
    text.resize(r.pick.size());
    null.assign(r.pick.size(), false);
    for (size_t i = 0; i < r.pick.size(); ++i)
    {
        null[i] = nulls[r.pick[i]];
        text[i].clear();
        if (!null[i])
            to_text(r.types[i], vals[r.pick[i]], text[i], tz);
    }
    ++exec::g_point_statements;
    return point_step::row;
}

}   // namespace socketley::sql::db
