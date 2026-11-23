#include "stream_streams.h"

#include <algorithm>

#include "../../shared/util/regex.h"

namespace socketley::stream::streams
{

std::string topology::text() const
{
    std::string o;
    for (const auto& s : subs)
    {
        o += s.id + "|";
        for (const auto* list : {&s.sources, &s.source_regex, &s.repartition_sinks})
        {
            for (const auto& n : *list)
                o += n + ",";
            o += "|";
        }
        for (const auto* list : {&s.changelogs, &s.repartition_sources})
        {
            for (const auto& t : *list)
                o += t.name + ":" + std::to_string(t.partitions) + ",";
            o += "|";
        }
        o += "\n";
    }
    return o;
}

layout configure(const topology& t, const std::function<int32_t(std::string_view)>& partitions_of,
                 const std::vector<std::string>* topic_names)
{
    layout out;
    std::vector<std::string> missing;
    // The source topics of each subtopology, its patterns matched against the topics there are.
    std::map<std::string, std::vector<std::string>> sources;
    for (const auto& s : t.subs)
    {
        auto& list = sources[s.id];
        list = s.sources;
        for (const auto& pattern : s.source_regex)
        {
            socketley::regex re;
            std::string why;
            if (!topic_names || !re.compile(pattern, why))
                continue;
            for (const auto& n : *topic_names)
                if (!n.starts_with("__") && n.size() * re.program_size() < 100'000'000 && re.matches(n))
                    list.push_back(n);
        }
        for (const auto& n : s.sources)
            if (partitions_of(n) < 0)
                missing.push_back(n);
    }
    if (!missing.empty())
    {
        std::string d = "Source topics ";
        for (size_t i = 0; i < missing.size(); ++i)
            d += (i ? ", " : "") + missing[i];
        out.status.emplace_back(missing_source_topics, d + " are missing.");
        return out;
    }
    // A repartition topic's partitions: as the topology says, else as many as the tasks of the subtopologies writing
    // it, which may need other repartition topics counted first.
    std::map<std::string, int32_t> repart;
    for (const auto& s : t.subs)
        for (const auto& r : s.repartition_sources)
            repart[r.name] = r.partitions > 0 ? r.partitions : 0;
    for (size_t round = 0; round <= t.subs.size(); ++round)
    {
        bool progress = false;
        for (const auto& s : t.subs)
        {
            if (out.tasks.contains(s.id))
                continue;
            int32_t n = 0;
            bool known = true;
            for (const auto& src : sources[s.id])
                n = std::max(n, std::max(0, partitions_of(src)));
            for (const auto& r : s.repartition_sources)
            {
                if (repart[r.name] <= 0)
                    known = false;
                n = std::max(n, repart[r.name]);
            }
            if (!known)
                continue;
            out.tasks[s.id] = n;
            progress = true;
            for (const auto& sink : s.repartition_sinks)
                if (auto it = repart.find(sink); it != repart.end() && it->second <= 0)
                    it->second = n;
        }
        if (!progress)
            break;
    }
    for (const auto& s : t.subs)
        if (!out.tasks.contains(s.id))
            out.tasks[s.id] = 0;
    std::vector<std::string> wrong, absent;
    const auto need = [&](const topic_info& ti, int32_t partitions) {
        const int32_t have = partitions_of(ti.name);
        if (have < 0)
        {
            topic_info made = ti;
            made.partitions = std::max(1, partitions);
            out.to_create.push_back(std::move(made));
            absent.push_back(ti.name);
        }
        else if (partitions > 0 && have != partitions)
            wrong.push_back(ti.name);
    };
    for (const auto& s : t.subs)
    {
        for (const auto& r : s.repartition_sources)
            need(r, repart[r.name]);
        for (const auto& c : s.changelogs)
            need(c, out.tasks[s.id]);
    }
    if (!wrong.empty())
    {
        std::string d = "Internal topics ";
        for (size_t i = 0; i < wrong.size(); ++i)
            d += (i ? ", " : "") + wrong[i];
        out.status.emplace_back(incorrectly_partitioned, d + " have another number of partitions than the topology needs.");
    }
    if (!absent.empty())
    {
        std::string d = "Internal topics are missing: ";
        for (size_t i = 0; i < absent.size(); ++i)
            d += (i ? ", " : "") + absent[i];
        out.status.emplace_back(missing_internal_topics, d);
    }
    return out;
}

void assign(group& g)
{
    for (auto& [id, m] : g.members)
    {
        m.target_active.clear();
        m.target_standby.clear();
    }
    if (g.members.empty())
        return;
    std::vector<std::pair<std::string, int32_t>> tasks;
    for (const auto& [sub, n] : g.tasks)
        for (int32_t p = 0; p < n; ++p)
            tasks.emplace_back(sub, p);
    const size_t quota = (tasks.size() + g.members.size() - 1) / g.members.size();
    std::map<std::string, size_t> load;
    std::map<std::string, size_t> process_load;
    for (const auto& [id, m] : g.members)
        load[id] = 0;
    const auto holds = [](const task_set& s, const std::string& sub, int32_t p) {
        const auto it = s.find(sub);
        return it != s.end() && it->second.contains(p);
    };
    std::vector<std::pair<std::string, int32_t>> left;
    // Sticky first: a task stays with the member that holds it, while that member is within its share.
    for (const auto& [sub, p] : tasks)
    {
        std::string keep;
        for (const auto& [id, m] : g.members)
            if (holds(m.owned_active, sub, p) || holds(m.sent_active, sub, p))
            {
                keep = id;
                break;
            }
        if (!keep.empty() && load[keep] < quota)
        {
            g.members[keep].target_active[sub].insert(p);
            ++load[keep];
            ++process_load[g.members[keep].process_id];
        }
        else
            left.emplace_back(sub, p);
    }
    // The rest to whoever holds the fewest, on the process that holds the fewest.
    for (const auto& [sub, p] : left)
    {
        std::string best;
        for (const auto& [id, m] : g.members)
            if (best.empty() || load[id] < load[best] ||
                (load[id] == load[best] && process_load[m.process_id] < process_load[g.members[best].process_id]))
                best = id;
        g.members[best].target_active[sub].insert(p);
        ++load[best];
        ++process_load[g.members[best].process_id];
    }
    // Standby replicas, each on a process that does not run the task active nor already a standby of it.
    for (int32_t k = 0; k < g.standbys; ++k)
        for (const auto& [sub, p] : tasks)
        {
            std::set<std::string> taken;
            for (const auto& [id, m] : g.members)
                if (holds(m.target_active, sub, p) || holds(m.target_standby, sub, p))
                    taken.insert(m.process_id);
            std::string best;
            for (const auto& [id, m] : g.members)
                if (!taken.contains(m.process_id) && (best.empty() || load[id] < load[best]))
                    best = id;
            if (best.empty())
                continue;
            g.members[best].target_standby[sub].insert(p);
            ++load[best];
        }
}

void reconcile(const group& g, member& m, task_set& active, task_set& standby, int32_t& epoch)
{
    active.clear();
    standby = m.target_standby;
    bool revoking = false;
    for (const auto& [sub, ps] : m.owned_active)
        for (const int32_t p : ps)
        {
            const auto it = m.target_active.find(sub);
            if (it == m.target_active.end() || !it->second.contains(p))
                revoking = true;
            else
                active[sub].insert(p);
        }
    if (revoking)
    {
        // It gives up first and keeps its epoch; what it keeps is what it is told.
        epoch = m.epoch;
        return;
    }
    // What another member still runs active waits until that one has let it go.
    for (const auto& [sub, ps] : m.target_active)
        for (const int32_t p : ps)
        {
            bool elsewhere = false;
            for (const auto& [id, o] : g.members)
                if (id != m.id)
                    if (const auto it = o.owned_active.find(sub); it != o.owned_active.end() && it->second.contains(p))
                        elsewhere = true;
            if (!elsewhere)
                active[sub].insert(p);
        }
    epoch = g.assignment_epoch;
}

std::map<std::string, std::set<int32_t>> source_partitions(const topology& t, const task_set& tasks)
{
    std::map<std::string, std::set<int32_t>> out;
    for (const auto& [sub, ps] : tasks)
        for (const auto& s : t.subs)
        {
            if (s.id != sub)
                continue;
            for (const auto& src : s.sources)
                out[src].insert(ps.begin(), ps.end());
            for (const auto& r : s.repartition_sources)
                out[r.name].insert(ps.begin(), ps.end());
        }
    return out;
}

}   // namespace socketley::stream::streams
