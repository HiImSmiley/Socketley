#include "index.h"
#include "block_cache.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <iterator>
#include <optional>
#include <cmath>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include "geo.h"
#include "../json/json_escape.h"
#include "cjk_dict.h"
#include "../persist/read_file.h"
#include "../persist/replaced_file.h"
#include "../loop/parallel_batch.h"
#include "../util/xxhash.h"

namespace socketley::search
{

text_rules index_settings::text() const
{
    text_rules r;
    r.separators = separator_tokens;
    r.non_separators = non_separator_tokens;
    r.dictionary = dictionary;
    r.stop_words = stop_words;
    r.cjk_pairs = cjk_pairs;
    r.german_normalization = german_normalization;
    if (!segmentation.empty())
        r.dict = cjk_dict_of(segmentation);
    return r;
}

bool index_settings::cuts_differently(const index_settings& o) const
{
    return separator_tokens != o.separator_tokens || non_separator_tokens != o.non_separator_tokens ||
           dictionary != o.dictionary || stop_words != o.stop_words || cjk_pairs != o.cjk_pairs ||
           segmentation != o.segmentation || german_normalization != o.german_normalization ||
           roles.edge_min != o.roles.edge_min || roles.edge_max != o.roles.edge_max ||
           roles.gram_min != o.roles.gram_min || roles.gram_max != o.roles.gram_max ||
           roles.stem != o.roles.stem || roles.decompound != o.roles.decompound ||
           roles.decompound_dict != o.roles.decompound_dict || roles.decompound_words != o.roles.decompound_words ||
           roles.decompound_min_sub != o.roles.decompound_min_sub || roles.decompound_max_sub != o.roles.decompound_max_sub ||
           roles.decompound_min_word != o.roles.decompound_min_word || roles.decompound_longest != o.roles.decompound_longest || roles.embedders != o.roles.embedders ||
           roles.dates != o.roles.dates || roles.geo_field != o.roles.geo_field;
}

bool pattern_matches(std::string_view pattern, std::string_view name)
{
    if (pattern == "*")
        return true;
    // A parent names every field below it.
    if (name.size() > pattern.size() && name.substr(0, pattern.size()) == pattern && name[pattern.size()] == '.' &&
        pattern.find('*') == std::string_view::npos)
        return true;
    const size_t star = pattern.find('*');
    if (star == std::string_view::npos)
        return pattern == name;
    const std::string_view head = pattern.substr(0, star), tail = pattern.substr(star + 1);
    if (tail.find('*') != std::string_view::npos)
    {
        // `*inner*`: the inner part anywhere.
        const std::string_view inner = tail.substr(0, tail.find('*'));
        return head.empty() && name.find(inner) != std::string_view::npos;
    }
    return name.size() >= head.size() + tail.size() && name.substr(0, head.size()) == head &&
           name.substr(name.size() - tail.size()) == tail;
}

// ---- the view ----

bool view::locate(ordinal o, size_t& seg, size_t& local) const
{
    for (size_t i = segs.size(); i-- > 0;)
    {
        // A segment's ordinals ascend: one whose span does not hold `o` is passed over without its binary search.
        const auto& ords = segs[i]->ordinals;
        if (ords.empty() || o < ords.front() || o > ords.back())
            continue;
        const int64_t l = segs[i]->local(o);
        if (l >= 0 && !deleted[i]->contains(o))
        {
            seg = i;
            local = static_cast<size_t>(l);
            return true;
        }
    }
    return false;
}

doc_text view::doc(ordinal o) const
{
    size_t s = 0, l = 0;
    return locate(o, s, l) ? segs[s]->doc(l) : doc_text{};
}

bitmap view::with_grams(std::string_view needle) const
{
    std::vector<uint32_t> grams;
    grams_of(needle, grams);
    if (grams.empty())
        return live;
    std::vector<ordinal> out, next;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        const auto gref = segs[i]->grams();
        std::vector<std::pair<const ordinal*, const ordinal*>> ranges;
        for (const uint32_t g : grams)
        {
            const auto r = gref->gram_range(g);
            if (r.first == r.second)
            {
                ranges.clear();
                break;
            }
            ranges.push_back(r);
        }
        if (ranges.empty())
            continue;
        std::sort(ranges.begin(), ranges.end(),
                  [](const auto& a, const auto& b) { return a.second - a.first < b.second - b.first; });
        std::vector<ordinal> have(ranges[0].first, ranges[0].second);
        for (size_t k = 1; k < ranges.size() && !have.empty(); ++k)
        {
            next.clear();
            std::set_intersection(have.begin(), have.end(), ranges[k].first, ranges[k].second, std::back_inserter(next));
            have.swap(next);
        }
        for (const ordinal o : have)
            if (!deleted[i]->contains(o))
                out.push_back(o);
    }
    std::sort(out.begin(), out.end());
    return bitmap::from_sorted(out);
}

bitmap view::with_runs(std::string_view needle, const std::vector<std::string>& names, bitmap& unsure) const
{
    const std::string low = text::casefold(needle);
    std::vector<uint16_t> fids;
    for (const auto& f : names)
        if (const int id = fields->find(f); id >= 0)
            fids.push_back(static_cast<uint16_t>(id));
    std::sort(fids.begin(), fids.end());
    std::vector<uint32_t> grams;
    grams_of(low, grams);
    bitmap out;
    std::vector<uint32_t> have, next;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        const segment& s = *segs[i];
        if (!s.has_runs)
        {
            unsure |= s.all() - *deleted[i];
            continue;
        }
        const auto rref = s.run_postings();
        const segment::run_set& R = *rref;
        bitmap found;
        const auto take = [&](uint32_t r) {
            const std::string& run = R.runs[r];
            const auto fid = static_cast<uint16_t>(static_cast<unsigned char>(run[0]) << 8 | static_cast<unsigned char>(run[1]));
            if (!std::binary_search(fids.begin(), fids.end(), fid) ||
                std::string_view(run).substr(2).find(low) == std::string_view::npos)
                return;
            found |= bitmap::from_sorted(R.run_docs.data() + R.run_off[r], R.run_off[r + 1] - R.run_off[r]);
        };
        if (!grams.empty())
        {
            // The runs holding every trigram of the needle, the rarest trigram's first.
            std::vector<std::pair<const uint32_t*, const uint32_t*>> ranges;
            for (const uint32_t g : grams)
            {
                const auto it = std::lower_bound(R.run_gram_keys.begin(), R.run_gram_keys.end(), g);
                if (it == R.run_gram_keys.end() || *it != g)
                {
                    ranges.clear();
                    break;
                }
                const size_t k = static_cast<size_t>(it - R.run_gram_keys.begin());
                ranges.emplace_back(R.run_gram_runs.data() + R.run_gram_off[k], R.run_gram_runs.data() + R.run_gram_off[k + 1]);
            }
            if (ranges.empty())
                continue;
            std::sort(ranges.begin(), ranges.end(),
                      [](const auto& a, const auto& b) { return a.second - a.first < b.second - b.first; });
            have.assign(ranges[0].first, ranges[0].second);
            for (size_t k = 1; k < ranges.size() && !have.empty(); ++k)
            {
                next.clear();
                std::set_intersection(have.begin(), have.end(), ranges[k].first, ranges[k].second, std::back_inserter(next));
                have.swap(next);
            }
            for (const uint32_t r : have)
                take(r);
        }
        else
            // A needle of one or two bytes: every run of the fields asked, each field's runs standing together.
            for (const uint16_t fid : fids)
            {
                const std::string from{static_cast<char>(fid >> 8), static_cast<char>(fid & 0xff)};
                for (auto it = std::lower_bound(R.runs.begin(), R.runs.end(), from);
                     it != R.runs.end() && it->compare(0, 2, from) == 0; ++it)
                    take(static_cast<uint32_t>(it - R.runs.begin()));
            }
        out |= found - *deleted[i];
    }
    return out;
}

bitmap view::with_run_parts(std::string_view needle, const std::vector<std::string>& names, bitmap& unsure) const
{
    // The stretches of run bytes, folded, each with whether the needle goes on before it and after it.
    struct part
    {
        std::string text;
        bool before, after;
    };
    std::vector<part> parts;
    const std::string folded = text::casefold(needle);
    needle = folded;
    for (size_t i = 0; i < needle.size();)
    {
        if (!run_byte(static_cast<unsigned char>(needle[i])))
        {
            ++i;
            continue;
        }
        part p{{}, i > 0, false};
        for (; i < needle.size() && run_byte(static_cast<unsigned char>(needle[i])); ++i)
            p.text += needle[i];
        p.after = i < needle.size();
        parts.push_back(std::move(p));
    }
    if (parts.empty())
        return live;
    if (parts.size() == 1 && !parts[0].before && !parts[0].after)
        return with_runs(needle, names, unsure);
    std::vector<uint16_t> fids;
    for (const auto& f : names)
        if (const int id = fields->find(f); id >= 0)
            fids.push_back(static_cast<uint16_t>(id));
    std::sort(fids.begin(), fids.end());
    bitmap out;
    std::vector<uint32_t> grams, have, next;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        const segment& s = *segs[i];
        if (!s.has_runs)
        {
            unsure |= s.all() - *deleted[i];
            continue;
        }
        const auto rref = s.run_postings();
        const segment::run_set& R = *rref;
        std::optional<bitmap> seg_docs;
        for (const part& p : parts)
        {
            bitmap found;
            const auto take = [&](uint32_t r) {
                found |= bitmap::from_sorted(R.run_docs.data() + R.run_off[r], R.run_off[r + 1] - R.run_off[r]);
            };
            for (const uint16_t fid : fids)
            {
                std::string key{static_cast<char>(fid >> 8), static_cast<char>(fid & 0xff)};
                key += p.text;
                if (p.before && p.after)
                {
                    // Separators on both sides: the run is the stretch itself.
                    if (const auto it = std::lower_bound(R.runs.begin(), R.runs.end(), key); it != R.runs.end() && *it == key)
                        take(static_cast<uint32_t>(it - R.runs.begin()));
                }
                else if (p.before)
                {
                    // A separator before it and none after, the needle's last stretch: the run starts with it, the
                    // field's runs that do standing together.
                    for (auto it = std::lower_bound(R.runs.begin(), R.runs.end(), key);
                         it != R.runs.end() && it->compare(0, key.size(), key) == 0; ++it)
                        take(static_cast<uint32_t>(it - R.runs.begin()));
                }
                else
                {
                    // The needle's first stretch, a separator after it: the run ends with it, found through the runs'
                    // trigrams where it has three bytes, else among every run of the field.
                    const std::string_view want = p.text;
                    const auto ends = [&](uint32_t r) {
                        const std::string& run = R.runs[r];
                        if (run.size() < 2 + want.size() || run.compare(0, 2, key, 0, 2) != 0)
                            return;
                        if (std::string_view(run).substr(run.size() - want.size()) == want)
                            take(r);
                    };
                    grams.clear();
                    grams_of(want, grams);
                    if (!grams.empty())
                    {
                        have.clear();
                        bool first = true;
                        for (const uint32_t g : grams)
                        {
                            const auto it = std::lower_bound(R.run_gram_keys.begin(), R.run_gram_keys.end(), g);
                            if (it == R.run_gram_keys.end() || *it != g)
                            {
                                have.clear();
                                break;
                            }
                            const size_t k = static_cast<size_t>(it - R.run_gram_keys.begin());
                            const uint32_t* b = R.run_gram_runs.data() + R.run_gram_off[k];
                            const uint32_t* e = R.run_gram_runs.data() + R.run_gram_off[k + 1];
                            if (first)
                                have.assign(b, e);
                            else
                            {
                                next.clear();
                                std::set_intersection(have.begin(), have.end(), b, e, std::back_inserter(next));
                                have.swap(next);
                            }
                            first = false;
                        }
                        for (const uint32_t r : have)
                            ends(r);
                    }
                    else
                        for (auto it = std::lower_bound(R.runs.begin(), R.runs.end(), key.substr(0, 2));
                             it != R.runs.end() && it->compare(0, 2, key, 0, 2) == 0; ++it)
                            ends(static_cast<uint32_t>(it - R.runs.begin()));
                }
            }
            seg_docs = seg_docs ? *seg_docs & found : found;
            if (seg_docs->empty())
                break;
        }
        if (seg_docs)
            out |= *seg_docs - *deleted[i];
    }
    return out;
}

std::vector<float> view::vector_of(ordinal o, std::string_view embedder) const
{
    size_t s = 0, l = 0;
    if (!locate(o, s, l))
        return {};
    const hnsw* g = segs[s]->vectors_of(embedder);
    if (!g)
        return {};
    const size_t n = g->node_of(o);
    if (n == g->size())
        return {};
    const auto v = g->vector_at(n);
    return std::vector<float>(v.begin(), v.end());
}

std::optional<ordinal> view::find_key(std::string_view key) const
{
    const std::string k(key);
    for (size_t i = segs.size(); i-- > 0;)
    {
        const auto it = segs[i]->key_local.find(k);
        if (it == segs[i]->key_local.end())
            continue;
        const ordinal o = segs[i]->ordinals[it->second];
        if (!deleted[i]->contains(o))
            return o;
    }
    return std::nullopt;
}

std::map<std::string, uint64_t> view::field_distribution() const
{
    std::map<std::string, uint64_t> out;
    for (size_t i = 0; i < segs.size(); ++i)
        for (const uint16_t fid : segs[i]->facet_fids())
        {
            const auto fr = segs[i]->facet_of(fid);
            if (!fr)
                continue;
            const segment::facet& f = *fr;
            const uint64_t n = deleted[i]->empty() ? f.exists.size() : (f.exists - *deleted[i]).size();
            if (n)
                out[fields->name(fid)] += n;
        }
    return out;
}

namespace
{

// The live values a search on this thread read as it began (live_scope), with the slot they are of.
thread_local const live_slot* t_live_slot = nullptr;
thread_local std::shared_ptr<const live_state> t_live;

// The live values a read of `v` sees: its search's, else what the slot holds now.
std::shared_ptr<const live_state> live_now(const view& v)
{
    if (!v.live_values)
        return nullptr;
    if (t_live_slot == v.live_values.get())
        return t_live;
    return v.live_values->load();
}

// Document `o` given `value` of a live field (none: no value), out of whatever value it had.
void set_live_value(view::field_values& fv, ordinal o, const std::optional<std::string>& value)
{
    for (bitmap& b : fv.string_docs)
        b.remove(o);
    for (bitmap& b : fv.number_docs)
        b.remove(o);
    fv.exists.remove(o);
    if (!value)
        return;
    const std::string norm = facet_norm(*value);
    const auto it = std::lower_bound(fv.strings.begin(), fv.strings.end(), norm);
    const size_t at = static_cast<size_t>(it - fv.strings.begin());
    if (it == fv.strings.end() || *it != norm)
    {
        fv.strings.insert(fv.strings.begin() + static_cast<std::ptrdiff_t>(at), norm);
        fv.originals.insert(fv.originals.begin() + static_cast<std::ptrdiff_t>(at), *value);
        fv.string_docs.insert(fv.string_docs.begin() + static_cast<std::ptrdiff_t>(at), bitmap{});
    }
    fv.string_docs[at].add(o);
    fv.exists.add(o);
}

// The value document `o` has of a live field, none where it has none.
std::optional<std::string> live_value_of(const view::field_values& fv, ordinal o)
{
    for (size_t i = 0; i < fv.string_docs.size(); ++i)
        if (fv.string_docs[i].contains(o))
            return fv.originals[i];
    return std::nullopt;
}

// A field's values per document up to ordinal `n`, from its values by value.
std::shared_ptr<view::value_column> column_of(const view::field_values& vals, size_t n)
{
    auto col = std::make_shared<view::value_column>();
    col->off.assign(n + 1, 0);
    const auto count = [&](const bitmap& b) {
        b.each([&](uint32_t o) {
            if (o < n)
                ++col->off[o + 1];
            return true;
        });
    };
    for (const bitmap& b : vals.number_docs)
        count(b);
    for (const bitmap& b : vals.string_docs)
        count(b);
    for (size_t o = 0; o < n; ++o)
        col->off[o + 1] += col->off[o];
    col->ids.resize(col->off[n]);
    std::vector<uint32_t> at(col->off.begin(), col->off.end() - 1);
    const auto place = [&](const bitmap& b, uint32_t id) {
        b.each([&](uint32_t o) {
            if (o < n)
                col->ids[at[o]++] = id;
            return true;
        });
    };
    for (size_t i = 0; i < vals.number_docs.size(); ++i)
        place(vals.number_docs[i], static_cast<uint32_t>(i));
    for (size_t i = 0; i < vals.string_docs.size(); ++i)
        place(vals.string_docs[i], static_cast<uint32_t>(vals.numbers.size() + i));
    return col;
}

}   // namespace

live_scope::live_scope(const view& v) : m_prev_slot(t_live_slot), m_prev(std::move(t_live))
{
    t_live_slot = v.live_values.get();
    t_live = v.live_values ? v.live_values->load() : nullptr;
}

live_scope::~live_scope()
{
    t_live_slot = m_prev_slot;
    t_live = std::move(m_prev);
}

view::field_values view::values_of(std::string_view field, bool with_children) const
{
    return *values_ref(field, with_children);
}

std::shared_ptr<const view::field_values> view::values_ref(std::string_view field, bool with_children) const
{
    // A live field's values are its search's live state, never kept with the view, which a live change keeps.
    if (const auto lv = live_now(*this))
        if (const auto it = lv->fields.find(field); it != lv->fields.end())
            return it->second;
    const bool keep = !cache_deferring_now();
    std::pair<std::string, bool> key{std::string(field), with_children};
    if (keep)
    {
        std::lock_guard lock(values_kept.mu);
        if (const auto it = values_kept.made.find(key); it != values_kept.made.end())
            return it->second;
    }
    auto made = std::make_shared<field_values>();
    field_values& out = *made;
    std::map<std::string, std::pair<std::string, bitmap>> strings;
    std::map<double, bitmap> numbers;
    for (size_t i = 0; i < segs.size(); ++i)
    {
        const bitmap& gone = *deleted[i];
        for (const uint16_t fid : segs[i]->facet_fids())
        {
            const std::string& name = fields->name(fid);
            const bool mine = name == field || (with_children && name.size() > field.size() &&
                                                name.compare(0, field.size(), field) == 0 && name[field.size()] == '.');
            if (!mine)
                continue;
            const auto fr = segs[i]->facet_of(fid);
            if (!fr)
                continue;
            const segment::facet& f = *fr;
            for (size_t k = 0; k < f.strings.size(); ++k)
            {
                bitmap d = gone.empty() ? f.string_docs[k] : f.string_docs[k] - gone;
                if (d.empty())
                    continue;
                auto& slot = strings[f.strings[k]];
                if (slot.second.empty() || d.min() < slot.second.min())
                    slot.first = f.originals[k];
                slot.second |= d;
            }
            for (size_t k = 0; k < f.numbers.size(); ++k)
            {
                bitmap d = gone.empty() ? f.number_docs[k] : f.number_docs[k] - gone;
                if (!d.empty())
                    numbers[f.numbers[k]] |= d;
            }
            out.exists |= gone.empty() ? f.exists : f.exists - gone;
            out.nulls |= gone.empty() ? f.nulls : f.nulls - gone;
            out.empties |= gone.empty() ? f.empties : f.empties - gone;
        }
    }
    for (auto& [norm, slot] : strings)
    {
        out.strings.push_back(norm);
        out.originals.push_back(std::move(slot.first));
        out.string_docs.push_back(std::move(slot.second));
    }
    for (auto& [v, d] : numbers)
    {
        out.numbers.push_back(v);
        out.number_docs.push_back(std::move(d));
    }
    if (keep)
    {
        std::lock_guard lock(values_kept.mu);
        values_kept.made.emplace(std::move(key), made);
    }
    return made;
}

// A field's dense values as rows of bits up to ordinal `n`: a row is smaller than its value's list of documents.
std::shared_ptr<view::value_rows> rows_of(const view::field_values& vals, size_t n)
{
    auto r = std::make_shared<view::value_rows>();
    r->words = (n + 63) / 64;
    r->at.assign(vals.numbers.size() + vals.strings.size(), view::value_rows::no_row);
    const auto add = [&](const bitmap& d, size_t id) {
        const uint64_t k = d.size();
        if (k <= r->words)
        {
            r->sparse_docs += k;
            return;
        }
        r->at[id] = r->dense++;
        r->bits.resize(r->bits.size() + r->words);
        d.to_words(r->bits.data() + size_t{r->at[id]} * r->words, r->words);
    };
    for (size_t i = 0; i < vals.number_docs.size(); ++i)
        add(vals.number_docs[i], i);
    for (size_t i = 0; i < vals.string_docs.size(); ++i)
        add(vals.string_docs[i], vals.numbers.size() + i);
    return r;
}

std::shared_ptr<const view::value_rows> view::rows_ref(std::string_view field) const
{
    if (const auto lv = live_now(*this); lv && lv->fields.count(field))
        return nullptr;
    const bool keep = !cache_deferring_now();
    if (keep)
    {
        std::lock_guard lock(values_kept.mu);
        if (const auto it = values_kept.rows.find(std::string(field)); it != values_kept.rows.end())
            return it->second;
    }
    std::shared_ptr<const value_rows> r = rows_of(*values_ref(field, false), live.empty() ? 0 : size_t{live.max()} + 1);
    if (keep)
    {
        std::lock_guard lock(values_kept.mu);
        values_kept.rows.emplace(std::string(field), r);
    }
    return r;
}

std::shared_ptr<const view::value_column> view::column_ref(std::string_view field) const
{
    const size_t n = live.empty() ? 0 : static_cast<size_t>(live.max()) + 1;
    // A live field's column is kept with the live state it is made from, for the views up to the same ordinal.
    if (const auto lv = live_now(*this))
        if (const auto it = lv->fields.find(field); it != lv->fields.end())
        {
            const std::string key = std::string(field) + '\x1f' + std::to_string(n);
            std::lock_guard lock(lv->columns.mu);
            auto& made = lv->columns.made[key];
            if (!made)
                made = column_of(*it->second, n);
            return made;
        }
    const bool keep = !cache_deferring_now();
    if (keep)
    {
        std::lock_guard lock(values_kept.mu);
        if (const auto it = values_kept.columns.find(std::string(field)); it != values_kept.columns.end())
            return it->second;
    }
    std::shared_ptr<const value_column> col = column_of(*values_ref(field, false), n);
    if (keep)
    {
        std::lock_guard lock(values_kept.mu);
        values_kept.columns.emplace(std::string(field), col);
    }
    return col;
}

namespace
{

bool as_number(std::string_view s, double& d)
{
    while (!s.empty() && s.front() == ' ')
        s.remove_prefix(1);
    while (!s.empty() && s.back() == ' ')
        s.remove_suffix(1);
    if (!s.empty() && s.front() == '+')
        s.remove_prefix(1);
    const auto r = std::from_chars(s.data(), s.data() + s.size(), d);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size() && std::isfinite(d);
}

bitmap union_range(const std::vector<bitmap>& docs, size_t from, size_t to)
{
    bitmap out;
    for (size_t i = from; i < to; ++i)
        out |= docs[i];
    return out;
}

}   // namespace

bitmap view::filtered(const filter_node& f, bool contains_enabled) const
{
    using k = filter_node::kind;
    switch (f.k)
    {
        case k::all_of:
        {
            bitmap acc = live;
            for (const auto& c : f.kids)
            {
                acc &= filtered(c, contains_enabled);
                if (acc.empty())
                    break;
            }
            return acc;
        }
        case k::any_of:
        {
            bitmap acc;
            for (const auto& c : f.kids)
                acc |= filtered(c, contains_enabled);
            return acc;
        }
        case k::negate: return f.kids.empty() ? live : live - filtered(f.kids[0], contains_enabled);
        case k::geo_radius:
        case k::geo_box:
        case k::geo_polygon:
        {
            std::vector<ordinal> hit;
            for (size_t i = 0; i < segs.size(); ++i)
            {
                const auto gp = segs[i]->geo_points();
                const segment::geo_set& s = *gp;
                for (size_t g = 0; g < s.geo_doc.size(); ++g)
                {
                    if (deleted[i]->contains(s.geo_doc[g]))
                        continue;
                    const double lat = s.geo_lat[g], lng = s.geo_lng[g];
                    bool in = false;
                    if (f.k == k::geo_radius)
                        in = geo::haversine_m(f.geo[0], f.geo[1], lat, lng) <= f.geo[2];
                    else if (f.k == k::geo_box)
                        in = geo::in_box(f.geo[0], f.geo[1], f.geo[2], f.geo[3], lat, lng);
                    else
                        in = geo::in_polygon(f.geo, lat, lng);
                    if (in)
                        hit.push_back(s.geo_doc[g]);
                }
            }
            std::sort(hit.begin(), hit.end());
            return bitmap::from_sorted(hit);
        }
        default: break;
    }
    const auto held = values_ref(f.field);
    const field_values& v = *held;
    const auto equal = [&](std::string_view value) {
        bitmap out;
        const std::string norm = facet_norm(value);
        const auto it = std::lower_bound(v.strings.begin(), v.strings.end(), norm);
        if (it != v.strings.end() && *it == norm)
            out |= v.string_docs[static_cast<size_t>(it - v.strings.begin())];
        double d = 0;
        if (as_number(value, d))
        {
            const auto n = std::lower_bound(v.numbers.begin(), v.numbers.end(), d);
            if (n != v.numbers.end() && *n == d)
                out |= v.number_docs[static_cast<size_t>(n - v.numbers.begin())];
        }
        return out;
    };
    // Numbers in [lo, hi] (each bound open or closed), and strings in the same bounds compared as normalized text.
    const auto between = [&](const std::string* lo, bool lo_in, const std::string* hi, bool hi_in) {
        bitmap out;
        double a = -INFINITY, b = INFINITY;
        const bool lo_num = !lo || as_number(*lo, a);
        const bool hi_num = !hi || as_number(*hi, b);
        if (lo_num && hi_num)
        {
            const auto from = lo_in ? std::lower_bound(v.numbers.begin(), v.numbers.end(), a)
                                    : std::upper_bound(v.numbers.begin(), v.numbers.end(), a);
            const auto to = hi_in ? std::upper_bound(v.numbers.begin(), v.numbers.end(), b)
                                  : std::lower_bound(v.numbers.begin(), v.numbers.end(), b);
            if (from < to)
                out |= union_range(v.number_docs, static_cast<size_t>(from - v.numbers.begin()),
                                   static_cast<size_t>(to - v.numbers.begin()));
        }
        const std::string ln = lo ? facet_norm(*lo) : std::string(), hn = hi ? facet_norm(*hi) : std::string();
        size_t from = 0, to = v.strings.size();
        if (lo)
            from = static_cast<size_t>((lo_in ? std::lower_bound(v.strings.begin(), v.strings.end(), ln)
                                              : std::upper_bound(v.strings.begin(), v.strings.end(), ln)) -
                                       v.strings.begin());
        if (hi)
            to = static_cast<size_t>((hi_in ? std::upper_bound(v.strings.begin(), v.strings.end(), hn)
                                            : std::lower_bound(v.strings.begin(), v.strings.end(), hn)) -
                                     v.strings.begin());
        // Numeric bounds compare numbers (strings that read as numbers among them), others compare text.
        if (from < to && !(lo_num && hi_num))
            out |= union_range(v.string_docs, from, to);
        return out;
    };
    switch (f.k)
    {
        case k::equal: return equal(f.values[0]);
        case k::not_equal: return live - equal(f.values[0]);
        case k::in:
        {
            bitmap out;
            for (const auto& value : f.values)
                out |= equal(value);
            return out;
        }
        case k::greater: return between(&f.values[0], false, nullptr, false);
        case k::greater_eq: return between(&f.values[0], true, nullptr, false);
        case k::less: return between(nullptr, false, &f.values[0], false);
        case k::less_eq: return between(nullptr, false, &f.values[0], true);
        case k::range: return between(&f.values[0], true, &f.values[1], true);
        case k::exists: return v.exists;
        case k::is_null: return v.nulls;
        case k::is_empty: return v.empties;
        case k::contains:
        case k::starts_with:
        {
            bitmap out;
            if (f.k == k::contains && !contains_enabled)
                return out;
            const std::string needle = facet_norm(f.values[0]);
            for (size_t i = 0; i < v.strings.size(); ++i)
                if (f.k == k::starts_with ? v.strings[i].compare(0, needle.size(), needle) == 0
                                          : v.strings[i].find(needle) != std::string::npos)
                    out |= v.string_docs[i];
            return out;
        }
        default: return {};
    }
}

size_t view::memory() const
{
    size_t n = live.memory();
    for (size_t i = 0; i < segs.size(); ++i)
        n += segs[i]->memory() + deleted[i]->memory();
    return n;
}

// ---- the index ----

namespace
{

std::string seg_name(uint64_t id)
{
    return "seg-" + std::to_string(id);
}

// A segment's vectors written beside it, where it has any, and read from there from now on; true where there are none.
bool write_vectors_file(const std::string& dir, uint64_t id, segment& seg, bool sync, std::string& why)
{
    if (seg.vectors.empty() || dir.empty())
        return true;
    std::string bytes;
    seg.write_vectors(bytes);
    const std::string path = dir + "/" + seg_name(id) + ".v";
    return replace_file(path, bytes, sync ? durability::data_and_dir : durability::none, &why) &&
           seg.open_vectors(path, why);
}

std::string lower_ascii(std::string s)
{
    for (char& c : s)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + 32);
    return s;
}

}   // namespace

namespace
{

bool attach_docs_in(const index::options& o, segment& seg, uint64_t id, std::string& why)
{
    seg.stored = doc_file::open(o.dir + "/" + seg_name(id) + ".d", std::move(seg.doc_index), why);
    seg.doc_index = doc_table{};
    if (!seg.stored)
        return false;
    std::vector<std::string>().swap(seg.docs);
    return true;
}

bool write_file_in(const index::options& o, const std::string& name, std::string_view data, std::string& why)
{
    if (o.dir.empty())
        return true;
    return replace_file(o.dir + "/" + name, data, o.sync ? durability::data_and_dir : durability::none, &why);
}

}   // namespace

bool index::attach_docs(segment& seg, uint64_t id, std::string& why) const
{
    return attach_docs_in(m_opts, seg, id, why);
}

bool index::write_file(const std::string& name, std::string_view data, std::string& why) const
{
    return write_file_in(m_opts, name, data, why);
}

std::vector<uint64_t> index::disk_ids(const std::vector<uint64_t>& ids) const
{
    std::vector<uint64_t> out;
    for (const uint64_t id : ids)
        if (std::find(m_ram_ids.begin(), m_ram_ids.end(), id) == m_ram_ids.end())
            out.push_back(id);
    return out;
}

std::string index::manifest_text(const std::vector<uint64_t>& all_ids, const field_map& fields,
                                 std::string_view settings_text, const std::optional<std::string>& pk,
                                 uint64_t journal_from) const
{
    // RAM segments are no file: the journal holds their batches until a flush writes them.
    const std::vector<uint64_t> seg_ids = disk_ids(all_ids);
    std::string m = "{\"version\":1,\"journal\":" +
                    std::to_string(journal_from == UINT64_MAX ? m_journal_from : journal_from) + ",\"segments\":[";
    for (size_t i = 0; i < seg_ids.size(); ++i)
        m += (i ? "," : "") + std::to_string(seg_ids[i]);
    m += "],\"fields\":[";
    for (size_t i = 0; i < fields.size(); ++i)
    {
        if (i)
            m += ',';
        json::quote_into(m, fields.name(static_cast<uint16_t>(i)));
    }
    m += "],\"primaryKey\":";
    if (pk)
        json::quote_into(m, *pk);
    else
        m += "null";
    m += ",\"settings\":";
    json::quote_into(m, settings_text);
    m += "}";
    return m;
}

void index::republish(std::vector<std::shared_ptr<const segment>> segs, std::vector<uint64_t> ids,
                      std::shared_ptr<const field_map> fields, std::shared_ptr<const index_settings> settings,
                      std::string settings_text, std::optional<std::string> pk)
{
    auto v = std::make_shared<view>();
    v->segs = std::move(segs);
    v->fields = std::move(fields);
    v->settings = std::move(settings);
    v->settings_text = std::move(settings_text);
    v->primary_key = std::move(pk);
    v->generation = m_view ? m_view->generation + 1 : 1;
    if (!m_view || !m_view->cutter || !m_view->settings || m_view->settings->cuts_differently(*v->settings))
        v->cutter = std::make_shared<text_cutter>(v->settings->text());
    else
        v->cutter = m_view->cutter;
    // What each segment lost to the ones after it: their documents and their tombstones.
    bitmap seen;
    v->deleted.resize(v->segs.size());
    for (size_t i = v->segs.size(); i-- > 0;)
    {
        const segment& s = *v->segs[i];
        const bitmap mine = s.all();
        v->deleted[i] = std::make_shared<const bitmap>(mine & seen);
        v->live |= mine - seen;
        seen |= mine;
        seen |= bitmap::from_sorted(s.tombstones);
    }
    for (uint64_t gone_id : m_seg_ids)
        if (std::find(ids.begin(), ids.end(), gone_id) == ids.end())
            m_retired.push_back(gone_id);
    if (m_view)
        for (size_t i = 0; i < m_view->segs.size(); ++i)
            if (std::find(v->segs.begin(), v->segs.end(), m_view->segs[i]) == v->segs.end())
                m_retired_segs.push_back(m_view->segs[i]);
    m_seg_ids = std::move(ids);
    v->live_values = m_live;
    seed_live(*v);
    m_view = std::move(v);
}

void index::seed_live(const view& v)
{
    static const std::vector<std::string> none;
    const std::vector<std::string>& want = v.settings ? v.settings->roles.live : none;
    const auto now = m_live->load();
    const bool same = now ? now->fields.size() == want.size() &&
                                std::all_of(want.begin(), want.end(), [&](const std::string& f) { return now->fields.count(f) > 0; })
                          : want.empty();
    // A writer brings its values along batch by batch (carry_live); a reader, which publishes none, here from the view
    // it read before to this one.
    if (same && (!m_opts.reader || want.empty() || !m_view))
        return;
    const view* was = m_view.get();
    // The segments new to this view (a batch's, a merge's), whose documents are each looked at; any other document
    // kept its ordinal and its live value.
    std::vector<size_t> fresh;
    if (was)
        for (size_t i = 0; i < v.segs.size(); ++i)
            if (std::find(was->segs.begin(), was->segs.end(), v.segs[i]) == was->segs.end())
                fresh.push_back(i);
    auto next = std::make_shared<live_state>();
    for (const std::string& f : want)
    {
        std::shared_ptr<const view::field_values> kept;
        if (now)
            if (const auto it = now->fields.find(f); it != now->fields.end())
                kept = it->second;
        if (!kept || !was)
        {
            // A field made live: its documents' own values to begin with.
            next->fields.emplace(f, kept && !m_opts.reader ? kept
                                                           : std::make_shared<const view::field_values>(v.values_of(f, false)));
            continue;
        }
        if (!m_opts.reader)
        {
            next->fields.emplace(f, kept);
            continue;
        }
        // A live field is its source's: a document written again keeps its value whatever its text says, a new one
        // takes its text's, a gone one loses it -- as the writer's carry_live() has it.
        auto fv = std::make_shared<view::field_values>(*kept);
        for (bitmap& b : fv->string_docs)
            b &= v.live;
        fv->exists &= v.live;
        const int fid = v.fields ? v.fields->find(f) : -1;
        for (const size_t i : fresh)
        {
            const segment& sg = *v.segs[i];
            std::unordered_map<ordinal, std::string> text;
            if (fid >= 0)
                if (const auto fr = sg.facet_of(static_cast<uint16_t>(fid)))
                    for (size_t k = 0; k < fr->strings.size(); ++k)
                        fr->string_docs[k].each([&](uint32_t o) {
                            text[o] = fr->originals[k];
                            return true;
                        });
            for (size_t l = 0; l < sg.size(); ++l)
            {
                const ordinal o = sg.ordinals[l];
                if (v.deleted[i]->contains(o))
                    continue;
                size_t ws = 0, wl = 0;
                if (was->live.contains(o) && was->locate(o, ws, wl) && was->segs[ws]->keys[wl] == sg.keys[l])
                    continue;
                const auto t = text.find(o);
                set_live_value(*fv, o, t == text.end() ? std::nullopt : std::optional<std::string>(t->second));
            }
        }
        next->fields.emplace(f, std::move(fv));
    }
    m_live->store(std::move(next));
}

void index::carry_live(const staged_batch& staged, const segment& sg)
{
    const auto now = m_live->load();
    if (!now || now->fields.empty())
        return;
    auto next = std::make_shared<live_state>(*now);
    bitmap written;
    for (size_t i = 0; i < sg.size(); ++i)
        written.add(sg.ordinals[i]);
    for (const auto& [name, was] : now->fields)
    {
        auto fv = std::make_shared<view::field_values>(*was);
        // What a new document's text gives the field; one written again keeps its value, the source's.
        std::unordered_map<ordinal, std::string> given;
        if (const int fid = staged.fields.find(name); fid >= 0)
            if (const auto fr = sg.facet_of(static_cast<uint16_t>(fid)))
            {
                const segment::facet& f = *fr;
                for (size_t k = 0; k < f.strings.size(); ++k)
                    f.string_docs[k].each([&](uint32_t o) {
                        given[o] = f.originals[k];
                        return true;
                    });
            }
        for (const std::string& k : staged.deleted_keys)
            if (const auto it = m_keys.find(k); it != m_keys.end())
                set_live_value(*fv, it->second, std::nullopt);
        for (size_t i = 0; i < sg.size(); ++i)
        {
            const ordinal o = sg.ordinals[i];
            std::optional<std::string> value;
            if (const auto it = m_keys.find(sg.keys[i]); it != m_keys.end())
            {
                value = live_value_of(*was, it->second);
                set_live_value(*fv, it->second, std::nullopt);
            }
            else if (const auto g = given.find(o); g != given.end())
                value = g->second;
            set_live_value(*fv, o, value);
        }
        // A rebuild holds the batch's documents alone.
        if (staged.rebuild)
        {
            for (bitmap& b : fv->string_docs)
                b &= written;
            fv->exists &= written;
        }
        next->fields[name] = std::move(fv);
    }
    m_live->store(std::move(next));
}

size_t index::set_live(const std::vector<live_change>& changes)
{
    const auto now = m_live->load();
    if (!now || now->fields.empty())
        return 0;
    auto next = std::make_shared<live_state>(*now);
    std::map<std::string, std::shared_ptr<view::field_values>, std::less<>> touched;
    size_t n = 0;
    for (const live_change& c : changes)
    {
        const auto f = now->fields.find(c.field);
        if (f == now->fields.end())
            continue;
        if (c.key.empty())
        {
            // Every document the value: a source's snapshot of the field begins anew.
            auto& fv = touched[c.field];
            fv = std::make_shared<view::field_values>();
            if (c.value)
            {
                fv->strings.push_back(facet_norm(*c.value));
                fv->originals.push_back(*c.value);
                fv->string_docs.push_back(m_view->live);
                fv->exists = m_view->live;
            }
            ++n;
            continue;
        }
        // A reader keeps no keys of its own: its view finds the document.
        std::optional<ordinal> o;
        if (!m_opts.reader)
        {
            if (const auto k = m_keys.find(c.key); k != m_keys.end())
                o = k->second;
        }
        else
            o = m_view->find_key(c.key);
        if (!o)
            continue;
        auto& fv = touched[c.field];
        if (!fv)
            fv = std::make_shared<view::field_values>(*f->second);
        set_live_value(*fv, *o, c.value);
        ++n;
    }
    if (!n)
        return 0;
    for (auto& [name, fv] : touched)
        next->fields[name] = std::move(fv);
    m_live->store(std::move(next));
    return n;
}

std::vector<live_change> index::live_snapshot() const
{
    std::vector<live_change> out;
    const auto now = m_live->load();
    if (!now || m_opts.reader)
        return out;
    // Each document's values found by its ordinal, then named by its key in one pass over the keys.
    std::unordered_map<ordinal, std::vector<std::pair<const std::string*, const std::string*>>> held;
    for (const auto& [field, fv] : now->fields)
    {
        out.push_back({std::string(), field, std::nullopt});
        for (size_t i = 0; i < fv->originals.size() && i < fv->string_docs.size(); ++i)
            fv->string_docs[i].each([&](uint32_t o) {
                held[o].emplace_back(&field, &fv->originals[i]);
                return true;
            });
    }
    if (held.empty())
        return out;
    for (const auto& [key, o] : m_keys)
        if (const auto it = held.find(o); it != held.end())
            for (const auto& [field, value] : it->second)
                out.push_back({key, *field, *value});
    return out;
}

std::unique_ptr<index> index::create(const options& opts, std::optional<std::string> primary_key, std::string& why)
{
    std::unique_ptr<index> ix(new index(opts));
    if (!opts.dir.empty())
    {
        if (::mkdir(opts.dir.c_str(), 0700) != 0 && errno != EEXIST)
        {
            why = "cannot make " + opts.dir + ": " + std::strerror(errno);
            return nullptr;
        }
        if (!ix->write_file("MANIFEST", ix->manifest_text({}, field_map{}, "", primary_key), why))
            return nullptr;
    }
    ix->republish({}, {}, std::make_shared<field_map>(), std::make_shared<index_settings>(), "", primary_key);
    return ix;
}

bool index::load(std::string& why)
{
    std::string text;
    if (!read_whole_file(m_opts.dir + "/MANIFEST", text))
    {
        why = "no manifest in " + m_opts.dir;
        return false;
    }
    json::jvalue m;
    if (!json::json_reader(text).document(m))
    {
        why = "the manifest of " + m_opts.dir + " is not JSON";
        return false;
    }
    const jvalue* segs = value_at(m, "segments");
    const jvalue* names = value_at(m, "fields");
    const jvalue* pk = value_at(m, "primaryKey");
    const jvalue* settings = value_at(m, "settings");
    if (const jvalue* j = value_at(m, "journal"))
        std::from_chars(j->s.data(), j->s.data() + j->s.size(), m_journal_from);
    if (!segs || segs->k != jvalue::kind::array || !names || names->k != jvalue::kind::array)
    {
        why = "the manifest of " + m_opts.dir + " lacks its segments";
        return false;
    }
    auto fields = std::make_shared<field_map>();
    for (const jvalue& n : names->items)
        fields->id(n.s);
    std::vector<std::shared_ptr<const segment>> list;
    std::vector<uint64_t> ids;
    for (const jvalue& s : segs->items)
    {
        uint64_t id = 0;
        std::from_chars(s.s.data(), s.s.data() + s.s.size(), id);
        // A segment already held is the same file: segment files are written once and never changed.
        const auto held = std::find(m_seg_ids.begin(), m_seg_ids.end(), id);
        if (m_view && held != m_seg_ids.end())
        {
            list.push_back(m_view->segs[static_cast<size_t>(held - m_seg_ids.begin())]);
            ids.push_back(id);
            continue;
        }
        // Its postings and field lengths stay in the file, read in pages through the block cache (8.3.4).
        std::string docs_why, open_why;
        auto seg = segment::open_file(m_opts.dir + "/" + seg_name(id), open_why);
        if (!seg || (!seg->doc_index.empty() && !attach_docs(*seg, id, docs_why)) ||
            !seg->open_vectors(m_opts.dir + "/" + seg_name(id) + ".v", open_why))
        {
            why = "segment " + std::to_string(id) + " of " + m_opts.dir + " is damaged";
            return false;
        }
        seg->index_keys();
        if (m_next_seg->load() < id + 1)
            m_next_seg->store(id + 1);
        list.push_back(std::move(seg));
        ids.push_back(id);
    }
    std::optional<std::string> primary;
    if (pk && pk->k == jvalue::kind::string)
        primary = pk->s;
    republish(std::move(list), std::move(ids), std::move(fields),
              m_view ? m_view->settings : std::make_shared<index_settings>(),
              settings && settings->k == jvalue::kind::string ? settings->s : std::string(), primary);
    return true;
}

std::unique_ptr<index> index::open(const options& opts, std::string& why)
{
    std::unique_ptr<index> ix(new index(opts));
    if (!ix->manifest_changed() || !ix->load(why))
    {
        if (why.empty())
            why = "no manifest in " + opts.dir;
        return nullptr;
    }
    // A reader keeps no files of its own: what it does not name may be the writer's next segment.
    if (opts.reader)
        return ix;
    const view& v = *ix->m_view;
    for (size_t i = 0; i < v.segs.size(); ++i)
        for (size_t l = 0; l < v.segs[i]->size(); ++l)
            if (!v.deleted[i]->contains(v.segs[i]->ordinals[l]))
                ix->m_keys[v.segs[i]->keys[l]] = v.segs[i]->ordinals[l];
    // Files no manifest names are what a crash between a segment and its manifest left.
    if (DIR* d = ::opendir(opts.dir.c_str()))
    {
        while (const dirent* e = ::readdir(d))
        {
            const std::string n = e->d_name;
            if (n.rfind("seg-", 0) != 0 && n.find(".tmp") == std::string::npos)
                continue;
            uint64_t id = 0;
            if (n.rfind("seg-", 0) == 0)
                std::from_chars(n.data() + 4, n.data() + n.size(), id);
            if (n.find(".tmp") != std::string::npos ||
                std::find(ix->m_seg_ids.begin(), ix->m_seg_ids.end(), id) == ix->m_seg_ids.end())
                ::unlink((opts.dir + "/" + n).c_str());
        }
        ::closedir(d);
    }
    return ix;
}

bool index::manifest_changed()
{
    // By what it says, not by stat: replaced twice within one tick of the file system's clock, a manifest can come back
    // with the inode (ext4 hands a freed one out again), the size and the time it had one read before.
    std::string text;
    if (!read_whole_file(m_opts.dir + "/MANIFEST", text) || text == m_manifest_seen)
        return false;
    m_manifest_seen = std::move(text);
    return true;
}

bool index::refresh(std::string& why)
{
    if (!m_opts.reader || !manifest_changed())
        return true;
    if (load(why))
        return true;
    // A segment the writer merged away meanwhile: the next manifest names what replaced it.
    m_manifest_seen.clear();
    return false;
}

void index::adopt_settings(std::shared_ptr<const index_settings> settings)
{
    const view& v = *m_view;
    republish(v.segs, m_seg_ids, v.fields, std::move(settings), v.settings_text, v.primary_key);
}

bool infer_primary_key(const std::vector<write_op>& ops, std::string& out, std::string& code, std::string& why)
{
    for (const write_op& op : ops)
        if (op.k == write_op::kind::replace || op.k == write_op::kind::update)
        {
            std::vector<std::string> found;
            for (const auto& [name, value] : op.doc.members)
            {
                const std::string l = lower_ascii(name);
                if (l.size() >= 2 && l.compare(l.size() - 2, 2, "id") == 0)
                    found.push_back(name);
            }
            std::sort(found.begin(), found.end());
            if (found.empty())
            {
                code = "index_primary_key_no_candidate_found";
                why = "The primary key inference failed as the engine did not find any field ending with `id` in its "
                      "name. Please specify the primary key manually using the `primaryKey` query parameter.";
                return false;
            }
            if (found.size() > 1)
            {
                std::string list;
                for (size_t i = 0; i < found.size(); ++i)
                    list += (i ? " and '" : "'") + found[i] + "'";
                code = "index_primary_key_multiple_candidates_found";
                why = "The primary key inference failed as the engine found " + std::to_string(found.size()) +
                      " fields ending with `id` in their names: " + list +
                      ". Please specify the primary key manually using the `primaryKey` query parameter.";
                return false;
            }
            out = found[0];
            return true;
        }
    return false;
}

uint32_t partition_of(std::string_view key, uint32_t partitions)
{
    return partitions <= 1 ? 0 : static_cast<uint32_t>(socketley::xxhash::xxh64(key.data(), key.size()) % partitions);
}

staged_batch index::stage(std::vector<write_op>& ops, std::optional<std::string> pk_hint,
                          std::shared_ptr<const index_settings> settings, std::optional<std::string> settings_text) const
{
    const view& v = *m_view;
    staged_batch out;
    out.at = m_view;
    out.seg_ids = m_seg_ids;
    out.fields = *v.fields;
    out.settings = settings ? settings : v.settings;
    out.settings_text = settings_text ? *settings_text : v.settings_text;
    out.primary_key = v.primary_key;
    out.rebuild = settings && v.settings->cuts_differently(*settings);
    const auto fail = [&](std::string code, std::string why) {
        out.error_code = std::move(code);
        out.error = std::move(why);
        out.docs.clear();
        return out;
    };
    // An index that keeps fields unstored cannot cut its documents again: what it did not store is gone.
    if (out.rebuild && !v.settings->roles.stores_all() && !v.segs.empty())
        return fail("invalid_settings_stored_attributes",
                    "This change cuts every document again, and the index does not store every field "
                    "(`x-socketley-storedAttributes`): send the documents again into an index with the new settings.");
    // The primary key: the index's, else the one the write names, else the one field of the first document ending
    // in `id`.
    if (pk_hint && out.primary_key && *pk_hint != *out.primary_key)
        return fail("index_primary_key_already_exists", "Index already has a primary key: `" + *out.primary_key + "`.");
    if (!out.primary_key && pk_hint)
        out.primary_key = pk_hint;
    if (!out.primary_key)
    {
        std::string pk, code, why;
        if (!infer_primary_key(ops, pk, code, why))
        {
            // A batch with no document to take it from keeps none.
            if (!code.empty())
                return fail(std::move(code), std::move(why));
        }
        else
            out.primary_key = std::move(pk);
    }

    // The batch's view of each key it touches: its ordinal and, while it lives, its document.
    struct state
    {
        ordinal o;
        bool live;
        bool staged;       // its document is in this batch
        size_t at;         // where in out.docs
        bool existed;      // it was in the view before the batch
    };
    std::unordered_map<std::string, state> touched;
    bitmap taken = v.live;
    bitmap freed_now;
    std::vector<ordinal> free_list;
    {
        // Ordinals below the highest live one that nothing holds, lowest first, then those after it.
        const uint32_t top = v.live.empty() ? 0 : v.live.max() + 1;
        const bitmap holes = bitmap::range(0, top) - v.live;
        holes.each([&](uint32_t x) {
            free_list.push_back(x);
            return true;
        });
    }
    size_t next_free = 0;
    uint32_t next_new = v.live.empty() ? 0 : v.live.max() + 1;
    const auto allocate = [&]() -> ordinal {
        if (next_free < free_list.size())
            return free_list[next_free++];
        return next_new++;
    };
    const auto lookup = [&](const std::string& key) -> state* {
        if (const auto it = touched.find(key); it != touched.end())
            return &it->second;
        const auto it = m_keys.find(key);
        if (it == m_keys.end())
            return nullptr;
        return &touched.emplace(key, state{it->second, true, false, 0, true}).first->second;
    };
    const auto remove = [&](const std::string& key) {
        state* s = lookup(key);
        if (!s || !s->live)
            return false;
        s->live = false;
        if (s->staged)
            out.docs[s->at].key.clear();
        if (s->existed)
            out.tombstones.push_back(s->o);
        out.deleted_keys.push_back(key);
        ++out.deleted;
        return true;
    };

    std::vector<std::pair<std::string, jvalue>> rebuilt;
    if (out.rebuild)
    {
        // Every live document cut again, by the new rules, into one new set of segments.
        for (size_t i = 0; i < v.segs.size(); ++i)
            for (size_t l = 0; l < v.segs[i]->size(); ++l)
            {
                const ordinal o = v.segs[i]->ordinals[l];
                if (v.deleted[i]->contains(o))
                    continue;
                staged_doc d;
                d.o = o;
                d.key = v.segs[i]->keys[l];
                json::json_reader(v.segs[i]->doc(l).text, json::json_policy{json::document_depth, true, false, false}).document(d.doc);
                touched[d.key] = state{o, true, true, out.docs.size(), true};
                out.docs.push_back(std::move(d));
            }
    }

    for (write_op& op : ops)
    {
        switch (op.k)
        {
            case write_op::kind::clear:
                for (const auto& [key, o] : m_keys)
                    remove(key);
                for (auto& [key, s] : touched)
                    if (s.live)
                        remove(key);
                break;
            case write_op::kind::remove: remove(op.key); break;
            case write_op::kind::remove_filter:
            {
                const bitmap hit = v.filtered(op.filter);
                hit.each([&](uint32_t o) {
                    size_t s = 0, l = 0;
                    if (v.locate(o, s, l))
                        remove(v.segs[s]->keys[l]);
                    return true;
                });
                break;
            }
            case write_op::kind::replace:
            case write_op::kind::update:
            {
                const jvalue* id = value_at(op.doc, *out.primary_key);
                if (!id)
                {
                    std::string doc;
                    write_json(doc, op.doc);
                    return fail("missing_document_id",
                                "Document doesn't have a `" + *out.primary_key + "` attribute: `" + doc + "`.");
                }
                if (!key_valid(*id))
                {
                    std::string val;
                    write_json(val, *id);
                    return fail("invalid_document_id",
                                "Document identifier `" + val +
                                    "` is invalid. A document identifier can be of type integer or string, only "
                                    "composed of alphanumeric characters (a-z A-Z 0-9), hyphens (-) and underscores "
                                    "(_), and can not be more than 511 bytes.");
                }
                const std::string key = key_text(*id);
                state* s = lookup(key);
                if (op.only_existing && (!s || !s->live))
                    break;
                jvalue doc = std::move(op.doc);
                if (op.k == write_op::kind::update && s && s->live)
                {
                    // Add or update: the fields given replace those of the same name, the others stay.
                    jvalue base;
                    if (s->staged)
                        base = out.docs[s->at].doc;
                    else
                        json::json_reader(v.doc(s->o), json::json_policy{json::document_depth, true, false, false}).document(base);
                    for (auto& [name, value] : doc.members)
                    {
                        bool done = false;
                        for (auto& [bn, bv] : base.members)
                            if (bn == name)
                            {
                                bv = std::move(value);
                                done = true;
                                break;
                            }
                        if (!done)
                            base.members.emplace_back(name, std::move(value));
                    }
                    doc = std::move(base);
                }
                ++out.indexed;
                if (s && s->staged && s->live)
                {
                    out.docs[s->at].doc = std::move(doc);
                    break;
                }
                if (!s)
                {
                    const ordinal o = allocate();
                    s = &touched.emplace(key, state{o, true, false, 0, false}).first->second;
                }
                else if (!s->live)
                {
                    // Deleted earlier in this batch: it comes back under a new number, as a new document.
                    if (s->staged)
                        out.docs[s->at].key.clear();
                    s->o = allocate();
                    s->existed = false;
                    s->live = true;
                }
                s->staged = true;
                s->at = out.docs.size();
                out.docs.push_back(staged_doc{s->o, key, std::move(doc)});
                break;
            }
        }
    }
    (void)taken;
    (void)freed_now;
    // Documents deleted again within the batch are dropped.
    out.docs.erase(std::remove_if(out.docs.begin(), out.docs.end(), [](const staged_doc& d) { return d.key.empty(); }),
                   out.docs.end());
    return out;
}

built_batch index::build(staged_batch& staged, bool ram, socketley::parallel_batch* lanes) const
{
    built_batch b;
    b.ram = ram && !m_opts.dir.empty() && !staged.rebuild;
    const auto held = staged.at ? staged.at : m_view;
    const auto cutter = !staged.rebuild && staged.settings == held->settings
                            ? held->cutter
                            : std::make_shared<text_cutter>(staged.settings->text());
    // The words the index holds already, by documents, which decompounding weighs its splits by.
    const std::function<uint64_t(std::string_view)> vocabulary = [held](std::string_view w) -> uint64_t {
        uint64_t n = 0;
        for (const auto& seg : held->segs)
        {
            const auto it = std::lower_bound(seg->words.begin(), seg->words.end(), w);
            if (it != seg->words.end() && *it == w)
            {
                const size_t k = static_cast<size_t>(it - seg->words.begin());
                n += seg->word_post[k + 1] - seg->word_post[k];
            }
        }
        return n;
    };
    // A batch of many documents, where the index splits no compounds by the batch's words, is built as up to four
    // segments of at least split_docs documents at once, one a lane, each with all of its own work, files too.
    constexpr size_t split_docs = 1024;
    const size_t k = lanes && !staged.rebuild && !b.ram && !staged.settings->roles.decompound && staged.fields.size()
                         ? std::min<size_t>({lanes->lanes(), 4, staged.docs.size() / split_docs})
                         : 1;
    if (k >= 2)
    {
        std::sort(staged.docs.begin(), staged.docs.end(),
                  [](const staged_doc& x, const staged_doc& y) { return x.o < y.o; });
        std::vector<std::vector<staged_doc>> part(k);
        const size_t n = staged.docs.size();
        for (size_t i = 0; i < k; ++i)
            part[i].assign(std::make_move_iterator(staged.docs.begin() + static_cast<std::ptrdiff_t>(n * i / k)),
                           std::make_move_iterator(staged.docs.begin() + static_cast<std::ptrdiff_t>(n * (i + 1) / k)));
        std::vector<field_map> fm(k, staged.fields);
        std::vector<std::shared_ptr<segment>> segs(k);
        lanes->run(k, [&](size_t i, unsigned) {
            segs[i] = build_segment(part[i], i == 0 ? staged.tombstones : std::vector<ordinal>{}, fm[i], *cutter,
                                    &staged.settings->roles, vocabulary, staged.primary_key.value_or(std::string()),
                                    nullptr);
        }, 2);
        bool same = true;
        for (const field_map& f : fm)
            same = same && f.size() == staged.fields.size();
        if (same)
        {
            std::vector<uint64_t> id(k);
            for (size_t i = 0; i < k; ++i)
                id[i] = m_next_seg->fetch_add(1);
            std::vector<std::string> why(k);
            std::vector<char> ok(k, 1);
            lanes->run(k, [&](size_t i, unsigned) {
                segment& seg = *segs[i];
                seg.index_keys();
                if (m_opts.dir.empty())
                    return;
                if (!seg.ordinals.empty())
                {
                    std::string file;
                    doc_writer w([&file](std::string_view block) {
                        file.append(block);
                        return true;
                    });
                    for (const std::string& d : seg.docs)
                        w.add(d);
                    w.finish();
                    seg.doc_index = w.take();
                    if (!write_file(seg_name(id[i]) + ".d", file, why[i]))
                        ok[i] = 0;
                }
                std::string bytes;
                seg.write(bytes);
                const bool any = !seg.ordinals.empty() || !seg.tombstones.empty();
                if (ok[i] && !write_vectors_file(m_opts.dir, id[i], seg, m_opts.sync, why[i]))
                    ok[i] = 0;
                if (ok[i] && any && !write_file(seg_name(id[i]), bytes, why[i]))
                    ok[i] = 0;
                if (ok[i] && any && !seg.page_out(m_opts.dir + "/" + seg_name(id[i]), why[i]))
                    ok[i] = 0;
                if (ok[i] && !seg.doc_index.empty() && !attach_docs(seg, id[i], why[i]))
                    ok[i] = 0;
            }, 2);
            std::vector<uint64_t> ids = staged.at ? staged.seg_ids : m_seg_ids;
            for (size_t i = 0; i < k; ++i)
                if (!segs[i]->ordinals.empty() || !segs[i]->tombstones.empty())
                    ids.push_back(id[i]);
            b.manifest = manifest_text(ids, staged.fields, staged.settings_text, staged.primary_key);
            for (size_t i = 0; i < k && b.ok; ++i)
                if (!ok[i])
                {
                    b.ok = false;
                    b.error = why[i];
                }
            if (b.ok && !m_opts.dir.empty() && !write_file("MANIFEST", b.manifest, b.error))
                b.ok = false;
            b.seg_id = id[0];
            b.seg = std::move(segs[0]);
            for (size_t i = 1; i < k; ++i)
                b.more.emplace_back(std::move(segs[i]), id[i]);
            return b;
        }
        // A field new to the index numbered apart in each part: the batch is built as one segment instead.
        staged.docs.clear();
        for (auto& p : part)
            std::move(p.begin(), p.end(), std::back_inserter(staged.docs));
    }
    auto seg = build_segment(staged.docs, staged.rebuild ? std::vector<ordinal>{} : staged.tombstones, staged.fields,
                             *cutter, &staged.settings->roles, vocabulary, staged.primary_key.value_or(std::string()),
                             lanes);
    seg->index_keys();
    b.seg_id = m_next_seg->fetch_add(1);
    std::vector<uint64_t> ids = staged.rebuild ? std::vector<uint64_t>{} : staged.at ? staged.seg_ids : m_seg_ids;
    if (!seg->ordinals.empty() || !seg->tombstones.empty())
        ids.push_back(b.seg_id);
    b.manifest = manifest_text(ids, staged.fields, staged.settings_text, staged.primary_key);
    if (!m_opts.dir.empty() && !b.ram)
    {
        // The documents first, in a file of their own the segment then reads them from.
        if (!seg->ordinals.empty())
        {
            std::string file;
            doc_writer w([&file](std::string_view block) {
                file.append(block);
                return true;
            });
            for (const std::string& d : seg->docs)
                w.add(d);
            w.finish();
            seg->doc_index = w.take();
            if (!write_file(seg_name(b.seg_id) + ".d", file, b.error))
                b.ok = false;
        }
        std::string bytes;
        seg->write(bytes);
        if (b.ok && !write_vectors_file(m_opts.dir, b.seg_id, *seg, m_opts.sync, b.error))
            b.ok = false;
        if (b.ok && (!seg->ordinals.empty() || !seg->tombstones.empty()) &&
            !write_file(seg_name(b.seg_id), bytes, b.error))
            b.ok = false;
        else if (b.ok && !write_file("MANIFEST", b.manifest, b.error))
            b.ok = false;
        // Once on disk, its postings are read from there: the memory they took is let go.
        if (b.ok && (!seg->ordinals.empty() || !seg->tombstones.empty()) &&
            !seg->page_out(m_opts.dir + "/" + seg_name(b.seg_id), b.error))
            b.ok = false;
        if (b.ok && !seg->doc_index.empty() && !attach_docs(*seg, b.seg_id, b.error))
            b.ok = false;
    }
    b.seg = std::move(seg);
    return b;
}

void index::publish(staged_batch& staged, built_batch& built)
{
    const view& v = *m_view;
    std::vector<std::shared_ptr<const segment>> segs = staged.rebuild ? std::vector<std::shared_ptr<const segment>>{}
                                                                       : v.segs;
    std::vector<uint64_t> ids = staged.rebuild ? std::vector<uint64_t>{} : m_seg_ids;
    if (staged.rebuild)
        m_ram_ids.clear();
    if (!built.seg->ordinals.empty() || !built.seg->tombstones.empty())
    {
        segs.push_back(built.seg);
        ids.push_back(built.seg_id);
        if (built.ram)
            m_ram_ids.push_back(built.seg_id);
    }
    for (const auto& [seg, id] : built.more)
        if (!seg->ordinals.empty())
        {
            segs.push_back(seg);
            ids.push_back(id);
        }
    // The live fields' values brought along before the keys move to their new ordinals.
    carry_live(staged, *built.seg);
    for (const auto& [seg, id] : built.more)
        carry_live(staged, *seg);
    for (const std::string& k : staged.deleted_keys)
        m_keys.erase(k);
    if (staged.rebuild)
        m_keys.clear();
    for (size_t i = 0; i < built.seg->size(); ++i)
        m_keys[built.seg->keys[i]] = built.seg->ordinals[i];
    for (const auto& [seg, id] : built.more)
        for (size_t i = 0; i < seg->size(); ++i)
            m_keys[seg->keys[i]] = seg->ordinals[i];
    republish(std::move(segs), std::move(ids), std::make_shared<field_map>(std::move(staged.fields)), staged.settings,
              staged.settings_text, staged.primary_key);
}

std::string index::current_manifest() const
{
    return manifest_text(m_seg_ids, *m_view->fields, m_view->settings_text, m_view->primary_key);
}

bool index::store_manifest(const std::string& text, std::string& why) const
{
    return write_file("MANIFEST", text, why);
}

std::optional<built_batch> index::plan_merge_of(const merge_base& base, bool whole)
{
    // A merge reads its segments whole once: none of it is kept in the cache searches read through.
    const cache_budget keep_none(0);
    const view& v = *base.v;
    size_t best = 0, best_docs = SIZE_MAX, width = 0;
    if (whole)
    {
        // Every disk segment from the first up to a RAM one, worth it where two or more go or a deletion is dropped.
        bool deletions = false;
        for (; width < v.segs.size() &&
               std::find(base.ram.begin(), base.ram.end(), base.ids[width]) == base.ram.end();
             ++width)
            deletions = deletions || !v.deleted[width]->empty();
        if (width > 1 || (width == 1 && deletions))
            best_docs = 0;
    }
    else if (v.segs.size() <= base.opts.max_segments)
        return std::nullopt;
    // A tiered choice: the run of neighbouring disk segments of like size (the largest at most four times the
    // smallest) that costs least per segment taken away, up to ten at once; past twice the bound, or where no run of
    // like sizes exists (100000 8 56 8 56 11 ...), any run of the smallest, so the count comes down whatever the sizes.
    double best_cost = 0;
    const auto choose = [&](bool any_size)
    {
        for (size_t i = 0; i < v.segs.size(); ++i)
        {
            size_t n = 0, lo = SIZE_MAX, hi = 0;
            for (size_t w = 1; w <= 10 && i + w <= v.segs.size(); ++w)
            {
                const size_t k = i + w - 1;
                if (std::find(base.ram.begin(), base.ram.end(), base.ids[k]) != base.ram.end())
                    break;
                const size_t sz = std::max<size_t>(v.segs[k]->size(), 1);
                n += sz;
                lo = std::min(lo, sz);
                hi = std::max(hi, sz);
                if (w < 2 || (!any_size && hi > 4 * lo))
                    continue;
                const double cost = static_cast<double>(n) / static_cast<double>(w - 1);
                if (best_docs == SIZE_MAX || cost < best_cost)
                {
                    best_cost = cost;
                    best_docs = n;
                    best = i;
                    width = w;
                }
            }
        }
    };
    if (!whole)
        choose(v.segs.size() > 2 * base.opts.max_segments);
    if (!whole && best_docs == SIZE_MAX)
        choose(true);
    if (best_docs == SIZE_MAX)
        return std::nullopt;
    std::vector<std::shared_ptr<const segment>> parts(v.segs.begin() + static_cast<ptrdiff_t>(best),
                                                      v.segs.begin() + static_cast<ptrdiff_t>(best + width));
    std::vector<bitmap> gone;
    for (size_t k = best; k < best + width; ++k)
        gone.push_back(*v.deleted[k]);
    built_batch b;
    b.seg_id = base.next_seg->fetch_add(1);
    // On disk, the merged documents go straight into their file, never all held at once.
    replaced_writer docs_file;
    std::optional<doc_writer> sink;
    if (!base.opts.dir.empty())
    {
        if (!docs_file.open(base.opts.dir + "/" + seg_name(b.seg_id) + ".d"))
        {
            b.ok = false;
            b.error = "the documents of a merged segment cannot be written in " + base.opts.dir;
            return b;
        }
        sink.emplace([&docs_file](std::string_view block) { return docs_file.write(block); });
    }
    // On disk, the postings too go out as they are made, so the merge holds no segment whole (W1b: a merge into one
    // segment of a 5.5 GB index peaked at 13.8 GB when it held them).
    const std::string spill = base.opts.dir.empty() ? std::string() : base.opts.dir + "/" + seg_name(b.seg_id) + ".spill";
    auto merged = merge_segments(parts, gone, best > 0, sink ? &*sink : nullptr, spill);
    if (!merged)
    {
        b.ok = false;
        b.error = "the postings of a merged segment could not be written beside it in " + base.opts.dir;
        return b;
    }
    if (sink)
    {
        const bool written = sink->finish();
        merged->doc_index = sink->take();
        if (!written || !docs_file.commit(base.opts.sync ? durability::data_and_dir : durability::none))
        {
            b.ok = false;
            b.error = "the documents of a merged segment could not be written in " + base.opts.dir;
            return b;
        }
    }
    merged->index_keys();
    for (size_t k = best; k < best + width; ++k)
    {
        b.merged.push_back(k);
        b.sources.push_back(v.segs[k]);
    }
    if (!base.opts.dir.empty())
    {
        // The segment file written part by part, its spilled postings copied, never the whole file held.
        replaced_writer seg_file_out;
        const bool streamed = seg_file_out.open(base.opts.dir + "/" + seg_name(b.seg_id)) &&
                              merged->write_to([&seg_file_out](std::string_view part) { return seg_file_out.write(part); }) &&
                              seg_file_out.commit(base.opts.sync ? durability::data_and_dir : durability::none);
        if (!streamed)
            b.error = "the merged segment could not be written in " + base.opts.dir;
        if (!streamed || !write_vectors_file(base.opts.dir, b.seg_id, *merged, base.opts.sync, b.error) ||
            !merged->page_out(base.opts.dir + "/" + seg_name(b.seg_id), b.error))
            b.ok = false;
        else if (!merged->doc_index.empty() && !attach_docs_in(base.opts, *merged, b.seg_id, b.error))
            b.ok = false;
    }
    // The short starts' summaries made here, off the searches, as the merged segment is not published yet.
    if (b.ok)
        merged->warm_prefixes();
    b.seg = std::move(merged);
    return b;
}

std::optional<built_batch> index::plan_merge(bool write_manifest, bool whole) const
{
    auto b = plan_merge_of(merge_base_now(), whole);
    if (!b || !b->ok)
        return b;
    // The manifest with the merged segment in place of its sources.
    std::vector<uint64_t> ids;
    for (size_t k = 0; k < m_seg_ids.size(); ++k)
    {
        if (k == b->merged.front())
            ids.push_back(b->seg_id);
        if (k < b->merged.front() || k > b->merged.back())
            ids.push_back(m_seg_ids[k]);
    }
    b->manifest = manifest_text(ids, *m_view->fields, m_view->settings_text, m_view->primary_key);
    if (write_manifest && !write_file("MANIFEST", b->manifest, b->error))
        b->ok = false;
    return b;
}

size_t index::ram_docs() const
{
    size_t n = 0;
    for (size_t k = 0; k < m_seg_ids.size(); ++k)
        if (std::find(m_ram_ids.begin(), m_ram_ids.end(), m_seg_ids[k]) != m_ram_ids.end())
            n += m_view->segs[k]->size();
    return n;
}

size_t index::ram_bytes() const
{
    size_t n = 0;
    for (size_t k = 0; k < m_seg_ids.size(); ++k)
        if (std::find(m_ram_ids.begin(), m_ram_ids.end(), m_seg_ids[k]) != m_ram_ids.end())
            n += m_view->segs[k]->memory();
    return n;
}

std::optional<built_batch> index::flush(uint64_t journal_from) const
{
    // A merge reads its segments whole once: none of it is kept in the cache searches read through.
    const cache_budget keep_none(0);
    const view& v = *m_view;
    if (m_ram_ids.empty() || m_opts.dir.empty())
        return std::nullopt;
    // From the first RAM segment to the last segment, so nothing written after a RAM one comes before it.
    size_t first = v.segs.size();
    for (size_t k = 0; k < m_seg_ids.size(); ++k)
        if (std::find(m_ram_ids.begin(), m_ram_ids.end(), m_seg_ids[k]) != m_ram_ids.end())
        {
            first = k;
            break;
        }
    std::vector<std::shared_ptr<const segment>> parts(v.segs.begin() + static_cast<ptrdiff_t>(first), v.segs.end());
    std::vector<bitmap> gone;
    for (size_t k = first; k < v.segs.size(); ++k)
        gone.push_back(*v.deleted[k]);
    built_batch b;
    b.seg_id = m_next_seg->fetch_add(1);
    replaced_writer docs_file;
    if (!docs_file.open(m_opts.dir + "/" + seg_name(b.seg_id) + ".d"))
    {
        b.ok = false;
        b.error = "the documents of a flushed segment cannot be written in " + m_opts.dir;
        return b;
    }
    doc_writer sink([&docs_file](std::string_view block) { return docs_file.write(block); });
    auto merged = merge_segments(parts, gone, first > 0, &sink);
    const bool written = sink.finish();
    merged->doc_index = sink.take();
    if (!written || !docs_file.commit(m_opts.sync ? durability::data_and_dir : durability::none))
    {
        b.ok = false;
        b.error = "the documents of a flushed segment could not be written in " + m_opts.dir;
        return b;
    }
    merged->index_keys();
    for (size_t k = first; k < v.segs.size(); ++k)
        b.merged.push_back(k);
    std::vector<uint64_t> ids(m_seg_ids.begin(), m_seg_ids.begin() + static_cast<ptrdiff_t>(first));
    ids.push_back(b.seg_id);
    // Every RAM segment is in the file now: the manifest names none of them and the journal to replay from.
    std::vector<uint64_t> disk;
    for (const uint64_t id : ids)
        if (std::find(m_ram_ids.begin(), m_ram_ids.end(), id) == m_ram_ids.end())
            disk.push_back(id);
    b.manifest = manifest_text(disk, *v.fields, v.settings_text, v.primary_key, journal_from);
    std::string bytes;
    merged->write(bytes);
    if (!write_vectors_file(m_opts.dir, b.seg_id, *merged, m_opts.sync, b.error) ||
        !write_file(seg_name(b.seg_id), bytes, b.error) || !write_file("MANIFEST", b.manifest, b.error) ||
        (!merged->doc_index.empty() && !attach_docs(*merged, b.seg_id, b.error)) ||
        !merged->page_out(m_opts.dir + "/" + seg_name(b.seg_id), b.error))
        b.ok = false;
    if (b.ok)
        merged->warm_prefixes();
    b.seg = std::move(merged);
    m_pending_journal = journal_from;
    return b;
}

void index::publish_flush(built_batch& built)
{
    const view& v = *m_view;
    const size_t first = built.merged.front();
    std::vector<std::shared_ptr<const segment>> segs(v.segs.begin(), v.segs.begin() + static_cast<ptrdiff_t>(first));
    std::vector<uint64_t> ids(m_seg_ids.begin(), m_seg_ids.begin() + static_cast<ptrdiff_t>(first));
    segs.push_back(built.seg);
    ids.push_back(built.seg_id);
    m_ram_ids.clear();
    m_journal_from = m_pending_journal;
    republish(std::move(segs), std::move(ids), v.fields, v.settings, v.settings_text, v.primary_key);
}

bool index::publish_merge(built_batch& built)
{
    const view& v = *m_view;
    // The sources found again, side by side, in the view as it is now.
    size_t first = v.segs.size();
    for (size_t k = 0; k < v.segs.size(); ++k)
        if (v.segs[k] == built.sources.front())
        {
            first = k;
            break;
        }
    bool same = first + built.sources.size() <= v.segs.size();
    for (size_t i = 0; same && i < built.sources.size(); ++i)
        same = v.segs[first + i] == built.sources[i];
    if (!same)
    {
        if (!m_opts.dir.empty())
        {
            ::unlink((m_opts.dir + "/" + seg_name(built.seg_id)).c_str());
            ::unlink((m_opts.dir + "/" + seg_name(built.seg_id) + ".d").c_str());
            ::unlink((m_opts.dir + "/" + seg_name(built.seg_id) + ".v").c_str());
        }
        return false;
    }
    std::vector<std::shared_ptr<const segment>> segs;
    std::vector<uint64_t> ids;
    for (size_t k = 0; k < v.segs.size(); ++k)
    {
        if (k == first)
        {
            segs.push_back(built.seg);
            ids.push_back(built.seg_id);
        }
        if (k < first || k >= first + built.sources.size())
        {
            segs.push_back(v.segs[k]);
            ids.push_back(m_seg_ids[k]);
        }
    }
    republish(std::move(segs), std::move(ids), v.fields, v.settings, v.settings_text, v.primary_key);
    return true;
}

index::figures index::stats() const
{
    figures f;
    f.documents = m_view->size();
    f.segments = m_view->segs.size();
    f.ram_segments = m_ram_ids.size();
    f.memory = m_view->memory();
    f.generation = m_view->generation;
    return f;
}

bool index::snapshot(const std::string& dir, std::string& why) const
{
    if (m_opts.dir.empty())
    {
        why = "an index in memory alone has no files to snapshot";
        return false;
    }
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
    {
        why = "cannot make " + dir + ": " + std::strerror(errno);
        return false;
    }
    for (const uint64_t id : disk_ids(m_seg_ids))
        for (const std::string& name : {seg_name(id), seg_name(id) + ".d", seg_name(id) + ".v"})
        {
            const std::string from = m_opts.dir + "/" + name, to = dir + "/" + name;
            struct stat st{};
            if (::stat(from.c_str(), &st) != 0)
                continue;
            if (::link(from.c_str(), to.c_str()) == 0 || errno == EEXIST)
                continue;
            std::string bytes;
            if (!read_whole_file(from, bytes) ||
                !replace_file(to, bytes, m_opts.sync ? durability::data_and_dir : durability::none, &why))
            {
                if (why.empty())
                    why = "cannot copy " + from;
                return false;
            }
        }
    return replace_file(dir + "/MANIFEST", current_manifest(), m_opts.sync ? durability::data_and_dir : durability::none,
                        &why);
}

void index::collect()
{
    // A segment some view still reads keeps its file until that view is gone.
    std::vector<std::weak_ptr<const segment>> still;
    for (auto& w : m_retired_segs)
        if (!w.expired())
            still.push_back(w);
    m_retired_segs = std::move(still);
    if (!m_retired_segs.empty() || m_opts.dir.empty())
        return;
    for (const uint64_t id : m_retired)
    {
        ::unlink((m_opts.dir + "/" + seg_name(id)).c_str());
        ::unlink((m_opts.dir + "/" + seg_name(id) + ".d").c_str());
        ::unlink((m_opts.dir + "/" + seg_name(id) + ".v").c_str());
    }
    m_retired.clear();
}

}   // namespace socketley::search
