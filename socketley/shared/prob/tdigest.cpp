// The merging t-digest of tdigest.h: its sort, its compression, its three readings and its serial form.
#if defined(__GNUC__) && !defined(__clang__) && !defined(__x86_64__)
// A fused multiply-add would round once where the reference rounds twice: the answers would drift in the last bit.
#pragma GCC optimize("fp-contract=off")
#endif
#include "tdigest.h"

#include <algorithm>
#include <utility>

#include "wire.h"

namespace socketley::prob
{

namespace
{

constexpr double pi = 3.14159265358979323846;

// Means sorted with their weights: insertion sort on short runs, a three-way quicksort on a median of three above,
// so equal means keep the order the reference leaves them in.
void sort_centroids(double* m, int64_t* w, int64_t lo, int64_t hi)
{
    while (hi - lo + 1 > 17)
    {
        const int64_t c = lo + (hi - lo) / 2;
        auto swap = [&](int64_t a, int64_t b) {
            std::swap(m[a], m[b]);
            std::swap(w[a], w[b]);
        };
        if (m[c] < m[lo]) swap(lo, c);
        if (m[hi] < m[lo]) swap(lo, hi);
        if (m[hi] < m[c]) swap(c, hi);
        const double pivot = m[c];
        int64_t lt = lo, i = lo, gt = hi;
        while (i <= gt)
        {
            if (m[i] < pivot) swap(lt++, i++);
            else if (m[i] > pivot) swap(i, gt--);
            else ++i;
        }
        sort_centroids(m, w, lo, lt - 1);
        lo = gt + 1;
    }
    for (int64_t i = lo + 1; i <= hi; ++i)
    {
        const double x = m[i];
        const int64_t y = w[i];
        int64_t j = i - 1;
        while (j >= lo && m[j] > x)
        {
            m[j + 1] = m[j];
            w[j + 1] = w[j];
            --j;
        }
        m[j + 1] = x;
        w[j + 1] = y;
    }
}

}   // namespace

void tdigest::init(int64_t c)
{
    compression = c;
    capacity = capacity_for(c);
    reset();
}

void tdigest::reset()
{
    mean.clear();
    weight.clear();
    merged = unmerged = 0;
    merged_weight = unmerged_weight = 0;
    min = HUGE_VAL;
    max = -HUGE_VAL;
    compressions = 0;
}

void tdigest::add(double value, int64_t w)
{
    if (merged + unmerged >= capacity - 1) compress();
    mean.push_back(value);
    weight.push_back(w);
    ++unmerged;
    unmerged_weight += w;
    if (value < min) min = value;
    if (value > max) max = value;
}

bool tdigest::compress()
{
    if (unmerged == 0) return false;
    const int64_t n = merged + unmerged;
    double* m = mean.data();
    int64_t* w = weight.data();
    sort_centroids(m, w, 0, n - 1);
    const int64_t total = merged_weight + unmerged_weight;
    const double denom = 2 * pi * static_cast<double>(total) * std::log(static_cast<double>(total));
    const double norm = denom != 0 ? static_cast<double>(compression) / denom : HUGE_VAL;
    const double tot = static_cast<double>(total);
    int64_t cur = 0;
    int64_t so_far = 0;
    for (int64_t i = 1; i < n; ++i)
    {
        const int64_t pair = w[cur] + w[i];
        const double z = static_cast<double>(pair) * norm;
        const double q0 = static_cast<double>(so_far) / tot;
        const double q2 = static_cast<double>(so_far + pair) / tot;
        if (z <= q0 * (1 - q0) && z <= q2 * (1 - q2))
        {
            w[cur] += w[i];
            m[cur] += (m[i] - m[cur]) * static_cast<double>(w[i]) / static_cast<double>(w[cur]);
        }
        else
        {
            so_far += w[cur];
            ++cur;
            w[cur] = w[i];
            m[cur] = m[i];
        }
    }
    merged = cur + 1;
    mean.resize(static_cast<size_t>(merged));
    weight.resize(static_cast<size_t>(merged));
    merged_weight = total;
    unmerged = 0;
    unmerged_weight = 0;
    ++compressions;
    return true;
}

void tdigest::absorb(const tdigest& other)
{
    const int64_t n = other.merged + other.unmerged;
    for (int64_t i = 0; i < n; ++i)
    {
        if (merged + unmerged >= capacity - 1) compress();
        mean.push_back(other.mean[static_cast<size_t>(i)]);
        weight.push_back(other.weight[static_cast<size_t>(i)]);
        ++unmerged;
        unmerged_weight += other.weight[static_cast<size_t>(i)];
    }
    if (other.min < min) min = other.min;
    if (other.max > max) max = other.max;
}

namespace
{

// The weighted mean of two sorted points, held between them where rounding would carry it past one.
double between(double lo, double wlo, double hi, double whi)
{
    const double x = (lo * wlo + hi * whi) / (wlo + whi);
    return std::max(lo, std::min(x, hi));
}

}   // namespace

double tdigest::quantile(double q) const
{
    if (q < 0 || q > 1 || merged == 0) return NAN;
    const int64_t n = merged;
    const double* m = mean.data();
    const int64_t* w = weight.data();
    if (n == 1) return m[0];
    const double tw = static_cast<double>(merged_weight);
    const double index = q * tw;
    if (index < 1) return min;
    const double w0 = static_cast<double>(w[0]);
    if (w[0] > 1 && index < w0 / 2) return min + (index - 1) / (w0 / 2 - 1) * (m[0] - min);
    if (index > tw - 1) return max;
    const double wl = static_cast<double>(w[n - 1]);
    if (w[n - 1] > 1 && tw - index <= wl / 2) return max - (tw - index - 1) / (wl / 2 - 1) * (max - m[n - 1]);
    double so_far = w0 / 2;
    for (int64_t i = 0; i < n - 1; ++i)
    {
        const double dw = static_cast<double>(w[i] + w[i + 1]) / 2;
        if (so_far + dw > index)
        {
            double left_unit = 0;
            if (w[i] == 1)
            {
                if (index - so_far < 0.5) return m[i];
                left_unit = 0.5;
            }
            double right_unit = 0;
            if (w[i + 1] == 1)
            {
                if (so_far + dw - index <= 0.5) return m[i + 1];
                right_unit = 0.5;
            }
            const double z1 = index - so_far - left_unit;
            const double z2 = so_far + dw - index - right_unit;
            return between(m[i], z2, m[i + 1], z1);
        }
        so_far += dw;
    }
    const double z1 = index - tw - wl / 2.0;
    const double z2 = wl / 2 - z1;
    return between(m[n - 1], z1, max, z2);
}

double tdigest::rank(double x, bool reverse) const
{
    const double n = static_cast<double>(observations());
    const double below = cdf(x) * n;
    return reverse ? n - below : below;
}

double tdigest::cdf(double x) const
{
    const int64_t n = merged;
    if (n == 0) return NAN;
    const double* m = mean.data();
    const int64_t* w = weight.data();
    const double tw = static_cast<double>(merged_weight);
    if (n == 1)
    {
        const double width = max - min;
        if (x < min) return 0.0;
        if (x > max) return 1.0;
        if (x - min <= width) return 0.5;
        return (x - min) / (max - min);
    }
    if (x < min) return 0.0;
    if (x > max) return 1.0;
    if (x < m[0])
    {
        if (m[0] - min > 0)
        {
            if (x == min) return 0.5 / tw;
            return (1 + (x - min) / (m[0] - min) * (static_cast<double>(w[0]) / 2 - 1)) / tw;
        }
        return 0.0;
    }
    if (x > m[n - 1])
    {
        if (max - m[n - 1] > 0)
        {
            if (x == max) return 1 - 0.5 / tw;
            const double dq = (1 + (max - x) / (max - m[n - 1]) * (static_cast<double>(w[n - 1]) / 2 - 1)) / tw;
            return 1 - dq;
        }
        return 1.0;
    }
    double so_far = 0;
    for (int64_t it = 0; it < n - 1; ++it)
    {
        if (m[it] == x)
        {
            double dw = 0;
            while (it < n && m[it] == x)
            {
                dw += static_cast<double>(w[it]);
                ++it;
            }
            return (so_far + dw / 2) / tw;
        }
        if (m[it] <= x && x < m[it + 1])
        {
            const double dw = static_cast<double>(w[it] + w[it + 1]) / 2;
            if (m[it + 1] - m[it] > 0)
            {
                double left_excluded = 0, right_excluded = 0;
                if (w[it] == 1)
                {
                    if (w[it + 1] == 1) return (so_far + 1) / tw;
                    left_excluded = 0.5;
                }
                else if (w[it + 1] == 1)
                    right_excluded = 0.5;
                const double dw_no_singleton = dw - left_excluded - right_excluded;
                const double base = so_far + static_cast<double>(w[it]) / 2 + left_excluded;
                return (base + dw_no_singleton * (x - m[it]) / (m[it + 1] - m[it])) / tw;
            }
            return (so_far + dw) / tw;
        }
        so_far += static_cast<double>(w[it]);
    }
    return 1 - 0.5 / tw;
}

double tdigest::trimmed_mean(double lo, double hi) const
{
    if (merged == 0) return NAN;
    const double total = static_cast<double>(merged_weight);
    const double left = std::floor(total * lo);
    const double right = std::ceil(total * hi);
    double done = 0, sum = 0, count = 0;
    for (int64_t i = 0; i < merged; ++i)
    {
        const double nw = static_cast<double>(weight[static_cast<size_t>(i)]);
        double take = nw;
        take -= std::min(std::max(0.0, left - done), take);
        take = std::min(std::max(0.0, right - done), take);
        done += nw;
        sum += mean[static_cast<size_t>(i)] * take;
        count += take;
        if (done >= right) break;
    }
    return sum / count;
}

void tdigest::encode(std::string& out) const
{
    put_u64(out, static_cast<uint64_t>(compression));
    put_u64(out, static_cast<uint64_t>(merged));
    put_u64(out, static_cast<uint64_t>(unmerged));
    put_u64(out, static_cast<uint64_t>(merged_weight));
    put_u64(out, static_cast<uint64_t>(unmerged_weight));
    put_f64(out, min);
    put_f64(out, max);
    put_u64(out, static_cast<uint64_t>(compressions));
    const int64_t n = merged + unmerged;
    for (int64_t i = 0; i < n; ++i)
    {
        put_f64(out, mean[static_cast<size_t>(i)]);
        put_u64(out, static_cast<uint64_t>(weight[static_cast<size_t>(i)]));
    }
}

bool tdigest::decode(std::string_view in)
{
    wire_in r{in};
    const auto c = static_cast<int64_t>(r.u64());
    merged = static_cast<int64_t>(r.u64());
    unmerged = static_cast<int64_t>(r.u64());
    merged_weight = static_cast<int64_t>(r.u64());
    unmerged_weight = static_cast<int64_t>(r.u64());
    min = r.f64();
    max = r.f64();
    compressions = static_cast<int64_t>(r.u64());
    if (!r.ok || c < 1 || c > INT32_MAX || merged < 0 || unmerged < 0) return false;
    compression = c;
    capacity = capacity_for(c);
    const uint64_t n = static_cast<uint64_t>(merged) + static_cast<uint64_t>(unmerged);
    if (n > r.left() / 16 || n >= static_cast<uint64_t>(capacity) + 1) return false;
    if (merged_weight < 0 || unmerged_weight < 0 || merged_weight > (int64_t{1} << 53) ||
        unmerged_weight > (int64_t{1} << 53) || compressions < 0)
        return false;
    mean.resize(static_cast<size_t>(n));
    weight.resize(static_cast<size_t>(n));
    // The weights must add up to the totals kept beside them, each at least one, so no sum of them overflows.
    int64_t sums[2] = {0, 0};
    for (uint64_t i = 0; i < n; ++i)
    {
        mean[i] = r.f64();
        const uint64_t w = r.u64();
        if (!std::isfinite(mean[i]) || w == 0 || w > (uint64_t{1} << 53)) return false;
        weight[i] = static_cast<int64_t>(w);
        int64_t& sum = sums[i < static_cast<uint64_t>(merged) ? 0 : 1];
        sum += weight[i];
        if (sum > (int64_t{1} << 53)) return false;
    }
    if (sums[0] != merged_weight || sums[1] != unmerged_weight) return false;
    if (n && !(min <= max)) return false;
    return r.done();
}

}   // namespace socketley::prob
