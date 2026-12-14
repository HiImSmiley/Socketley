#pragma once
// Dunning's merging t-digest: centroids of mean and weight, new values gathered unmerged and folded into the merged
// ones by the k1 scale's size bound when the buffer fills, with the interpolations of quantile, cdf and trimmed mean
// as Redis 8's TDIGEST.* computes them, so the same values give the same answers to the last bit.
#include <cmath>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace socketley::prob
{

class tdigest
{
public:
    int64_t compression{100};
    int64_t capacity{610};
    std::vector<double> mean;
    std::vector<int64_t> weight;
    int64_t merged{0};
    int64_t unmerged{0};
    int64_t merged_weight{0};
    int64_t unmerged_weight{0};
    double min{HUGE_VAL};
    double max{-HUGE_VAL};
    int64_t compressions{0};

    static int64_t capacity_for(int64_t compression) { return 6 * compression + 10; }
    void init(int64_t compression);
    void reset();
    void add(double value, int64_t w = 1);
    // Folds the unmerged centroids in, false when there were none.
    bool compress();
    // Another digest's centroids added as unmerged ones, its extremes taken, after it was compressed.
    void absorb(const tdigest& other);
    int64_t observations() const { return merged_weight + unmerged_weight; }
    int64_t memory_usage() const { return 16 * capacity + 80; }
    size_t heap_bytes() const { return mean.capacity() * sizeof(double) + weight.capacity() * sizeof(int64_t); }

    // These read the merged centroids only: compress first.
    double quantile(double q) const;
    double cdf(double x) const;
    // The rank of x before rounding, the values at or below it by cdf, or from the top the observations less those.
    double rank(double x, bool reverse) const;
    double trimmed_mean(double lo, double hi) const;

    void encode(std::string& out) const;
    bool decode(std::string_view in);
};

}   // namespace socketley::prob
