#pragma once
// What the probabilistic families' files share: their values in the store, the settings CONFIG gives them, and the
// small readers their commands parse with.
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "cache_ext_impl.h"
#include "cache_store.h"

#include "../../shared/prob/bloom.h"
#include "../../shared/prob/cuckoo.h"
#include "../../shared/prob/sketch.h"
#include "../../shared/prob/tdigest.h"

namespace cache_prob
{

// Every value's serial form opens with this byte, so a later layout can tell itself apart.
inline constexpr char format_version = 1;

class bloom_value final : public ext_object
{
public:
    socketley::prob::scaling_bloom f;
    ext_kind kind() const override { return ext_kind::bloom; }
    std::unique_ptr<ext_object> clone() const override;
    size_t heap_bytes() const override;
    void serialize(std::string& out) const override;
};

class cuckoo_value final : public ext_object
{
public:
    socketley::prob::cuckoo_filter f;
    ext_kind kind() const override { return ext_kind::cuckoo; }
    std::unique_ptr<ext_object> clone() const override;
    size_t heap_bytes() const override;
    void serialize(std::string& out) const override;
};

class cms_value final : public ext_object
{
public:
    socketley::prob::count_min s;
    ext_kind kind() const override { return ext_kind::cms; }
    std::unique_ptr<ext_object> clone() const override;
    size_t heap_bytes() const override { return sizeof(*this) + static_cast<size_t>(s.bytes()); }
    void serialize(std::string& out) const override;
};

class topk_value final : public ext_object
{
public:
    socketley::prob::top_k s;
    ext_kind kind() const override { return ext_kind::topk; }
    std::unique_ptr<ext_object> clone() const override { return std::make_unique<topk_value>(*this); }
    size_t heap_bytes() const override { return sizeof(*this) + s.heap_bytes(); }
    void serialize(std::string& out) const override;
};

class tdigest_value final : public ext_object
{
public:
    socketley::prob::tdigest d;
    ext_kind kind() const override { return ext_kind::tdigest; }
    std::unique_ptr<ext_object> clone() const override { return std::make_unique<tdigest_value>(*this); }
    size_t heap_bytes() const override { return sizeof(*this) + d.heap_bytes(); }
    void serialize(std::string& out) const override;
    void serialize_saved(std::string& out) const override;
};

// The value of kind `K` at `key`: null when there is none, `wrong` set when the key holds another type.
template <class T>
T* value_at(ext_ctx& c, std::string_view key, ext_kind k, bool& wrong)
{
    wrong = false;
    return static_cast<T*>(c.st.ext_find(key, k, wrong));
}

// A setting of the bf-* and cf-* family, as CONFIG SET left it or its default (`name` a static string, so the
// lookup makes none).
double config_double(ext_ctx& c, const std::string& name, double dflt);
int64_t config_int(ext_ctx& c, const std::string& name, int64_t dflt);

// A double as strtod reads it, the whole argument taken and no space before it; nan and out-of-range numbers refused.
bool read_double(std::string_view s, double& v);

// Each family's commands, merged into one table by cache_prob.cpp.
ext_family family_bloom();
ext_family family_cuckoo();
ext_family family_sketch();
ext_family family_tdigest();

std::unique_ptr<ext_object> load_bloom(std::string_view blob);
std::unique_ptr<ext_object> load_cuckoo(std::string_view blob);
std::unique_ptr<ext_object> load_cms(std::string_view blob);
std::unique_ptr<ext_object> load_topk(std::string_view blob);
std::unique_ptr<ext_object> load_tdigest(std::string_view blob);

}   // namespace cache_prob
