// Fuzz target: the block/allow image's reader over bytes it did not build (socketley/shared/dns/filter.cpp).
//
// The compiled image is mapped by every shard of a resolver and written by the one that compiled it; the lists it is
// compiled from are fuzz_dns_resolver's mode 2 (every name a list gives found in the image). This target reads images:
//
//   mode 0  the rest is an image: attach() refuses it or attaches, and an attached image is asked of names
//   mode 1  an image compiled from a small list, the rest written over it from a byte the input names: as mode 0
//
// What must hold beside no report from the sanitizers: attach() never reads past the bytes it was given, a check()
// of any name stays within the image, and an image attach() refused answers nothing.

#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "fuzz_common.h"
#include "shared/dns/filter.h"

namespace
{

namespace dn = socketley::dns;

void ask(std::string_view image, const uint8_t* d, size_t n)
{
    // The image in a buffer of its own size, so a read past it is the sanitizer's to see.
    std::vector<char> own(image.begin(), image.end());
    dn::filter_view v;
    if (!v.attach(std::string_view(own.data(), own.size())))
    {
        FUZZ_CHECK(!v.attached(), "an image refused and attached");
        return;
    }
    static const std::string_view fixed[] = {
        std::string_view("\x03""ads\x07""example\x00", 13), std::string_view("\x01""x\x03""ads\x07""example\x00", 15),
        std::string_view("\x00", 1), std::string_view("\x02""ok\x07""example\x00", 12)};
    for (const auto w : fixed)
    {
        const auto r = v.check(w);
        FUZZ_CHECK(r.what == dn::filter_view::verdict_kind::none || r.what == dn::filter_view::verdict_kind::blocked ||
                       r.what == dn::filter_view::verdict_kind::allowed,
                   "a verdict of no kind");
    }
    // Names cut from the input as wire forms: a length byte and that many bytes, to the root or the end.
    for (size_t at = 0; at < n && at < 512;)
    {
        std::string w;
        size_t i = at;
        while (i < n && w.size() < 255)
        {
            const size_t l = std::min<size_t>(d[i] & 0x3f, n - i - 1);
            w.push_back(static_cast<char>(l));
            w.append(reinterpret_cast<const char*>(d + i + 1), l);
            i += 1 + l;
            if (l == 0)
                break;
        }
        if (w.empty() || w.back() != '\0')
            w.push_back('\0');
        (void)v.check(w);
        at = i + 1;
    }
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::current_data() = data;
    fuzz::current_size() = size;
    if (size < 2 || size > (1u << 20))
        return 0;
    const uint8_t* d = data + 2;
    const size_t n = size - 2;
    if ((data[0] & 1) == 0)
    {
        ask(std::string_view(reinterpret_cast<const char*>(d), n), d, n);
        return 0;
    }
    dn::filter_builder b;
    dn::filter_builder::counts c;
    b.add_list(0, "ads.example\n*.track.example\n||cdn.example^\n0.0.0.0 a.example b.example\n", false, c);
    b.add_list(1, "@@||ok.example^\n", true, c);
    std::string image = b.build();
    if (image.empty())
        return 0;
    // The input written over the image from the byte its second byte names (scaled to the image).
    const size_t at = (static_cast<size_t>(data[1]) * image.size()) / 256;
    for (size_t i = 0; i < n && at + i < image.size(); ++i)
        image[at + i] = static_cast<char>(d[i]);
    ask(image, d, n);
    return 0;
}
