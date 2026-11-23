// Fuzz target: the CJK dictionary reader (socketley/shared/search/cjk_dict.h) -- a jieba file, a MeCab CSV or a word
// list as the operator names it -- and the segmentation of a run of text over what it read.
//
// The input is the dictionary's bytes, a NUL, then the text to cut; without a NUL all of it is both.  The dictionary
// is read from a memfd, as load() reads a path.
//
// Properties checked, beyond "did it crash":
//   * the words of a run cover it exactly: the first starts at 0, each ends where the next starts, the last ends at
//     the run's end, none is empty -- whatever the costs and frequencies said (an infinite one, a NaN, a negative).
//
// WHAT THIS TARGET DOES NOT COVER: the analyzer around it (fuzz_search_tokenizer cuts text with the dictionary
// absent), and the reading of a dictionary off the loop (cjk_dict_of).

#include "fuzz_common.h"
#include "shared/search/cjk_dict.h"

#include <string>
#include <string_view>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace
{

// A fixed run of each script the dictionaries are for, cut beside the input's own text.
constexpr std::string_view fixed_runs[] = {
    "研究生命起源", "東京都に住んでいます", "ひらがなカタカナ", "안녕하세요세계", "ภาษาไทยง่ายนิดเดียว", "漢字\xe3\x81",
};

void check_cover(const socketley::search::cjk_dict& d, std::string_view run)
{
    std::vector<socketley::search::cjk_word> words;
    d.segment(run, words);
    size_t at = 0;
    for (const auto& w : words)
    {
        FUZZ_CHECK(w.start == at, "each word starts where the one before ended");
        FUZZ_CHECK(w.end > w.start, "no word is empty");
        FUZZ_CHECK(w.end <= run.size(), "no word ends past the run");
        at = w.end;
    }
    FUZZ_CHECK(at == run.size(), "the words cover the whole run");
}

}   // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    fuzz::set_current(data, size);
    const std::string_view in(reinterpret_cast<const char*>(fuzz::never_null(data)), size);
    const size_t nul = in.find('\0');
    const std::string_view dict = in.substr(0, nul);
    const std::string_view text = nul == std::string_view::npos ? in : in.substr(nul + 1);

    const int fd = memfd_create("fuzz_cjk_dict", MFD_CLOEXEC);
    if (fd < 0)
        return 0;
    size_t put = 0;
    while (put < dict.size())
    {
        const ssize_t n = ::write(fd, dict.data() + put, dict.size() - put);
        if (n <= 0)
            break;
        put += static_cast<size_t>(n);
    }
    socketley::search::cjk_dict d;
    std::string why;
    const bool loaded = d.load("/proc/self/fd/" + std::to_string(fd), why);
    ::close(fd);
    if (!loaded)
    {
        FUZZ_CHECK(!why.empty(), "a dictionary refused says why");
        return 0;
    }
    FUZZ_CHECK(d.size() > 0, "a dictionary read holds a word");
    check_cover(d, text);
    for (const std::string_view run : fixed_runs)
        check_cover(d, run);
    return 0;
}
