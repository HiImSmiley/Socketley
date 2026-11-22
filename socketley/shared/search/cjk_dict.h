#pragma once
// Dictionary segmentation of the scripts written without spaces (plan 8.3, cjk_dict): Chinese by a jieba dictionary
// (`word [freq [tag]]` a line), Japanese and Korean by a MeCab dictionary's CSV (IPADIC, UniDic, mecab-ko-dic: the
// surface, its ids, its cost, then its features), Thai, Lao, Khmer and Myanmar by a list (a word a line).  A run is cut
// by the most probable path over the dictionary's words, as jieba cuts: each word scored by the log of its share of all
// the words' frequency, a MeCab cost taken as that log times -100.  Characters no word covers stay single for Han and
// are joined while they are of one script else, as MeCab groups its unknown words.  A MeCab word's reading (the first
// all-katakana feature) is kept beside it.  No dictionary comes with socketley: the operator names the files.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace socketley::search
{

struct cjk_word
{
    size_t start{0}, end{0};    // bytes of the run
    std::string_view reading;   // katakana, empty where the dictionary gives none
};

class cjk_dict
{
public:
    // The words of `path` added; false with `why` where it cannot be read.  The format is told by each line: four or
    // more comma-separated fields MeCab's, otherwise jieba's or a list.
    bool load(const std::string& path, std::string& why);
    // The words of a run of text, in order.
    void segment(std::string_view run, std::vector<cjk_word>& out) const;
    size_t size() const { return m_words.size(); }

private:
    void finish();
    std::unordered_map<std::string, double> m_count;   // as read: frequency, or exp(-cost / 100)
    std::unordered_map<std::string, double> m_words;   // log of its share
    std::unordered_map<std::string, std::string> m_reading;
    double m_unknown{-20.0};
    size_t m_longest{1};                               // code points of the longest word
};

// The dictionary of a file, read the first time any index of the process names it and kept; null with a warning logged
// where it cannot be read.  The first call reads the file, so a runtime calls it off its loop before an index needs it.
std::shared_ptr<const cjk_dict> cjk_dict_of(const std::string& path);
// Whether cjk_dict_of has read `path` already, so a call does no I/O.
bool cjk_dict_known(const std::string& path);

}   // namespace socketley::search
