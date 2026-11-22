#pragma once
// Text found in a message as IMAP SEARCH and JMAP's filters look for it: the header as written and with its encoded
// words decoded, the text parts as written and with their transfer encoding and charset undone, and nothing of a part
// that is not text, an attachment.  A filter of each message's trigrams says which messages cannot hold a string, so a
// search reads only those that may.
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "mail_mime.h"
#include "../../shared/json/json_doc.h"
#include "../../shared/search/index.h"

namespace socketley::mail
{

// Whether `hay` holds `needle`, both folded as a search folds them (text::casefold): letters of either case alike,
// Unicode's as well as ASCII's.
bool contains_ci(std::string_view hay, std::string_view needle);
// Whether a header of `head` named `name`, any header where `name` is empty, holds `needle` as written or decoded; every
// header of the name, not only the first (RFC 3501 6.4.4).
bool header_has(std::string_view head, std::string_view name, std::string_view needle);
// Whether the body of `msg`, whose header is `head` and whose structure is `root` where it was parsed, holds `needle`.
bool body_has(std::string_view msg, std::string_view head, const mime::part* root, std::string_view needle);
// Whether its header or its body holds `needle`.
bool text_has(std::string_view msg, std::string_view head, const mime::part* root, std::string_view needle);

// A message's trigram filter, of every string the functions above can find in it.
std::string text_filter(std::string_view msg, std::string_view head, const mime::part* root);
// Whether `filter` was made as this build makes them; one of an older build is made again when its message is read.
bool filter_current(std::string_view filter);
// Whether a message whose filter is `filter` may hold `needle`: false only where it cannot.
bool may_hold(std::string_view filter, std::string_view needle);
// A needle's trigrams hashed once, for the filters of the many messages a search tries it on.
std::vector<uint64_t> trigrams_of(std::string_view needle);
// Each text part of `msg` that is no attachment, whose structure is `root`, with its transfer encoding and charset
// undone.
void each_text(std::string_view msg, const mime::part& root,
               const std::function<void(const std::string& text, const mime::part& part)>& take);
// How near the words of `texts` come to those of `query` (RFC 6203's FUZZY), by Meilisearch's typo budget: none for a
// word of fewer than five letters, one below nine, two from nine, a first letter other than the word's spending one.
// 100 when every word is there as written, less for each typo, 0 when a word is not within reach.  Words are cut and
// folded as the search library cuts them, whatever the script.
int fuzzy_score(const std::vector<std::string>& texts, std::string_view query);
// The texts a fuzzy criterion reads: the values of the header fields named `name` (every field where empty), decoded;
// and the text parts that are no attachment, decoded.
void header_texts(std::string_view head, std::string_view name, std::vector<std::string>& out);
void body_texts(std::string_view msg, const mime::part* root, std::vector<std::string>& out);
// Whether a message whose filter is `filter` may hold the needle whose trigrams are `grams`.
bool may_hold(std::string_view filter, const std::vector<uint64_t>& grams);

// What the search index keeps of a message, all a search reads of it: its header as written; the rest of what is
// searched as written, a NUL between ranges and first where it does not go on from the header; the decoded values of
// the header fields that have encoded words, a line each; the text parts decoded, a NUL between them.
struct kept_fields
{
    std::string head, rest, decoded_headers, body;
};
kept_fields kept_of(std::string_view msg, const mime::part* root);

// What a search reads of one message: its bytes, or what the index kept of them, which answer every question alike for
// a needle without a NUL.
class message_text
{
public:
    message_text() = default;
    message_text(std::string_view msg, std::string_view head, const mime::part* root)
        : m_msg(msg), m_head(head), m_root(root)
    {
    }
    // From what the index kept; the strings outlive it.
    static message_text kept(std::string_view head, std::string_view rest, std::string_view body);

    std::string_view head() const { return m_head; }
    bool header_has(std::string_view name, std::string_view needle) const;
    bool body_has(std::string_view needle) const;
    bool text_has(std::string_view needle) const;
    void header_texts(std::string_view name, std::vector<std::string>& out) const;
    void body_texts(std::vector<std::string>& out) const;

private:
    std::string_view m_msg, m_head;
    const mime::part* m_root{nullptr};
    bool m_kept{false};
    std::string_view m_rest, m_body;
};

// What the index kept of one message, read from its document.
struct kept_doc
{
    json::jvalue doc;
    std::string_view head, rest, body;
    bool read(std::string_view json_text);
    message_text text() const { return message_text::kept(head, rest, body); }
};
// The header a kept document holds, read without the rest of it; false where the document is not as kept_document()
// writes it.
bool kept_head(std::string_view json_text, std::string& head);
// The document a message whose EMAILID spells `hash` is kept as in its user's search index.
json::jvalue kept_document(uint64_t hash, std::string_view msg);
// The settings every user's search index has.
std::shared_ptr<const search::index_settings> kept_settings();
// The documents of `v` that may hold every word of `query` in `fields`, each within its typos: what FUZZY's
// fuzzy_score() can find, and maybe more.
search::bitmap fuzzy_candidates(const search::view& v, std::string_view query, const std::vector<std::string>& fields);
// FUZZY's answer for `fields` from the index's words alone, by fuzzy_score()'s rule: the documents whose fields hold, for
// every word of `query`, a word within its typos, in `docs`, and per ordinal the least typos that spends in all (at most
// 254; 255 for a document not found).  Documents whose words the index does not all hold are put in `unsure` instead.
// False where the index cannot say of any document.
bool fuzzy_typos(const search::view& v, std::string_view query, const std::vector<std::string>& fields,
                 search::bitmap& docs, std::vector<uint8_t>& typos, search::bitmap& unsure);
// The fields of a kept document FUZZY reads for an IMAP search key.
const std::vector<std::string>& fuzzy_fields(std::string_view key);

}   // namespace socketley::mail
