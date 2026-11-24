#pragma once
// Embedders that compute vectors over HTTP, as Meilisearch names them: what a document is turned into before it is
// sent (its `documentTemplate`, a subset of Liquid), what a request to each kind of service holds and where the vectors
// stand in its answer.  The exchanges themselves are the owner's (the search runtime sends them over http_peer on its
// loop); this is what they say, kept apart so it is tested without a service.
//   openAi  -- POST {"input": [texts], "model": m} to /v1/embeddings: OpenAI, Azure, Mistral, Voyage, Jina, vLLM,
//              llama.cpp's llama-server, LM Studio and Text Embeddings Inference's OpenAI route alike;
//   ollama  -- POST {"model": m, "input": [texts]} to /api/embed (or one {"prompt"} to the older /api/embeddings);
//   rest    -- the owner's own request and response, "{{text}}" where a text goes and "{{embedding}}" where a vector
//              comes back, "{{..}}" after an array's one item for as many as a batch holds (TEI's /embed is
//              {"inputs": ["{{text}}", "{{..}}"]} answered by ["{{embedding}}", "{{..}}"]).
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "vectors.h"

#include "../json/json_doc.h"

namespace socketley::search
{

using json::jvalue;

// A document template: `{{ expr | filter: args }}`, `{% for x in list [limit: n] [offset: n] %}`, `{% if %}` with
// `elsif`/`else`, `{% unless %}`, `{% comment %}`, comparisons (== != < > <= >= contains) joined by and/or, and the
// whitespace control of `{{-` and `-%}`.  It sees `doc` (the document) and `fields` (each field's `name`, `value` and
// `is_searchable`, `_vectors` left out).  Filters: downcase upcase capitalize strip lstrip rstrip truncate
// truncatewords default join size first last append prepend replace remove.
class doc_template
{
public:
    struct node;
    // Null with `why` where the text is no template of this subset or names a variable other than doc and fields.
    static std::shared_ptr<const doc_template> parse(std::string_view text, std::string& why);
    // A fragment (the experimental multimodal's indexingFragments and searchFragments): JSON whose every string is a
    // template, rendered to that JSON with each string rendered.  An indexing fragment's strings name doc and fields;
    // a search fragment's (`search`) name q and media, which render() takes as the members of its `doc`.
    static std::shared_ptr<const doc_template> parse_fragment(const jvalue& value, bool search, std::string& why);
    // The document as text, cut at a character's boundary to `max_bytes` (none where 0); a fragment as its JSON, never
    // cut.
    std::string render(const jvalue& doc, const std::vector<std::string>& searchable, size_t max_bytes) const;
    ~doc_template();

private:
    std::vector<node> m_nodes;
    bool m_search{false};
    // A fragment: its JSON, and its strings' templates in the order a walk of it meets them.
    std::shared_ptr<const jvalue> m_fragment;
    std::vector<std::shared_ptr<const doc_template>> m_leaves;
};

// Meilisearch's template for an embedder that names none: each searchable field with a value as `name: value` lines.
std::string_view default_document_template();
inline constexpr size_t default_template_max_bytes = 400;

enum class embed_source : uint8_t
{
    user_provided,
    open_ai,
    ollama,
    rest,
};

struct embedder_config
{
    std::string name;
    embed_source source{embed_source::user_provided};
    std::string model, api_key, url;
    // 0: as many as the service gives, the first vector deciding.
    uint32_t dimensions{0};
    bool dimensions_given{false};
    std::string document_template;
    size_t template_max_bytes{default_template_max_bytes};
    jvalue request, response;   // rest
    std::vector<std::pair<std::string, std::string>> headers;
    std::shared_ptr<const doc_template> tmpl;
    // What a segment's graph walks over (`binaryQuantized`, or `x-socketley-quantization`: int8, binary, none), and
    // f16 in the file (`x-socketley-diskFormat`: f16).
    vec_quant quant{vec_quant::int8};
    bool half{false};
    // A rest embedder's fragments (experimental multimodal), by name in the order given: a document renders the first
    // indexing fragment, a query the first search fragment, and the request carries the JSON where it says
    // "{{fragment}}".  `search_tmpl` renders a query's.
    std::vector<std::pair<std::string, jvalue>> indexing_fragments, search_fragments;
    std::shared_ptr<const doc_template> search_tmpl;
    // A composite embedder (experimental compositeEmbedders): this one embeds the documents, `search` the queries.
    std::shared_ptr<const embedder_config> search;

    bool computes() const { return source != embed_source::user_provided; }
    // What decides the vectors (source, model, template and its bound, dimensions asked for, a rest request's and
    // answer's shapes): a vector made under another is made again.  Neither the URL nor the key are in it.
    std::string fingerprint() const;
    // What reaches the same service the same way: the fingerprint, the URL, the key and the headers.
    std::string service() const;
    // The most texts one request carries.
    size_t batch_limit() const;
};

// An embedder of the `embedders` setting read; false with Meilisearch's message (its field and why) otherwise.
// `huggingFace` is refused with a hint: socketley runs no model in its own process.
bool read_embedder(std::string_view name, const jvalue& v, embedder_config& out, std::string& why);

// A request's body for `texts` (no more than batch_limit()); a fragment embedder's texts are its fragments' JSON.
std::string embed_request_body(const embedder_config& e, std::span<const std::string> texts);
// What a query's text is sent as: the embedder that embeds queries (a composite's search embedder), and the text
// (a search fragment rendered with `q`, or the query itself).
const embedder_config& query_embedder(const embedder_config& e);
std::string query_text(const embedder_config& e, const std::string& q);
// The vectors of an answer's body, one per text sent; false with why where the answer does not hold them.
bool embed_answer_vectors(const embedder_config& e, std::string_view body, size_t texts,
                          std::vector<std::vector<float>>& out, std::string& why);

// A key as answers show it, as Meilisearch's hide_secret shows one: "XXX..." under 10 bytes, else its first 2, 3 or 5
// bytes (under 20, under 30, longer) and "XXXX...", "XXXXX..." or "XXXXXX...".
std::string redacted_key(std::string_view key);
// The `embedders` setting with every apiKey redacted, for anything shown (settings, tasks, dumps, logs).
void redact_embedder_keys(jvalue& embedders);

// The tag a vector made from `text` under an embedder of `fingerprint` carries, so a later look tells whether the
// document still renders to the same text: 16 hex digits.
std::string embed_tag(std::string_view fingerprint, std::string_view text);

}   // namespace socketley::search
