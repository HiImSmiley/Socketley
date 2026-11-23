// The function documents/edit runs over each document (runtime/search/search_edit.h): the part of Rhai it reads, run
// as Rhai runs it, and every function it cannot read or run refused rather than half run.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include <string>
#include <string_view>

#include "runtime/search/search_edit.h"
#include "shared/json/json_doc.h"
#include "shared/search/segment.h"

namespace
{

using socketley::json::jvalue;
using socketley::search::doc_function;
using outcome = doc_function::outcome;

jvalue json_of(std::string_view text)
{
    jvalue v;
    REQUIRE(socketley::json::json_reader(text, socketley::json::json_policy{64, false, false, true}).document(v));
    return v;
}

struct ran
{
    outcome o{outcome::failed};
    std::string doc;   // as JSON after the run, or why it failed
};

ran run(std::string_view fn, std::string_view doc, std::string_view context = "null")
{
    doc_function f;
    std::string why;
    if (!f.compile(fn, why))
        return {outcome::failed, "compile: " + why};
    jvalue d = json_of(doc);
    const outcome o = f.run(d, json_of(context), why);
    if (o == outcome::failed)
        return {o, why};
    std::string out;
    socketley::search::write_json(out, d);
    return {o, out};
}

bool compiles(std::string_view fn)
{
    doc_function f;
    std::string why;
    return f.compile(fn, why);
}

}   // namespace

TEST_CASE("the functions the SDK suites send run as Meilisearch runs them")
{
    // meilisearch-go
    CHECK(run("doc.title = `✨ ${doc.title.to_upper()} ✨`", R"({"id":1,"title":"Dune"})").doc ==
          R"({"id":1,"title":"✨ DUNE ✨"})");
    const char* go2 = "if doc.id >= context.idmax {\n\t\t    doc = ()\n\t\t  } else {\n\t\t\t  doc.title = `✨ ${doc.title} ✨`\n\t\t\t}";
    CHECK(run(go2, R"({"id":60,"title":"a"})", R"({"idmax":50})").o == outcome::deleted);
    CHECK(run(go2, R"({"id":6,"title":"a"})", R"({"idmax":50})").doc == R"({"id":6,"title":"✨ a ✨"})");
    CHECK(run("doc.title = \"Updated Function\"", R"({"id":99,"title":"x"})").doc == R"({"id":99,"title":"Updated Function"})");
    // meilisearch-python: an integer and a string are never equal
    const char* py = "if doc.id == \"522681\" {doc = () } else {doc.title = `* ${doc.title} *`}";
    CHECK(run(py, R"({"id":522681,"title":"t"})").doc == R"({"id":522681,"title":"* t *"})");
    CHECK(run(py, R"({"id":"522681","title":"t"})").o == outcome::deleted);
    // meilisearch-php
    const char* php = "\n            if doc.id % context.modulo == 0 {\n                doc.title = `kefir would read ${doc.title}`;\n"
                      "            };\n            doc.remove(\"comment\");\n            doc.remove(\"genre\");\n        ";
    CHECK(run(php, R"({"id":123,"title":"Pride","comment":"c","genre":"g"})", R"({"modulo":3})").doc ==
          R"({"id":123,"title":"kefir would read Pride"})");
    CHECK(run(php, R"({"id":2,"title":"Rouge","genre":"g"})", R"({"modulo":3})").doc == R"({"id":2,"title":"Rouge"})");
    // meilisearch-js, meilisearch-ruby
    CHECK(run("doc.comment = `Yer a wizard, ${context.ctx}!`", R"({"id":4})", R"({"ctx":"Harry"})").doc ==
          R"({"id":4,"comment":"Yer a wizard, Harry!"})");
    CHECK(run("doc.title = `${doc.title.to_upper()} - ${context.extra}`", R"({"objectId":1344,"title":"The Hobbit"})",
              R"({"extra":"extended"})").doc == R"({"objectId":1344,"title":"THE HOBBIT - extended"})");
    // The empty function JS sends changes nothing.
    CHECK(run("", R"({"id":1})").o == outcome::kept);
}

TEST_CASE("values, operators and methods as Rhai has them")
{
    const auto value = [](std::string_view expr, std::string_view doc = R"({"n":7,"f":2.5,"s":"Héllo","a":[1,2],"m":{"k":1}})") {
        const ran r = run("doc.out = " + std::string(expr), doc);
        if (r.o == outcome::failed)
            return std::string("failed: ") + r.doc;
        const jvalue d = json_of(r.doc);
        const jvalue* o = socketley::search::value_at(d, "out");
        if (!o)
            return std::string("absent");
        std::string out;
        socketley::search::write_json(out, *o);
        return out;
    };
    CHECK(value("doc.n + 1") == "8");
    CHECK(value("doc.n / 2") == "3");
    CHECK(value("-doc.n % 3") == "-1");
    CHECK(value("doc.n * doc.f") == "17.5");
    CHECK(value("doc.n + 0.5 == 7.5") == "true");
    CHECK(value("1 + 2 * 3 - 4") == "3");
    CHECK(value("(1 + 2) * 3") == "9");
    CHECK(value("doc.s + 1") == "\"Héllo1\"");
    CHECK(value("doc.s.len()") == "5");
    CHECK(value("doc.s.to_lower()") == "\"héllo\"");
    CHECK(value("doc.s.sub_string(1, 3)") == "\"éll\"");
    CHECK(value("doc.s[1]") == "\"é\"");
    CHECK(value("doc.s.index_of(\"l\")") == "2");
    CHECK(value("doc.s.contains(\"ll\") && doc.s.starts_with(\"H\") && !doc.s.ends_with(\"x\")") == "true");
    CHECK(value("\"a,b,,c\".split(\",\")") == R"(["a","b","","c"])");
    CHECK(value("doc.missing") == "null");
    CHECK(value("doc.missing == ()") == "true");
    CHECK(value("doc.a + [3]") == "[1,2,3]");
    CHECK(value("doc.a[-1]") == "2");
    CHECK(value("doc.m.k") == "1");
    CHECK(value("doc[\"n\"]") == "7");
    CHECK(value("#{x: 1, \"y z\": [true]}") == R"({"x":1,"y z":[true]})");
    CHECK(value("doc.m.keys()") == R"(["k"])");
    CHECK(value("type_of(doc.f)") == "\"f64\"");
    CHECK(value("parse_int(\"42\") + 1") == "43");
    CHECK(value("3.0") == "3.0");
    CHECK(value("\"b\" > \"a\"") == "true");
    CHECK(value("1 < \"2\"") == "false");
    CHECK(value("1 != \"1\"") == "true");
    CHECK(value("`${1 + 1} and ${`${doc.s}`} ${#{a: 1}.a}`") == "\"2 and Héllo 1\"");
    CHECK(value("true || doc.nope.deeper") == "true");
}

TEST_CASE("statements: let, const, else if, compound assignment, methods that change their receiver")
{
    CHECK(run("let x = doc.n; x += 2; doc.n = x * 10", R"({"n":1})").doc == R"({"n":30})");
    CHECK(run("if doc.n > 5 { doc.k = \"big\" } else if doc.n > 1 { doc.k = \"mid\" } else { doc.k = \"small\" }",
              R"({"n":3})").doc == R"({"n":3,"k":"mid"})");
    CHECK(run("doc.tags.push(\"new\"); doc.tags.remove(0)", R"({"tags":["old"]})").doc == R"({"tags":["new"]})");
    CHECK(run("doc.name.trim(); doc.name.replace(\"a\", \"o\")", R"({"name":"  banana "})").doc == R"({"name":"bonono"})");
    CHECK(run("doc.a.b.c = 1", R"({"a":{"b":{}}})").doc == R"({"a":{"b":{"c":1}}})");
    CHECK(run("doc.list[1] = \"x\"", R"({"list":[1,2]})").doc == R"({"list":[1,"x"]})");
    CHECK(run("// a comment\ndoc.x = 1; /* another */ doc.y = 2;", "{}").doc == R"({"x":1,"y":2})");
    CHECK(run("{ let inner = 1; doc.x = inner; } doc.y = 2", "{}").doc == R"({"x":1,"y":2})");
    CHECK(run("doc.title = doc.title", R"({"title":"same"})").o == outcome::kept);
}

TEST_CASE("what Rhai refuses fails the document, and what is not Rhai of this part does not read")
{
    CHECK(run("if doc.n { doc.x = 1 }", R"({"n":1})").o == outcome::failed);
    CHECK(run("doc.n = doc.n / 0", R"({"n":1})").o == outcome::failed);
    CHECK(run("doc.n = 9223372036854775807 + 1", "{}").o == outcome::failed);
    CHECK(run("doc.a.b = 1", R"({"a":"text"})").o == outcome::failed);
    CHECK(run("doc.x = doc.missing.deeper", "{}").o == outcome::failed);
    CHECK(run("doc.x = nope", "{}").o == outcome::failed);
    CHECK(run("const c = 1; c = 2", "{}").o == outcome::failed);
    CHECK(run("doc.x = doc.s.nope()", R"({"s":"a"})").o == outcome::failed);
    CHECK(run("doc = 5", "{}").o == outcome::failed);
    CHECK(run("doc.l[5] = 1", R"({"l":[]})").o == outcome::failed);
    for (const char* bad : {"doc.title = ", "doc.title = `open", "doc.x = \"open", "if doc.x { ", "while true { }",
                            "fn f() { }", "doc.x = 1 +", "1 = 2", "doc.x = (1", "doc.x = #{a 1}", "/* open"})
    {
        CAPTURE(bad);
        CHECK_FALSE(compiles(bad));
    }
    // Nesting past its bound is refused, never a stack overflow.
    CHECK_FALSE(compiles("doc.x = " + std::string(10000, '(') + "1" + std::string(10000, ')')));
    CHECK_FALSE(compiles("doc.x = " + std::string(10000, '-') + "1"));
    std::string ifs;
    for (int i = 0; i < 200; ++i)
        ifs += "if true { ";
    CHECK_FALSE(compiles(ifs + std::string(200, '}')));
    // A string doubled past 16 MiB fails the document instead of taking the memory.
    std::string grow = "let s = \"0123456789abcdef\";";
    for (int i = 0; i < 24; ++i)
        grow += " s = s + s;";
    CHECK(run(grow, "{}").o == outcome::failed);
}
