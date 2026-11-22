#!/usr/bin/env python3
"""The tables of socketley/shared/util/unicode.cpp, and of the search library's segmenter, from the Unicode
Character Database.

    scripts/gen_unicode.py <ucd-dir> > socketley/shared/util/unicode_tables.inc
    scripts/gen_unicode.py --segment <ucd-dir> > socketley/shared/search/segment_tables.inc

The second takes auxiliary/WordBreakProperty.txt, emoji/emoji-data.txt, Scripts.txt and EastAsianWidth.txt, each
under its own name in <ucd-dir>.

<ucd-dir> holds UnicodeData.txt, CaseFolding.txt, DerivedNormalizationProps.txt and CompositionExclusions.txt of one
version (https://www.unicode.org/Public/<version>/ucd/); the version is read from CaseFolding.txt's first line.
"""
import re
import sys
from pathlib import Path


def read_lines(path):
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield [f.strip() for f in line.split(";")]


def cp_range(text):
    if ".." in text:
        a, b = text.split("..")
        return int(a, 16), int(b, 16)
    return int(text, 16), int(text, 16)


def main():
    ucd = Path(sys.argv[1])
    first = (ucd / "CaseFolding.txt").read_text(encoding="utf-8").splitlines()[0]
    version = re.search(r"(\d+\.\d+\.\d+)", first).group(1)

    ccc = {}
    canon = {}      # cp -> canonical decomposition, one level
    compat = {}     # cp -> compatibility decomposition, one level (the tagged ones)
    upper = {}
    pending = None
    for f in read_lines(ucd / "UnicodeData.txt"):
        cp = int(f[0], 16)
        if f[1].endswith(", First>"):
            pending = cp
            continue
        if f[1].endswith(", Last>"):
            pending = None
            continue
        if int(f[3]):
            ccc[cp] = int(f[3])
        if f[5]:
            parts = f[5].split()
            if parts[0].startswith("<"):
                compat[cp] = [int(x, 16) for x in parts[1:]]
            else:
                canon[cp] = [int(x, 16) for x in parts]
        if f[12]:
            upper[cp] = int(f[12], 16)

    def full(cp, with_compat, memo):
        if cp in memo:
            return memo[cp]
        one = canon.get(cp) or (compat.get(cp) if with_compat else None)
        out = [cp] if one is None else [x for c in one for x in full(c, with_compat, memo)]
        memo[cp] = out
        return out

    canon_memo, compat_memo = {}, {}
    canonical = {cp: full(cp, False, canon_memo) for cp in canon}
    compatibility = {}
    for cp in set(canon) | set(compat):
        k = full(cp, True, compat_memo)
        if k != canonical.get(cp, [cp]):
            compatibility[cp] = k

    excluded = set()
    for f in read_lines(ucd / "DerivedNormalizationProps.txt"):
        if len(f) >= 2 and f[1] == "Full_Composition_Exclusion":
            a, b = cp_range(f[0])
            excluded.update(range(a, b + 1))
    compositions = []
    for cp, d in canon.items():
        if len(d) == 2 and cp not in excluded:
            compositions.append(((d[0] << 21) | d[1], cp))
    compositions.sort()

    simple_fold, full_fold = {}, {}
    for f in read_lines(ucd / "CaseFolding.txt"):
        cp, status, to = int(f[0], 16), f[1], [int(x, 16) for x in f[2].split()]
        if status in ("C", "S"):
            simple_fold[cp] = to[0]
        if status in ("C", "F"):
            full_fold[cp] = to

    nfkc_cf = []
    for f in read_lines(ucd / "DerivedNormalizationProps.txt"):
        if len(f) >= 3 and f[1] == "NFKC_CF":
            a, b = cp_range(f[0])
            nfkc_cf.append((a, b, [int(x, 16) for x in f[2].split()]))
    nfkc_cf.sort()

    out = []
    w = out.append
    w(f"// Generated from Unicode {version} by scripts/gen_unicode.py; do not edit.")
    w("// Canonical combining classes, canonical and compatibility decompositions, composites, simple and full case")
    w("// folding, uppercase, and the NFKC_Casefold mapping.")
    w("")
    w(f'inline constexpr char unicode_version[] = "{version}";')
    w("")

    def rows(items, per):
        for i in range(0, len(items), per):
            w("    " + " ".join(items[i:i + per]))

    w("struct ccc_range { uint32_t first, last; uint8_t ccc; };")
    ranges = []
    for cp in sorted(ccc):
        if ranges and ranges[-1][1] == cp - 1 and ranges[-1][2] == ccc[cp]:
            ranges[-1][1] = cp
        else:
            ranges.append([cp, cp, ccc[cp]])
    w("inline constexpr ccc_range ccc_ranges[] = {")
    rows([f"{{0x{a:X}, 0x{b:X}, {c}}}," for a, b, c in ranges], 4)
    w("};")
    w("")

    def pooled(name, struct, mapping, width):
        pool, entries = [], []
        for cp in sorted(mapping):
            entries.append(f"{{0x{cp:X}, {len(pool)}, {len(mapping[cp])}}},")
            pool.extend(mapping[cp])
        assert width == 32 or len(pool) < (1 << width), name
        w(f"inline constexpr {struct} {name}s[] = {{")
        rows(entries, 5)
        w("};")
        w("")
        w(f"inline constexpr uint32_t {name}_pool[] = {{")
        rows([f"0x{x:X}," for x in pool], 10)
        w("};")
        w("")

    w("struct decomposition { uint32_t cp; uint16_t at; uint8_t len; };")
    pooled("decomposition", "decomposition", canonical, 16)
    w("struct long_decomposition { uint32_t cp; uint32_t at; uint8_t len; };")
    pooled("compat_decomposition", "long_decomposition", compatibility, 32)

    w("struct composition { uint64_t pair; uint32_t cp; };")
    w("inline constexpr composition compositions[] = {")
    rows([f"{{0x{k:X}ULL, 0x{cp:X}}}," for k, cp in compositions], 4)
    w("};")
    w("")

    w("struct fold_entry { uint32_t cp, to; };")
    w("inline constexpr fold_entry folds[] = {")
    rows([f"{{0x{cp:X}, 0x{to:X}}}," for cp, to in sorted(simple_fold.items())], 6)
    w("};")
    w("")
    w("inline constexpr fold_entry uppers[] = {")
    rows([f"{{0x{cp:X}, 0x{to:X}}}," for cp, to in sorted(upper.items())], 6)
    w("};")
    w("")
    pooled("full_fold", "long_decomposition", full_fold, 32)

    w("struct cf_range { uint32_t first, last; uint32_t at; uint8_t len; };")
    pool, entries = [], []
    for a, b, to in nfkc_cf:
        entries.append(f"{{0x{a:X}, 0x{b:X}, {len(pool)}, {len(to)}}},")
        pool.extend(to)
    w("inline constexpr cf_range nfkc_cf_ranges[] = {")
    rows(entries, 4)
    w("};")
    w("")
    w("inline constexpr uint32_t nfkc_cf_pool[] = {")
    rows([f"0x{x:X}," for x in pool], 10)
    w("};")
    print("\n".join(out))


WORD_BREAK = ["Other", "CR", "LF", "Newline", "Extend", "ZWJ", "Regional_Indicator", "Format", "Katakana",
              "Hebrew_Letter", "ALetter", "Single_Quote", "Double_Quote", "MidNumLet", "MidLetter", "MidNum",
              "Numeric", "ExtendNumLet", "WSegSpace"]


def merged(pairs):
    """(first, last, value) ranges, adjacent ones of one value joined."""
    out = []
    for a, b, v in sorted(pairs):
        if out and out[-1][1] == a - 1 and out[-1][2] == v:
            out[-1][1] = b
        else:
            out.append([a, b, v])
    return out


def segment():
    ucd = Path(sys.argv[2])
    first = (ucd / "WordBreakProperty.txt").read_text(encoding="utf-8").splitlines()[0]
    version = re.search(r"(\d+\.\d+\.\d+)", first).group(1)
    wb = [(*cp_range(f[0]), WORD_BREAK.index(f[1])) for f in read_lines(ucd / "WordBreakProperty.txt")]
    pict = [(*cp_range(f[0]), 1) for f in read_lines(ucd / "emoji-data.txt") if f[1] == "Extended_Pictographic"]
    scripts = sorted({f[1] for f in read_lines(ucd / "Scripts.txt")})
    scripts = ["Unknown"] + [x for x in scripts if x != "Unknown"]
    sc = [(*cp_range(f[0]), scripts.index(f[1])) for f in read_lines(ucd / "Scripts.txt")]
    wide = [(*cp_range(f[0]), 1) for f in read_lines(ucd / "EastAsianWidth.txt") if f[1] in ("W", "F")]
    out = []
    w = out.append
    w(f"// Generated from Unicode {version} by scripts/gen_unicode.py --segment; do not edit.")
    w("// Word break properties (UAX #29), Extended_Pictographic, scripts and East Asian wide characters.")
    w("")
    w(f'inline constexpr char segment_unicode[] = "{version}";')
    w("")
    w("struct prop_range { uint32_t first, last; uint8_t value; };")

    def table(name, rows_, per=4):
        w(f"inline constexpr prop_range {name}[] = {{")
        items = [f"{{0x{a:X}, 0x{b:X}, {v}}}," for a, b, v in merged(rows_)]
        for i in range(0, len(items), per):
            w("    " + " ".join(items[i:i + per]))
        w("};")
        w("")

    table("word_break_ranges", wb)
    table("pictographic_ranges", pict)
    table("script_ranges", sc)
    table("wide_ranges", wide)
    w("inline constexpr const char* script_names[] = {")
    for i in range(0, len(scripts), 6):
        w("    " + " ".join(f'"{x}",' for x in scripts[i:i + 6]))
    w("};")
    print("\n".join(out))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--segment":
        segment()
    else:
        main()
