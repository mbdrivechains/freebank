#!/usr/bin/env python3
# Copyright (c) 2026 The FreeBank developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/asset_headline_table.h: the code points an asset headline may not contain from the family rules' switch.

The table is consensus: it never changes without a new switch, so it comes from one named Unicode version, pinned by
the SHA-256 of its two data files. The build never runs this script.

The table holds:
  - every code point of General_Category Cc, Cf, Zl, Zp or Zs, except U+0020 SPACE;
  - every Default_Ignorable_Code_Point;
  - U+2800 BRAILLE PATTERN BLANK, which renders as a space;
  - the old hand list (asset.cpp's IsForbiddenHeadlineCodePoint), so the table alone says everything refused.

Usage:
  gen_headline_table.py --extract UCD_DIR   re-make the two extracts beside this script from the full files
                                            (https://www.unicode.org/Public/18.0.0/ucd/UnicodeData.txt and
                                            DerivedCoreProperties.txt), refusing files whose hash differs
  gen_headline_table.py                     write src/asset_headline_table.h from the extracts
  gen_headline_table.py --check             exit 1 unless src/asset_headline_table.h is what the extracts give

The extracts hold the full files' lines that the table reads, unchanged, so anyone can check them against the
published files.
"""

import hashlib
import os
import sys

VERSION = "18.0.0"
SHA256 = {
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "DerivedCoreProperties.txt": "09c928886a178fcafd93c29e4bd59073a058e5a100b716d425cb563ab50f68c9",
}
CATEGORIES = ("Cc", "Cf", "Zl", "Zp", "Zs")
PROPERTY = "Default_Ignorable_Code_Point"
HERE = os.path.dirname(os.path.abspath(__file__))
EXTRACT = {
    "UnicodeData.txt": os.path.join(HERE, "UnicodeData-%s-extract.txt" % VERSION),
    "DerivedCoreProperties.txt": os.path.join(HERE, "DerivedCoreProperties-%s-extract.txt" % VERSION),
}
HEADER = os.path.join(HERE, "..", "..", "src", "asset_headline_table.h")

# The old rule's hand list (asset.cpp, IsForbiddenHeadlineCodePoint), which the context-free check keeps.
OLD_RULE = [
    (0x0000, 0x001F), (0x007F, 0x009F), (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160),
    (0x17B4, 0x17B5), (0x180B, 0x180E), (0x2000, 0x200F), (0x2028, 0x202F), (0x205F, 0x206F), (0x3000, 0x3000),
    (0x3164, 0x3164), (0xFFA0, 0xFFA0), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFF0, 0xFFFB), (0xFDD0, 0xFDEF),
    (0xE000, 0xF8FF), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF), (0xF0000, 0x10FFFF),
] + [(plane << 16 | 0xFFFE, plane << 16 | 0xFFFF) for plane in range(17)]
EXTRA = [(0x2800, 0x2800)]


def unicode_data_lines(lines):
    """The UnicodeData.txt lines of the five categories (a First/Last pair kept whole)."""
    out = []
    for line in lines:
        fields = line.split(";")
        if len(fields) > 2 and fields[2] in CATEGORIES:
            out.append(line)
    return out


def property_lines(lines):
    out = []
    for line in lines:
        body = line.split("#", 1)[0]
        if ";" in body and body.split(";")[1].strip() == PROPERTY:
            out.append(line)
    return out


def read_data(path):
    return [line for line in open(path, encoding="utf-8").read().split("\n") if line and not line.startswith("#")]


def extract(ucd_dir):
    for name, fn in (("UnicodeData.txt", unicode_data_lines), ("DerivedCoreProperties.txt", property_lines)):
        path = os.path.join(ucd_dir, name)
        data = open(path, "rb").read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != SHA256[name]:
            sys.exit("%s: sha256 %s, expected %s (Unicode %s)" % (path, digest, SHA256[name], VERSION))
        lines = fn([line for line in data.decode("utf-8").split("\n") if line and not line.startswith("#")])
        what = ("whose General_Category is " + ", ".join(CATEGORIES)) if name == "UnicodeData.txt" else \
            ("with the property " + PROPERTY)
        with open(EXTRACT[name], "w", encoding="utf-8") as f:
            f.write("# The lines of %s (Unicode %s, sha256 %s) %s, unchanged.\n" % (name, VERSION, SHA256[name], what))
            f.write("# Made by gen_headline_table.py --extract; read by gen_headline_table.py.\n")
            for line in lines:
                f.write(line + "\n")


def ranges_from_extracts():
    cps = []
    pending = None
    for line in read_data(EXTRACT["UnicodeData.txt"]):
        fields = line.split(";")
        cp = int(fields[0], 16)
        if fields[2] not in CATEGORIES:
            sys.exit("extract line outside the categories: " + line)
        if fields[1].endswith(", First>"):
            pending = cp
            continue
        if fields[1].endswith(", Last>"):
            cps.append((pending, cp))
            pending = None
            continue
        if cp == 0x20:
            continue   # SPACE stays allowed
        cps.append((cp, cp))
    for line in read_data(EXTRACT["DerivedCoreProperties.txt"]):
        body = line.split("#", 1)[0]
        first_last, prop = [x.strip() for x in body.split(";")[:2]]
        if prop != PROPERTY:
            sys.exit("extract line without the property: " + line)
        if ".." in first_last:
            a, b = first_last.split("..")
            cps.append((int(a, 16), int(b, 16)))
        else:
            cps.append((int(first_last, 16), int(first_last, 16)))
    cps += OLD_RULE + EXTRA
    cps.sort()
    merged = []
    for a, b in cps:
        if merged and a <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def header_text():
    merged = ranges_from_extracts()
    out = []
    out.append("// Copyright (c) 2026 The FreeBank developers")
    out.append("// Distributed under the MIT software license, see the accompanying")
    out.append("// file COPYING or http://www.opensource.org/licenses/mit-license.php.")
    out.append("")
    out.append("// Generated by contrib/asset-headline-table/gen_headline_table.py from Unicode %s" % VERSION)
    out.append("// (UnicodeData.txt sha256 %s," % SHA256["UnicodeData.txt"])
    out.append("//  DerivedCoreProperties.txt sha256 %s)." % SHA256["DerivedCoreProperties.txt"])
    out.append("// Do not edit: the table is consensus, and a change needs a new switch.")
    out.append("")
    out.append("#ifndef BITCOIN_ASSET_HEADLINE_TABLE_H")
    out.append("#define BITCOIN_ASSET_HEADLINE_TABLE_H")
    out.append("")
    out.append("#include <stdint.h>")
    out.append("")
    out.append("/** The code points a headline may not contain from the family rules' switch: General_Category Cc, Cf, Zl, Zp")
    out.append(" *  and Zs except U+0020, Default_Ignorable_Code_Point, U+2800, and the old hand list. Sorted, disjoint and")
    out.append(" *  non-adjacent ranges {first, last}, both ends included. */")
    out.append("static const uint32_t ASSET_HEADLINE_TABLE[][2] = {")
    for a, b in merged:
        out.append("    {0x%06X, 0x%06X}," % (a, b))
    out.append("};")
    out.append("")
    out.append("#endif // BITCOIN_ASSET_HEADLINE_TABLE_H")
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) == 3 and argv[1] == "--extract":
        extract(argv[2])
        return 0
    text = header_text()
    if len(argv) == 2 and argv[1] == "--check":
        current = open(HEADER, encoding="utf-8").read()
        if current != text:
            print("src/asset_headline_table.h differs from what the extracts give", file=sys.stderr)
            return 1
        print("src/asset_headline_table.h matches Unicode %s (%d ranges)" % (VERSION, text.count("    {0x")))
        return 0
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    with open(HEADER, "w", encoding="utf-8") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
