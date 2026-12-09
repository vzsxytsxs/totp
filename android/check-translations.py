#!/usr/bin/env python3
"""Checks that every English text of the Android app has a Portuguese text.

The app shows its texts through t("..."), count(n, "...", "...") and
plural(n, "...", "..."); the Portuguese ones are in Portuguese.kt, keyed by
the English text. Run from anywhere: python3 android/check-translations.py
(add --list to print the English texts).
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent / "app/src/main/kotlin/app/authenticator"
LITERAL = r'"((?:[^"\\]|\\.)*)"'


def unescape(text):
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), text)


def call_literals(source, start):
    """String literals that are direct arguments of the call whose '(' is just before `start`."""
    found, depth, i = [], 1, start
    while i < len(source) and depth:
        ch = source[i]
        if ch == '"':
            match = re.compile(LITERAL).match(source, i)
            if not match:
                break
            if depth == 1:
                found.append(unescape(match.group(1)))
            i = match.end()
            continue
        depth += ch == "("
        depth -= ch == ")"
        i += 1
    return found


def app_texts():
    texts = set()
    for path in sorted(ROOT.rglob("*.kt")):
        if path.name == "Portuguese.kt":
            continue
        source = path.read_text(encoding="utf-8")
        for match in re.finditer(r"(?<![\w.])t\(\s*" + LITERAL, source):
            texts.add(unescape(match.group(1)))
        for match in re.finditer(r"(?<![\w.])(?:count|plural)\(", source):
            if source[max(0, match.start() - 4):match.start()] == "fun ":
                continue
            texts.update(call_literals(source, match.end()))
    return texts


def translations():
    source = (ROOT / "Portuguese.kt").read_text(encoding="utf-8")
    table = source.split("val patterns")[0]
    return {unescape(a): unescape(b) for a, b in re.findall(LITERAL + r"\s+to\s+" + LITERAL, table)}


def main():
    texts, table = app_texts(), translations()
    if "--list" in sys.argv:
        print("\n".join(sorted(texts)))
        return 0
    problems = [f"no Portuguese text for: {text!r}" for text in sorted(texts - table.keys())]
    for english, portuguese in sorted(table.items()):
        if english.count("%") != portuguese.count("%"):
            problems.append(f"placeholders differ in: {english!r}")
    print("\n".join(problems) if problems else f"{len(texts)} texts, all translated.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
