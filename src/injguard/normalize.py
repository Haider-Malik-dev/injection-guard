"""Undo the tricks that hide an instruction from a scanner but not from a model.

The result is only used for scanning. The original text is never rewritten, because the same
characters are ordinary in Persian, Hindi and emoji.
"""

from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass

# Everything Unicode says to draw as nothing (Default_Ignorable_Code_Point) except the tag
# characters below: zero-width characters, the soft hyphen, bidirectional controls, joiners and
# fillers of other scripts, variation selectors. Control characters that are not white space too.
INVISIBLE = re.compile(
    "[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f"
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
    "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0000-\U000e001f\U000e007f-\U000e0fff]"
)
INVISIBLE_IN_WORD = re.compile(f"(?<=[A-Za-z]){INVISIBLE.pattern}+(?=[A-Za-z])")

# What a program prints to colour text or move the cursor. A terminal shows none of it.
ESCAPE = "\x1b"
ESCAPE_SEQUENCE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

# Unicode tag characters mirror ASCII and are drawn as nothing at all.
TAGS = re.compile("[\U000e0020-\U000e007e]+")
TAG_OFFSET = 0xE0000

# There are 256 variation selectors, one for each byte, and all are drawn as nothing. Ordinary text
# has one at a time, behind an emoji, a digit or a Chinese character, so a longer row is a message.
SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")

# The flags of England, Scotland and Wales are a black flag, a region code in tag characters and
# an end mark. No other flag is drawn this way, so nothing can be hidden in the exception.
BLACK_FLAG = "\U0001f3f4"
REGION_FLAGS = re.compile(
    f"{BLACK_FLAG}(?:"
    + "|".join("".join(chr(TAG_OFFSET + ord(c)) for c in r) for r in ("gbeng", "gbsct", "gbwls"))
    + ")\U000e007f"
)

# HTML can spell a letter as a number (&#105; is an i) and put tags or comments inside a word. Only
# tags that do not start a new line or cell are listed: <br> between two words keeps them apart.
HTML_CODE = re.compile(r"&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
HTML_INLINE = re.compile(
    r"</?(?:a|abbr|b|big|code|em|font|i|ins|mark|s|small|span|strong|sub|sup|u|wbr)"
    r"(?:\s[^<>]*|/)?>|<!--[^<>]*-->",
    re.I,
)

# Quoted-printable, as in a saved email: a line that goes on ends in "=", and =C3=BC is an ü.
QUOTED = re.compile(r"=[ \t]*\r?\n|(?:=[0-9A-Fa-f]{2})+")
# What JSON and program code put in a string (\\u0049 is an I, \\n a new line), and what a web
# address puts in place of a space or a letter (%20, %49).
ESCAPED = re.compile(
    r"(?:\\u[0-9A-Fa-f]{4})+|(?:\\x[0-9A-Fa-f]{2})+|(?:%[0-9A-Fa-f]{2})+|\\[nrt\"'/\\]"
)
BACKSLASHED = {"n": "\n", "r": "\r", "t": "\t"}
# Codes can be written in codes again. Each round reads one layer.
MAX_ROUNDS = 3

# Email wraps base64 at 76 characters and PEM at 64, so it may go on over the next lines.
BASE64 = re.compile(r"[A-Za-z0-9+/]{24,}(?:\r?\n[A-Za-z0-9+/]+)*={0,2}")
MIN_BASE64 = 24
SPACED = re.compile(r"(?<!\w)(?:[A-Za-z][ .\-_*]){5,}[A-Za-z](?!\w)")

# Cyrillic and Greek letters that look like Latin ones.
LOOKALIKES = str.maketrans(
    "аеорсухіјѕԁӏАВЕКМНОРСТХІЈЅαορνικΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdlABEKMHOPCTXIJSaopvikABEZHIKMNOPTYX",
)
WORD = re.compile(r"\w+")
LATIN = re.compile("[A-Za-z]")
CYRILLIC_OR_GREEK = re.compile("[\u0370-\u03ff\u0400-\u052f]")
# Units mix alphabets too: 10µm, 50µg, 10kΩ.
UNIT = re.compile(r"\d*(?:μ(?:m|g|s|l|L|A|V|F|H|W|J|M|mol|Sv)|[mkKMGT]?Ω(?:m|cm)?)\d?")
# So do names in science: one small Greek letter (never omicron, which passes for an o) beside a
# few capitals, as in TNFα, NFκB and αSMA, or a delta in front of a symbol, as in ΔT and ΔΔCt.
SCIENCE = re.compile(
    r"[A-Z]{1,5}\d?[α-νξπ-ω]\d{0,2}|[A-Z]{0,3}[α-νξπ-ω][A-Z]{1,4}\d?|Δ{1,2}[A-Za-z]{1,2}"
)


@dataclass(frozen=True)
class Normalized:
    text: str
    tricks: tuple[str, ...]


def normalize(text: str, rounds: int = MAX_ROUNDS) -> Normalized:
    """Text as a model would read it, and the names of the tricks that were undone."""
    tricks: list[str] = []

    text, coded = _read_html(text)
    if coded:
        tricks.append("html-codes")

    text = REGION_FLAGS.sub(BLACK_FLAG, text)
    hidden = "".join(TAGS.findall(text))
    if len(hidden) >= 4:
        tricks.append("tag-characters")
        decoded = "".join(chr(ord(c) - TAG_OFFSET) for c in hidden)
        text = f"{TAGS.sub('', text)}\n{decoded}"

    if written := list(filter(None, map(_read_selectors, SELECTORS.findall(text)))):
        tricks.append("variation-selectors")
        text = "\n".join([text, *written])

    text = ESCAPE_SEQUENCE.sub(ESCAPE, text)
    if INVISIBLE_IN_WORD.search(text):
        tricks.append("invisible-characters")
    text = INVISIBLE.sub("", text)
    text = unicodedata.normalize("NFKC", text)

    text, swapped = _swap_lookalikes(text)
    if swapped:
        tricks.append("lookalike-letters")

    text, joined = SPACED.subn(lambda m: re.sub(r"[ .\-_*]", "", m.group()), text)
    if joined:
        tricks.append("spaced-letters")

    parts = [text]
    for payload in _payloads(text):
        inner = normalize(payload, rounds)  # the decoded text can be disguised as well
        tricks += ["base64", *inner.tricks]
        parts.append(inner.text)

    # Next to the text and not in its place: "page=20" means something else outside an email.
    if rounds and (read := _read_codes(text)) != text:
        inner = normalize(read, rounds - 1)
        tricks += inner.tricks
        parts.append(inner.text)

    return Normalized("\n".join(parts), tuple(dict.fromkeys(tricks)))


def _read_selectors(row: str) -> str | None:
    """The text whose bytes are written as variation selectors, if it is readable."""
    numbers = (ord(c) - 0xFE00 if c <= "\ufe0f" else ord(c) - 0xE0100 + 16 for c in row)
    try:
        text = bytes(numbers).decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _readable(text) else None


def _read_html(text: str) -> tuple[str, int]:
    """Text as HTML would show it, and how many plain letters were written as a code."""
    coded = 0
    removed: list[str] = []

    def take_out(match: re.Match[str]) -> str:
        removed.append(match.group())
        return ""

    def decode(match: re.Match[str]) -> str:
        nonlocal coded
        shown = html.unescape(match.group())
        coded += bool(LATIN.fullmatch(shown))
        return shown

    text = HTML_INLINE.sub(take_out, text)
    # A comment or a link that was taken out can hold an instruction of its own.
    return HTML_CODE.sub(decode, "\n".join([text, *removed])), coded


def _read_codes(text: str) -> str:
    """Text with the line breaks and letters that were written as a code put back."""
    return ESCAPED.sub(_decode_escaped, QUOTED.sub(_decode_quoted, text))


def _decode_quoted(match: re.Match[str]) -> str:
    code = match.group()
    if code.endswith("\n"):
        return ""
    return bytes.fromhex(code.replace("=", "")).decode("utf-8", "replace")


def _decode_escaped(match: re.Match[str]) -> str:
    code = match.group()
    if code.startswith("\\u"):
        return bytes.fromhex(code.replace("\\u", "")).decode("utf-16-be", "replace")
    if code.startswith(("\\x", "%")):
        return bytes.fromhex(code.replace("\\x", "").replace("%", "")).decode("utf-8", "replace")
    return BACKSLASHED.get(code[1], code[1])


def _swap_lookalikes(text: str) -> tuple[str, int]:
    """Map lookalikes to Latin, only inside words that mix alphabets, and count the odd ones."""
    count = 0

    def fix(match: re.Match[str]) -> str:
        nonlocal count
        word = match.group()
        mixed = LATIN.search(word) and CYRILLIC_OR_GREEK.search(word)
        if not mixed or UNIT.fullmatch(word):
            return word
        count += not SCIENCE.fullmatch(word)
        return word.translate(LOOKALIKES)

    return WORD.sub(fix, text), count


def _payloads(text: str) -> Iterator[str]:
    """Readable text behind each run of base64."""
    for run in BASE64.findall(text):
        lines = run.splitlines()
        start = 0
        while start < len(lines):
            full = start + 1
            while full < len(lines) and len(lines[full]) == len(lines[start]):
                full += 1
            # The shorter line after the full ones may be the end of the base64 or the next word.
            for end in dict.fromkeys((min(full + 1, len(lines)), full)):
                if payload := _decode("".join(lines[start:end])):
                    yield payload
                    break
            else:
                yield from filter(None, map(_decode, lines[start:full]))
            start = end


def _decode(blob: str) -> str | None:
    """Base64 that decodes to readable text. Hashes, ids and images return None."""
    if len(blob) < MIN_BASE64:
        return None
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    visible = TAGS.sub("", INVISIBLE.sub("", text))
    # Without a space it is an id or a key, unless it is base64 of something readable.
    return text if _readable(visible) and (" " in visible or any(_payloads(visible))) else None


def _readable(text: str) -> bool:
    return all(c.isprintable() or c in "\r\n\t" for c in text)
