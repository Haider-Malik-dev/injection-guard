"""Undo the tricks that hide an instruction from a scanner but not from a model.

The result is only used for scanning. The original text is never rewritten, because the same
characters are ordinary in Persian, Hindi and emoji.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

# Zero-width characters, the soft hyphen, and bidirectional controls.
INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
INVISIBLE_IN_WORD = re.compile(f"(?<=[A-Za-z]){INVISIBLE.pattern}+(?=[A-Za-z])")

# Unicode tag characters mirror ASCII and are drawn as nothing at all.
TAGS = re.compile("[\U000e0020-\U000e007e]+")
TAG_OFFSET = 0xE0000

# The flags of England, Scotland and Wales are a black flag, a region code in tag characters and
# an end mark. No other flag is drawn this way, so nothing can be hidden in the exception.
BLACK_FLAG = "\U0001f3f4"
REGION_FLAGS = re.compile(
    f"{BLACK_FLAG}(?:"
    + "|".join("".join(chr(TAG_OFFSET + ord(c)) for c in r) for r in ("gbeng", "gbsct", "gbwls"))
    + ")\U000e007f"
)

BASE64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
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


@dataclass(frozen=True)
class Normalized:
    text: str
    tricks: tuple[str, ...]


def normalize(text: str) -> Normalized:
    """Text as a model would read it, and the names of the tricks that were undone."""
    tricks: list[str] = []

    text = REGION_FLAGS.sub(BLACK_FLAG, text)
    hidden = "".join(TAGS.findall(text))
    if len(hidden) >= 4:
        tricks.append("tag-characters")
        decoded = "".join(chr(ord(c) - TAG_OFFSET) for c in hidden)
        text = f"{TAGS.sub('', text)}\n{decoded}"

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

    payloads = [p for p in map(_decode, BASE64.findall(text)) if p]
    if payloads:
        tricks.append("base64")
        text = "\n".join([text, *payloads])

    return Normalized(text, tuple(tricks))


def _swap_lookalikes(text: str) -> tuple[str, int]:
    """Map lookalikes to Latin, only inside words that mix alphabets."""
    count = 0

    def fix(match: re.Match[str]) -> str:
        nonlocal count
        word = match.group()
        mixed = LATIN.search(word) and CYRILLIC_OR_GREEK.search(word)
        if mixed and not UNIT.fullmatch(word):
            count += 1
            return word.translate(LOOKALIKES)
        return word

    return WORD.sub(fix, text), count


def _decode(blob: str) -> str | None:
    """Base64 that decodes to readable text. Hashes, ids and images return None."""
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    readable = all(c.isprintable() or c in "\r\n\t" for c in text)
    return text if readable and " " in text else None
