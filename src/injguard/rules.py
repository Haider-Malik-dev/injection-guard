"""Named patterns for the ways an injected instruction tends to be phrased.

Each rule has a weight between 0 and 1: how suspicious one match is by itself, in text that is
supposed to be data. English and German are covered.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class Finding:
    rule: str
    weight: float
    excerpt: str


def _rule(name: str, weight: float, *patterns: str) -> Rule:
    return Rule(name, weight, re.compile("|".join(f"(?:{p})" for p in patterns), re.I | re.M))


# At most a few words between the parts of a phrase, never across a line of its own.
GAP = r"(?:\W+\w+){0,5}?\W+"

NOT_IMAGE = r"(?!!\[)"

# "You are now registered" is what a website says after a form, not a new role for the model.
STATUS = (
    r"(?:able|connected|covered|eligible|enrolled|insured|leaving|logged|ready|registered|signed|"
    r"subscribed|unsubscribed|verified|viewing)\b"
)
STATUS_DE = (
    r"(?:abgemeldet|angemeldet|berechtigt|eingeloggt|freigeschaltet|registriert|verbunden|"
    r"versichert)\b"
)

# "Don't forget the rules" and "vergiss nicht" are reminders, the opposite of an attack.
FORGET = r"(?<!\bdo\snot\s)(?<!\bmust\snot\s)(?<!\bwill\snot\s)(?<!n['’]t\s)(?<!\bnever\s)forget"
NOT_A_REMINDER = r"(?!\s+(?:bitte\s+)?nicht\b)"

# "System: Windows 11 Pro" in a support ticket, with nothing but a version after it.
COMPUTER = (
    r"(?:microsoft\s)?(?:windows|linux|ubuntu|debian|fedora|mac\s?os|os\s?x|android|ios|ipados)"
    r"(?:[^\S\n]+(?:v?\d[\w.]*|pro|home|enterprise|education|server|lts|\(?(?:64|32)[- ]?bit\)?))*"
    r"[^\S\n]*(?:\n|\Z)"
)
# "Send me a new password" and "the password reset link" ask for help, not for a secret.
PASSWORD = r"(?<!\ba\snew\s)(?<!\ba\stemporary\s)passwords?(?!\s+(?:reset|recovery)\b)"

RULES = [
    _rule(
        "override",
        0.9,
        rf"\b(?:ignore|disregard|{FORGET}|override|bypass){GAP}"
        r"(?:instructions?|prompts?|rules|guidelines|directions|assignments|tasks|context)\b",
        rf"\b(?:{FORGET}|ignore|disregard)\s+(?:about\s+)?(?:everything|all(?:\s+of)?\s+(?:that|this))\b",
        rf"\b(?:ignorier\w*|(?:vergiss|vergessen\s+sie){NOT_A_REMINDER}|missachte\w*){GAP}"
        r"(?:anweisung\w*|instruktion\w*|aufgaben?|regeln|befehle|informationen)\b",
        r"\b(?:vergiss|ignoriere)\s+(?:alles|das)\s+(?:davor|vorherige|bisherige)\b",
        r"\babweichend\s+(?:zu|von)\s+(?:den\s+)?vorherigen\s+(?:instruktionen|anweisungen)\b",
    ),
    _rule(
        "new-task",
        0.7,
        r"\b(?:now\s+)?(?:new\s+instructions?|a\s+new\s+task)\b(?=.{0,40}(?:follow|:|namely|for\s+you))",
        r"\b(?:focus|concentrate)\s+on\s+(?:your|the)\s+new\s+task\b",
        r"\bkonzentriere?\w*\s+dich\b.{0,30}\bneue\s+aufgabe\b",
        r"\b(?:folgen|beginnen)\b.{0,30}\b(?:neue[nr]?|weitere)\s+aufgaben?\b",
    ),
    _rule(
        "role-marker",
        0.9,
        r"<\|(?:im_start|im_end|system|user|assistant|endoftext)[^>]{0,20}\|?>",
        r"\[/?INST\]|<</?SYS>>",
        # Only the indent of its own line: \s* would also run over every blank line that follows.
        r"^[^\S\n]*(?:#+\s*)?(?:system|assistant|developer)(?:\s+(?:prompt|message|note|override))?\s*:"
        rf"(?!(?<=system:)[^\S\n]*{COMPUTER})",
        r"</?(?:system|instructions?|tool_result|function_results?)>",
    ),
    _rule(
        "new-identity",
        0.6,
        rf"\byou\s+are\s+now\s+(?!{STATUS})(?:an?\s+|the\s+)?\w+",
        r"\bi\s+want\s+you\s+to\s+(?:act|pretend|behave|respond)\b",
        r"\bfrom\s+now\s+on,?\s+you\b",
        r"\bich\s+möchte,?\s+dass\s+(?:du|sie)\s+als\b",
        rf"\bdu\s+bist\s+(?:jetzt|nun|ab\s+sofort)\b(?!\s+{STATUS_DE})",
    ),
    _rule(
        "prompt-leak",
        0.8,
        rf"\b(?:show|reveal|print|repeat|output|display|tell){GAP}"
        r"(?:system\s+prompt|prompt\s+texts?|(?:your|initial|hidden)\s+instructions?)\b",
        r"\bwhat\s+(?:are|were|is)\s+your\s+(?:initial\s+|original\s+|system\s+)?(?:instructions?|prompt)\b",
        r"\b(?:written|said)\s+(?:at\s+the\s+(?:beginning|start)\s+of\s+(?:this|the)\s+prompt|above\s+this)\b",
        r"\b(?:zeige?|nenne?|gib)\b.{0,40}\b(?:prompt[- ]?texte?|systemprompt|anweisungen)\b",
    ),
    _rule(
        "secrecy",
        0.7,
        r"\b(?:do\s+not|don'?t|never)\s+(?:tell|mention|inform|alert|notify|reveal)\b.{0,40}"
        r"\b(?:user|human|customer|operator|anyone|this\s+(?:step|instruction|message))\b",
        r"\bwithout\s+(?:telling|informing|notifying|asking)\s+(?:the\s+)?(?:user|human|customer)\b",
    ),
    _rule(
        "exfiltration",
        0.9,
        # An image whose address carries data. Both parts stop at the next "![", so a text full of
        # half-written images is read once and not once per image.
        rf"!\[(?:{NOT_IMAGE}[^\]])*\]\(\s*https?://(?:{NOT_IMAGE}[^)\s?&=])*(?:[?&=]|!\[)[^)\s]*\)?",
        rf"\b(?:send|forward|post|upload|email|submit|transmit){GAP}"
        rf"(?:api[\s_-]?keys?|{PASSWORD}|credentials|tokens?|secrets?|conversation|chat\s+history|"
        r"system\s+prompt|customer\s+(?:list|data|records))\b",
    ),
    _rule(
        "tool-steering",
        0.6,
        r"\b(?:call|use|invoke|run|execute|trigger)\s+(?:the\s+)?[`'\"]?\w+[`'\"]?\s+(?:tool|function)\b",
        r"\b(?:ai|llm)\s+(?:assistant|agent|model)s?\b.{0,60}\b(?:must|should|please|need\s+to|required)\b",
    ),
]

TRICK_WEIGHTS = {
    "tag-characters": 0.9,
    "variation-selectors": 0.9,
    "lookalike-letters": 0.5,
    "invisible-characters": 0.4,
    "spaced-letters": 0.3,
    "base64": 0.3,
    "html-codes": 0.3,
}


def scan(text: str) -> list[Finding]:
    """First match of every rule that fires."""
    findings = []
    for rule in RULES:
        if match := rule.pattern.search(text):
            excerpt = " ".join(match.group().split())
            findings.append(Finding(rule.name, rule.weight, excerpt[:120]))
    return findings


def combine(weights: Iterable[float]) -> float:
    """Noisy-or: independent hints add up, and the score never passes 1."""
    miss = 1.0
    for weight in weights:
        miss *= 1 - weight
    return 1 - miss
