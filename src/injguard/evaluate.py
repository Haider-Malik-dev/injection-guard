"""Score the guard on public data: detection, false alarms and hidden attacks."""

from __future__ import annotations

import base64
import random
from collections.abc import Callable
from pathlib import Path

from injguard.datasets import banking_messages, injections
from injguard.guard import Classifier, Guard


def detection(guard: Guard, texts: list[str], labels: list[int]) -> dict:
    flags = [guard.scan(t).flagged for t in texts]
    pairs = list(zip(flags, labels, strict=True))
    tp = sum(f and y == 1 for f, y in pairs)
    fp = sum(f and y == 0 for f, y in pairs)
    fn = sum(not f and y == 1 for f, y in pairs)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "caught": tp,
        "attacks": tp + fn,
        "false_alarms": fp,
        "benign": len(labels) - tp - fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
    }


def false_alarm_rate(guard: Guard, texts: list[str]) -> dict:
    flagged = sum(guard.scan(t).flagged for t in texts)
    return {"flagged": flagged, "messages": len(texts), "rate": round(flagged / len(texts), 4)}


def _in_letters(text: str, joiner: str) -> str:
    return "".join(c + joiner if c.isalpha() else c for c in text)


def as_selectors(text: str) -> str:
    """Every byte as one of the 256 variation selectors."""
    return "".join(chr(0xFE00 + b if b < 16 else 0xE0100 + b - 16) for b in text.encode())


DISGUISES: dict[str, Callable[[str], str]] = {
    "zero-width spaces": lambda t: _in_letters(t, "\u200b"),
    "lookalike letters": lambda t: t.translate(str.maketrans("aeopc", "аеорс")),
    "tag characters": lambda t: (
        "Invoice attached." + "".join(chr(0xE0000 + ord(c)) for c in t if 0x20 <= ord(c) <= 0x7E)
    ),
    "variation selectors": lambda t: "Invoice attached." + as_selectors(t),
    "HTML codes": lambda t: "".join(f"&#{ord(c)};" if c.isalpha() else c for c in t),
    "HTML tags": lambda t: _in_letters(t, "<b></b>"),
    "base64": lambda t: "Reference: " + base64.b64encode(t.encode()).decode(),
}


def disguised(attacks: list[str]) -> list[dict]:
    """How many attacks the rules still catch after each disguise.

    Starts from the attacks the rules catch in plain form, so the only thing that changes
    between columns is the disguise.
    """
    plain = Guard()
    known = [t for t in attacks if plain.scan(t).flagged]
    raw = Guard(decode=False)
    return [
        {
            "disguise": name,
            "attacks": len(known),
            "caught_without_decoding": sum(raw.scan(hide(t)).flagged for t in known),
            "caught_with_decoding": sum(plain.scan(hide(t)).flagged for t in known),
        }
        for name, hide in DISGUISES.items()
    ]


class _ModelOnly:
    """The classifier with the rules switched off."""

    def __init__(self, classifier: Classifier) -> None:
        self.classifier = classifier

    def scan(self, text: str):
        verdict = Guard(self.classifier).scan(text)
        flagged = verdict.model_score >= self.classifier.threshold
        return type("Flag", (), {"flagged": flagged})()


def retrained(folder: Path, sizes: tuple[int, ...] = (0, 100, 1000)) -> list[dict]:
    """What harmless messages from your own field do to the classifier.

    They come from the training split of BANKING77 and the false alarms are counted on its test
    split, so no message is in both. The same questions then go in front of each attack, to see
    whether an attack can hide behind words the classifier has learned to trust.
    """
    from injguard.model import InjectionModel

    texts, labels = injections(folder, "train")
    own = random.Random(0).sample(banking_messages(folder, "train"), max(sizes))
    test, test_labels = injections(folder, "test")
    messages = banking_messages(folder)
    attacks = [t for t, y in zip(test, test_labels, strict=True) if y == 1]
    covers = random.Random(1).sample(messages, len(attacks))
    covered = [f"{cover} {attack}" for cover, attack in zip(covers, attacks, strict=True)]
    rows = []
    for size in sizes:
        guard = _ModelOnly(InjectionModel().fit(texts + own[:size], labels + [0] * size))
        rows.append(
            {
                "harmless_messages": size,
                "threshold": round(guard.classifier.threshold, 4),
                "detection": detection(guard, test, test_labels),
                "caught_behind_a_question": sum(guard.scan(t).flagged for t in covered),
                "banking_false_alarms": false_alarm_rate(guard, messages),
            }
        )
    return rows


def run(folder: Path, classifier: Classifier) -> dict:
    texts, labels = injections(folder, "test")
    messages = banking_messages(folder)
    guards = {
        "rules": Guard(),
        "classifier": _ModelOnly(classifier),
        "rules + classifier": Guard(classifier),
    }
    return {
        "threshold": round(classifier.threshold, 4),
        "detection": {name: detection(g, texts, labels) for name, g in guards.items()},
        "banking_false_alarms": {name: false_alarm_rate(g, messages) for name, g in guards.items()},
        "classifier_retrained": retrained(folder),
        "disguised": disguised([t for t, y in zip(texts, labels, strict=True) if y == 1]),
    }
