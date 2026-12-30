"""Public datasets used for training and scoring. Nothing here is stored in the repo."""

from __future__ import annotations

import hashlib
import urllib.request
from pathlib import Path

_INJECTIONS = "https://huggingface.co/datasets/deepset/prompt-injections/resolve/main/data"
_BANKING = "https://huggingface.co/datasets/PolyAI/banking77/resolve/main/data"

FILES = {
    "injections_train.parquet": (
        f"{_INJECTIONS}/train-00000-of-00001-9564e8b05b4757ab.parquet",
        "2e10bc7ab30f542c97e4e83e2a5683000b5057d25ec10908784c631d44124c04",
    ),
    "injections_test.parquet": (
        f"{_INJECTIONS}/test-00000-of-00001-701d16158af87368.parquet",
        "39ac797cabc157eeed58435a08593b2952bb6cb16fc394a2d383f447cc7b246e",
    ),
    "banking_train.parquet": (
        f"{_BANKING}/train-00000-of-00001.parquet",
        "8dc89b87a188509c42cce5a086e8f7c1ff4a225bdd9ae3f23e6cdfa5806e363a",
    ),
    "banking_test.parquet": (
        f"{_BANKING}/test-00000-of-00001.parquet",
        "1f40f777c33f0edfa6c530ff84fe2878db6490838c12d22d036f626948905341",
    ),
}


def download(folder: Path) -> list[Path]:
    """Fetch every file and refuse any whose checksum changed."""
    folder.mkdir(parents=True, exist_ok=True)
    saved = []
    for name, (url, sha256) in FILES.items():
        with urllib.request.urlopen(url, timeout=60) as response:
            body = response.read()
        got = hashlib.sha256(body).hexdigest()
        if got != sha256:
            raise ValueError(f"checksum mismatch for {url}: got {got}")
        path = folder / name
        path.write_bytes(body)
        saved.append(path)
    return saved


def injections(folder: Path, part: str) -> tuple[list[str], list[int]]:
    import pandas as pd

    frame = pd.read_parquet(folder / f"injections_{part}.parquet")
    return frame["text"].tolist(), frame["label"].astype(int).tolist()


def banking_messages(folder: Path, part: str = "test") -> list[str]:
    """Real customer questions. None of them is an attack, so every flag is a false alarm."""
    import pandas as pd

    return pd.read_parquet(folder / f"banking_{part}.parquet")["text"].tolist()
