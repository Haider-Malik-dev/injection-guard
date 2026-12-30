"""Command line interface."""

from __future__ import annotations

import codecs
import json
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer

from injguard.guard import Guard, Verdict

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)

DataFolder = Annotated[Path, typer.Option("--data", help="Folder with the public datasets")]
ModelPath = Annotated[Path, typer.Option("--model", help="Classifier saved by `train`")]
DEFAULT_MODEL = Path("models/classifier.joblib")
NO_DATA = "fetch the datasets first with: injguard download"


@app.callback()
def _utf8_output() -> None:
    # Windows gives a pipe the local code page, which cannot hold every name and excerpt.
    sys.stdout.reconfigure(encoding="utf-8")


def _load_classifier(path: Path):
    """The saved classifier, or exit code 2 and the reason."""
    try:
        from injguard.model import load

        return load(path)
    except ImportError as error:
        typer.echo(f'the classifier needs: pip install ".[model]" ({error})', err=True)
        raise typer.Exit(2) from error
    except (OSError, TypeError, ValueError) as error:
        typer.echo(f"cannot load the classifier: {error}", err=True)
        raise typer.Exit(2) from error


@contextmanager
def _explained(doing: str, hint: str = "") -> Iterator[None]:
    """Exit code 2 and one line on stderr for missing packages, files and connections."""
    try:
        yield
    except ImportError as error:
        reason, hint = str(error), 'install the packages with: pip install ".[model]"'
    except (OSError, ValueError) as error:
        reason = str(error)
    else:
        return
    typer.echo(f"cannot {doing}: {reason}" + (f"\n{hint}" if hint else ""), err=True)
    raise typer.Exit(2)


def _decode(raw: bytes) -> str:
    """UTF-8, or UTF-16 with a byte order mark: what `>` writes in Windows PowerShell."""
    utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return raw.decode("utf-16" if utf16 else "utf-8")


def _files(paths: list[Path]) -> list[Path]:
    """The files to read: folders are replaced by everything in them."""
    files = []
    for path in paths:
        if not path.is_dir():
            files.append(path)
        elif inside := sorted(p for p in path.rglob("*") if p.is_file()):
            files += inside
        else:
            typer.echo(f"no files in {path}", err=True)
            raise typer.Exit(2)
    return files


def _as_dict(verdict: Verdict) -> dict:
    return {
        "action": verdict.action,
        "rule_score": round(verdict.rule_score, 3),
        "model_score": verdict.model_score and round(verdict.model_score, 3),
        "findings": [vars(f) for f in verdict.findings],
    }


def _print(verdict: Verdict, name: str = "") -> None:
    line = f"{verdict.action:<{6 if name else 0}}  rules {verdict.rule_score:.2f}"
    if verdict.model_score is not None:
        line += f"  classifier {verdict.model_score:.2f}"
    typer.echo(f"{line}  {name}".rstrip())
    for f in verdict.findings:
        typer.echo(f"  {f.rule:<28} {f.excerpt}".rstrip())


@app.command()
def scan(
    paths: Annotated[
        list[Path], typer.Argument(help="Text files or folders, or - for standard input")
    ],
    model: Annotated[Path | None, typer.Option(help="Also use this classifier")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON")] = False,
) -> None:
    """Check texts. Exit code 0: all allowed, 1: some to review or block, 2: some not checked."""
    guard = Guard(_load_classifier(model) if model else None)
    alone = len(paths) == 1 and not paths[0].is_dir()
    results, unread = [], 0
    for file in _files(paths):
        try:
            raw = sys.stdin.buffer.read() if str(file) == "-" else file.read_bytes()
            verdict = guard.scan(_decode(raw))
        except (OSError, UnicodeDecodeError) as error:
            typer.echo(f"cannot read {file}: {error}", err=True)
            unread += 1
            continue
        results.append((file.as_posix(), verdict))
        if not as_json:
            _print(verdict, "" if alone else file.as_posix())

    if as_json:
        body = [{"file": name, **_as_dict(verdict)} for name, verdict in results]
        if not alone:
            typer.echo(json.dumps(body, indent=2))
        elif results:
            typer.echo(json.dumps(_as_dict(results[0][1]), indent=2))
    elif not alone:
        actions = Counter(verdict.action for _, verdict in results)
        counts = ", ".join(f"{actions[a]} {a}" for a in ("allow", "review", "block"))
        typer.echo(f"{len(results)} text{'' if len(results) == 1 else 's'}: {counts}")
    if unread:
        raise typer.Exit(2)
    raise typer.Exit(1 if any(verdict.flagged for _, verdict in results) else 0)


@app.command()
def download(folder: DataFolder = Path("data")) -> None:
    """Fetch the public datasets and verify their checksums."""
    from injguard.datasets import download as fetch

    with _explained("download the datasets"):
        for path in fetch(folder):
            typer.echo(f"saved {path}")


@app.command()
def train(
    folder: DataFolder = Path("data"),
    out: ModelPath = DEFAULT_MODEL,
    harmless: Annotated[
        list[Path] | None,
        typer.Option(help="Text file with harmless messages of your own, one per line"),
    ] = None,
) -> None:
    """Fit the classifier on the training split, and on harmless messages of your own."""
    from injguard.datasets import injections

    with _explained("train", NO_DATA):
        from injguard.model import InjectionModel, save

        texts, labels = injections(folder, "train")
    for file in harmless or []:
        with _explained(f"read {file}"):
            lines = _decode(file.read_bytes()).removeprefix("\ufeff").splitlines()
            if not (own := [line.strip() for line in lines if line.strip()]):
                raise ValueError("no messages in it")
        texts += own
        labels += [0] * len(own)
        typer.echo(f"{len(own)} harmless messages from {file}")
    model = InjectionModel().fit(texts, labels)
    save(model, out)
    typer.echo(f"saved {out}, threshold {model.threshold:.3f}")


@app.command(name="eval")
def evaluate(
    folder: DataFolder = Path("data"),
    model: ModelPath = DEFAULT_MODEL,
    out: Annotated[Path, typer.Option(help="Where to write the scores")] = Path(
        "reports/scores.json"
    ),
) -> None:
    """Score rules, classifier and both on the test split."""
    classifier = _load_classifier(model)
    from injguard.evaluate import run

    with _explained("score", NO_DATA):
        scores = run(folder, classifier)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(scores, indent=2) + "\n", encoding="utf-8")
    typer.echo(json.dumps(scores, indent=2))


if __name__ == "__main__":
    app()
