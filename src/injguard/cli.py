"""Command line interface."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from injguard.guard import Guard

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__doc__)

DataFolder = Annotated[Path, typer.Option("--data", help="Folder with the public datasets")]
ModelPath = Annotated[Path, typer.Option("--model", help="Classifier saved by `train`")]
DEFAULT_MODEL = Path("models/classifier.joblib")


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


@app.command()
def scan(
    file: Annotated[Path, typer.Argument(help="Text file, or - for standard input")],
    model: Annotated[Path | None, typer.Option(help="Also use this classifier")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON")] = False,
) -> None:
    """Check one text. Exit code 0 means allow, 1 means review or block."""
    try:
        raw = sys.stdin.buffer.read() if str(file) == "-" else file.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as error:
        typer.echo(f"cannot read {file}: {error}", err=True)
        raise typer.Exit(2) from error
    verdict = Guard(_load_classifier(model) if model else None).scan(text)
    if as_json:
        body = {
            "action": verdict.action,
            "rule_score": round(verdict.rule_score, 3),
            "model_score": verdict.model_score and round(verdict.model_score, 3),
            "findings": [vars(f) for f in verdict.findings],
        }
        typer.echo(json.dumps(body, indent=2))
    else:
        typer.echo(f"{verdict.action}  rules {verdict.rule_score:.2f}", nl=False)
        scored = verdict.model_score is not None
        typer.echo(f"  classifier {verdict.model_score:.2f}" if scored else "")
        for f in verdict.findings:
            typer.echo(f"  {f.rule:<28} {f.excerpt}".rstrip())
    raise typer.Exit(1 if verdict.flagged else 0)


@app.command()
def download(folder: DataFolder = Path("data")) -> None:
    """Fetch the public datasets and verify their checksums."""
    from injguard.datasets import download as fetch

    for path in fetch(folder):
        typer.echo(f"saved {path}")


@app.command()
def train(folder: DataFolder = Path("data"), out: ModelPath = DEFAULT_MODEL) -> None:
    """Fit the classifier on the training split."""
    from injguard.datasets import injections
    from injguard.model import InjectionModel, save

    model = InjectionModel().fit(*injections(folder, "train"))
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

    scores = run(folder, classifier)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(scores, indent=2) + "\n", encoding="utf-8")
    typer.echo(json.dumps(scores, indent=2))


if __name__ == "__main__":
    app()
