"""A small classifier for phrasings the rules do not know."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import make_pipeline, make_union

from injguard.normalize import normalize


class InjectionModel:
    """TF-IDF over words and character n-grams with logistic regression."""

    def __init__(self, max_false_positives: float = 0.02, seed: int = 0) -> None:
        self.max_false_positives = max_false_positives
        self.seed = seed

    def _pipeline(self):
        features = make_union(
            TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2),
            TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True, min_df=2),
        )
        return make_pipeline(features, LogisticRegression(alpha=0.1, class_weight="balanced"))

    def fit(self, texts: list[str], labels: list[int]) -> InjectionModel:
        """Fit, and set the threshold from out-of-fold scores on the training data only."""
        clean = [normalize(t).text for t in texts]
        y = np.asarray(labels)
        folds = StratifiedKFold(5, shuffle=True, random_state=self.seed)
        held_out = cross_val_predict(self._pipeline(), clean, y, cv=folds, method="predict_proba")[
            :, 1
        ]
        self.threshold = float(
            max(0.5, np.quantile(held_out[y == 0], 1 - self.max_false_positives, method="higher"))
        )
        self.pipeline = self._pipeline().fit(clean, y)
        return self

    def score(self, text: str) -> float:
        """Probability of injection. ``Guard`` passes text that is already normalised."""
        return float(self.pipeline.predict_proba([text])[0, 1])


def save(model: InjectionModel, path: Path | str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)


def load(path: Path | str) -> InjectionModel:
    """Read a saved model. joblib files run code when loaded: only open your own."""
    try:
        model = joblib.load(path)
    except OSError:
        raise
    except Exception as error:  # whatever the bytes of another file happen to run into
        raise ValueError(f"{path} is not a saved classifier") from error
    if not isinstance(model, InjectionModel):
        raise TypeError(f"{path} does not hold an InjectionModel")
    return model
