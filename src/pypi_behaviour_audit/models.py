"""Detector pipelines: numeric features plus TF-IDF over the Pattern text."""

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

SEED = 42
PATTERN_TOKEN = r"[A-Za-z0-9_=\-]+"


def make_model(kind, num_cols, seed=SEED, use_pattern=True):
    """Build an unfitted ``"rf"`` (200 trees) or ``"mlp"`` (128-64, log1p + scaling) pipeline.

    ``num_cols`` may be empty for a pattern-only model; ``use_pattern=False`` drops the Pattern TF-IDF.
    """
    if kind not in ("rf", "mlp"):
        raise ValueError(f"unknown model kind {kind!r}; expected 'rf' or 'mlp'")
    parts = []
    if num_cols:
        num = "passthrough" if kind == "rf" else Pipeline([("log", FunctionTransformer(np.log1p)), ("sc", StandardScaler())])
        parts.append(("num", num, list(num_cols)))
    if use_pattern:
        parts.append(("pat", TfidfVectorizer(max_features=300, token_pattern=PATTERN_TOKEN), "pattern_text"))
    if not parts:
        raise ValueError("model needs numeric columns, the Pattern text, or both")
    if kind == "rf":
        clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=seed)
    else:
        clf = MLPClassifier(hidden_layer_sizes=(128, 64), early_stopping=True, max_iter=300, random_state=seed)
    return Pipeline([("pre", ColumnTransformer(parts)), ("clf", clf)])
