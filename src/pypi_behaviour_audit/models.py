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


def make_model(kind, num_cols, seed=SEED):
    """Build an unfitted ``"rf"`` (200 trees) or ``"mlp"`` (128-64, log1p + scaling) pipeline."""
    tfidf = TfidfVectorizer(max_features=300, token_pattern=PATTERN_TOKEN)
    if kind == "rf":
        pre = ColumnTransformer([("num", "passthrough", num_cols), ("pat", tfidf, "pattern_text")])
        clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=seed)
    elif kind == "mlp":
        num = Pipeline([("log", FunctionTransformer(np.log1p)), ("sc", StandardScaler())])
        pre = ColumnTransformer([("num", num, num_cols), ("pat", tfidf, "pattern_text")])
        clf = MLPClassifier(hidden_layer_sizes=(128, 64), early_stopping=True, max_iter=300, random_state=seed)
    else:
        raise ValueError(f"unknown model kind {kind!r}; expected 'rf' or 'mlp'")
    return Pipeline([("pre", pre), ("clf", clf)])
