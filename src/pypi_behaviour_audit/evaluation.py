"""Cross-validation splits and out-of-fold scores."""

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold

from . import models


def folds(scheme, y, groups=None, seed=0, n_folds=5):
    """Yield (train, test) index arrays for a ``"random"`` or family-``"grouped"`` stratified split."""
    index = np.zeros(len(y))
    if scheme == "random":
        return StratifiedKFold(n_folds, shuffle=True, random_state=seed).split(index, y)
    if scheme == "grouped":
        if groups is None:
            raise ValueError("grouped splits need groups")
        return StratifiedGroupKFold(n_folds, shuffle=True, random_state=seed).split(index, y, groups)
    raise ValueError(f"unknown scheme {scheme!r}; expected 'random' or 'grouped'")


def oof_scores(feat, y, kind, num_cols, scheme="grouped", seed=0, n_folds=5, train_mask=None, use_pattern=True):
    """Out-of-fold malicious-class probabilities for every package.

    ``train_mask`` drops packages from the training side of each fold only (for example failed
    installs); every package is still scored.
    """
    y = np.asarray(y)
    groups = feat["family"].values
    scores = np.zeros(len(feat))
    for train, test in folds(scheme, y, groups, seed, n_folds):
        if train_mask is not None:
            train = train[train_mask[train]]
        model = models.make_model(kind, num_cols, seed, use_pattern).fit(feat.iloc[train], y[train])
        scores[test] = model.predict_proba(feat.iloc[test])[:, 1]
    return scores
