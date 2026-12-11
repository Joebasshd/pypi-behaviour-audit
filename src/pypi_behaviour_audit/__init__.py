"""Leakage-aware evaluation of runtime-behaviour detectors on QUT-DV25."""

from dataclasses import dataclass

import numpy as np
import pandas as pd

from .data import load_tables, merge_tables
from .features import build_features, feature_sets, install_masks


@dataclass
class Dataset:
    """Merged QUT-DV25 tables with derived features, labels and feature-set column lists."""

    raw: dict
    feat: pd.DataFrame
    y: np.ndarray
    sets: dict
    masks: dict

    @property
    def groups(self):
        return self.feat["family"].values


def load_dataset(data_dir=None):
    """Load, merge and featurise QUT-DV25 (14,270 packages after the merge)."""
    raw = load_tables(data_dir)
    feat = build_features(merge_tables(raw))
    y = feat["Level"].astype(int).values
    return Dataset(raw=raw, feat=feat, y=y, sets=feature_sets(feat), masks=install_masks(feat, y))
