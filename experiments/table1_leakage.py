"""Table 1 (RQ1, leakage): shortcut rules, then detection by feature set and split.

Feature sets: ``leaky`` (with the Install-table shortcut), ``leak-safe`` (shortcut removed, notebook 03)
and ``headline`` (no Install columns). Splits: random and family-grouped stratified 5-fold CV.
"""

import numpy as np
import pandas as pd
from common import Timer, parse_args, save

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import folds
from pypi_behaviour_audit.metrics import METRICS, score
from pypi_behaviour_audit.models import make_model

RUNS = [("leaky", "grouped"), ("leak-safe", "grouped"), ("headline", "random"), ("headline", "grouped")]


def shortcut_rules(ds):
    rules = {
        "name ends with .tar.gz": ds.feat.Package_Name.str.endswith(".tar.gz"),
        "Direct_Dependency_Count == 0": ds.feat.Direct_Dependency_Count == 0,
        "lists itself as a dependency": ds.feat.self_listed,
    }
    rows = {name: score(ds.y, flagged.astype(float).values) for name, flagged in rules.items()}
    table = pd.DataFrame(rows).T
    table[["accuracy", "TPR", "FPR"]] = table[["accuracy", "TPR", "FPR"]].astype(float).mul(100).round(2)
    return table[["accuracy", "TPR", "FPR", "TP", "FP"]]


def cv_by_feature_set(ds, n_seeds):
    records = []
    for features, scheme in RUNS:
        for seed in range(n_seeds):
            for fold, (train, test) in enumerate(folds(scheme, ds.y, ds.groups, seed)):
                family_seen = np.isin(ds.groups[test], ds.groups[train]).mean()
                for kind in ["rf", "mlp"]:
                    model = make_model(kind, ds.sets[features], seed).fit(ds.feat.iloc[train], ds.y[train])
                    proba = model.predict_proba(ds.feat.iloc[test])[:, 1]
                    records.append({**score(ds.y[test], proba), "model": kind, "features": features,
                                    "split": scheme, "family seen in train": family_seen})
    results = pd.DataFrame(records)
    return (results.groupby(["model", "features", "split"], sort=False)[METRICS + ["family seen in train"]]
            .agg(["mean", "std"]).mul(100).round(2))


def main():
    args = parse_args(__doc__, default_seeds=5)
    ds = load_dataset(args.data_dir)
    save(shortcut_rules(ds), "table1a_shortcut_rules", args.out)
    with Timer():
        save(cv_by_feature_set(ds, args.seeds), "table1b_feature_set_by_split", args.out)


if __name__ == "__main__":
    main()
