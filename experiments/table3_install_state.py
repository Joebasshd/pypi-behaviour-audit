"""Table 3 (install state): detection by install state, and training with vs without failed installs.

Part (a) reports the share of each package group flagged at the default 0.5 cut-off. Part (b) compares
the two training choices at fixed false-alarm rates on benign packages, which removes the effect of
where the default cut-off falls. Headline features, family-grouped 5-fold CV.
"""

import pandas as pd
from common import Timer, parse_args, save
from sklearn.metrics import roc_auc_score

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import oof_scores
from pypi_behaviour_audit.metrics import tpr_at_fpr

TARGET_FPR = [0.0025, 0.005, 0.01, 0.013]
GROUP_LABELS = {"completed": "malicious, completed install", "failed": "malicious, failed install",
                "benign_deps": "benign, installed dependencies", "benign_nodeps": "benign, no dependencies"}


def main():
    args = parse_args(__doc__, default_seeds=3)
    ds = load_dataset(args.data_dir)
    completed, failed = ds.masks["completed"], ds.masks["failed"]
    benign = ds.y == 0
    view = benign | completed
    trainings = {"trained on all": None, "trained without failed installs": ~failed}
    records = []
    with Timer():
        for seed in range(args.seeds):
            for training, train_mask in trainings.items():
                for kind in ["rf", "mlp"]:
                    scores = oof_scores(ds.feat, ds.y, kind, ds.sets["headline"], seed=seed, train_mask=train_mask)
                    row = {"model": kind, "training": training, "seed": seed}
                    row.update({f"flagged @0.5: {label}": (scores[ds.masks[key]] >= 0.5).mean()
                                for key, label in GROUP_LABELS.items()})
                    row["AUC (completed vs benign)"] = roc_auc_score(ds.y[view], scores[view])
                    row["partial AUC FPR<=1%"] = roc_auc_score(ds.y[view], scores[view], max_fpr=0.01)
                    row.update({f"caught @FPR {f:.2%}": tpr_at_fpr(scores[benign], scores[completed], f)
                                for f in TARGET_FPR})
                    records.append(row)
    results = pd.DataFrame(records)
    summary = results.drop(columns="seed").groupby(["model", "training"]).agg(["mean", "std"]).mul(100).round(2)
    default_cols = [c for c in summary.columns.get_level_values(0).unique() if c.startswith("flagged")]
    fixed_cols = [c for c in summary.columns.get_level_values(0).unique() if not c.startswith("flagged")]
    save(summary[default_cols], "table3a_flagged_by_install_state", args.out)
    save(summary[fixed_cols], "table3b_training_at_fixed_fpr", args.out)


if __name__ == "__main__":
    main()
