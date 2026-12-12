"""Table 7 (robustness): does the install-date gap between the classes show up in behaviour?

Packages are dated from resolved dependency versions (``early`` before the December 2024 releases,
``late`` after). Part (a): can behaviour tell early from late malware? Part (b): is late malware easier
to separate from early benign packages than early malware is? Part (c): headline detector flag rate by
era, over the first three seeds. All parts use random forests and family-grouped 5-fold CV.
"""

import numpy as np
import pandas as pd
from common import Timer, parse_args, save
from sklearn.metrics import roc_auc_score

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import folds, oof_scores
from pypi_behaviour_audit.features import install_era, table_columns
from pypi_behaviour_audit.models import make_model


def grouped_auc(feat, mask, target, num_cols, use_pattern, n_seeds, shuffle=False):
    subset = feat[mask].reset_index(drop=True)
    labels = target[mask].astype(int)
    aucs = []
    for seed in range(n_seeds):
        y = np.random.default_rng(seed).permutation(labels) if shuffle else labels
        proba = np.zeros(len(subset))
        for train, test in folds("grouped", y, subset.family.values, seed):
            model = make_model("rf", num_cols, seed, use_pattern).fit(subset.iloc[train], y[train])
            proba[test] = model.predict_proba(subset.iloc[test])[:, 1]
        aucs.append(roc_auc_score(y, proba))
    return f"{np.mean(aucs):.3f} ± {np.std(aucs):.3f}"


def main():
    args = parse_args(__doc__, default_seeds=5)
    ds = load_dataset(args.data_dir)
    era = ds.feat.Total_Dependencies.map(install_era).values
    benign_early = (ds.y == 0) & (era == "early")
    malicious_early = (ds.y == 1) & (era == "early")
    malicious_late = (ds.y == 1) & (era == "late")
    feature_specs = {"all behaviour": (ds.sets["headline"], True),
                     **{t: (cols, False) for t, cols in table_columns(ds.raw, ds.sets["headline"]).items()},
                     "Pattern": ([], True)}

    counts = pd.crosstab(pd.Series(era, name="era"), pd.Series(np.where(ds.y == 1, "malicious", "benign"), name="class"),
                         margins=True)
    save(counts.reindex(["early", "late", "mixed", "undated", "All"]), "table7_era_counts", args.out)

    with Timer():
        both_eras = malicious_early | malicious_late
        rows = {name: {"AUC early vs late malware": grouped_auc(ds.feat, both_eras, malicious_late, cols, pat, args.seeds)}
                for name, (cols, pat) in feature_specs.items()}
        rows["all behaviour, shuffled labels (null)"] = {"AUC early vs late malware": grouped_auc(
            ds.feat, both_eras, malicious_late, ds.sets["headline"], True, args.seeds, shuffle=True)}
        save(pd.DataFrame(rows).T, "table7a_early_vs_late_malware", args.out)

        rows = {name: {"benign early vs malicious early": grouped_auc(ds.feat, benign_early | malicious_early,
                                                                      malicious_early, cols, pat, args.seeds),
                       "benign early vs malicious late": grouped_auc(ds.feat, benign_early | malicious_late,
                                                                     malicious_late, cols, pat, args.seeds)}
                for name, (cols, pat) in feature_specs.items()}
        save(pd.DataFrame(rows).T, "table7b_separation_from_early_benign", args.out)

        views = {"benign early": benign_early, "benign undated": (ds.y == 0) & (era == "undated"),
                 "malicious early": malicious_early, "malicious late": malicious_late,
                 "malicious undated": (ds.y == 1) & (era == "undated")}
        records = []
        for seed in range(min(args.seeds, 3)):
            flagged = oof_scores(ds.feat, ds.y, "rf", ds.sets["headline"], seed=seed) >= 0.5
            records += [{"group": g, "n": int(m.sum()), "flagged (%)": flagged[m].mean() * 100} for g, m in views.items()]
        table = pd.DataFrame(records).groupby("group", sort=False).agg(
            n=("n", "first"), mean=("flagged (%)", "mean"), min=("flagged (%)", "min"), max=("flagged (%)", "max"))
        save(table.round(2), "table7c_flag_rate_by_era", args.out)


if __name__ == "__main__":
    main()
