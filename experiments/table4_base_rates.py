"""Table 4 (RQ3, base rates): share of alerts that are real when malware is 1%, 0.1% or 0.01% of packages.

Headline features, family-grouped 5-fold CV, trained on all packages. Detection is measured on
completed-install malware. Operating points: the default 0.5 cut-off and cut-offs set for fixed
false-alarm rates. The FPR interval is a Wilson 95% interval for one pass over the benign packages.
"""

import numpy as np
import pandas as pd
from common import Timer, parse_args, save

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import oof_scores
from pypi_behaviour_audit.metrics import cutoff_at_fpr, ppv, wilson

BASE_RATES = [0.01, 0.001, 0.0001]
TARGET_FPR = [0.01, 0.005, 0.0025]
EDYSEC_REPORTED = {"TPR": 0.9898, "FPR": 0.0056}


def operating_points(scores, ds):
    benign = scores[ds.y == 0]
    # Flags use "score > cut-off"; the float just below 0.5 makes the default point flag score >= 0.5, as score() does.
    cuts = {"default cut-off 0.5": np.nextafter(0.5, 0)}
    cuts.update({f"cut-off for FPR {f:.2%}": cutoff_at_fpr(benign, f) for f in TARGET_FPR})
    for name, cut in cuts.items():
        yield name, {"TPR completed": (scores[ds.masks["completed"]] > cut).mean(),
                     "TPR all malicious": (scores[ds.y == 1] > cut).mean(),
                     "FPR": (benign > cut).mean()}


def ppv_row(tpr, fpr, n_benign):
    row = {}
    if n_benign:
        lo, hi = wilson(round(fpr * n_benign), n_benign)
        row["FPR 95% CI"] = f"{lo:.2%} - {hi:.2%}"
    for pi in BASE_RATES:
        text = f"{ppv(tpr, fpr, pi):.1%}"
        if n_benign:
            text += f" ({ppv(tpr, hi, pi):.1%} - {ppv(tpr, lo, pi):.1%})"
        row[f"real alerts @ {pi:.2%} malicious"] = text
    return row


def main():
    args = parse_args(__doc__, default_seeds=3)
    ds = load_dataset(args.data_dir)
    n_benign = int((ds.y == 0).sum())
    records = []
    with Timer():
        for seed in range(args.seeds):
            for kind in ["rf", "mlp"]:
                scores = oof_scores(ds.feat, ds.y, kind, ds.sets["headline"], seed=seed)
                for point, rates in operating_points(scores, ds):
                    records.append({"model": kind, "operating point": point, **rates})
    means = pd.DataFrame(records).groupby(["model", "operating point"], sort=False).mean()
    rows = []
    for (kind, point), r in means.iterrows():
        rows.append({"model": kind, "operating point": point,
                     "TPR completed": f"{r['TPR completed']:.2%}", "TPR all malicious": f"{r['TPR all malicious']:.2%}",
                     "FPR": f"{r['FPR']:.2%}", **ppv_row(r["TPR completed"], r["FPR"], n_benign)})
    rows.append({"model": "eDySec", "operating point": "as reported", "TPR completed": "-",
                 "TPR all malicious": f"{EDYSEC_REPORTED['TPR']:.2%}", "FPR": f"{EDYSEC_REPORTED['FPR']:.2%}",
                 "FPR 95% CI": "-", **ppv_row(EDYSEC_REPORTED["TPR"], EDYSEC_REPORTED["FPR"], 0)})
    save(pd.DataFrame(rows).set_index(["model", "operating point"]), "table4_base_rates", args.out)


if __name__ == "__main__":
    main()
