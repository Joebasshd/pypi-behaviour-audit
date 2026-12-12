"""Table 5 (RQ4, evasion): detection of completed-install malware that mimics benign activity levels.

Each attacked test package copies one feature group from a random benign package in the training fold:
``add`` raises each count to at least the donor's value, ``replace`` sets the donor's values, and
``control`` copies from another completed-install malicious package instead. Pattern text is unchanged.
Cut-offs come from clean out-of-fold scores on benign packages, which are never attacked.
"""

import numpy as np
import pandas as pd
from common import Timer, parse_args, save

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import folds
from pypi_behaviour_audit.features import table_columns
from pypi_behaviour_audit.metrics import cutoff_at_fpr
from pypi_behaviour_audit.models import make_model

MODES = ["add", "replace", "control"]
TARGET_FPR = [0.0025, 0.01]
COST_COLUMNS = ["Total_System_Calls", "Network_Operations", "Process_Management_Operations", "Total_Reads", "Total_Entries"]
ADD_EVERYTHING = "all numeric (patterns untouched)"


def attack_groups(ds):
    tables = table_columns(ds.raw, ds.sets["headline"])
    return {
        "process (SysCall)": ["Process_Management_Operations", "Unique_Process_Management_Operations"],
        "network (SysCall net + TCP)": ["Network_Operations", "Unique_Network_Operations"] + tables["TCP"],
        "Filetop": tables["Filetop"],
        "Opensnoop": tables["Opensnoop"],
        "all SysCall": tables["SysCall"],
        "SysCall + TCP": tables["SysCall"] + tables["TCP"],
        "SysCall + TCP + Filetop": tables["SysCall"] + tables["TCP"] + tables["Filetop"],
        ADD_EVERYTHING: ds.sets["headline"],
    }


def mimic(own, cols, donor_values, mode):
    attacked = own.copy()
    attacked[cols] = attacked[cols].astype(float)
    attacked[cols] = np.maximum(attacked[cols].values, donor_values) if mode == "add" else donor_values
    return attacked


def main():
    args = parse_args(__doc__, default_seeds=3)
    ds = load_dataset(args.data_dir)
    completed = ds.masks["completed"]
    groups = attack_groups(ds)
    records, costs = [], []
    with Timer():
        for seed in range(args.seeds):
            rng = np.random.default_rng(seed)
            clean = {kind: np.zeros(len(ds.feat)) for kind in ["rf", "mlp"]}
            attacked = {}
            for train, test in folds("grouped", ds.y, ds.groups, seed):
                targets = test[completed[test]]
                benign_donors = rng.choice(train[ds.y[train] == 0], size=len(targets))
                malicious_donors = rng.choice(train[completed[train]], size=len(targets))
                own = ds.feat.iloc[targets]
                for kind in ["rf", "mlp"]:
                    model = make_model(kind, ds.sets["headline"], seed).fit(ds.feat.iloc[train], ds.y[train])
                    clean[kind][test] = model.predict_proba(ds.feat.iloc[test])[:, 1]
                    for group, cols in groups.items():
                        from_benign = ds.feat.iloc[benign_donors][cols].values.astype(float)
                        from_malicious = ds.feat.iloc[malicious_donors][cols].values.astype(float)
                        for mode in MODES:
                            x = mimic(own, cols, from_malicious if mode == "control" else from_benign, mode)
                            key = (kind, group, mode)
                            attacked.setdefault(key, np.full(len(ds.feat), np.nan))[targets] = model.predict_proba(x)[:, 1]
                            if seed == 0 and kind == "rf" and mode == "add" and group == ADD_EVERYTHING:
                                for c in COST_COLUMNS:
                                    costs.append(pd.DataFrame({"column": c, "before": own[c].values.astype(float),
                                                               "after": x[c].values.astype(float)}))
            for kind in ["rf", "mlp"]:
                for fpr in TARGET_FPR:
                    cut = cutoff_at_fpr(clean[kind][ds.y == 0], fpr)
                    records.append({"model": kind, "FPR": fpr, "attack": "none", "mode": "none",
                                    "detected": (clean[kind][completed] > cut).mean()})
                    for (k, group, mode), scores in attacked.items():
                        if k == kind:
                            records.append({"model": kind, "FPR": fpr, "attack": group, "mode": mode,
                                            "detected": (scores[completed] > cut).mean()})
    results = pd.DataFrame(records)
    table = results.pivot_table(index=["model", "attack"], columns=["FPR", "mode"], values="detected", aggfunc="mean")
    table = table[[(f, m) for f in TARGET_FPR for m in ["none"] + MODES]]
    table.columns = [f"FPR {f:.2%}: {m}" for f, m in table.columns]
    table = table.reindex(["none"] + list(groups), level="attack").mul(100).round(1)
    save(table, "table5a_detection_under_mimicry", args.out)

    cost = pd.concat(costs)
    cost["extra"] = cost["after"] - cost["before"]
    cost["must add"] = cost["extra"] > 0
    summary = cost.groupby("column", sort=False).agg(**{"median before": ("before", "median"),
                                                        "median after": ("after", "median"),
                                                        "median extra": ("extra", "median"),
                                                        "share that must add (%)": ("must add", "mean")})
    summary["share that must add (%)"] *= 100
    save(summary.round(0), "table5b_cost_of_adding_everything", args.out)


if __name__ == "__main__":
    main()
