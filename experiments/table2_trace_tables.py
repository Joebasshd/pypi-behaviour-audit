"""Table 2 (RQ2, feature value): random-forest detection from each trace table alone and with it left out.

Uses the ``headline`` feature set (the Install table is excluded throughout because it leaks the label)
with family-grouped 5-fold CV.
"""

import pandas as pd
from common import Timer, parse_args, save

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import folds
from pypi_behaviour_audit.features import table_columns
from pypi_behaviour_audit.metrics import METRICS, score
from pypi_behaviour_audit.models import make_model

TABLES = ["Filetop", "Opensnoop", "SysCall", "TCP", "Pattern"]


def configs(table_cols):
    def spec(tables):
        num_cols = [c for t in tables if t != "Pattern" for c in table_cols[t]]
        return num_cols, "Pattern" in tables

    out = {"all tables": spec(TABLES)}
    out.update({f"only {t}": spec([t]) for t in TABLES})
    out.update({f"all but {t}": spec([x for x in TABLES if x != t]) for t in TABLES})
    return out


def main():
    args = parse_args(__doc__, default_seeds=3)
    ds = load_dataset(args.data_dir)
    runs = configs(table_columns(ds.raw, ds.sets["headline"]))
    records = []
    with Timer():
        for seed in range(args.seeds):
            for train, test in folds("grouped", ds.y, ds.groups, seed):
                for name, (num_cols, use_pattern) in runs.items():
                    model = make_model("rf", num_cols, seed, use_pattern).fit(ds.feat.iloc[train], ds.y[train])
                    records.append({**score(ds.y[test], model.predict_proba(ds.feat.iloc[test])[:, 1]), "config": name})
    table = pd.DataFrame(records).groupby("config", sort=False)[METRICS].mean().mul(100).round(2)
    table.insert(0, "numeric columns", [len(num_cols) for num_cols, _ in runs.values()])
    table.insert(1, "pattern text", [use_pattern for _, use_pattern in runs.values()])
    save(table, "table2_trace_tables", args.out)


if __name__ == "__main__":
    main()
