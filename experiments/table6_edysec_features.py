"""Table 6: the 17 features of eDySec's explanation analysis, encoded three ways, against the headline feature set.

Figure 9 of eDySec (arXiv 2604.26219) shows 17 features, which are not the 17 behind its reported accuracy
(see table 8). Three of them are lists: read processes, TCP state transitions and dependencies. They are
encoded as counts (as in notebook 02) or as text/dictionary features, with and without the raw dependency
list, which carries dependency versions and so the install date. The headline row uses the same model as
tables 1-5. Family-grouped 5-fold CV.
"""

import ast
import re

import numpy as np
import pandas as pd
from common import Timer, parse_args, save
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import folds
from pypi_behaviour_audit.metrics import METRICS, score
from pypi_behaviour_audit.models import PATTERN_TOKEN, make_model

ED_NUM = ["Process_Management_Operations", "IO_Operations", "File_Operations", "Security_Operations",
          "Network_Operations", "Home_DIR_Installation", "Root_DIR_Installation", "Remote_IP_Address_Access"]
ED_COUNTS = ED_NUM + ["Read_Processes_n", "tcp_distinct_transitions", "tcp_total_transitions", "Total_Dependency_Count"]
ED_PATTERNS = ["Pattern_2", "Pattern_4", "Pattern_5", "Pattern_6", "Pattern_9", "Pattern_10"]
ED_PATTERN_COLS = [c + "_txt" for c in ED_PATTERNS]


def parse_state_dict(cell):
    try:
        counts = ast.literal_eval(cell)
    except Exception:
        return {}
    return {re.sub(r"\s+", "", k): np.log1p(v) for k, v in counts.items()}


def add_encodings(feat):
    feat = feat.copy()
    feat["read_proc_text"] = feat.Read_Processes.fillna("").map(
        lambda s: " ".join(t.strip().lower().replace(" ", "_") for t in s.split(",") if t.strip()))
    feat["tcp_states"] = feat.State_Transition.map(parse_state_dict)
    feat["total_deps_raw"] = feat.Total_Dependencies.fillna("").astype(str)
    for c in ED_PATTERNS:
        feat[c + "_txt"] = feat[c].fillna("").astype(str).str.replace("->", " ", regex=False)
    return feat


def vectoriser(col, kind):
    if col == "tcp_states":
        vec = Pipeline([("rows", FunctionTransformer(list, validate=False, feature_names_out="one-to-one")),
                        ("dv", DictVectorizer())])
        return Pipeline([("v", vec), ("sc", StandardScaler(with_mean=False))]) if kind == "mlp" else vec
    if col == "read_proc_text":
        return TfidfVectorizer(tokenizer=str.split, token_pattern=None, lowercase=False, max_features=300)
    if col == "total_deps_raw":
        return TfidfVectorizer(max_features=300)
    return TfidfVectorizer(max_features=100, token_pattern=PATTERN_TOKEN)


def make_edysec_model(kind, seed, num_cols, text_cols):
    num = "passthrough" if kind == "rf" else Pipeline([("log", FunctionTransformer(np.log1p)), ("sc", StandardScaler())])
    parts = [("num", num, num_cols)] + [(c, vectoriser(c, kind), c) for c in text_cols]
    if kind == "rf":
        clf = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=seed)
    else:
        clf = MLPClassifier(hidden_layer_sizes=(128, 64), early_stopping=True, max_iter=300, random_state=seed)
    return Pipeline([("pre", ColumnTransformer(parts)), ("clf", clf)])


def main():
    args = parse_args(__doc__, default_seeds=2)
    ds = load_dataset(args.data_dir)
    feat = add_encodings(ds.feat)
    configs = {
        "eDySec-17 as counts": (ED_COUNTS, ED_PATTERN_COLS),
        "eDySec-17 as text, raw dependency list": (ED_NUM, ["read_proc_text", "tcp_states", "total_deps_raw"] + ED_PATTERN_COLS),
        "eDySec-17 as text, no dependency list": (ED_NUM, ["read_proc_text", "tcp_states"] + ED_PATTERN_COLS),
        "headline set": (ds.sets["headline"], None),
    }
    records = []
    with Timer():
        for seed in range(args.seeds):
            for train, test in folds("grouped", ds.y, ds.groups, seed):
                for name, (num_cols, text_cols) in configs.items():
                    for kind in ["rf", "mlp"]:
                        model = (make_model(kind, num_cols, seed) if text_cols is None
                                 else make_edysec_model(kind, seed, num_cols, text_cols)).fit(feat.iloc[train], ds.y[train])
                        proba = model.predict_proba(feat.iloc[test])[:, 1]
                        row = {**score(ds.y[test], proba), "config": name, "model": kind}
                        for state in ["completed", "failed"]:
                            row[f"TPR {state} installs"] = (proba[ds.masks[state][test]] >= 0.5).mean()
                        records.append(row)
    columns = METRICS + ["TPR completed installs", "TPR failed installs"]
    table = pd.DataFrame(records).groupby(["model", "config"], sort=False)[columns].mean().mul(100).round(2)
    save(table, "table6_edysec_features", args.out)


if __name__ == "__main__":
    main()
