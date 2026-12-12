"""Table 8 (RQ1, leakage): how much of eDySec's reported result comes from collection artefacts?

Part (a) shows that the released system-call lists are written in a class-specific order, which the full
call list of the same packages contradicts. eDySec's model reads the I/O and process lists, but not the
file-operations list, which is included as the clearest example.

Part (b) rebuilds the model behind eDySec's headline result (99.2% accuracy, 0.56% FPR) from its public
notebook ``Combined_FLAML_MLP.ipynb``: same 17 features, TF-IDF encoding, network and training schedule,
ported from Keras to PyTorch. It is then retrained with the names in each system-call list sorted, without
the dependency counts, and with both changes. Part (c) lists every run.

Splits: ``published`` (the notebook's 70/15/15 split, several training seeds) and ``grouped`` (families
kept on one side, a new split per seed). The published split is run once with the notebook's 200 epochs;
repeated seeds use 30 to keep the run time manageable. Needs ``torch``.
"""

import numpy as np
import pandas as pd
import torch
from common import Timer, parse_args, save
from joblib import Parallel, delayed
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.preprocessing import StandardScaler

from pypi_behaviour_audit.data import load_tables
from pypi_behaviour_audit.features import family
from pypi_behaviour_audit.metrics import score, tpr_at_fpr

DEPENDENCIES = ["Total_Dependencies", "Direct_Dependencies", "Indirect_Dependencies"]
CALL_LISTS = ["IO_Operations", "File_Operations", "Time_Operations", "Process_Operations"]
ORDER_PAIRS = [("Unique_File_Operations_List", "lseek", "close"), ("Unique_IO_Operations_List", "ioctl", "poll"),
               ("Unique_Process_Management_Operations_List", "wait4", "getpid")]
PUBLISHED_INPUTS = 1543
PUBLISHED_SPLIT_SEED = 42
PUBLISHED_EPOCHS = 200


def published_features(raw):
    """The 17 inputs of eDySec's notebook, rebuilt from the public tables.

    The notebook's operation columns do not hold what their names say: its printed rows show ``pipe2``
    under File_Operations, which the public SysCall table lists under IPC. The mapping below follows the
    printed values and gives the notebook's input width of 1,543.
    """
    filetop, syscall, install, tcp, pattern = (raw[t] for t in ["Filetop", "SysCall", "Install", "TCP", "Pattern"])
    return pd.DataFrame({
        "IO_Operations": syscall.Unique_IO_Operations_List,
        "File_Operations": syscall.Unique_IPC_Operations_List,
        "Time_Operations": syscall.Unique_Time_Operations_List,
        "Process_Operations": syscall.Unique_Process_Management_Operations_List,
        "Write_Processes": filetop.Write_Processes,
        "Read_Data_Transfer": filetop.Read_Data_Transfer_Processes,
        "Local_Port_Access": tcp.Local_Port_Access,
        "Remote_Port_Access": tcp.Remote_Port_Access,
        "Total_Dependencies": install.Total_Dependency_Count,
        "Direct_Dependencies": install.Direct_Dependency_Count,
        "Indirect_Dependencies": install.Indirect_Dependency_Count,
        **{f"Pattern_{k}": pattern[f"Pattern_{k}"] for k in range(1, 7)},
    })


def names(cell):
    return [] if pd.isna(cell) else [name.strip() for name in cell.split(",") if name.strip()]


def order_table(syscall):
    """Share of packages listing one call before another, in the per-category list and in the full call list."""
    y = syscall.Level.values
    rows = []
    for column, first, second in ORDER_PAIRS:
        row = {"order": f"{first} before {second}", "list": column}
        for source, values in [("category list", syscall[column].map(names)),
                               ("full list", syscall.Unique_System_Calls_List.map(names))]:
            has_both = values.map(lambda calls: first in calls and second in calls).values
            in_order = values.map(lambda calls: first in calls and second in calls
                                  and calls.index(first) < calls.index(second)).values
            for label, name in enumerate(["benign", "malicious"]):
                row[f"{source}: {name}"] = in_order[(y == label) & has_both].mean()
            if source == "category list":
                row["as a rule: TPR"], row["as a rule: FPR"] = in_order[y == 1].mean(), in_order[y == 0].mean()
        rows.append(row)
    table = pd.DataFrame(rows).set_index(["order", "list"])
    return table.mul(100).round(2)


def feature_variants(x):
    """Same information in every variant except the order of names, the dependency counts, or both."""
    ordered = x.copy()
    for column in CALL_LISTS:
        ordered[column] = x[column].map(lambda cell: cell if pd.isna(cell) else ", ".join(sorted(names(cell))))
    return {"as published": x,
            "without dependency counts": x.drop(columns=DEPENDENCIES),
            "call lists sorted": ordered,
            "call lists sorted, without dependency counts": ordered.drop(columns=DEPENDENCIES)}


def split(scheme, seed, y, groups):
    """70/15/15 train and test indices. The validation part is unused, as it does not affect the final weights."""
    index = np.arange(len(y))
    if scheme == "grouped":
        folds = list(StratifiedGroupKFold(7, shuffle=True, random_state=seed).split(index, y, groups))
        test, validation = folds[0][1], folds[1][1]
        return np.setdiff1d(index, np.concatenate([test, validation])), test
    train, rest = train_test_split(index, test_size=0.30, random_state=seed, stratify=y)
    return train, train_test_split(rest, test_size=0.50, random_state=seed, stratify=y[rest])[1]


def encode(x, train, test):
    numeric = x.select_dtypes("number").columns
    parts = []
    if len(numeric):
        scaler = StandardScaler().fit(x.iloc[train][numeric])
        parts.append([scaler.transform(x.iloc[i][numeric]) for i in (train, test)])
    for col in x.columns.difference(numeric, sort=False):
        tfidf = TfidfVectorizer(ngram_range=(1, 2), max_features=500).fit(x.iloc[train][col].astype(str))
        parts.append([tfidf.transform(x.iloc[i][col].astype(str)).toarray() for i in (train, test)])
    return [np.hstack(side).astype(np.float32) for side in zip(*parts)]


def train_mlp(x, y, seed, epochs):
    """eDySec's MLP: three 500-unit ReLU layers with dropout, Adam, batch 16, weights of the last epoch.

    The notebook's early stopping has a patience equal to its 200 epochs, so it never triggers and
    Keras evaluates the last epoch's weights.
    """
    torch.manual_seed(seed)
    layers, width = [], x.shape[1]
    for dropout in (0.1, 0.2, 0.2):
        layers += [torch.nn.Dropout(dropout), torch.nn.Linear(width, 500), torch.nn.ReLU()]
        width = 500
    model = torch.nn.Sequential(*layers, torch.nn.Dropout(0.3), torch.nn.Linear(width, 1))
    for layer in model:
        if isinstance(layer, torch.nn.Linear):
            torch.nn.init.xavier_uniform_(layer.weight)
            torch.nn.init.zeros_(layer.bias)
    optimiser = torch.optim.Adam(model.parameters(), lr=1e-3, eps=1e-7, fused=True)
    loss_fn = torch.nn.BCEWithLogitsLoss()
    inputs, targets = torch.from_numpy(x), torch.from_numpy(y.astype(np.float32))
    for _ in range(epochs):
        for batch in torch.randperm(len(inputs)).split(16):
            optimiser.zero_grad(set_to_none=True)
            loss_fn(model(inputs[batch]).squeeze(1), targets[batch]).backward()
            optimiser.step()
    return model.eval()


def run(x, y, groups, variant, scheme, split_seed, seed, epochs):
    torch.set_num_threads(1)
    torch.set_flush_denormal(True)
    train, test = split(scheme, split_seed, y, groups)
    x_train, x_test = encode(x, train, test)
    if variant == "as published" and scheme == "published":
        assert x_train.shape[1] == PUBLISHED_INPUTS, x_train.shape
    model = train_mlp(x_train, y[train], seed, epochs)
    with torch.no_grad():
        # Double precision keeps confident scores distinct, so fixed-FPR cut-offs do not fall on ties.
        logits = model(torch.from_numpy(x_test)).squeeze(1).double().numpy()
    result = score(y[test], logits, threshold=0.0)
    result["caught @FPR 0.50%"] = tpr_at_fpr(logits[y[test] == 0], logits[y[test] == 1], 0.005)
    result["caught @FPR 1.00%"] = tpr_at_fpr(logits[y[test] == 0], logits[y[test] == 1], 0.01)
    return {"split": scheme, "epochs": epochs, "variant": variant, "split seed": split_seed,
            "seed": seed, "inputs": x_train.shape[1], **result}


def add_arguments(parser):
    parser.add_argument("--epochs", type=int, default=30, help="epochs for the repeated seeds (default 30)")
    parser.add_argument("--full-epochs", type=int, default=PUBLISHED_EPOCHS,
                        help="epochs for the single full run (default 200)")
    parser.add_argument("--jobs", type=int, default=7)


def main():
    args = parse_args(__doc__, default_seeds=3, add_arguments=add_arguments)
    raw = load_tables(args.data_dir)
    x = published_features(raw)
    y = raw["Install"].Level.astype(int).values
    groups = raw["Install"].Package_Name.map(family).values
    variants = feature_variants(x)
    save(order_table(raw["SysCall"]), "table8a_call_list_order", args.out)
    jobs = [(variant, "published", PUBLISHED_SPLIT_SEED, 0, args.full_epochs) for variant in variants]
    jobs += [(variant, scheme, PUBLISHED_SPLIT_SEED if scheme == "published" else seed, seed, args.epochs)
             for scheme in ["published", "grouped"] for seed in range(args.seeds) for variant in variants]
    with Timer():
        records = Parallel(n_jobs=args.jobs, verbose=10)(
            delayed(run)(variants[v], y, groups, v, scheme, split_seed, seed, epochs)
            for v, scheme, split_seed, seed, epochs in jobs)
    runs = pd.DataFrame(records)
    save(runs.set_index(["split", "epochs", "variant", "split seed", "seed"]).round(5), "table8c_edysec_runs", args.out)
    rates = ["accuracy", "FPR", "FNR", "AUC", "caught @FPR 0.50%", "caught @FPR 1.00%"]
    summary = runs.groupby(["split", "epochs", "variant"], sort=False)[rates].agg(["mean", "std"]).mul(100).round(2)
    save(summary, "table8b_edysec_retrained", args.out)


if __name__ == "__main__":
    main()
