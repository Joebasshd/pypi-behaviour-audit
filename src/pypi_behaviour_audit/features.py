"""Derived features, package families, leak-free feature sets and install-state masks."""

import ast
import re

import numpy as np
import pandas as pd

FILETOP_LISTS = ["Read_Processes", "Write_Processes", "Read_Data_Transfer_Processes",
                 "Write_Data_Transfer_Processes", "File_Access_Processes"]
INSTALL_LEAKY = ["Total_Dependency_Count", "Direct_Dependency_Count", "Indirect_Dependency_Count"]
EARLY_VERSIONS = {"certifi": "2024.8.30", "six": "1.16.0", "urllib3": "2.2.3", "charset-normalizer": "3.4.0", "numpy": "2.1.3"}
LATE_VERSIONS = {"certifi": "2024.12.14", "six": "1.17.0", "urllib3": "2.3.0", "charset-normalizer": "3.4.1"}


def n_items(series):
    """Count the non-empty comma-separated items in each cell."""
    return series.fillna("").map(lambda x: len([p for p in str(x).split(",") if p.strip()]))


def parse_states(cell):
    """Return (distinct transitions, total transitions) from a TCP ``State_Transition`` dict string."""
    try:
        counts = ast.literal_eval(cell)
        return len(counts), sum(counts.values())
    except Exception:
        return 0, 0


def dep_names(cell):
    """Normalised package names in a ``;``-separated dependency list, versions stripped."""
    if pd.isna(cell):
        return []
    return [re.sub(r"-\d.*$", "", t.strip().lower()).replace("_", "-") for t in str(cell).split(";") if t.strip()]


def own_name(package_file):
    """Normalised package name of an archive file name such as ``foo_bar-1.2.tar.gz``."""
    return re.sub(r"-\d.*$", "", re.sub(r"\.tar\.gz$", "", package_file.strip().lower())).replace("_", "-")


def family(package_file):
    """Family key used for grouped splits: versions, Python tags and trailing digits removed."""
    name = package_file.strip().lower()
    name = re.sub(r"\.(tar\.gz|zip|whl|tgz|egg)$", "", name)
    name = re.sub(r"-py\d.*$", "", name)
    name = re.sub(r"[-_ ]v?\d+(\.\w+)*$", "", name)
    name = re.sub(r"\d+$", "", name)
    return name


def pkg_versions(cell):
    """Map normalised package name to version for a ``;``-separated ``name-version`` list."""
    versions = {}
    for token in str(cell).split(";"):
        match = re.match(r"(.+?)-(\d[\w.]*)$", token.strip())
        if match:
            versions[match.group(1).lower().replace("_", "-")] = match.group(2)
    return versions


def install_era(cell):
    """Date an install from its resolved dependency versions: early, late, mixed or undated.

    Late versions were released in December 2024 and appear in no benign install.
    """
    versions = pkg_versions(cell)
    late = any(versions.get(k) == v for k, v in LATE_VERSIONS.items()) or str(versions.get("numpy", "")).startswith("2.2.")
    early = any(versions.get(k) == v for k, v in EARLY_VERSIONS.items())
    return {(True, False): "early", (False, True): "late", (True, True): "mixed"}.get((early, late), "undated")


def build_features(merged):
    """Add derived columns to the merged table.

    Adds Filetop list counts (``*_n``), TCP transition counts, ``pattern_text``, ``self_listed``,
    ``dep_count_no_self`` and ``family``.
    """
    feat = merged.copy()
    for col in FILETOP_LISTS:
        feat[col + "_n"] = n_items(feat[col])
    states = feat["State_Transition"].map(parse_states)
    feat["tcp_distinct_transitions"] = [distinct for distinct, _ in states]
    feat["tcp_total_transitions"] = [total for _, total in states]
    feat["pattern_text"] = (feat[[f"Pattern_{i}" for i in range(1, 11)]].fillna("")
                            .agg(" ".join, axis=1).str.replace("->", " ", regex=False))
    feat["self_listed"] = [own_name(n) in dep_names(d) for n, d in zip(feat.Package_Name, feat.Total_Dependencies)]
    feat["dep_count_no_self"] = feat.Total_Dependency_Count - feat["self_listed"].astype(int)
    feat["family"] = feat["Package_Name"].map(family)
    return feat


def feature_sets(feat):
    """Numeric feature lists: ``leaky`` (55), ``leak-safe`` (53) and ``headline`` (52, no Install columns).

    Column order follows the merged table, which keeps model results identical to the notebooks.
    """
    leaky = [c for c in feat.select_dtypes("number").columns
             if c not in ("Level", "dep_count_no_self")]
    leak_safe = [c for c in leaky if c not in INSTALL_LEAKY] + ["dep_count_no_self"]
    headline = [c for c in leak_safe if c != "dep_count_no_self"]
    return {"leaky": leaky, "leak-safe": leak_safe, "headline": headline}


def table_columns(raw, num_cols):
    """Group ``num_cols`` by source table (Filetop, Opensnoop, SysCall, TCP)."""
    return {table: [c for c in num_cols if c in raw[table].columns
                    or (table == "Filetop" and c.endswith("_n"))
                    or (table == "TCP" and c.startswith("tcp_"))]
            for table in ["Filetop", "Opensnoop", "SysCall", "TCP"]}


def install_masks(feat, y):
    """Boolean masks for malicious completed/failed installs and benign packages with/without dependencies.

    A malicious package with an empty ``Total_Dependencies`` list (not even itself) almost always
    failed to install in the sandbox.
    """
    y = np.asarray(y)
    list_empty = (feat.Total_Dependency_Count == 0).values
    benign_deps = (y == 0) & (feat.dep_count_no_self.values > 0)
    return {"completed": (y == 1) & ~list_empty, "failed": (y == 1) & list_empty,
            "benign_deps": benign_deps, "benign_nodeps": (y == 0) & ~benign_deps}
