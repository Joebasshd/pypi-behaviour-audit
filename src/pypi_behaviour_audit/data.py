"""Loading and merging the QUT-DV25 trace tables."""

from pathlib import Path

import pandas as pd

TABLES = ["Filetop", "Install", "Opensnoop", "Pattern", "SysCall", "TCP"]
DEFAULT_DATA_DIRS = [Path("data/processed"), Path("../data/processed")]


def find_data_dir(candidates=DEFAULT_DATA_DIRS):
    """Return the first existing directory among ``candidates``."""
    for path in map(Path, candidates):
        if path.exists():
            return path
    raise FileNotFoundError(f"QUT-DV25 CSVs not found in any of: {', '.join(map(str, candidates))}")


def load_tables(data_dir=None):
    """Read the six ``QUT-DV25_<table>_Traces.csv`` files into a dict of DataFrames."""
    data_dir = Path(data_dir) if data_dir is not None else find_data_dir()
    raw = {}
    for table in TABLES:
        # Package_Name must stay a string: the all-digit name 5345345345345345 is otherwise
        # read as a float, and Filetop already stores it as "5.35E+15", so it cannot merge.
        frame = pd.read_csv(data_dir / f"QUT-DV25_{table}_Traces.csv", dtype={"Package_Name": str}, low_memory=False)
        frame.columns = [c.strip().replace(" ", "") for c in frame.columns]
        raw[table] = frame
    return raw


def merge_tables(raw):
    """Inner-join all tables on ``Package_Name``, keeping one ``Level`` column from Install."""
    merged = raw["Install"]
    for table in TABLES:
        if table != "Install":
            merged = merged.merge(raw[table].drop(columns="Level"), on="Package_Name", how="inner", validate="1:1")
    return merged
