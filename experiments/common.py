"""Command-line options and output handling shared by the table scripts."""

import argparse
import time
from pathlib import Path

import pandas as pd

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def parse_args(description, default_seeds, add_arguments=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--seeds", type=int, default=default_seeds,
                        help=f"number of CV seeds, starting at 0 (default {default_seeds}, as in the notebooks)")
    parser.add_argument("--data-dir", default=None, help="folder holding the QUT-DV25 CSVs (default: data/processed)")
    parser.add_argument("--out", type=Path, default=RESULTS_DIR, help="output folder for CSVs (default: results/)")
    if add_arguments:
        add_arguments(parser)
    return parser.parse_args()


def save(table, name, out_dir):
    """Write ``table`` to ``<out_dir>/<name>.csv`` and print it."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{name}.csv"
    table.to_csv(path)
    with pd.option_context("display.width", 200, "display.max_columns", 30):
        print(f"\n{name}\n{table}\n-> {path}")


class Timer:
    def __enter__(self):
        self.start = time.time()
        return self

    def __exit__(self, *exc):
        print(f"done in {time.time() - self.start:.0f}s")
