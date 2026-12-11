# pypi-behaviour-audit

Leakage-aware evaluation of runtime-behaviour detectors for malicious PyPI packages, using QUT-DV25.

## Why

Machine-learning detectors for malicious Python packages often report accuracy above 95% on laboratory datasets, yet PyPI administrators have said that even a 0.01% false positive rate is too high for the volume of new releases (Vu, Newman and Meyers, 2023). This project asks how much of that gap comes from how detectors are evaluated, using [QUT-DV25](https://arxiv.org/abs/2505.13804), a public dataset of install-time and post-install runtime traces for 14,271 PyPI packages.

## Research questions

1. **Leakage.** How much do accuracy and false positive rate change when near-duplicate packages (same family, different version) are kept on one side of the train/test split, and when name-derived signals are removed?
2. **Feature value.** Which of the six trace tables (Filetop, Install, Opensnoop, Pattern, SysCall, TCP) carry signal under the stricter split, alone and when left out?
3. **Base rates.** What precision does a detector deliver when malicious packages are 1%, 0.1% or 0.01% of releases rather than 50%?
4. **Evasion sensitivity (simulated).** How quickly does detection degrade if an attacker suppresses the behaviours that are cheapest to hide?

## Data

The dataset is not included in this repository. It's the QUT-DV25 from [doi.org/10.7910/DVN/LBMXJY](https://doi.org/10.7910/DVN/LBMXJY).

The `data/` folder is git-ignored.

## Status

The exploratory analysis is complete: notebooks `01`–`08` in `notebooks/` answer all four research questions, and their findings drive the next steps. Planned deliverables:

- [x] A small Python package for loading the tables, building leakage-safe splits and reporting base-rate-aware metrics (`src/pypi_behaviour_audit`)
- [ ] Reproducible experiments with fixed seeds, a pinned environment and one command per results table
- [ ] A paper draft written from the results

## Package

Install it in editable mode from the repository root, with the test extras:

```
pip install -e ".[dev]"
```

Load the merged dataset and score a detector with family-grouped cross-validation:

```python
from pypi_behaviour_audit import load_dataset
from pypi_behaviour_audit.evaluation import oof_scores
from pypi_behaviour_audit.metrics import ppv, tpr_at_fpr

ds = load_dataset()  # reads data/processed/QUT-DV25_*_Traces.csv
scores = oof_scores(ds.feat, ds.y, "rf", ds.sets["headline"], scheme="grouped", seed=0)
tpr = tpr_at_fpr(scores[ds.y == 0], scores[ds.masks["completed"]], fpr=0.01)
print(f"completed-install malware caught at 1% FPR: {tpr:.1%}, real alerts at 0.1% malicious: {ppv(tpr, 0.01, 0.001):.1%}")
```

| Module | Contents |
|---|---|
| `data` | Locate, read and merge the six trace tables |
| `features` | Derived features, package families, the `leaky` / `leak-safe` / `headline` feature sets, install-state masks, install-era dating |
| `models` | Random-forest and MLP pipelines (numeric features + Pattern TF-IDF) |
| `evaluation` | Random and family-grouped stratified folds, out-of-fold scores |
| `metrics` | Accuracy/TPR/FPR/AUC, Wilson intervals, precision at a base rate, detection at a fixed false-positive rate |

`headline` is the feature set to use: 52 behavioural columns with no Install-table columns, which leak the label (see notebooks 02–05). Run the tests with `pytest`; the dataset checks are skipped when `data/processed` is absent.

## Scope

In scope: evaluation of runtime-trace detectors on QUT-DV25. Out of scope for now: static or hybrid detection (needs a second dataset with static features for malicious packages), time-based evaluation (the tables carry no upload dates) and re-running packages in a sandbox.

## Safety

This repository contains analysis code only. It does not include or distribute malicious packages.

## Citation

Mehedi, S.T., Jurdak, R., Islam, C. and Ramachandran, G.S. (2025) 'QUT-DV25: A dataset for dynamic analysis of next-gen software supply chain attacks', *Advances in Neural Information Processing Systems 38 (NeurIPS 2025), Datasets and Benchmarks Track*.

Vu, D.-L., Newman, Z. and Meyers, J.S. (2023) 'Bad snakes: Understanding and improving Python Package Index malware scanning', *Proceedings of the 45th International Conference on Software Engineering (ICSE 2023)*.

## Licence

Apache 2.0
