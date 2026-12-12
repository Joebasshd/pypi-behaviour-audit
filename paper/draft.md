# Shortcuts, Base Rates and Mimicry: A Leakage-Aware Re-evaluation of Runtime-Behaviour Detection of Malicious PyPI Packages

*Draft. Every detection result comes from a script in `experiments/` and is stored in `results/`; the table is named alongside it. Dataset counts come from the released data, and figures for other systems come from the cited papers.*

## Abstract

Machine-learning detectors trained on dynamic traces of Python packages report accuracies of 96–99% on laboratory datasets, yet registry operators consider even a 0.01% false-positive rate too high for the volume of new releases. We re-evaluate runtime-behaviour detection on QUT-DV25, a public dataset of install-time and post-install traces for 14,271 PyPI packages, asking how much of the reported performance survives a leakage-aware evaluation and what it would mean at realistic base rates. We find four artefacts in the release that reveal the label without describing behaviour. The most consequential is that the lists of system-call names are written in a different order for each class: `ioctl` precedes `poll` in 87% of the malicious I/O lists that contain both and in none of the benign ones, a difference that the full call list of the same packages does not show. A published deep-learning detector, eDySec, encodes these lists as word pairs and can therefore read the order. Our rebuild of it reaches 99.44% accuracy on its published split (99.21% in its authors' notebook), but 95.94% once the names in each list are sorted, which changes neither the calls nor any other input. The other artefacts are archive file names (a one-line rule scores 99.99%), an empty direct-dependency field (filled for 1 of 7,127 malicious packages and for half of the benign ones), and malicious packages listing themselves as a dependency (43%). Our own detectors use neither package names nor the order of system-call names; removing the dependency artefacts lowers random-forest accuracy only from 98.94% to 98.08%, but more than doubles the share of malware missed (1.09% to 2.60%). Grouping package families across the split changes little. System-call counts alone then match the full feature set, although the other tables together still reach 96.35% without them. At a 1-in-1,000 malware rate, however, only 6.8% of our random forest's alerts at its default threshold would be true, and 29.6% at a threshold fixed to a 0.25% false-positive rate. The detector is also easy to evade: because malicious packages in this dataset make fewer system calls and network operations than benign ones, random-forest detection of malware that completed installation falls from 96.2% to 44.4% at a 1% false-positive rate when it pads itself with benign-looking activity, and to 3.2% if it copies a benign package's counts outright, while a control that copies from other malware instead leaves it at 94.7%. We release the analysis as a package with one script per table, and recommend that detectors on this and similar datasets be reported at fixed low false-positive rates, with collection artefacts removed and an adaptive-attacker evaluation.

## 1 Introduction

Malicious packages on open-source registries are a growing supply-chain threat (Ohm et al., 2020; Ladisa et al., 2023). Static scanners flag suspicious code, while dynamic approaches install and run a package in a sandbox and classify the trace of what it did. Public datasets have made the second approach easy to benchmark. QUT-DV25 (Mehedi et al., 2025) provides six trace tables for 7,127 malicious and 7,144 benign PyPI packages, with a random-forest baseline at 95.99% accuracy. eDySec (Mehedi et al., 2026), a deep-learning detector trained on it, reports 99% accuracy with a false-positive rate of 0.56%.

Two observations motivate this paper. First, PyPI administrators have stated that even a 0.01% false-positive rate is too high to act on (Vu, Newman and Meyers, 2023), a regime that accuracy on a balanced dataset cannot describe; this is the base-rate fallacy familiar from intrusion detection (Axelsson, 2000). Second, security datasets often contain features that separate the classes because of how the data was collected rather than how the samples behave (Arp et al., 2022). A detector can learn such a shortcut and score well while learning little that transfers to the registry.

We ask four questions:

1. **Leakage.** How much do accuracy and false-positive rate change when collection artefacts are removed and package families are kept on one side of the split?
2. **Feature value.** Which trace tables carry signal under the stricter evaluation, alone and when left out?
3. **Base rates.** What share of alerts would be true when malware is 1%, 0.1% or 0.01% of releases?
4. **Evasion.** How quickly does detection degrade if an attacker makes malware imitate benign activity levels?

Our contributions are: (i) an audit of QUT-DV25 identifying four label-revealing artefacts, including a class-specific ordering of system-call names; (ii) a rebuild of eDySec's published model showing that its accuracy falls by about 3.5 points when that ordering is removed; (iii) a leak-safe baseline and an ablation over trace tables; (iv) a base-rate analysis at fixed false-positive rates with confidence intervals; (v) a feature-space mimicry attack with a control, showing that count-based behavioural features are easy to evade on this dataset; and (vi) an open package and one reproducible script per results table.

## 2 Background and related work

**Malicious package detection.** Ladisa et al. (2023) organise supply-chain attacks into a taxonomy, and Ohm et al. (2020) collect and analyse real malicious packages. Vu, Newman and Meyers (2023) studied malware scanning on PyPI and the false-positive rates its administrators would accept.

**QUT-DV25 and eDySec.** QUT-DV25 records each package's installation and post-installation activity with eBPF-based monitors and releases six tables: Filetop (file reads and writes), Install (direct, indirect and total dependencies), Opensnoop (file opens), Pattern (textual behaviour patterns), SysCall (counts of system calls by category, and lists of their names) and TCP (connection state transitions). eDySec (Mehedi et al., 2026) selects 17 features from these tables; its best model, an MLP, reports a false-negative rate of 1.02%, which we write as a 98.98% detection rate, at a 0.56% false-positive rate. The latter rests on 6 false alarms among 1,072 benign test packages.

**Closest work.** eDySec's repository address now leads to the replication package of a follow-up study on the same dataset (empiDySec, 2026). According to its documentation, that study already projects alert precision at deployment prevalence, checks for near-duplicate test packages, reports a time-disjoint split (F1 falls from about 0.99 to 0.97), and tests evasion by rebuilding and re-running packages padded with benign-looking imports, which lowers the detection rate by 9.25–15.79 points. Our base-rate and evasion analyses therefore complement existing results rather than being the first on this dataset: we fix the false-positive rate and report intervals, and our attack changes feature values directly, which is less realistic but covers each group of counts and includes a control. The documentation does not mention the artefacts we report. Moufid, El Ghazouani and El Kiram (2026) raise similar evaluation concerns for detectors based on registry metadata, mainly on NPM, with grouped splits and a precision of 4.3% at 0.1% prevalence; they do not study runtime traces.

**Pitfalls in security ML.** Arp et al. (2022) catalogue recurring flaws in machine-learning security papers, including spurious correlations, data snooping, inappropriate baselines and the base-rate fallacy. Pendlebury et al. (2019) show that ignoring time when splitting malware data inflates results. Our audit applies these lessons to a single package-behaviour dataset.

## 3 Dataset and experimental setup

**Data.** We merge the six QUT-DV25 tables on package name. One benign package is lost because Filetop stores its numeric name in scientific notation, leaving 14,270 packages: 7,127 malicious and 7,143 benign (Table 7, era counts). The tables do not record directly whether an installation succeeded, so we infer it. `Total_Dependencies` resembles pip's list of installed packages, which for malicious packages normally includes the package itself. We call the 3,092 malicious packages with a non-empty list *completed installs* and the 4,035 with an empty list *failed installs*. The label is supported by the traces, since the empty-list packages make fewer than half as many system calls (median 3,182 against 8,296), but it remains an inference. The dataset paper uses a different grouping: it places 6,864 malicious packages in a "normal" category that combines successful installs with metadata and setup problems.

**Feature sets.** We use 55 numeric columns: 48 as released, and seven that we derive (item counts for five list-valued Filetop fields and two TCP state-transition counts). To these we add TF-IDF features over the Pattern text (at most 300). Three feature sets are compared:

- *leaky*: all 55 numeric columns, including the Install table's dependency counts;
- *leak-safe*: the three dependency counts replaced by a count that excludes the package itself (53 columns);
- *headline*: leak-safe without any Install-table column (52 columns), used for every result after Table 1 unless stated.

Package names are never used as features, and neither are the lists of system-call names: the SysCall table enters these sets only as counts. The rebuilt eDySec model in Section 4.1 is the one exception, because it uses those lists by design.

**Models.** A random forest (200 trees) and a multilayer perceptron (hidden layers 128 and 64, early stopping). Both receive the same features; for the MLP the numeric columns are also log-transformed and standardised.

**Evaluation.** Except for the rebuilt eDySec model, whose setup is given in Section 4.1, we use five-fold stratified cross-validation, either random or grouped by package family (the name with its version, Python tag and trailing digits stripped), so that no family appears in both training and test folds. Results are averaged over 2–5 seeds as stated per table (three for Tables 3a and 7c, five for Tables 7a and 7b); Table 5b uses one. For fixed false-positive rates we set the score threshold so that at most the target share of benign packages is flagged, which makes the realised rate slightly lower than the target. The threshold is chosen on the same out-of-fold benign scores on which the false-positive rate is then measured, so results at fixed rates are slightly optimistic. We compute precision at prevalence π as PPV = TPR·π / (TPR·π + FPR·(1−π)). False-positive rate intervals are Wilson 95% intervals over the 7,143 benign packages.

## 4 RQ1: Leakage

**Names and dependencies.** Three single-feature rules reveal the label without using behaviour (Table 1a). All but two malicious package names end in `.tar.gz` and no benign one does, because malicious packages are recorded by archive file name and benign ones by project name. This rule alone scores 99.99%. The Install table's direct-dependency count is zero for 7,126 of 7,127 malicious packages but for only 49.64% of benign ones, so "no direct dependencies" catches 99.99% of malware, though it also flags half of the benign packages. Finally, 43.16% of malicious packages list themselves among their dependencies, a pattern no benign package shows, giving a rule with no false positives. None of these describes what a package does. They appear to reflect how the two classes were collected and recorded, and we would not expect them to hold on the registry, where malicious packages can declare dependencies.

**Table 1a. Shortcut rules (single feature, no model).**

| Rule | Accuracy | TPR | FPR |
|---|---|---|---|
| name ends with `.tar.gz` | 99.99 | 99.97 | 0.00 |
| direct dependency count = 0 | 75.14 | 99.99 | 49.64 |
| lists itself as a dependency | 71.61 | 43.16 | 0.00 |

### 4.1 Name order in the system-call lists

**The artefact.** Besides counts, the SysCall table gives, for each category of system call, a list of the distinct calls a package made. The names in these lists are written in an order that depends on the class (Table 8a). Where a package's I/O list contains both `ioctl` and `poll`, `ioctl` comes first in 86.93% of malicious packages and in no benign package. `wait4` precedes `getpid` in every malicious process list containing both and in no benign one, and `lseek` precedes `close` in every such malicious file-operations list and, again, in no benign one. The last of these, used alone as a rule, catches 92.51% of malware with no false positives.

The class difference in order is not behaviour. The same table also holds one list of all distinct calls for each package, and there the same pairs appear in both orders in both classes, with much smaller differences: `ioctl` precedes `poll` in 93.51% of the benign packages concerned and in 86.93% of the malicious ones. For this pair, the two columns give opposite orders for most benign packages. A likely explanation is that the category lists of the two classes were written out by different processing runs, but the release does not say so and we have not confirmed it.

**Table 8a. Share of packages listing the first call before the second, among packages whose list contains both (%), and the same order used as a detection rule over all packages.**

| Order | Category list | Category list: benign | Category list: malicious | Full list: benign | Full list: malicious | Rule TPR | Rule FPR |
|---|---|---|---|---|---|---|---|
| `lseek` before `close` | file operations | 0.00 | 100.00 | 31.63 | 36.07 | 92.51 | 0.00 |
| `ioctl` before `poll` | I/O | 0.00 | 86.93 | 93.51 | 86.93 | 71.39 | 0.00 |
| `wait4` before `getpid` | process | 0.00 | 100.00 | 10.83 | 29.08 | 47.05 | 0.00 |

**Effect on a published detector.** eDySec's released notebook encodes each text column with TF-IDF over single words and pairs of neighbouring words, so the order of names is visible to the model. We rebuilt its best model, the MLP, from that notebook, which reports the same 6 false alarms and 11 misses as the paper. Our version uses the same 17 features, encoding, network, training schedule and 70/15/15 split, ported from Keras to PyTorch. The rebuilt inputs have the same 1,543 columns as the notebook's, and the trained model makes 6 false alarms and 6 misses on the 2,141 test packages (99.44% accuracy, against 99.21% in the notebook).

We then sorted the names inside each system-call list alphabetically and retrained. Every package keeps exactly the same calls and all other inputs; only the order is lost. Accuracy falls to 95.94%, the false-positive rate rises from 0.56% to 3.45%, and errors rise from 12 to 87 (Table 8b). Of the four system-call columns the model uses, only the I/O and process lists contain more than one name, apart from a single package, so essentially the whole change comes from those two columns. The model does not use the file-operations list, where the artefact is clearest.

The result does not depend on one split or seed. In seven paired comparisons (the full run, three training seeds on the published split and three family-grouped splits) sorting lowers accuracy by 2.9–4.1 points. The dependency counts, which we had expected to matter because they carry a strong artefact of their own, do not explain the score: removing them alone changes accuracy by at most 0.34 points. Once the names are sorted, however, removing them costs a further 0.4–1.7 points, so part of the remaining accuracy may also rest on an artefact.

**Table 8b. eDySec's published MLP, rebuilt and retrained (%). Published split: one run with the notebook's 200 epochs. Grouped splits: mean of 3 family-grouped splits with 30 epochs.**

| Split | Inputs | Accuracy | FPR | FNR | AUC | Caught @0.5% FPR |
|---|---|---|---|---|---|---|
| published | as published | 99.44 | 0.56 | 0.56 | 99.99 | 99.25 |
| published | without dependency counts | 99.25 | 0.37 | 1.12 | 99.97 | 99.25 |
| published | names sorted | 95.94 | 3.45 | 4.68 | 99.20 | 82.32 |
| published | names sorted, without dependency counts | 94.35 | 6.06 | 5.24 | 98.77 | 78.86 |
| grouped | as published | 99.36 | 0.49 | 0.79 | 99.98 | 99.35 |
| grouped | without dependency counts | 99.22 | 0.36 | 1.21 | 99.97 | 98.95 |
| grouped | names sorted | 95.72 | 4.41 | 4.16 | 99.28 | 81.17 |
| grouped | names sorted, without dependency counts | 94.57 | 4.60 | 6.25 | 98.76 | 77.18 |

The flaw is in the released data rather than in eDySec's design, and any model that reads these lists as ordered text could pick it up. We do not claim that the sorted figures are free of other artefacts.

The artefact may also affect how the detector has been explained. eDySec's paper ranks `Process_Operations` as the most influential feature and reads this as evidence of process spawning and multi-stage execution, yet that column is one of the two that carry the ordering. That analysis uses a different feature set (Section 5), and we have not repeated it with sorted names.

### 4.2 Effect on our detectors

**Effect of the dependency artefacts.** Removing the dependency artefacts lowers random-forest accuracy from 98.94% to 98.08% (Table 1b). The change in accuracy is small, but the share of malware missed rises from 1.09% to 2.60%, more than doubling. For the MLP it nearly doubles (1.68% to 3.11%). Dropping the last Install-table column, the self-excluded dependency count, changes almost nothing (98.06%; MLP 97.47% to 97.44%), so the Install table's numeric columns add no measurable signal once the artefacts are gone.

**Family grouping.** With a random split, 11.67% of test packages have a sibling version in training. Grouping by family removes this, and lowers random-forest accuracy by only 0.15 points (98.21% to 98.06%), less than the variation between folds (standard deviation 0.2 points). MLP accuracy does not fall (97.36% to 97.44%). Near-duplicate families are therefore a minor source of optimism on QUT-DV25 compared with the dependency artefacts.

**Table 1b. Detection by feature set and split (random forest / MLP, mean of 5 seeds, %).**

| Features | Split | RF acc. | RF FNR | RF FPR | RF AUC | MLP acc. | MLP FNR | MLP FPR |
|---|---|---|---|---|---|---|---|---|
| leaky | grouped | 98.94 | 1.09 | 1.02 | 99.95 | 98.49 | 1.68 | 1.35 |
| leak-safe | grouped | 98.08 | 2.60 | 1.24 | 99.80 | 97.47 | 3.11 | 1.96 |
| headline | random | 98.21 | 2.27 | 1.31 | 99.83 | 97.36 | 2.94 | 2.34 |
| headline | grouped | 98.06 | 2.58 | 1.30 | 99.79 | 97.44 | 3.02 | 2.11 |

**Failed installs.** More than half of the malicious packages (4,035 of 7,127) are failed installs as defined in Section 3. They are slightly easier to detect: at the default threshold the random forest flags 97.84% of them against 96.73% of completed installs (Table 3a). Training on them appears to make the model suspicious of quiet packages: benign packages with no installed dependencies are flagged at 1.79%, more than twice the 0.76% rate for benign packages that installed dependencies. Excluding failed installs from training seems to fix this, reducing those rates to 0.24% and 0.53%, although detection of completed installs also falls, to 94.17%. But compared at the same false-positive rate (Table 3b) the two training choices differ by less than one point for both models. For the random forest, they catch 92.13% vs 92.97% of completed-install malware at 0.25% FPR, and 96.23% vs 96.59% at 1%. The apparent improvement was almost entirely a shift in where the default threshold falls, not a better detector. This is a concrete instance of why detectors should be compared at fixed operating points.

**Table 3b. Completed-install malware caught at fixed false-positive rates (mean of 3 seeds, %). pAUC is the standardised partial AUC.**

| Model | Training | pAUC (FPR ≤ 1%) | @0.25% | @0.5% | @1% |
|---|---|---|---|---|---|
| RF | all packages | 96.61 | 92.13 | 94.84 | 96.23 |
| RF | without failed installs | 96.96 | 92.97 | 94.79 | 96.59 |
| MLP | all packages | 93.80 | 86.69 | 91.13 | 93.91 |
| MLP | without failed installs | 94.43 | 87.31 | 91.44 | 94.46 |

## 5 RQ2: Which behaviour carries the signal

**Trace tables.** System-call counts are sufficient on their own (Table 2). They match the full headline set (98.04% accuracy), and leaving them out is the only removal that costs more than half a point (96.35%). Opensnoop alone reaches 93.81%, TCP 89.70%, Filetop 86.31% and Pattern text 85.54%. Removing Filetop, TCP or Pattern changes accuracy by at most 0.1 points, so each is redundant given the rest. The system calls are not the only source of signal, however: the other tables together still reach 96.35%. Our single-table results also differ from the dataset paper's random forest, which reports 88.51% for SysCall and 94.62% for Pattern. That model uses fewer, depth-limited trees and a different feature selection and split; we have not investigated which of these explains the gap.

**Table 2. Random forest, headline features, family-grouped split (mean of 3 seeds, %).**

| Configuration | Accuracy | TPR | FPR | AUC |
|---|---|---|---|---|
| all tables | 98.04 | 97.38 | 1.31 | 99.79 |
| only SysCall | 98.04 | 97.53 | 1.44 | 99.75 |
| only Opensnoop | 93.81 | 91.85 | 4.24 | 98.37 |
| only TCP | 89.70 | 86.80 | 7.40 | 96.64 |
| only Filetop | 86.31 | 86.86 | 14.23 | 94.43 |
| only Pattern | 85.54 | 80.48 | 9.42 | 92.25 |
| all but SysCall | 96.35 | 94.79 | 2.09 | 99.35 |
| all but Opensnoop | 97.75 | 96.75 | 1.25 | 99.72 |
| all but Filetop | 98.09 | 97.53 | 1.35 | 99.78 |
| all but TCP | 98.14 | 97.54 | 1.26 | 99.79 |
| all but Pattern | 98.04 | 97.66 | 1.58 | 99.80 |

**eDySec's described feature set.** The released code contains two different sets of 17 features, with eight in common. The notebook that produces the reported accuracy uses the set evaluated in Section 4.1. The explanation notebook, and the paper's Figure 9, use another, which includes read processes, home-directory access and TCP state transitions. Here we evaluate this second set, with our own models and the family-grouped evaluation, in three encodings: process names, TCP transitions and dependencies as counts, as text or per-item features with the raw dependency list, or the same without it (Table 6). System calls enter as counts in all three, so none of them includes the order of their names. None approaches the reported 98.98% detection rate: the highest is 94.46%, at a 3.79% false-positive rate, and the random forest on counts reaches 94.28% at 2.09%. The headline set beats every encoding, by 1.9–2.0 points of accuracy for the random forest and 1.9–3.3 points for the MLP. The accuracies, 94.24–96.10%, are in the same range as those of the rebuilt published model once its names are sorted (Table 8b), although the features, models and splits differ.

**Table 6. The 17 features of eDySec's explanation analysis, against the headline set (family-grouped, mean of 2 seeds, %).**

| Model | Features | Accuracy | TPR | FPR | AUC |
|---|---|---|---|---|---|
| RF | eDySec-17 as counts | 96.10 | 94.28 | 2.09 | 99.17 |
| RF | eDySec-17 as text, raw dependencies | 96.02 | 94.25 | 2.22 | 99.35 |
| RF | eDySec-17 as text, no dependencies | 96.05 | 94.22 | 2.12 | 99.34 |
| RF | headline set | 97.99 | 97.35 | 1.38 | 99.79 |
| MLP | eDySec-17 as counts | 94.24 | 93.02 | 4.54 | 98.15 |
| MLP | eDySec-17 as text, raw dependencies | 95.64 | 94.18 | 2.90 | 99.13 |
| MLP | eDySec-17 as text, no dependencies | 95.34 | 94.46 | 3.79 | 98.95 |
| MLP | headline set | 97.52 | 97.25 | 2.20 | 99.57 |

**Direction of the signal.** The classes differ in both directions. Completed-install malware makes fewer system calls than benign packages (median 8,296 against 10,414), fewer network operations (41 against 115) and fewer process operations (41 against 63). It also opens more file paths (32,494 against 11,077), including more under home directories (2,858 against 675). The quieter side matters for evasion (Section 7), because an attacker can always add activity.

## 6 RQ3: Base rates

Table 4 converts detection and false-positive rates into the share of alerts that would be true at three malware prevalences. Precision uses the detection rate on completed-install malware, the population closest to working malware.

**Table 4. Share of true alerts at realistic base rates (mean of 3 seeds, %; 95% intervals in brackets).**

| Detector | Operating point | TPR (completed) | FPR [95% CI] | 1% malware | 0.1% | 0.01% |
|---|---|---|---|---|---|---|
| eDySec, as reported | — | 98.98 (all) | 0.56 | 64.1 | 15.0 | 1.7 |
| RF | default threshold | 96.73 | 1.33 [1.09–1.62] | 42.3 | 6.8 | 0.7 |
| RF | FPR fixed at 1% | 96.23 | 0.98 [0.78–1.24] | 49.7 | 8.9 | 1.0 |
| RF | FPR fixed at 0.5% | 94.84 | 0.48 [0.34–0.66] | 66.6 | 16.5 | 1.9 |
| RF | FPR fixed at 0.25% | 92.13 | 0.22 [0.14–0.36] | 80.9 | 29.6 | 4.0 |
| MLP | default threshold | 96.26 | 2.15 [1.84–2.52] | 31.1 | 4.3 | 0.4 |
| MLP | FPR fixed at 1% | 93.91 | 0.99 [0.79–1.25] | 48.8 | 8.6 | 0.9 |
| MLP | FPR fixed at 0.5% | 91.13 | 0.49 [0.35–0.68] | 65.3 | 15.7 | 1.8 |
| MLP | FPR fixed at 0.25% | 86.69 | 0.24 [0.15–0.38] | 78.6 | 26.7 | 3.5 |

At a 1-in-1,000 base rate the random forest at its default threshold produces about fourteen false alarms per true one (6.8% precision). Fixing the threshold at a 0.25% false-positive rate raises precision more than fourfold, to 29.6%, while still catching 92.13% of completed-install malware, yet most alerts remain false. Even eDySec's reported figures, which Section 4.1 indicates are inflated by name order, would give 15.0% precision at this rate. The intervals show a second problem: with 7,143 benign packages, a false-positive rate of 0.22% has an interval of 0.14–0.36%. Even a detector with no false alarms at all on this dataset would have a Wilson upper bound of 0.054%, so QUT-DV25 is too small to show that any detector meets the 0.01% level.

Choosing the operating point changes the deployment picture far more than any training choice tested here (compare Table 3b). We therefore suggest reporting detection results on this dataset as detection rates at fixed, low false-positive rates, with intervals, rather than as accuracy at a default threshold.

## 7 RQ4: Evasion by mimicry

**Attack.** For each completed-install malicious package we pick a random benign package from the training fold and change a group of the malicious package's numeric features toward the benign one. In *add* mode, each feature becomes the larger of the two values, modelling an attacker who pads the package with harmless extra activity; the malicious activity is unchanged. In *replace* mode, the features are copied outright, an upper bound. As a control for *replace*, the same features are copied from another completed-install *malicious* package, which also mixes values from two packages but does not make them look benign. Pattern text is never changed. Models are trained on unmodified data and the threshold is fixed on unmodified benign scores.

**Table 5a. Completed-install malware caught at a 1% false-positive rate (mean of 3 seeds, %).**

| Features imitated | RF add | RF replace | RF control | MLP add | MLP replace | MLP control |
|---|---|---|---|---|---|---|
| none | 96.2 | | | 93.9 | | |
| process (SysCall) | 95.9 | 95.8 | 95.9 | 94.5 | 92.4 | 86.8 |
| network (SysCall network + TCP) | 91.2 | 90.3 | 94.8 | 88.3 | 84.1 | 93.4 |
| Filetop | 92.3 | 92.3 | 96.2 | 86.0 | 83.3 | 92.5 |
| Opensnoop | 96.0 | 88.4 | 96.1 | 92.8 | 80.3 | 93.5 |
| all SysCall | 55.8 | 48.5 | 91.1 | 73.1 | 65.4 | 91.0 |
| SysCall + TCP | 52.0 | 43.1 | 91.6 | 66.5 | 49.0 | 91.3 |
| SysCall + TCP + Filetop | 46.5 | 37.4 | 92.1 | 59.0 | 32.0 | 92.4 |
| all numeric | 44.4 | 3.2 | 94.7 | 57.7 | 3.8 | 94.5 |

**Results.** Imitating any single small group in add mode costs the random forest at most about 5 points of detection and the MLP at most about 8, but padding the system-call counts alone drops the random forest from 96.2% to 55.8% and the MLP from 93.9% to 73.1%. Padding every numeric feature drops them to 44.4% and 57.7%. Copying all counts from a benign package defeats both models (3.2% and 3.8%). The control stays between 91.1% and 96.2% for the random forest and between 86.8% and 94.5% for the MLP, so most of the drop comes from looking benign rather than from mixing values across packages. The exception is the smallest attack, process operations, where the control costs the MLP more than the attack does. At the stricter 0.25% false-positive rate the add attack on all numeric features leaves 26.1% detection for the random forest (from 92.1%) and 42.5% for the MLP (from 86.7%). Part of the loss at that threshold is due to mixing: the all-SysCall control alone costs the random forest 11.5 points.

**Cost.** The add attack requires little extra activity (Table 5b). Taking each feature separately, the median package needs 3,554 extra system calls, 61 extra network operations and 28 extra process operations, and 56% of packages need no extra reads at all. Because the attack only raises counts, it would not require removing anything the payload does. We did not measure the run time of this padding.

**Table 5b. Extra activity required by the all-numeric add attack (random forest, seed 0).**

| Feature | Median before | Median after | Median extra | Packages that must add (%) |
|---|---|---|---|---|
| Total system calls | 8,296 | 16,693 | 3,554 | 63 |
| Network operations | 41 | 115 | 61 | 76 |
| Process-management operations | 41 | 75 | 28 | 71 |
| Total reads | 970,046 | 1,538,851 | 0 | 44 |
| Total TCP entries | 504 | 940 | 147 | 59 |

The pattern fits the direction of the signal: padding works on system calls, where malware is quieter than benign software, and barely matters on Opensnoop, where malware is already more active. An evasion test that only reduced activity would move system-call counts further from the benign class and could wrongly suggest robustness. Under the add attack, excess activity such as access to home and root directories stays visible, because hiding it would mean changing what the malware does. Whether a detector built on those features would resist evasion is left to future work.

## 8 Robustness: install date

The resolved dependency versions recorded by QUT-DV25 allow some packages to be dated. We use five common dependencies that had new releases in December 2024. Packages that resolved to the preceding versions are dated early (1,966 benign and 162 malicious), and packages that resolved to the December releases are dated late (184 malicious, no benign). A further 10 malicious packages show both, and 11,948 cannot be dated (Table 7). Because install date and label are confounded for the late group, a detector could in principle learn the environment rather than the behaviour.

Behaviour does differ between early and late malware: a classifier separates them with AUC 0.954 ± 0.003 (mean and standard deviation over seeds), against 0.493 ± 0.032 with shuffled labels (Table 7a). However, we find no sign that the detector benefits from this. Early benign packages are separated from early malware (AUC 0.992) better than from late malware (0.969; Table 7b), and early malware is flagged more often than late malware (87.24% vs 82.97%; Table 7c). If install date were helping, the late group should be the easier one. The one exception among the individual tables is TCP, which separates early benign from late malware better than from early malware (0.897 vs 0.838; Table 7b), which suggests that network behaviour may partly encode the collection period. Since removing TCP does not reduce the headline detector's accuracy (Table 2), this is unlikely to affect our main results, but TCP-only results on QUT-DV25 should be read with caution.

## 9 Discussion and recommendations

High accuracy on QUT-DV25 is an incomplete description of a detector. Behavioural features do separate the classes on this dataset after the artefacts we identified are removed, but (i) part of a published 99% result comes from the order in which names were written to the files, (ii) at default thresholds most alerts would be false when malware is rare, and (iii) much of the separation rests on activity counts that an attacker can raise. For future work on this and similar datasets we recommend:

1. **Remove collection artefacts before modelling.** Exclude names, archive formats and dependency fields whose distribution reflects the collection process. Treat the system-call lists as sets: sort the names or encode their presence, and do not use word pairs. Report a single-feature rule baseline so readers can see what a shortcut would score.
2. **Report detection at fixed low false-positive rates, with intervals.** Default-threshold results can show an improvement that vanishes once the false-positive rate is fixed (Section 4), and they hide how few alerts would be true (Section 6). Report the benign sample size, which limits the rates that can be supported.
3. **Report precision at realistic prevalence.** The true rate on PyPI is uncertain, so report a range and state it.
4. **Separate failed installs.** Report results for packages that completed installation, since failed installs are slightly easier to detect and make up more than half of the malicious class.
5. **Evaluate against an adaptive attacker, with a control.** Test the direction of perturbation that moves malware toward the benign class, not away from it.

## 10 Limitations

All results are on one dataset. The artefacts suggest that benign and malicious packages were installed by different routes, for example from the registry and from local archives. We removed the columns where this is visible, but we cannot rule out that the behavioural traces also carry it. The split into completed and failed installs is inferred (Section 3). Our base-rate analysis assumes QUT-DV25's benign packages are representative of new PyPI releases; if typical uploads are quieter or noisier, the false-positive rate on the registry will differ. Some benign labels are also wrong: empiDySec (2026) reports six packages labelled benign that turned out to be malicious. We kept the released labels. At our strictest threshold only about 16 benign packages are flagged, so even a few such errors could matter there. The mimicry attack edits feature values rather than re-running modified packages in the sandbox, so it does not account for side effects of the added activity; it is a feature-space estimate of how easy evasion is, not a working exploit. The origin of the collection artefacts is inferred from the released data and has not been confirmed by the dataset authors; our findings are measured directly on the release and do not depend on the explanation. Install dates can be inferred for only 16% of packages. Our version of eDySec's model is a port from Keras to PyTorch, and its input table was rebuilt from the public tables by matching the values printed in the notebook; we did not run the original code. Only one run per variant uses the full 200 epochs, and the repeated runs use 30. We tested the effect of name order on this one model, not on the other architectures eDySec evaluates. The released tables carry no upload dates, and we did not obtain them elsewhere, so we have no time-aware split (Pendlebury et al., 2019); empiDySec (2026) reports one based on publication month.

## 11 Conclusion

On QUT-DV25, runtime behaviour does distinguish malicious from benign packages, and a simple random forest reaches 98% accuracy without the artefacts we identified. Not every published figure survives the same treatment: sorting the names in the system-call lists, which keeps every recorded call, lowers our rebuild of a 99% detector to about 96%. Even a clean 98% says little about deployment. If 1 in 1,000 packages or fewer is malicious, most alerts would be false even at the strictest threshold tested, and padding a package's system-call counts to benign levels cuts random-forest detection from 96.2% to 55.8%. None of these problems is visible in accuracy on a balanced split. We hope the released scripts make the stricter evaluation easy to adopt.

## Reproducibility

Code, tests and the scripts that produce every table are available at https://github.com/Joebasshd/pypi-behaviour-audit. Each table is produced by one command (`python experiments/tableN_*.py`), with fixed seeds and a pinned environment (`requirements-lock.txt`); Tables 1–7 take about an hour on a laptop. Table 8 also needs PyTorch and took roughly 80 minutes of computing time. The dataset is available from its authors at https://doi.org/10.7910/DVN/LBMXJY and is not redistributed.

## References

Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L. and Rieck, K. (2022) 'Dos and don'ts of machine learning in computer security', *31st USENIX Security Symposium*, pp. 3971–3988.

Axelsson, S. (2000) 'The base-rate fallacy and the difficulty of intrusion detection', *ACM Transactions on Information and System Security*, 3(3), pp. 186–205.

empiDySec (2026) *Replication package for 'Detecting malicious PyPI packages from execution traces: An empirical study'*. Available at: https://github.com/tanzirmehedi/empiDySec (Accessed: 12 December 2026).

Ladisa, P., Plate, H., Martinez, M. and Barais, O. (2023) 'SoK: Taxonomy of attacks on open-source software supply chains', *2023 IEEE Symposium on Security and Privacy (SP)*, pp. 1509–1526.

Mehedi, S.T., Jurdak, R., Islam, C. and Ramachandran, G.S. (2025) 'QUT-DV25: A dataset for dynamic analysis of next-gen software supply chain attacks', *Advances in Neural Information Processing Systems 38 (NeurIPS 2025), Datasets and Benchmarks Track*.

Mehedi, S.T., Jurdak, R., Islam, C., Mahi, A.B.S. and Ramachandran, G. (2026) 'eDySec: A deep learning-based explainable dynamic analysis framework for detecting malicious packages in PyPI ecosystem', arXiv:2604.26219 [cs.CR]. Available at: https://arxiv.org/abs/2604.26219.

Moufid, H., El Ghazouani, M. and El Kiram, M.A. (2026) 'Metadata compressibility and evaluation bias in malicious package detection for NPM and PyPI', *Journal of Cybersecurity and Privacy*, 6(5), 160. https://doi.org/10.3390/jcp6050160.

Ohm, M., Plate, H., Sykosch, A. and Meier, M. (2020) 'Backstabber's knife collection: A review of open source software supply chain attacks', *Detection of Intrusions and Malware, and Vulnerability Assessment (DIMVA 2020)*, pp. 23–43.

Pendlebury, F., Pierazzi, F., Jordaney, R., Kinder, J. and Cavallaro, L. (2019) 'TESSERACT: Eliminating experimental bias in malware classification across space and time', *28th USENIX Security Symposium*, pp. 729–746.

Vu, D.-L., Newman, Z. and Meyers, J.S. (2023) 'Bad snakes: Understanding and improving Python Package Index malware scanning', *Proceedings of the 45th International Conference on Software Engineering (ICSE 2023)*, pp. 499–511.
