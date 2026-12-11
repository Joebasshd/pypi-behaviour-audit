"""Detection metrics, confidence intervals and base-rate precision."""

import numpy as np
from sklearn.metrics import confusion_matrix, roc_auc_score

METRICS = ["accuracy", "TPR", "FPR", "FNR", "AUC"]


def score(y_true, proba, threshold=0.5):
    """Accuracy, TPR, FPR, FNR, AUC and confusion counts at ``threshold``."""
    pred = (np.asarray(proba) >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, pred, labels=[0, 1]).ravel()
    return dict(accuracy=(tp + tn) / len(y_true), TPR=tp / (tp + fn), FPR=fp / (fp + tn),
                FNR=fn / (tp + fn), AUC=roc_auc_score(y_true, proba), TP=tp, TN=tn, FP=fp, FN=fn)


def wilson(k, n, z=1.96):
    """Wilson score interval for a proportion ``k / n``."""
    p = k / n
    d = 1 + z**2 / n
    centre = (p + z**2 / (2 * n)) / d
    half = z * np.sqrt(p * (1 - p) / n + z**2 / (4 * n**2)) / d
    return centre - half, centre + half


def ppv(tpr, fpr, base_rate):
    """Share of alerts that are real when ``base_rate`` of packages are malicious."""
    return tpr * base_rate / (tpr * base_rate + fpr * (1 - base_rate))


def cutoff_at_fpr(benign_scores, fpr):
    """Score cut-off that flags at most ``fpr`` of ``benign_scores`` (flag when score > cut-off)."""
    return np.quantile(benign_scores, 1 - fpr, method="higher")


def tpr_at_fpr(benign_scores, malicious_scores, fpr):
    """Share of ``malicious_scores`` flagged at the cut-off giving ``fpr`` on ``benign_scores``."""
    return (np.asarray(malicious_scores) > cutoff_at_fpr(benign_scores, fpr)).mean()
