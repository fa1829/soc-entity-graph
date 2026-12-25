"""Grouping metrics. Pure Python, so results do not depend on a library version."""

from __future__ import annotations

from collections import Counter
from math import comb


def _contingency(truth: list, pred: list) -> tuple[Counter, Counter, Counter]:
    if len(truth) != len(pred):
        raise ValueError("truth and pred differ in length")
    return Counter(zip(truth, pred)), Counter(truth), Counter(pred)


def pairwise(truth: list, pred: list) -> dict:
    """Precision/recall/F1 over alert pairs placed in the same group."""
    cells, t, p = _contingency(truth, pred)
    tp = sum(comb(c, 2) for c in cells.values())
    pred_pairs = sum(comb(c, 2) for c in p.values())
    true_pairs = sum(comb(c, 2) for c in t.values())
    prec = tp / pred_pairs if pred_pairs else 1.0
    rec = tp / true_pairs if true_pairs else 1.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": prec, "recall": rec, "f1": f1}


def purity(truth: list, pred: list) -> float:
    cells, _, p = _contingency(truth, pred)
    best: dict = {}
    for (tl, pl), c in cells.items():
        best[pl] = max(best.get(pl, 0), c)
    return sum(best.values()) / len(truth) if truth else 1.0


def ari(truth: list, pred: list) -> float:
    cells, t, p = _contingency(truth, pred)
    n = len(truth)
    if n < 2:
        return 1.0
    idx = sum(comb(c, 2) for c in cells.values())
    a = sum(comb(c, 2) for c in t.values())
    b = sum(comb(c, 2) for c in p.values())
    expected = a * b / comb(n, 2)
    maximum = (a + b) / 2
    if maximum == expected:
        return 1.0
    return (idx - expected) / (maximum - expected)


def summary(truth: list, pred: list, tenants: list | None = None) -> dict:
    groups = Counter(pred)
    out = pairwise(truth, pred)
    out["purity"] = purity(truth, pred)
    out["ari"] = ari(truth, pred)
    out["incidents"] = len(groups)
    out["compression"] = len(pred) / len(groups) if groups else 0.0
    out["largest_incident"] = max(groups.values()) if groups else 0
    if tenants is not None:
        per: dict = {}
        for g, tn in zip(pred, tenants):
            per.setdefault(g, set()).add(tn)
        out["cross_tenant_incidents"] = sum(1 for s in per.values() if len(s) > 1)
    return out
