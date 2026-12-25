"""Evaluation harness: our method against baselines, ablations and a sweep."""

from __future__ import annotations

import copy
import statistics
from dataclasses import replace

from . import metrics
from .config import Settings, TypeRule
from .correlate import correlate, shared_entity_components, time_only
from .ingest import from_graph_alert
from .model import Alert
from .synth import generate


def _score(alerts: list[Alert], pred: list[int]) -> dict:
    truth = [a.label for a in alerts]
    return metrics.summary(truth, pred, [a.tenant for a in alerts])


def methods(settings: Settings) -> dict:
    def ours(s):
        return lambda al: correlate(al, s).assignment

    no_hub = copy.deepcopy(settings); no_hub.hub_max_alerts = 10**9; no_hub.never_link = set()
    no_iso = copy.deepcopy(settings); no_iso.tenant_isolation = False
    no_win = copy.deepcopy(settings)
    no_win.rules = {k: replace(r, window_hours=24 * 365) for k, r in settings.rules.items()}
    no_cap = copy.deepcopy(settings); no_cap.max_incident_alerts = 10**9
    return {
        "baseline: time only (1 h gap)": lambda al: time_only(al, 1.0),
        "baseline: any shared entity": shared_entity_components,
        "ours": ours(settings),
        "ablation: no hub suppression": ours(no_hub),
        "ablation: no tenant isolation": ours(no_iso),
        "ablation: no time windows": ours(no_win),
        "ablation: no size cap": ours(no_cap),
    }


def run_synthetic(seeds=(1, 2, 3, 4, 5), settings: Settings | None = None, **gen) -> dict:
    settings = settings or Settings()
    per_method: dict[str, list[dict]] = {}
    sizes = []
    for seed in seeds:
        alerts = [from_graph_alert(a) for a in generate(seed=seed, **gen)["value"]]
        sizes.append(len(alerts))
        for name, fn in methods(settings).items():
            per_method.setdefault(name, []).append(_score(alerts, fn(alerts)))
    agg = {}
    for name, runs in per_method.items():
        agg[name] = {}
        for k in runs[0]:
            vals = [r[k] for r in runs]
            agg[name][k] = {"mean": statistics.mean(vals),
                            "sd": statistics.stdev(vals) if len(vals) > 1 else 0.0}
    return {"seeds": list(seeds), "profile": gen.get("profile", "realistic"),
            "alerts_per_run": sizes, "results": agg}


def sweep(seeds=(1, 2, 3), settings: Settings | None = None, profile: str = "realistic") -> list[dict]:
    """Window scale x hub threshold grid, mean F1 and purity over seeds."""
    base = settings or Settings()
    data = [[from_graph_alert(a) for a in generate(seed=s, profile=profile)["value"]] for s in seeds]
    rows = []
    for scale in (0.25, 0.5, 1.0, 2.0, 4.0):
        for hub in (5, 10, 15, 25, 50):
            s = copy.deepcopy(base)
            s.rules = {k: TypeRule(r.window_hours * scale, r.priority, r.enabled) for k, r in base.rules.items()}
            s.hub_max_alerts = hub
            scores = [_score(al, correlate(al, s).assignment) for al in data]
            rows.append({"window_scale": scale, "hub_max_alerts": hub,
                         "f1": statistics.mean(x["f1"] for x in scores),
                         "purity": statistics.mean(x["purity"] for x in scores),
                         "compression": statistics.mean(x["compression"] for x in scores)})
    return rows


def evaluate_alerts(alerts: list[Alert], settings: Settings | None = None) -> dict:
    """Score all methods on labelled alerts from any loader (e.g. AIT-ADS)."""
    if any(a.label is None for a in alerts):
        raise ValueError("every alert needs a ground-truth label")
    settings = settings or Settings()
    return {name: _score(alerts, fn(alerts)) for name, fn in methods(settings).items()}


def table(results: dict) -> str:
    cols = ["precision", "recall", "f1", "purity", "ari", "compression", "largest_incident", "cross_tenant_incidents"]
    head = "| Method | " + " | ".join(cols) + " |"
    lines = [head, "|" + "---|" * (len(cols) + 1)]
    for name, r in results.items():
        cells = []
        for c in cols:
            v = r[c]
            if isinstance(v, dict):
                cells.append(f"{v['mean']:.3f} ± {v['sd']:.3f}" if c not in ("largest_incident", "cross_tenant_incidents", "compression")
                             else f"{v['mean']:.1f}")
            else:
                cells.append(f"{v:.3f}" if isinstance(v, float) else str(v))
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines)
