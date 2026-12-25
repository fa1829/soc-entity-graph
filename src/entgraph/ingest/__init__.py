"""Loaders. Every loader returns a list of model.Alert."""

from __future__ import annotations

import csv
import json
import os

from ..model import Alert, EntityRef, EntityType, parse_time
from .graph_security import from_graph_alert, load_graph_alerts

__all__ = ["load", "load_native", "load_graph_alerts", "load_ait_ads_csv", "from_graph_alert"]


def _read_json_any(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    text = text.strip()
    if not text:
        return []
    if text[0] == "[" or text[0] == "{":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return data.get("value") or data.get("alerts") or [data]
            return data
        except json.JSONDecodeError:
            pass
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def from_native(d: dict) -> Alert:
    """Native format: the simplest way to bring alerts from any SIEM.

    {"id": "...", "tenant": "...", "time": "ISO 8601", "title": "...",
     "severity": "...", "source": "...", "techniques": ["T1078"],
     "entities": [{"type": "account", "value": "alice@contoso.com", "role": "compromised"}],
     "label": "optional ground-truth group"}
    """
    ents = []
    for e in d.get("entities") or []:
        try:
            et = EntityType(e["type"])
        except ValueError:
            et = EntityType.OTHER
        ents.append(EntityRef(et, str(e["value"]), role=e.get("role", "related"),
                              source_field=e.get("source_field", f"entities.{e['type']}")))
    return Alert(
        id=str(d["id"]), tenant=str(d.get("tenant") or "default"), time=parse_time(d["time"]),
        title=d.get("title", ""), severity=d.get("severity", "unknown"), source=d.get("source", "unknown"),
        tactics=list(d.get("tactics") or []), techniques=list(d.get("techniques") or []),
        entities=ents, label=d.get("label"), raw=d,
    )


def load_native(path: str) -> list[Alert]:
    return [from_native(d) for d in _read_json_any(path)]


def load_ait_ads_csv(path: str, scenario: str | None = None) -> list[Alert]:
    """Load one AIT Alert Data Set scenario CSV (alerts_csv/<scenario>_alerts.txt).

    The column layout follows the header published in the AIT-ADS repository:
    time,name,ip,host,short,time_label,event_label. The scenario becomes the
    tenant, so scenarios are never joined. Ground truth is the attack-phase
    time label; alerts labelled false_positive (or '-') each form their own
    group. This loader has been written against the published header only;
    check a few rows of the real files before reporting results on them.
    """
    scenario = scenario or os.path.basename(path).split("_", 1)[0]
    alerts = []
    with open(path, encoding="utf-8", newline="") as fh:
        for n, row in enumerate(csv.DictReader(fh)):
            t = row.get("time", "")
            try:
                when = parse_time(float(t))
            except ValueError:
                when = parse_time(t)
            label = (row.get("time_label") or "-").strip()
            truth = f"{scenario}:{label}" if label not in ("-", "", "false_positive") else f"{scenario}:fp:{n}"
            ents = []
            if row.get("ip"):
                ents.append(EntityRef(EntityType.IP, row["ip"], source_field="ip"))
            if row.get("host"):
                ents.append(EntityRef(EntityType.HOST, row["host"], source_field="host"))
            alerts.append(Alert(id=f"{scenario}-{n}", tenant=scenario, time=when,
                                title=row.get("name", ""), source=row.get("short", ""),
                                entities=ents, label=truth, raw=dict(row)))
    return alerts


def load(path: str, fmt: str = "auto") -> list[Alert]:
    if fmt == "auto":
        if path.endswith(".txt") or path.endswith(".csv"):
            fmt = "ait-ads"
        else:
            items = _read_json_any(path)
            fmt = "graph" if items and "evidence" in items[0] else "native"
            if fmt == "graph":
                return [from_graph_alert(a) for a in items]
            return [from_native(d) for d in items]
    if fmt == "graph":
        return load_graph_alerts(path)
    if fmt == "native":
        return load_native(path)
    if fmt == "ait-ads":
        return load_ait_ads_csv(path)
    raise ValueError(f"unknown format {fmt!r}")
