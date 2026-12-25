"""Context packs: what an LLM triage step should see about one alert.

The pack is plain JSON. Every statement in it points to an alert id and the
alert field it came from, so a downstream checker can verify each fact the
model repeats. `evidence_count` counts independent supporting alerts (distinct
alert ids linked into the incident); it is a sufficiency signal, not a score.
"""

from __future__ import annotations

from .correlate import Result
from .model import Alert


def _alert_summary(a: Alert) -> dict:
    return {
        "alert_id": a.id,
        "time": a.time.isoformat(),
        "title": a.title,
        "severity": a.severity,
        "source": a.source,
        "techniques": a.techniques,
    }


def context_pack(alerts: list[Alert], result: Result, alert_id: str, tenant: str | None = None,
                 max_related: int = 20) -> dict:
    matches = [i for i, a in enumerate(alerts) if a.id == alert_id and (tenant is None or a.tenant == tenant)]
    if not matches:
        raise KeyError(f"alert {alert_id!r} not found")
    if len(matches) > 1:
        raise KeyError(f"alert id {alert_id!r} exists in several tenants; pass tenant")
    i = matches[0]
    a = alerts[i]
    inc = result.incidents[result.assignment[i]]

    entities = []
    for r in a.entities:
        k = r.key(a.tenant)
        if not k.value:
            continue
        entities.append({
            "type": k.type.value, "value": k.value, "role": r.role,
            "from_field": r.source_field,
            "alerts_in_incident_with_entity": inc.shared_entities.get(k, 1),
            "suppressed_as_hub": k in result.suppressed_hubs,
        })

    related = []
    for link in inc.links:
        if i not in (link.a, link.b):
            continue
        j = link.b if link.a == i else link.a
        related.append({
            **_alert_summary(alerts[j]),
            "linked_by": {"type": link.entity.type.value, "value": link.entity.value},
            "gap_minutes": round(link.gap_seconds / 60, 1),
            "link_priority": link.priority,
        })
    related.sort(key=lambda r: (-r["link_priority"], r["gap_minutes"]))

    chain = [
        {"from": alerts[l.a].id, "to": alerts[l.b].id, "entity_type": l.entity.type.value,
         "entity": l.entity.value, "gap_minutes": round(l.gap_seconds / 60, 1)}
        for l in sorted(inc.links, key=lambda l: alerts[l.a].time)
    ]

    return {
        "alert": _alert_summary(a) | {"tenant": a.tenant},
        "entities": entities,
        "incident": {
            "id": inc.id,
            "alerts": len(inc.alert_idx),
            "first_seen": alerts[inc.alert_idx[0]].time.isoformat(),
            "last_seen": alerts[inc.alert_idx[-1]].time.isoformat(),
            "techniques": sorted({t for j in inc.alert_idx for t in alerts[j].techniques}),
            "explanation_links": chain[:50],
        },
        "directly_linked_alerts": related[:max_related],
        "evidence_count": len(inc.alert_idx) - 1,
        "notes": [
            "Links come from shared entities inside per-type time windows; they show co-occurrence, not causation.",
            "Entities marked suppressed_as_hub were too common to link alerts.",
        ],
    }
