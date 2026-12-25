"""The alert-entity graph.

A bipartite networkx graph: alert nodes ("a:<tenant>|<id>") and entity nodes
("<tenant>|<type>|<value>"). An edge means the entity appears in the alert, and
carries the role and the alert field it came from, so every later link can be
traced back to a field in a source alert.
"""

from __future__ import annotations

from collections import defaultdict

import networkx as nx

from .model import Alert, EntityKey


def alert_node(alert: Alert) -> str:
    return f"a:{alert.tenant}|{alert.id}"


def build_graph(alerts: list[Alert], tenant_isolation: bool = True) -> nx.Graph:
    g = nx.Graph()
    for a in alerts:
        an = alert_node(a)
        g.add_node(an, kind="alert", alert_id=a.id, tenant=a.tenant, time=a.time.isoformat(),
                   title=a.title, severity=a.severity, source=a.source,
                   techniques=",".join(a.techniques), label=a.label or "")
        seen: set[str] = set()
        for ref in a.entities:
            key = ref.key(a.tenant if tenant_isolation else "*")
            if not key.value:
                continue
            en = key.node_id()
            if en not in g:
                g.add_node(en, kind="entity", tenant=key.tenant, etype=key.type.value, value=key.value)
            if en in seen:
                continue
            seen.add(en)
            g.add_edge(an, en, role=ref.role, source_field=ref.source_field)
    return g


def entity_index(alerts: list[Alert], tenant_isolation: bool = True) -> dict[EntityKey, list[int]]:
    """Map each entity key to the indexes of the alerts that contain it."""
    idx: dict[EntityKey, list[int]] = defaultdict(list)
    for i, a in enumerate(alerts):
        keys = {r.key(a.tenant if tenant_isolation else "*") for r in a.entities}
        for k in keys:
            if k.value:
                idx[k].append(i)
    return idx


def stats(g: nx.Graph) -> dict:
    alerts = [n for n, d in g.nodes(data=True) if d["kind"] == "alert"]
    ents = [n for n, d in g.nodes(data=True) if d["kind"] == "entity"]
    by_type: dict[str, int] = defaultdict(int)
    for n in ents:
        by_type[g.nodes[n]["etype"]] += 1
    top = sorted(ents, key=lambda n: g.degree(n), reverse=True)[:10]
    return {
        "alerts": len(alerts),
        "entities": len(ents),
        "edges": g.number_of_edges(),
        "entities_by_type": dict(sorted(by_type.items())),
        "most_connected_entities": [{"entity": n, "alerts": g.degree(n)} for n in top],
    }
