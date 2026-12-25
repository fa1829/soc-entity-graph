"""Exports of incidents and the alert-entity graph to other tools."""

from __future__ import annotations

import html
import json

import networkx as nx

from ..correlate import Result
from ..graph import alert_node, build_graph
from ..model import Alert


def _incident_edges(alerts: list[Alert], result: Result):
    for inc in result.incidents:
        for l in inc.links:
            yield inc, alerts[l.a], alerts[l.b], l


# ------------------------------------------------------------------ GraphML

def to_graphml(alerts: list[Alert], result: Result, path: str) -> None:
    g = build_graph(alerts)
    for i, a in enumerate(alerts):
        g.nodes[alert_node(a)]["incident"] = result.incidents[result.assignment[i]].id
    nx.write_graphml(g, path)


# --------------------------------------------------------- BloodHound OpenGraph

def to_opengraph(alerts: list[Alert], result: Result, source_kind: str = "SOCEntityGraph") -> dict:
    """BloodHound OpenGraph JSON: {"metadata": ..., "graph": {"nodes": [], "edges": []}}.

    Node kinds are prefixed (SEG...) so they cannot clash with built-in AD or
    Azure kinds. Edges: SEGHasEntity (alert -> entity) and SEGCorrelated
    (alert -> alert, the accepted explanation links).
    """
    g = build_graph(alerts)
    pos = {alert_node(a): k for k, a in enumerate(alerts)}
    nodes, edges = [], []
    for n, d in g.nodes(data=True):
        if d["kind"] == "alert":
            i = pos[n]
            nodes.append({"id": n, "kinds": ["SEGAlert"], "properties": {
                "name": d["title"] or d["alert_id"], "tenant": d["tenant"], "time": d["time"],
                "severity": d["severity"], "incident": result.incidents[result.assignment[i]].id}})
        else:
            kind = "SEG" + "".join(p.capitalize() for p in d["etype"].split("_"))
            nodes.append({"id": n, "kinds": [kind, "SEGEntity"], "properties": {
                "name": d["value"], "tenant": d["tenant"]}})
    for u, v, d in g.edges(data=True):
        a, e = (u, v) if g.nodes[u]["kind"] == "alert" else (v, u)
        edges.append({"start": {"value": a}, "end": {"value": e}, "kind": "SEGHasEntity",
                      "properties": {"role": d.get("role", ""), "source_field": d.get("source_field", "")}})
    for inc, x, y, l in _incident_edges(alerts, result):
        edges.append({"start": {"value": alert_node(x)}, "end": {"value": alert_node(y)},
                      "kind": "SEGCorrelated", "properties": {
                          "incident": inc.id, "entity": l.entity.node_id(),
                          "gap_minutes": round(l.gap_seconds / 60, 1)}})
    return {"metadata": {"source_kind": source_kind}, "graph": {"nodes": nodes, "edges": edges}}


# --------------------------------------------------------------------- Cypher

def _cy(s: str) -> str:
    return "'" + str(s).replace("\\", "\\\\").replace("'", "\\'") + "'"


def to_cypher(alerts: list[Alert], result: Result) -> str:
    g = build_graph(alerts)
    lines = ["// soc-entity-graph export: run in Neo4j Browser or cypher-shell",
             "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Alert) REQUIRE n.key IS UNIQUE;",
             "CREATE CONSTRAINT IF NOT EXISTS FOR (n:Entity) REQUIRE n.key IS UNIQUE;"]
    for n, d in g.nodes(data=True):
        if d["kind"] == "alert":
            lines.append(f"MERGE (n:Alert {{key:{_cy(n)}}}) SET n.id={_cy(d['alert_id'])}, "
                         f"n.tenant={_cy(d['tenant'])}, n.time=datetime({_cy(d['time'])}), n.title={_cy(d['title'])};")
        else:
            lines.append(f"MERGE (n:Entity {{key:{_cy(n)}}}) SET n.type={_cy(d['etype'])}, "
                         f"n.value={_cy(d['value'])}, n.tenant={_cy(d['tenant'])};")
    for u, v, _ in g.edges(data=True):
        a, e = (u, v) if g.nodes[u]["kind"] == "alert" else (v, u)
        lines.append(f"MATCH (a:Alert {{key:{_cy(a)}}}), (e:Entity {{key:{_cy(e)}}}) MERGE (a)-[:HAS_ENTITY]->(e);")
    for inc, x, y, l in _incident_edges(alerts, result):
        lines.append(f"MATCH (a:Alert {{key:{_cy(alert_node(x))}}}), (b:Alert {{key:{_cy(alert_node(y))}}}) "
                     f"MERGE (a)-[:CORRELATED {{incident:{_cy(inc.id)}, entity:{_cy(l.entity.node_id())}, "
                     f"gap_minutes:{round(l.gap_seconds / 60, 1)}}}]->(b);")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------ KQL

def _kq(s: str) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def to_kql(alerts: list[Alert], result: Result, max_rows: int = 2000) -> str:
    """A self-contained KQL query: datatables plus make-graph and graph-match.

    Paste into Microsoft Sentinel / Defender advanced hunting or Azure Data
    Explorer. For production use, replace the datatables with your own
    AlertEvidence / SecurityAlert tables; the graph part stays the same.
    """
    g = build_graph(alerts)
    nodes, edges = [], []
    for n, d in g.nodes(data=True):
        label = "alert" if d["kind"] == "alert" else d["etype"]
        name = d.get("title") or d.get("value") or ""
        nodes.append(f"  {_kq(n)}, {_kq(label)}, {_kq(name)}, {_kq(d['tenant'])}")
    for u, v, _ in g.edges(data=True):
        a, e = (u, v) if g.nodes[u]["kind"] == "alert" else (v, u)
        edges.append(f"  {_kq(a)}, {_kq(e)}, \"has_entity\"")
    for inc, x, y, l in _incident_edges(alerts, result):
        edges.append(f"  {_kq(alert_node(x))}, {_kq(alert_node(y))}, \"correlated\"")
    truncated = len(nodes) > max_rows or len(edges) > max_rows
    nodes, edges = nodes[:max_rows], edges[:max_rows]
    q = ["// soc-entity-graph export (KQL graph semantics)"]
    if truncated:
        q.append(f"// truncated to {max_rows} rows per table")
    q += ["let Nodes = datatable(NodeId:string, Label:string, Name:string, Tenant:string) [",
          ",\n".join(nodes), "];",
          "let Edges = datatable(Source:string, Target:string, Rel:string) [",
          ",\n".join(edges), "];",
          "// Alerts that share an entity, with the entity between them",
          "Edges",
          "| make-graph Source --> Target with Nodes on NodeId",
          "| graph-match (a)-[e1]->(x)<-[e2]-(b)",
          "    where a.Label == \"alert\" and b.Label == \"alert\" and a.NodeId < b.NodeId",
          "      and e1.Rel == \"has_entity\" and e2.Rel == \"has_entity\"",
          "    project AlertA = a.Name, AlertB = b.Name, SharedType = x.Label, Shared = x.Name, Tenant = a.Tenant",
          "| summarize Pairs = count() by SharedType, Shared, Tenant",
          "| order by Pairs desc"]
    return "\n".join(q) + "\n"


# ----------------------------------------------------------------------- HTML

def to_html(alerts: list[Alert], result: Result, title: str = "soc-entity-graph incidents",
            max_incidents: int = 50) -> str:
    """One self-contained page: incident list and a force-directed graph (d3 from cdnjs)."""
    g = build_graph(alerts)
    keep = {i for inc in result.incidents[:max_incidents] if len(inc.alert_idx) > 1 for i in inc.alert_idx}
    nodes, links, ids = [], [], {}
    for i in sorted(keep):
        a = alerts[i]
        n = alert_node(a)
        ids[n] = len(nodes)
        nodes.append({"id": n, "label": a.title, "kind": "alert",
                      "group": result.incidents[result.assignment[i]].id})
        for e in g.neighbors(n):
            if e not in ids:
                d = g.nodes[e]
                ids[e] = len(nodes)
                nodes.append({"id": e, "label": f"{d['etype']}: {d['value']}", "kind": "entity",
                              "group": d["etype"]})
            links.append({"source": ids[n], "target": ids[e]})
    rows = []
    for inc in result.incidents:
        if len(inc.alert_idx) < 2:
            continue
        first = alerts[inc.alert_idx[0]]
        shared = ", ".join(f"{k.type.value}:{k.value}" for k, _ in
                           sorted(inc.shared_entities.items(), key=lambda kv: -kv[1])[:4])
        rows.append(f"<tr><td>{inc.id}</td><td>{html.escape(inc.tenant)}</td><td>{len(inc.alert_idx)}</td>"
                    f"<td>{html.escape(first.time.isoformat())}</td><td>{html.escape(shared)}</td></tr>")
    # Escape "<" so a value such as "</script>" cannot end the script block.
    data = json.dumps({"nodes": nodes, "links": links}).replace("<", "\\u003c")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/d3/7.9.0/d3.min.js"></script>
<style>
body{{font:14px system-ui,sans-serif;margin:24px;color:#1d2433}}
h1{{font-size:20px}} table{{border-collapse:collapse;margin:12px 0}}
td,th{{border:1px solid #d5d9e0;padding:4px 8px;text-align:left}} th{{background:#f1f3f6}}
svg{{border:1px solid #d5d9e0;width:100%;height:620px}}
</style></head><body>
<h1>{html.escape(title)}</h1>
<p>{len(alerts)} alerts, {len(result.incidents)} incidents ({sum(1 for i in result.incidents if len(i.alert_idx) > 1)} with more than one alert). Circles are alerts, squares are entities.</p>
<svg id="g"></svg>
<table><tr><th>Incident</th><th>Tenant</th><th>Alerts</th><th>First seen</th><th>Most shared entities</th></tr>
{''.join(rows)}</table>
<script>
const data = {data};
const svg = d3.select('#g'), w = svg.node().clientWidth, h = 620;
const color = d3.scaleOrdinal(d3.schemeTableau10);
const sim = d3.forceSimulation(data.nodes).force('link', d3.forceLink(data.links).distance(40))
  .force('charge', d3.forceManyBody().strength(-60)).force('center', d3.forceCenter(w/2, h/2));
const link = svg.append('g').attr('stroke','#aab').selectAll('line').data(data.links).join('line');
const node = svg.append('g').selectAll('path').data(data.nodes).join('path')
  .attr('d', d => d3.symbol(d.kind === 'alert' ? d3.symbolCircle : d3.symbolSquare, d.kind === 'alert' ? 120 : 60)())
  .attr('fill', d => color(d.group)).call(d3.drag()
    .on('start', (e,d) => {{ if (!e.active) sim.alphaTarget(.3).restart(); d.fx=d.x; d.fy=d.y; }})
    .on('drag', (e,d) => {{ d.fx=e.x; d.fy=e.y; }})
    .on('end', (e,d) => {{ if (!e.active) sim.alphaTarget(0); d.fx=null; d.fy=null; }}));
node.append('title').text(d => d.label + ' (' + d.group + ')');
sim.on('tick', () => {{
  link.attr('x1', d => d.source.x).attr('y1', d => d.source.y).attr('x2', d => d.target.x).attr('y2', d => d.target.y);
  node.attr('transform', d => `translate(${{d.x}},${{d.y}})`);
}});
</script></body></html>
"""
