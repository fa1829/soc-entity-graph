"""Command line: entgraph <command> ..."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .config import Settings
from .context import context_pack
from .correlate import correlate
from .evaluate import evaluate_alerts, run_synthetic, sweep, table
from .export import to_cypher, to_graphml, to_html, to_kql, to_opengraph
from .graph import build_graph, stats
from .ingest import load
from .synth import generate


def _incidents_json(alerts, res, min_alerts: int):
    out = []
    for inc in res.incidents:
        if len(inc.alert_idx) < min_alerts:
            continue
        out.append({
            "id": inc.id,
            "tenant": inc.tenant,
            "alerts": [alerts[i].id for i in inc.alert_idx],
            "titles": sorted({alerts[i].title for i in inc.alert_idx}),
            "first_seen": alerts[inc.alert_idx[0]].time.isoformat(),
            "last_seen": alerts[inc.alert_idx[-1]].time.isoformat(),
            "links": [{"from": alerts[l.a].id, "to": alerts[l.b].id, "entity": l.entity.node_id(),
                       "gap_minutes": round(l.gap_seconds / 60, 1)} for l in inc.links],
        })
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="entgraph", description="Entity-graph alert correlation for SOC triage")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--config", help="YAML settings file (see config/default.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("synth", help="write labelled synthetic alerts (Graph alerts_v2 shape)")
    s.add_argument("out"); s.add_argument("--seed", type=int, default=7)
    s.add_argument("--tenants", type=int, default=4)
    s.add_argument("--profile", default="realistic", choices=["realistic", "dense"])

    s = sub.add_parser("stats", help="graph size and most connected entities")
    s.add_argument("input"); s.add_argument("--format", default="auto")

    s = sub.add_parser("incidents", help="correlate alerts into incidents (JSON)")
    s.add_argument("input"); s.add_argument("--format", default="auto")
    s.add_argument("--min-alerts", type=int, default=2)
    s.add_argument("-o", "--out")

    s = sub.add_parser("context", help="LLM context pack for one alert")
    s.add_argument("input"); s.add_argument("alert_id"); s.add_argument("--tenant")
    s.add_argument("--format", default="auto")

    s = sub.add_parser("triage", help="LLM triage prompt for one alert, and a check of the model's answer")
    s.add_argument("input"); s.add_argument("alert_id"); s.add_argument("--tenant")
    s.add_argument("--format", default="auto")
    s.add_argument("--answer", help="check a saved model answer (JSON file) instead of printing the prompt")
    s.add_argument("--ollama", metavar="MODEL", help="send the prompt to a local Ollama model and check its answer")

    s = sub.add_parser("export", help="export to kql | opengraph | cypher | graphml | html")
    s.add_argument("input"); s.add_argument("target", choices=["kql", "opengraph", "cypher", "graphml", "html"])
    s.add_argument("-o", "--out", required=True); s.add_argument("--format", default="auto")

    s = sub.add_parser("eval", help="evaluate against baselines")
    s.add_argument("--input", help="labelled alerts; default is synthetic data over five seeds")
    s.add_argument("--format", default="auto")
    s.add_argument("--sweep", action="store_true", help="also run the window x hub grid")
    s.add_argument("--profile", default="realistic", choices=["realistic", "dense"])
    s.add_argument("-o", "--out", help="write full results as JSON")

    s = sub.add_parser("serve", help="local web interface on http://127.0.0.1:8765")
    s.add_argument("input", nargs="?", help="alerts file; default is fresh synthetic data")
    s.add_argument("--format", default="auto"); s.add_argument("--port", type=int, default=8765)
    s.add_argument("--host", default="127.0.0.1", help="keep 127.0.0.1 unless you mean to expose it")

    s = sub.add_parser("fetch", help="pull alerts_v2 from Microsoft Graph (needs app registration)")
    s.add_argument("out"); s.add_argument("--since", help="ISO time, e.g. 2026-12-01T00:00:00Z")

    a = p.parse_args(argv)
    settings = Settings.load(a.config)

    if a.cmd == "synth":
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(generate(seed=a.seed, profile=a.profile, tenants=a.tenants), fh, indent=1)
        print(f"wrote {a.out}")
        return 0

    if a.cmd == "fetch":
        from .ingest.graph_security import dump, get_token, iter_alerts
        try:
            tid, cid, sec = (os.environ[k] for k in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"))
        except KeyError:
            print("set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET", file=sys.stderr)
            return 2
        token = get_token(tid, cid, sec)
        items = list(iter_alerts(token, a.since))
        dump(items, a.out)
        print(f"wrote {len(items)} alerts to {a.out}")
        return 0

    if a.cmd == "serve":
        from .ingest import from_graph_alert
        from .server import App, serve
        if a.input:
            alerts, src = load(a.input, a.format), a.input
        else:
            alerts, src = [from_graph_alert(x) for x in generate(seed=7)["value"]], "synthetic (seed 7)"
        httpd = serve(App(alerts, settings, src), a.host, a.port)
        print(f"soc-entity-graph: {len(alerts)} alerts from {src}")
        print(f"open http://{a.host}:{a.port}  (Ctrl+C to stop)")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0

    if a.cmd == "eval":
        if a.input:
            res = evaluate_alerts(load(a.input, a.format), settings)
            print(table(res))
            full = {"results": res}
        else:
            full = run_synthetic(settings=settings, profile=a.profile)
            print(f"synthetic data ({a.profile}), seeds {full['seeds']}, alerts per run {full['alerts_per_run']}")
            print(table(full["results"]))
            if a.sweep:
                full["sweep"] = sweep(settings=settings, profile=a.profile)
                print("\nwindow_scale hub_max  f1     purity compression")
                for r in full["sweep"]:
                    print(f"{r['window_scale']:>11} {r['hub_max_alerts']:>7}  {r['f1']:.3f}  {r['purity']:.3f}  {r['compression']:.2f}")
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                json.dump(full, fh, indent=1)
        return 0

    alerts = load(a.input, a.format)

    if a.cmd == "stats":
        print(json.dumps(stats(build_graph(alerts, settings.tenant_isolation)), indent=1))
        return 0

    res = correlate(alerts, settings)

    if a.cmd == "incidents":
        data = {"alerts": len(alerts), "incidents": len(res.incidents),
                "suppressed_hubs": {k.node_id(): v for k, v in res.suppressed_hubs.items()},
                "refused_merges": res.refused_merges,
                "multi_alert_incidents": _incidents_json(alerts, res, a.min_alerts)}
        text = json.dumps(data, indent=1)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"{len(data['multi_alert_incidents'])} incidents with >= {a.min_alerts} alerts -> {a.out}")
        else:
            print(text)
        return 0

    if a.cmd == "context":
        print(json.dumps(context_pack(alerts, res, a.alert_id, a.tenant), indent=1))
        return 0

    if a.cmd == "triage":
        from .triage import ask_ollama, build_prompt, check_answer
        pack = context_pack(alerts, res, a.alert_id, a.tenant)
        prompt = build_prompt(pack)
        if a.answer:
            with open(a.answer, encoding="utf-8") as fh:
                reply = fh.read()
        elif a.ollama:
            reply = ask_ollama(prompt, a.ollama)
        else:
            print(prompt)
            return 0
        report = check_answer(pack, reply)
        try:
            parsed = json.loads(reply)
        except json.JSONDecodeError:
            parsed = reply
        print(json.dumps({"answer": parsed, "check": report}, indent=1))
        return 0 if report["ok"] else 3

    if a.cmd == "export":
        if a.target == "graphml":
            to_graphml(alerts, res, a.out)
        else:
            text = {"kql": lambda: to_kql(alerts, res),
                    "opengraph": lambda: json.dumps(to_opengraph(alerts, res), indent=1),
                    "cypher": lambda: to_cypher(alerts, res),
                    "html": lambda: to_html(alerts, res)}[a.target]()
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(text)
        print(f"wrote {a.out}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
