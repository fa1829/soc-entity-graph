"""Local web interface: `entgraph serve alerts.json`.

A small standard-library HTTP server bound to 127.0.0.1. It loads the alerts
once, correlates them, and serves one page plus a JSON API. Settings changed
in the page (window scale, hub threshold, size cap, tenant isolation) re-run
the correlation in place. d3 is bundled, so the page works offline and no
alert data leaves the machine.
"""

from __future__ import annotations

import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlparse

from . import metrics
from .config import Settings, TypeRule
from .context import context_pack
from .correlate import correlate, shared_entity_components, time_only
from .graph import alert_node
from .model import Alert


class App:
    def __init__(self, alerts: list[Alert], settings: Settings | None = None, source: str = ""):
        self.alerts = alerts
        self.base = settings or Settings()
        self.source = source
        self.lock = threading.Lock()
        self.params = {"window_scale": 1.0, "hub_max_alerts": self.base.hub_max_alerts,
                       "max_incident_alerts": self.base.max_incident_alerts,
                       "tenant_isolation": self.base.tenant_isolation}
        self.labelled = bool(alerts) and all(a.label for a in alerts)
        self._run()

    # ------------------------------------------------------------ settings
    def _settings(self) -> Settings:
        s = copy.deepcopy(self.base)
        k = float(self.params["window_scale"])
        s.rules = {t: TypeRule(r.window_hours * k, r.priority, r.enabled) for t, r in self.base.rules.items()}
        s.hub_max_alerts = int(self.params["hub_max_alerts"])
        s.max_incident_alerts = int(self.params["max_incident_alerts"])
        s.tenant_isolation = bool(self.params["tenant_isolation"])
        return s

    def _run(self) -> None:
        self.settings = self._settings()
        self.result = correlate(self.alerts, self.settings)

    def update(self, body: dict) -> dict:
        with self.lock:
            for key, cast, lo, hi in (("window_scale", float, 0.05, 20), ("hub_max_alerts", int, 2, 100000),
                                      ("max_incident_alerts", int, 2, 100000)):
                if key in body:
                    self.params[key] = min(hi, max(lo, cast(body[key])))
            if "tenant_isolation" in body:
                self.params["tenant_isolation"] = bool(body["tenant_isolation"])
            self._run()
        return self.summary()

    # ----------------------------------------------------------------- API
    def summary(self) -> dict:
        r = self.result
        multi = [i for i in r.incidents if len(i.alert_idx) > 1]
        out = {
            "source": self.source,
            "alerts": len(self.alerts),
            "tenants": sorted({a.tenant for a in self.alerts}),
            "incidents": len(r.incidents),
            "multi_alert_incidents": len(multi),
            "alerts_in_multi": sum(len(i.alert_idx) for i in multi),
            "largest_incident": max((len(i.alert_idx) for i in r.incidents), default=0),
            "suppressed_hubs": len(r.suppressed_hubs),
            "refused_merges": r.refused_merges,
            "candidate_links": r.candidate_links,
            "params": self.params,
            "windows": {t.value: round(x.window_hours, 2) for t, x in self.settings.rules.items() if x.enabled},
            "labelled": self.labelled,
        }
        if self.labelled:
            truth = [a.label for a in self.alerts]
            tenants = [a.tenant for a in self.alerts]
            out["metrics"] = {
                "ours": metrics.summary(truth, r.assignment, tenants),
                "time_only": metrics.summary(truth, time_only(self.alerts), tenants),
                "any_shared_entity": metrics.summary(truth, shared_entity_components(self.alerts), tenants),
            }
        return out

    def incidents(self, tenant: str | None, min_alerts: int) -> list[dict]:
        out = []
        for inc in self.result.incidents:
            if len(inc.alert_idx) < min_alerts:
                continue
            if tenant and tenant not in inc.tenant.split(","):
                continue
            al = [self.alerts[i] for i in inc.alert_idx]
            sev = {"high": 3, "medium": 2, "low": 1}
            labels = {a.label for a in al if a.label}
            out.append({
                "id": inc.id, "tenant": inc.tenant, "alerts": len(al),
                "first_seen": al[0].time.isoformat(), "last_seen": al[-1].time.isoformat(),
                "max_severity": max((a.severity for a in al), key=lambda s: sev.get(s.lower(), 0)),
                "titles": sorted({a.title for a in al})[:4],
                "truth_groups": len(labels) if self.labelled else None,
            })
        return out

    def incident(self, inc_id: str) -> dict:
        inc = next((i for i in self.result.incidents if i.id == inc_id), None)
        if inc is None:
            raise KeyError(inc_id)
        nodes, links, seen = [], [], set()
        for i in inc.alert_idx:
            a = self.alerts[i]
            nodes.append({"id": alert_node(a), "kind": "alert", "alert_id": a.id, "tenant": a.tenant,
                          "label": a.title, "time": a.time.isoformat(), "severity": a.severity,
                          "source": a.source, "techniques": a.techniques, "truth": a.label})
            for ref in a.entities:
                k = ref.key(a.tenant if self.settings.tenant_isolation else "*")
                if not k.value:
                    continue
                nid = k.node_id()
                if nid not in seen:
                    seen.add(nid)
                    nodes.append({"id": nid, "kind": "entity", "etype": k.type.value, "label": k.value,
                                  "hub": k in self.result.suppressed_hubs,
                                  "shared": inc.shared_entities.get(k, 1)})
                links.append({"source": alert_node(a), "target": nid, "kind": "has", "role": ref.role,
                              "field": ref.source_field})
        for l in inc.links:
            links.append({"source": alert_node(self.alerts[l.a]), "target": alert_node(self.alerts[l.b]),
                          "kind": "correlated", "entity_type": l.entity.type.value, "entity": l.entity.value,
                          "gap_minutes": round(l.gap_seconds / 60, 1)})
        # dedupe has-edges (an alert can list one entity under two evidence items)
        uniq, keyset = [], set()
        for e in links:
            key = (e["source"], e["target"], e["kind"])
            if key not in keyset:
                keyset.add(key)
                uniq.append(e)
        return {"id": inc.id, "tenant": inc.tenant, "nodes": nodes, "links": uniq}

    def hubs(self) -> list[dict]:
        return sorted(({"entity": k.value, "type": k.type.value, "tenant": k.tenant, "alerts": n}
                       for k, n in self.result.suppressed_hubs.items()), key=lambda h: -h["alerts"])

    def context(self, alert_id: str, tenant: str | None) -> dict:
        return context_pack(self.alerts, self.result, alert_id, tenant)


def _asset(name: str) -> bytes:
    return resources.files("entgraph").joinpath("web", name).read_bytes()


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "entgraph"

        def log_message(self, fmt, *args):  # quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code: int = 200) -> None:
            self._send(code, json.dumps(obj).encode(), "application/json")

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path == "/":
                    return self._send(200, _asset("index.html"), "text/html; charset=utf-8")
                if u.path == "/static/d3.min.js":
                    return self._send(200, _asset("d3.min.js"), "text/javascript; charset=utf-8")
                if u.path == "/favicon.ico":
                    return self._send(204, b"", "image/x-icon")
                if u.path == "/api/summary":
                    return self._json(app.summary())
                if u.path == "/api/incidents":
                    return self._json(app.incidents(q.get("tenant") or None, int(q.get("min", 2))))
                if u.path == "/api/incident":
                    return self._json(app.incident(q["id"]))
                if u.path == "/api/hubs":
                    return self._json(app.hubs())
                if u.path == "/api/context":
                    return self._json(app.context(q["alert"], q.get("tenant") or None))
                return self._json({"error": "not found"}, 404)
            except (KeyError, ValueError) as e:
                return self._json({"error": str(e)}, 400)

        def do_POST(self):
            if urlparse(self.path).path != "/api/settings":
                return self._json({"error": "not found"}, 404)
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10_000:
                return self._json({"error": "body too large"}, 413)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
                return self._json(app.update(body))
            except (ValueError, TypeError) as e:
                return self._json({"error": str(e)}, 400)

    return Handler


def serve(app: App, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(app))
