import json
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import networkx as nx
import pytest

from entgraph import metrics
from entgraph.cli import main
from entgraph.config import Settings
from entgraph.context import context_pack
from entgraph.correlate import correlate, shared_entity_components, time_only
from entgraph.export import to_cypher, to_graphml, to_html, to_kql, to_opengraph
from entgraph.ingest import from_graph_alert, from_native, load
from entgraph.ingest.graph_security import evidence_to_entities, fetch_alerts
from entgraph.model import Alert, EntityRef, EntityType, canonical, parse_time
from entgraph.synth import generate

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)


def mk(i, tenant="t1", minutes=0, ents=(), label=None):
    return Alert(id=str(i), tenant=tenant, time=T0 + timedelta(minutes=minutes), title=f"a{i}",
                 entities=[EntityRef(t, v) for t, v in ents], label=label)


# ------------------------------------------------------------- canonical form

@pytest.mark.parametrize("etype,raw,want", [
    (EntityType.ACCOUNT, "Alice@Contoso.com", "alice"),
    (EntityType.ACCOUNT, "CONTOSO\\Alice", "alice"),
    (EntityType.HOST, "WS-01.corp.contoso.com.", "ws-01"),
    (EntityType.HOST, "10.1.2.3", "10.1.2.3"),
    (EntityType.IP, "2001:0db8:0000::0001", "2001:db8::1"),
    (EntityType.FILE_HASH, "ABCDEF12", "abcdef12"),
    (EntityType.FILE_HASH, "not-a-hash", ""),
    (EntityType.PROCESS, "C:\\Windows\\System32\\CMD.EXE", "cmd.exe"),
    (EntityType.URL, "HTTPS://Evil.example/login/?x=1", "evil.example/login"),
    (EntityType.MAILBOX, "Bob@Contoso.com", "bob@contoso.com"),
])
def test_canonical(etype, raw, want):
    assert canonical(etype, raw) == want


def test_parse_time_graph_precision():
    t = parse_time("2026-12-01T09:00:00.1234567Z")
    assert t.tzinfo is not None and t.microsecond == 123456
    assert parse_time(0).year == 1970


# -------------------------------------------------------- Graph API mapping

def test_graph_evidence_mapping():
    ev = [
        {"@odata.type": "#microsoft.graph.security.userEvidence", "roles": ["compromised"],
         "userAccount": {"userPrincipalName": "alice@contoso.com"}},
        {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "ws-1.contoso.com",
         "ipInterfaces": ["10.0.0.5"], "loggedOnUsers": [{"accountName": "alice", "domainName": "CONTOSO"}]},
        {"@odata.type": "#microsoft.graph.security.processEvidence",
         "imageFile": {"fileName": "evil.exe", "sha256": "AB" * 32}},
        {"@odata.type": "#microsoft.graph.security.analyzedMessageEvidence", "networkMessageId": "m1",
         "senderIp": "203.0.113.9", "p1Sender": {"emailAddress": "x@bad.example"},
         "recipientEmailAddress": "alice@contoso.com"},
        {"@odata.type": "#microsoft.graph.security.somethingNew", "foo": 1},
    ]
    a = from_graph_alert({"id": "1", "tenantId": "t", "createdDateTime": "2026-12-01T09:00:00Z",
                          "title": "x", "evidence": ev, "mitreTechniques": ["T1566"]})
    got = {(e.type, canonical(e.type, e.value)) for e in a.entities}
    assert (EntityType.ACCOUNT, "alice") in got
    assert (EntityType.HOST, "ws-1") in got and (EntityType.IP, "10.0.0.5") in got
    assert (EntityType.FILE_HASH, "ab" * 32) in got and (EntityType.FILE_NAME, "evil.exe") in got
    assert (EntityType.MAIL_MESSAGE, "m1") in got and (EntityType.MAILBOX, "x@bad.example") in got
    assert a.entities[0].role == "compromised"
    assert all(e.source_field for e in a.entities)
    assert evidence_to_entities(ev[-1]) == []
    # user principal name and NetBIOS logon meet on one account key
    assert len({e.key("t") for e in a.entities if e.type == EntityType.ACCOUNT}) == 1


def test_live_client_follows_next_link():
    pages = {
        "token": {"access_token": "tok"},
        "p1": {"value": [{"id": "1", "createdDateTime": "2026-12-01T09:00:00Z", "evidence": []}],
               "@odata.nextLink": "https://graph.microsoft.com/v1.0/security/alerts_v2?$skiptoken=2"},
        "p2": {"value": [{"id": "2", "createdDateTime": "2026-12-01T09:05:00Z", "evidence": []}]},
    }
    seen = []

    def opener(req):
        seen.append(req.full_url)
        if "login.microsoftonline.com" in req.full_url:
            return pages["token"]
        assert req.headers["Authorization"] == "Bearer tok"
        return pages["p2"] if "skiptoken" in req.full_url else pages["p1"]

    alerts = fetch_alerts("tid", "cid", "secret", opener=opener)
    assert [a.id for a in alerts] == ["1", "2"]
    assert "alerts_v2" in seen[1]


# ------------------------------------------------------------- correlation

def test_links_within_window_only():
    al = [mk(1, minutes=0, ents=[(EntityType.IP, "203.0.113.1")]),
          mk(2, minutes=60, ents=[(EntityType.IP, "203.0.113.1")]),
          mk(3, minutes=60 * 20, ents=[(EntityType.IP, "203.0.113.1")])]   # IP window is 8 h
    r = correlate(al)
    assert r.assignment[0] == r.assignment[1] != r.assignment[2]


def test_tenant_isolation():
    al = [mk(1, "t1", 0, [(EntityType.IP, "203.0.113.7")]),
          mk(2, "t2", 5, [(EntityType.IP, "203.0.113.7")])]
    r = correlate(al)
    assert r.assignment[0] != r.assignment[1]
    assert all(len(set(al[i].tenant for i in inc.alert_idx)) == 1 for inc in r.incidents)
    s = Settings(); s.tenant_isolation = False
    assert len(set(correlate(al, s).assignment)) == 1


def test_no_cross_tenant_incident_on_synthetic():
    al = [from_graph_alert(a) for a in generate(seed=3)["value"]]
    r = correlate(al)
    for inc in r.incidents:
        assert len({al[i].tenant for i in inc.alert_idx}) == 1


def test_hub_suppression():
    s = Settings(); s.hub_max_alerts = 3
    al = [mk(i, minutes=i, ents=[(EntityType.HOST, "dc01")]) for i in range(5)]
    r = correlate(al, s)
    assert len(r.incidents) == 5
    assert any(k.value == "dc01" for k in r.suppressed_hubs)


def test_never_link_and_disabled_types():
    al = [mk(1, ents=[(EntityType.PROCESS, "svchost.exe"), (EntityType.FILE_NAME, "a.txt")]),
          mk(2, minutes=1, ents=[(EntityType.PROCESS, "svchost.exe"), (EntityType.FILE_NAME, "a.txt")])]
    assert len(correlate(al).incidents) == 2


def test_private_ip_short_window():
    al = [mk(1, minutes=0, ents=[(EntityType.IP, "10.0.0.9")]),
          mk(2, minutes=60 * 3, ents=[(EntityType.IP, "10.0.0.9")])]
    assert len(correlate(al).incidents) == 2          # 3 h > 2 h private IP window


def test_best_link_explains_pair():
    ents = [(EntityType.IP, "203.0.113.1"), (EntityType.FILE_HASH, "aa" * 32)]
    al = [mk(1, minutes=0, ents=ents), mk(2, minutes=10, ents=ents)]
    inc = correlate(al).incidents[0]
    assert len(inc.links) == 1 and inc.links[0].entity.type == EntityType.FILE_HASH


def test_links_form_spanning_tree():
    al = [from_graph_alert(a) for a in generate(seed=2)["value"]]
    r = correlate(al)
    for inc in r.incidents:
        assert len(inc.links) == len(inc.alert_idx) - 1
        g = nx.Graph(); g.add_nodes_from(inc.alert_idx)
        g.add_edges_from((l.a, l.b) for l in inc.links)
        assert nx.is_tree(g)


def test_size_cap():
    s = Settings(); s.max_incident_alerts = 4; s.hub_max_alerts = 100
    al = [mk(i, minutes=i, ents=[(EntityType.ACCOUNT, "bob")]) for i in range(10)]
    r = correlate(al, s)
    assert max(len(i.alert_idx) for i in r.incidents) <= 4
    assert r.refused_merges > 0


def test_deterministic():
    al = [from_graph_alert(a) for a in generate(seed=5)["value"]]
    assert correlate(al).assignment == correlate(list(al)).assignment


def test_baselines():
    al = [mk(1, "t1", 0), mk(2, "t1", 30), mk(3, "t1", 200), mk(4, "t2", 1)]
    assert time_only(al, 1.0) == [0, 0, 1, 2]
    al2 = [mk(1, "t1", 0, [(EntityType.IP, "1.1.1.1")]), mk(2, "t2", 9999, [(EntityType.IP, "1.1.1.1")])]
    assert len(set(shared_entity_components(al2))) == 1


# ----------------------------------------------------------------- metrics

def test_metrics_perfect_and_known_values():
    t = ["a", "a", "b", "b", "c"]
    assert metrics.pairwise(t, [1, 1, 2, 2, 3])["f1"] == 1.0
    assert metrics.ari(t, [9, 9, 8, 8, 7]) == pytest.approx(1.0)
    p = metrics.pairwise(t, [1, 1, 1, 1, 2])        # 6 predicted pairs, 2 true
    assert p["precision"] == pytest.approx(2 / 6) and p["recall"] == 1.0
    assert metrics.purity(t, [1, 1, 1, 1, 2]) == pytest.approx(3 / 5)
    assert metrics.summary(t, [1, 1, 1, 1, 2], ["x", "x", "y", "y", "y"])["cross_tenant_incidents"] == 1


# ----------------------------------------------------------- context pack

def test_context_pack_provenance():
    raw = generate(seed=1)["value"]
    al = [from_graph_alert(a) for a in raw]
    r = correlate(al)
    inc = max(r.incidents, key=lambda i: len(i.alert_idx))
    a = al[inc.alert_idx[0]]
    pack = context_pack(al, r, a.id, a.tenant)
    ids = {x.id for x in al}
    assert pack["incident"]["alerts"] == len(inc.alert_idx)
    assert pack["evidence_count"] == len(inc.alert_idx) - 1
    for rel in pack["directly_linked_alerts"]:
        assert rel["alert_id"] in ids and rel["linked_by"]["value"]
    for e in pack["entities"]:
        assert e["from_field"]
    json.dumps(pack)
    with pytest.raises(KeyError):
        context_pack(al, r, "missing")


# ----------------------------------------------------------------- exports

@pytest.fixture(scope="module")
def corr():
    al = [from_graph_alert(a) for a in generate(seed=4, tenants=2)["value"]]
    return al, correlate(al)


def test_opengraph_shape(corr):
    al, r = corr
    og = to_opengraph(al, r)
    nodes, edges = og["graph"]["nodes"], og["graph"]["edges"]
    ids = {n["id"] for n in nodes}
    assert all(n["kinds"] and "properties" in n for n in nodes)
    assert all(e["start"]["value"] in ids and e["end"]["value"] in ids and e["kind"] for e in edges)
    assert sum(e["kind"] == "SEGCorrelated" for e in edges) == sum(len(i.links) for i in r.incidents)


def test_graphml_roundtrip(tmp_path, corr):
    al, r = corr
    p = tmp_path / "g.graphml"
    to_graphml(al, r, str(p))
    g = nx.read_graphml(p)
    assert sum(1 for _, d in g.nodes(data=True) if d["kind"] == "alert") == len(al)


def test_kql_and_cypher_text(corr):
    al, r = corr
    kql = to_kql(al, r)
    assert "make-graph" in kql and "graph-match" in kql and kql.count("datatable(") == 2
    cy = to_cypher(al, r)
    assert cy.count("MERGE (n:Alert") == len(al) and "CORRELATED" in cy
    bad = [mk(1, ents=[(EntityType.ACCOUNT, "o'brien\"x")])]
    assert "o\\'brien" in to_cypher(bad, correlate(bad))
    assert '\\"x' in to_kql(bad, correlate(bad))


def test_html_escapes(corr):
    al = [mk(1, ents=[(EntityType.ACCOUNT, "<script>x")]), mk(2, minutes=1, ents=[(EntityType.ACCOUNT, "<script>x")])]
    al[0].title = "<b>t</b>"
    page = to_html(al, correlate(al))
    assert "<script>x" not in page and "<b>t</b>" not in page
    assert page.startswith("<!DOCTYPE html>")


# ------------------------------------------------------------- loaders, CLI

def test_native_and_ait_loaders(tmp_path):
    p = tmp_path / "n.jsonl"
    p.write_text("\n".join(json.dumps({"id": i, "tenant": "x", "time": f"2026-12-01T0{i}:00:00Z",
                                         "entities": [{"type": "host", "value": "h1"}], "label": "L"})
                           for i in range(3)))
    al = load(str(p))
    assert len(al) == 3 and al[0].entities[0].type == EntityType.HOST
    assert from_native({"id": 1, "time": "2026-12-01T00:00:00Z", "entities": [{"type": "weird", "value": "v"}]}
                       ).entities[0].type == EntityType.OTHER
    c = tmp_path / "fox_alerts.txt"
    c.write_text("time,name,ip,host,short,time_label,event_label\n"
                 "1642000000,Wazuh: ssh,10.35.1.1,intranet,W-Sys-Ssh,dirb,-\n"
                 "1642000060,Suricata: scan,10.35.1.1,intranet,S-Flw-Apt,dirb,-\n"
                 "1642000120,Wazuh: cron,,monitoring,W-Sys-Cro,false_positive,-\n")
    al = load(str(c))
    assert [a.tenant for a in al] == ["fox"] * 3
    assert al[0].label == al[1].label == "fox:dirb" and al[2].label.startswith("fox:fp:")


def test_cli_end_to_end(tmp_path, capsys):
    data = tmp_path / "s.json"
    assert main(["synth", str(data), "--seed", "9", "--tenants", "2"]) == 0
    out = tmp_path / "inc.json"
    assert main(["incidents", str(data), "-o", str(out)]) == 0
    inc = json.loads(out.read_text())
    assert inc["alerts"] > 0 and inc["multi_alert_incidents"]
    first = inc["multi_alert_incidents"][0]
    assert main(["context", str(data), first["alerts"][0], "--tenant", first["tenant"]]) == 0
    for target, ext in [("kql", "kql"), ("opengraph", "json"), ("cypher", "cypher"), ("graphml", "graphml"),
                        ("html", "html")]:
        assert main(["export", str(data), target, "-o", str(tmp_path / f"x.{ext}")]) == 0
    ET.parse(tmp_path / "x.graphml")
    assert main(["eval", "--input", str(data)]) == 0
    assert "ours" in capsys.readouterr().out


def test_config_file(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("rules:\n  ip: {window_hours: 1}\nhub_max_alerts: 3\ntenant_isolation: false\n")
    s = Settings.load(str(p))
    assert s.rules[EntityType.IP].window_hours == 1 and s.hub_max_alerts == 3 and not s.tenant_isolation


# --------------------------------------------------------------- web server

def test_web_server_api():
    import threading
    import urllib.request
    from entgraph.server import App, serve
    al = [from_graph_alert(a) for a in generate(seed=6, tenants=2)["value"]]
    httpd = serve(App(al, source="test"), "127.0.0.1", 0)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    get = lambda p: json.loads(urllib.request.urlopen(base + p).read())
    try:
        page = urllib.request.urlopen(base + "/").read().decode()
        assert "soc-entity-" in page and "/static/d3.min.js" in page
        assert b"d3js.org" in urllib.request.urlopen(base + "/static/d3.min.js").read(200)
        s = get("/api/summary")
        assert s["alerts"] == len(al) and s["labelled"] and "ours" in s["metrics"]
        incs = get("/api/incidents?min=2")
        assert incs
        g = get("/api/incident?id=" + incs[0]["id"])
        ids = {n["id"] for n in g["nodes"]}
        assert all(l["source"] in ids and l["target"] in ids for l in g["links"])
        a = next(n for n in g["nodes"] if n["kind"] == "alert")
        assert get(f"/api/context?alert={a['alert_id']}&tenant={a['tenant']}")["alert"]["alert_id"] == a["alert_id"]
        assert isinstance(get("/api/hubs"), list)
        req = urllib.request.Request(base + "/api/settings", data=json.dumps({"tenant_isolation": False,
                                     "hub_max_alerts": 10**9}).encode(), method="POST")
        s2 = json.loads(urllib.request.urlopen(req).read())
        assert s2["params"]["tenant_isolation"] is False and s2["metrics"]["ours"]["cross_tenant_incidents"] >= 0
        assert s2["params"]["hub_max_alerts"] == 100000          # clamped
        try:
            urllib.request.urlopen(base + "/api/incident?id=nope")
            raise AssertionError("expected 400")
        except urllib.error.HTTPError as e:
            assert e.code == 400
    finally:
        httpd.shutdown()


# ------------------------------------------------------------ triage checks

def test_triage_prompt_and_answer_checks(tmp_path):
    from entgraph.triage import build_prompt, check_answer
    al = [from_graph_alert(a) for a in generate(seed=1)["value"]]
    r = correlate(al)
    inc = max(r.incidents, key=lambda i: len(i.alert_idx))
    a = al[inc.alert_idx[0]]
    pack = context_pack(al, r, a.id, a.tenant)
    prompt = build_prompt(pack)
    assert a.id in prompt and '"verdict"' in prompt
    other = pack["directly_linked_alerts"][0]
    good = {"verdict": "malicious", "confidence": "high", "reasons": [
        {"claim": "Same account as a linked alert", "alert_ids": [a.id, other["alert_id"]],
         "entities": [other["linked_by"]["value"]]}], "next_steps": ["reset password"]}
    assert check_answer(pack, good) == {"ok": True, "route_to_human": False, "problems": []}
    bad = {"verdict": "malicious", "confidence": "high", "reasons": [
        {"claim": "x", "alert_ids": ["da999999"], "entities": ["made-up.example"]}]}
    rep = check_answer(pack, bad)
    assert not rep["ok"] and rep["route_to_human"] and len(rep["problems"]) == 2
    assert check_answer(pack, "not json")["route_to_human"]
    assert check_answer(pack, {"verdict": "needs_review", "reasons": good["reasons"]})["route_to_human"]
    lonely = dict(pack, evidence_count=0)
    assert any("evidence count 0" in p for p in check_answer(lonely, good)["problems"])
    # CLI: prompt mode, then answer-check mode
    data = tmp_path / "s.json"
    data.write_text(json.dumps(generate(seed=1)))
    assert main(["triage", str(data), a.id, "--tenant", a.tenant]) == 0
    ans = tmp_path / "a.json"; ans.write_text(json.dumps(bad))
    assert main(["triage", str(data), a.id, "--tenant", a.tenant, "--answer", str(ans)]) == 3
