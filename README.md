# soc-entity-graph

Groups security alerts into incidents through the entities they share (accounts, hosts, IPs, file hashes, URLs, mail messages, cloud resources), explains every link, and hands the result to an analyst, an LLM triage step, or another graph tool.

It reads Microsoft Graph Security API alerts (`/security/alerts_v2` with `evidence`) directly, plus a simple JSON format for any other SIEM and the AIT Alert Data Set CSV files. It writes incidents as JSON, LLM context packs, KQL graph queries for Sentinel or Defender, BloodHound OpenGraph JSON, Neo4j Cypher, GraphML and a standalone HTML view.

Status: research prototype, version 0.1. Tested on synthetic data only. Read the limits section before using the numbers.

## Why

Commercial XDR products correlate alerts into incidents, but the logic is closed, so nobody outside the vendor can measure it or change it. Published research either reports figures from a production system with no public baseline, or fits one dataset. This repository is an open version of the common design (per-entity time windows, hub suppression, a spanning tree per incident) with an evaluation harness, so each design choice can be switched off and measured.

## Install

On Windows, see [docs/WSL.md](docs/WSL.md) for a step-by-step WSL guide.


```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest -q            # 35 tests, about 2 s
```

Python 3.10 or later. Dependencies: networkx and PyYAML.

## Local web interface

```bash
entgraph serve                    # fresh synthetic data
entgraph serve alerts.json        # your own alerts
```

![Web interface](docs/screenshots/02-alert-context.png)

Open http://127.0.0.1:8765. The left panel lists incidents and holds the correlation settings (window scale, hub threshold, size cap, tenant separation); moving a slider re-runs the correlation. The centre shows the selected incident as a graph: circles are alerts coloured by severity, squares are entities, orange lines are the links that explain the incident, labelled with the entity type and time gap. Clicking an alert shows its context pack, the JSON an LLM triage step would receive. The Scores tab compares the method with the two baselines when the data has ground-truth labels.

[docs/USAGE.md](docs/USAGE.md) walks through the interface with screenshots: how an analyst reads an incident and checks its links, how to spot two attacks joined into one, what the settings change, and how to feed the context pack to an LLM.

The server binds to 127.0.0.1 only and d3 is bundled (ISC licence, `src/entgraph/web/d3-LICENSE.txt`), so it works offline and no alert data leaves the machine. It is a single-user research tool with no authentication; do not expose it with `--host 0.0.0.0`.

## Quick start

```bash
entgraph synth data.json                       # labelled synthetic alerts, 4 tenants, Graph alerts_v2 shape
entgraph stats data.json                       # graph size, most connected entities
entgraph incidents data.json -o incidents.json # incidents with their explaining links
entgraph context data.json da000123 --tenant tenant-a   # LLM context pack for one alert
entgraph export data.json kql -o graph.kql     # also: opengraph, cypher, graphml, html
entgraph eval --sweep                          # baselines, ablations, parameter grid
entgraph serve data.json                       # web interface
entgraph triage data.json da000123 --tenant tenant-a           # LLM prompt for one alert
entgraph triage data.json da000123 --tenant tenant-a --ollama llama3.1:8b   # ask a local model, check the answer
```

## LLM triage

`entgraph triage` builds a prompt from an alert's context pack and checks the model's JSON answer: every cited alert id and entity must exist in the pack, every reason must cite an alert, and a "malicious" verdict needs at least one linked alert. Any failure, a `needs_review` verdict or low confidence routes the alert to a human. The check catches invented evidence; it cannot tell whether real evidence supports the conclusion. Details in [docs/USAGE.md](docs/USAGE.md#2-for-llm-triage).

Real Microsoft tenant (application permission `SecurityAlert.Read.All`, admin consent):

```bash
export AZURE_TENANT_ID=... AZURE_CLIENT_ID=... AZURE_CLIENT_SECRET=...
entgraph fetch alerts.json --since 2026-12-01T00:00:00Z
entgraph incidents alerts.json -o incidents.json
```

The client uses only the standard library and follows `@odata.nextLink`. It is unit-tested with a fake HTTP opener, not against a live tenant yet.

## How correlation works

1. **Entities.** Each alert's evidence becomes typed entities with a canonical value (lower-case, short host names, `CONTOSO\alice` and `alice@contoso.com` both become `alice`). The tenant is part of every entity key.
2. **Candidate links.** Two alerts are linked through an entity if both contain it and their time gap is within that entity type's window (file hash 72 h, account 24 h, public IP 8 h, private IP 2 h, and so on; see `config/default.yaml`).
3. **Hub suppression.** An entity in more than `hub_max_alerts` alerts (default 15), or on the never-link list (`svchost.exe`, `127.0.0.1`, ...), links nothing. Domain controllers, DNS servers and Office 365 are the usual hubs.
4. **One explanation per pair.** When two alerts share several entities, the highest-priority one is kept (mail message > file hash > URL > account > host > IP > ...), then the shortest gap.
5. **Merge best-first.** Links are merged in priority order with union-find, and a merge that would make an incident larger than `max_incident_alerts` (default 50) is refused. The accepted links form a spanning tree for each incident, so each incident keeps exactly the links that explain it.

The design follows the public description of Microsoft's GraphWeaver (Freitas and Gharib, arXiv 2406.01842): per-entity windows, priorities, guards against giant incidents, and minimum spanning trees. The numbers here are my own choices, not GraphWeaver's.

## Results on synthetic data

Five seeds, 780 alerts each: 140 campaign alerts in 24 campaigns over 4 tenants, and 640 benign alerts that touch the same users, hosts and shared services. Mean ± standard deviation. Full output in `docs/eval_realistic.json`.

| Method | Pairwise F1 | Precision | Recall | Purity | Largest incident | Cross-tenant incidents |
|---|---|---|---|---|---|---|
| Time only (1 h gap) | 0.213 ± 0.014 | 0.124 | 0.767 | 0.408 | 23.0 | 0 |
| Any shared entity | 0.002 ± 0.000 | 0.001 | 0.947 | 0.023 | 769.8 | 1.4 |
| **soc-entity-graph** | **0.714 ± 0.034** | 0.598 | 0.894 | 0.910 | 12.4 | 0 |
| without hub suppression | 0.067 ± 0.002 | 0.035 | 0.921 | 0.306 | 50.0 | 0 |
| without tenant isolation | 0.185 ± 0.034 | 0.111 | 0.556 | 0.712 | 48.2 | 89.8 |
| without time windows | 0.488 ± 0.049 | 0.340 | 0.894 | 0.761 | 20.4 | 0 |

What this shows: hub suppression is the single largest factor; tenant isolation is needed for a managed SOC (89.8 mixed-tenant incidents per run without it); time windows add about 0.23 F1. The size cap made no difference at these settings because hub suppression already stopped the giant incidents.

On the `dense` profile (the same alerts on 30 users and 40 workstations, `entgraph eval --profile dense`), F1 drops to 0.171 ± 0.031: benign alerts on the same account inside 24 hours chain into campaign incidents. Shared-entity correlation has no way to tell coincidence from causation, and this is where link verification (by rules or an LLM) would have to come in.

The parameter sweep (`docs/eval_realistic.json`, key `sweep`) favours shorter windows, but that mostly reflects how tightly the generator spaces campaign steps. Do not copy those values to a real environment; tune on labelled alerts from it.

## Limits

- All results are on data generated by this repository. They compare methods under known stresses; they say nothing about accuracy on a real SOC's alerts.
- Shared entities show co-occurrence, not causation. Two benign alerts on one user within a day will be grouped.
- Account names are keyed without the domain so that UPN and NetBIOS forms meet. In a tenant with several domains, two different people with the same account name would be joined.
- The Graph evidence mapping covers the common types (user, device, IP, process, file, URL, mailbox, analyzed message, cloud app, Azure/AWS/GCP resource). Others are skipped. Field names follow the Microsoft Graph documentation and should be checked against your tenant's responses.
- The AIT-ADS loader follows the CSV header published in that repository and has not been run on the full files yet.
- The KQL export has not been run in Sentinel or Azure Data Explorer yet. The HTML view loads d3 from cdnjs.

## Layout

```
src/entgraph/
  model.py            entities, alerts, canonical values
  ingest/             Graph Security API mapper and client, native JSON, AIT-ADS CSV
  graph.py            bipartite alert-entity graph (networkx)
  correlate.py        correlation and the two baselines
  context.py          LLM context packs with provenance
  triage.py           LLM prompt, answer check, local Ollama call
  export/             KQL, OpenGraph, Cypher, GraphML, HTML
  synth.py            labelled multi-tenant generator
  metrics.py          pairwise P/R/F1, purity, ARI
  evaluate.py         baselines, ablations, sweep
  server.py, web/     local web interface (standard library server, bundled d3)
docs/                usage guide, WSL guide, screenshots, evaluation output
config/default.yaml   windows, priorities, hub and size limits
tests/                35 pytest tests
```

## Related work

- Freitas and Gharib, GraphWeaver: billion-scale cybersecurity incident correlation, arXiv 2406.01842 (2024).
- Eckhoff et al., graph-based alert contextualisation, ISC 2025, arXiv 2509.12923.
- Landauer et al., AIT Alert Data Set (AIT-ADS), github.com/ait-aecid/alert-data-set.
- Microsoft Graph security API, alerts_v2 and alertEvidence: learn.microsoft.com/graph/api/resources/security-api-overview.
- KQL graph semantics (`make-graph`, `graph-match`): learn.microsoft.com/kusto/query/graph-semantics-overview.
- SpecterOps BloodHound OpenGraph: bloodhound.specterops.io.

## License

MIT.
