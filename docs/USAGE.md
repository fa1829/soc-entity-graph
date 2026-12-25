# Using soc-entity-graph

This guide covers three readers: an analyst working through alerts, someone feeding alerts to an LLM for triage, and someone extending the project. All screenshots use the synthetic data from `entgraph synth` (seed 7); the users, hosts and tenants in them are generated, not real.

Start the interface with `entgraph serve data.json` and open http://127.0.0.1:8765.

## 1. For an analyst

### Read an incident

![Incident graph](screenshots/01-incident-graph.png)

The left panel lists incidents with more than one alert, largest first. Each row shows the tenant, the alert count, the highest severity (coloured dot), the time span and, on labelled data, how many ground-truth groups the incident contains ("truth gr." 1 means it holds one attack).

Selecting an incident draws it in the centre:

- **Circles** are alerts, coloured by severity (red high, yellow medium, green low).
- **Squares** are entities: accounts, hosts, IPs, file hashes, URLs, mailboxes, cloud apps.
- **Thin grey lines** mean "this alert contains this entity".
- **Orange lines** are the links that put the incident together. Each is labelled with the entity type and the time between the two alerts, for example `ip · 4.7 min`. There is exactly one orange line fewer than there are alerts: the incident is a tree, so every alert is joined by one stated reason.

The example is a password spray: six sign-in attempts from one IP within minutes, one successful sign-in, then an inbox forwarding rule on the same account nine minutes later.

### Look at one alert

![Alert context](screenshots/02-alert-context.png)

Clicking an alert fills the right panel:

- **Alert**: title, id, tenant, time, severity, product, MITRE technique, and the ground-truth label when the data has one.
- **Entities (with source field)**: each entity with the alert field it was read from, for example `userEvidence.userAccount.userPrincipalName`. This is where you check that the tool read the alert correctly.
- **Directly linked alerts**: the alerts joined to this one, the entity that joined them and the time gap.
- **Evidence count**: how many other alerts are in the incident.

Clicking an entity square shows every alert in the incident that contains it, with the role and field.

### Questions to ask before acting

1. **Does each orange link make sense on its own?** An account link 30 minutes apart is strong; an account link 9 hours apart on a busy user is weak.
2. **Is the incident one attack or two?** In the example below, a lateral-movement chain and a password spray were joined because the sprayed account was also used for the lateral movement. The truth label on each alert (`tenant-b:lateral:2` against `tenant-b:spray:1`) shows it here; on real data you would judge from titles and times.

   ![Two attacks joined](screenshots/05-false-merge.png)

3. **What did the tool ignore?** The Hubs tab lists entities seen in too many alerts to link anything: domain controllers, the internal DNS server, Office 365, `svchost.exe`. If a real attacker used one of these, the link through it is not drawn.

   ![Suppressed hubs](screenshots/04-suppressed-hubs.png)

### Tune the settings

The sliders re-run the correlation immediately.

| Setting | Lower | Higher |
| --- | --- | --- |
| Window scale | Fewer, smaller incidents; slow attacks split | More links; unrelated alerts on the same user join |
| Hub threshold | More entities ignored; links through busy servers lost | Busy entities chain unrelated alerts into large incidents |
| Max incident | Large campaigns split | Fewer refused merges; risk of one giant incident |
| Keep tenants separate | Always on for a managed SOC | Off only to see what goes wrong |

With labelled data, the Scores tab shows F1, precision, recall, purity, the largest incident and the number of incidents that mix tenants, next to two baselines.

![Scores](screenshots/06-scores.png)

Unticking "Keep tenants separate" shows why the tenant belongs in every key: the largest incident now holds 49 alerts from four customers. They are joined through a malware hash used at several customers and through account and host names, such as `user082` or `ws-228`, that exist at more than one customer. 79 incidents mix tenants.

![Tenants mixed](screenshots/07-tenants-mixed.png)

## 2. For LLM triage

### What the model receives

The context pack is the JSON under "Context pack JSON" in the alert panel, and the output of `entgraph context`:

![Context pack JSON](screenshots/03-context-pack-json.png)

```bash
entgraph context data.json da000034 --tenant tenant-a > pack.json
```

It holds the alert, its entities with source fields, the incident summary with its explanation links, the directly linked alerts, the evidence count and two notes reminding the model that links show co-occurrence. It carries no score of its own.

### Prompt, answer, check

```bash
entgraph triage data.json da000034 --tenant tenant-a              # print the prompt
entgraph triage data.json da000034 --tenant tenant-a --ollama llama3.1:8b   # ask a local model and check its answer
entgraph triage data.json da000034 --tenant tenant-a --answer reply.json    # check an answer from any model
```

The prompt asks for JSON in this shape:

```json
{"verdict": "malicious | benign | needs_review",
 "confidence": "low | medium | high",
 "reasons": [{"claim": "...", "alert_ids": ["..."], "entities": ["..."]}],
 "next_steps": ["..."]}
```

`check_answer` then applies four rules, all deterministic:

| Rule | Why |
| --- | --- |
| Every cited alert id must be in the pack | Catches invented alerts |
| Every cited entity must be in the pack | Catches invented IPs, users, hashes |
| Every reason cites at least one alert | A reason with no evidence cannot be checked |
| "malicious" needs an evidence count above 0 | A single unlinked alert does not justify escalation on its own |

Any failure, a `needs_review` verdict or `low` confidence sets `route_to_human`. Example: a model answer whose second reason cites an alert that is not in the pack.

```json
"check": {
  "ok": false,
  "route_to_human": true,
  "problems": ["reason 2 cites alert 'da000099', which is not in the context pack"]
}
```

The command exits with status 3 when the check fails, so it can sit in a script or pipeline.

What the check does not do: it cannot tell whether a real alert id supports the claim made about it. A model can cite the right alerts and still draw the wrong conclusion. Treat a passed check as "the answer is grounded in the input", not "the answer is right".

### Using it from Python

```python
from entgraph.ingest import load
from entgraph.correlate import correlate
from entgraph.context import context_pack
from entgraph.triage import build_prompt, check_answer

alerts = load("alerts.json")
result = correlate(alerts)
pack = context_pack(alerts, result, "da000034", "tenant-a")
reply = my_llm(build_prompt(pack))          # any model client
report = check_answer(pack, reply)
if report["route_to_human"]:
    ...
```

### Data handling

The context pack contains real identifiers when the input is real: account names, host names, IPs, hashes. Sending it to a hosted model sends those identifiers too. The `--ollama` option keeps everything on the machine. Pseudonymising the pack before a hosted call would need consistent replacement across every field, so the model's citations can still be mapped back; that is not built yet.

## 3. Next steps for the project

| Step | What it adds | Where to start |
| --- | --- | --- |
| Real Microsoft alerts | Checks the evidence mapping against a live tenant; compares incidents with Defender's own `incidentId` | `entgraph fetch`, `ingest/graph_security.py` |
| AIT-ADS scenarios | A public labelled benchmark, comparable with Eckhoff et al. (ISC 2025) | `ingest/__init__.py: load_ait_ads_csv`, `entgraph eval --input` |
| Link verification | Accept or reject each candidate link with rules or a local LLM; aimed at the dense case (F1 0.171) where account links chain unrelated alerts | `correlate.py: candidate_links` |
| Triage with and without graph context | Measures whether the context pack changes triage accuracy | `triage.py`, a labelled alert set |
| Pseudonymised packs | Consistent replacement of identifiers for hosted models, with a mapping to restore citations | `context.py` |
| KQL in Sentinel | Confirms the export runs unchanged; replaces the datatables with `SecurityAlert` / `AlertEvidence` | `export/__init__.py: to_kql` |

Run `pytest -q` after each change; the evaluation (`entgraph eval`, `entgraph eval --profile dense`) shows whether a change helps or hurts against the baselines.
