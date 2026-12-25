# Testing on Windows with WSL

Tested commands are for Ubuntu 22.04 or 24.04 under WSL 2. Python 3.10 or later is needed (`python3 --version`).

## 1. Get the code

From the zip:

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip unzip git
cd ~
cp /mnt/c/Users/<your-windows-user>/Downloads/soc-entity-graph.zip .
unzip soc-entity-graph.zip && cd soc-entity-graph
```

Or, once it is on GitHub:

```bash
git clone https://github.com/fa1829/soc-entity-graph.git && cd soc-entity-graph
```

Work inside the Linux file system (`~/...`), not under `/mnt/c`: tests and file watching are much slower across the Windows mount.

## 2. Install and run the tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

Expected: `35 passed`.

## 3. Try the command line

```bash
entgraph synth data.json
entgraph stats data.json | head -20
entgraph incidents data.json -o incidents.json
python3 -m json.tool incidents.json | head -40
entgraph eval                      # realistic profile, five seeds
entgraph eval --profile dense      # the stress case
```

The `eval` table for the realistic profile should show F1 0.714 for `ours`.

Pick an alert id from `incidents.json` and look at its context pack:

```bash
entgraph context data.json <alert-id> --tenant <tenant>
```

## 4. Open the web interface

```bash
entgraph serve data.json
```

Then open http://127.0.0.1:8765 in a Windows browser. WSL 2 forwards localhost to Windows, so no extra setup is usually needed. If the page does not load, run `hostname -I` in WSL and open `http://<that-ip>:8765` after starting the server with `--host 0.0.0.0` (only on a trusted network; the server has no authentication).

Things to try: open the largest incident, click an alert, open the Scores tab, then untick "Keep tenants separate" and watch the mixed-tenant count rise.

## 5. Exports

```bash
entgraph export data.json html -o view.html && explorer.exe view.html
entgraph export data.json kql -o graph.kql          # paste into Sentinel / Defender advanced hunting
entgraph export data.json opengraph -o og.json      # BloodHound OpenGraph upload
entgraph export data.json cypher -o graph.cypher    # Neo4j: cypher-shell < graph.cypher
```

## 6. Push to your GitHub

Create an empty repository named `soc-entity-graph` on GitHub (no README, no licence), then:

```bash
git remote add origin https://github.com/fa1829/soc-entity-graph.git
git branch -M main
git push -u origin main
```

GitHub asks for a personal access token as the password over HTTPS, or use `gh auth login` first.

## Troubleshooting

| Symptom | Fix |
| --- | --- |
| `error: externally-managed-environment` | You are outside the venv: `source .venv/bin/activate` |
| `entgraph: command not found` | Same: activate the venv, or run `python3 -m entgraph ...` |
| Port 8765 in use | `entgraph serve data.json --port 8800` |
| Browser cannot reach the server | See step 4; check Windows firewall for WSL |
