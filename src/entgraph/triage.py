"""Hand a context pack to an LLM and check what comes back.

Three pieces:

- `build_prompt(pack)` writes a prompt that gives the model the context pack
  and asks for a JSON verdict in which every reason cites alert ids and
  entity values from the pack.
- `check_answer(pack, answer)` checks that answer against the pack: unknown
  alert ids or entities, a verdict with no reasons, or a "malicious" verdict
  with no linked evidence all send the alert to a human.
- `ask_ollama(prompt, model)` calls a local Ollama server, so alert data stays
  on the machine. Any other model works the same way: send the prompt, pass
  the reply to `check_answer`.

The checks are deliberately simple and deterministic. They catch a model that
cites things that are not in its input; they cannot tell whether a correct
citation supports the conclusion drawn from it.
"""

from __future__ import annotations

import json
import urllib.request

VERDICTS = ("malicious", "benign", "needs_review")

PROMPT = """You are a SOC tier-1 analyst assistant. Decide whether the alert below is part of an attack.

Use only the context pack. It lists the alert, its entities (with the source field each came from),
the incident it was grouped into, and the alerts linked to it through shared entities.
Shared entities show co-occurrence, not causation.

Answer with JSON only, in this shape:
{{
  "verdict": "malicious" | "benign" | "needs_review",
  "confidence": "low" | "medium" | "high",
  "reasons": [{{"claim": "<one sentence>", "alert_ids": ["<ids from the pack>"], "entities": ["<entity values from the pack>"]}}],
  "next_steps": ["<short action>"]
}}

Rules: every reason cites at least one alert id from the pack. Cite entity values exactly as written.
If the evidence is thin, answer "needs_review".

Context pack:
{pack}
"""


def build_prompt(pack: dict) -> str:
    return PROMPT.format(pack=json.dumps(pack, indent=1))


def _known(pack: dict) -> tuple[set[str], set[str]]:
    ids = {pack["alert"]["alert_id"]}
    ids |= {r["alert_id"] for r in pack.get("directly_linked_alerts", [])}
    for link in pack.get("incident", {}).get("explanation_links", []):
        ids |= {link["from"], link["to"]}
    ents = {e["value"] for e in pack.get("entities", [])}
    ents |= {r["linked_by"]["value"] for r in pack.get("directly_linked_alerts", [])}
    ents |= {link["entity"] for link in pack.get("incident", {}).get("explanation_links", [])}
    return ids, ents


def check_answer(pack: dict, answer: dict | str) -> dict:
    """Return {"ok", "route_to_human", "problems"} for one model answer."""
    problems: list[str] = []
    if isinstance(answer, str):
        try:
            answer = json.loads(answer)
        except json.JSONDecodeError:
            return {"ok": False, "route_to_human": True, "problems": ["answer is not valid JSON"]}
    if not isinstance(answer, dict):
        return {"ok": False, "route_to_human": True, "problems": ["answer is not a JSON object"]}

    verdict = answer.get("verdict")
    if verdict not in VERDICTS:
        problems.append(f"verdict {verdict!r} is not one of {', '.join(VERDICTS)}")
    reasons = answer.get("reasons") or []
    if not reasons:
        problems.append("no reasons given")

    ids, ents = _known(pack)
    for n, r in enumerate(reasons, 1):
        cited = r.get("alert_ids") or []
        if not cited:
            problems.append(f"reason {n} cites no alert id")
        for a in cited:
            if a not in ids:
                problems.append(f"reason {n} cites alert {a!r}, which is not in the context pack")
        for e in r.get("entities") or []:
            if str(e).lower() not in {x.lower() for x in ents}:
                problems.append(f"reason {n} cites entity {e!r}, which is not in the context pack")

    if verdict == "malicious" and pack.get("evidence_count", 0) == 0:
        problems.append("verdict is malicious but no other alert is linked (evidence count 0)")

    route = bool(problems) or verdict == "needs_review" or answer.get("confidence") == "low"
    return {"ok": not problems, "route_to_human": route, "problems": problems}


def ask_ollama(prompt: str, model: str, host: str = "http://127.0.0.1:11434", timeout: int = 300) -> str:
    body = json.dumps({"model": model, "prompt": prompt, "format": "json", "stream": False,
                       "options": {"temperature": 0}}).encode()
    req = urllib.request.Request(f"{host}/api/generate", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (local host)
        return json.loads(resp.read())["response"]
