"""Map Microsoft Graph Security API alerts (`/security/alerts_v2`) to Alert objects.

Each v2 alert has an `evidence` collection of typed objects. The mapping below
covers the evidence types SOC correlation needs; unknown types are kept in
`Alert.raw` and skipped. Field names follow the Microsoft Graph documentation
for alertEvidence and its derived types; check them against your tenant's
responses before relying on a field that is not covered by the tests.

The optional client fetches alerts with the client-credentials flow
(application permission SecurityAlert.Read.All) and follows @odata.nextLink.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterable, Iterator

from ..model import Alert, EntityRef, EntityType, parse_time

GRAPH = "https://graph.microsoft.com/v1.0"


def _g(d: dict | None, *path: str) -> Any:
    cur: Any = d or {}
    for p in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def _account(ev: dict, prefix: str) -> list[EntityRef]:
    acct = ev.get("userAccount") or {}
    out = []
    upn = acct.get("userPrincipalName")
    if upn:
        out.append(EntityRef(EntityType.ACCOUNT, upn, source_field=f"{prefix}.userAccount.userPrincipalName"))
    elif acct.get("accountName"):
        name = acct["accountName"]
        dom = acct.get("domainName")
        out.append(EntityRef(EntityType.ACCOUNT, f"{dom}\\{name}" if dom else name,
                             source_field=f"{prefix}.userAccount.accountName"))
    return out


def _file(details: dict | None, prefix: str) -> list[EntityRef]:
    if not details:
        return []
    out = []
    for h in ("sha256", "sha1"):
        if details.get(h):
            out.append(EntityRef(EntityType.FILE_HASH, details[h], source_field=f"{prefix}.{h}"))
            break
    if details.get("fileName"):
        out.append(EntityRef(EntityType.FILE_NAME, details["fileName"], source_field=f"{prefix}.fileName"))
    return out


def evidence_to_entities(ev: dict) -> list[EntityRef]:
    """Return the entities carried by one evidence object."""
    otype = str(ev.get("@odata.type", "")).rsplit(".", 1)[-1]
    roles = ev.get("roles") or []
    role = roles[0] if roles else "related"
    p = otype
    out: list[EntityRef] = []

    if otype == "userEvidence":
        out += _account(ev, p)
    elif otype == "deviceEvidence":
        name = ev.get("deviceDnsName") or ev.get("hostName")
        if name:
            out.append(EntityRef(EntityType.HOST, name, source_field=f"{p}.deviceDnsName"))
        for ip in (ev.get("ipInterfaces") or []):
            out.append(EntityRef(EntityType.IP, ip, source_field=f"{p}.ipInterfaces"))
        for u in (ev.get("loggedOnUsers") or []):
            if u.get("accountName"):
                dom = u.get("domainName")
                out.append(EntityRef(EntityType.ACCOUNT,
                                     f"{dom}\\{u['accountName']}" if dom else u["accountName"],
                                     source_field=f"{p}.loggedOnUsers"))
    elif otype == "ipEvidence":
        if ev.get("ipAddress"):
            out.append(EntityRef(EntityType.IP, ev["ipAddress"], source_field=f"{p}.ipAddress"))
    elif otype == "processEvidence":
        out += _file(ev.get("imageFile"), f"{p}.imageFile")
        out += _account(ev, p)
    elif otype == "fileEvidence":
        out += _file(ev.get("fileDetails"), f"{p}.fileDetails")
    elif otype == "urlEvidence":
        if ev.get("url"):
            out.append(EntityRef(EntityType.URL, ev["url"], source_field=f"{p}.url"))
    elif otype == "mailboxEvidence":
        if ev.get("primaryAddress"):
            out.append(EntityRef(EntityType.MAILBOX, ev["primaryAddress"], source_field=f"{p}.primaryAddress"))
        out += _account(ev, p)
    elif otype == "analyzedMessageEvidence":
        if ev.get("networkMessageId"):
            out.append(EntityRef(EntityType.MAIL_MESSAGE, ev["networkMessageId"], source_field=f"{p}.networkMessageId"))
        if ev.get("senderIp"):
            out.append(EntityRef(EntityType.IP, ev["senderIp"], source_field=f"{p}.senderIp"))
        sender = _g(ev, "p1Sender", "emailAddress")
        if sender:
            out.append(EntityRef(EntityType.MAILBOX, sender, source_field=f"{p}.p1Sender.emailAddress"))
        if ev.get("recipientEmailAddress"):
            out.append(EntityRef(EntityType.MAILBOX, ev["recipientEmailAddress"], source_field=f"{p}.recipientEmailAddress"))
    elif otype == "cloudApplicationEvidence":
        app = ev.get("appId") or ev.get("displayName")
        if app:
            out.append(EntityRef(EntityType.CLOUD_APP, str(app), source_field=f"{p}.appId"))
    elif otype in ("azureResourceEvidence", "amazonResourceEvidence", "googleCloudResourceEvidence"):
        rid = ev.get("resourceId") or ev.get("amazonResourceId") or ev.get("fullResourceName")
        if rid:
            out.append(EntityRef(EntityType.CLOUD_RESOURCE, rid, source_field=f"{p}.resourceId"))

    for e in out:
        e.role = role
    return out


def from_graph_alert(a: dict) -> Alert:
    entities: list[EntityRef] = []
    for ev in a.get("evidence") or []:
        entities += evidence_to_entities(ev)
    category = a.get("category")
    return Alert(
        id=str(a["id"]),
        tenant=str(a.get("tenantId") or "default"),
        time=parse_time(a.get("firstActivityDateTime") or a.get("createdDateTime")),
        title=a.get("title") or "",
        severity=str(a.get("severity") or "unknown"),
        source=str(a.get("serviceSource") or a.get("detectionSource") or "unknown"),
        tactics=[category] if category else [],
        techniques=list(a.get("mitreTechniques") or []),
        entities=entities,
        # Ground truth only exists in labelled data (the synthetic generator
        # writes x_truth). Defender's own incidentId stays in raw so it can be
        # compared against, but it is not treated as truth.
        label=a.get("x_truth"),
        raw=a,
    )


def load_graph_alerts(path: str) -> list[Alert]:
    """Load a saved `alerts_v2` response (a dict with `value`, or a plain list)."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    items = data.get("value", []) if isinstance(data, dict) else data
    return [from_graph_alert(a) for a in items]


# ----------------------------------------------------------------- live client

Opener = Callable[[urllib.request.Request], Any]


def _default_opener(req: urllib.request.Request) -> Any:
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310 (fixed https hosts)
        return json.loads(resp.read().decode("utf-8"))


def get_token(tenant_id: str, client_id: str, client_secret: str, opener: Opener = _default_opener) -> str:
    body = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }).encode()
    req = urllib.request.Request(
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token", data=body, method="POST")
    return opener(req)["access_token"]


def iter_alerts(token: str, since_iso: str | None = None, top: int = 100,
                opener: Opener = _default_opener) -> Iterator[dict]:
    params = {"$top": str(top)}
    if since_iso:
        params["$filter"] = f"createdDateTime ge {since_iso}"
    url: str | None = f"{GRAPH}/security/alerts_v2?" + urllib.parse.urlencode(params)
    while url:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        page = opener(req)
        yield from page.get("value", [])
        url = page.get("@odata.nextLink")


def fetch_alerts(tenant_id: str, client_id: str, client_secret: str, since_iso: str | None = None,
                 opener: Opener = _default_opener) -> list[Alert]:
    token = get_token(tenant_id, client_id, client_secret, opener)
    return [from_graph_alert(a) for a in iter_alerts(token, since_iso, opener=opener)]


def dump(alerts: Iterable[dict], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"value": list(alerts)}, fh, indent=2)
