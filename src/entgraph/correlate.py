"""Group alerts into incidents through shared entities.

Method, in four steps:

1. Candidate links. For each entity, sort its alerts by time and link every
   pair whose time gap is within that entity type's window. Entities that are
   disabled, on the never-link list, or seen in more than `hub_max_alerts`
   alerts are skipped (hub suppression).
2. One link per alert pair. If two alerts share several entities, keep the
   link with the highest type priority, then the smallest time gap. This is
   the link that explains why the two alerts belong together.
3. Merge in order. Sort links by (priority desc, gap asc) and merge with
   union-find, refusing any merge that would push an incident past
   `max_incident_alerts`. Because links are taken best-first and a merge only
   happens between different groups, the accepted links form a minimum
   spanning forest under that order: each incident keeps exactly the links
   needed to connect it, and nothing else.
4. Output. Each incident lists its alerts, the accepted links (entity, gap,
   priority) and the entities shared by two or more of its alerts.

Tenant isolation is enforced by the entity key itself (tenant is part of it),
so step 1 can never produce a cross-tenant pair while isolation is on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from .config import Settings
from .graph import entity_index
from .model import Alert, EntityKey, EntityType, is_private_ip


@dataclass
class Link:
    a: int
    b: int
    entity: EntityKey
    gap_seconds: float
    priority: int

    def sort_key(self):
        return (-self.priority, self.gap_seconds, self.a, self.b)


@dataclass
class Incident:
    id: str
    tenant: str
    alert_idx: list[int]
    links: list[Link] = field(default_factory=list)
    shared_entities: dict[EntityKey, int] = field(default_factory=dict)


@dataclass
class Result:
    incidents: list[Incident]
    assignment: list[int]                      # alert index -> incident index
    suppressed_hubs: dict[EntityKey, int]      # entity -> alert count
    refused_merges: int
    candidate_links: int


class _DSU:
    def __init__(self, n: int):
        self.p = list(range(n))
        self.size = [1] * n

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self.size[ra] < self.size[rb]:
            ra, rb = rb, ra
        self.p[rb] = ra
        self.size[ra] += self.size[rb]


def _window(settings: Settings, key: EntityKey) -> float | None:
    rule = settings.rules.get(key.type)
    if rule is None or not rule.enabled:
        return None
    if key.value in settings.never_link:
        return None
    if key.type == EntityType.IP and is_private_ip(key.value):
        if settings.private_ip_window_hours <= 0:
            return None
        return min(rule.window_hours, settings.private_ip_window_hours)
    return rule.window_hours


def candidate_links(alerts: list[Alert], settings: Settings) -> tuple[dict[tuple[int, int], Link], dict]:
    idx = entity_index(alerts, settings.tenant_isolation)
    best: dict[tuple[int, int], Link] = {}
    hubs: dict[EntityKey, int] = {}
    for key, members in idx.items():
        if len(members) < 2:
            continue
        hours = _window(settings, key)
        if hours is None:
            continue
        if len(members) > settings.hub_max_alerts:
            hubs[key] = len(members)
            continue
        win = timedelta(hours=hours).total_seconds()
        prio = settings.rules[key.type].priority
        members = sorted(members, key=lambda i: alerts[i].time)
        for x in range(len(members)):
            i = members[x]
            ti = alerts[i].time
            for y in range(x + 1, len(members)):
                j = members[y]
                gap = (alerts[j].time - ti).total_seconds()
                if gap > win:
                    break
                pair = (i, j) if i < j else (j, i)
                link = Link(pair[0], pair[1], key, abs(gap), prio)
                cur = best.get(pair)
                if cur is None or link.sort_key() < cur.sort_key():
                    best[pair] = link
    return best, hubs


def correlate(alerts: list[Alert], settings: Settings | None = None) -> Result:
    settings = settings or Settings()
    best, hubs = candidate_links(alerts, settings)
    dsu = _DSU(len(alerts))
    accepted: list[Link] = []
    refused = 0
    for link in sorted(best.values(), key=Link.sort_key):
        ra, rb = dsu.find(link.a), dsu.find(link.b)
        if ra == rb:
            continue
        if dsu.size[ra] + dsu.size[rb] > settings.max_incident_alerts:
            refused += 1
            continue
        dsu.union(ra, rb)
        accepted.append(link)

    groups: dict[int, list[int]] = {}
    for i in range(len(alerts)):
        groups.setdefault(dsu.find(i), []).append(i)

    # Stable incident order: by first alert time.
    ordered = sorted(groups.values(), key=lambda m: (min(alerts[i].time for i in m), min(m)))
    root_to_inc = {dsu.find(m[0]): n for n, m in enumerate(ordered)}
    assignment = [root_to_inc[dsu.find(i)] for i in range(len(alerts))]

    incidents = []
    for n, members in enumerate(ordered):
        members.sort(key=lambda i: alerts[i].time)
        tenants = sorted({alerts[i].tenant for i in members})
        inc = Incident(id=f"INC-{n + 1:05d}", tenant=",".join(tenants), alert_idx=members)
        counts: dict[EntityKey, int] = {}
        for i in members:
            for k in alerts[i].entity_keys() if settings.tenant_isolation else \
                    {r.key("*") for r in alerts[i].entities if r.key("*").value}:
                counts[k] = counts.get(k, 0) + 1
        inc.shared_entities = {k: c for k, c in counts.items() if c > 1}
        incidents.append(inc)
    for link in accepted:
        incidents[assignment[link.a]].links.append(link)

    return Result(incidents, assignment, hubs, refused, len(best))


# ----------------------------------------------------------------- baselines

def time_only(alerts: list[Alert], gap_hours: float = 1.0) -> list[int]:
    """Baseline 1: per tenant, start a new group after a quiet gap."""
    order = sorted(range(len(alerts)), key=lambda i: (alerts[i].tenant, alerts[i].time))
    out = [0] * len(alerts)
    gid = -1
    prev = None
    for i in order:
        a = alerts[i]
        if prev is None or a.tenant != prev.tenant or \
                (a.time - prev.time).total_seconds() > gap_hours * 3600:
            gid += 1
        out[i] = gid
        prev = a
    return out


def shared_entity_components(alerts: list[Alert]) -> list[int]:
    """Baseline 2: connected components over any shared entity value.

    No time windows, no hub suppression, no tenant in the key. This is what a
    naive "join on any shared field" correlation does.
    """
    dsu = _DSU(len(alerts))
    first: dict[tuple, int] = {}
    for i, a in enumerate(alerts):
        for r in a.entities:
            k = r.key("*")
            if not k.value:
                continue
            kk = (k.type, k.value)
            if kk in first:
                dsu.union(first[kk], i)
            else:
                first[kk] = i
    roots: dict[int, int] = {}
    return [roots.setdefault(dsu.find(i), len(roots)) for i in range(len(alerts))]
