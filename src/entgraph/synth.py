"""Synthetic, labelled, multi-tenant alert data in Graph Security API shape.

The output looks like a `/security/alerts_v2` response (alerts with typed
`evidence`), plus an `x_truth` field holding the ground-truth group. Running
the evaluation on it exercises the real Graph mapper, not a shortcut.

What the generator puts in on purpose, because each one breaks a naive
correlator:
- Four campaign types (phishing to C2, password spray to mailbox abuse,
  lateral movement to credential dumping, cloud privilege abuse).
- Hub entities: a domain controller, svchost.exe and its hash, the internal
  DNS server and the Office 365 app, which appear in many unrelated alerts.
- The same attacker IP and malware hash reused in campaigns at several
  tenants (an MSSP sees this; the incidents must stay separate).
- Benign alerts on the same users and hosts as a campaign, some inside the
  time window (unavoidable false links) and some days later.
- Some campaign alerts carry no shared entity with the rest of the campaign
  (an evidence gap), so perfect recall is impossible by design.

It is a test bed, not a model of any real environment. Numbers measured on
it show how methods compare under these stresses, not production accuracy.
"""

from __future__ import annotations

import hashlib
import random
from datetime import datetime, timedelta, timezone

O365 = "00000003-0000-0ff1-ce00-000000000000"
SVCHOST_SHA = hashlib.sha256(b"svchost").hexdigest()


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _ev(kind: str, **kw) -> dict:
    roles = kw.pop("roles", [])
    return {"@odata.type": f"#microsoft.graph.security.{kind}", "roles": roles, "verdict": "unknown", **kw}


def user(upn, roles=None):
    return _ev("userEvidence", userAccount={"userPrincipalName": upn, "accountName": upn.split("@")[0]},
               roles=roles or [])


def device(name, ips=(), users=(), roles=None):
    return _ev("deviceEvidence", deviceDnsName=name, ipInterfaces=list(ips),
               loggedOnUsers=[{"accountName": u.split("@")[0], "domainName": u.split("@")[1].split(".")[0].upper()}
                              for u in users], roles=roles or [])


def ip(addr, roles=None):
    return _ev("ipEvidence", ipAddress=addr, roles=roles or [])


def file(name, sha, roles=None):
    return _ev("fileEvidence", fileDetails={"fileName": name, "sha256": sha}, roles=roles or [])


def process(name, sha, upn=None):
    d = _ev("processEvidence", imageFile={"fileName": name, "sha256": sha})
    if upn:
        d["userAccount"] = {"userPrincipalName": upn}
    return d


def url(u):
    return _ev("urlEvidence", url=u)


def mailbox(addr):
    return _ev("mailboxEvidence", primaryAddress=addr)


def message(mid, sender, recipient, sender_ip):
    return _ev("analyzedMessageEvidence", networkMessageId=mid, p1Sender={"emailAddress": sender},
               recipientEmailAddress=recipient, senderIp=sender_ip)


def cloud_app(app_id, name):
    return _ev("cloudApplicationEvidence", appId=app_id, displayName=name)


def resource(rid):
    return _ev("azureResourceEvidence", resourceId=rid)


class Generator:
    def __init__(self, seed: int = 7, tenants: int = 4, days: int = 7,
                 campaigns_per_tenant: int = 6, noise_per_tenant: int = 160,
                 users: int = 250, workstations: int = 300, servers: int = 20):
        self.r = random.Random(seed)
        self.tenants = [f"tenant-{chr(97 + i)}" for i in range(tenants)]
        self.start = datetime(2026, 11, 2, tzinfo=timezone.utc)
        self.days = days
        self.cpt = campaigns_per_tenant
        self.npt = noise_per_tenant
        self.sizes = (users, workstations, servers)
        self.alerts: list[dict] = []
        self.n = 0
        # Shared attacker infrastructure, reused across tenants.
        self.attacker_ips = [f"203.0.113.{i}" for i in range(10, 16)]
        self.malware = [(f"invoice_{i}.exe", _sha(f"mal{i}")) for i in range(4)]

    # -------------------------------------------------------------- helpers
    def _env(self, t: str):
        dom = f"{t.replace('-', '')}.com"
        nu, nw, ns = self.sizes
        users = [f"user{i:03d}@{dom}" for i in range(nu)]
        hosts = [f"ws-{i:03d}.{dom}" for i in range(nw)]
        servers = [f"srv-{i:02d}.{dom}" for i in range(ns)]
        return dom, users, hosts, servers

    def _when(self, base: datetime | None = None, max_minutes: float = 0) -> datetime:
        if base is None:
            return self.start + timedelta(minutes=self.r.uniform(0, self.days * 1440 - 3 * 1440))
        return base + timedelta(minutes=self.r.uniform(2, max_minutes))

    def emit(self, tenant, when, title, severity, category, techniques, evidence, truth, source):
        self.n += 1
        self.alerts.append({
            "id": f"da{self.n:06d}",
            "tenantId": tenant,
            "title": title,
            "severity": severity,
            "category": category,
            "mitreTechniques": techniques,
            "serviceSource": source,
            "createdDateTime": when.isoformat().replace("+00:00", "Z"),
            "firstActivityDateTime": when.isoformat().replace("+00:00", "Z"),
            "evidence": evidence,
            "x_truth": truth,
        })

    # ------------------------------------------------------------ campaigns
    def phishing(self, t, k):
        dom, users, hosts, _ = self._env(t)
        truth = f"{t}:phish:{k}"
        victim = self.r.choice(users)
        host = self.r.choice(hosts)
        aip = self.r.choice(self.attacker_ips)
        fname, sha = self.r.choice(self.malware)
        mid = f"msg-{t}-{k}"
        link = f"https://login-{self.r.randint(100, 999)}.example.net/auth?id={self.r.randint(1, 9999)}"
        t0 = self._when()
        self.emit(t, t0, "Phishing email delivered", "medium", "InitialAccess", ["T1566.002"],
                  [message(mid, "billing@vendor-mail.example", victim, aip), mailbox(victim), url(link)],
                  truth, "microsoftDefenderForOffice365")
        t1 = self._when(t0, 120)
        self.emit(t, t1, "User clicked malicious URL", "high", "InitialAccess", ["T1204.001"],
                  [url(link), user(victim, ["compromised"]), device(host, users=[victim])],
                  truth, "microsoftDefenderForOffice365")
        t2 = self._when(t1, 60)
        self.emit(t, t2, "Malicious file written to disk", "high", "Execution", ["T1204.002"],
                  [file(fname, sha), device(host), user(victim)], truth, "microsoftDefenderForEndpoint")
        t3 = self._when(t2, 30)
        self.emit(t, t3, "Suspicious process launched", "high", "Execution", ["T1059.001"],
                  [process(fname, sha, victim), process("powershell.exe", _sha("powershell")), device(host)],
                  truth, "microsoftDefenderForEndpoint")
        t4 = self._when(t3, 240)
        self.emit(t, t4, "Connection to known C2 address", "high", "CommandAndControl", ["T1071.001"],
                  [ip(aip, ["attacker"]), device(host)], truth, "microsoftDefenderForEndpoint")

    def spray(self, t, k):
        dom, users, _, _ = self._env(t)
        truth = f"{t}:spray:{k}"
        aip = self.r.choice(self.attacker_ips)
        targets = self.r.sample(users, 6)
        t0 = self._when()
        cur = t0
        for u in targets:
            cur = self._when(cur, 20)
            self.emit(t, cur, "Password spray sign-in attempt", "medium", "CredentialAccess", ["T1110.003"],
                      [user(u), ip(aip, ["attacker"]), cloud_app(O365, "Office 365")], truth, "microsoftEntraIdProtection")
        win = targets[-1]
        cur = self._when(cur, 60)
        self.emit(t, cur, "Successful sign-in from sprayed IP", "high", "InitialAccess", ["T1078.004"],
                  [user(win, ["compromised"]), ip(aip, ["attacker"])], truth, "microsoftEntraIdProtection")
        cur = self._when(cur, 180)
        self.emit(t, cur, "Suspicious inbox forwarding rule", "high", "Exfiltration", ["T1114.003"],
                  [mailbox(win), user(win)], truth, "microsoftDefenderForOffice365")

    def lateral(self, t, k):
        dom, users, hosts, servers = self._env(t)
        truth = f"{t}:lateral:{k}"
        acct = self.r.choice(users)
        chain = [self.r.choice(hosts)] + self.r.sample(servers, 3)
        cur = self._when()
        self.emit(t, cur, "Suspicious logon with stolen credentials", "medium", "InitialAccess", ["T1078"],
                  [user(acct, ["compromised"]), device(chain[0], users=[acct])], truth, "microsoftDefenderForIdentity")
        for a, b in zip(chain, chain[1:]):
            cur = self._when(cur, 180)
            self.emit(t, cur, "Remote desktop lateral movement", "high", "LateralMovement", ["T1021.001"],
                      [user(acct), device(a), device(b, roles=["destination"])], truth, "microsoftDefenderForIdentity")
        cur = self._when(cur, 120)
        self.emit(t, cur, "Credential dumping from LSASS", "high", "CredentialAccess", ["T1003.001"],
                  [process("rundll32.exe", _sha("rundll32"), acct), device(chain[-1])], truth,
                  "microsoftDefenderForEndpoint")
        # Evidence gap: exfiltration alert only has the external IP, which no
        # other alert of this campaign carries.
        cur = self._when(cur, 300)
        self.emit(t, cur, "Large outbound transfer", "medium", "Exfiltration", ["T1048"],
                  [ip(f"198.51.100.{self.r.randint(1, 250)}")], truth, "microsoftSentinel")

    def cloud(self, t, k):
        dom, users, _, _ = self._env(t)
        truth = f"{t}:cloud:{k}"
        acct = self.r.choice(users)
        sub = f"/subscriptions/{t}-prod/resourceGroups/rg-{self.r.randint(1, 9)}"
        cur = self._when()
        self.emit(t, cur, "Privileged role assigned outside change window", "medium", "PrivilegeEscalation",
                  ["T1098.003"], [user(acct), resource(sub)], truth, "microsoftDefenderForCloud")
        for _ in range(2):
            cur = self._when(cur, 240)
            self.emit(t, cur, "Mass resource deletion", "high", "Impact", ["T1485"],
                      [user(acct), resource(f"{sub}/providers/Microsoft.Compute/virtualMachines/vm-{self.r.randint(1, 50)}"),
                       resource(sub)], truth, "microsoftDefenderForCloud")

    # ---------------------------------------------------------------- noise
    def noise(self, t, k):
        dom, users, hosts, servers = self._env(t)
        truth = f"{t}:noise:{k}"
        when = self.start + timedelta(minutes=self.r.uniform(0, self.days * 1440))
        kind = self.r.random()
        dc = f"dc01.{dom}"
        if kind < 0.30:     # authentication noise through the domain controller
            self.emit(t, when, "Unusual Kerberos ticket request", "low", "CredentialAccess", ["T1558"],
                      [user(self.r.choice(users)), device(dc), ip("10.0.0.53")], truth, "microsoftDefenderForIdentity")
        elif kind < 0.55:   # endpoint noise through svchost
            self.emit(t, when, "Suspicious service activity", "low", "Persistence", ["T1543.003"],
                      [process("svchost.exe", SVCHOST_SHA), device(self.r.choice(hosts))], truth,
                      "microsoftDefenderForEndpoint")
        elif kind < 0.80:   # sign-in noise through the Office 365 app
            self.emit(t, when, "Atypical travel sign-in", "low", "InitialAccess", ["T1078"],
                      [user(self.r.choice(users)), ip(f"192.0.2.{self.r.randint(1, 250)}"),
                       cloud_app(O365, "Office 365")], truth, "microsoftEntraIdProtection")
        else:               # one-off endpoint alerts on ordinary users and hosts
            u = self.r.choice(users)
            self.emit(t, when, "Unsigned binary executed", "low", "Execution", ["T1204"],
                      [user(u), device(self.r.choice(hosts), users=[u]),
                       file(f"tool{self.r.randint(1, 500)}.exe", _sha(f"tool{self.r.random()}"))],
                      truth, "microsoftDefenderForEndpoint")

    def run(self) -> list[dict]:
        kinds = [self.phishing, self.spray, self.lateral, self.cloud]
        for t in self.tenants:
            for k in range(self.cpt):
                kinds[k % len(kinds)](t, k)
            for k in range(self.npt):
                self.noise(t, k)
        self.alerts.sort(key=lambda a: a["createdDateTime"])
        return self.alerts


# Two named profiles. "realistic" spreads alerts over a mid-size tenant;
# "dense" packs the same alerts onto 30 users and 40 workstations, so the same
# accounts and hosts recur within hours and coincidental links are common.
PROFILES = {
    "realistic": {},
    "dense": {"users": 30, "workstations": 40, "servers": 6},
}


def generate(seed: int = 7, profile: str = "realistic", **kw) -> dict:
    return {"value": Generator(seed=seed, **(PROFILES[profile] | kw)).run()}
