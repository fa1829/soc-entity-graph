"""Correlation settings.

Each entity type has a time window (how far apart two alerts may be and still
be joined through that entity), a priority (used to pick the explaining link
when two alerts share several entities, and to order merges) and an on/off
switch. The defaults are a starting point, chosen by hand and tuned on
synthetic data only; sweep them on your own alerts before trusting them.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import yaml

from .model import EntityType


@dataclass
class TypeRule:
    window_hours: float
    priority: int            # higher wins
    enabled: bool = True


DEFAULT_RULES: dict[EntityType, TypeRule] = {
    EntityType.MAIL_MESSAGE:   TypeRule(72, 10),
    EntityType.FILE_HASH:      TypeRule(72, 9),
    EntityType.URL:            TypeRule(48, 8),
    EntityType.ACCOUNT:        TypeRule(24, 7),
    EntityType.MAILBOX:        TypeRule(24, 7),
    EntityType.HOST:           TypeRule(24, 6),
    EntityType.CLOUD_RESOURCE: TypeRule(24, 6),
    EntityType.DOMAIN:         TypeRule(24, 5),
    EntityType.IP:             TypeRule(8, 4),
    EntityType.CLOUD_APP:      TypeRule(8, 3),
    EntityType.PROCESS:        TypeRule(4, 2),
    EntityType.FILE_NAME:      TypeRule(4, 1, enabled=False),   # names collide too often
    EntityType.OTHER:          TypeRule(1, 0, enabled=False),
}


@dataclass
class Settings:
    rules: dict[EntityType, TypeRule] = field(default_factory=lambda: dict(DEFAULT_RULES))
    # An entity seen in more than this many alerts is a hub and links nothing.
    hub_max_alerts: int = 15
    # Values that never link, whatever their count (shared infrastructure).
    never_link: set[str] = field(default_factory=lambda: {
        "svchost.exe", "explorer.exe", "powershell.exe", "cmd.exe", "system",
        "127.0.0.1", "0.0.0.0", "::1", "localhost",
    })
    # Private IPs link only within this many hours (DHCP reuse); 0 disables them.
    private_ip_window_hours: float = 2.0
    # No incident may grow past this many alerts ("black hole" guard).
    max_incident_alerts: int = 50
    # Never join alerts from different tenants. Turning this off exists only
    # so the evaluation can show what goes wrong without it.
    tenant_isolation: bool = True

    @staticmethod
    def load(path: str | None) -> "Settings":
        s = Settings()
        if not path:
            return s
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        for name, rule in (data.get("rules") or {}).items():
            et = EntityType(name)
            base = s.rules.get(et, TypeRule(1, 0))
            s.rules[et] = TypeRule(
                float(rule.get("window_hours", base.window_hours)),
                int(rule.get("priority", base.priority)),
                bool(rule.get("enabled", base.enabled)),
            )
        for key in ("hub_max_alerts", "max_incident_alerts"):
            if key in data:
                setattr(s, key, int(data[key]))
        if "private_ip_window_hours" in data:
            s.private_ip_window_hours = float(data["private_ip_window_hours"])
        if "tenant_isolation" in data:
            s.tenant_isolation = bool(data["tenant_isolation"])
        if "never_link" in data:
            s.never_link = {str(v).lower() for v in data["never_link"]}
        return s

    def to_dict(self) -> dict:
        return {
            "rules": {et.value: {"window_hours": r.window_hours, "priority": r.priority, "enabled": r.enabled}
                      for et, r in self.rules.items()},
            "hub_max_alerts": self.hub_max_alerts,
            "never_link": sorted(self.never_link),
            "private_ip_window_hours": self.private_ip_window_hours,
            "max_incident_alerts": self.max_incident_alerts,
            "tenant_isolation": self.tenant_isolation,
        }
