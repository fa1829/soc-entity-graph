"""Core data model: entities, alerts and canonical entity keys.

An entity key is (tenant, type, canonical value). The tenant is part of the
key on purpose: two customers of a managed SOC can share a public IP address
or a file hash, and the graph must never join their alerts through it.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class EntityType(str, Enum):
    ACCOUNT = "account"
    HOST = "host"
    IP = "ip"
    FILE_HASH = "file_hash"
    FILE_NAME = "file_name"
    PROCESS = "process"
    URL = "url"
    DOMAIN = "domain"
    MAILBOX = "mailbox"
    MAIL_MESSAGE = "mail_message"
    CLOUD_APP = "cloud_app"
    CLOUD_RESOURCE = "cloud_resource"
    OTHER = "other"


@dataclass(frozen=True)
class EntityKey:
    tenant: str
    type: EntityType
    value: str

    def node_id(self) -> str:
        return f"{self.tenant}|{self.type.value}|{self.value}"

    @staticmethod
    def from_node_id(node_id: str) -> "EntityKey":
        tenant, etype, value = node_id.split("|", 2)
        return EntityKey(tenant, EntityType(etype), value)


@dataclass
class EntityRef:
    """An entity as it appears inside one alert."""

    type: EntityType
    value: str
    role: str = "related"          # e.g. compromised, attacker, contextual
    source_field: str = ""         # where in the alert the value came from
    display: str = ""

    def key(self, tenant: str) -> EntityKey:
        return EntityKey(tenant, self.type, canonical(self.type, self.value))


@dataclass
class Alert:
    id: str
    tenant: str
    time: datetime
    title: str
    severity: str = "unknown"
    source: str = "unknown"                    # product or detector
    tactics: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    entities: list[EntityRef] = field(default_factory=list)
    label: str | None = None                   # ground-truth group, if known
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    def entity_keys(self) -> set[EntityKey]:
        keys = set()
        for e in self.entities:
            k = e.key(self.tenant)
            if k.value:
                keys.add(k)
        return keys


_HEX = re.compile(r"^[0-9a-f]+$")


def canonical(etype: EntityType, value: str) -> str:
    """Normalise an entity value so the same thing always gets the same key."""
    if value is None:
        return ""
    v = str(value).strip()
    if not v:
        return ""
    if etype == EntityType.MAILBOX:
        return v.lower()
    if etype == EntityType.ACCOUNT:
        # Sources disagree on the form: alice@contoso.com (UPN), CONTOSO\alice
        # (NetBIOS), alice (SAM name). Keying on the bare account name lets
        # them meet. Trade-off: two domains in one tenant with the same
        # account name would be joined. The tenant stays in the key.
        v = v.lower()
        if "\\" in v:
            v = v.split("\\", 1)[1]
        return v.split("@", 1)[0]
    if etype == EntityType.HOST:
        v = v.lower().rstrip(".")
        try:                                 # a host given as an IP stays an IP string
            ipaddress.ip_address(v)
            return v
        except ValueError:
            return v.split(".", 1)[0]       # short name; FQDN suffixes vary by source
    if etype == EntityType.IP:
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            return v.lower()
    if etype == EntityType.FILE_HASH:
        v = v.lower()
        return v if _HEX.match(v) else ""
    if etype in (EntityType.FILE_NAME, EntityType.PROCESS):
        return v.lower().replace("\\", "/").rsplit("/", 1)[-1]
    if etype == EntityType.URL:
        v = v.lower()
        v = re.sub(r"^[a-z]+://", "", v)
        return v.split("?", 1)[0].rstrip("/")
    if etype == EntityType.DOMAIN:
        return v.lower().rstrip(".")
    return v.lower()


def is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def parse_time(value: Any) -> datetime:
    """Parse ISO 8601 (with Z or offset, up to 7 fractional digits) or epoch seconds."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    s = str(value).strip().replace("Z", "+00:00")
    m = re.match(r"^(.*\.\d{6})\d*(.*)$", s)     # Graph returns 7 fractional digits
    if m:
        s = m.group(1) + m.group(2)
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
