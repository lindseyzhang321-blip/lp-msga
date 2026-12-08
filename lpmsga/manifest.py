"""Per-service privacy manifest: the artefact the CI/CD gates evaluate."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, fields as dc_fields
from typing import Optional

from .taxonomy import Assurance, Tier, parse_assurance, parse_tier


def _pick(cls, d: dict) -> dict:
    names = {f.name for f in dc_fields(cls)}
    return {k: v for k, v in d.items() if k in names}


@dataclass
class DataField:
    name: str
    tier: Optional[Tier] = None
    purpose: str = ""
    retention_days: Optional[int] = None
    lawful_basis: str = ""
    regions: list = field(default_factory=list)
    minor_data: bool = False
    shared_with: list = field(default_factory=list)
    sold_or_shared: bool = False
    sale_opt_in: bool = False
    transfer_regions: list = field(default_factory=list)
    transfer_mechanism: str = ""
    review_ticket: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "DataField":
        d = dict(d)
        d["tier"] = parse_tier(d.get("tier"))
        return cls(**_pick(cls, d))


@dataclass
class Telemetry:
    event: str
    fields: list = field(default_factory=list)
    applies_to_minors: bool = False
    consent: str = "none"          # none | opt_in | parental
    review_ticket: str = ""

    @classmethod
    def from_dict(cls, d: dict) -> "Telemetry":
        return cls(**_pick(cls, d))


@dataclass
class Permission:
    name: str
    default_for_minors: str = "off"  # off | friends_only | on

    @classmethod
    def from_dict(cls, d: dict) -> "Permission":
        return cls(**_pick(cls, d))


@dataclass
class Endpoint:
    path: str
    public: bool = False
    returns: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "Endpoint":
        return cls(**_pick(cls, d))


@dataclass
class Waiver:
    rule: str
    ticket: str
    expires: str  # YYYY-MM-DD

    @classmethod
    def from_dict(cls, d: dict) -> "Waiver":
        return cls(**_pick(cls, d))


@dataclass
class Manifest:
    service: str
    owner: str = ""
    version: str = "0.0.0"
    serves_minors: bool = False
    supports_under_13: bool = False
    age_assurance: Assurance = Assurance.NONE
    verifiable_parental_consent: bool = False
    data_fields: list = field(default_factory=list)
    telemetry: list = field(default_factory=list)
    permissions: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)
    waivers: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict) -> "Manifest":
        if "service" not in d:
            raise ValueError("manifest is missing required key 'service'")
        return cls(
            service=d["service"], owner=d.get("owner", ""), version=d.get("version", "0.0.0"),
            serves_minors=bool(d.get("serves_minors", False)),
            supports_under_13=bool(d.get("supports_under_13", False)),
            age_assurance=parse_assurance(d.get("age_assurance")),
            verifiable_parental_consent=bool(d.get("verifiable_parental_consent", False)),
            data_fields=[DataField.from_dict(x) for x in d.get("data_fields", [])],
            telemetry=[Telemetry.from_dict(x) for x in d.get("telemetry", [])],
            permissions=[Permission.from_dict(x) for x in d.get("permissions", [])],
            endpoints=[Endpoint.from_dict(x) for x in d.get("endpoints", [])],
            waivers=[Waiver.from_dict(x) for x in d.get("waivers", [])],
        )

    @classmethod
    def load(cls, path: str) -> "Manifest":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))

    def field_map(self) -> dict:
        return {f.name: f for f in self.data_fields}
