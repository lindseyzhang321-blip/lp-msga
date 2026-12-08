"""Automated shift-left compliance gates for CI/CD (mechanism 2).

Static rules (G*) evaluate one manifest. Diff rules (D*) compare against the
baseline manifest from the main branch to catch escalation and drift in a
single change. CRITICAL findings (minor-safety / statutory) are non-waivable.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional

from .manifest import Manifest
from .taxonomy import (MAX_RETENTION_DAYS, MINOR_RETENTION_FACTOR, Assurance, Tier,
                       suggest_tier)


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: Severity
    subject: str
    message: str
    regulation: str = ""
    minor_safety: bool = False

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity.name, "subject": self.subject,
                "message": self.message, "regulation": self.regulation,
                "minor_safety": self.minor_safety}


@dataclass
class GateReport:
    service: str
    version: str
    findings: list = field(default_factory=list)
    waived: list = field(default_factory=list)
    block_at: Severity = Severity.HIGH

    @property
    def blocking(self) -> list:
        return [f for f in self.findings if f.severity >= self.block_at]

    @property
    def blocked(self) -> bool:
        return bool(self.blocking)

    def to_dict(self) -> dict:
        return {"service": self.service, "version": self.version, "blocked": self.blocked,
                "findings": [f.to_dict() for f in self.findings],
                "waived": [f.to_dict() for f in self.waived]}


RISKY_PERMISSIONS = {"dm_from_strangers", "public_profile", "location_sharing",
                     "contact_discovery", "livestream", "personalized_ads"}
_PERMISSIVENESS = {"off": 0, "friends_only": 1, "on": 2, "public": 2, "everyone": 2}
_ADEQUATE = {"EU", "EEA", "UK", "CH", "JP", "KR", "NZ", "CA"}


def _perm_level(v: str) -> int:
    return _PERMISSIVENESS.get(str(v).lower(), 2)


def _limit(f) -> float:
    lim = MAX_RETENTION_DAYS[f.tier]
    return lim * MINOR_RETENTION_FACTOR if f.minor_data else lim


# --------------------------------------------------------------------------- static
def static_rules(m: Manifest) -> list:
    out: list = []
    add = lambda *a, **k: out.append(Finding(*a, **k))
    declared = m.field_map()

    for f in m.data_fields:
        if f.tier is None:
            add("G01", Severity.HIGH, f.name, "field has no sensitivity tier", "GDPR Art. 5(1)(c)")
            continue
        hint = suggest_tier(f.name)
        if hint is not None and f.tier < hint:
            add("G02", Severity.HIGH, f.name,
                f"declared {f.tier.name} but name implies at least {hint.name}",
                "GDPR Art. 5(1)(c)", minor_safety=f.minor_data)
        if f.retention_days is None:
            add("G03", Severity.MEDIUM, f.name, "no retention period declared", "GDPR Art. 5(1)(e)")
        elif f.retention_days > _limit(f):
            sev = Severity.CRITICAL if (f.tier == Tier.T3_RESTRICTED and f.minor_data) else Severity.HIGH
            add("G03", sev, f.name,
                f"retention {f.retention_days}d exceeds {int(_limit(f))}d limit for "
                f"{f.tier.name}{' (minor data)' if f.minor_data else ''}",
                "GDPR Art. 5(1)(e); COPPA 312.10", minor_safety=f.minor_data)
        if any(r in ("EU", "EEA") for r in f.regions):
            if not f.lawful_basis:
                add("G04", Severity.HIGH, f.name, "EU-scoped field lacks a lawful basis", "GDPR Art. 6")
            if not f.purpose:
                add("G04", Severity.MEDIUM, f.name, "EU-scoped field lacks a stated purpose",
                    "GDPR Art. 5(1)(b)")
        outside = [r for r in f.transfer_regions if r not in _ADEQUATE]
        if outside and not f.transfer_mechanism:
            add("G11", Severity.HIGH, f.name,
                f"transfer to {','.join(outside)} without SCC/BCR/adequacy mechanism", "GDPR Ch. V")
        if f.minor_data and f.sold_or_shared and not f.sale_opt_in:
            add("G08", Severity.CRITICAL, f.name,
                "minor data sold/shared without affirmative opt-in", "CCPA 1798.120(c)",
                minor_safety=True)
        if (m.supports_under_13 and not m.verifiable_parental_consent and f.minor_data
                and f.tier >= Tier.T2_SENSITIVE):
            add("G05", Severity.CRITICAL, f.name,
                "under-13 data above T1 collected without verifiable parental consent",
                "COPPA 312.5", minor_safety=True)
        if (m.supports_under_13 and f.minor_data and f.tier == Tier.T1_BASIC
                and "advertis" in f.purpose.lower() and not m.verifiable_parental_consent):
            add("G05", Severity.HIGH, f.name,
                "persistent identifier used for advertising on under-13 audience",
                "COPPA 312.2", minor_safety=True)

    for t in m.telemetry:
        for name in t.fields:
            if name not in declared:
                add("G12", Severity.HIGH, f"{t.event}.{name}", "telemetry field not declared in data_fields",
                    "GDPR Art. 5(1)(a)")
        if t.applies_to_minors:
            touches_sensitive = any(n in declared and declared[n].tier is not None
                                    and declared[n].tier >= Tier.T2_SENSITIVE for n in t.fields)
            if t.consent == "none":
                add("G06", Severity.CRITICAL if touches_sensitive else Severity.HIGH, t.event,
                    "telemetry on minors without consent", "COPPA 312.5; GDPR Art. 8",
                    minor_safety=True)
            elif m.supports_under_13 and t.consent != "parental":
                add("G06", Severity.HIGH, t.event,
                    "under-13 telemetry requires parental consent", "COPPA 312.5", minor_safety=True)

    for p in m.permissions:
        if p.name in RISKY_PERMISSIONS and _perm_level(p.default_for_minors) >= 2:
            add("G07", Severity.HIGH, p.name, "risky permission defaults to ON for minors",
                "UK AADC std. 7; CA AADC", minor_safety=True)

    if m.serves_minors:
        has_t3 = any(f.tier == Tier.T3_RESTRICTED for f in m.data_fields)
        if m.age_assurance == Assurance.NONE:
            add("G09", Severity.MEDIUM, "age_assurance", "service serves minors with no age assurance",
                "UK AADC std. 3", minor_safety=True)
        elif has_t3 and m.age_assurance < Assurance.SIGNAL_INFERRED:
            add("G09", Severity.HIGH, "age_assurance", "T3 data with declared-only age assurance",
                "UK AADC std. 3", minor_safety=True)

    for e in m.endpoints:
        for name in e.returns:
            f = declared.get(name)
            if f is None:
                add("G10", Severity.HIGH, f"{e.path}:{name}", "endpoint returns undeclared field",
                    "GDPR Art. 25")
            elif e.public and f.tier is not None and f.tier >= Tier.T2_SENSITIVE:
                add("G10", Severity.HIGH, f"{e.path}:{name}", "public endpoint exposes T2+ field",
                    "GDPR Art. 25", minor_safety=f.minor_data)
    return out


# ---------------------------------------------------------------------------- diff
def diff_rules(m: Manifest, base: Manifest) -> list:
    out: list = []
    add = lambda *a, **k: out.append(Finding(*a, **k))
    bmap = base.field_map()
    for f in m.data_fields:
        b = bmap.get(f.name)
        if f.tier is not None and f.tier >= Tier.T2_SENSITIVE:
            if b is None or b.tier is None or f.tier > b.tier:
                if not f.review_ticket:
                    add("D01", Severity.HIGH, f.name,
                        "new or escalated T2+ field without privacy review ticket",
                        "GDPR Art. 35", minor_safety=f.minor_data)
        if b and f.retention_days and b.retention_days and f.retention_days > b.retention_days \
                and not f.review_ticket:
            add("D02", Severity.HIGH, f.name,
                f"retention increased {b.retention_days}d -> {f.retention_days}d without review ticket",
                "GDPR Art. 5(1)(e)", minor_safety=f.minor_data)
    bperm = {p.name: p for p in base.permissions}
    for p in m.permissions:
        if p.name in RISKY_PERMISSIONS:
            before = _perm_level(bperm[p.name].default_for_minors) if p.name in bperm else 0
            if _perm_level(p.default_for_minors) > before:
                add("D03", Severity.CRITICAL, p.name,
                    "minor-account permission escalation vs baseline", "UK AADC std. 7",
                    minor_safety=True)
    btel = {t.event for t in base.telemetry}
    for t in m.telemetry:
        if t.applies_to_minors and t.event not in btel and not t.review_ticket:
            add("D04", Severity.HIGH, t.event, "new minor-scoped telemetry without review ticket",
                "COPPA 312.5", minor_safety=True)
    return out


def run_gates(m: Manifest, baseline: Optional[Manifest] = None, today: Optional[dt.date] = None,
              block_at: Severity = Severity.HIGH) -> GateReport:
    today = today or dt.date.today()
    findings = static_rules(m) + (diff_rules(m, baseline) if baseline else [])
    active = {w.rule for w in m.waivers
              if w.ticket and dt.date.fromisoformat(w.expires) >= today}
    rep = GateReport(m.service, m.version, block_at=block_at)
    for f in findings:
        if f.rule in active and f.severity < Severity.CRITICAL:
            rep.waived.append(f)
        else:
            rep.findings.append(f)
    rep.findings.sort(key=lambda f: (-f.severity, f.rule, f.subject))
    return rep
