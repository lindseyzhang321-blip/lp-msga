"""Composite Privacy Risk Exposure Index (PREI) and runtime drift detection (mechanism 3).

PREI = 100 * sum_i w_i * c_i  with five components c_i in [0, 1]:
  S sensitivity-weighted record share, M minor exposure of T2+ data,
  R retention overrun, L lineage fan-out, E endpoint over-collection.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

from .taxonomy import TIER_WEIGHT, Tier

WEIGHTS = {"sensitivity": 0.25, "minor": 0.25, "retention": 0.25, "lineage": 0.10, "endpoint": 0.15}


@dataclass
class StoreObservation:
    store: str
    field: str
    tier: Tier
    records: int
    minor_records: int
    oldest_age_days: float
    retention_limit_days: float
    downstream_consumers: int = 0


@dataclass
class EndpointObservation:
    path: str
    responses: int
    undeclared_responses: int  # responses carrying a field outside the declared contract


@dataclass
class Snapshot:
    service: str
    day: int
    stores: list = field(default_factory=list)
    endpoints: list = field(default_factory=list)


@dataclass
class PREIResult:
    service: str
    day: int
    score: float
    components: dict

    @property
    def band(self) -> str:
        return band(self.score)


def band(score: float, amber: float = 35.0, red: float = 60.0) -> str:
    return "RED" if score >= red else "AMBER" if score >= amber else "GREEN"


def compute_prei(s: Snapshot) -> PREIResult:
    tw = TIER_WEIGHT
    total_w = sum(o.records * tw[o.tier] for o in s.stores)
    max_w = sum(o.records * tw[Tier.T3_RESTRICTED] for o in s.stores)
    sens = total_w / max_w if max_w else 0.0

    t2_rec = sum(o.records for o in s.stores if o.tier >= Tier.T2_SENSITIVE)
    t2_min = sum(o.minor_records for o in s.stores if o.tier >= Tier.T2_SENSITIVE)
    minor = t2_min / t2_rec if t2_rec else 0.0

    num = den = 0.0
    for o in s.stores:
        wgt = o.records * tw[o.tier]
        if o.retention_limit_days > 0:
            over = min(1.0, max(0.0, o.oldest_age_days / o.retention_limit_days - 1.0))
        else:
            over = 0.0
        num += wgt * over
        den += wgt
    retention = num / den if den else 0.0

    fan = max((o.downstream_consumers for o in s.stores if o.tier >= Tier.T2_SENSITIVE), default=0)
    lineage = math.tanh(fan / 6.0)

    resp = sum(e.responses for e in s.endpoints)
    bad = sum(e.undeclared_responses for e in s.endpoints)
    endpoint = min(1.0, 20.0 * bad / resp) if resp else 0.0

    comp = {"sensitivity": sens, "minor": minor, "retention": retention,
            "lineage": lineage, "endpoint": endpoint}
    score = 100.0 * sum(WEIGHTS[k] * v for k, v in comp.items())
    return PREIResult(s.service, s.day, score, comp)


@dataclass
class DriftSignal:
    alert: bool
    z: float
    score: float
    baseline: float
    reason: str = ""


class DriftDetector:
    """EWMA baseline with a z-score bound; the baseline freezes while alerting."""

    def __init__(self, alpha: float = 0.2, k: float = 3.0, warmup: int = 7,
                 min_sigma: float = 0.75, red: float = 60.0):
        self.alpha, self.k, self.warmup, self.min_sigma, self.red = alpha, k, warmup, min_sigma, red
        self.n = 0
        self.mean = 0.0
        self.var = 0.0

    def update(self, score: float) -> DriftSignal:
        self.n += 1
        if self.n == 1:
            self.mean = score
            return DriftSignal(False, 0.0, score, self.mean)
        sigma = max(math.sqrt(self.var), self.min_sigma)
        z = (score - self.mean) / sigma
        alert = self.n > self.warmup and (z > self.k or score >= self.red)
        if not alert:
            d = score - self.mean
            self.mean += self.alpha * d
            self.var = (1 - self.alpha) * (self.var + self.alpha * d * d)
        reason = ""
        if alert:
            reason = "absolute RED threshold" if score >= self.red else f"z={z:.1f} above EWMA baseline"
        return DriftSignal(alert, z, score, self.mean, reason)


class RuntimeMonitor:
    """Ingests snapshots from distributed stores/endpoints, one detector per service."""

    def __init__(self, **detector_kwargs):
        self._kw = detector_kwargs
        self._det: dict = {}

    def ingest(self, snap: Snapshot):
        det = self._det.setdefault(snap.service, DriftDetector(**self._kw))
        res = compute_prei(snap)
        return res, det.update(res.score)


def fleet_prei(results: list, traffic: Optional[dict] = None) -> float:
    """Traffic-weighted fleet PREI (equal weights when traffic is not provided)."""
    if not results:
        return 0.0
    w = [(traffic or {}).get(r.service, 1.0) for r in results]
    return sum(r.score * x for r, x in zip(results, w)) / sum(w)
