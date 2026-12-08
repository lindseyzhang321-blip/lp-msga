"""Longitudinal benchmark simulator: LP-MSGA vs Late-Stage Manual Privacy Review (LMPR).

Everything below ASSUMPTIONS is a modelling choice, not a measurement. The LP-MSGA arm
runs the real gate engine on generated manifests and the real PREI drift detector on
generated telemetry; the LMPR arm is a stochastic reviewer model. Results are outputs
of this model under the stated assumptions and are never hard-coded.
"""
from __future__ import annotations

import copy
import datetime as dt
import math
import random
import statistics
from dataclasses import asdict, dataclass

from .gates import run_gates
from .manifest import Manifest
from .prei import EndpointObservation, RuntimeMonitor, Snapshot, StoreObservation
from .stats import mann_whitney_u, wilcoxon_signed_rank
from .taxonomy import MAX_RETENTION_DAYS, Tier


@dataclass
class Assumptions:
    services: int = 240
    releases: int = 1850
    weeks: int = 78                    # ~18 months
    defect_rate: float = 0.20          # share of releases seeded with >= 1 defect
    invisible_rate: float = 0.03       # share of defects not reflected in the manifest
    background_drift_rate: float = 0.03  # per-release chance of unrelated runtime drift
    subtle_drift_share: float = 0.30   # share of drift events that ramp slowly (hard to detect)
    subtle_strength: float = 0.12      # effect size multiplier for subtle drift
    # --- manual review arm
    reviewer_capacity_per_week: float = 26.0
    manual_base_recall: float = 0.80
    manual_fatigue: float = 0.15
    manual_median_days: float = 8.0
    manual_sigma: float = 0.45
    manual_rework_days: float = 3.0
    # --- LP-MSGA arm
    auto_gate_days: float = 0.1
    human_review_share: float = 0.35   # share of clean releases still routed to a human (T2+ changes)
    human_review_median_days: float = 6.0
    human_review_sigma: float = 0.45
    remediation_median_days: float = 2.0
    drift_sla_days: int = 7
    seed: int = 2026


# ------------------------------------------------------------------ manifest generation
_POOL = [
    ("user_id", Tier.T1_BASIC, 365, "account"),
    ("email", Tier.T1_BASIC, 365, "account"),
    ("session_id", Tier.T1_BASIC, 30, "security"),
    ("watch_history", Tier.T2_SENSITIVE, 90, "recommendation"),
    ("search_history", Tier.T2_SENSITIVE, 60, "recommendation"),
    ("precise_location", Tier.T3_RESTRICTED, 14, "safety"),
]


def make_manifest_dict(rng: random.Random, idx: int) -> dict:
    chosen = [_POOL[3]] + rng.sample([p for p in _POOL if p is not _POOL[3]], k=rng.randint(2, 4))
    under13 = rng.random() < 0.15
    has_t3 = any(c[1] == Tier.T3_RESTRICTED for c in chosen)
    d = {
        "service": f"svc-{idx:03d}", "owner": f"team-{idx % 40}", "version": "1.0.0",
        "serves_minors": True, "supports_under_13": under13,
        "age_assurance": "VERIFIED" if (has_t3 or under13) else "SIGNAL_INFERRED",
        "verifiable_parental_consent": under13,
        "data_fields": [{
            "name": n, "tier": int(t), "purpose": p, "retention_days": r, "minor_data": True,
            "lawful_basis": "legitimate_interest", "regions": ["US", "EU", "US-CA"],
            "sold_or_shared": False,
        } for n, t, r, p in chosen],
        "telemetry": [{"event": "page_view", "fields": ["session_id"] if any(c[0] == "session_id" for c in chosen) else [],
                       "applies_to_minors": True, "consent": "parental" if under13 else "opt_in"}],
        "permissions": [{"name": "dm_from_strangers", "default_for_minors": "off"},
                        {"name": "public_profile", "default_for_minors": "friends_only"}],
        "endpoints": [{"path": "/v1/me", "public": False, "returns": [c[0] for c in chosen[:2]]}],
    }
    return d


# Each mutator seeds one defect. Returns (category, minor_safety, drift_kind).
def _m_retention(d, rng):
    f = rng.choice(d["data_fields"])
    f["retention_days"] = MAX_RETENTION_DAYS[Tier(f["tier"])] * 3
    return "retention_inflate", False, "retention"


def _m_tele(d, rng):
    d["telemetry"].append({"event": "scroll_depth", "fields": ["watch_history"],
                           "applies_to_minors": True, "consent": "none"})
    return "minor_telemetry_no_consent", True, "sensitivity"


def _m_perm(d, rng):
    for p in d["permissions"]:
        if p["name"] == "dm_from_strangers":
            p["default_for_minors"] = "on"
    return "permission_default_on", True, "minor"


def _m_sale(d, rng):
    f = next(f for f in d["data_fields"] if f["name"] == "watch_history")
    f["sold_or_shared"], f["sale_opt_in"] = True, False
    return "ccpa_sale_minor", True, "minor"


def _m_tier(d, rng):
    d["data_fields"].append({"name": "contact_list", "tier": 1, "purpose": "social", "retention_days": 90,
                             "minor_data": True, "lawful_basis": "consent", "regions": ["US"]})
    return "tier_underdeclared", False, "sensitivity"


def _m_endpoint(d, rng):
    d["endpoints"].append({"path": "/v1/export", "public": False, "returns": ["shadow_profile"]})
    return "endpoint_overexpose", False, "endpoint"


def _m_coppa(d, rng):
    d["supports_under_13"], d["verifiable_parental_consent"] = True, False
    return "coppa_vpc_missing", True, "minor"


def _m_basis(d, rng):
    f = rng.choice(d["data_fields"])
    f["lawful_basis"] = ""
    return "missing_lawful_basis", False, "sensitivity"


MUTATORS = [_m_retention, _m_tele, _m_perm, _m_sale, _m_tier, _m_endpoint, _m_coppa, _m_basis]


# ----------------------------------------------------------------------- drift series
def _snapshot(rng, service, day, kind=None, since=0, strength=1.0):
    def jitter():
        return 1.0 + rng.gauss(0, 0.01)
    stores = [
        StoreObservation("s-basic", "user_id", Tier.T1_BASIC, int(1_000_000 * jitter()), int(300_000 * jitter()),
                         300 * jitter(), 730, 2),
        StoreObservation("s-behav", "watch_history", Tier.T2_SENSITIVE, int(600_000 * jitter()),
                         int(180_000 * jitter()), 80 * jitter(), 90, 2),
    ]
    endpoints = [EndpointObservation("/v1/me", 1_000_000, 0)]
    if kind == "retention":
        stores[1].oldest_age_days = 90 * (1.0 + strength * (0.3 + 0.02 * since))
    elif kind == "sensitivity":
        stores.append(StoreObservation("s-new", "precise_location", Tier.T3_RESTRICTED,
                                       int(150_000 * (1 + 0.05 * strength * since)), int(60_000 * (1 + 0.05 * strength * since)),
                                       10, 15, 3))
    elif kind == "minor":
        stores[1].minor_records = int(stores[1].records * min(1.0, 0.30 + 0.03 * strength * since))
        stores[1].downstream_consumers = 2 + int(strength * since / 2)
    elif kind == "endpoint":
        endpoints[0].undeclared_responses = int(endpoints[0].responses * min(0.2, 0.01 * strength * since))
    return Snapshot(service, day, stores, endpoints)


def days_to_detect(rng: random.Random, kind: str, onset: int = 8, horizon: int = 30, strength: float = 1.0):
    mon = RuntimeMonitor()
    for day in range(1, horizon + 1):
        since = max(0, day - onset + 1)
        _, sig = mon.ingest(_snapshot(rng, "sim", day, kind if since else None, since, strength))
        if sig.alert and day >= onset:
            return day - onset + 1
    return None


# -------------------------------------------------------------------------- main run
def _lognormal(rng, median, sigma):
    return rng.lognormvariate(math.log(median), sigma)


def run(a: Assumptions = Assumptions()) -> dict:
    rng = random.Random(a.seed)
    bases = [make_manifest_dict(rng, i) for i in range(a.services)]
    # Sanity: clean baselines must pass the gates.
    for b in bases[:20]:
        assert not run_gates(Manifest.from_dict(b)).blocked, "clean baseline unexpectedly blocked"

    week_of = sorted(rng.randrange(a.weeks) for _ in range(a.releases))
    load = {}
    for w in week_of:
        load[w] = load.get(w, 0) + 1
    today = dt.date(2026, 1, 1)

    rows = []
    for rel, wk in enumerate(week_of):
        idx = rng.randrange(a.services)
        d = copy.deepcopy(bases[idx])
        n_def = (1 if rng.random() > 0.25 else 2) if rng.random() < a.defect_rate else 0
        defects = []
        for mut in rng.sample(MUTATORS, k=n_def):
            invisible = rng.random() < a.invisible_rate
            dd = copy.deepcopy(d)
            cat, minor, kind = mut(dd, rng)
            if not invisible:
                d = dd
            defects.append({"cat": cat, "minor": minor, "kind": kind, "invisible": invisible})

        # --- LP-MSGA arm: real gate engine.
        rep = run_gates(Manifest.from_dict(d), today=today)
        gate_caught = rep.blocked
        l_over = load[wk] / a.reviewer_capacity_per_week
        row = {"week": wk, "defects": defects, "has_defect": bool(defects)}
        if defects:
            row["lp_intercept"] = gate_caught
            lp_days = a.auto_gate_days + (_lognormal(rng, a.remediation_median_days, 0.5) if gate_caught else 0.0)
            row["lp_escaped"] = [x for x in defects if x["invisible"] or not gate_caught]
        else:
            row["lp_intercept"] = None
            row["lp_false_block"] = gate_caught
            lp_days = a.auto_gate_days + (_lognormal(rng, a.human_review_median_days, a.human_review_sigma)
                                           if rng.random() < a.human_review_share else 0.0)
            row["lp_escaped"] = []
        row["lp_days"] = lp_days

        # --- LMPR arm: stochastic reviewer with load-dependent fatigue.
        recall = a.manual_base_recall * (1 - a.manual_fatigue * min(1.5, max(0.0, l_over - 0.5)))
        found = [rng.random() < recall for _ in defects]
        m_days = _lognormal(rng, a.manual_median_days * (1 + 0.25 * max(0.0, l_over - 0.5)), a.manual_sigma)
        if any(found):
            m_days += a.manual_rework_days
        row["m_intercept"] = (any(found) if defects else None)
        row["m_escaped"] = [x for x, f in zip(defects, found) if not f]
        row["m_days"] = m_days

        # --- post-deployment drift. LMPR has no runtime monitor; LP-MSGA does.
        bg = rng.random() < a.background_drift_rate
        row["bg_kind"] = rng.choice(["retention", "sensitivity", "minor", "endpoint"]) if bg else None
        rows.append(row)

    # Drift incidents.
    def incidents_lpmsga(row):
        n = 0
        kinds = [x["kind"] for x in row["lp_escaped"]] + ([row["bg_kind"]] if row["bg_kind"] else [])
        for k in kinds:
            strength = a.subtle_strength if rng.random() < a.subtle_drift_share else 1.0
            t = days_to_detect(rng, k, strength=strength)
            if t is None or t > a.drift_sla_days:
                n += 1
        return n

    for row in rows:
        row["lp_incidents"] = incidents_lpmsga(row)
        row["m_incidents"] = len(row["m_escaped"]) + (1 if row["bg_kind"] else 0)
        row["lp_crit_minor"] = sum(1 for x in row["lp_escaped"] if x["minor"])  # before monitor
        row["m_crit_minor"] = sum(1 for x in row["m_escaped"] if x["minor"])

    defective = [r for r in rows if r["has_defect"]]
    clean = [r for r in rows if not r["has_defect"]]
    rate = lambda key: sum(1 for r in defective if r[key]) / len(defective)
    mw = mann_whitney_u([r["m_days"] for r in rows], [r["lp_days"] for r in rows])

    # Paired weekly medians for the Wilcoxon test.
    by_week = {}
    for r in rows:
        by_week.setdefault(r["week"], []).append(r)
    wk = sorted(by_week)
    m_wk = [statistics.median(x["m_days"] for x in by_week[w]) for w in wk]
    l_wk = [statistics.median(x["lp_days"] for x in by_week[w]) for w in wk]
    wx = wilcoxon_signed_rank(m_wk, l_wk)

    m_mean = statistics.mean(r["m_days"] for r in rows)
    l_mean = statistics.mean(r["lp_days"] for r in rows)
    m_inc = sum(r["m_incidents"] for r in rows)
    l_inc = sum(r["lp_incidents"] for r in rows)
    return {
        "assumptions": asdict(a),
        "releases": len(rows), "defective_releases": len(defective),
        "interception_rate": {"LMPR": rate("m_intercept"), "LP-MSGA": rate("lp_intercept")},
        "false_block_rate_clean_releases": sum(1 for r in clean if r["lp_false_block"]) / len(clean),
        "mean_review_days": {"LMPR": m_mean, "LP-MSGA": l_mean,
                             "reduction_pct": 100 * (m_mean - l_mean) / m_mean},
        "drift_incidents": {"LMPR": m_inc, "LP-MSGA": l_inc,
                            "reduction_pct": 100 * (m_inc - l_inc) / m_inc if m_inc else 0.0},
        "escaped_minor_safety_defects_at_release": {
            "LMPR": sum(r["m_crit_minor"] for r in rows), "LP-MSGA": sum(r["lp_crit_minor"] for r in rows)},
        "tests": {"mann_whitney_review_days": mw, "wilcoxon_weekly_median_days": wx},
        "note": "Model outputs under stated assumptions; not empirical measurements.",
    }


def _fmt_p(p: float) -> str:
    return "<1e-15" if p < 1e-15 else f"{p:.3g}"


def format_report(res: dict) -> str:
    ic, md, di = res["interception_rate"], res["mean_review_days"], res["drift_incidents"]
    mw, wx = res["tests"]["mann_whitney_review_days"], res["tests"]["wilcoxon_weekly_median_days"]
    es = res["escaped_minor_safety_defects_at_release"]
    lines = [
        f"Releases: {res['releases']}  (seeded-defect releases: {res['defective_releases']})",
        f"Pre-release defect interception : LMPR {ic['LMPR']:.2%}   LP-MSGA {ic['LP-MSGA']:.2%}",
        f"False-block rate (clean releases): {res['false_block_rate_clean_releases']:.2%}",
        f"Mean review cycle (days)         : LMPR {md['LMPR']:.2f}   LP-MSGA {md['LP-MSGA']:.2f}  ({md['reduction_pct']:.1f}% lower)",
        f"Post-deploy drift incidents      : LMPR {di['LMPR']}   LP-MSGA {di['LP-MSGA']}  ({di['reduction_pct']:.1f}% lower)",
        f"Minor-safety defects escaping gate/review: LMPR {es['LMPR']}   LP-MSGA {es['LP-MSGA']}",
        f"Mann-Whitney U (per-release days): U={mw['U']:.0f} z={mw['z']:.2f} p={_fmt_p(mw['p'])}",
        f"Wilcoxon signed-rank (weekly medians, n={wx['n']}): W={wx['W']:.0f} z={wx['z']:.2f} p={_fmt_p(wx['p'])}",
        "Note: model outputs under stated assumptions, not empirical measurements.",
    ]
    return "\n".join(lines)
