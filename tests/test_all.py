import datetime as dt
import random
import unittest

from lpmsga.gates import Severity, run_gates
from lpmsga.manifest import Manifest
from lpmsga.prei import (EndpointObservation, RuntimeMonitor, Snapshot, StoreObservation,
                         compute_prei, fleet_prei)
from lpmsga.simulate import Assumptions, days_to_detect, make_manifest_dict, run
from lpmsga.stats import mann_whitney_u, wilcoxon_signed_rank
from lpmsga.taxonomy import Tier, parse_tier, suggest_tier

TODAY = dt.date(2026, 6, 1)
COMPLIANT = Manifest.load("examples/compliant_service.json")
VIOLATING = Manifest.load("examples/violating_service.json")


class TaxonomyTests(unittest.TestCase):
    def test_hints_use_token_boundaries(self):
        self.assertEqual(suggest_tier("precise_location"), Tier.T3_RESTRICTED)
        self.assertEqual(suggest_tier("interface_version"), None)
        self.assertEqual(suggest_tier("message_body"), Tier.T2_SENSITIVE)
        self.assertEqual(suggest_tier("email"), Tier.T1_BASIC)

    def test_parse_tier(self):
        self.assertEqual(parse_tier("T2"), Tier.T2_SENSITIVE)
        self.assertEqual(parse_tier(3), Tier.T3_RESTRICTED)
        with self.assertRaises(ValueError):
            parse_tier("nope")


class GateTests(unittest.TestCase):
    def test_compliant_passes(self):
        self.assertFalse(run_gates(COMPLIANT, today=TODAY).blocked)

    def test_violating_blocked_with_expected_rules(self):
        rep = run_gates(VIOLATING, today=TODAY)
        rules = {f.rule for f in rep.findings}
        self.assertTrue(rep.blocked)
        for r in ("G02", "G03", "G05", "G06", "G07", "G08", "G09", "G10"):
            self.assertIn(r, rules)

    def test_permission_escalation_vs_baseline_is_critical(self):
        base = COMPLIANT
        cur = Manifest.load("examples/compliant_service.json")
        cur.permissions[0].default_for_minors = "on"
        rep = run_gates(cur, base, today=TODAY)
        self.assertTrue(any(f.rule == "D03" and f.severity == Severity.CRITICAL for f in rep.findings))

    def test_waiver_covers_high_but_never_critical(self):
        m = Manifest.from_dict({
            "service": "x", "serves_minors": True, "age_assurance": "VERIFIED",
            "data_fields": [{"name": "user_id", "tier": 1, "retention_days": 700, "minor_data": True}],
            "waivers": [{"rule": "G03", "ticket": "PRIV-1", "expires": "2026-12-31"}]})
        rep = run_gates(m, today=TODAY)
        self.assertFalse(rep.blocked)
        self.assertEqual(len(rep.waived), 1)
        m.waivers[0].expires = "2026-01-01"
        self.assertTrue(run_gates(m, today=TODAY).blocked)  # expired waiver ignored
        m2 = Manifest.from_dict({
            "service": "y", "serves_minors": True, "age_assurance": "VERIFIED",
            "data_fields": [{"name": "watch_history", "tier": 2, "retention_days": 10, "minor_data": True,
                             "sold_or_shared": True}],
            "waivers": [{"rule": "G08", "ticket": "PRIV-2", "expires": "2026-12-31"}]})
        self.assertTrue(run_gates(m2, today=TODAY).blocked)  # CRITICAL is non-waivable

    def test_generated_baselines_pass(self):
        rng = random.Random(1)
        for i in range(50):
            self.assertFalse(run_gates(Manifest.from_dict(make_manifest_dict(rng, i)), today=TODAY).blocked)


def _snap(age=80, undeclared=0, minor=180_000):
    return Snapshot("s", 1,
                    [StoreObservation("a", "watch_history", Tier.T2_SENSITIVE, 600_000, minor, age, 90, 2)],
                    [EndpointObservation("/v1/me", 1000, undeclared)])


class PREITests(unittest.TestCase):
    def test_bounded_and_monotone(self):
        base = compute_prei(_snap()).score
        self.assertTrue(0 <= base <= 100)
        self.assertGreater(compute_prei(_snap(age=200)).score, base)
        self.assertGreater(compute_prei(_snap(undeclared=50)).score, base)
        self.assertGreater(compute_prei(_snap(minor=500_000)).score, base)

    def test_drift_detected_and_quiet_series_is_not(self):
        mon = RuntimeMonitor()
        alerts = [mon.ingest(_snap())[1].alert for _ in range(20)]
        self.assertFalse(any(alerts))
        self.assertTrue(mon.ingest(_snap(age=200))[1].alert)

    def test_fleet(self):
        r = [compute_prei(_snap()), compute_prei(_snap(age=200))]
        self.assertTrue(r[0].score < fleet_prei(r) < r[1].score)

    def test_synthetic_drift_kinds_detected(self):
        rng = random.Random(3)
        for kind in ("retention", "sensitivity", "minor", "endpoint"):
            self.assertIsNotNone(days_to_detect(rng, kind), kind)


class StatsTests(unittest.TestCase):
    def test_mann_whitney_matches_known_value(self):
        # scipy.stats.mannwhitneyu([1,2,3,4,5],[6,7,8,9,10], method='asymptotic') -> U1=0, p~0.0122
        r = mann_whitney_u([1, 2, 3, 4, 5], [6, 7, 8, 9, 10])
        self.assertEqual(r["U"], 0.0)
        self.assertAlmostEqual(r["p"], 0.0122, places=3)

    def test_wilcoxon(self):
        r = wilcoxon_signed_rank([10, 11, 12, 13, 14, 15, 16, 17], [1, 2, 3, 4, 5, 6, 7, 8])
        self.assertEqual(r["W"], 36.0)
        self.assertLess(r["p"], 0.05)
        self.assertEqual(wilcoxon_signed_rank([1, 2], [1, 2])["p"], 1.0)


class SimulationTests(unittest.TestCase):
    def test_small_run_is_deterministic_and_sane(self):
        a = Assumptions(services=30, releases=200, weeks=20, seed=5)
        r1, r2 = run(a), run(a)
        self.assertEqual(r1["interception_rate"], r2["interception_rate"])
        self.assertGreater(r1["interception_rate"]["LP-MSGA"], r1["interception_rate"]["LMPR"])
        self.assertEqual(r1["false_block_rate_clean_releases"], 0.0)


if __name__ == "__main__":
    unittest.main()
