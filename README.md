# LP-MSGA: Lifecycle Privacy & Minor Safety Governance Architecture

Reference implementation of a TPM-style governance toolkit that moves privacy and minor-safety
review from a late-stage manual sign-off into the delivery pipeline. Pure Python 3.9+, no dependencies.

Author: Lindsey

## Three mechanisms

| Mechanism | Module | What it does |
|---|---|---|
| Four-tier data sensitivity & age-assurance taxonomy | `lpmsga/taxonomy.py` | T0-T3 tiers, retention ceilings (halved for minor data), age bands, assurance levels, name-based tier hints |
| Shift-left compliance gates | `lpmsga/gates.py` | 12 static rules (COPPA, GDPR, CCPA, AADC-style) and 4 baseline-diff rules, waivers with ticket and expiry, exit code for CI |
| Composite PREI + runtime drift detection | `lpmsga/prei.py` | 5-component 0-100 index, EWMA/z-score detector, per-service monitor, traffic-weighted fleet score |

`lpmsga/simulate.py` runs a longitudinal LMPR vs LP-MSGA benchmark (default: 240 services, 1,850 releases,
78 weeks) and `lpmsga/stats.py` provides Mann-Whitney U and Wilcoxon signed-rank tests.

## Quick start

```bash
python -m unittest discover -s tests -v

# gate a manifest (exit 0 pass, 1 blocked, 2 error)
python -m lpmsga gate examples/compliant_service.json
python -m lpmsga gate examples/violating_service.json --baseline examples/compliant_service.json
python -m lpmsga gate examples/violating_service.json --format github   # CI annotations

# runtime drift demo and benchmark
python -m lpmsga prei-demo --kind retention
python -m lpmsga simulate --seed 2026 [--json]
```

## Policy design

- Findings at or above `--block-at` (default HIGH) block the release.
- A waiver needs a ticket and an unexpired date and can cover HIGH or lower. CRITICAL findings
  (statutory minor-safety: COPPA consent, CCPA minor sale, minor telemetry without consent, minor
  permission escalation) cannot be waived.
- Diff rules compare against the main-branch manifest, so escalation and drift are caught in one change.

## CI integration

`.github/workflows/compliance-gate.yml` runs the tests, then gates every changed
`privacy-manifest*.json` against its version on the base branch (`scripts/gate_changed.sh`).

## Benchmark: how to read it

The simulator is a model, not a measurement. The LP-MSGA arm runs the real gate engine on generated
manifests with seeded defects and the real PREI detector on generated telemetry. The LMPR arm is a
stochastic reviewer with load-dependent fatigue. All parameters live in `Assumptions` and are modelling
choices. Output numbers are computed per run and are not hard-coded or calibrated to any target.
If you cite results in a paper, report the seed, the `Assumptions`, and the exact numbers your run
produced, and describe them as simulated.

Known limits: gates only see what the manifest declares (a configurable share of seeded defects is
manifest-invisible and must be caught at runtime), regulatory rules are simplified engineering
proxies and not legal advice, and the manifests and telemetry are synthetic.

## Layout

```
lpmsga/      taxonomy, manifest, gates, prei, simulate, stats, cli
tests/       unittest suite (gates, PREI, stats, simulation determinism)
examples/    compliant and violating manifests
scripts/     gate_changed.sh
.github/     CI workflow
```
