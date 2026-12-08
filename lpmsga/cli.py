"""Command line interface: gate | prei-demo | simulate."""
from __future__ import annotations

import argparse
import json
import random
import sys

from .gates import Severity, run_gates
from .manifest import Manifest


def _gate(args) -> int:
    try:
        m = Manifest.load(args.manifest)
        base = Manifest.load(args.baseline) if args.baseline else None
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    rep = run_gates(m, base, block_at=Severity[args.block_at.upper()])
    if args.format == "json":
        print(json.dumps(rep.to_dict(), indent=2))
    elif args.format == "github":
        for f in rep.findings:
            lvl = "error" if f.severity >= rep.block_at else "warning"
            print(f"::{lvl} title={f.rule} {f.regulation}::{f.subject}: {f.message}")
    else:
        print(f"{rep.service}@{rep.version}: {'BLOCKED' if rep.blocked else 'PASS'} "
              f"({len(rep.findings)} findings, {len(rep.waived)} waived)")
        for f in rep.findings:
            print(f"  [{f.severity.name:8}] {f.rule} {f.subject}: {f.message}  ({f.regulation})")
    return 1 if rep.blocked else 0


def _prei_demo(args) -> int:
    from .simulate import _snapshot
    from .prei import RuntimeMonitor
    rng = random.Random(args.seed)
    mon = RuntimeMonitor()
    print("day  PREI   band   alert")
    for day in range(1, 31):
        since = max(0, day - 14 + 1)
        res, sig = mon.ingest(_snapshot(rng, "demo", day, args.kind if since else None, since))
        print(f"{day:>3}  {res.score:5.1f}  {res.band:5}  {'DRIFT: ' + sig.reason if sig.alert else ''}")
    return 0


def _simulate(args) -> int:
    from .simulate import Assumptions, format_report, run
    a = Assumptions(seed=args.seed, releases=args.releases, services=args.services)
    res = run(a)
    print(json.dumps(res, indent=2) if args.json else format_report(res))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="lpmsga", description="LP-MSGA governance toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gate", help="run compliance gates on a privacy manifest")
    g.add_argument("manifest")
    g.add_argument("--baseline", help="manifest from the main branch for diff rules")
    g.add_argument("--block-at", default="high", choices=["low", "medium", "high", "critical"])
    g.add_argument("--format", default="text", choices=["text", "json", "github"])
    g.set_defaults(fn=_gate)
    d = sub.add_parser("prei-demo", help="show runtime drift detection on a synthetic series")
    d.add_argument("--kind", default="retention", choices=["retention", "sensitivity", "minor", "endpoint"])
    d.add_argument("--seed", type=int, default=7)
    d.set_defaults(fn=_prei_demo)
    s = sub.add_parser("simulate", help="run the longitudinal LMPR vs LP-MSGA benchmark")
    s.add_argument("--seed", type=int, default=2026)
    s.add_argument("--releases", type=int, default=1850)
    s.add_argument("--services", type=int, default=240)
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=_simulate)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
