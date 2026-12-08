"""Non-parametric tests implemented with the standard library only."""
from __future__ import annotations

import math


def _rank(values):
    idx = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    ties = []
    i = 0
    while i < len(idx):
        j = i
        while j + 1 < len(idx) and values[idx[j + 1]] == values[idx[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[idx[k]] = avg
        if j > i:
            ties.append(j - i + 1)
        i = j + 1
    return ranks, ties


def _p_two_sided(z: float) -> float:
    return math.erfc(abs(z) / math.sqrt(2.0))


def mann_whitney_u(x, y) -> dict:
    """Two-sided Mann-Whitney U, normal approximation with tie + continuity correction."""
    n1, n2 = len(x), len(y)
    if n1 == 0 or n2 == 0:
        raise ValueError("both samples must be non-empty")
    ranks, ties = _rank(list(x) + list(y))
    r1 = sum(ranks[:n1])
    u1 = r1 - n1 * (n1 + 1) / 2.0
    n = n1 + n2
    mu = n1 * n2 / 2.0
    tie_term = sum(t ** 3 - t for t in ties)
    var = n1 * n2 / 12.0 * ((n + 1) - tie_term / (n * (n - 1)))
    if var <= 0:
        return {"U": u1, "z": 0.0, "p": 1.0, "cles": u1 / (n1 * n2)}
    z = (abs(u1 - mu) - 0.5) / math.sqrt(var)
    return {"U": u1, "z": z, "p": _p_two_sided(z), "cles": u1 / (n1 * n2)}


def wilcoxon_signed_rank(a, b) -> dict:
    """Two-sided Wilcoxon signed-rank on paired samples (zero differences dropped)."""
    if len(a) != len(b):
        raise ValueError("paired samples must have equal length")
    d = [x - y for x, y in zip(a, b) if x != y]
    n = len(d)
    if n == 0:
        return {"W": 0.0, "z": 0.0, "p": 1.0, "n": 0}
    ranks, ties = _rank([abs(v) for v in d])
    w_plus = sum(r for r, v in zip(ranks, d) if v > 0)
    mu = n * (n + 1) / 4.0
    var = n * (n + 1) * (2 * n + 1) / 24.0 - sum(t ** 3 - t for t in ties) / 48.0
    if var <= 0:
        return {"W": w_plus, "z": 0.0, "p": 1.0, "n": n}
    z = (abs(w_plus - mu) - 0.5) / math.sqrt(var)
    return {"W": w_plus, "z": z, "p": _p_two_sided(z), "n": n}
