"""Minimal CVSS v3.0/v3.1 base-score computation from a vector string.

OSV reports CVSS severity as a vector string (e.g.
``CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H``) rather than a numeric score.
This computes the base score per the official CVSS v3.1 specification so the
severity classification reflects the real impact instead of a default.

CVSS v4.0 vectors use a different formula and are not computed here; callers
fall back to other severity signals for those.
"""

from __future__ import annotations

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    """CVSS 3.1 roundup: smallest one-decimal number >= value."""
    return math.ceil(round(value * 100000) / 10000) / 10


def cvss_base_score(vector: str) -> float | None:
    """Return the CVSS v3.0/3.1 base score for ``vector``, or None if unparseable."""
    if not vector.startswith(("CVSS:3.0", "CVSS:3.1")):
        return None

    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        key, _, val = part.partition(":")
        if val:
            metrics[key] = val

    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        scope_changed = metrics["S"] == "C"
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        conf = _CIA[metrics["C"]]
        integ = _CIA[metrics["I"]]
        avail = _CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - (1.0 - conf) * (1.0 - integ) * (1.0 - avail)
    impact = (
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        if scope_changed
        else 6.42 * iss
    )

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0

    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))
