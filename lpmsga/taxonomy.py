"""Four-tier data sensitivity and age-assurance taxonomy (mechanism 1)."""
from __future__ import annotations

import re
from enum import IntEnum
from typing import Optional


class Tier(IntEnum):
    T0_PUBLIC = 0      # non-personal / public
    T1_BASIC = 1       # basic personal identifiers
    T2_SENSITIVE = 2   # behavioural, social graph, coarse location
    T3_RESTRICTED = 3  # biometric, precise geolocation, health, government ID


class AgeBand(IntEnum):
    UNKNOWN = 0
    UNDER_13 = 1       # COPPA
    TEEN_13_15 = 2     # CCPA opt-in sale/share threshold (<16)
    TEEN_16_17 = 3
    ADULT = 4


class Assurance(IntEnum):
    NONE = 0
    DECLARED = 1          # self-declared birthdate
    SIGNAL_INFERRED = 2   # behavioural / device signals
    VERIFIED = 3          # document, parental, or third-party verification


# Maximum retention (days) per tier. Minor data gets MINOR_RETENTION_FACTOR of it.
MAX_RETENTION_DAYS = {
    Tier.T0_PUBLIC: 3650,
    Tier.T1_BASIC: 730,
    Tier.T2_SENSITIVE: 180,
    Tier.T3_RESTRICTED: 30,
}
MINOR_RETENTION_FACTOR = 0.5

# Risk weight per tier, used by the PREI.
TIER_WEIGHT = {
    Tier.T0_PUBLIC: 0.0,
    Tier.T1_BASIC: 1.0,
    Tier.T2_SENSITIVE: 4.0,
    Tier.T3_RESTRICTED: 10.0,
}

# Name-based hints used to catch under-declared tiers. Underscores are token
# boundaries, so "interface_version" does not match "face".
_HINTS = [
    (Tier.T3_RESTRICTED, r"(?<![a-z])(biometric|faceprint|face|voiceprint|gps|ssn|health|"
                         r"precise_location|exact_location|government_id|child_image)(?![a-z])"),
    (Tier.T2_SENSITIVE, r"(?<![a-z])(location|contacts?|contact_list|messages?|dm|chat|"
                        r"watch_history|search_history|behavior\w*|device_graph|ad_id|advertising_id|"
                        r"birth\w*|dob|age|school)(?![a-z])"),
    (Tier.T1_BASIC, r"(?<![a-z])(email|name|username|phone|ip_address|ip_addr|user_id|"
                    r"session_id|device_id|cookie\w*|address)(?![a-z])"),
]


def suggest_tier(field_name: str) -> Optional[Tier]:
    """Lower bound on a field's tier inferred from its name, or None."""
    n = field_name.lower()
    for tier, pat in _HINTS:
        if re.search(pat, n):
            return tier
    return None


def parse_tier(value) -> Optional[Tier]:
    if value is None or value == "":
        return None
    if isinstance(value, int):
        return Tier(value)
    s = str(value).strip().upper()
    if s.isdigit():
        return Tier(int(s))
    for t in Tier:
        if s == t.name or s == t.name.split("_")[0] or s == t.name.split("_", 1)[1]:
            return t
    raise ValueError(f"unknown tier: {value!r}")


def parse_assurance(value) -> Assurance:
    if value is None or value == "":
        return Assurance.NONE
    if isinstance(value, int):
        return Assurance(value)
    s = str(value).strip().upper()
    mapping = {"NONE": Assurance.NONE, "DECLARED": Assurance.DECLARED,
               "SIGNAL": Assurance.SIGNAL_INFERRED, "SIGNAL_INFERRED": Assurance.SIGNAL_INFERRED,
               "VERIFIED": Assurance.VERIFIED}
    if s not in mapping:
        raise ValueError(f"unknown age assurance: {value!r}")
    return mapping[s]
