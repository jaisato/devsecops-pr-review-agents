"""Best-effort CWE -> OWASP Top 10:2025 (and OWASP LLM Top 10:2025) mapping.

The official OWASP mapping does not cover every CWE; unknown CWEs simply map to no
category instead of being forced into the wrong bucket.
"""

from __future__ import annotations

import re

OWASP_2025: dict[str, str] = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging and Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM05:2025": "Improper Output Handling",
}

_CWE_TO_OWASP: dict[int, tuple[str, ...]] = {}


def _register(category: str, cwes: list[int]) -> None:
    for cwe in cwes:
        _CWE_TO_OWASP[cwe] = (*_CWE_TO_OWASP.get(cwe, ()), category)


_register(
    "A01:2025",
    [
        22,
        23,
        35,
        59,
        200,
        201,
        219,
        264,
        275,
        276,
        284,
        285,
        352,
        359,
        377,
        402,
        425,
        441,
        497,
        538,
        540,
        548,
        552,
        566,
        601,
        639,
        651,
        668,
        706,
        862,
        863,
        913,
        918,
        922,
        1275,
    ],
)
_register("A02:2025", [16, 215, 489, 611, 614, 756, 776, 942, 1004, 1032, 1174])
_register("A03:2025", [1104, 1357, 1395])
_register(
    "A04:2025",
    [
        261,
        296,
        310,
        319,
        321,
        322,
        323,
        324,
        325,
        326,
        327,
        328,
        329,
        330,
        331,
        335,
        336,
        337,
        338,
        340,
        347,
        523,
        720,
        757,
        759,
        760,
        780,
        818,
        916,
    ],
)
_register(
    "A05:2025",
    [
        20,
        74,
        75,
        77,
        78,
        79,
        80,
        83,
        87,
        88,
        89,
        90,
        91,
        93,
        94,
        95,
        96,
        97,
        98,
        99,
        113,
        116,
        138,
        184,
        470,
        471,
        564,
        610,
        643,
        644,
        652,
        917,
        1336,
        1427,
    ],
)
_register(
    "A06:2025",
    [
        73,
        183,
        213,
        235,
        256,
        257,
        266,
        269,
        311,
        312,
        313,
        316,
        362,
        367,
        419,
        430,
        434,
        444,
        451,
        472,
        501,
        522,
        525,
        539,
        579,
        598,
        602,
        642,
        646,
        650,
        653,
        656,
        657,
        799,
        807,
        840,
        841,
        927,
        1021,
        1173,
    ],
)
_register(
    "A07:2025",
    [
        255,
        259,
        287,
        288,
        290,
        294,
        295,
        297,
        300,
        302,
        304,
        306,
        307,
        346,
        384,
        521,
        613,
        620,
        640,
        798,
        940,
        1216,
        1390,
        1391,
        1392,
        1393,
    ],
)
_register("A08:2025", [345, 353, 426, 494, 502, 565, 784, 829, 830, 915, 1321])
_register("A09:2025", [117, 223, 532, 778])
_register("A10:2025", [209, 234, 248, 252, 274, 280, 391, 394, 396, 397, 460, 476, 636, 703, 754, 755])
_register("LLM01:2025", [1427])
_register("LLM05:2025", [1426])

_CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,5})", re.IGNORECASE)


def normalize_cwe(value: str | int) -> str | None:
    """Return ``CWE-<n>`` or ``None`` when the value is not a CWE identifier."""
    if isinstance(value, int):
        return f"CWE-{value}" if value > 0 else None
    match = _CWE_RE.search(value)
    if match is None:
        return f"CWE-{int(value)}" if value.isdigit() and int(value) > 0 else None
    return f"CWE-{int(match.group(1))}"


def owasp_for_cwes(cwes: list[str]) -> list[str]:
    categories: list[str] = []
    for cwe in cwes:
        normalized = normalize_cwe(cwe)
        if normalized is None:
            continue
        for category in _CWE_TO_OWASP.get(int(normalized.split("-")[1]), ()):
            if category not in categories:
                categories.append(category)
    return categories


def owasp_label(category: str) -> str:
    name = OWASP_2025.get(category)
    return f"{category} {name}" if name else category
