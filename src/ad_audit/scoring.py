from collections import Counter
from dataclasses import dataclass

from .checks import Finding
from .severity import Severity

BASE_WEIGHT = {Severity.CRITICAL: 20, Severity.HIGH: 10, Severity.MEDIUM: 5, Severity.LOW: 2, Severity.INFO: 0}
EXTRA_PER_FINDING = 1
EXTRA_CAP = 5
RATINGS = [(70, "critical"), (45, "high"), (20, "medium"), (1, "low"), (0, "clean")]


@dataclass(frozen=True)
class Score:
    value: int
    rating: str
    counts: dict[str, int]


def score(findings: list[Finding]) -> Score:
    by_check: dict[str, list[Finding]] = {}
    for finding in findings:
        by_check.setdefault(finding.check_id, []).append(finding)
    total = 0
    for items in by_check.values():
        worst = max(f.severity for f in items)
        if worst == Severity.INFO:
            continue
        total += BASE_WEIGHT[worst] + min(len(items) - 1, EXTRA_CAP) * EXTRA_PER_FINDING
    value = min(total, 100)
    rating = next(name for limit, name in RATINGS if value >= limit)
    counter = Counter(f.severity for f in findings)
    counts = {s.label: counter.get(s, 0) for s in sorted(Severity, reverse=True)}
    return Score(value, rating, counts)
