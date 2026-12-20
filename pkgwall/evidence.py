"""Compare curated package facts at a decision instant. No fetching or signature verification."""

from __future__ import annotations

import re
from typing import Any, Literal, TypedDict

DAY = 86_400
PREDICATE = "https://slsa.dev/provenance/v1"
HARD_BLOCKS = frozenset(
    {
        "known_report",
        "identity_mismatch",
        "artifact_mismatch",
        "subject_mismatch",
        "builder_mismatch",
        "signer_mismatch",
    }
)
_DIGEST = re.compile("[0-9a-f]{64}")
_NPM = re.compile(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_][a-z0-9._-]*")
_PYPI = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?")


class Provenance(TypedDict):
    """Upstream verifier result and independent policy expectations."""

    verified: bool
    predicate_type: str
    subject_sha256: str
    builder: str
    expected_builder: str
    signer: str
    expected_signer: str


class Evidence(TypedDict):
    """Wire shape of a complete curator entry. Times are Unix seconds in UTC."""

    ecosystem: Literal["npm", "pypi"]
    name: str
    version: str
    sha256: str
    observed_at: int
    released_at: int
    last_owner_change: int
    reputation: Literal["established", "limited", "unknown"]
    protected_names: list[str]
    reports: list[int]
    provenance: Provenance


def _label(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 1024
        and value.isprintable()
        and value.strip() == value
    )


def normalize_name(ecosystem: str, value: object) -> str | None:
    """Apply the same project-name rules at import and decision time."""
    if not isinstance(value, str) or not 0 < len(value) <= 220:
        return None
    if ecosystem == "npm" and _NPM.fullmatch(value):
        return value
    if ecosystem == "pypi" and _PYPI.fullmatch(value):
        return re.sub("[-_.]+", "-", value).lower()
    return None


def _near(a: str, b: str) -> bool:
    """A single insertion, deletion, substitution, adjacent swap or different npm scope."""
    if a == b:
        return False
    if a.rsplit("/", 1)[-1] == b.rsplit("/", 1)[-1]:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    pos = next((i for i, ch in enumerate(a) if ch != b[i]), len(a))
    if len(a) < len(b):
        return a[pos:] == b[pos + 1 :]
    return a[pos + 1 :] == b[pos + 1 :] or (
        a[pos : pos + 2] == b[pos : pos + 2][::-1] and a[pos + 2 :] == b[pos + 2 :]
    )


def _compare_digest(actual: str, evidence: object, field: str, reasons: set[str]) -> None:
    if not isinstance(evidence, str) or not _DIGEST.fullmatch(evidence):
        reasons.add(f"{field}_unknown")
    elif actual != evidence:
        reasons.add(f"{field}_mismatch")


def _provenance(value: object, sha256: str, reasons: set[str]) -> None:
    if not isinstance(value, dict):
        reasons.add("provenance_unknown")
        return
    if value.get("verified") is not True:
        reasons.add("provenance_unverified")
        return
    if value.get("predicate_type") != PREDICATE:
        reasons.add("predicate_unknown")
    _compare_digest(sha256, value.get("subject_sha256"), "subject", reasons)
    for field in ("signer", "builder"):
        expected = value.get("expected_" + field)
        actual = value.get(field)
        if not _label(actual) or not _label(expected):
            reasons.add(f"{field}_unknown")
        elif actual != expected:
            reasons.add(f"{field}_mismatch")


def _history(record: dict[str, Any], observed: int, as_of: int, reasons: set[str]) -> None:
    released = record.get("released_at")
    if type(released) is not int or not 0 < released <= observed:
        reasons.add("age_unknown")
    elif as_of - released < 7 * DAY:
        reasons.add("new_release")
    transfer = record.get("last_owner_change")
    if type(transfer) is not int or not 0 <= transfer <= observed:
        reasons.add("ownership_unknown")
    elif transfer and as_of - transfer < 30 * DAY:
        reasons.add("recent_owner_change")
    reputation = record.get("reputation")
    if reputation == "limited":
        reasons.add("limited_reputation")
    elif reputation != "established":
        reasons.add("reputation_unknown")
    dates = record.get("reports")
    if not isinstance(dates, list):
        reasons.add("reports_unknown")
    else:
        for date in dates:
            if type(date) is not int or not 0 < date <= observed:
                reasons.add("reports_unknown")
            else:
                reasons.add("known_report")


def assess(
    ecosystem: str,
    name: str,
    version: str,
    sha256: str,
    record: dict[str, Any] | None,
    as_of: int,
) -> tuple[str, ...]:
    """Return sorted reason codes. A hard block takes precedence over review cues."""
    if not isinstance(record, dict):
        return ("evidence_missing",)
    candidate = normalize_name(ecosystem, name)
    if candidate is None or not _label(version):
        return ("identity_unknown",)
    other = normalize_name(ecosystem, record.get("name"))
    if other is None or not _label(record.get("version")) or not _label(record.get("ecosystem")):
        return ("identity_unknown",)
    if (record["ecosystem"], other, record["version"]) != (ecosystem, candidate, version):
        return ("identity_mismatch",)
    observed = record.get("observed_at")
    if type(as_of) is not int or as_of <= 0 or type(observed) is not int or observed <= 0:
        return ("snapshot_unknown",)
    if observed > as_of:
        return ("snapshot_future",)
    reasons: set[str] = set()
    if as_of - observed > DAY:
        reasons.add("snapshot_stale")
    _history(record, observed, as_of, reasons)
    if not isinstance(sha256, str) or not _DIGEST.fullmatch(sha256):
        reasons.add("artifact_unknown")
    else:
        _compare_digest(sha256, record.get("sha256"), "artifact", reasons)
        _provenance(record.get("provenance"), sha256, reasons)
    neighbors = record.get("protected_names")
    if not isinstance(neighbors, list) or len(neighbors) > 1024:
        reasons.add("neighbors_unknown")
    else:
        for item in neighbors:
            protected = normalize_name(ecosystem, item)
            if protected is None:
                reasons.add("neighbors_unknown")
            elif _near(candidate, protected):
                reasons.add("close_name")
    return tuple(sorted(reasons))
