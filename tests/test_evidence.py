"""Metadata-only checks. The fixture represents a trusted assertion, never a real signature."""

import hashlib
import io
import json
import tarfile
from typing import Any

import pytest

from pkgwall.evidence import DAY, HARD_BLOCKS, PREDICATE, assess
from scripts.incidents import SNAPSHOTS, index, project, replay

NOW = 1_800_000_000
DIGEST = "1" * 64
COORD = ("npm", "sample-pkg", "1.0.0", DIGEST)


def eligible(
    ecosystem: str = "npm",
    name: str = "sample-pkg",
    version: str = "1.0.0",
    sha256: str = DIGEST,
    as_of: int = NOW,
) -> dict[str, Any]:
    """Minimal positive contract for tests. No production evidence originates here."""
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "sha256": sha256,
        "observed_at": as_of,
        "released_at": as_of - 7 * DAY,
        "last_owner_change": 0,
        "reputation": "established",
        "protected_names": [],
        "reports": [],
        "provenance": {
            "verified": True,
            "predicate_type": PREDICATE,
            "subject_sha256": sha256,
            "builder": "build-A",
            "expected_builder": "build-A",
            "signer": "signer-A",
            "expected_signer": "signer-A",
        },
    }


def check(**changes: object) -> tuple[str, ...]:
    return assess(*COORD, eligible() | changes, NOW)


def test_absent_and_wrong_identity_are_different() -> None:
    assert assess(*COORD, None, NOW) == ("evidence_missing",)
    assert assess(*COORD, {}, NOW) == ("identity_unknown",)
    assert check() == ()
    assert check(name="other") == ("identity_mismatch",)
    assert check(version="1.0") == ("identity_mismatch",)
    assert check(ecosystem="pypi") == ("identity_mismatch",)
    assert check(sha256="2" * 64) == ("artifact_mismatch",)
    assert assess("npm", "sample-pkg", "1.0.0", "x", eligible(), NOW) == ("artifact_unknown",)


@pytest.mark.parametrize("field", list(eligible()))
def test_omitted_evidence_always_holds(field: str) -> None:
    record = eligible()
    record.pop(field)
    assert assess(*COORD, record, NOW)


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("observed_at", NOW + 1, "snapshot_future"),
        ("observed_at", NOW - DAY - 1, "snapshot_stale"),
        ("observed_at", True, "snapshot_unknown"),
        ("released_at", NOW + 1, "age_unknown"),
        ("released_at", NOW - 7 * DAY + 1, "new_release"),
        ("last_owner_change", NOW - 30 * DAY + 1, "recent_owner_change"),
        ("last_owner_change", False, "ownership_unknown"),
        ("reputation", "limited", "limited_reputation"),
        ("reputation", {}, "reputation_unknown"),
        ("reports", [NOW], "known_report"),
        ("reports", [NOW + 1], "reports_unknown"),
        ("reports", [True], "reports_unknown"),
        ("protected_names", [None], "neighbors_unknown"),
        ("protected_names", ["a"] * 1025, "neighbors_unknown"),
        ("provenance", None, "provenance_unknown"),
    ],
)
def test_review_cues(field: str, value: object, code: str) -> None:
    assert check(**{field: value}) == (code,)


def test_temporal_cutoffs_and_no_future_report_credit() -> None:
    assert check(observed_at=NOW - DAY, last_owner_change=NOW - 30 * DAY) == ()
    assert check(observed_at=NOW + 1, reports=[NOW]) == ("snapshot_future",)
    assert check(observed_at=NOW - 1, reports=[NOW]) == ("reports_unknown",)
    assert check(observed_at=NOW - DAY - 1, reports=[NOW - 2 * DAY]) == (
        "known_report",
        "snapshot_stale",
    )


def test_hard_block_precedes_review_without_losing_reasons() -> None:
    reasons = check(reports=[NOW, None, NOW], reputation="unknown", sha256="3" * 64)
    assert reasons == ("artifact_mismatch", "known_report", "reports_unknown", "reputation_unknown")
    assert HARD_BLOCKS.intersection(reasons) == {"known_report", "artifact_mismatch"}


@pytest.mark.parametrize(
    "field,value,code",
    [
        ("verified", 1, "provenance_unverified"),
        ("verified", False, "provenance_unverified"),
        ("subject_sha256", "0" * 64, "subject_mismatch"),
        ("subject_sha256", "x", "subject_unknown"),
        ("predicate_type", "unrecognized", "predicate_unknown"),
        ("builder", "other", "builder_mismatch"),
        ("expected_signer", "other", "signer_mismatch"),
        ("expected_builder", " ", "builder_unknown"),
        ("signer", None, "signer_unknown"),
    ],
)
def test_curator_assertion_binding(field: str, value: object, code: str) -> None:
    assert check(provenance=eligible()["provenance"] | {field: value}) == (code,)


@pytest.mark.parametrize(
    "name", ["sample-pkg2", "sample-pg", "samplx-pkg", "sample-kpg", "@team/sample-pkg"]
)
def test_close_name_is_only_review(name: str) -> None:
    result = check(protected_names=[name])
    assert result == ("close_name",)
    assert HARD_BLOCKS.isdisjoint(result)


def test_exact_canonical_name_is_not_a_neighbor() -> None:
    assert check(protected_names=["sample-pkg", "different"]) == ()
    record = eligible("pypi", "Sample__Pkg") | {"protected_names": ["sample.pkg"]}
    assert assess("pypi", *COORD[1:], record, NOW) == ()


def test_projection_is_metadata_only(monkeypatch: pytest.MonkeyPatch) -> None:
    date = "2025-06-30"
    sha = SNAPSHOTS[date][0]
    published = "2025-06-29T01:00:00Z"
    package = {"name": "sample", "ecosystem": "PyPI"}
    minimal = ["pypi", "sample", "1.0", published, "MAL-0000-0001"]
    expected = (json.dumps(minimal, separators=(",", ":")) + "\n").encode()
    monkeypatch.setitem(SNAPSHOTS, date, (sha, hashlib.sha256(expected).hexdigest()))
    stream = io.BytesIO()
    obj = {
        "id": minimal[-1],
        "published": published,
        "details": "private narrative",
        "affected": [{"package": package, "versions": ["1.0"]}, {"package": package}],
    }
    with tarfile.open(mode="w:gz", fileobj=stream) as archive:
        for i, item in enumerate((obj, obj | {"withdrawn": published})):
            entry = tarfile.TarInfo(f"malicious-packages-{sha}/osv/malicious/pypi/{i}.json")
            raw = json.dumps(item).encode()
            entry.size = len(raw)
            archive.addfile(entry, io.BytesIO(raw))
    stream.seek(0)
    assert project(stream, date) == expected
    monkeypatch.setitem(SNAPSHOTS, date, (sha, "0" * 64))
    stream.seek(0)
    with pytest.raises(ValueError, match="pinned source"):
        project(stream, date)


def test_earliest_publication_and_exclusive_cutoff() -> None:
    rows = [
        ["pypi", "Sample_p", "1.2", "1970-01-01T00:01:40Z", "a"],
        ["pypi", "sample.p", "1.2", "1970-01-01T00:00:40Z", "b"],
        ["pypi", "sample-p", "1.2.1", "1970-01-01T00:02:00Z", "c"],
        ["npm", "sample", "1.0.0", "missing", "d"],
        ["npm", "sample", "*", "1970-01-01T00:01:40Z", "e"],
    ]
    selected, counts = index("\n".join(map(json.dumps, rows)).encode(), 120)
    assert selected == {("pypi", "sample-p", "1.2"): 40}
    assert counts == {
        "projected_rows": 5,
        "distinct_coordinates": 1,
        "duplicate_coordinates": 1,
        "future_publication": 1,
        "unsupported_identity": 1,
        "invalid_publication": 1,
    }


def test_as_of_join_cannot_backfill_a_later_observation() -> None:
    first = {("pypi", "sample", "1.0"): 60, ("pypi", "old", "2.0"): 40}
    second = {
        ("pypi", "sample", "1.0"): 60,
        ("pypi", "sample", "1.0.0"): 61,
        ("pypi", "different", "1.0"): 140,
        ("npm", "sample", "1.0.0"): 60,
    }
    result = replay(first, second, 120, "pypi")
    assert result["known_at_cutoff"] == 1
    assert result["unknown_at_cutoff"] == 2
    assert result["unknown_with_earlier_publication_date"] == 1
    assert result["unknown_with_unseen_name"] == 1
    assert result["earlier_only_coordinates"] == 1
    assert result["routing_disagreements"] == 0
