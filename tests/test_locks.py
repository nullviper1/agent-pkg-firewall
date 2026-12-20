"""Verify cohort boundaries and import behavior without public network access."""

import hashlib
import io
import json
import re
from pathlib import Path

import pytest

from scripts import locks


def test_frozen_project_and_time_boundaries() -> None:
    data = json.loads(locks.FIXTURE.read_bytes())
    rows = list(locks.pins())
    assert len(rows) == len({(a.sha256, b.sha256) for _, _, a, b in rows}) == 230
    assert len({r.commit for _, _, a, b in rows for r in (a, b)}) == 457
    limits: dict[str, tuple[str, str]] = {}
    for group, size in [("train", 11), ("holdout", 12)]:
        subset = [r for r in rows if r[1] == group]
        dates = [r.date for _, _, a, b in subset for r in (a, b)]
        limits[group] = (min(dates), max(dates))
        assert len({r[0] for r in subset}) == size
        assert len(subset) == size * 10
    assert limits["train"][1] < limits["holdout"][0]
    for field in ("owner", "digest"):
        sets = [
            {
                repo.split("/")[0].casefold() if field == "owner" else r.sha256
                for repo, s, a, b in rows
                if s == group
                for r in (a, b)
            }
            for group in ("train", "holdout")
        ]
        assert sets[0].isdisjoint(sets[1])
    for project in data["projects"]:
        for item in project["licenses"]:
            assert item["spdx"] in {"MIT", "Apache-2.0", "BSD-3-Clause"}
            assert item["url"].startswith(f"https://github.com/{project['project']}/blob/")
            assert re.fullmatch("[a-f0-9]{64}", item["sha256"])
    counts = data["totals"]
    assert sum(counts["formats"].values()) == len(rows)
    assert counts["distinct_name_versions"] == (
        sum(s["distinct_name_versions"] for s in counts["splits"].values())
        - counts["shared_name_versions"]
    )


@pytest.mark.parametrize("version", [2, 3])
def test_census_distinguishes_locations_from_packages(version: int) -> None:
    row = {"version": "1.2.3", "resolved": locks.REGISTRY + "demo/-/demo-1.2.3.tgz"}
    packages = {
        "": row,
        "packages/demo": row,
        "node_modules/demo": row,
        "node_modules/b/node_modules/demo": row,
        "node_modules/alias": dict(row, name="demo"),
        "node_modules/@local/second": dict(row, version="1.2.4"),
        "node_modules/linked": dict(row, link=True),
        "node_modules/other": dict(row, resolved="https://registry.example/demo.tgz"),
        "node_modules/missing": {"version": "1.2.3"},
    }
    raw = json.dumps({"lockfileVersion": version, "packages": packages}).encode()
    assert locks.observations(raw) == {("demo", "1.2.3"), ("@local/second", "1.2.4")}


@pytest.mark.parametrize("raw", [b"{}", b"[]", b'{"lockfileVersion":1}', b'{"lockfileVersion":3}'])
def test_missing_package_map_is_not_a_clean_lock(raw: bytes) -> None:
    with pytest.raises(ValueError):
        locks.observations(raw)


def test_digest_checked_on_read(tmp_path: Path) -> None:
    _, _, before, _ = next(locks.pins())
    (tmp_path / f"{before.commit}.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="Unexpected lock bytes"):
        next(locks.transitions(tmp_path))


def test_fetch_pins_host_and_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = [b'{"lockfileVersion":2,"packages":{}}', b'{"lockfileVersion":3,"packages":{}}']
    rows = [
        [str(i) * 40, f"2025-01-0{i}T12:34:56Z", hashlib.sha256(body).hexdigest(), 0]
        for i, body in enumerate(raw, start=1)
    ]
    project = {
        "project": "owner/demo",
        "split": "train",
        "licenses": [{}],
        "pairs": [{"before": rows[0], "after": rows[1]}],
    }
    manifest = tmp_path / "pins.json"
    manifest.write_text(json.dumps({"projects": [project]}))
    monkeypatch.setattr(locks, "FIXTURE", manifest)
    paths: list[str] = []

    class Reply(io.BytesIO):
        status = 200

    class LocalConnection:
        def __init__(self, host: str, timeout: int) -> None:
            assert host == "raw.githubusercontent.com" and timeout > 0

        def request(self, method: str, url: str, headers: dict[str, str]) -> None:
            assert method == "GET"
            assert set(headers) == {"User-Agent"}
            paths.append(url)

        def getresponse(self) -> Reply:
            return Reply(raw[len(paths) - 1])

        def close(self) -> None:
            pass

    monkeypatch.setattr("http.client.HTTPSConnection", LocalConnection)
    locks.fetch(tmp_path)
    locks.fetch(tmp_path)
    assert paths == [f"/owner/demo/{r[0]}/package-lock.json" for r in rows]
    event = next(locks.transitions(tmp_path))
    assert [event.before.raw, event.after.raw] == raw
    assert locks.summary(tmp_path)["formats"] == {"v2_to_v3": 1}
