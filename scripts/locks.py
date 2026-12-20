"""Reproduce the npm lockfile comparison cohort. No npm commands or artifact downloads."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import re
from collections import Counter
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Literal

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "sources.json"
RAW_HOST = "raw.githubusercontent.com"
MAX_BYTES = 8_388_608
REGISTRY = "https://registry.npmjs.org/"
type Split = Literal["train", "holdout"]


@dataclass(frozen=True, slots=True)
class Pin:
    commit: str
    date: str
    sha256: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-f0-9]{40}", self.commit):
            raise ValueError("Invalid commit")
        if not re.fullmatch(r"[a-f0-9]{64}", self.sha256):
            raise ValueError("Invalid lock digest")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", self.date):
            raise ValueError("Expected a UTC observation time")
        datetime.fromisoformat(self.date)


@dataclass(frozen=True, slots=True)
class Snapshot(Pin):
    raw: bytes = field(repr=False)
    path: Path


@dataclass(frozen=True, slots=True)
class Transition:
    project: str
    split: Split
    before: Snapshot
    after: Snapshot


def _pin(row: list[object], license_count: int) -> Pin:
    match row:
        case [str(commit), str(date), str(sha), int(index)] if 0 <= index < license_count:
            return Pin(commit, date, sha)
        case _:
            raise ValueError("Missing observation or license reference")


def pins() -> Iterator[tuple[str, Split, Pin, Pin]]:
    """The first parent and child may each occur in more than one comparison."""
    source = json.loads(FIXTURE.read_bytes())
    projects: set[str] = set()
    children: set[str] = set()
    for cohort in source["projects"]:
        repo = cohort["project"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*", repo):
            raise ValueError("Invalid public project")
        split = cohort["split"]
        if split not in ("train", "holdout") or repo.casefold() in projects:
            raise ValueError("Invalid project split")
        projects.add(repo.casefold())
        for pair in cohort["pairs"]:
            before = _pin(pair["before"], len(cohort["licenses"]))
            after = _pin(pair["after"], len(cohort["licenses"]))
            if before.sha256 == after.sha256 or before.date >= after.date:
                raise ValueError("Expected a changed lock with increasing commit times")
            if after.commit in children:
                raise ValueError("Duplicate child commit")
            children.add(after.commit)
            yield repo, split, before, after


def _check(raw: bytes, pin: Pin) -> None:
    if len(raw) > MAX_BYTES or hashlib.sha256(raw).hexdigest() != pin.sha256:
        raise ValueError(f"Unexpected lock bytes at {pin.commit}")


def _read(directory: Path, pin: Pin) -> Snapshot:
    path = directory / f"{pin.commit}.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing regular lockfile for {pin.commit}")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    _check(raw, pin)
    return Snapshot(pin.commit, pin.date, pin.sha256, raw, path)


def transitions(directory: Path) -> Iterator[Transition]:
    """Iterate verified lock bytes without retaining the whole cohort in memory."""
    for repo, split, before, after in pins():
        yield Transition(repo, split, _read(directory, before), _read(directory, after))


def fetch(directory: Path) -> None:
    """Fetch only pinned public JSON from a fixed host. No redirects or authentication."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(http.client.HTTPSConnection(RAW_HOST, timeout=30)) as connection:
        for repo, _, before, after in pins():
            for pin in (before, after):
                path = directory / f"{pin.commit}.json"
                if path.exists():
                    _read(directory, pin)
                    continue
                connection.request(
                    "GET",
                    f"/{repo}/{pin.commit}/package-lock.json",
                    headers={"User-Agent": "agent-pkg-firewall/1 (lockfile study)"},
                )
                response = connection.getresponse()
                if response.status != 200:
                    raise ValueError(f"Public lockfile returned HTTP {response.status}")
                raw = response.read(MAX_BYTES + 1)
                _check(raw, pin)
                with path.open("xb") as output:
                    output.write(raw)


def _inventory(raw: bytes) -> tuple[int, set[tuple[str, str]]]:
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized lock")
    obj = json.loads(raw)
    if (
        not isinstance(obj, dict)
        or type(obj.get("lockfileVersion")) is not int
        or obj["lockfileVersion"] not in (2, 3)
    ):
        raise ValueError("Expected npm lockfile version 2 or 3")
    entries = obj.get("packages")
    if not isinstance(entries, dict):
        raise ValueError("Expected npm packages map")
    seen: set[tuple[str, str]] = set()
    for path, entry in entries.items():
        if not isinstance(entry, dict):
            raise ValueError("Malformed lock entry")
        if not path.startswith("node_modules/") or entry.get("link"):
            continue
        version = entry.get("version")
        source = entry.get("resolved")
        name = entry.get("name", path.rsplit("node_modules/", 1)[-1])
        if not isinstance(source, str) or not source.startswith(REGISTRY):
            continue
        if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
            continue
        seen.add((name, version))
    return obj["lockfileVersion"], seen


def observations(raw: bytes) -> set[tuple[str, str]]:
    """Count observed names and versions, independent of the enforcement policy."""
    return _inventory(raw)[1]


def summary(directory: Path) -> dict[str, object]:
    distinct: dict[str, set[tuple[str, str]]] = {"train": set(), "holdout": set()}
    projects: dict[str, set[str]] = {"train": set(), "holdout": set()}
    revisions: set[str] = set()
    digests: set[str] = set()
    formats: Counter[str] = Counter()
    comparisons: Counter[str] = Counter()
    deltas: Counter[str] = Counter()
    for change in transitions(directory):
        group = change.split
        projects[group].add(change.project)
        comparisons[group] += 1
        first, prior = _inventory(change.before.raw)
        second, current = _inventory(change.after.raw)
        formats[f"v{first}_to_v{second}"] += 1
        revisions.update((change.before.commit, change.after.commit))
        digests.update((change.before.sha256, change.after.sha256))
        distinct[group].update(prior, current)
        if prior != current:
            deltas[group] += 1
    left, right = distinct["train"], distinct["holdout"]
    return {
        "transitions": comparisons.total(),
        "projects": sum(len(values) for values in projects.values()),
        "distinct_commits": len(revisions),
        "distinct_lock_digests": len(digests),
        "distinct_name_versions": len(left | right),
        "shared_name_versions": len(left & right),
        "formats": dict(formats),
        "splits": {
            key: {
                "projects": len(projects[key]),
                "transitions": comparisons[key],
                "changed_name_version_set": deltas[key],
                "distinct_name_versions": len(values),
            }
            for key, values in distinct.items()
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Private directory outside the repository")
    parser.add_argument("--fetch", action="store_true", help="Download missing pinned lockfiles")
    args = parser.parse_args()
    try:
        if args.fetch:
            fetch(args.directory)
        actual = summary(args.directory)
        if actual != json.loads(FIXTURE.read_bytes())["totals"]:
            raise ValueError("Unexpected aggregate counts")
        print(json.dumps(actual, sort_keys=True, indent=2))
    except (OSError, ValueError, http.client.HTTPException) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
