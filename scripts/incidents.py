"""Offline replay of dated, exact OpenSSF report metadata. No package retrieval."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import platform
import re
import sys
import tarfile
from collections import Counter
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from typing import BinaryIO

from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from pkgwall.evidence import HARD_BLOCKS, assess, normalize_name  # noqa: E402

# UTC day-end, OpenSSF commit, SHA-256 of sorted metadata projection.
SNAPSHOTS = {
    "2025-06-30": (
        "a87844b311506f741f969ac53b1379272eb86329",
        "4686f8db9cb91f020f34a4c3faf08a89b9df8e84ca541b2e5a00fcc3ee5f0c6f",
    ),
    "2025-12-31": (
        "f74a5f6e8da7c98ed09921bda207e9c6296cf151",
        "0b9cde5d89c1598a5ad82e6fe164aee896161b358345709822aad36f2ee70b53",
    ),
    "2026-06-30": (
        "710441bca299763ff436411cca764885c86d4dc3",
        "13d5884a02d1cb8893232928697c1d12ccf1325a28a14008f44b641c6036f789",
    ),
}
type Key = tuple[str, str, str]
type Index = dict[Key, int]


def _cutoff(date: str) -> int:
    return int(datetime.fromisoformat(date).replace(tzinfo=UTC).timestamp()) + 86_399


def _check(raw: bytes, date: str) -> None:
    if hashlib.sha256(raw).hexdigest() != SNAPSHOTS[date][1]:
        raise ValueError("Metadata projection differs from the pinned source")


def project(source: BinaryIO, date: str) -> bytes:
    """Stream the upstream report export. Never unpack the repository or follow links."""
    prefix = ["malicious-packages-" + SNAPSHOTS[date][0], "osv", "malicious"]
    rows: list[str] = []
    with (
        gzip.GzipFile(fileobj=source) as stream,
        tarfile.open(fileobj=stream, mode="r|", bufsize=65536) as archive,
    ):
        for entry in archive:
            parts = entry.name.split("/")
            if len(parts) < 5 or parts[:3] != prefix or parts[3] not in {"npm", "pypi"}:
                continue
            if not entry.isfile() or not parts[-1].endswith(".json") or entry.size > 4_194_304:
                continue
            content = archive.extractfile(entry)
            if content is None:
                raise ValueError("Missing report data")
            with closing(content):
                obj = json.load(content)
            if (
                obj.get("withdrawn")
                or not obj.get("id", "").startswith("MAL-")
                or not obj.get("published")
            ):
                continue
            for affected in obj.get("affected", []):
                package = affected.get("package", {})
                eco = package.get("ecosystem", "").lower()
                if eco != parts[3] or not package.get("name"):
                    continue
                for version in affected.get("versions") or []:
                    row = [eco, package["name"], version, obj["published"], obj["id"]]
                    if all(isinstance(x, str) and x and len(x) <= 512 for x in row):
                        rows.append(json.dumps(row, separators=(",", ":")))
    raw = ("\n".join(sorted(rows)) + "\n").encode("ascii")
    _check(raw, date)
    return raw


def _supported(eco: str, version: str) -> bool:
    if not 0 < len(version) <= 128:
        return False
    if eco == "npm":
        return bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?", version))
    try:
        return eco == "pypi" and str(Version(version)) == version
    except InvalidVersion:
        return False


def index(raw: bytes, cutoff: int) -> tuple[Index, dict[str, int]]:
    result: Index = {}
    counts: Counter[str] = Counter()
    for line in raw.splitlines():
        eco, name, version, published, _ = json.loads(line)
        counts["projected_rows"] += 1
        canonical = normalize_name(eco, name)
        if not canonical or not _supported(eco, version):
            counts["unsupported_identity"] += 1
            continue
        try:
            at = datetime.fromisoformat(published)
        except ValueError:
            counts["invalid_publication"] += 1
            continue
        if at.tzinfo is None or at.timestamp() <= 0:
            counts["invalid_publication"] += 1
            continue
        if at.timestamp() >= cutoff:
            counts["future_publication"] += 1
            continue
        key = (eco, canonical, version)
        epoch = int(at.timestamp())
        if key in result:
            counts["duplicate_coordinates"] += 1
        result[key] = min(epoch, result.get(key, epoch))
    counts["distinct_coordinates"] = len(result)
    return result, dict(counts)


def replay(earlier: Index, later: Index, cutoff: int, ecosystem: str) -> dict[str, object]:
    """Score only the lookup path. No facts about artifacts are synthesized."""
    known = unknown = unexpected = backdated = unseen = 0
    names = {name for eco, name, _ in earlier if eco == ecosystem}
    elapsed: list[int] = []
    for key in sorted(later):
        eco, name, version = key
        if eco != ecosystem:
            continue
        start = perf_counter_ns()
        report = earlier.get(key)
        record = (
            None
            if report is None
            else {
                "ecosystem": eco,
                "name": name,
                "version": version,
                "observed_at": cutoff - 1,
                "reports": [report],
            }
        )
        flags = assess(eco, name, version, "", record, cutoff - 1)
        blocked = bool(HARD_BLOCKS.intersection(flags))
        elapsed.append(perf_counter_ns() - start)
        if report is None:
            unknown += 1
            unseen += int(name not in names)
            backdated += int(later[key] < cutoff)
            unexpected += int(blocked or flags != ("evidence_missing",))
        else:
            known += 1
            unexpected += int(not blocked or "known_report" not in flags)
    return {
        "later_coordinates": known + unknown,
        "known_at_cutoff": known,
        "unknown_at_cutoff": unknown,
        "unknown_with_earlier_publication_date": backdated,
        "unknown_with_later_publication_date": unknown - backdated,
        "unknown_with_unseen_name": unseen,
        "earlier_only_coordinates": sum(k[0] == ecosystem and k not in later for k in earlier),
        "routing_disagreements": unexpected,
        "lookup_median_us": median(elapsed) / 1000 if elapsed else None,
        "lookup_p95_us": sorted(elapsed)[math.ceil(len(elapsed) * 0.95) - 1] / 1000
        if elapsed
        else None,
    }


def compare_locks(locks: Path, history: dict[int, Index]) -> dict[str, dict[str, int]]:
    from scripts.locks import observations, transitions

    result: dict[str, Counter[str]] = {"train": Counter(), "holdout": Counter()}
    final = history[max(history)]
    for row in transitions(locks):
        tally = result[row.split]
        timestamp = int(datetime.fromisoformat(row.after.date).timestamp())
        cut = max((d for d in history if d <= timestamp), default=0)
        tally["changed_locks"] += 1
        if not cut:
            tally["without_prior_snapshot"] += 1
        coordinates = observations(row.after.raw)
        tally["within_lock_distinct_coordinates"] += len(coordinates)
        for name, version in coordinates:
            key = ("npm", name, version)
            tally["in_final_snapshot"] += int(key in final)
            if cut:
                tally["with_prior_snapshot"] += 1
                tally["prior_matches"] += int(key in history[cut])
                tally["only_in_final_vs_prior"] += int(key in final and key not in history[cut])
    return {split: dict(counts) for split, counts in result.items()}


def evaluate(root: Path, locks: Path | None = None) -> dict[str, object]:
    snapshots: dict[str, object] = {}
    transitions: dict[str, object] = {}
    previous: tuple[str, Index] | None = None
    history: dict[int, Index] = {}
    for date, (commit, digest) in SNAPSHOTS.items():
        path = root / (date + ".jsonl")
        raw = path.read_bytes()
        _check(raw, date)
        current, counts = index(raw, _cutoff(date))
        history[_cutoff(date)] = current
        snapshots[date] = {"commit": commit, "sha256": digest, **counts}
        if previous is not None:
            prior, before = previous
            transitions[prior + "_to_" + date] = {
                eco: replay(before, current, _cutoff(prior), eco) for eco in ("npm", "pypi")
            }
        previous = date, current
    return {
        "source": "https://github.com/ossf/malicious-packages",
        "python": platform.python_version(),
        "platform": platform.system(),
        "snapshots": snapshots,
        "transitions": transitions,
        "historical_locks": compare_locks(locks, history) if locks else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path, help="Directory of private metadata projections")
    parser.add_argument("--locks", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--project", choices=SNAPSHOTS, help="Read the pinned repository export on stdin"
    )
    mode.add_argument("--write-report", action="store_true")
    args = parser.parse_args()
    try:
        if args.project is not None:
            if args.data.resolve().is_relative_to(ROOT):
                parser.error("Keep advisory metadata outside the repository")
            raw = project(sys.stdin.buffer, args.project)
            args.data.mkdir(parents=True, exist_ok=True)
            with (args.data / (args.project + ".jsonl")).open("xb") as output:
                output.write(raw)
            return
        report = evaluate(args.data, args.locks)
    except (OSError, ValueError, tarfile.TarError):
        parser.exit(2, "Cannot verify the private inputs. See docs/incidents.md.\n")
    body = json.dumps(report, sort_keys=True, indent=2)
    if args.write_report:
        target = ROOT / "reports" / "incidents.json"
        target.parent.mkdir(exist_ok=True)
        target.write_text(body + "\n", encoding="utf-8", newline="\n")
    print(body)


if __name__ == "__main__":
    main()
