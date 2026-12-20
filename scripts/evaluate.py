"""Measure review binding on changed real lock bytes and identical modeled replays."""

from __future__ import annotations

import argparse
import json
import math
import platform
import sys
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

if __package__ in ("", None):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pkgwall.domain import POLICY, Claims, Snapshot, assess_plan, signed, verify
from pkgwall.locks import Artifact, Plan, npm_identity, object_data, sha
from pkgwall.report import dump, findings, render
from scripts.locks import FIXTURE, observations, transitions
from tests.test_evidence import NOW, eligible

ROOT = Path(__file__).resolve().parents[1]


def cases() -> list[dict[str, Any]]:
    output = []
    for row in json.loads((ROOT / "fixtures/benchmark_data.json").read_bytes()):
        digest = sha(b"example")
        item = Artifact(
            ecosystem="npm",
            name="@demo/codec",
            version="1.0.0",
            source="https://registry.npmjs.org/@demo/codec/-/codec-1.0.0.tgz",
            sha256=digest,
            location="node_modules/@demo/codec",
            cues=row["cues"],
            integrity="fixture",
        )
        resolution = Plan(
            manager="npm", platform="example", lock=digest, manifest=digest, items=[item]
        )
        record = eligible("npm", item.name, item.version, digest, NOW)
        record["source"] = item.source
        for path, value in row["overrides"].items():
            if path.startswith("provenance."):
                record["provenance"][path.split(".")[1]] = value
            else:
                record[path] = value
        proposal = Snapshot(plan=resolution, records={digest: record}, captured=NOW, policy=digest)
        outcome = assess_plan(proposal, NOW + row["seconds"])
        if outcome["decision"] != row["expected"]:
            raise ValueError(row["label"] + " mismatch")
        output.append(outcome)
    return output


def latency(ns: list[int]) -> dict[str, float]:
    return {
        "median_ms": round(median(ns) / 1e6, 5),
        "p95_ms": round(sorted(ns)[math.ceil(len(ns) * 0.95) - 1] / 1e6, 5),
    }


def rates(counts: Counter[str]) -> dict[str, int | float]:
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    return dict(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(tp / max(1, tp + fp), 6),
        recall=round(tp / max(1, tp + fn), 6),
        f1=round(2 * tp / max(1, 2 * tp + fp + fn), 6),
    )


def measure(directory: Path) -> dict[str, Any]:
    totals = json.loads(FIXTURE.read_bytes())["totals"]
    output: dict[str, Any] = {
        "cohort": totals,
        "python": platform.python_version(),
        "platform": platform.system(),
        "policy_cases": len(cases()),
        "splits": {},
    }
    key = Ed25519PrivateKey.generate()
    pin = key.public_key().public_bytes_raw().hex()
    policy = sha(b"study")
    for split in ("train", "holdout"):
        scores: Counter[str] = Counter()
        baseline: Counter[str] = Counter()
        formats: Counter[str] = Counter()
        warm = []
        reread = []
        projects = set()
        changed = 0
        for row in transitions(directory):
            if row.split != split:
                continue
            projects.add(row.project)
            changed += 1
            old = observations(row.before.raw)
            before = row.before.sha256
            receipt = signed(
                key,
                Claims(
                    tenant="study",
                    project=sha(row.project.encode()),
                    reviewer="review",
                    curator="curator",
                    exception=None,
                    policy=policy,
                    ruleset=POLICY,
                    generation="study",
                    snapshot=before,
                    reference=before,
                    plan=before,
                    issued=NOW,
                    expires=NOW + 600,
                ),
            )
            scope = ("study", receipt.claims.project, policy, "study", NOW + 1)
            for expected, snapshot in [(False, row.before), (True, row.after)]:
                if (before != snapshot.sha256) != expected:
                    raise ValueError("label invariant")
                delta = old != observations(snapshot.raw)
                baseline[
                    ("tp" if expected else "fp") if delta else ("fn" if expected else "tn")
                ] += 1
                start = perf_counter_ns()
                decision = verify(receipt, pin, snapshot.sha256, *scope)["decision"]
                warm.append(perf_counter_ns() - start)
                start = perf_counter_ns()
                raw = snapshot.path.read_bytes()
                doc = object_data(raw)
                repeat = verify(receipt, pin, sha(raw), *scope)["decision"]
                reread.append(perf_counter_ns() - start)
                if repeat != decision or decision not in ("matches", "drift"):
                    raise ValueError("inconsistent decision")
                scores[
                    ("tp" if expected else "fp")
                    if decision == "drift"
                    else ("fn" if expected else "tn")
                ] += 1
                if expected:
                    supported = doc["lockfileVersion"] == 3
                    for path, entry in doc["packages"].items():
                        if not path:
                            continue
                        formats["rows"] += 1
                        try:
                            npm_identity(path, entry)
                        except ValueError:
                            formats["unresolved_rows"] += 1
                            supported = False
                    if supported:
                        formats["v3_identity_complete"] += 1
        output["splits"][split] = {
            "projects": len(projects),
            "changes": changed,
            "observations": formats,
            "signed_digest": rates(scores),
            "name_version_sets": rates(baseline),
            "warm": latency(warm),
            "read_parse_hash_verify": latency(reread),
            "missing_archive_evidence": changed,
        }
    return output


def write(report: dict[str, Any]) -> None:
    dest = ROOT / "reports"
    rows = report["splits"]["holdout"]
    (dest / "benchmark.json").write_text(dump(report) + "\n", encoding="utf-8")
    (dest / "review.html").write_text(
        render(
            "Can a new lock reuse the last review?",
            [
                ("Held-out projects", str(rows["projects"])),
                ("Changed lockfiles", str(rows["changes"])),
                ("Changed files missed by name/version sets", str(rows["name_version_sets"]["fn"])),
                ("Changed files accepted with prior signature", str(rows["signed_digest"]["fn"])),
                ("Unchanged replays rejected", str(rows["signed_digest"]["fp"])),
                ("Warm p95", str(rows["warm"]["p95_ms"]) + " ms"),
                (
                    "Missing archive evidence",
                    str(rows["missing_archive_evidence"]) + " of " + str(rows["changes"]),
                ),
                (
                    "Scope",
                    "Modeled approval over real lock digests. No determination of malicious intent.",
                ),
            ],
        )
        + "\n",
        encoding="utf-8",
    )
    (dest / "example.sarif").write_text(dump(findings(cases())) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=ROOT.parent / "pkg-data")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = measure(args.directory)
    if args.write:
        write(data)
    print(dump(data))


if __name__ == "__main__":
    main()
