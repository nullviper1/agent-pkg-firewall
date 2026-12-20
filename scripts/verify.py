"""Check release arithmetic and replay public policy cases without network access."""

import json
from collections import Counter

from pkgwall.report import findings
from scripts.evaluate import ROOT, cases, rates
from scripts.incidents import SNAPSHOTS
from scripts.locks import FIXTURE, pins


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("release evidence mismatch")


def main() -> None:
    files = ROOT / "reports"
    benchmark = json.loads((files / "benchmark.json").read_bytes())
    cohort = json.loads(FIXTURE.read_bytes())["totals"]
    require(benchmark["cohort"] == cohort)
    require(len(list(pins())) == cohort["transitions"] >= 200)
    require(cohort["distinct_name_versions"] >= 10000)
    results = cases()
    require(len(results) == benchmark["policy_cases"] == 20)
    require(json.loads((files / "example.sarif").read_bytes()) == findings(results))
    for name, split in cohort["splits"].items():
        single = benchmark["splits"][name]
        count = split["transitions"]
        base = split["changed_name_version_set"]
        require(single["projects"] == split["projects"])
        require(single["changes"] == single["missing_archive_evidence"] == count)
        require(single["signed_digest"] == rates(Counter(tp=count, tn=count)))
        require(single["name_version_sets"] == rates(Counter(tp=base, tn=count, fn=count - base)))
        for timing in ("warm", "read_parse_hash_verify"):
            require(0 < single[timing]["median_ms"] <= single[timing]["p95_ms"])
    incidents = json.loads((files / "incidents.json").read_bytes())
    for date, (commit, digest) in SNAPSHOTS.items():
        cut = incidents["snapshots"][date]
        require(cut["commit"] == commit and cut["sha256"] == digest)
        require(cut["projected_rows"] >= cut["distinct_coordinates"] > 0)
    require(len(incidents["transitions"]) == len(SNAPSHOTS) - 1)
    for name, groups in incidents["transitions"].items():
        later = incidents["snapshots"][name.split("_to_")[1]]
        require(
            sum(x["later_coordinates"] for x in groups.values()) == later["distinct_coordinates"]
        )
        for item in groups.values():
            require(item["routing_disagreements"] == 0)
            require(
                item["later_coordinates"] == item["known_at_cutoff"] + item["unknown_at_cutoff"]
            )
    for name, slice_ in incidents["historical_locks"].items():
        require(slice_["changed_locks"] == cohort["splits"][name]["transitions"])
    print("20 decisions replayed. Report counts and incident splits agree.")


if __name__ == "__main__":
    main()
