import json
from collections import Counter

from pkgwall.report import findings, render
from scripts.evaluate import cases, latency, rates
from scripts.incidents import _cutoff, index, replay


def test_replay() -> None:
    results = cases()
    assert len(results) == 20
    assert {x["decision"] for x in results} == {
        "source",
        "unresolved",
        "blocked",
        "review",
        "eligible",
        "snapshot_expired",
    }
    assert all(0 <= x["risk"] <= 100 for x in results)
    assert findings(results)["runs"][0]["tool"]["driver"]["name"] == "Agent Package Firewall"
    assert "&lt;tag&gt;" in render("audit", [("a", "<tag>")])
    assert latency([x * 1000 for x in range(1, 21)])["p95_ms"] == 0.019
    assert rates(Counter(tp=2, fn=1, fp=1, tn=4))["f1"] == 0.666667


def test_no_lookahead() -> None:
    early = _cutoff("2025-06-30")
    later = _cutoff("2025-12-31")

    def row(version: str, at: str) -> bytes:
        return json.dumps(["npm", "example", version, at + "T00:00:00Z", "MAL-example"]).encode()

    first = row("1.0.0", "2025-01-01")
    raw = b"\n".join([first, first, row("1.1.0", "2025-08-01"), row("*", "2024-01-01")])
    old, counts = index(raw, early)
    new, _ = index(raw + b"\n" + row("2.0.0", "2025-01-01"), later)
    assert (
        counts["duplicate_coordinates"]
        == counts["unsupported_identity"]
        == counts["future_publication"]
        == 1
    )
    result = replay(old, new, early, "npm")
    assert result["known_at_cutoff"] == result["unknown_with_earlier_publication_date"] == 1
    assert result["unknown_at_cutoff"] == 2
    assert result["routing_disagreements"] == 0
