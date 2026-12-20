# What was observable when a build ran?

I used three dated repository snapshots of the [OpenSSF malicious package reports](https://github.com/ossf/malicious-packages) under the upstream [license](https://github.com/ossf/malicious-packages/blob/main/LICENSE). Only aggregate counts and pins are distributed. See [the saved report](../reports/incidents.json) and [projection code](../scripts/incidents.py).

The importer reads JSON reports from the public advisory repository in memory. It does not fetch reported package archives, unpack the repository on disk or load package code. The local projection retains ecosystem, package, explicit version, publication date and advisory ID. Withdrawn and oversized reports, records without explicit affected versions, unsupported version formats and unsupported identities do not count. Each coordinate uses its earliest valid publication date strictly before the indicated UTC cutoff. This deliberately misses ranges and reports that affect all versions without an explicit list.

| UTC date | Projected version rows | Distinct supported coordinates |
| --- | ---: | ---: |
| 2025-06-30 | 23,393 | 23,372 |
| 2025-12-31 | 35,673 | 35,652 |
| 2026-06-30 | 46,592 | 46,571 |

For each later coordinate I queried the prior snapshot and exercised the evidence rule. Earlier exact reports trigger a blocking signal. Missing entries remain unknown. No package provenance, age or reputation was invented for this test.

| June 2026 coordinates | Already present in December 2025 | Missing in December | Missing despite earlier publication date |
| --- | ---: | ---: | ---: |
| npm | 28,021 | 8,661 | 275 |
| PyPI | 7,630 | 2,259 | 26 |

All 46,571 classifications agreed with that lookup policy. This only checks routing and availability of information. It cannot estimate the rate of discovery of new threats. In particular, filtering a current feed on publication date would leak 301 earlier-dated records that the older export did not contain.

## Join to actual proposed lock changes

I deduplicated exact npm names and versions within each updated lock, retaining repeat observations across locks. For each change I used the latest snapshot ending before that commit. The 110 earlier changes and one of the 120 holdout changes predate the first cutoff. Among 91,572 observations from the remaining 119 holdout changes there were zero exact prior matches. The final snapshot had zero exact overlaps across both cohorts. Neither result supplies ground truth for benign packages.

## Reproduce in Bash

Install the development environment and fetch [the pinned lockfiles](data.md) first. Stream each pinned report archive to the importer. It checks the projected bytes against an expected SHA-256 before creating the local file. Choose a fresh directory, keep report data private and use an isolated worker with adequate time, memory and disk limits. The exports include hundreds of thousands of reports.

~~~sh
set -eo pipefail
python -c 'from scripts.incidents import SNAPSHOTS as s; [print(day,entry[0]) for day,entry in s.items()]' |
while read -r day commit; do
  curl -fsSL "https://codeload.github.com/ossf/malicious-packages/tar.gz/$commit" |
    python -m scripts.incidents ../pkg-incidents --project "$day"
done
python -m scripts.incidents ../pkg-incidents --locks ../pkg-data
~~~

Append `--write-report` only when intentionally regenerating results. Local latency will vary. A projection checksum failure invalidates that replay. Review any upstream change before changing a pin.
