# Agent Package Firewall

[![CI](https://github.com/nullviper1/agent-pkg-firewall/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/agent-pkg-firewall/actions/workflows/ci.yml)

A reviewer approves a dependency change. A later commit regenerates the lockfile. The build still has valid hashes, but whose approval covers those bytes?

This project binds one review to one offline install across pip, uv pip and npm ci. Use it on a controlled CI runner where an assistant or contributor can propose dependencies and a separate team owns the evidence and installation policy. The gate does not infer who wrote a change.

~~~console
$ pkg-wall demo
Reviewed matches risk 0
Changed drift risk 35
Expired expired risk 40
~~~

The demo generates a disposable Ed25519 key, signs a digest and checks it against a second lock and an expired clock. See [the benchmark](reports/benchmark.json), [the sample SARIF](reports/example.sarif) and [the local HTML summary](reports/review.html).

![pkg-wall demo output: reviewed matches, changed lockfile reports drift, expired approval is refused](docs/demo.png)

*Drawn from the real output of `pkg-wall demo`.*

## What the check adds

[pip hash checking](https://pip.pypa.io/en/stable/topics/secure-installs/), [uv hash checking](https://docs.astral.sh/uv/reference/cli/#uv-pip-install--require-hashes) and [npm ci](https://docs.npmjs.com/cli/v11/commands/npm-ci/) are useful build controls. Keep them enabled. This gate asks an additional question. Has the exact current plan received a fresh, unrevoked approval for this project? A perfectly consistent new lock can still fail that check.

~~~mermaid
flowchart LR
  A[Proposed lock and local archives] --> B[Offline planner]
  B --> C[Evidence curator]
  C --> D[FastAPI review service]
  E[Reviewer] --> D
  F[Exception owner] --> D
  D <--> G[(SQLite approvals and audit)]
  D --> H[Signed ten-minute receipt]
  H --> I[Read-only CI check]
  H --> J[Installer on trusted worker]
  B --> J
  J -->|Redeem once| D
  D -->|Signed nonce proof| J
  J --> K[Offline manager in private staging]
~~~

## Try it

Use a trusted checkout, Python 3.12 and a virtual environment. The server runs in Docker. The installer CLI runs on the host with a trusted package manager.

~~~sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation .
pkg-wall demo
python -m scripts.verify
python -m pytest -q
~~~

On Windows use `py -3.12 -m venv .venv` followed by `.\.venv\Scripts\Activate.ps1`. For a live, disposable integration check in Bash, select a unique Compose project. The optional native controls use packaging 26.2 and is-number 7.0.0 from official registries. The control scripts verify both pinned archive hashes and supply **modeled** provenance records. Run this in an isolated test environment only with pip, uv, Node and npm installed.

~~~sh
export COMPOSE_PROJECT_NAME=pkgwall-check-demo
docker compose build
docker compose run --rm -T --no-deps api pkg-wall init /state/app.db
docker compose up -d --no-build --wait
python -m scripts.native ../pkg-positive-controls
NATIVE_CONTROLS=../pkg-positive-controls python -m scripts.smoke
docker compose down
~~~

Omit the native preparation and run `python -m scripts.smoke` alone to test the approval lifecycle with inert bytes. The test recreates its service and generates fresh identities. The volume persists after shutdown. Follow [the operator guide](docs/operations.md) for a fresh deployment, enrollment, evidence, backup and rollback.

## GitHub integration

Use the [read-only Action](docs/action.md) in a trusted Ubuntu job with Python 3.12, protected verification settings and the prepared bundle and receipt. Pin a reviewed full commit for deployment. The release shorthand is shown here.

~~~yaml
- uses: nullviper1/agent-pkg-firewall@v0.1.1
~~~

`pkg-wall check pip bundle receipt.json --sarif results.sarif` exits nonzero on a mismatch. A match only proves the signed plan and local expiry. Enforce live revocation and single use with `pkg-wall install` at the install boundary. Do not give an untrusted pull request the installer identity or a fallback job.

## Measurements

I compared **230 real npm lock changes across 23 projects** with 230 modeled unchanged replays. The cohort contained 18,993 distinct name/version observations. The later holdout separated 12 projects from 11 earlier projects. See [provenance, split and licenses](docs/data.md).

| Held-out comparison | Changed locks detected | Unchanged rejected | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Name and version sets | 86/120 | 0/120 | 1.000 | 0.717 | 0.835 |
| Signed digest | 120/120 | 0/120 | 1.000 | 1.000 | 1.000 |

**Interpretation.** A positive means any byte change, including harmless formatting. A digest comparison should detect these by construction. The 34 extra detections quantify the blind spot of a name/version comparison. No change was labeled malicious. The experiment signs the historical lock digest in the receipt's plan field to isolate binding. Full installations bind the entire plan. There is no measured production false-positive rate.

On Windows with Python 3.12.16 the holdout p95 was **0.4195 ms** for a warm receipt check and **17.594 ms** for file read, JSON parse, hashing and verification. These are 240 timed comparisons per path with OS caching possible. They exclude archive processing, network, human review and native installation. Timing is descriptive.

**Compatibility is the main constraint.** Of 117,128 package rows in the changed holdout locks, 13,126 failed strict identity checks. Only seven of the 120 changed locks combined v3 with complete supported identity fields. All 120 lacked archives and independently curated evidence. None received a production install approval. Obtain actual client data on supported formats, time to review and benign holds before gating a build.

The [separate OpenSSF replay](docs/incidents.md) found 10,920 of 46,571 later reported versions missing from the prior snapshot. Among 91,572 held-out npm observations with an earlier snapshot, there were zero exact prior report matches. The gate treats absent evidence as unresolved. There is no incident detection rate for this workload.

To reproduce, first [download and check the lock cohort](docs/data.md). Then run `python scripts/evaluate.py ../pkg-data`. The `--write` switch replaces local reports. CI replays 20 focused policy regressions and verifies saved arithmetic without bulk downloads.

### Live integration run

Actual Windows output from the Docker-backed harness using Python 3.12.16, pip 26.3.1, uv 0.13.15 and npm 11.21.3. Elapsed times cover one run of local staging, live redemption and installation for each manager. Each successful control was followed by a rejected second consumption. The controls never imported installed package code.

~~~text
Signed exchange, replay after restart and withdrawal verified.
pip installed once 3099.3 ms
uv installed once 913.8 ms
npm installed once 3305.8 ms
Backup restored with new generation and signer.
~~~

## Decision and threat model

| Rule | Weight | Threat and behavior | Residual risk |
| --- | ---: | --- | --- |
| R1 | 40 | Wrong identity, signature or scope. Check active role and pin for every protected action. | A compromised host or trusted key can act with that authority. |
| R2 | 35 | Changed lock, archive, origin or plan. Bind exact bytes, path, manager, platform, manifest, evidence and policy. | A trusted reviewer can still authorize harmful bytes. |
| R3 | 25 | Release under seven days, ownership change under 30 days, limited reputation, near-name or lifecycle cue. Require a separate exception owner. | A name match or script cue alone cannot establish intent. |
| R4 | 40 | Known report, spent, expired or retired grant. Recheck on atomic redemption. | Work already authorized cannot be recalled. |
| R5 | 45 | Missing, stale or unverifiable evidence. Hold the request until refreshed. | The curator must supply trustworthy registry and provenance facts. |

The score adds unique weights up to 100. Explicit rules decide access. No score can override a hard block or missing verification. `pkg-wall scan setup.py` gives static AST review cues only. npm lifecycle hooks receive a static text check. Neither is a malware classifier. The upstream curator is responsible for verifying attestations and selecting trusted signer and builder identities. [PyPI's attestation model](https://docs.pypi.org/attestations/security-model/) explains why verified identity alone cannot establish safety.

~~~mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Hold: incomplete evidence
    Proposed --> Blocked: report or mismatch
    Proposed --> Exception: discretionary cue
    Exception --> Eligible: separate approval
    Proposed --> Eligible: all evidence checks pass
    Eligible --> Issued: reviewer signs request
    Issued --> Consumed: active roles and matching fresh plan
    Issued --> Invalid: expired, revoked, replaced or withdrawn
    Consumed --> [*]
    Invalid --> [*]
    Blocked --> [*]
    Hold --> Proposed: new evidence
~~~

## Operating boundary

Use as a single-host pilot. Each tenant and project has one active review. The API uses 30-second server challenges, Ed25519 proof, 45-second single-use intent tickets and SQLite audit events. Receipts last at most ten minutes and cannot outlive the one-hour submission window. A hard-coded policy version and a deployment policy digest bind the decision. Treat system time, the installer, service files, evidence curation, trusted toolchain and runner isolation as part of the security boundary.

The wrapper only controls jobs routed through it. Prevent direct package installation with independent CI and egress controls. The worker needs the full pre-resolved local archive set. There is no automatic approval, Internet-facing management plane, highly available database or built-in transparency-log verifier. Start with observation and recovery drills before making this a required check.

[Operator guide](docs/operations.md) · [CI integration](docs/action.md) · [Data provenance](docs/data.md) · [PolyForm Noncommercial license](LICENSE)

## Commercial use

The code is free for personal, research, educational and other noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Using it inside a company, a paid product or a paid service needs a commercial licence: message [@nullviperad](https://x.com/nullviperad) on X. Earlier releases stay under MIT.
