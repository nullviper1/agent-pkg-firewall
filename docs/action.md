# Read-only GitHub Actions check

Use [the composite action](../action.yml) to compare an approved plan with the exact candidate bundle on an Ubuntu runner. A matching result covers the signature, expiry, configured scope and local plan fingerprint. The action never requests approval, redeems the receipt or runs an installer on candidate files. It has no access to current service state. A withdrawn or already consumed receipt can still pass this offline comparison. Keep the separate online consumption check at the installation boundary.

## Trusted job

The workflow owner controls the workflow, runner, verifier revision and environment settings. Use a protected environment with branch restrictions. Start a fresh job on an ephemeral runner without previous candidate execution, shared workspaces, restored caches or signing credentials. Never load the action from a candidate checkout. The example checks out the verifier separately so the action code and dependency pins come from a reviewed commit.

Set `WALL_ACTION_SHA` to the full reviewed 40-character commit of `nullviper1/agent-pkg-firewall` in the protected environment. This variable selects the checkout in this example. A workflow that pins the remote action directly to that commit can omit the verifier checkout and this variable.

The example assumes a trusted staging workflow has made an approved test bundle and fresh receipt available at the selected repository revision. For private deployments, supply the same files from an authorized short-lived artifact in the candidate directory. Avoid committing real receipts to source control. Match the approval's OS, architecture and Python version. Issue the receipt close to the check because its validity is at most ten minutes.

```yaml
name: Check package approval
on: workflow_dispatch
permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-24.04
    timeout-minutes: 8
    environment: package-review
    steps:
      - name: Require a pinned verifier
        shell: bash
        env:
          REVISION: ${{ vars.WALL_ACTION_SHA }}
        run: '[[ "$REVISION" =~ ^[0-9a-f]{40}$ ]]'
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: nullviper1/agent-pkg-firewall
          ref: ${{ vars.WALL_ACTION_SHA }}
          path: verifier
          persist-credentials: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          path: candidate
          persist-credentials: false
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
        with:
          python-version: '3.12'
      - id: gate
        uses: ./verifier
        env:
          WALL_TENANT: ${{ vars.WALL_TENANT }}
          WALL_PROJECT: ${{ vars.WALL_PROJECT }}
          WALL_GENERATION: ${{ vars.WALL_GENERATION }}
          WALL_POLICY: ${{ vars.WALL_POLICY }}
          WALL_PIN: ${{ vars.WALL_PIN }}
          WALL_MANAGER: pip
          WALL_FOLDER: candidate/bundle
          WALL_RECEIPT: candidate/receipt.json
```

## Environment contract

| Setting | Meaning |
| --- | --- |
| `WALL_TENANT` | Tenant that issued the approval |
| `WALL_PROJECT` | Project audience assigned to the approving service principals |
| `WALL_GENERATION` | Expected service generation from the trusted operator |
| `WALL_POLICY` | Approved policy's lowercase SHA-256 digest |
| `WALL_PIN` | Expected Ed25519 public key in hex, obtained independently with `pkg-wall pin` |
| `WALL_MANAGER` | Defaults to `pip`. Also accepts `uv` and `npm` |
| `WALL_FOLDER` | Workspace-relative candidate directory, default `bundle` |
| `WALL_RECEIPT` | Workspace-relative signed receipt file, default `receipt.json` |

Set all five authority variables independently of the proposed bundle and receipt. Refresh them after service recovery or key rotation. Paths must remain inside the workspace and must not traverse symlinks. Supply a complete local archive set and the corresponding lock inputs. Candidate files are treated as untrusted data.

## What runs and what remains

The action creates a private Python 3.12 environment under `RUNNER_TEMP`. Setup needs access to PyPI for the verifier's hash-pinned wheels. It uses `--require-hashes`, binary distributions only and a clean environment. Checker code comes from `GITHUB_ACTION_PATH`. The checker runs in isolated Python mode from the temporary directory. Its equivalent CLI operation is `pkg-wall check MANAGER FOLDER RECEIPT --sarif REPORT` and uses only local candidate files.

Only a successful check with a report exits zero. Require the job to pass before promotion. A failed setup, missing input, expiration, drift or unsupported bundle blocks the job. The step summary uses fixed text. The action exposes `steps.gate.outputs.decision` as `matches` or `blocked` and `steps.gate.outputs.sarif` as a runner-local absolute path when a report exists. Treat absent outputs as failure. The report may include a receipt reference. It stays in runner temporary storage and is never uploaded by this action.

A successful job says what matched at check time. A later install must verify a fresh plan, recheck live authority and consume its approval. Never turn a failed check into an automatic install fallback. During rollback, restore the last reviewed verifier revision and retain the independent installation gate.
