# Run a review

Use a dedicated worker under an operator-controlled account. Separate client keys by role, protect the database and working directory with OS permissions, and restrict management access. Never let the candidate checkout choose the verifier, trusted environment variables, command line, cache, interpreter or manager. Avoid putting candidate directories on PATH. Use an OS network policy and a disposable worker with no credentials for package installation. An offline package manager flag alone cannot enforce that policy.

## Start

Install the CLI from the repository root as described in the README. Use Python 3.12 and a trusted shell. Run these commands on an isolated development machine. Compose stores the service's private key and database in a named volume, accessible to the service user. Changing the project name also changes that volume.

~~~sh
docker compose build
docker compose run --rm --no-deps api pkg-wall init /state/app.db
docker compose up -d --no-build --wait
curl -fsS http://127.0.0.1:8789/healthz
~~~

The first command that provisions state intentionally fails on an existing database. Restart with `docker compose up -d --no-build --wait`. Never expose this cleartext service through a reverse proxy or a public interface. Use `APP_PORT` to change the loopback host port, then pass the same port to `call` and `install` via `--port`.

For a disposable walkthrough only, create independent keys in a private directory. In production each principal generates its own key and gives the operator only its public hex value. The operator enrolls it at the console. Never share a key across roles. Neither enrollment nor recovery is exposed over HTTP.

~~~sh
umask 077
state=$(mktemp -d)
operator() { docker compose exec -T api pkg-wall "$1" /state/app.db "${@:2}"; }
export WALL_TENANT=west WALL_PROJECT=checkout
export WALL_GENERATION=$(operator info)
export WALL_PIN=$(operator pin)
for actor in admin curator reviewer exception installer reader; do
  pub=$(pkg-wall keygen "$state/$actor.key")
  operator enroll "$WALL_TENANT" "$actor" "$actor" "$WALL_PROJECT" "$pub"
done
request() { pkg-wall call "$WALL_TENANT" "$1" "$2" "$state/$1.key" "$WALL_GENERATION"; }
echo '{}' | request admin audit
~~~

These functions require Bash. Distribute the service pin and generation via a trusted channel. Set `WALL_POLICY` to the lowercase SHA-256 of the team's reviewed policy bytes. The digest is a scope identifier. Operators must actually enforce the referenced trust roots, expected signer and builder and approved mirror mapping when producing the evidence.

## Bundle and snapshot

For pip and uv, supply `bundle/requirements.txt` with one exact `package==version --hash=sha256:<64 lowercase hex>` per line. Include all transitive dependencies. Put exactly one wheel per pin in `bundle/archives`. uv uses its pip interface. Source trees, editable installs, sdist builds, private indexes, markers, multiple hashes per pin and uv.lock are outside this profile. PyPI source is a policy expectation derived from the name. Establish actual origin separately. The gate does not certify wheel contents, import safety, compatibility or closure of the graph.

For npm, supply package.json and package-lock.json version 3 with registry.npmjs.org URLs and SHA-512 integrity. Use `archives/<key>.tgz`, where key is the hex SHA-256 of the 64 raw bytes decoded from the integrity value after `sha512-`. This avoids long Windows filenames. The checker verifies the full SHA-512 and hashes each archive again with SHA-256. It parses package/package.json without extracting files. No workspaces, git dependencies, local aliases, bundled resolutions or alternate registry URLs. The manager gets a private copy with resolved URLs mapped to the checked local files. It may omit platform-specific dependencies. The service binds reviewed inputs and does not measure installed filesystem contents.

~~~sh
pkg-wall plan pip bundle > "$state/plan.json"
~~~

A curator combines that exact plan with `policy`, integer epoch `captured` and `records` keyed by each unique artifact SHA-256. Every record supplies the following.

| Fields | Required evidence |
| --- | --- |
| ecosystem, name, version, sha256, source | Exact artifact and source, matching the plan |
| observed_at, released_at, last_owner_change | UTC epoch seconds at observation and release, then latest known transfer or zero for certified no transfer |
| reputation | established, limited or unknown using the customer's documented maintainer criteria |
| protected_names, reports | Same-ecosystem names for near-match review, exact affected-version report publication timestamps through observation |
| provenance | verified boolean, predicate_type set to https://slsa.dev/provenance/v1, subject_sha256, signer, expected_signer, builder and expected_builder |

Empty arrays assert checked absence. Do not replace missing evidence with empty arrays or issue a default positive verdict. Supply verification results from an independent verifier which checks authenticity and trust roots **before** projection. The built-in checker compares assertions. It does not verify Sigstore bundles. See [the executable evidence contract](../pkgwall/evidence.py) and [the test-only example](../tests/test_evidence.py). Never use modeled control evidence to authorize real inputs.

## Review and install

The following commands assume the curator exported a real `snapshot.json` in the private directory. Review the full inspection response independently, including hashes and registry evidence. A valid publication replaces the only current proposal for that tenant and project. An adverse reevaluation can clear that slot. A malformed HTTP request does not withdraw it.

~~~sh
request curator publish < "$state/snapshot.json"
echo '{}' | request reviewer inspect > "$state/review.json"
python -m json.tool "$state/review.json"
python -c 'import json,sys; print(json.dumps({"reference":json.load(sys.stdin)["reference"]}))' < "$state/review.json" > "$state/ref.json"
~~~

A review outcome exits with status 1. If the only flags are discretionary R3 cues and an independent exception owner has verified the reason, that owner can run `request exception exception < "$state/ref.json"`. Retain the reason in the external change ticket. R5 requires fresh evidence. Confirm the proposal remains current before moving forward.

~~~sh
request reviewer approve < "$state/ref.json" > "$state/grant.json"
python -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["receipt"]))' < "$state/grant.json" > "$state/receipt.json"
pkg-wall check pip bundle "$state/receipt.json" --sarif "$state/result.sarif"
pkg-wall install pip bundle "$state/receipt.json" --actor installer --key "$state/installer.key" --target "$state/packages"
echo '{}' | request reader status
~~~

Use a new output path with a private parent on the same local disk. Check and install must use the same OS, Python major/minor and architecture as the plan. Protect the runner image including manager versions separately. A preflight match cannot see revocation. The live install verifies the service proof over a fresh client nonce after an atomic consumption. A crash, timeout, incompatible wheel or failed native install after redemption requires a new review. Never retry by restoring an old state file. A consumed event proves permission was spent. Verify the native process and build output separately.

## Incident and recovery

* Stop new jobs. Run `request admin withdraw < "$state/ref.json"` to remove an active grant. To revoke an actor across the tenant, use `echo '{"actor":"reviewer"}' | request admin revoke`. Neither command cancels work already authorized. Isolate affected runners separately.
* Export `echo '{"after":0}' | request admin audit`. Advance after to the largest seq returned, 100 events per page. Export to protected external storage. SQL audit history is mutable by a host administrator. Transaction failures, malformed traffic and rejected connections require separate infrastructure logs. Encrypt backups. Retention is an operator responsibility.
* A consistent backup uses `operator backup /state/backup-001.db`. Export it to an access-controlled destination with `docker compose cp api:/state/backup-001.db "$state/backup.db"`. The database copy omits the private signing key. Restore only completed immutable backup copies. Never supply a live database or a database that depends on an external WAL file.
* For recovery, stop the original service. Use a **fresh** named volume or project and a trusted copy of the backup. Restore to an unused database path. The CLI rotates the signing key and generation, disables restored identities, drops proposals and outstanding challenges, and preserves audit history. Use new actor IDs and new keys. Verify both pins and repeat review before opening the job queue.
* For rollback, stop the gate and keep builds paused until the prior hash and registry controls have been reinstated and reviewed. Do not fall through to an unguarded network install when the gate is down.

~~~sh
docker compose stop api
docker compose -p pkgwall-recovery run --rm -T --no-deps -v "$state/backup.db:/tmp/backup.db:ro" api pkg-wall restore /state/app.db /tmp/backup.db
docker compose -p pkgwall-recovery up -d --no-build --wait
docker compose -p pkgwall-recovery exec -T api pkg-wall pin /state/app.db
~~~

Grant the container UID 10001 read access to the protected backup mount before recovery. Inspect the health check and audit history and distribute fresh credentials through an independent channel. Test on a copy before an incident.

## HTTP contract

`GET /healthz` exercises the database clock fence. The three POST endpoints require bounded JSON with Content-Length at most 4 MiB, no browser Origin and no query string. `/v1/challenge` receives tenant, actor, operation, digest of the canonical payload. `/v1/exchange` receives the returned challenge and a domain-separated hex Ed25519 signature over its canonical bytes. `/v1/call` receives the initial intent, the exchanged ticket and exact payload. Use the [typed client](../pkgwall/service.py) for canonicalization, nonce and generation checks. HTTP 200 still requires checking the decision. 400 denotes malformed input, 403 refusal and 503 service failure. Keep the tenant, actor and project labels lowercase.
