# Historical npm lock changes

**230 direct commit comparisons from 23 public projects** describe the workload seen by the review step. Each compares the root `package-lock.json` at a commit with the same file at its first parent. The [source manifest](../fixtures/sources.json) pins all 457 distinct commits, 449 distinct file digests and the applicable repository license evidence. Every ordered pair of digests is distinct.

| Sample | Projects | Pairs | Pairs with a changed name/version set | Distinct name/version pairs |
| --- | ---: | ---: | ---: | ---: |
| Train | 11 | 110 | 87 | 11,471 |
| Holdout | 12 | 120 | 86 | 9,668 |
| Combined | 23 | 230 | 173 | 18,993 |

The two splits share 2,146 name/version pairs. No repository owner, project or lockfile digest crosses the split. Changes to placement, metadata or integrity can leave the counted set unchanged. All 57 such comparisons stay in the sample. The formats span 60 v2-to-v2, one v2-to-v3 and 169 v3-to-v3 changes. Inclusion in this study does not imply an install mode is supported.

## Reproduce

Run from the repository root using Python 3.12. The [stdlib importer](../scripts/locks.py) can fetch the 457 pinned public JSON files into a private sibling directory. Allow about 285 MB of storage. Subsequent runs work offline.

```sh
python scripts/locks.py ../pkg-data --fetch
python scripts/locks.py ../pkg-data
python -m pytest -q tests/test_locks.py
```

The first command requests only the root lockfile at each pinned commit on `raw.githubusercontent.com`. It uses serial HTTPS GET requests without credentials or redirects. Each file must match its pinned SHA-256 digest and fit within 8 MiB. A failed download stops the run. Retry after service recovery to reuse verified files. Investigate a digest mismatch before replacing a file. No npm commands run. The importer never follows registry URLs or downloads dependency archives.

From Python, iterate `scripts.locks.transitions(directory)` with a `pathlib.Path`. Each transition includes the project, split and two snapshots. Each snapshot provides its commit, UTC committer timestamp, SHA-256 digest, local path and original bytes. The four values in a manifest observation are the commit, timestamp, digest and zero-based index into that project's license list.

## Selection

Collected on 20 December 2026. This is a purposive sample of public projects that maintain npm locks. It favors projects with active histories and identifiable licenses. The frozen manifest controls reproduction even if default branches change.

1. Use GitHub's default-branch commit history for the root lockfile. Examine up to 40 recent changes per candidate project. Train child commits were sought between 1 March 2023 and 1 January 2025. Holdout child commits were sought between 1 June 2025 and 15 December 2026.
2. Pair each candidate with its first parent, including for merge commits. Require the parent time to precede the child time. Holdout parents must also be within the later window. Actual observation dates span 12 February 2023 to 30 December 2024 for train and 30 June 2025 to 14 December 2026 for holdout. The earliest train parent predates its child's sampling window.
3. Take ten positions spread evenly over the eligible history in the order returned, rounding to the nearest index with ties to even. Require both files to be available, parseable as npm locks with a v2 or v3 packages map and different in bytes. Backfill rejected positions from remaining candidates in history order. Two initially selected pairs failed the file criteria. Keep ten comparisons per included project.
4. Count distinct names and versions across both sides using the [npm packages map](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/#packages). Require an installed path starting with `node_modules/`, a non-link entry, nonempty strings for name and version, and an explicit `https://registry.npmjs.org/` resolution prefix. Use a declared name when present, otherwise the path suffix after the last `node_modules/`. Repeated installs of the same name/version count once. The prefix describes recorded metadata. npm can substitute a configured registry at install time.

## Rights and limits

Credit belongs to the project contributors named in [sources.json](../fixtures/sources.json). The manifest includes permanent source and license references, SPDX identifiers, license Git blob IDs and SHA-256 digests. The sample contains 13 MIT, nine Apache-2.0 and one BSD-3-Clause repositories. We matched the license blob at each sampled revision and checked changed versions separately. [GitHub's license identification](https://docs.github.com/en/rest/licenses/licenses#about-licenses) has coverage limits. Repository terms do not resolve dependency licenses. Raw files remain outside this distribution. Check notices and applicable terms before redistributing source material.

A timestamp records a commit. It does not establish a package release date, public availability at review time, author intent, AI involvement or reviewer approval. Project changes share packages and development history. This sample can measure parser coverage, review burden and differences between proposed and approved inputs. It cannot supply maliciousness labels, false-block rates or a claim that any historical dependency was safe to install. No registry histories, package manifests or package contents are part of this cohort.
