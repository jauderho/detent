# Releasing detent

Repository protections and the cut-a-release procedure (PLAN Phase 9, M3).
These rulesets are enforced as GitHub rulesets on `jauderho/detent`; this
document is the authoritative record of what is configured and why.

## Repo rulesets

### `main` branch ruleset

| Setting | Value |
|---|---|
| Require pull request before merging | yes |
| Required approvals | 0 (one maintainer; the PR exists for the `CI gate` run) |
| Allowed merge methods | squash, rebase |
| Require status checks to pass | yes: one check, **`CI gate`** (the last job of `ci.yml`; see "CI layout") |
| Require signed commits | yes |
| Require linear history | yes (no merge commits on `main`) |
| Allow force pushes | **no** |
| Allow deletions | **no** |
| Bypass | repository admins, always (lands a branch whose `CI gate` passed by fast-forward) |

### `v*` tag rulesets

Two rulesets match `refs/tags/v*` (e.g. `v0.1.0`):

- **only admins create**: tag creation is refused, with a bypass for
  repository admins.
- **immutable**: update, deletion and force-push are refused for everyone,
  with no bypass. A published release tag cannot move; a wrong tag needs a new
  version.

### Workflow hardening

- Every GitHub Action in every workflow is pinned to a full 40-hex commit SHA
  with the version in a trailing comment, per the `ci.yml` convention:
  `uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1`.
  Never pin by tag or branch; `fuzz.yml` once pinned a branch that was
  force-pushed daily.
- Every job runs `step-security/harden-runner` with `egress-policy: audit`
  (release jobs: block), matching `ci.yml`.

### CI layout

Owner decision 2026-10-14: CI is too slow, so a pull request runs only the
jobs its paths need, and the heavy jobs run after the merge.

- `changes` (first job of `ci.yml`) runs `scripts/ci-changes.sh` on the diff
  between the merge commit and its first parent. Areas: `rust` (crates, Cargo
  files, fuzz, toolchain and tool config, baselines, `locales/`, `packaging/`,
  `scripts/`, `docs/openapi.json`), `web` (`web/`, `locales/`,
  `docs/openapi.json`), `shell` (`packaging/`, `scripts/`), `workflows`
  (`.github/`; it sets every area). Anything else is docs only. `packaging/`
  and `scripts/` also count as `rust` because Rust tests embed the packaged
  units and the Rust jobs call the CI scripts. A push to main, the nightly run
  and a manual run treat every area as changed.
- `CI gate` is the only required check. It lists every other job in `needs:`
  and runs with `always()`. It fails when a needed job failed or was
  cancelled, and passes when every job succeeded or was skipped. Add each new
  `ci.yml` job to its `needs:`. Do not rename it: the ruleset matches the name.
- Concurrency group `ci-<ref>`. A newer push cancels the old run of a pull
  request only. A run on main or the nightly run is never cancelled.

| Job | Pull request | Push to main, nightly (03:17 UTC), manual |
|---|---|---|
| Changed paths, CI gate | always | always |
| Rust (fmt, clippy, test, feature matrix), Coverage, Supply chain | `rust` | yes |
| Size check | `rust` or `web` | yes |
| Web | `web` | yes |
| Shell | `shell` | yes |
| Action pins | `workflows` | yes |
| Miri (FFI soundness), both semver jobs, cargo-geiger, both ACME end to end jobs, Rust on macOS | no | yes |
| systemd-analyze security (packaged units) | `shell` (`packaging/`, `scripts/`, `.github/`) | yes |
| cargo-fuzz (`fuzz.yml`) | no | push to main (crates, fuzz), nightly, manual |
| Scheduled runs (`scheduled-runs.yml`) | no | daily, manual (dry run) |

`systemd-security` runs `systemd-analyze security --offline=true` on copies
of the packaged units, so it starts nothing: `detent.service` (fails above
2.6), with the `capability-user.conf` drop-in (1.8), and
`detent-update@.service` (2.2; 2.1 measured, plus 0.1 tolerance). The
`--threshold` option takes the exposure times 10 (26, 18, 22). The runner's
systemd differs from the hosts (259.5 on ubuntu-26.04; 261.3 on a host), and
a newer systemd can add checks that move a score: the job log records the
version and prints the full table.

The `acme-serve` job also runs `scripts/tls-check.sh` against the listener
(`--tls-check` of `scripts/acme-serve-check.sh`): TLS 1.2 refused, TLS 1.3
accepted, ALPN `h2`.

Other workflows are not required checks and filter at workflow level on a
pull request: Codespell and Lint Code Base skip fuzz corpora and lockfiles,
Semgrep also skips Markdown, `docs/` and `locales/`, Dependency Review runs
only for manifests, lockfiles and workflows. CodeQL uses GitHub default setup
(no workflow file) and is not filtered here.

### Dependency cooldowns

Dependabot applies a **7-day cooldown** (`cooldown.default-days: 7`) to all
four ecosystems it manages — `github-actions`, `cargo`, `bun` (`web/`), and
`docker` — see `.github/dependabot.yml`. This implements ADR-011; security
advisories bypass the cooldown. Do not lower these values.

### Releases

- Repo setting **immutable releases** is ON (Settings → Releases): published
  release assets and metadata cannot be modified or deleted.

## Cutting a release

1. Confirm `main` is green (all `ci.yml` checks pass) and the changelog entry
   for the new version is merged.
2. Tag from `main` and push the tag (signed, per the ruleset):
   ```
   git tag -s v0.1.0 -m "detent v0.1.0"
   git push origin v0.1.0
   ```
3. `release.yml` triggers on the `v*` tag: `cargo auditable` with
   `--locked` for four targets (`x86_64`/`aarch64-unknown-linux-musl` via
   `cargo zigbuild` on Linux runners, `aarch64`/`x86_64-apple-darwin` via
   `cargo build` on a macOS runner, not signed or notarized) with
   `SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)` and
   `RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=$CARGO_HOME=/cargo"`,
   `bun install --frozen-lockfile` for the SPA, merged CycloneDX SBOM
   (`cargo cyclonedx` + `cdxgen`), then publishes `detent-<target-triple>`,
   per-asset `detent-<target-triple>.sigstore.json` bundles, `SHA256SUMS`,
   and `SBOM.cyclonedx.json` via `gh release create --verify-tag`. Each
   `.sigstore.json` file is a **Rekor v2** bundle made by `cosign
   attest-blob` (cosign v3.1.3, signing config
   `.github/sigstore/signing-config-rekor-v2.json`): one in-toto v1
   statement per binary, with that binary as the only subject and the SLSA
   provenance predicate of the `actions/attest` run, logged to
   `log2025-1.rekor.sigstore.dev` with an RFC 3161 timestamp. The
   self-updater verifies it (ADR-014). A gate step stops the release unless
   every bundle is `hashedrekord` 0.0.2 with a timestamp and one subject and
   passes `cosign verify-blob-attestation` for this workflow and tag, and
   passes detent's own verifier: the gate runs `detent verify-bundle --tag
   <tag> --bundle <bundle> <binary>` from the x86_64 musl build, so a bundle
   a device would refuse is never published.
   `actions/attest` still runs: its Rekor v1 attestation goes to GitHub's
   attestation store, which `gh attestation verify` (step 5) and
   `rebuild-verify.yml` use. Devices on `v0.1.0` or older verify Rekor v1
   only: they refuse these bundles and need a manual reinstall. `SHA256SUMS`
   covers the binaries only. Each target is built twice, on two runners
   (the second build without the cargo cache); the `reproducible` job
   stops the release unless both builds have the same SHA-256.
4. Watch the run (`gh run watch`); it must finish green before the release is
   announced. Do not retry by re-tagging — the tag is protected; delete the
   draft release and push a new patch tag instead.
5. Verify from a clean checkout:
   ```
   gh attestation verify detent-x86_64-unknown-linux-musl -R jauderho/detent
   gh attestation verify detent-aarch64-unknown-linux-musl -R jauderho/detent
   gh attestation verify detent-aarch64-apple-darwin -R jauderho/detent
   gh attestation verify detent-x86_64-apple-darwin -R jauderho/detent
   gh release verify v0.1.0 -R jauderho/detent
   ```
   Each asset must verify with the workflow identity pinned to
   `release.yml` at this tag (ADR-005); `SHA256SUMS` must match every
   downloaded asset. `gh attestation verify` checks the `actions/attest`
   attestation in GitHub's store. To check the updater bundle itself:
   ```
   cosign verify-blob-attestation \
     --bundle detent-x86_64-unknown-linux-musl.sigstore.json \
     --certificate-identity https://github.com/jauderho/detent/.github/workflows/release.yml@refs/tags/<tag> \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     --type https://slsa.dev/provenance/v1 \
     detent-x86_64-unknown-linux-musl
   ```
6. `rebuild-verify.yml` runs weekly and on demand (`workflow_dispatch`): it
   rebuilds the latest tag from source with the same reproducible flags and
   compares hashes against the published assets, plus `gh attestation verify`
   per asset. It builds with the current stable Rust. The release used the
   stable of its day, so the hashes match only while that stable is still
   current (owner decision 2026-10-31, `DECISIONS.md`). A red
   rebuild-verify run is a supply-chain incident unless stable moved on
   after the release: check the stable version first. Otherwise
   investigate immediately; do not publish further releases until
   explained.

Verification failures are always release-blockers. There is no override path;
the updater refuses closed on any verification failure (ADR-005, ADR-014).
