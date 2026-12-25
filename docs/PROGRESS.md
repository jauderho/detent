# PROGRESS

A running handoff log, so another agent can pick the work up cold.
[`PLAN.md`](PLAN.md) is the roadmap and does not change as work lands; **this
file is the rolling state**. Append a dated entry at the top of the log when a
phase or a self-contained piece of work finishes.

Entries up to 2026-10-14 are in [`PROGRESS_ARCHIVE.md`](PROGRESS_ARCHIVE.md),
unchanged. Look there for an older item id or date.

## 2026-12-24 - The Landlock line of `doctor` on a real kernel

- Checked on the test host, a VM with Ubuntu 26.10 and Linux 7.3.
  `detent doctor` prints
  `ok landlock: lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`, and
  `--json` gives the status `ok`.
- This closes one VM-only item of PLAN Phase 12. The others change live
  services or network settings, so they need the owner's approval.

## 2026-12-24 - The cross-build spike has no advisories

- `spikes/xbuild` no longer has the `sigstore` feature. detent has its own
  verifier, and the feature kept a vulnerable `rsa` in the lock file.
- `cargo audit` in `spikes/xbuild` reports nothing.

## 2026-12-24 - Rust 1.101 is the minimum

- `rust-version` is 1.101 (owner). This replaces the note below that keeps 1.98.
- The Linux CI jobs that run cargo update to the current stable first. The
  runner image still has 1.100.1.

## 2026-12-24 - Console package updates

- Every direct package in `web/package.json` is at the newest version that is
  at least 7 days old, except `typescript` (6.x, see `dependabot.yml`).
- Biome 2.6 refuses a component defined inside a function, so seven test
  components moved to module level. It also gives 10 warnings about selector
  order in `index.css`. They do not fail the lint and are not fixed.

## 2026-12-24 - Rust 1.101 and compatible dependency updates

- The workspace builds, tests and passes clippy with Rust 1.101.0.
- `Cargo.lock` has the newest compatible versions that are at least 7 days old.
  Held back: `block-buffer`, `cc`, `libc`, `smallvec` and `tokio`.
- `rust-version` stays 1.98. The Linux runner image has Rust 1.100.1, so a
  minimum of 1.101 would stop every Linux job.

## 2026-12-24 - Six modules follow the newest upstream releases

- Tracked now: glibc 2.44, util-linux 2.42.4, systemd 263 (network, resolver),
  nfs-utils 3.2.1 and samba 4.25.4. Upstream manuals and parsers were compared.
- samba: `persistent handles`, `persistent handles durability` and `continuous
  availability` need 4.25, and `validate` says so.
- nfs: `read_io=` and `write_io=` need nfs-utils 3.2.1. detent does not detect
  the nfs-utils version, so on a real host this is a warning, not an error.
- hosts and mounts: no format change. network and resolver: the new keys are
  not modeled and stay as written.

## 2026-12-24 - Rust updates, and P-384 in place of P-256

- 26 Rust packages updated, each at least 7 days old. `tokio` stays at 1.54.2
  and `libc` at 0.2.191 because newer ones are too young.
- The bootstrap certificate and the ACME certificate key are P-384, and the
  server has no P-256 key exchange (owner; DECISIONS.md has the exceptions).
- A host keeps its current bootstrap certificate until it is replaced, so an
  accepted fingerprint stays valid.
- Trap: `rcgen::KeyPair::generate()` makes P-384 keys since 0.14.12. The test
  ACME account key names P-256, because `instant-acme` refuses other curves.

## 2026-12-24 - Documents match the code

- README: all eight modules work, and the sizes come from `size-baseline.json`.
- SECURITY_HARDENING: gaps 6, 8 and 10 are closed (each names its test or CI
  job), and gap 12 is an accepted risk.
- `detent doctor` says what a missing Landlock means. Before, it printed only
  the kernel's list, for example `landlock: capability`.
- Entries up to 2026-10-14 moved to `PROGRESS_ARCHIVE.md`.

## 2026-12-24 - The engine queue has a limit

- At most 64 operations wait for the engine. The next one answers `503`
  `web-engine-busy` with `Retry-After`. Before, the queue had no limit.
- An operation whose caller has gone is skipped when its turn comes. Before, a
  write could run minutes after the request timed out. An operation that has
  started still finishes.
- The console reads the pending commit again after a failed apply or restore.
  Before, a write whose request timed out rolled back with no banner shown.

## 2026-12-24 - Tests pin the updater's signature checks

The mutation run of 2026-12-20 missed 125 of 635 mutants in `detent-update`.
Three checks could be replaced with "always OK" and no test failed.
- New tests refuse each case on its own: the signed attributes, the ESSCertIDv2,
  the signer identifier, the key usage of the timestamp leaf, the Fulcio issuer
  and build-signer extensions, and the body of a `dsse` log entry.
- `mutants.yml` fails when a whole function in `verify.rs` or `tsa.rs` can be
  replaced and no test fails. Other missed mutants stay findings.
- 13 mutants were applied by hand: each one fails a test.

## 2026-12-24 - Restore names the right backup and can be undone

- A backup id is a digest over the target and the backup's name, not a position
  in the list. Before, a new backup made an old id name another backup.
- A listed backup carries `current_hash`. A restore checks it against the
  backup's own file, in the monitor. Before, it checked the detected file.
- A deleted file can be restored: `expected_hash` is `null`. Before, the API
  refused and the console button did nothing.
- A restore opens a commit-confirm window when the module asks for one, and
  reloads unit files when the module asks for that. The CLI opens no window,
  because it ends before the operator can confirm.
- Restored contents are not validated: a file edited by hand must stay
  restorable, and the window covers a mistake.
- `PROTO_VERSION` is 5.

## 2026-12-24 - Commit-confirm survives a failure in the middle

- A journaled write that the worker never armed is undone when the monitor
  exits. Before, a worker that died between the two calls left it on disk.
- When the pending-commit marker cannot be saved, `StartConfirmTimer` answers an
  error and the worker undoes the write. Before, the monitor stopped and forgot
  the write.
- The marker is written to a temporary file and renamed, so it is never torn.
- A file that a rollback cannot restore stays in the marker, and the next start
  tries it again. An edited file, or one whose backup is gone, is not tried.
- A marker that cannot be parsed moves to `<name>.corrupt` and is reported.
  Before, every start failed, so systemd restarted the service in a loop.
- Known limit: when the monitor itself is killed between the write and the
  arming, no marker exists yet, so the write stays.
- Known limit: a new commit replaces the record of files that an earlier
  rollback could not restore.

## 2026-12-24 - Scheduled CI runs finish and report

Nightly `ci.yml` had failed since 2026-11-22 and nobody was told.
- `fuzz.yml` runs its 31 targets in eight jobs. One job hit the 6-hour limit
  after 18 targets.
- `scheduled-runs.yml` keeps one issue, "Scheduled runs are failing". It lists
  each workflow whose last scheduled run failed, and closes when all pass.
- `rebuild-verify.yml` is skipped until a release exists.
- `upstream-watch.sh` corrects and closes its issues. Before, it only opened.
- `cmd | grep -q` under `pipefail` can turn a match into a failure. That could
  hide `ring` in `ci.yml` and the security marker in `release.yml`. Use
  `grep -q ... <<<"$(cmd)"`.
- Trap: `gh issue list --author app/github-actions` matches nothing. Use
  `--author 'github-actions[bot]'`.
- The six cancelled macOS jobs never got a runner (GitHub capacity). Re-run
  them; there is nothing to fix here.

## 2026-12-24 - serde_json stack overflow (RUSTSEC-2026-0650)

A 9.3 KB request to `/api/v1/modules/{id}/validate` with a read token
overflowed the stack in `serde_json` 1.0.154 and aborted a debug build. The
model depth check runs only after the parse, so it did not help.
- `serde_json` is 1.0.157 in the workspace, `fuzz/` and `spikes/xbuild/`
  lockfiles, and the workspace requirement is 1.0.157.
- `a_nested_raw_value_body_is_refused_without_a_crash` sends the body through
  the real router. It aborted on 1.0.154 and gets a 400 on 1.0.157.
- `url` 2.5.9 clears RUSTSEC-2026-0592, and `serde`, `ecdsa` and
  `pin-project-lite` move off yanked releases. `cargo deny check` and
  `cargo audit` exit 0; audit still warns that `chrono` is unmaintained.

## 2026-11-20 - Second audit: the last three gaps

Closes three of the four open gaps in the entry below. The fourth, the
resolver refusals on hand-made files, is a behaviour change and stays as it is.
- NetworkManager: a profile with an `id` and no `interface-name` is refused.
  Such a profile matches any device; the renderer writes
  `interface-name=<id>`, which ties it to one device.
- `mount_unit_state` treats a non-zero `systemctl show` exit as
  `ServiceError::Failed`. It shares the check with the unit status read.
- `coverage-baseline.json` gates `crates/detent-update/` at 84%. macOS
  measures 85.45%; `src/bin/gen-fixtures.rs` (574 lines, run by hand) is
  most of the gap.
- Trap: a fresh build with Rust 1.100 counts implicit-else paths and
  closures that never run. A CI cache from an older toolchain hid this
  until #170, which covered the gap in core, i18n, ops and modules.

**Checks.** The two new tests failed on the old code and pass now.
`cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0
with and without `--all-features`; `cargo test --locked --all-features` for
detent-platform and detent-module-network pass; `scripts/coverage-merge.sh`
passes with the new floor.

## 2026-11-19 - Second audit: the remaining fixes (3, 5 to 20)

- Updater:
  - A crash between the swap and the health check no longer leaves an
    unchecked binary. The swap writes `<target>.pending` (the tag, fsynced)
    after it keeps `.prev` and before its rename. A healthy restart or a
    rollback removes the marker. The next `detent update` restores `.prev`
    if the marker is still there and the target differs from `.prev`, marks
    the tag bad and restarts. Owner choice: only the next `detent update`
    recovers; there is no boot-time unit.
  - The config and the serving certificate are read before the download, so
    a check that cannot be made refuses the update and marks nothing bad.
  - `update/lock` (`File::try_lock`) allows one run at a time.
  - `systemctl show` with a non-zero exit is an error.
  - `--allow-downgrade` stops at a release that the age gate holds.
- ACME:
  - A changed directory URL makes `check_credentials_directory` refuse
    credentials for the old CA.
  - TXT delete errors are logged (`tracing::warn`). This adds `tracing`, a
    workspace dependency, to detent-acme. acme-dns delete returns `Ok`.
  - Zones and domains are compared in lowercase.
- Modules:
  - unbound: a `name:` outside `forward-zone:` is not modeled. A trailing
    `#` comment ends the value. An edit that would not read back is refused.
  - samba: continuation lines are not modeled, and an edit that would not
    read back is refused.
  - NetworkManager: a non-ethernet `type`, or an `interface-name` that does
    not match the `id`, is refused instead of overwritten.
  - A bad interface name has its own message,
    `network-invalid-interface-name`.
- Console: the module page uses the new hash after an apply. Times show
  the zone name. Certificate and token expiry use the host clock: the
  offset comes from each response's `Date` header (`serverNow`).
- Scripts: `acme-serve-check` gives its token a one-hour expiry, revokes it
  and removes its work dir. `cooldown-check` reads keys only in `[install]`.
- Open gaps:
  - NM: a profile with an `id` and no `interface-name` still edits.
  - `mount_unit_state` ignores the `systemctl` exit status.
  - detent-update has no coverage floor.
  - The resolver refusals change what an edit can do on hand-made files.

**Checks.** `cargo fmt --all --check` clean; `cargo clippy --workspace
--all-targets --locked -- -D warnings` exit 0 with and without
`--all-features`; detent-acme clippy with `dns-providers` exit 0; `cargo test
--workspace --all-features --locked` exit 0; web typecheck, lint, i18n,
api and `bun test` exit 0.

## 2026-11-19 - Audit fixes: Kea pairing, ifupdown stanzas, ACME deadline

- dhcp (Kea): subnets pair with the model by `id`, then by `subnet` prefix;
  pools, interfaces and option data pair by equal value. Never by position:
  deleting subnet 1 used to write subnet 2's values into subnet 1's object,
  so subnet 2 took subnet 1's `interface` and `reservations`. A new item
  takes the slot of an unmatched one with a fresh value. A reorder moves
  values between slots; comments stay with the slot.
- network (ifupdown): the IPv4 gateway and the interface options go in the
  `inet` stanza, not after `inet6`. An IPv6-only interface gets no empty
  `inet static`; an interface with no address gets `inet manual`. An IPv4
  gateway with no IPv4 address is refused.
- detent-acme: each ACME exchange, body included, has the 30 s deadline and
  1 MiB cap of the provider API client (constants now in `order.rs`). A CA
  that stopped answering held the order and the renewal loop for good.
- serve: an `unreachable_code` error under default features (no
  `acme-dns-providers`), found by clippy without `--all-features`.
- The implementors hit a usage limit, so the orchestrator made these changes.
- CI coverage job: the root sandbox step now finds the `detent_platform`
  test binary in `debug/deps` or `debug/build/detent-platform/<hash>/out`.
  Without a matching cache, cargo 1.100 uses the second layout.
- **Size.** The `full-ui` row went 3,652 B over its band (7,285,488 B at
  `ee623aa`). Owner-approved re-cut of that row only; the other rows pass.

**Checks.** `cargo fmt --all --check` clean; `cargo clippy --workspace
--all-targets --locked -- -D warnings` exit 0 with and without
`--all-features`; `cargo test --workspace --all-features --locked` exit 0.
Each new test failed on the old code (the ACME silent-server test hung).

## 2026-11-19 - Second audit fixes and CI repair

- `packaging/install.sh` stages each file next to its target and renames it
  over the target. A copy onto the running `detent` binary fails with ETXTBSY
  (seen on the test host), so a second install run stopped.
- `scripts/upstream-watch.sh check` exits 1 when it cannot find a module's
  newest release or cannot list open issues, instead of skipping.
- `detent-web` TLS: the legacy two-file certificate layout migration is gone.
  No release used that layout.
- CI on `main` was red since stable Rust 1.100: clippy `map_unwrap_or` (now
  `map_or_default`), an `unreachable_code` error in a web test, and
  RUSTSEC-2026-0486 on rustix 1.1.5 (now 1.1.6, past the cooldown).
- Not changed: the x86_64 seccomp allow list still has `unlink`, which the
  legacy migration used. Remove it only after a new syscall trace.

## 2026-11-19 - The commit window counts from the server's remaining time

A device with no RTC can report a commit-confirm deadline minutes behind the browser clock. The console counted down from that wall-clock `deadline`, so a device 90 s behind started at zero: the banner expired, polling stopped, and the admin could not confirm.

- `PendingCommit` gains `remaining_s`: seconds left when the report was produced, rounded up. The engine keeps the arm time as a monotonic `Instant` and derives `remaining_s` on read with saturating math; at arm time it equals `timeout_s`. `deadline` stays for the CLI and MCP.
- The console runs the countdown from `remaining_s` plus `query.dataUpdatedAt`, the browser's receive time, the same pattern as `AuthProvider`.
- `usePendingCommitQuery` sets `notifyOnChangeProps: ['data']`. Reading `dataUpdatedAt` during render made every 5 s poll re-render the shell, and in the fake-timer polling test in `PendingCommit.test.tsx` that left React stalled, so a later test file (`CredentialNotices`) timed out. Found by bisecting; the fake-timer test is unchanged.
- Tests: `a_commit_confirm_module_arms_a_window_that_confirm_closes` (Rust, `remaining_s`), `remaining_seconds_round_up_and_stop_at_zero` (Rust), and `counts down the server remaining time when its deadline is behind the browser clock` (TS). The TS test failed before the fix: `Unable to find an element with the text: 01:00`.

**Checks.** `cargo fmt --all --check` clean. `cargo test -p detent-ops --locked` 157 passed; `-p detent-web` 515 passed, 2 ignored; `-p detent` 297 passed. Web: typecheck clean, `api:check` OK, `lint` no errors (one pre-existing `biome.json` schema-version notice), `test` 614 passed.

## 2026-10-31 - Rust follows stable everywhere

Owner decision 2026-10-31 (`DECISIONS.md`, "Rust toolchain").

- `rust-toolchain.toml`: `channel = "stable"` (was `1.99.0`); profile and components unchanged.
- `ci.yml`: the "Rust matches rust-toolchain.toml" step and the pin install in the `size` job's target step are gone; `rust-macos` drops its `RUSTUP_TOOLCHAIN: "1.99.0"` override and installs `stable`. The workflow-wide `RUSTUP_TOOLCHAIN: stable` stays (it keeps the runner's preinstalled stable and skips the file's extra components).
- `release.yml`, `rebuild-verify.yml`: `RUST_TOOLCHAIN: stable`. Action SHAs unchanged.
- No toolchain-bump workflow or script existed; nothing to remove.
- `Cargo.toml` `rust-version = "1.98"` (MSRV) is unchanged: stable is newer, so nothing contradicts it.
- Docs: CONTRIBUTING, PLAN (§1.3 ADR-011 row, layout, Rust paragraph, §6.4 row), FFI, RELEASING, SECURITY_HARDENING, THREAT_MODEL SUP-4, TOOLS, and a dated note in ADR-011.

**Trap.** `rebuild-verify.yml` builds with the current stable. A release matches its rebuild only while the stable that built it is still current; after the next stable (about every six weeks) the weekly run reports a mismatch until the next release. Check the stable version before treating a red run as an incident (RELEASING step 6).

**Checks.** Local stable 1.99.1. `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings` (no new lints); `cargo test --locked --workspace` (exit 0, no failures); `actionlint` on the three changed workflows (only the known `ubuntu-26.04` label and three shellcheck warnings that also exist on main).

## 2026-10-29 - Repo audit: four fixes

A whole-repo audit (correctness, safety, load, tests, lean) found four items.

- **Backup rotation kept the wrong backup** (`detent-platform/src/fs/atomic.rs`). Rotation kept the newest backups by name, and names are times. A clock behind the older backups (a board with no clock, booted without network) named the new backup first, so rotation deleted it at once, and a commit-confirm rollback, which restores from that path, failed. `rotate_backups` now keeps the new backup by path, plus the newest others. Test: `rotation_keeps_the_new_backup_when_the_clock_is_behind` (failed before: the backup was gone).
- **A failed module read looked like an empty module** (`detent-ops/src/engine.rs`, `get_module`). Every read error but a missing file was dropped, so the view had no model and no diagnostic. Now only a missing file gives `ops-target-missing`; any other error is returned. Test: `get_module_reports_a_target_that_cannot_be_read` (failed before).
- **Two copies of the fstab escape decoder** (the mounts module and `exec_deny`). Both now use `detent_core::fstab::unmangle`, so the unit names and the protected-path check read a mount point the same way.
- A dead `let _ = profile;` in the network defaults is gone.

**Checks.** `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`; `cargo test --locked` for `detent-core`, `detent-platform`, `detent-ops`, `detent-web`, `detent-module-mounts` and `detent-module-network`.

## 2026-10-26 - The release guard and the updater read the security marker the same way

Below-the-bar item of the security review. `select` (`detent-update/src/policy.rs`) trimmed all white space around `detent-security: true`, but the release guard (`release.yml`, "Refuse accidental security marker") matched the line exactly with `grep -x`. A padded marker in generated notes passed the guard and still skipped the age gate on devices. Both now ignore spaces and tabs only: the updater uses `trim_matches([' ', '\t'])`, the guard `LC_ALL=C grep -qxE '[[:blank:]]*detent-security: true[[:blank:]]*'`. Other white space (no-break space, em space, vertical tab) no longer counts. Test: `only_blank_padding_around_the_marker_is_ignored` (failed before the change on a no-break space).

**Checks.** `cargo fmt --all --check`; `cargo test --locked -p detent-update` (150 passed); `cargo clippy --locked -p detent-update --all-features --all-targets -- -D warnings`; the guard pattern by hand (padded marker matches, `detent-security: truex` does not).
## 2026-10-26 - Security review before v1.0.0 (PLAN Phase 12)

Owner step of 2026-10-14: the `security-review` skill over the whole tree. Four read-only passes (web and auth; privsep, platform and modules; updater, ACME, CLI, FFI and workflows; a second pass over the parts the first did not reach: module parsers against the deny-list, relocated targets, `fs/atomic.rs`, mount activation, the acme process, polkit and units). Each candidate went to a separate false-positive check; the skill reports confidence 8 or more.

**Fixed** (each with a test that failed first; entries below):
- High: `RunCheck` sent worker bytes to a root validator without the deny-list or the module parser (dnsmasq `conf-script` under `--test`). Now one gate serves writes and checks.
- High: smb.conf comment and section lines ending in `\` hid the next line from the deny-list. Now four readings.
- High (inside the ADR-001 residual): ifupdown `mapping` scripts and shell characters in option values. Refused.
- Medium: a web session outlived `detent user rm` and `passwd` from the CLI. The cookie path now re-reads the user file.
- fstab (owner decision "Tighten + record", DECISIONS): new mounts over system trees and new bind or overlay lines are refused; the rest is an accepted residual. THREAT_MODEL PKG-6 corrected.
- Below the bar, fixed anyway: read callers saw CIFS `pass=` and `password2=`; exports took `anonuid=00`; the dhcp module did not refuse `conf-script` itself; a root audit read followed a symlinked log.

**Found sound.** CSRF and the session store, token scopes, the Sigstore verifier and update flow, ACME hooks and secret redaction, workflow inputs, `fs/atomic.rs`, allow-list relocation, mount unit names, the polkit rule, `detent-update@.service`.

**Not finished.** One nfs exports option-value check stopped early; the exports rule was tightened anyway (above). Below the bar: the security marker was trimmed by the updater but not by the release guard (fixed, entry above); a read caller could test guesses at a secret through `plan`'s `would_change` (about 5 of 10, not fixed).

**Size.** The full default build grew past its 3 % band; the owner approved the re-cut (`size-baseline.json`, 5927536 bytes).

## 2026-10-26 - The MCP over HTTP test tries a new port when its port is taken

`serve_http_answers_401_until_the_startup_bearer_is_presented` (`crates/detent/src/mcp.rs`) took a free port, released it and let `serve_http` bind it. Another test could take it first; then the bind failed, `serve_http` returned `Exit::Failed`, and the test failed with "the server stopped on its own" (seen once in the Coverage job on 2026-10-26). The test now tries up to five ports and fails only when the server stops for another reason or no port works. `serve_http` is unchanged.

**Checks.** `cargo test --locked -p detent --all-features --bin detent mcp::tests` three times (15 passed each); `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`.
## 2026-10-26 - exports: every root spelling of `anonuid` is refused

Closes the "Open (not verified)" item of the "smb.conf deny-list reads continuations" entry below. `exports()` in `exec_deny.rs` matched only the exact words `anonuid=0` and `anongid=0`. exportfs reads the value as a number, so `anonuid=00`, `+0`, `0x0` (read in base 10 as 0) or a value that wraps past `u32` map a client to root too. Now a new or changed `anonuid=` or `anongid=` counts unless its value is a plain decimal `u32` above 0 with no sign or leading zero; this errs toward refusal, as the deny-list does. Test: `every_root_spelling_of_anonuid_is_refused` (failed before the change on `anonuid=00`).

**Checks.** `cargo fmt --all --check`; `cargo test --locked -p detent-platform --lib exec_deny` (10 passed); `cargo clippy --locked -p detent-platform --all-features --all-targets -- -D warnings`.
## 2026-10-26 - The audit reader does not follow a symlinked log

Phase 12 follow-up. The worker owns `<state>/audit/audit.jsonl`, so it can swap the log, or the rotated `.1`, for a symlink. `FileAudit::read_log` (`verify`, the append scan) and `TailLines::open` (`query`, the rotated anchor) followed it, so a root `detent audit` run read the file the worker chose. Both now open through `detent_platform::fs::private_dir::open_read_nofollow` (`O_NOFOLLOW`), and a symlink gives an I/O error. Test: `a_symlinked_log_is_not_followed` (`detent-ops/src/audit.rs`; failed before the change). Writes already used `open_append_as` (no-follow).

**Checks.** `cargo fmt --all --check`; `cargo test --locked -p detent-ops` (71 + 84 passed); `cargo test --locked -p detent-platform --lib private_dir`; `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`.

## 2026-10-26 - fstab: no new mounts over system trees, no new bind mounts

Owner decision 2026-10-26 ("Tighten + record", `DECISIONS.md` "fstab residual"). A taken worker could add `/var/lib/detent/f /etc/ld.so.preload none bind 0 0`, or a bind over `/etc/systemd/system`. The line passed the mounts validator, `findmnt --verify` and the exec deny-list, and took effect at boot, or at once with `[mounts] activate_new_entries` (the daemon-reload of each fstab apply also reads a bind over the unit directory).

**Change.**
- `exec_deny.rs` `fstab()`: a line counts as an exec directive (a new or changed one is refused; an unchanged one stays) when its options hold `bind`, `rbind`, `lowerdir=`, `upperdir=` or `workdir=`, its type holds `overlay`, or its mount point is in or over a `PROTECTED_TREES` entry: `/etc`, `/run`, `/var/run`, `/var/lock` (configuration and units), `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32` (programs and libraries), `/boot`, `/root`, `/var/lib/detent` (packaged state root). "Over" gives `/`, `/var` and `/var/lib`. A mount point under `/tmp`, `/var/tmp` or `/dev/shm` is refused too: the `detent` user can put a link there, and mount follows it (the directory itself stays allowed: `tmpfs /tmp`). The mount point is decoded as the mounts module does (`\040` octal escapes; this crate does not depend on that module, so `unmangle` is a copy); `.`, `//` and a trailing `/` are ignored; a path with `..`, a relative path or one that is not UTF-8 is refused. Comment lines do not count for this rule.
- `mounts.rs` `covers()`: mount activation also refuses a mount point under `/etc`, `/usr`, `/boot`, the state root or the binary directory.
- `packaging/polkit/50-detent.rules`: `PROTECTED_MOUNT_PREFIXES` (`boot-`, `etc-`, `usr-`, `var-lib-detent-`) refuses the unit names under those paths, also with a fragment.
- THREAT_MODEL MON-3 (residual), RUN-5 and PKG-6 (the old text said only root writes `/etc/fstab`; A6 writes it through the monitor).

**Residual, accepted (ADR-001, MON-3).** fstab content stays root-equivalent for a taken worker: a network filesystem from an attacker server, a mount without `nosuid`/`nodev`, a link on a filesystem it mounted. The runner and polkit lists are not widened to `/bin`, `/sbin`, `/lib*`, `/root` or `/run`: the write-time refusal covers new lines there.

**Tests.** Red before the fix: `fstab_mounts_over_system_trees_and_binds_are_refused` (`"/var/lib/detent/f /etc/ld.so.preload none bind 0 0\n" was not refused`); `protected_mount_points_are_refused_and_never_reach_the_init_system`, now with `/etc/systemd/system`, `/usr/local/bin`, `/boot/efi` and a path under the state root (they were not in the protected list); `the_polkit_rule_grants_only_the_start_of_an_update_instance` (`detent|M|etc-systemd-system.mount|start|1|no: yes`) and `the_polkit_rule_protects_the_mount_points_the_runner_protects` (no prefix list). Green after. `fstab_ordinary_mounts_and_unchanged_binds_are_allowed` keeps an unchanged bind line, `/dev/sdb1 /srv/data ext4`, NFS on `/mnt/nas`, swap, comments, `tmpfs /tmp`, `/srv/etc` and `/etcetera`. Not run on the test host.

## 2026-10-26 - Exec deny-list: ifupdown `mapping` scripts and shell characters in values

The ifupdown rule of `exec_deny` (`crates/detent-platform/src/privsep/exec_deny.rs`) missed two ways for the worker to run a command as root on `ifup -a` or a networking restart.

**Gaps.** (1) A `mapping` stanza: ifupdown runs its `script` program as root and gives it the `map` lines on stdin. (2) Classic ifupdown 0.8 and BusyBox put option values raw into method templates (`inet.defn`: `%address%`, `%broadcast%`, `%mtu%`, `%hwaddress%`, `%hostname%`, `%iface%`) and run them with `/bin/sh -c`. The network module keeps unmodelled options as `Unknown` lines and `validate` checks only the address, gateway, DNS and interface name fields, so `broadcast 1.2.3.255;id` got to a root shell.

**Change.** In `ifupdown()` only. `mapping`, `script` and `map` are exec directives. A line that ifupdown reads as a stanza or an option (its first word a letter or digit, then letters, digits, `-` and `_`) is an exec directive when it holds a character that is not an ASCII letter or digit, `. : / - _ + , =`, space or tab. As before, only a new or changed directive is refused; an unchanged one stays. `%` is refused, so an IPv6 zone id (`fe80::1%eth0`) needs a hand edit. A `#` after the start of a line is part of the value (ifupdown reads `#` as a comment only at the start), so it is refused too.

**Other formats.** The deny-list knows only the module id, so the NetworkManager keyfile, netplan and networkd files of the network module also go through `ifupdown()`. Their lines start with `Key=`, `key:`, `[section]` or `- item`, never with an option name, so the value rule does not apply to them (`dns=192.168.1.1;8.8.8.8;` and `- "192.0.2.10/24"` stay allowed).

**Tests.** New: `ifupdown_mapping_and_shell_values_are_refused` (12 cases: the mapping stanza, a new `script`, a new `map`, `broadcast 1.2.3.255;id`, `netmask 24;id`, `mtu 1500$(id)`, `hwaddress ether $(id)`, `hostname a|b`, `iface eth0;id`, a zone id, a mid-line `#`, a changed `mtu`). Before the fix all 12 were not refused. `network_fixtures_of_every_backend_are_allowed` runs the stock fixture of each of the four backends and the edge fixtures (green before and after). `ordinary_edits_are_allowed` has new cases: IPv6 address and gateway, a MAC `hwaddress`, `dns-nameservers` with IPv6, `dns-search`, `bridge_ports`, `broadcast +`, a quoted netplan list item, and an unchanged `mapping` stanza. The new refused cases are in their own test because `every_known_bypass_is_refused` would go over the clippy line limit. ADR-001 still applies: the deny-list is best effort.
## 2026-10-26 - The smb.conf deny-list reads continuations every way Samba might

The execution deny-list (`privsep/exec_deny.rs`) joined every line that ends in `\` before it dropped comments. Samba ends a `#` or `;` comment at the newline (`lib/util/tini.c`; the old `params.c` too). So `# note \` followed by `root preexec = /bin/sh` was one comment to the deny-list, but smbd ran `root preexec` as root. The samba module parser reads `# note \` as a comment, the validator only warns, and `testparm` accepts the file.

**Change.** `samba()` reads the file four ways: no joins, joins on `\` newline only, also on `\` CR LF (the old rule), and also on `\` with blanks or CR before the newline (old `params.c` trims blanks there). Each directive is tagged with its reading, so the candidate is compared with `previous` read the same way; an unchanged file gives the same list. A `#`, `;` or `[` line that ends in `\` (after trimming) counts as a directive itself, so adding one is refused whatever the next line is; one already in the file may stay. `exports()` is not changed: it does not skip comments, and it looks for the words on each line, so a join only merges lines and cannot hide a word (nfs-utils `xgetc` joins only `\` newline and puts a space there too).

**Tests.** `samba_continuations_are_read_every_way_samba_might`: seven candidates (a `#` and a `;` comment, a section line, `\` with a space, `\` with a tab and CR, `\` CR LF, an added comment that ends in `\`); before the change each was allowed. Each is now refused when added and allowed unchanged, and three ordinary edits with continuation lines are allowed.

**Open (not verified).** `exports()` matches only the exact words `anonuid=0` and `anongid=0`. If nfs-utils reads the number with `strtol`, `anonuid=00` or `anonuid=+0` also maps a client to root and is not refused.
## 2026-10-26 - No page is wider than a phone in any locale (PLAN Phase 12)

Closes the "Found, not fixed" item of the 2026-10-25 entry "Row and item controls say their caption first".

**Found.** At 390 px, with every route probed in all 13 locales (12 and the pseudo-locale), `document.documentElement.scrollWidth` was above 390 in three places:
- The module page, in es-ES (482), pt-BR (451), fr-FR (536), de-DE (459), ru-RU (498) and bn-BD (439). The four module actions (`.btngroup`: validate, plan, apply, discard edits) are one `inline-flex` row that cannot wrap; "annuler les modifications" or "Änderungen verwerfen" makes the row wider than the panel, and the grid item, both panels and the page grow with it. In en-US the row already went past the panel edge (to 369 px), but not past the screen.
- Every page in the pseudo-locale (405): the status bar. Its segments do not wrap (fixed 38 px, §6), and `[detent]` and `[mode]` make them 15 px too wide.
- The settings page in fr-FR on the CI runner (394; 384 at a 370 px screen on macOS): the `.btn` "fermer toutes les autres sessions" (280 px) in the head of the sessions panel. A `.btn` caption never broke (`white-space: nowrap`), and Linux draws the text a little wider.
The tables of services, backups, audit and settings are wider than the screen in most locales, but they scroll in their own named region (`.dtable-scroll`), as designed. No translation changed.

**Change (`src/index.css` only).** A `.btngroup` wraps. Each button keeps all four borders and overlaps the next by its 1px hairline (`margin-inline-end` and `margin-block-end: -1px`), which is the method the section strip used below 680 px; so a wrapped row keeps its left edge and the joints stay single lines. The strip now only adds its full width and its cells that grow. This also fixes a fault of the strip: the joint rule `border-inline-start: none` reset the border colour to `currentColor`, so the restored left borders of the wrapped strip were drawn in `--ink` (the active cell in `--cta-ink`), not `--line-2` and `--blue`. A `.btn` caption that does not fit the space left now breaks between words (`white-space: nowrap` removed, `text-align: center`, and 4 px block padding so a two-line caption clears the border; a one-line button stays 28 px high); in a `.btngroup` a button moves to the next row first. Below 560 px the brand segment of the status bar may shrink, with an ellipsis; the mark keeps its size and the whole name stays in the DOM.

**Tests.** The e2e width check now runs once per locale in `AVAILABLE_LOCALES` (13 tests). Each picks the locale in the status-bar picker, measures the sign-in page, signs in through the form, and measures the dashboard, modules, the hosts module page with its form, services, backups, audit, certificates and settings. With the old stylesheet it failed for es-ES, pt-BR, fr-FR, de-DE, ru-RU, bn-BD (`/modules/hosts`, 482, 451, 536, 459, 498, 439) and qps-ploc (sign-in, 405). The first CI run failed only for fr-FR `/settings` (394), which the `.btn` change below fixes. A scratch probe found no overflow at 768 and 1024 px, and none outside a table region at 360 and 330 px in any locale. A scratch axe scan of the module page at 390 px is clean in the 12 shipped locales; in the pseudo-locale it reports only `html-lang-valid` (`lang="qps-ploc"`), which does not come from this change.

## 2026-10-26 - Read callers no longer see secret option aliases (WEB-10)

A read caller (read token or read session) got module views with some secrets in clear. `redact_heuristic` (`crates/detent-web/src/api/modules.rs`) only cut the value after a literal, case-sensitive `password=`, and only blanked values under object keys named `password`, `psk`, `secret` or containing `password`. The mounts module keeps fstab options one word each, so the CIFS aliases `pass=`, `password2=` and the password in `user=bob%pw` / `username=bob%pw` (mount.cifs splits on `%`) leaked. `{key, value}` modules (samba, dhcp, chrony) never redacted a `value` whose `key` names a secret.

**Change** (`api/modules.rs` only; no per-module `secret_pointers`; marker stays `[redacted]`). `redact_options` replaces `redact_password_substring`: it splits a string into words at commas and white space and redacts the value of a word whose name (before the first `=`, leading `-` removed) is on `SECRET_NAMES` (`password`, `pass`, `password2`, `passwd`, `psk`, `secret`; exact, case-insensitive) or contains `password`, and the part after `%` of a `user=` / `username=` value. Other words stay as they are: `username=bob`, `uid=0`, `pass_through=1`. In an object, a string `key` or `name` that is such a name now redacts its sibling `value`. `key` and `keyfile` are not on the list: chrony's `keyfile` is a path, and `key` alone is too common a name to blank. A difference from before: the value of a secret word now ends at white space as well as at a comma (`--password=x -v` keeps `-v`).

**Tests.** `redaction_blanks_every_cifs_password_alias_in_mount_options` and `redaction_blanks_the_value_of_an_entry_whose_key_names_a_secret` fail on the old code (the aliases, `%` passwords and entry values come back in clear) and pass now. `cargo test -p detent-web`: 498 passed.
## 2026-10-26 - `detent user rm` and `passwd` end web sessions at once

Severity medium (security). `detent user rm` or `detent user passwd` runs in another process and writes `users.json`. The server ended that user's sessions only in `UserStore::refresh`, and only a login, a user change or a TOTP enrolment called it. A plain request with a cookie called only `sessions.lookup`, so a stolen cookie stayed valid for up to 8 h with its scopes. The unit test `an_external_change_revokes_only_the_affected_sessions` called `refresh` by hand, so it did not show the gap.

**Change.** The cookie branch of `Caller::resolve_from` (`auth/extract.rs`) calls `users.refresh()` before the lookup, as the token store does on each `authenticate`. `Caller`, `PendingCaller` and `WriteCaller` all resolve through it. When the file cannot be read, the request is refused with the store error (`500 web-auth-store-unreadable`, or `400 web-auth-store-malformed`); the copy in memory is not used. `refresh` now also compares the TOTP secret, so a TOTP enrolment, replacement or removal ends the user's sessions too; the replay counter does not. Cost: one `stat` per cookie request; the file is read only when its `(dev, ino, len, mtime)` changed. The CSRF guard still looks up the session without a refresh; a stale session there only leads to the extractor, which refuses it.

**Tests** (`auth/sessions_tests.rs`, plain GETs of `/auth/session` and `/auth/sessions`, no manual refresh): `a_user_removed_by_another_process_is_signed_out_at_once`, `a_password_reset_by_another_process_signs_the_user_out_at_once` (both: the other user keeps the session), `a_totp_change_by_another_process_signs_the_user_out_at_once`, `an_unreadable_user_file_refuses_the_session`. All four failed before the change (`200` where `401` or `500` was expected); the TOTP test still failed with only the extractor change. PENTEST_CHECKLIST 2.5.6 and 3.3.3 and the SECURITY_HARDENING token row cite them.
## 2026-10-26 - `RunCheck` bytes pass the same gate as writes

**Bug (high).** `Request::RunCheck` wrote the worker's bytes to a candidate file and the root runner ran the module's validator on them. It skipped both content gates of `WriteTarget`: the execution deny-list (`exec_deny::adds_exec_directive`) and the module parser and validator. A compromised worker could send `conf-script=/bin/sh -c '...'` to the dhcp module's `dnsmasq --test -C <candidate>` check, which runs as root and runs `conf-script` while it parses; or Kea `hooks-libraries`, which `kea-dhcp4 -t` loads.

**Change.** `monitor.rs`: the content gate of `revalidate` is now `gate_content` (deny-list, then UTF-8, module parse and module validate), and `run_check` calls it before it creates the candidate file. For `RunCheck` the previous contents are those of each file target the check judges (`CheckEntry::targets`); a directive is new unless one of them holds it, as on a write. A target that is missing or cannot be read adds nothing, so its directives count as new. The refusal is the same `Io` error as on a write. No protocol or runner change.

**Endpoints.** No HTTP or MCP endpoint sends raw bytes to `RunCheck`: the only caller is `detent-ops` `run_checks`, from `plan` and `apply`, with bytes the module renders from the model. The bug needs a compromised worker (TB2); the gate is in the monitor, so it holds for every caller.

**Tests.** `run_check_refuses_new_root_exec_directives` (dnsmasq `conf-script`, Kea `hooks-libraries`; the check hook is not called, no candidate is left) and `run_check_refuses_content_the_module_parser_rejects` (parse error and non-UTF-8; the hook is not called) failed before the fix with `Checked(CheckOutcome { ... passed: true ... })`. `run_check_allows_an_existing_exec_directive`: bytes that keep a directive of the live file still run the check, so `plan` of an unchanged file does not regress. THREAT_MODEL TB4 and MON-3 and the SECURITY_HARDENING rows name both paths. Run on macOS only; the Linux-only confined-monitor tests run in CI.
## 2026-10-26 - The dhcp module refuses `conf-script`

Phase 12 follow-up. dnsmasq runs a `conf-script` command as root while it reads its configuration, also under `--test`. The monitor's execution deny-list already refused it on writes; the module's own list of external directives (`INCLUDE_KEYS` in `crates/modules/dhcp/src/lib.rs`) did not, so `validate` passed it. It is now on that list: `validate` reports `EXTERNAL_DIRECTIVE` as an error and the line is not rendered. Test: `validate_refuses_conf_script` (failed before the change).

**Docs.** `SECURITY_HARDENING.md` cited `an_audit_directory_owned_by_another_user_is_refused` in `audit.rs`; `08221d4` moved that check to `a_directory_owned_by_another_user_is_refused_and_not_changed` in `private_dir.rs`. Both rows now cite the test that exists.

**Checks.** `cargo fmt --all --check`; `cargo test --locked -p detent-module-dhcp` (77 + 21 passed); `cargo clippy --locked -p detent-module-dhcp --all-targets -- -D warnings`.
## 2026-10-26 - The BUGFIX archive is dropped

Owner decision 2026-10-26: delete `docs/archive/BUGFIX.md`. Docs and comments only; no behaviour changed.

**Change.** Every citation of a BUGFIX item (code comments, tests, scripts, packaging, ADRs, spikes, THREAT_MODEL, SECURITY_HARDENING, PENTEST_CHECKLIST, ARCHITECTURE, PLAN) now names the PROGRESS entry that records the fix, by date and title. Open items keep their line in PLAN Phase 12. The rules and traps that still bind moved to `AGENTS.md` ("Work rules and traps"). The Jev / TypeSafe experiment keeps its gate in `docs/THREAT_MODEL.md` section 6. The old text stays in git history: `git show b9dcafd:docs/archive/BUGFIX.md`.

## 2026-10-26 - BUGFIX.md retired

Owner decision 2026-10-26: the work queue is done, so `docs/BUGFIX.md` is retired. Docs only.

**Moved.**
- Owner decisions (old §4), verbatim: `docs/DECISIONS.md`. Every "BUGFIX §4" citation now points there.
- Open owner items: PLAN Phase 12 ("Open owner items"). They are the VM-only checks (real NetworkManager, netplan with the networkd renderer, networkd links; `x-systemd.automount`; `chrony` serving time; the Landlock line of `doctor`), the v1.0.0 release, the E16 real-install proof, the locale review of machine-drafted translations, the Let's Encrypt staging run (skipped by the owner for now), and the known limit "real `hashedrekord` body" (Rekor v1; production uses Rekor v2, which verifies).
- The rest (rules, traps, tracks A to G, the Jev / TypeSafe experiment) was archived as `docs/archive/BUGFIX.md`. That file is deleted (see the entry above); it stays in git history.

**Status.** PLAN Phase 6 is `[x]` for v1 (Let's Encrypt staging skipped by the owner, TPM attestor deferred per ADR-017, `detent-acme` coverage 93 to 94 % accepted). Phases 7 and 8 are `[x]` on the container evidence (`docs/spikes/d3-containers.md`); the VM-only gaps moved to Phase 12. Phase 9 stays `[~]` (no release cut). Phase 12 is `[~]`.

**Start here** in `AGENTS.md` now names PROGRESS (state), PLAN (roadmap and Phase 12) and DECISIONS (owner decisions).

## 2026-10-26 - CI moves to bun 1.4.4 with the missed lines tested

Owner decision 2026-10-26: CI uses bun 1.4.4 or later, and the bar stays at 100 % of lines. This closes the open item of the 2026-10-25 "CI: three advisories" entry.

**Change.** The web job pins `bun-version: 1.4.4` (released 2026-10-22; it is the only release after 1.4.3). It is inside the 7-day window of ADR-011; the owner chose it, and the pin keeps the gate from moving with a later release. No threshold, exclusion or comment-based ignore changed, and no source file changed.

**Tests.** With 1.4.4 nine source files were below 100 %; each missed arm now has a test that runs it and checks the result. `PendingCommit`: the confirming caption and both actions locked while a confirm is in flight. `FieldControl`: the empty-list text. `SchemaForm`: two client-side issues on one control. `forms/l10n` (new test file): `optionalMessage` with a defined id and with arguments, `joinLines`. `forms/schema`: an enum with no string option, and an enum that mixes in a non-string value, both read as text. `lib/cert` (new test file): `certExpired`, and unknown expiry and unknown lifetime in `certGridItems`. `DashboardPage`: distro without a version, the expired, three-quarter, half and 30-day banners and no banner for a fresh certificate, and a failed audit tail. `ModuleDetailPage`: a module with no service and no commit-confirm, and the "was created" apply result. `ServicesPage`: a service with no start time.

## 2026-10-25 - `serve` stops cleanly on `systemctl stop` (BUGFIX Track D 12, minor note)

Every `systemctl stop detent` logged `the web server did not stop cleanly: privsep channel failed`.

**Cause.** The unit has the default `KillMode=control-group`, so systemd sends `SIGTERM` to every process of the unit at once. Only the worker has a handler. The monitor (the main process) and the runner took the default action and died; the worker then stopped serving and sent `Shutdown` on a channel with no peer. The monitor thus never ran its exit path: a commit-confirm window open at the stop was not rolled back until the next start (`recover_pending`). A second, smaller race: the worker registered its handlers at the first poll of `serve`, after it logged `listening on`, so a stop just after start killed it.

**Change.** `spawn::block_stop_signals` (`sys.rs`: `sigemptyset`, `sigaddset`, `sigprocmask`, in the one `unsafe` module) blocks `SIGINT` and `SIGTERM`. The runner calls it at its start; the monitor calls it after `spawn_pair`, so the worker keeps the signals. Both end as before: the monitor on the worker's `Shutdown` or a closed channel, the runner when the monitor drops its channel. A program the runner starts gets an empty mask (`std::process::Command` clears it). The worker now registers its handlers before it logs `listening on`. The acme process does not block the signal. No seccomp, Landlock, capability or unit change: `MONITOR` already has `rt_sigprocmask`. A `SIGTERM` sent only to the monitor's pid no longer stops it; before, it left the worker serving with no monitor.

**Tests.** `serve_stops_cleanly_when_the_whole_group_gets_sigterm` (`tests/binary.rs`) starts a real `serve` in its own process group, waits for `listening on`, sends `SIGTERM` to the group (as systemd does) and wants exit 0 and no `did not stop cleanly`. Before the fix: `the web server did not stop cleanly: privsep channel failed`. With only the monitor fix, it failed at times with `the pair stopped unexpectedly: Ok(PeerClosed) Ok(None)` (the handler race). With the monitor block removed again it fails 3 of 3. It does not run on Linux: there an unprivileged `serve` cannot start (the confined monitor must drop its bounding set: `PR_CAPBSET_DROP failure: Operation not permitted`, seen in CI), so it is `not(target_os = "linux")`. On every platform (`spawn.rs`): `a_process_that_blocks_stop_signals_outlives_them` (blocked: exit 0; not blocked: killed by the signal) and `the_runner_outlives_a_stop_signal_and_ends_with_its_channel` (with the runner's block removed: `Error: Closed`). Not run on Linux locally (macOS dev machine; `cargo clippy --target x86_64-unknown-linux-musl -p detent-platform` is clean). Not run on the test host: the confined monitor's `rt_sigprocmask` under seccomp is unproven on a real stop (the `MONITOR` table lists it).

**Second note.** `recovered unconfirmed commit 1; restored 1 targets with 1 failures.` after a stop during an open window: the marker was there because the monitor was killed (above); an orderly stop now rolls the commit back at the stop, with the runner alive. With one entry restored, the one failure is the mount stop, the unit reload or the service replay. Recovery reports only the count (`cli-commit-recovered`, and the `recover_pending` warning), so which one is not known. The evidence predates D11 (the service binding was always `systemd-networkd.service`), which would explain a failed replay. Now `recover_pending` also logs one warning per failure, with its text (`a step of the commit recovery failed`, field `failure`). Test: `recover_pending_logs_the_text_of_a_failed_service_replay` (`monitor.rs`: a failing service hook gives `restored 1` and the warning with `boom`); before the change the log had only the count.

**Open: a stop signal for the monitor's pid only.** OpenRC's `start-stop-daemon --stop` and an operator's `kill <pid>` signal only the main process, which now ignores the signal. The proposed fix (the monitor catches the signal and forwards `SIGTERM` to the worker) needs more than the monitor has: the `MONITOR` seccomp table has no `kill`, `tgkill`, `pidfd_send_signal` or `signalfd4` (and its default action is to kill the process), and the monitor keeps no `CAP_KILL` while the worker runs under another uid, so `kill` would fail with `EPERM`. Owner decision 2026-10-25: a stop signals the whole process group, as systemd does; the monitor gets no `kill` and no `CAP_KILL`. `ARCHITECTURE.md` states it for the future OpenRC script and a manual stop (`kill -TERM -- -<pgid>`).

## 2026-10-25 - netplan edits keep the keys detent does not model (BUGFIX Track D 15)

An edit of a netplan file deleted every key with no value that detent does not model (`match:`, `search:`, `dhcp4-overrides:`) and kept the lines under it, which then read as keys of the line above. It also deleted modeled-looking lines outside the model (`optional: true`, the list under `search:`), and the model read keys of a `bonds:` interface, or an interface name one level too deep, as keys of the interface before it.

**Root cause.** The classifier sees one line at a time, so every key with an empty value is a `Directive`, and the edit took every `Directive` as an entry: one that the rendering does not hold is deleted. Only the key-path tells an interface (a key directly under `ethernets:`, `vlans:` or `bridges:`) from `match:` under it.

**Change.** `is_modeled_netplan_path` is the one rule for the modeled key-paths: `network`, `version`, the three collections, an interface, its modeled keys (`dhcp4`, `dhcp6`, `addresses`, `gateway4`, `gateway6`, `nameservers`, `routes`, `id`, `link`, `interfaces`) and `nameservers.addresses`; list items count only under `addresses`, `routes` and `nameservers`. The model reads only these lines, and returns the rows of the others. The netplan edit (`edit_netplan`) plans on a copy where those rows are `Unknown`, so they are not entries and stay byte for byte where they are. It then compares each unmodeled line and the keys above it before and after the edit, and refuses the edit when one moved: removing an interface that holds `match:`, or a route that holds `metric:`, would put those lines under another key. Such an edit is now refused (the document is not changed) instead of writing a broken file.

**Known limits.** In a file with tab or 4-space indents, the modeled lines that an edit touches are written again with 2-space indents (as before). A route with unmodeled keys (`metric:`) cannot be changed, removed or followed by a new route: the edit is refused, because the keys would then belong to another route (the outline names a list item by its text).

**Tests.** `a_netplan_edit_keeps_unmodeled_keys_with_no_value` failed before the fix with `panicked at crates/modules/network/src/lib.rs:4424:9: assertion `left == right` failed` (`left: "...\n    eth0:\n        macaddress: \"52:54:00:12:34:56\"\n ..."`: `match:`, `search:`, `- example.com` and `optional: true` gone). Also new, and each failed before the fix: `a_netplan_edit_keeps_unmodeled_keys_with_tabs_comments_and_empty_values`, `a_netplan_key_at_the_wrong_depth_is_no_interface` (before: `eth0` read `addresses: ["192.0.2.10/24", "192.0.2.30/24", "192.0.2.20/24"]` and `bridge: Some(Bridge { members: ["eth0"] })`), `a_netplan_edit_that_would_orphan_unmodeled_lines_is_refused` and `a_new_netplan_interface_goes_after_the_match_block_of_the_one_before`. A seed with the installer's layout for each network fuzz target; `fuzz_network_parse`, `fuzz_network_roundtrip` and `fuzz_network_edit` ran 60 s each with no failure. Line coverage of `crates/modules/network/src/lib.rs` from its own tests: 100 %.

## 2026-10-25 - Row and item controls say their caption first (WCAG 2.5.3)

`@axe-core/playwright` 4.14.0 (Dependabot #94) reports `label-content-name-mismatch` on three a11y e2e scans: the move and remove controls of the row editor (`FieldControl.tsx`) and the tag list (`TagList.tsx`) showed `dn` and `del`, and their `aria-label` (`move entries row 1 down`) did not hold those words. Owner decision 2026-10-25: fix the labels and take 4.14.0.

**Change.** Only strings; no component change. The captions are real words (en: `up`, `down`, `remove`, `add`), and each `aria-label` starts with its caption, then gives the field and the position: `down: entries row 1`, `up: hostnames item 2`, `remove entries row 1`, `add a row to entries`. The same rule holds in all 12 locales (es-ES already met it). Captions changed: en `dn`/`del` to `down`/`remove`; de `weg` to `entfernen`; fr `suppr` to `supprimer`; pt-BR `sob`/`bx`/`exc` to `subir`/`descer`/`remover`; ru `доб.`/`удал.` to `добавить`/`удалить`. Non-English text is machine-drafted, as the `# needs-review` header of each file says.

**Tests.** `src/forms/__tests__/labelInName.test.ts` formats each of the eight names in every shipped locale and asserts that it starts with its caption, then a space or colon; before the string change it failed for every locale but es-ES. `SchemaForm` and `TagList` tests assert the visible captions and the new names. With 4.14.0 and the old strings, `a module page with a live form is clean`, `the step-up dialog is clean` and `an open dialog is clean` failed; now all 36 e2e pass. A scratch axe run of the module page in each of the 13 locales (with the pseudo-locale) had no violation.

**Found, not fixed.** At 390 px the module page is wider than the screen in de-DE, es-ES, fr-FR, pt-BR and ru-RU (`scrollWidth` 451 to 536) with the old strings too; the e2e width check runs in en-US only. The other `aria-label`s on buttons (`sessions-end-label`, `tokens-revoke-label`, the modal close `✕`, the field-info `?`) already hold their visible text, or show only a symbol.

## 2026-10-25 - CI: three advisories, a safe acme wait, bun held at 1.4.3

Main CI failed in two jobs with no change to the code they check.

**Advisories (supply chain job).** RUSTSEC-2026-0387 (`crypto-bigint` 0.7.5, operations meant to be constant-time could branch on secrets; 0.7.5 is also yanked), RUSTSEC-2026-0385 (`ctutils` 0.4.2, mask generation and `u128` compare not constant-time) and RUSTSEC-2026-0386 (`tokio` 1.53.2, the safe `AsyncFd` constructors violate I/O safety). `Cargo.lock` now has `crypto-bigint` 0.7.9 (0.7.6 to 0.7.8 are yanked), `ctutils` 0.4.5 (the lowest that 0.7.9 accepts) and `tokio` 1.53.3; no other entry changes. `crypto-bigint` 0.7.9 and `ctutils` 0.4.5 are inside the 7-day cooldown; ADR-011 lets security fixes bypass it, as for rustls 0.23.46 (2026-10-14 entry), and `cargo cooldown check --locked` keeps the committed lockfile as its baseline. `cargo update -p` also moved five `windows-sys` users from 0.61.2 to 0.52.0; that change was left out (`--locked` accepts the file without it).

**The acme wait (`wait_or_peer`).** tokio 1.53.3 deprecates every safe `AsyncFd` constructor for the `unsafe` `AsyncFd::register`; the workspace forbids `unsafe` and a lint suppression is not used. tokio's socket types need `O_NONBLOCK`, which a duplicate shares with the channel. The wait now runs `poll(2)` (rustix, feature `event`) with a timeout of the delay on a `spawn_blocking` thread, on an owned duplicate of the channel. Poll keeps no readiness between calls, so an answer read before the wait cannot end it, and the blocking mode does not change. A descriptor that is not a socket (poll calls a regular file readable at once) is not watched, as epoll refused it before; the wait then runs to its end. Syscalls: `fstat`, `fcntl(F_DUPFD_CLOEXEC)`, `ppoll`, and the thread start that the resolver's `spawn_blocking` already uses (`clone`/`clone3`, `rseq`, `set_robust_list`); all are in the `ACME` table, so no widening. Tests: `a_message_already_read_does_not_end_the_next_wait` (new; also checks the file status flags); `a_descriptor_that_cannot_be_watched_waits_the_full_delay` now runs on macOS too.

**Web coverage (web job).** setup-bun had no version, so it installed the latest bun. bun 1.4.4 (2026-10-22) fixed `bun test --coverage`: an arm of `?:`, `??`, `||` or `&&` on its own line that did not run is now an uncovered line. With 1.4.4 the gate reports nine files below 100 % (`PendingCommit`, `FieldControl`, `SchemaForm`, `forms/l10n`, `forms/schema`, `lib/cert`, `DashboardPage`, `ModuleDetailPage`, `ServicesPage`); with 1.4.3 the same tree passes. The web job now pins `bun-version: 1.4.3`. **Open:** those lines are real gaps that 1.4.3 did not count; add tests for them, then move the pin to 1.4.4 or later.

## 2026-10-21 - D3 rerun of the owner decisions (Track D 12 to 17)

Containers on the test host, build of the #87 to #91 stack (`docs/spikes/d3-containers.md`, "Second rerun 2026-10-21"). netplan with the NetworkManager renderer now goes live through `detent.nmconnection` and a missed confirm restores the file and the link. The stock Debian and Ubuntu Kea file parses as Kea, and `kea-dhcp4 -t` runs as `_kea` and passes. On Fedora the resolver writes `resolved.conf.d/90-detent.conf` once the operator creates it empty. Still open: netplan with the networkd renderer is not testable in a container (no udevd), and the Ubuntu image needed `network-manager` for the NetworkManager flow (added to `spikes/d3-containers.sh`).

## 2026-10-21 - netplan that renders for NetworkManager leaves the network to it (BUGFIX Track D 17)

With `renderer: NetworkManager` (the Ubuntu desktop layout) the network module still wrote `90-detent.yaml` and reloaded networkd, so the edit never went live, and `netplan apply` would need a wider unit (D11).

**Change.** Host detection reads the `*.yaml` files of `/etc/netplan` (a read-only line scan for `renderer:`, top level or per interface). When there is at least one and every one says `NetworkManager`, the `netplan` service key is not filed (`InUse::Netplan`) and `HostFacts::network_backend` is `NetworkManager`. The network module then picks `NetworkManager`'s keyfile, `/etc/NetworkManager/system-connections/detent.nmconnection`, with the `NetworkManager` reload commands (restart `NetworkManager.service`, then `nmcli connection up filename`). netplan's files are not written.

**Kept as before.** A mixed set (one file `NetworkManager`, another `networkd`), `renderer: networkd`, no `renderer:` at all (netplan's default is networkd), or a `*.yaml` that cannot be read: netplan stays the backend, with `90-detent.yaml` and the networkd reload. A per-interface `renderer: NetworkManager` with no other `renderer:` counts as `NetworkManager`, although netplan would render the other interfaces with networkd.

**No widening.** Detection reads files the probes already list; no unit, seccomp, Landlock or capability change. As with every target, the operator creates `detent.nmconnection`.

**Tests.** `netplan_that_renders_only_for_network_manager_leaves_the_network_to_it` (`host/mod.rs`) failed before with `panicked at crates/detent-platform/src/host/mod.rs:464:13: 01-network-manager-all.yaml`; `network_backend_is_network_manager_when_netplan_renders_only_for_it` (`host/linux.rs`) failed with `left: Netplan right: NetworkManager`. `spikes/d3-inside.sh` flavour `netplan-nm` now creates `detent.nmconnection`, not `90-detent.yaml`.

## 2026-10-21 - The Kea checks run as the owner of `/etc/kea` (BUGFIX Track D 12)

On Debian and Ubuntu `/etc/kea` is `_kea:_kea 0750`, and the distro's AppArmor profile for `kea-dhcp4` gives root no `dac_override`: `kea-dhcp4 -t` as root cannot open the file, as `_kea` it passes. The monitor also refused to put a candidate in a directory that root does not own (`require_trusted_dir`), so the Kea checks could not run there at all.

**Change.** `ExternalCheck::run_as_dir_owner` (new, not serialized): the dhcp Kea checks set it. When such a check runs, the runner reads the owner of the candidate's directory (never from a request). If the runner is root and the owner is not, the runner gives the candidate (root, `0600`) that directory's group and mode `0640` through a `O_NOFOLLOW` descriptor. It then starts the validator through `ProcessRunner::run_as`: `std`'s `Command::uid`/`gid` clears the supplementary groups and calls `setgid` and `setuid` before `exec`, and the change from uid 0 clears every capability set. A root-owned directory (Fedora, Arch) runs the check as root, as before. For these checks the monitor and the runner accept a candidate directory with any owner (`DirOwner::Any`; still a real directory with no group or other write bit): that owner can already replace the judged file, so it gains nothing.

**Capability-user mode is unchanged.** There the runner is `detent` with only `CAP_DAC_OVERRIDE`, and changing user needs `CAP_SETUID`, which the unit does not grant (a widening, not done). The check runs as `detent`, as before, and the AppArmor refusal stays.

**No widening.** The runner is not confined (no seccomp or Landlock); the monitor creates the candidate in `/etc/kea`, already in its Landlock write set as the parent of `kea-dhcp4.conf`, and calls no new syscall. No unit or capability change. The candidate-directory trust check is relaxed for these two checks only, as above.

**Tests.** `only_the_kea_checks_run_as_the_owner_of_their_directory` (dhcp) failed before with `left: [("/usr/sbin/dnsmasq", false), ("/usr/sbin/kea-dhcp4", false), ("/usr/sbin/kea-dhcp6", false)]`. `a_root_runner_runs_the_check_as_the_directory_owner_and_lets_its_group_read`, `a_runner_that_is_not_root_runs_the_check_as_itself`, `a_root_owned_directory_runs_the_check_as_root`, `a_candidate_that_cannot_be_handed_over_fails_the_check_run` (`service/checks.rs`), `real_runner_runs_a_program_as_the_given_user`, `a_runner_without_run_as_refuses_to_change_user` (`service/exec.rs`), and the `DirOwner::Any` rows of `dir_owner_accepts_only_the_owners_it_names` (`monitor.rs`).

## 2026-10-21 - resolver writes a drop-in where `/etc` has no resolved.conf (BUGFIX Track D 16)

Fedora and Arch ship `resolved.conf` only under `/usr/lib/systemd`, so the resolver had no file to edit; the D3 runs copied the vendor file to `/etc`.

**Change.** `ModuleDescriptor::relocated` has a second rule: a file target `<file>.d/<name>` that the profile detects stands in for `<file>` when `<file>` does not exist (after the same-name rule, which still needs the alternative to exist). The drop-in stands in even when it is missing too, so `get` warns `ops-target-missing` and apply refuses with the drop-in's path: apply never creates a target, and the operator creates the drop-in (an empty file is enough; the model must then hold `resolve`, the `[Resolve]` header). The resolver declares `/etc/systemd/resolved.conf.d/90-detent.conf` (`0644`, root, detected with systemd-resolved); `systemd-resolved.service` reads it. The engine, the allow-list and the CLI already call `relocated`, so they agree. A host with `/etc/systemd/resolved.conf` is unchanged.

**No widening.** The unit already lists `-/etc/systemd/resolved.conf.d`. The monitor's Landlock write set gains `/etc/systemd/resolved.conf.d` (the parent of the new target), which is below `/etc/systemd`, already in the set as the parent of `resolved.conf`; no seccomp or capability change.

**Tests.** `a_missing_file_is_replaced_by_its_drop_in` (core) failed before with `left: "/etc/systemd/resolved.conf" right: "/etc/systemd/resolved.conf.d/90-detent.conf"`; `a_host_without_resolved_conf_writes_the_drop_in` (resolver) failed before with the same values at `crates/modules/resolver/src/lib.rs:2686:9`. `spikes/d3-inside.sh` now creates the empty drop-in instead of copying the vendor file.

## 2026-10-21 - netplan edits keep `renderer:` in place (BUGFIX Track D 14)

The D3 rerun showed an edit of the stock Ubuntu layout (`network:`, `version: 2`, `renderer: NetworkManager`) put `ethernets:` between `version:` and `renderer:`. `renderer:` is not modeled (an `Unknown` line), and a new line went right after the previous kept line.

**Change.** For netplan, the minimal edit treats `network:`, a collection (`ethernets:`, `vlans:`, `bridges:`) and an interface (a key with no value at indent 4 or less) as the opener of a block, as it treats an INI section header: a new block goes after every line of the block before it, over no blank or comment that leads into the next. Lines detent does not model keep their place and order.

**Tests.** `a_netplan_edit_keeps_the_renderer_line_in_place` failed before the fix with `panicked at crates/modules/network/src/lib.rs:4347:9: assertion `left == right` failed` (`left: "...\n  version: 2\n  ethernets:\n ... \n  renderer: NetworkManager\n"`). `a_new_netplan_interface_goes_after_the_lines_of_the_one_before` (unmodeled `mtu:` and `set-name:` stay with `eth0`) also failed before. A seed with the stock layout for each network fuzz target; `fuzz_network_parse`, `fuzz_network_roundtrip` and `fuzz_network_edit` ran 60 s each with no failure.

**Found, not fixed (BUGFIX Track D 15).** A key with no value that detent does not model (`match:`) reads as an interface name, so an edit deletes that line and keeps its children.

## 2026-10-21 - Kea files with trailing commas stay Kea (BUGFIX Track D 13)

The D3 rerun showed the stock Debian and Ubuntu `kea-dhcp4.conf` read as dnsmasq: it has a comma before a `}` (`"pattern": "%-5p %m\n",`, then comments, then `}`), which Kea accepts and the JSONC parser refused.

**Change.** An object member may now end with a comma before `}`, as an array item already could before `]`. The member keeps the comma and the trivia after it, and `close` is the bare `}`, so `render(parse(s)) == s` still holds. A comma with no member before it (`{,}`, `[,]`, `{"a":1,,}`) is still refused. An edit that adds a member after a trailing comma puts it after the kept trivia.

**Changed tests.** Two tests held the old grammar: `jsonc_parse_rejects_malformed_grammar` refused `{"a":1,}` (now `{"a":1,,}`, `{,}` and `[,]`), and `kea_edit_whose_render_no_longer_parses_is_refused` used a removal that left a trailing comma. That removal now succeeds (`removing_the_last_kea_member_leaves_a_trailing_comma_kea_accepts`); the refusal test breaks a member by hand, because the parser no longer yields a tree that fails to re-parse.

**Tests.** `kea_trailing_commas_parse_as_kea_and_survive_an_edit` failed before the fix with `panicked at crates/modules/dhcp/src/lib.rs:3833:9: Dnsmasq(Document { lines: [Line { kind: Unknown, ...`. New edge fixture `fixtures/dhcp/edge/jsonc-trailing-comma.conf` (in the conformance fixtures, the lossless round trip and the exact-model test) and a seed for each dhcp fuzz target; `fuzz_dhcp_parse`, `fuzz_dhcp_roundtrip` and `fuzz_dhcp_edit` ran 60 s each with no failure.

## 2026-10-15 - The service of the written file acts and replays (BUGFIX Track D 11)

The D3 run showed every network service action, and its replay after a rollback, act on `systemd-networkd.service`, the module's first binding, whatever stack read the file: Debian ifupdown kept the bad address after the rollback, and Fedora (no networkd) failed with `no known unit name resolved`.

**Change.** `ServiceBinding::applies_to` (not serialized): the targets whose writes a service reads; empty: every target. The allow-list resolves it (`BindingInfo::targets` in `HelloAck`; `PROTO_VERSION` 4). The engine takes the first binding that reads the chosen file, for plan (`affected_services`), apply, the commit-confirm `PendingService` that the monitor replays after a rollback, a service action and a status read. network: `networking.service` (restart first; Debian's unit has no reload) for `/etc/network/interfaces`; `NetworkManager.service` for `detent.nmconnection`; `systemd-networkd.service` (reload first) for `10-detent.network` and `90-detent.yaml`.

**resolver and dhcp.** The D3 rerun showed the same fault there: an `unbound.conf` plan named `systemd-resolved.service`, and a Kea apply on Fedora and Arch restarted dnsmasq and left `kea-dhcp4.service` inactive. resolver: `systemd-resolved.service` for `resolved.conf`, `unbound.service` for `unbound.conf`, no service for `resolv.conf`. dhcp: `dnsmasq.service`, `kea-dhcp4-server.service` or `kea-dhcp4.service` (Fedora, Arch), `kea-dhcp6-server.service` or `kea-dhcp6.service`, each for its own file; the polkit rule grants `restart` of the two new names. Test: `each_file_acts_on_the_service_of_its_backend` (resolver, dhcp; dhcp failed before with `left: [Some("dnsmasq.service"), Some("dnsmasq.service"), Some("dnsmasq.service")]`).

**Reload commands.** `ServiceBinding::reload` (not serialized): fixed commands that do `Reload` in place of the init system's reload. The runner runs them from its own allow-list for a binding id and a declared action, as before; nothing in the argv comes from a request or from the file. Only `NetworkManager` uses it: a restart reads the changed keyfile but keeps the old profile's address until the profile is activated again (proven in a Fedora container), so a reload runs `/usr/bin/systemctl restart NetworkManager.service`, then `/usr/bin/nmcli --wait 20 connection up filename /etc/NetworkManager/system-connections/detent.nmconnection` (NM 1.56; the address follows the file in both directions). `nmcli connection load` would read just the file, but NetworkManager allows it only to root (`access denied` as `detent` even with a polkit grant), so capability-user mode could not use it. `ServiceManager::reload_by` (systemd and `OpenRC`; launchd: unsupported): stops at the first command that fails and reports it as an outcome, as a failed `systemctl` action is.

**netplan.** network now declares `reload_unit_files`: the daemon-reload after a write, and after a rollback before the replay, runs netplan's systemd generator, which writes networkd's files in `/run`; the networkd reload then reads them. `netplan apply` is not used: it writes `/run` itself, which the unit's `ProtectSystem=strict` refuses.

**No widening.** No seccomp, Landlock, capability or unit change. The polkit rule (capability-user mode) loses `reload` for `NetworkManager.service` (no longer used) and gains `org.freedesktop.NetworkManager.network-control` for the `detent` user, the one action `nmcli connection up` needs (Fedora container with polkit and the rule: restart, then `up` as `detent` moves the address; `nmcli networking off` and `general hostname` stay refused). NetworkManager passes no details, so the grant covers every connection; `detent` can already write the keyfile.

**netplan stays on networkd (owner asked for `netplan apply`; not done).** `netplan apply` cannot run under the unit: in an Ubuntu container with the unit's properties, `udevadm trigger` fails (`Failed to write 'add' to '/sys/devices/virtual/net/lo/uevent': Read-only file system`, `ProtectKernelTunables=yes`) and a link change fails (`RTNETLINK answers: Operation not permitted`, no `CAP_NET_ADMIN` in the bounding set); `netplan generate` alone works (it asks PID 1 for the daemon-reload that runs the generator). Making it run needs `ProtectKernelTunables=no` and `CAP_NET_ADMIN`, a widening, so it is left for an owner decision. Until then a netplan file with `renderer: NetworkManager` is not put live by the service action (open).

**Tests.** `a_write_acts_on_the_service_of_the_file_it_writes` (`detent-ops/tests/engine.rs`) failed before the engine change with `left: ["fake.service"] right: ["decoy.service"]`. `each_file_acts_on_the_service_of_its_backend` (network), `a_service_reads_every_target_or_only_the_ones_it_names` (core), the binding rows of `a_check_judges_its_own_files_and_its_candidate_goes_beside_the_first` (`allowlist.rs`), `a_binding_with_reload_commands_reloads_by_them_and_acts_otherwise` (`service/mod.rs`), `a_reload_by_commands_runs_each_exact_argv_in_order`, `a_reload_by_commands_stops_at_the_first_that_fails`, `a_reload_by_commands_needs_every_program_and_runs_nothing_without` (`tests/service_manager.rs`); `the_polkit_rule_grants_each_module_unit_its_binding_verbs` leaves out `reload` of a binding with its own commands.

## 2026-10-15 - ifupdown edits keep `source` lines (BUGFIX Track D 10)

The D3 run on Debian 13 showed `plan` replace `source /etc/network/interfaces.d/*` with the new stanza: the classifier read `source` and `source-directory` as directives, so the minimal edit aligned the rendered stanza over them.

**Change.** `source` and `source-directory` lines are now `Unknown` (kept verbatim, like comments and stanzas such as `allow-hotplug` and `mapping`). `detect_flavor` still counts them toward ifupdown, so a file with only a `source` line still gets an ifupdown stanza. An unchanged `lo` with no address now renders as `iface lo inet loopback`; before, any whole-model edit rewrote the stock loopback stanza to `inet static` with no address, which `ifup` refuses.

**Test.** `an_ifupdown_edit_keeps_source_lines_comments_and_unknown_stanzas` (network) failed before the fix with `"source /etc/network/interfaces.d/*\n" lost:`, and after the `source` fix alone with `"auto lo\niface lo inet loopback\n" lost:`.

## 2026-10-15 - External checks judge only their own file (BUGFIX Track D 5)

The D3 run showed every declared validator run on every candidate: `unbound-checkconf` on `resolved.conf`, the Kea checks on a dnsmasq file, and all four network validators for any network apply, so an apply failed unless every backend's tool was installed and accepted a file in another format.

**Change.** `ExternalCheck::applies_to` (new, not serialized, so the API schema is unchanged): the targets whose candidates a check judges; empty means every target of the module (all single-file modules). resolver: `unbound-checkconf` judges `unbound.conf`; dhcp: `dnsmasq --test`, `kea-dhcp4 -t`, `kea-dhcp6 -t` judge their own file; network: `netplan generate`, `networkctl status`, `nmcli general`, `ifup -n` judge the netplan, networkd, NetworkManager and ifupdown file. The allow-list resolves them to target ids (`CheckEntry::targets`, `CheckInfo::targets` in `HelloAck`; `PROTO_VERSION` 3). The engine runs only the checks of the file it writes; the monitor's `revalidate` runs only the checks that judge the target being written. A check's candidate goes beside the first file it judges (`Allowlist::check_candidate_dir`, used by the monitor and the runner alike), so the distro's AppArmor profile of the validator still lets it read the candidate (`unbound-checkconf` reads beside `unbound.conf`, not beside `resolved.conf`). `Allowlist::candidate_dir` now picks the primary file target, as the engine does.

**Policy.** Fail closed stays. THREAT_MODEL MOD-4 and owner decision H5 (2026-10-06) say an apply refuses when a declared validator cannot run, so a validator of the written file that is missing or fails still fails the apply. Validators of other backends no longer run at all, so they cannot block it.

**`networkctl status` under `serve`.** Cause found by running it in a transient unit with each property of `packaging/systemd/detent.service`, removing one at a time (Ubuntu container, networkd running): with all properties it exits 1 with `Failed to get boot ID: No such file or directory` / `Failed to add boot matches`; only without `ProcSubset=pid` does it pass. `networkctl status` prints the tail of networkd's journal, and the journal match needs `/proc/sys/kernel/random/boot_id`, which `ProcSubset=pid` hides. The CLI is not under the unit, so `plan` passed. Fix: the check runs `networkctl status --lines=0` (no journal tail; passes with every property). The unit is not changed.

**`ifup -n -a`** read the file on disk, not the candidate; it now runs `ifup -n -a -i <candidate>` (passes under the unit's properties, Debian 13 container).

**`netplan generate`** read `<root>/etc/netplan/*.yaml`, so with the candidate file as root it found nothing and passed without judging it. New `ExternalCheck::stage_as` (not serialized): the runner copies the candidate to that relative path under a fresh `0700` directory beside the candidate (`.detent-root<candidate name>`, made with `create_dir`, so nothing already there is followed), passes the directory for `TempFile`, and removes it after the run. netplan stages at `etc/netplan/90-detent.yaml`. The directory stays in the candidate's own directory, so no Landlock, allow-list or unit path changes. Tests: `a_tree_validator_reads_the_candidate_staged_under_a_fresh_root` (failed before with `assertion left != right failed`: the root was the candidate file), `a_tree_validator_never_runs_on_a_root_it_cannot_make`, and `real_netplan_judges_the_staged_candidate` (runs the real `netplan` when installed: a valid file passes, `ethernets: [unclosed` fails; skipped where netplan is absent).

**Tests.** `a_check_runs_only_when_the_file_it_judges_is_written` (`detent-ops/tests/engine.rs`, real monitor with a failing validator that judges only the other file) failed before the fix with `assertion left == right failed: [CheckReport { program: "/nonexistent/detent-ops-check", ran: true, passed: false, ... }] left: 1 right: 0`. `a_check_judges_its_own_files_and_its_candidate_goes_beside_the_first` (`allowlist.rs`), `a_check_judges_every_target_or_only_the_ones_it_names` (core), `unbound_checkconf_judges_only_unbound_conf`, the dhcp and network descriptor tests. `the_candidate_dir_is_the_parent_of_the_primary_file_target` now expects `/etc/network` for a module whose detected target is a directory (the engine passes directories by since item 7).

## 2026-10-15 - Edits go to the file of their backend (BUGFIX Track D 7)

The D3 run showed one target per module: a resolver `unbound` edit landed in `resolved.conf`, a dhcp Kea edit was refused when dnsmasq was installed (`core-edit-unsupported`), and network always wrote `/etc/network/interfaces`, because no probe filled the keys its `backend_detect` reads.

**Target per model.** New provided method `ConfigModule::model_target` (and `DynModule::model_target_json`, default `Ok(None)`): the file a model's non-empty section belongs to. resolver: `resolv`, `resolved`, `unbound` name their file; dhcp: `dnsmasq`, `kea_v4`, `kea_v6`. A model with sections of two files is refused with `core-edit-unsupported` (one apply writes one file). `detent-ops` `wiring` takes that target for plan and apply; otherwise the first detected target, else the first one.

**File targets only.** `wiring` never chooses a directory target. Before, a detected directory (networkd) made `get` answer `"model":null` and `plan` `target is not a regular file`. network gets one file per directory backend, appended so the backup ordinals of the old targets stay: `/etc/systemd/network/10-detent.network`, `/etc/NetworkManager/system-connections/detent.nmconnection` (0600), `/etc/netplan/90-detent.yaml` (0600). Apply still never creates a target (L-OPS17): the administrator creates the file.

**Probes.** `SERVICE_PROBES` (`detent-platform` `host/mod.rs`) is now a table with an in-use rule. New keys: `NetworkManager` (`NetworkManager --version`, `NetworkManager.service` active), `systemd-networkd` (`networkctl --version`, `systemd-networkd.service` active), `netplan` (installed and a `*.yaml` in `/etc/netplan`; netplan prints no version, so the value is `unknown`), `ifupdown` (`ifup --version`, `networking.service` active). The unit check is `systemctl is-active <unit>` through the existing prober, before any fork; without systemd the installed program counts. No new privilege. network detection follows `detect_network_backend`'s precedence: netplan, then `NetworkManager`, then networkd, then ifupdown; nothing in use detects nothing. dhcp detects dnsmasq and Kea from their probes instead of "Linux". resolver's `NetworkManager` key is now filled, so its `nm_backend_detect` works as written.

**Tests.** `a_model_section_edits_its_own_file_not_the_detected_one` and `a_detected_directory_target_is_passed_by_for_the_file` (`detent-ops/tests/engine.rs`) failed before the engine change with `left: ".../target.conf" right: ".../target.decoy"` and `left: None right: Some(Object {"text": String("v1\n")})`. `each_section_names_its_own_file` (resolver, dhcp), `backend_detect_follows_the_probed_network_stack_with_its_precedence` (replaces `backend_detect_matches_service_presence`, which asserted the old fallback: networkd and ifupdown both detected on a host with no probe), `a_network_stack_counts_only_while_its_unit_is_active`, `without_systemd_an_installed_stack_counts_and_without_systemctl_none_does`, `netplan_counts_with_a_yaml_file_and_has_no_version` (`host/mod.rs`).

**Not done here.** Checks and service bindings are still per module (items 5 and 11, next PRs). The UI shows the detected backend's file only; another backend's settings are reached by a model with only that section.

## 2026-10-15 - D9 stock include lines, D8 chrony path

**D9.** Owner decision 2026-10-15: allow the include lines of the stock distribution files, nothing else. chrony allows exactly `sourcedir /run/chrony-dhcp` (Debian 13, Ubuntu 26.04, Fedora 44), `sourcedir /etc/chrony/sources.d` and `confdir /etc/chrony/conf.d` (Debian 13, Ubuntu 26.04); `STOCK_INCLUDES` in `crates/modules/chrony/src/lib.rs`. dhcp allows exactly `conf-dir=/etc/dnsmasq.d,.rpmnew,.rpmsave,.rpmorig` (Fedora 44 `dnsmasq.conf`) and `conf-dir=/etc/dnsmasq.d,.dpkg-dist,.dpkg-old,.dpkg-new` (Debian 13 and Ubuntu 26.04 `CONFIG_DIR` in `/etc/default/dnsmasq`, passed as `-7`); `STOCK_CONF_DIRS` in `crates/modules/dhcp/src/lib.rs`. Key and value must match byte for byte (no case folding, no path normalisation). Such a line is a warning (`chrony-stock-include`, `dhcp-stock-include`, 12 locales, non-English machine-drafted); it stays in the file byte for byte and the included files are not read. Every other include line is an error, as before. The lines were taken from the packages (Debian `chrony` 4.6.1-3+deb13u2 and `dnsmasq` 2.91-1+deb13u2, Ubuntu `chrony` 4.8-2ubuntu1 and `dnsmasq` 2.92-1, Fedora `chrony` 4.8-5.fc44 and `dnsmasq` 2.92-4.fc44, Arch `chrony` 4.9-1 with no include line); the stock files are fixtures in `fixtures/chrony/distro/` and `fixtures/dhcp/distro/` (two upstream spellings added to `.codespellignore`). `detent config <m> validate` now exits 1 when a diagnostic is an error (`output::exit_for_outcome`); the text and JSON output are unchanged. The monitor's `exec_deny` is unchanged: it still refuses a candidate that adds or changes such a line.

**D8, chrony part.** chrony declares `chrony.conf` at `/etc/chrony/chrony.conf` and `/etc/chrony.conf`. New `ModuleDescriptor::relocated`: when the chosen file target does not exist, the first other detected file target with the same file name that exists stands in for it. The engine (`wiring`), the monitor and runner (`Allowlist::candidate_dir`) and the CLI (`target_path`) call it, so they agree. It asks the disk only when a module declares one file name twice; no other module does, so resolver, network and dhcp selection is unchanged. `get` now gives the warning `ops-target-missing` (argument `path`) when the managed file does not exist (`engine.rs` `get_module`). The resolver and network part of D8 stays open (item 7 rewrites their selection). `packaging/systemd/detent.service` already lists `-/etc/chrony.conf`.

**Tests.** chrony: `validate_warns_on_a_stock_include_line_and_does_not_refuse_it`, `validate_refuses_every_include_line_that_is_not_a_stock_line` (trailing slash, `..`, `//`, extra options, trailing space, case of key and path, other directories and directives), `the_file_is_read_at_the_path_the_distribution_uses`, `distro_fixtures_parse_to_their_settings`, `a_stock_distro_file_validates_and_an_edit_keeps_its_include_lines`. dhcp: `validate_warns_on_a_stock_conf_dir_line_and_does_not_refuse_it`, `validate_refuses_every_include_line_that_is_not_a_stock_line`, `a_stock_conf_dir_line_is_never_rendered`, `the_stock_fedora_file_validates_and_an_edit_keeps_its_conf_dir_line`. Core: `a_file_that_exists_is_kept`, `a_missing_file_is_replaced_by_the_same_file_where_it_exists`, `a_missing_file_with_no_alternative_present_is_kept`, `a_target_with_no_alternative_never_asks_about_the_disk`. Engine: `a_file_declared_at_two_paths_is_read_and_written_where_it_exists`, `get_module_reports_no_model_when_the_target_is_missing` (now asserts the warning). CLI: `validate_exits_non_zero_on_an_error_diagnostic_and_keeps_its_output`. Not run on a Linux host or in the D3 containers.

## 2026-10-15 - D3 faults: audit log owner (D4) and resolved.conf in the unit (D6)

**D4 cause.** `FileAudit` created `<state_root>/audit` and `detent-audit.jsonl` with the uid of the writer. A root CLI apply before `serve` made both root-owned (`0700`/`0600`), so the worker (uid `detent`) got `EACCES` and every API apply answered `ops-audit-unavailable`. The reverse order was broken too: `ensure_private` refuses a directory the process does not own, so a root CLI write after `serve` failed on the `detent`-owned directory.

**D4 owner model.** The audit directory and log belong to the owner of the state root (the worker account; `tmpfiles.d` makes `/var/lib/detent` `detent:detent 0700`), in root-confined and capability-user mode alike (the CLI is root in both). `FileAudit::under_state_root` uses two new helpers in `detent_platform::fs::private_dir`: `ensure_private_as_parent` (directory `0700`, owner of its parent, opened `O_DIRECTORY | O_NOFOLLOW`, `fchown`/`fchmod` on the descriptor) and `open_append_as` (log opened `O_NOFOLLOW`; a new owner only for a regular file with one link, so a planted hard link is never given away). Only a writer that is not the owner calls `fchown`; the worker owns what it makes and calls none. No seccomp, Landlock, capability or unit change. `FileAudit::new` (no state root) keeps `ensure_private`. A host an older version left broken is repaired by the next root CLI write, or by `chown -R detent:detent /var/lib/detent/audit`.

**D6.** `detent.service` now lists `-/etc/systemd/resolved.conf` (absent on Fedora and Arch) and `-/etc/fstab.d` (a mounts target that was missing too). A file entry is enough: with `/etc/systemd` read-only the temp file is refused (`EROFS`), and `fs::atomic` writes the existing file in place with the write-in-progress marker; the validator candidate falls back to staging. Allowing `/etc/systemd` would have opened the unit files. Every other target (hosts, resolver, chrony, mounts, nfs, samba, dhcp, network) was already covered. `capability-user.conf` does not change `ReadWritePaths`.

**Tests.** `every_module_target_is_in_read_write_paths` (`crates/detent/tests/packaging.rs`; failed before with `not writable under the unit: ["/etc/systemd/resolved.conf", "/etc/fstab.d"]`). `enforce_mode_worker_appends_to_an_audit_log_a_root_run_made` (`sandbox/linux.rs`, root, CI root job: root, then the confined worker as `nobody`, then root, then the worker append to one log; failed before with the worker's `Permission denied (os error 13)`); `private_dir.rs`: `a_directory_becomes_0700_and_names_the_owner_of_its_parent`, `the_parent_owner_check_refuses_a_symlinked_directory`, `a_new_file_is_created_with_the_mode_and_appended_to`, `a_symlinked_file_is_refused_and_its_target_is_not_written`, `a_file_with_two_links_is_not_given_another_owner`.

**Not yet run on a host.** The root tests ran in a local privileged aarch64 musl container (`sandbox::linux::tests`: 31 passed; `enforce_mode_monitor_runs_real_validators_through_the_runner` fails there only because the image has no `findmnt`/`systemctl`). The D3 container acceptance must be repeated for the `order` and resolver rows.
