# PROGRESS

A running handoff log, so another agent can pick the work up cold.
[`PLAN.md`](PLAN.md) is the roadmap and does not change as work lands; **this
file is the rolling state**. Append a dated entry at the top of the log when a
phase or a self-contained piece of work finishes.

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

## 2026-10-14 - API tokens from the console (ASVS 1.2.4)

Owner decision 2026-10-14: the console manages API tokens, and minting needs a session that satisfied TOTP when `auth.totp_required` is set. The CLI (`detent token create|list|revoke`) is unchanged. Routes in `crates/detent-web/src/auth/tokens.rs`; API in `docs/API.md` "API tokens".

**API.** `GET /api/v1/auth/tokens` (`Caller`) answers `[TokenView]` (`id`, `label`, `scopes`, `created`, `expires_at`); it refreshes the store first, so CLI changes show. `POST /api/v1/auth/tokens` (`WriteCaller`, so CSRF and `write` scope) takes `{ label, scope: "read"|"write", expires_in_secs? }` and answers `201 { token, id, label, scopes, created, expires_at }`. `POST /api/v1/auth/tokens/{id}/revoke` (`WriteCaller`) answers `204`, or `404 web-auth-token-unknown`. All three are session only (a bearer token gets `401`). Order in create: body, label (`label_is_valid`, `400 web-auth-token-label-invalid`), expiry (at least 1, `now + secs` must fit `i64`, the CLI's overflow limit; `400 web-auth-token-expiry-invalid`), then TOTP (`403 web-auth-token-totp-required`, before the step-up so the dialog is not shown for nothing), then a step-up younger than `STEP_UP_TTL` (`403 web-auth-step-up-required`, the same answer `Caller::require_step_up` gives), then `issue` (`409 web-auth-token-limit` at `MAX_TOKENS`). Revoke needs the step-up too. New `AuthError` variants `TokenLabelInvalid`, `TokenExpiryInvalid`, `TokenTotpRequired`; `Scope` and `TokenView` derive `ToSchema` in tests.

**Scope.** `WriteCaller` refuses a session without `write` (`403 web-denied-scope`), so no session mints a scope wider than its own. Every session the console makes today is read and write; a read-only session cannot mint a read token either.

**Audit.** `token_issued` and `token_revoked`, subject `token:<id>` (so `/auth/notices` shows them, source `session`), kind `session`, client address, and a new optional `AuthRecord::actor` (the user; serialized only when set, also on the `tracing` line). A refusal writes nothing.

**CLI and web writes.** The routes use the `TokenStore` in `AuthState` that authenticates bearer tokens, so a change works at once. `TokenStore::mutate` already re-reads `tokens.json` (fingerprint `dev, ino, len, mtime_ns`) under the store mutex before it writes, as `UserStore::mutate` does; nothing changed there. New tests prove it: a stale console store keeps a token the CLI minted and a revocation the CLI made. There is no lock across processes (the worker's seccomp table has no `flock`; widening it was not done), so a CLI write and a console write in the same few milliseconds can still lose one; the same is true of `users.json`.

**Sandbox.** No change needed. The worker's Landlock policy (`Policy::worker`) writes the state root, the `WORKER` seccomp table already lists the calls `write_credential_file` uses for `tokens.json` (the expiry sweep writes it today), and `detent.service` has `/var/lib/detent` in `ReadWritePaths`. Not run on a Linux host here.

**Test change.** `a_mutating_route_refuses_a_get` (`csrf.rs`) skips a mutating path that also has a GET entry in the table: `/auth/tokens` lists on GET and mints on POST. Its GET is a non-mutating table entry, which `no_get_route_is_registered_for_a_mutating_operation` checks.

**SPA.** `web/src/routes/TokensPanel.tsx` on the settings page: the list (label, scope, created, expires, revoke), a create form (label, scope, optional expiry in days with `min`/`step` 1), the new value once in a read-only field that takes focus, with a "shown once" note, copy and done. Revoke asks in a `Modal`. Both writes go through `useStepUp`. `client.ts` `OkData` now reads a `201` body. Strings in all 12 locales (non-English machine-drafted).

**Tests.** Store: `a_stale_store_write_keeps_what_another_store_wrote_meanwhile` (`token.rs`). Routes (`auth/tokens_tests.rs`): `a_stepped_up_session_mints_a_token_that_is_shown_once_and_works_at_once`, `the_value_is_in_no_debug_output_and_no_audit_record`, `the_list_shows_tokens_the_command_line_made_and_a_get_mints_nothing`, `a_token_the_command_line_made_meanwhile_survives_a_console_mint`, `minting_and_revoking_need_a_step_up_younger_than_five_minutes`, `a_session_without_a_second_factor_cannot_mint_where_one_is_required`, `a_read_only_session_cannot_mint_any_token_or_revoke_one`, `an_unusable_label_or_expiry_or_body_is_refused_and_nothing_is_issued`, `a_full_store_answers_409`, `a_revoked_token_stops_working_at_once_and_the_revocation_is_audited`, `revoking_an_unknown_id_is_404_and_writes_nothing`, `the_token_writes_need_the_csrf_token`, `a_bearer_token_or_no_credential_cannot_list_mint_or_revoke_tokens`, `a_session_that_owes_a_password_change_cannot_reach_the_token_routes`, `an_expiry_is_now_plus_the_seconds_or_refused`. Mutations, each fails tests: no re-read in `TokenStore::mutate` (4 tests), TOTP check removed (1), step-up check removed (1). SPA: `TokensPanel.test.tsx`; e2e `a token is created, shown once, and revoked` and two axe scans (new token shown, revoke dialog open).

**Size.** CI's default row first measured 5,941,232 B, over the 5,923,950 B limit (main: 5,915,952 B). The three handlers cost about 11.6 KB and the larger OpenAPI document about 5.6 KB. Fix: `crates/detent-web/build.rs` now deflates the compact `docs/openapi.json` (miniz level 10, the inflater `detent-i18n` already links) and `openapi.rs` inflates it per request; `build.rs` and `the_served_body_parses_to_the_checked_in_document` prove it round-trips. Local CI-shaped build (aarch64 musl, fat LTO, `opt-level = "z"`, stripped; the user-level release profile overridden by env): 5,943,216 B before, 5,885,360 B after (-57,856 B). `size-baseline.json` not changed.

Docs: PENTEST 1.2.4 Pass; counts recomputed from the rows by script (192 Pass, 0 Gap, 13 Accepted risk, 41 N/A); no Gap rows remain. THREAT_MODEL AS7 and WEB-6; SECURITY_HARDENING row; README; DECISIONS.md line marked.

## 2026-10-14 - Step-up re-authentication (ASVS 3.7.1, 4.3.3)

Owner decisions 2026-10-14: build for v1; console sessions only, bearer tokens are not affected; the step-up holds for 5 minutes. Route in `crates/detent-web/src/auth/stepup.rs`; API in `docs/API.md` "Step-up".

**API.** `POST /api/v1/auth/reauth` (`WriteCaller`, so CSRF; a session that owes a password change gets 403; a bearer token gets 401) takes `{ password, totp_code? }` and answers `200 { step_up_expires_in_secs: 300 }`. It runs the login checks for the session's user: the login `RateLimiter` (a failure counts toward the same lockout and 429), the Argon2 permit cap, and `check_totp` (a fresh code when enrolled; a spent code is `TotpReplayed`). `GET /api/v1/auth/session` gains `step_up_expires_in_secs` (`null` when none). New `AuthError::StepUpRequired`: `403`, code `forbidden` (the code comes from the status, as for every error), message id `web-auth-step-up-required`. New auth events `step_up_succeeded`, `step_up_failed`; README "Alerting" lists `event=StepUpFailed`.

**Gate.** `ScopedAuthz::requires_step_up` matches every `Operation` by name: `Apply`, `Restore`, `CertRenew`, `UpdateApply`. `api::authorize` calls `Caller::require_step_up` after the scope check, so every handler that authorizes gets it before the engine or the acme channel is reached. Session callers only. The refusal is not audited (the SPA hits it in normal use); a wrong password at `/reauth` is.

**Choices.** `Session::step_up: Option<Instant>`, `STEP_UP_TTL` 5 min, expiry at exactly 300 s. Login rotation drops the step-up: rotation only happens at sign-in, which is a new login. A password or TOTP change already ends every session of the user, so the step-up goes with them. A fresh sign-in is not a step-up.

**SPA.** `web/src/api/stepup.ts` `withStepUp` is the one place the refusal is handled; `web/src/app/StepUp.tsx` `StepUpProvider`/`useStepUp` show the dialog (password, and the code field unless `GET /auth/totp` says not enrolled) and send the refused request once more on success. The four mutation hooks (`useApplyModule`, `useRestoreBackup`, `useApplyUpdate`, `useRequestCertRenew`) use it. Requests refused while the dialog is open wait for it. The apply confirmation dialog stays under the step-up dialog until it answers.

**Tests.** Store: `a_step_up_holds_for_five_minutes_and_not_one_second_more`, `a_step_up_is_set_only_on_the_live_session_presented`, `rotation_drops_the_step_up`. Gate: `step_up_is_required_for_exactly_apply_restore_update_and_cert_renew` (`authz.rs`), `a_session_needs_a_step_up_younger_than_five_minutes_for_the_gated_operations`, `a_bearer_token_is_never_asked_for_a_step_up` (`extract.rs`), `a_session_without_a_step_up_is_refused_the_four_operations_before_any_work`, `a_bearer_token_needs_no_step_up_for_the_four_operations` (`api/integration_tests.rs`). Route (`auth/stepup_tests.rs`): success and audit, wrong password audited and locking out login too, TOTP required and replay refused, CSRF required, token and no credential 401, restricted session 403, malformed and oversized bodies, password change ends the step-up, no secret in `Debug`. `cert_renew_refuses_a_session_without_the_csrf_token` now steps up first (it tests CSRF). SPA: `api/__tests__/stepup.test.ts`, `app/__tests__/StepUp.test.tsx`; e2e `apply asks for the password, then applies` and an axe scan with the dialog open. Mutations (gate removed, `<=` at 300 s, step-up kept on rotation, TOTP check skipped, no retry in `withStepUp`) each fail tests.

Docs: PENTEST 3.7.1 and 4.3.3 Pass, gap 14 struck, counts recomputed from the rows by script (191 Pass, 1 Gap, 13 Accepted risk, 41 N/A; the one Gap is 1.2.4); TM-G9 fixed, WEB-16 covered; SECURITY_HARDENING row; DECISIONS.md line marked.

## 2026-10-14 - Active session list and revoke (ASVS 3.3.4)

Owner decision 2026-10-14: build for v1. A signed-in user lists and ends its own sessions. Routes in `crates/detent-web/src/auth/sessions.rs`; API in `docs/API.md` "Active sessions".

**API.** `GET /api/v1/auth/sessions` answers the live sessions of the caller's subject, newest first: `handle`, `created_unix_s`, `last_seen_unix_s` (Unix seconds, as backups use), `expires_in_secs`, `totp_satisfied`, `current`. `POST /api/v1/auth/sessions/{handle}/revoke` answers 204 and clears the cookie when the handle is the current session. `POST /api/v1/auth/sessions/revoke-others` answers `{ ended }`. An unknown handle, an ended session and a handle of another user all answer `404 web-auth-session-unknown` (new `AuthError::UnknownSession`). The list takes `Caller`, the two POSTs `WriteCaller` (CSRF guard; a session that owes a password change gets 403); a bearer token gets 401. Each ended session writes one `session_revoked` auth-log record; a 404 writes nothing.

**Design.** The handle is a new `Session` field: 16 random bytes as hex, drawn apart from the id (not a hash prefix) and replaced in `rotate`. Handles are compared in constant time. The times come from the session `Instant`s, converted to Unix seconds at request time, so a clock step moves them. The SPA panel (`web/src/routes/SessionsPanel.tsx`, on the settings page) has no end control for the current session: sign out does that.

**Tests.** Store: `every_session_gets_its_own_random_handle_unrelated_to_its_id`, `rotation_replaces_the_handle_and_the_old_one_ends_nothing`, `the_list_holds_only_the_subjects_live_sessions_and_marks_the_current_one`, `a_handle_of_another_subject_ends_nothing`, `revoking_the_others_keeps_the_current_session_and_other_subjects`, and `nothing_here_prints_a_secret` now covers the list. Routes (`auth/sessions_tests.rs`): list content and no secret, end one (audited), the same 404 for unknown and foreign handles, end current clears the cookie, end others counts, CSRF required, token and no credential get 401, restricted session gets 403. SPA: `SessionsPanel.test.tsx`; e2e: keyboard end flow and an axe scan with the dialog open. A mutation that drops the subject check in `revoke_handle` fails two tests.

Docs: PENTEST 3.3.4 Pass, gap 13 struck, counts recomputed from the rows by script (187 Pass, 5 Gap, 13 Accepted risk, 41 N/A); TM-G9 keeps only step-up re-authentication; DECISIONS.md line marked.

## 2026-10-14 - Request budget per API token (ASVS 8.1.4, 11.1.4)

New `crates/detent-web/src/auth/tokenlimit.rs`. `Caller::resolve` charges one request to the token id after `TokenStore::authenticate` succeeds. Over the budget the answer is `429`, `web-auth-rate-limited`, `Retry-After` in whole seconds rounded up (the existing `AuthError::RateLimited`, so no new message id), before any handler or scope check. Unknown or expired tokens are not charged and keep their `401`. Session callers have no budget.

**Config.** `[auth] token_burst` (default 60) and `token_rate_per_minute` (default 120). `Config::validate` refuses zero for each (`web-config-zero-value`). Documented in `README.md` and `docs/API.md`.

**Bucket.** A token bucket stored as the instant it is full again (generic cell rate form): one request costs `60 s / rate`; a request is refused when the debt would pass `burst` requests. Integer `Duration` math only, clock injected as `Instant`.

**Audit.** New `AuthEvent::TokenRateLimited` (`token_rate_limited`), subject `token:<id>`, kind `token`, result `denied`, client address when known. One record when an episode starts; none again until the bucket has refilled to the full burst, so a client that keeps sending writes one record. README "Alerting" lists `event=TokenRateLimited`.

**Memory.** The table holds at most `MAX_TOKENS + 8` (72) entries. When it is full, full buckets are dropped first (a missing bucket is a full bucket, so nothing is lost), then the bucket closest to full. There is no periodic sweep: `session::spawn_sweeper` was left alone, and the bound holds without it.

**Not done.** No `429` added to each route in `docs/openapi.json`; `docs/API.md` states it. PENTEST 8.1.4 and 11.1.4 Pass, gap 19 struck, WEB-13 updated; counts recomputed from the rows by script (188 Pass, 4 Gap, 13 Accepted risk, 41 N/A).

## 2026-10-14 - D3: Phase 7 and Phase 8 acceptance run in containers

Owner decision 2026-10-14: no VMs; run the acceptance in containers on the test host. `spikes/d3-containers.sh` builds one podman container per distro (Debian 13, Ubuntu 26.04, Fedora 44, Arch) with systemd as PID 1, a private loopback-only network, all capabilities except `CAP_SYS_TIME`; `spikes/d3-inside.sh` runs get, validate, plan and apply per module (CLI for chrony, samba, nfs; the API with `confirm_secs` for resolver, mounts, dhcp, network), checks the written file and the service, and runs one bad network change with a 60 s window. Results and method: [`spikes/d3-containers.md`](spikes/d3-containers.md). Build under test: `0.1.1` at `59fb2eb`, cross-built; nothing compiled on the test host; no code changed.

**Result.** samba, nfs (Debian, Ubuntu) and mounts pass (mounts includes `scripts/mounts-activation-check.sh`, 20 checks, and a byte-identical fstab after rollback). chrony passes only after the stock `sourcedir`/`confdir` lines are removed. resolver, dhcp and network are blocked by faults found here; BUGFIX Track D 4 to 12 hold the exact output of each (audit log owner after a root CLI write, module-wide external checks, `resolved.conf` not writable under the packaged unit, one target per module and no network-stack detection, silent null model, stock configs refused, ifupdown rewrite drops `source`, wrong service unit for network, `kea -t` as root). Commit-confirm as a file mechanism works: on four flavours the file came back 61 to 62 s after a 60 s window with no confirm. The live link state was not restored (the rollback replays the networkd action), so the Phase 8 acceptance is not met. Track D item 3 is marked done in containers; the VM-only rest is listed there.

**Not testable in a container:** automount units (`Starting of ...automount unsupported`), chrony service state (`CAP_SYS_TIME` dropped), nfs-server on Fedora/Arch, the Landlock line of `doctor`, real NetworkManager, netplan and networkd links.

**Test host.** Installed `podman crun passt uidmap` and the dependencies apt added (`netavark libyajl2 golang-github-containers-image libsubid5 conmon golang-github-containers-common`); purged again, with the podman storage, all containers and images (also the four base images) and the staging directories. No detent file is left; `/var/lib/detent` holds only `monitor.lock`; the `detent` account stays.

## 2026-10-14 - SPA fallback serves the shell only for client routes

`/metrics`, `/metrics/`, `/assets/`, `/assets` and `/legacy/` answered 200 with `index.html`, because `fallback` served the shell for any path whose last segment had no `.`. Now `crates/detent-web/src/spa.rs` serves it only for `CLIENT_ROUTES` (one trailing slash allowed; `:id` matches one segment). Every other path that is not an asset answers 404 with a fixed HTML page; the security headers stay. Stacked on PR #49.

**No drift.** The Rust list is a copy of `ROUTES` in `web/src/routes/paths.ts`; the test `client_routes_match_paths_ts` reads that file and fails if the lists differ. Add a route in both places.

**Behaviour change.** An unknown client path such as `/foo` is now a server 404, not the console's own "not found" page. `web/e2e` runs on `vite preview`, so it does not test this fallback; `every_client_route_gets_the_app_shell` does.

Docs: `docs/SECURITY_HARDENING.md` maps the tests; Gaps item 10 keeps only the key-exchange gap.

## 2026-10-14 - PLAN §2.7 control tests

Added a test for each §2.7 control the audit found untested. Names are in `docs/SECURITY_HARDENING.md`.

**Pass:** bootstrap key is ECDSA P-256 (`tests/tls.rs`); default Argon2 cost is 64 MiB, 3, 1 (`password.rs`); no `Server` header (`spa.rs`); `PR_SET_DUMPABLE` is applied by `confine` (`sandbox/linux.rs`, run on the Linux test host as root). New dev-dependency in `detent-web`: `x509-parser`, already in the lock.

**Fail, so not committed (production bugs):** the server prefers `X25519` over `X25519MLKEM768` (rustls `prefer-post-quantum` is off); `/metrics` and `/assets/` answer 200 with the app shell.

**Traps.** `/proc/self/status` has no `Dumpable:` line, and `prctl` is refused by seccomp after `confine`, so the flag cannot be read back afterwards. The `#[ignore]`d ±10 % timing test stays ignored; a 2x-bound companion runs in CI.

## 2026-10-14 - Track G: dns-01 propagation check (hickory-net)

Before the acme process tells the CA to validate a dns-01 challenge, it asks every authoritative nameserver of the zone for the `_acme-challenge` TXT value and waits until all return it. Bounded: pauses of 2 s doubling to 15 s, 3 s per query, 12 s per call, `[acme] propagation_timeout_secs` (default 120; `0` turns the check off). `[acme] propagation_nameservers` (`ip:port` list) asks exactly those servers instead of finding the zone's own (split-horizon DNS, private zones, tests).

**Crate: `hickory-net` 0.26.3, not `hickory-client`.** `hickory-client` has no release after 0.26.0-alpha.1 (2025-06-03); its newest stable, 0.25.2 (2025-05-03), pulls `hickory-proto` 0.25.2, and `cargo audit` fails on it: RUSTSEC-2026-0118 (NSEC3 loop; not reachable without DNSSEC) and RUSTSEC-2026-0119 (O(n^2) name compression; fixed in `hickory-proto` >= 0.26.1). The 0.26 line is `hickory-net` (the client moved there). Choice recorded for the owner; swap back if `hickory-client` was meant by name. ADR-011 cooldown (7 days, cutoff 2026-10-07), publish dates from the crates.io API: `hickory-net` 0.26.3 2026-09-10, `hickory-proto` 0.26.3 2026-09-10 (34 days). The 25 other packages new in `Cargo.lock` (all `default-features = false`, `tokio` feature only): `idna` 1.1.0 2025-08-21, `url` 2.5.8 2026-01-05, `ipnet` 2.12.2 2026-09-06, `tinyvec` 1.13.3 2026-09-13, `yoke` 0.8.3 2026-06-03, `yoke-derive` 0.8.4 2026-09-30 (the newest, 14 days), `zerofrom-derive` 0.1.8 2026-09-15, `zerovec-derive` 0.11.6 2026-08-20, `icu_collections`/`icu_locale_core`/`icu_normalizer`/`icu_normalizer_data`/`icu_properties`/`icu_properties_data` 2.3.0 2026-08-13, `icu_provider` 2.3.1 2026-08-20, `litemap` 0.8.3, `potential_utf` 0.1.6, `writeable` 0.6.4, `zerotrie` 0.2.5 all 2026-08-13, `portable-atomic` 1.15.0 2026-08-09, `synstructure` 0.14.0 2026-07-30, `idna_adapter` 1.2.2 2026-04-27, `stable_deref_trait` 1.2.1 2025-10-09, `critical-section` 1.2.0 2024-10-16, `utf8_iter` 1.0.4 2023-12-01. `cargo-cooldown` is not installed here; the dates were read from crates.io by hand. `cargo deny check` (advisories, bans, licenses, sources ok) and `cargo audit` (no vulnerability) pass on the new lock.

**Design.** `crates/detent-acme/src/propagation.rs`, behind the existing `dns-providers` feature (`hickory-net` is an optional dependency of it), so `acme-dns01` alone and the default build do not compile or link it. `PropagationCheck` wraps any `DnsProvider`: `present` and `delete` pass through; `wait_propagated` asks the provider first, then `probe`s the nameservers and answers `NotPropagated` naming the servers that lack the value. The polling lives in the order flow: new `DnsProvider::propagation_wait()` (default one attempt, so existing providers behave as before) and `confirm_propagated` in `order.rs`, which sleeps on the runtime and retries only `NotPropagated`. Servers come from the `Authority` trait: `DnsAuthority` reads `/etc/resolv.conf`, finds the NS set of the name or the nearest parent, resolves the NS hosts (A first; AAAA only for a host with no A, so an IPv4-only host never waits on IPv6), then asks each one for the TXT over UDP, and over TCP when the answer is truncated. A CNAME at the challenge name (acme-dns) is followed up to four hops. A tokio `JoinSet` inside `TokioRuntimeProvider` aborts the background reader when its last clone drops; `ask_tcp` keeps a clone until the answer arrives (found by a failing test). `serve.rs` `with_propagation_check` wraps the provider in the parent before the fork.

**Syscalls.** No change to `ACME`, `WORKER` or `MONITOR`. The UDP queries use `socket`, `bind`, `sendto`, `recvfrom`, `epoll_ctl`/`epoll_wait`, the TCP retry the `connect` path; the table has no address rule. Reasoned from the code and the table, not traced (no Linux host here). Added: a tokio UDP exchange with a loopback server in `enforce_mode_acme_reaches_out_but_cannot_listen` (`sandbox/linux.rs`, root; compiles under the x86_64 musl clippy, **not run**), a requirement in `scripts/acme-serve-check.sh` that the confined acme process sent a UDP query to the BIND server (the config now sets `propagation_nameservers`; **not run**), and comments in `seccomp.rs` and ADR-015.

**Tests.** `propagation.rs`: match, mismatch, partial propagation (named servers, one silent), no nameserver, CNAME followed and a CNAME loop, `resolv.conf` parsing; the real `hickory-net` transport against mock DNS servers on loopback (joined TXT strings, NXDOMAIN as empty, REFUSED as an error, truncated UDP retried over TCP, a silent server ends in an error, NS discovery through a mock resolver, IPv4 preferred, the whole check flipping from stale to fresh). `order.rs`: `confirm_propagated` polls until the record shows, gives up at the timeout, makes one attempt for a provider without a wait, does not retry other errors. `config.rs` and `serve.rs`: the two new `[acme]` keys. CI `acme-pebble` now builds and runs with `--features dns-providers`: `pebble_dns01_issuance_with_propagation_check` (challtestsrv answers on 127.0.0.1:8053, the check passes before Pebble validates) and `pebble_dns01_unpublished_record_is_never_validated` (nothing is published; the order ends in `NotPropagated`); **not run** here (no Pebble).

**Size** (local toolchain, CI-shaped build: fat LTO, `opt-level = "z"`, symbols stripped, aarch64 musl). The default row, the only measured row that holds `acme-dns01`: 5,893,552 B against 5,889,648 B at the previous entry (+3,904 B, the two new config keys); the gate is 5,923,950 B (30,398 B under). `hickory-net` is not in the default graph (`cargo tree -i hickory-net` is empty), and the `ui` and other rows build the same way. `--features acme-dns-providers` (in no size row, not in the release features): 6,777,456 B; without the check 6,379,504 B, so the check costs 397,952 B there (the `idna`/ICU tables dominate).

Gates (all `--locked`): `cargo fmt --all --check`; clippy `--workspace --all-features --all-targets -D warnings` and default features; `cargo test --workspace --all-features` (2682 passed, 8 ignored); `cargo deny check`; `cargo audit`; `cargo-zigbuild clippy` x86_64 musl (`detent-platform`, `detent`, `detent-acme`, all targets, all features); feature sets A and B and default builds; lint suppressions 110. **Not verified:** the Pebble runs, `acme-serve`, the confined acme process on Linux, aarch64.

## 2026-10-14 - CI gates: systemd-analyze security and tls-check

New `ci.yml` job `systemd-security` (area `shell`, so `packaging/`, `scripts/` and `.github/` changes, and every push, nightly and manual run; in `CI gate` `needs:`). It copies each packaged unit into its own directory and runs `systemd-analyze security --offline=true --threshold=<n>`: `detent.service` 26 (2.6, root-confined, owner accepted), with the `capability-user.conf` drop-in 18 (1.8), and `detent-update@.service` 22 (2.2, gated; 2.1 measured plus 0.1 tolerance). The threshold is the exposure times 10. Scores seen on the ubuntu-26.04 runner (systemd 259.5): 2.6, 1.8 and 2.1, the same as measured on hosts. `scripts/acme-serve-check.sh` gets `--tls-check <script>`; the `acme-serve` job passes `scripts/tls-check.sh`, which checks TLS 1.2 refused, TLS 1.3 accepted and ALPN `h2` against the real `detent serve`. PENTEST 1.14.4 and 14.1.3 Pass, 9.1.2 stays Accepted risk (no `testssl.sh`, owner 2026-10-14) with `tls-check.sh` now in CI, TM-G15 fixed, TM-G16 narrowed. Counts recomputed from the rows by script (186 Pass, 6 Gap, 13 Accepted risk, 41 N/A).

**Trap.** `--threshold` is an integer scale of 0 to 100, not the printed score: `--threshold=2.6` fails with "Failed to parse threshold".

## 2026-10-14 - Pentest small fixes: Content-Disposition, totp_replayed, show-password

Three signed commits, test first (ASVS 12.3.4 and 14.4.2, 2.8.5, 2.1.12).

**Content-Disposition.** `headers.rs` adds `Content-Disposition: attachment; filename="api.json"` to every `/api/` answer, errors included, next to `Cache-Control: no-store`. `/healthz` and static assets are not under `/api/` and are unchanged. A handler's own value is replaced (none sets one). Fetch ignores the header, so the SPA is not affected (Playwright 29 passed against the stub).

**TOTP replay.** New `AuthEvent::TotpReplayed` and `AuthError::TotpReplayed`. `TotpSecret::check` wraps `verify` and, on a refusal, tells a correct code at or before the last used counter from a wrong one. The answer to the caller is identical (401, `web-auth-invalid-credentials`), and the limiter counts it the same; only `audit_failure` writes `totp_replayed` instead of `login_failed` or `totp_disabled`. Login, confirm and disable use `check`. Confirm passes no last counter (a new key has none), so a replay cannot occur there; the call is shared for one code path. Limit: the sign-in banner counts `login_failed` only, so a replay is no longer counted as a failed sign-in there. No user notice was added.

**Show password.** New `web/src/components/PasswordField.tsx` (a `TextField` plus a `TinyButton`, `aria-pressed`, in the tab order) on the login and change-password pages. New id `password-reveal` in all twelve `web.ftl` (non-English machine-drafted). The TOTP panel password fields are unchanged.

Size: aarch64 default row 5,890,672 B (limit 5,923,950; last measured 5,889,648, +1,024 B).

Docs: PENTEST rows 12.3.4, 14.4.2, 2.8.5, 2.1.12 are Pass; Counts recomputed from the rows by script (184 Pass, 8 Gap, 13 Accepted risk, 41 N/A); gaps 7, 12, 22 struck; SECURITY_HARDENING rows updated.

## 2026-10-14 - Upstream watch: stop false-positive drift issues

Issues #22 to #27 came from `sort -V | tail -1` over all tags, which ignored tag prefixes and prereleases (`mandriva-1.22`, `tevent-0.17.2`, `v262-rc3`, `glibc-2.44.9000`). Selection now lives in `scripts/upstream-watch.sh`: each `upstream.toml` has `tag_regex` (whole tag must match) and `version_regex`, and an issue opens only when the newest release is newer than `tracked_version`. The Atom feed is no longer read (its first title could be a prerelease). nfs gets `tags_repo` because its `repo_url` is a cgit page that `git ls-remote` cannot read. `UPSTREAM_WATCH_FAKE_VERSION` still works; a `workflow_dispatch` run is always a dry run (no issues), and only `schedule` opens issues. `scripts/upstream-watch.sh selftest` runs offline over recorded `git ls-remote --tags` lists in `scripts/fixtures/upstream-watch/` and runs in the Shell CI job and in the watch workflow.

**Result on live tags (2026-10-14).** Only #22 (chrony) was a false positive: 4.9 is the newest release. The others point at real newer releases even though the tag text was wrong: hosts glibc 2.44 (2.42 tracked), mounts util-linux 2.42.4, network and resolver systemd 262 (261.3 and 257.6 tracked), samba 4.25.0 and 4.24.8 (4.24.7 tracked). nfs-utils now reports 3.1.1 (2.9.2 tracked); that run never ran before because the old `repo_url` could not be listed. The issue titles were wrong; the drift is real.

## 2026-10-14 - CI: Rust 1.99.0 pin, rustls 0.23.46, post-quantum key exchange

CI failed on every Rust pull request for two reasons unrelated to those pull requests (run 38616542019): the `Preinstalled Rust matches rust-toolchain.toml` step, and `cargo deny check` on four new rustls advisories. Four signed commits.

**Toolchain.** The runner's preinstalled stable moved to 1.99.0 (released 2026-10-01, 13 days old, past the 7-day toolchain cooldown of ADR-011). Policy followed: the pin follows the runner's stable and the `rust` and `size` jobs fail closed on drift (their CI comments); the repo has no earlier bump (the pin was 1.98.1 from the scaffold commit), and no step installs the pinned toolchain except the macOS job. So `rust-toolchain.toml`, the macOS job's `RUSTUP_TOOLCHAIN` and `toolchain:`, and `RUST_TOOLCHAIN` in `release.yml` and `rebuild-verify.yml` are now `1.99.0`; `docs/TOOLS.md`, `FFI.md`, `SECURITY_HARDENING.md` follow. The macOS comment no longer names an image version. `Cargo.toml` `rust-version` stays `1.98` (not changed). **Runner image rollout (found on the first PR run).** Two runs minutes apart landed on image `20261012` (stable 1.99.0) and image `20260927` (stable 1.98.1), so a check that requires the preinstalled stable to equal the pin fails at random during a rollout, in either direction. The `rust` and `size` steps now install the pinned toolchain (`--profile minimal`; clippy and rustfmt in `rust`) and set `RUSTUP_TOOLCHAIN` to it when preinstalled stable is not the pin; when it matches, nothing is downloaded, as before. Other jobs still run the preinstalled stable.

Clippy 1.99 adds `assert_is_empty`: 215 sites changed (one is Linux-only and shows only on CI or with `cargo clippy --target aarch64-unknown-linux-musl`, which needs a zig `cc` wrapper for `aws-lc-sys`; 214 found on macOS) to `assert_eq!(x, [] as [T; 0])` / `assert_ne!(x, "")` (type-annotated empty array, so the failure shows the value). No `allow`/`expect` added; the suppression count is unchanged.

**Advisories (all published 2026-10-14, fixed in rustls 0.23.46, which crates.io shows published 2026-10-14, so inside the 7-day cooldown).** RUSTSEC-2026-0346 (`Debug` of client session values leaks TLS secrets), -0347 (data buffered before an ECH rejection goes to the outer server), -0348 (Brotli certificate decompression, up to 1 GiB before authentication), -0349 (unauthenticated ServerHello records a classical key-exchange group, later downgrade of the key share). ADR-011 already says security advisories bypass the cooldown (Decision, and "point releases for security are exempt" for the toolchain), so no exception text needed to be added and `deny.toml` has no ignore. `cargo update -p rustls --precise 0.23.46` changes only the `rustls` entry in `Cargo.lock`. `cargo cooldown check --locked` keeps the default `lockfile-baseline = "floor"`: versions in the committed lockfile are the protected baseline, so it does not fail on 0.23.46 (confirmed only by the CI run; the tool is not installed locally).
Exposure of detent: -0346 no (no custom `ClientSessionStore`; the built-in store is redacted). -0347 no (no `EchMode`, no ECH). -0348 no (`brotli` feature of rustls is off; no `brotli` crate in `Cargo.lock`). -0349 the clients that resume sessions are affected in principle (the updater and ACME clients use the default in-memory store); the server side is not. Fixed by the upgrade.

**Post-quantum key exchange.** A test found that the detent TLS server did not negotiate `X25519MLKEM768` for a client that lists X25519 first: workspace rustls has `default-features = false`, so the aws-lc-rs provider lost `prefer-post-quantum` and listed X25519 first. Enabled `rustls/prefer-post-quantum` in the `crypto-aws-lc` feature of `detent-web` and on the aws-lc-rs `rustls` dependency of `detent-update` and `detent-platform` (not on the workspace dependency: that feature implies `aws_lc_rs` and would force it on a ring-only build). **Correction to the premise:** rustls servers choose the group in the client's order, not the server's (`choose_suite_and_kx_group` in rustls `server/hs.rs` walks the client's `supported_groups`), so the provider ranking sets what detent's own clients offer first and what a hybrid-first client (current browsers) gets; a client that offers X25519 first still gets X25519 from the server. The test `key_exchange_prefers_x25519mlkem768` (`crates/detent-web/tests/tls.rs`) therefore checks the provider's first group and a default-client handshake. Before the feature: `left: X25519 right: X25519MLKEM768` at the provider check; after: 12 pass in `tls`.

**Size.** Default row (aarch64 musl, CI-shaped build, Rust 1.99.0): 5,873,392 B, limit 5,923,950 B (50,558 B under; 5,889,648 B before). `size-baseline.json` not changed.

Gates: `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`; `cargo test --locked --workspace --all-features` (2664 passed); `cargo deny check` (advisories, bans, licenses, sources ok); `cargo audit` (no vulnerabilities). **Trap:** a new toolchain needs its cross target locally (`rustup target add aarch64-unknown-linux-musl --toolchain 1.99.0`) or the size build fails with `can't find crate for core`.

## 2026-10-14 - Track G: TPM attestor deferred past v1

Owner decision 2026-10-14: defer the TPM attestor (ACME `device-attest-01`) past v1. Docs only. ADR-017 records the stage-1 findings (key custody, certificate type, AK certificate, dependencies) and what a revisit needs. DECISIONS.md answered, Track G item struck, PLAN Phase 6 notes the deferral. No code change.

## 2026-10-14 - CI speed-up: path-based skips, heavy jobs off pull requests, one gate

Owner decision 2026-10-14: CI is too slow. Layout and job matrix are in `docs/RELEASING.md` ("CI layout").

**Design.** `ci.yml` gets a first job `changes` that runs `scripts/ci-changes.sh` (stdin: changed paths; stdout: `rust`, `web`, `shell`, `workflows`, `docs` as `true`/`false`). No third-party action: the checkout is the pull request merge commit with `fetch-depth: 2`, and the diff is `HEAD^1..HEAD`. Push, `schedule` (new, 03:17 UTC) and `workflow_dispatch` set every area. A `.github/` change sets every area. The Rust, Coverage, Supply chain, Web, Shell, Size and Action pins jobs have `needs: changes` and an `if:` on their area (Size runs for `rust` or `web` and still waits for `rust`). Miri, both semver jobs, cargo-geiger, both ACME jobs and Rust on macOS have `if: github.event_name != 'pull_request'`. `fuzz.yml` loses its `pull_request` trigger and gains `push` to main. Final job `ci-gate` (name `CI gate`, `always()`) lists every job in `needs:` and fails on `failure` or `cancelled`. Concurrency is `ci-<ref>`, cancelling only pull request runs. Harden-runner and SHA pins are on every new job; the pin check passes locally.

**Found while reading the code.** Rust tests embed `packaging/` files (`include_str!` in `crates/detent/tests/packaging.rs`) and `docs/openapi.json` is embedded and drift-tested by Rust and read by the web `api:*` scripts, so those paths count for `rust` as well as their obvious area. Rust jobs call `scripts/*.sh`, so `scripts/` counts for `rust`.

**Other workflows.** Codespell and Lint Code Base skip pull requests that touch only fuzz corpora and lockfiles; Semgrep also skips Markdown, `docs/` and `locales/`; Dependency Review runs only for manifests, lockfiles and workflows. They use workflow-level filters because they are no longer required checks. CodeQL runs from GitHub default setup (no workflow file), so it is unchanged: filtering it needs an advanced-setup workflow (owner choice).

**Expected jobs per pull request (CI workflow, before: 14 jobs on every pull request, 11 to 16 min wall time per run, the slowest being Rust 375 s, Size 327 s, macOS 325 s).** Docs only: `changes` and `CI gate` (2 jobs, seconds). Web only: `changes`, Web, Size, `CI gate` (4). Rust change: `changes`, Rust, Coverage, Supply chain, Size, `CI gate` (6; plus Web and Shell if locales or `packaging/` or `scripts/` moved). Workflow change: `changes`, Rust, Coverage, Supply chain, Web, Shell, Size, Action pins, `CI gate` (9). Push to main and nightly: all 16.

**Owner action.** After merge, replace the required checks in the `main` ruleset with `CI gate` only.

## 2026-10-14 - Track F: credential-change notice after sign-in (ASVS 2.2.3, 2.5.5)

Owner decision 2026-10-14: tell a user about recent credential changes to their own account when they sign in. Three signed commits (API and tests; console, strings and tests; docs).

**Design.** `GET /api/v1/auth/notices` (`crates/detent-web/src/auth/notices.rs`, tests in `notices_tests.rs`). It reads the auth log through `AuthAudit::query`; there is no new store. Session cookie only (a bearer token is 401, a session that owes a password change is 403). The window is by log order: the newest `login_succeeded` of the caller is the sign-in that asks, the one before it is the start. A first sign-in has no window (`since` null, nothing listed). Answer: `{ since, failed_sign_ins, changes[] }`; a change has `at`, `change` (`password_changed`, `totp_enabled`, `totp_disabled`, `token_issued`, `token_revoked`), `source` (`cli` for kind `local_user`, else `session`) and `client_ip` (null when the log has none). At most 10 changes, newest first. Only `result: ok` records count.

**Security points.** Password and TOTP records are kept only when their subject is the caller. API tokens have no owner (`detent token` mints them for the host, every account is an administrator, the record subject is `token:<id>`), so token records are shown to every account; they name no user and no secret. `failed_sign_ins` counts `login_failed` records whose subject is the caller (the subject is the submitted name, bounded by `principal_name`). `locked_out` names a rate-limit principal and `credential_rejected` names no subject, so neither is counted. The answer holds a time, a kind and an address that the log already holds. Landlock: the worker has read access everywhere and full access under the state root, and it already appends to the file; nothing in confinement changed. Limits: the read takes the current file only (history rotated to `.1` at 16 MiB is not read); the whole file is read once per sign-in; a sign-in by an attacker becomes the "previous" one for the owner's next sign-in, and the changes made in between are still listed; the notice is a banner, not a push.

**Console.** `AuthProvider.login` reads the notices once after a good login and writes them to the query cache (`['account','notices']`, kept across the login purge; `null` when the read fails). `app/CredentialNotices.tsx` in the shell shows a dismissible `role="status"` banner (blue tone) with the heading, the refused count and one line per change; it renders nothing for an empty answer. Dismiss writes `null`. A reload does not read again. Strings in all 12 `web.ftl` (non-English machine-drafted); the address follows the source after a comma, so there is no per-address message.

**Size: the default row is under the gate.** Same CI-shaped build (`cargo zigbuild --locked --release -p detent --target aarch64-unknown-linux-musl`, fat LTO, `opt-level = "z"`, symbols stripped), local toolchain: `21fc5ae` (before this work) 5,922,224 B; this work first 5,930,608 B (6,658 B over the limit 5,923,950 B). `docs/openapi.json` stays pretty-printed in the repository (the reviewed artifact; `api:check` reads it), but `crates/detent-web/build.rs` now writes a compact copy to `OUT_DIR/openapi.min.json` and `openapi.rs` embeds and serves that. Result: 5,889,648 B, 34,302 B under the limit. The `ui` row (`--features ui`): 7,160,048 B, limit 7,281,836 B (7,069,744 x 1.03). `size-baseline.json` is not changed. No new package in `Cargo.lock` (`serde_json` is now also a build-dependency). The drift test still compares the generated document with `docs/openapi.json`; a new test checks that the served body parses to the same value.

Gates: `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`; `cargo test --locked --workspace --all-features` (2660 passed, 6 ignored); web: `bun run lint`, `typecheck`, `test` (538 pass), `coverage:check` (100% lines), `i18n:check`, `contrast:check`, `api:check`, `build`, `e2e` (29 pass, including axe in both themes with the banner open). Linux: not run on the test host (route and unit tests only).

## 2026-10-14 - Track F: worker idle RSS under 30 MiB

Owner decision 2026-10-14: trim the worker's idle RSS below 30 MiB with no feature loss. Two signed commits, test first, then this docs commit. No Rust code, Cargo or seccomp change; the binary is the same as before.

**Method.** As the 2026-10-13 entry: x86_64 musl default + `ui`, SPA built first, `cargo zigbuild --locked --release` with the release-profile env overrides (`LTO=fat`, `OPT_LEVEL=z`, `CODEGEN_UNITS=1`, `STRIP=symbols`, no `rustc-wrapper`), copied to the test host, `packaging/install.sh` root-confined, `[listen] addr = "127.0.0.1:3333"`, admin from `detent setup` (random test password on stdin), one write token. `systemctl restart detent`, 60 s idle, then `/proc/<pid>/status` and `smaps_rollup` for each pid of the unit's cgroup; the same light load (200 `GET /api/v1/modules/hosts`, 20 `POST .../hosts/plan`, all 200); new: one login (`POST /api/v1/auth/login`), read 5 s later. Experiments first ran as a systemd drop-in with `Environment=` on the base build, then as the real unit.

**Breakdown, base (`21fc5ae`), worker idle.** `VmRSS` 34,716 kB = `RssAnon` 27,984 + `RssFile` 6,732. File pages are the binary (`r-xp` 4,684, `r--p` 2,176), shared and clean. `Private_Dirty` 23,444 kB, almost all in mimalloc's 1 GiB arena mapping (one `[anon]` range 24,676 kB); `[stack]` 92 kB; 2 threads (main, engine), so thread stacks and the tokio runtime (already `current_thread`) are not a factor. The monitor (13,560 kB) and the runner (10,784 kB) each held about 7 MiB of anon pages, 6.9 MiB of it `Shared_Dirty` from before the fork, in a 2 MiB-aligned arena start (THP). Cause of the worker's anon: `Hasher::new` (`crates/detent-web/src/auth/password.rs`) hashes the dummy password at start with `m=65536` (64 MiB, 3 GB host); mimalloc v3 (libmimalloc-sys 0.1.49) purges freed memory only after `purge_delay` (1000 ms) and only when it is called again, and the idle worker makes no call. After one login the worker was at 84,180 kB (`AnonHugePages` 69,632 kB): each login left its Argon2 block resident.

**Experiments, worker / monitor / runner `VmRSS` idle (kB), base build.**

| Setting | monitor | runner | worker idle | worker after load | worker after login |
|---|---|---|---|---|---|
| none (base) | 13,604 | 10,836 | 34,456 | 35,672 | 84,180 |
| `MIMALLOC_PURGE_DELAY=0` | 12,940 | 10,160 | 13,336 | 15,864 | 16,532 |
| `MIMALLOC_ALLOW_THP=0` | 8,752 | 5,984 | 28,628 | 30,080 | not run |
| both | 8,532 | 5,756 | 9,036 | 11,700 | 11,920 |

200 further GETs took 9.9 s (base), 9.3 s (purge) and 8.3 s (both); one login 0.32 s, 0.09 s and 0.11 s: no slowdown seen. Not tried, because the two settings reached the target: fewer tokio threads (already one), stack size, lazy locale or SPA decompression (the remaining worker anon is 2.4 MiB). A code-level option call (`mi_option_set`) would need `libmimalloc-sys` as a direct dependency and `unsafe` in `detent`; the unit's `Environment=` needs neither. The `no_thp` crate feature only skips `MADV_HUGEPAGE` and does not help on a host with THP `always`; `MIMALLOC_ALLOW_THP=0` makes mimalloc call `prctl(PR_SET_THP_DISABLE)` at load, before confinement, so it covers both (`THP_enabled: 0` in all three processes).

**Kept.** `4b84ae5` `Environment=MIMALLOC_PURGE_DELAY=0` and `7f2c7f5` `Environment=MIMALLOC_ALLOW_THP=0` in `packaging/systemd/detent.service`, with `the_unit_has_mimalloc_purge_freed_memory_at_once` and `the_unit_keeps_mimalloc_off_transparent_huge_pages` (`crates/detent/tests/packaging.rs`). `madvise` is already in the `MONITOR`, `WORKER` and `ACME` seccomp tables (the delayed purge used it before), so no table changed. Final table (`VmRSS` / `VmHWM` kB, unit from `7f2c7f5`):

| Process | Idle | After load | After one login |
|---|---|---|---|
| monitor (0) | 8,524 / 8,524 | 8,620 / 8,620 | 8,692 |
| runner (0) | 5,744 / 5,744 | 5,744 / 5,744 | 5,744 |
| worker (999) | 9,040 / 27,764 | 11,672 / 27,764 | 11,904 / 32,188 |
| Total | 23,308 | 26,036 | 26,340 |

Worker idle `smaps_rollup`: `Rss` 9,040, `Pss` 4,223, `Anonymous` 2,436, `Pss_File` 2,876, `Private_Dirty` 800. The worker's `VmHWM` is the Argon2 peak at start and at login (64 MiB of hashing memory by PLAN §2.7); it is transient. Floor now: about 6.4 MiB per process is the shared, clean binary.

**Size.** No Rust change; aarch64 default (env overrides above) 5,922,224 B, 1,726 B under the limit 5,923,950.

**Gates.** `cargo fmt --all -- --check`; clippy `--locked --workspace --all-features --all-targets -D warnings` (no issues); `cargo test --locked --workspace --all-features` 2654 passed, 6 ignored; `cargo-zigbuild clippy` x86_64 musl (`detent-platform`, `detent`, all targets, all features, `-D warnings`); `cargo-zigbuild check` aarch64-unknown-linux-gnu (`detent-platform`, `detent`, all targets); no suppression added (stays 110). **Not measured:** capability-user mode (the drop-in does not touch `Environment=`), aarch64, an acme process, a `serve` started outside the unit (it keeps the old numbers), a longer soak. On stop the worker logged `the web server did not stop cleanly: privsep channel failed`, as before this change.

Cleanup: `install.sh --uninstall`, binary and `.prev`, `/etc/detent`, `/run/detent`, the drop-in and scratch removed; `/var/lib/detent` holds only `monitor.lock` (root:root 755); user `detent` kept; no detent unit or polkit rule.

## 2026-10-13 - Track F: improve-it UI pass on the web console

Checked the console against the `improve-it` checklist and `AESTHETIC_CONTRACT.md` (the contract wins where they differ), at 390, 768 and 1280 px, light and dark, with the e2e stub data. Four signed commits, only for the phases that found something. No dependency added, no Rust touched.

- **Phase 1, tokens:** `tokens.css` already holds the contract's token block and the shadcn map. No finding.
- **Phase 2, visual:** fonts are self-hosted Archivo and IBM Plex Mono; one accent hue; zero radius; no elevation shadow. No finding. Not changed, by contract: the 8px/12px/14px type scale (the checklist wants a 12px floor and fluid sizes), the body and `.btn` gradients and bevels, banner left borders (checklist: "colored left-border cards"), and no gradient or shimmer loader.
- **Phase 3, accessibility:** no skip link; `<html lang>` stayed at its build value after a locale switch. Fixed: skip link and `<main id tabIndex=-1>` (`App.tsx`, `index.css`), `lang` follows the shown locale (`i18n/index.tsx`). Skipped: `localStorage` for the theme (checklist says avoid; the contract and AGENTS.md require it).
- **Phase 4, mobile:** at 390 px the section strip was 631 px wide, and `services`, `backups` and `audit` tables wider than their panel. `body` clips overflow, so Settings and the right table columns could not be reached. Fixed: the strip wraps below 680 px (`.nav-strip`); `DataTable` scrolls inside a named `<section>`; the backups and dashboard grids use a `minmax(0, 1fr)` track; on `pointer: coarse` buttons, tiny buttons, fields and the switch are 44px and field text is 16px (stops the iOS focus zoom); button hover applies only under `hover: hover`; a `.switch:active` press. e2e now asserts no section is wider than 390px. Skipped: the status bar (language select, theme rocker) stays at its contract-fixed 38px, so those two controls stay under 44px and the select is under 16px (iOS may zoom it); no scroll hint on a scrolling table (a gradient shadow is forbidden); table-to-card collapse (loses table semantics, no CSS-only fix).
- **Phase 5, states:** loading, error, empty, 404 and session-check states exist and are localised, each with a recovery action where one applies. No finding. Skipped by contract: shimmer skeletons.
- **Phase 6, motion:** all motion is `step-end` or none; reduced motion is honoured; the modal has Escape and a close button. No finding. The Tailwind `animate-in` classes on the tooltip are inert (no animation plugin installed) and sit in generated shadcn code; left alone.
- **Phase 7, i18n:** the language selector had a hard-coded English `aria-label`. Fixed (`status-locale-aria`). `Intl` is already used for dates and numbers. Physical `left`/`right`, `text-align` and `margin-left` moved to logical properties; the rocker and switch knob stay physical on purpose (a hardware switch). New keys `status-skip-link`, `status-locale-aria`, `component-table-region` are in all 12 locales (machine-drafted, `# needs-review`). No right-to-left locale ships, so no `dir` handling was added.
- **Phase 8, script safety:** module script only; one inline theme script pinned by SHA-256 in the CSP (`default-src 'none'`); no `eval`, `innerHTML` or third-party script, so no SRI is needed. No finding.
- **Phase 9, performance:** initial load is about 219 kB brotli; fonts self-hosted; locales lazy. The main chunk is 513 kB raw and Vite warns above 500 kB. Not changed: route-level lazy loading would add Suspense states and tests for a saving the 219 kB wire size does not justify.

Gates (web/): `bun install --frozen-lockfile`, lint, typecheck, `bun run test` (531 pass) with the 100% coverage check, `i18n:check`, `contrast:check`, `api:check`, build, and `bun run e2e` (26 pass, with axe) all pass. Built `web/dist` is 1,248,667 B before and 1,252,755 B after (+4,088 B; brotli 218,153 to 219,125 B). The touch rules were checked by applying the `pointer: coarse` block to the page, because the emulated pointer type was not stable in Playwright.

## 2026-10-10 - TM-G1: TOTP on and off through the web API

One signed commit, test first. New module `crates/detent-web/src/auth/enrolment.rs` (tests in `enrolment_tests.rs`). Routes, cookie session only (a bearer token is 401; a restricted session is 403; the CSRF guard applies): `GET /api/v1/auth/totp` (`{enrolled, required}`); `POST .../totp/enrol` (current password; refuses an account with a key, 409; makes a key and keeps it in the session entry, not in `users.json`, for `PENDING_TOTP_TTL` = 10 min; answers the `otpauth://` URI and base32 key once); `POST .../totp/confirm` (a code against the pending key; stores it only for a valid code, records the counter so the code cannot sign in, as the CLI does); `POST .../totp/disable` (current password and a fresh code, the code is used up; refused with 409 under `auth.totp_required`, unlike the CLI, because the account could not sign in again). Confirm and disable end every session of the account and answer a new one (`totp_satisfied` true after confirm, false after disable). Wrong password or code: 401, login limiter and `audit_failure`; 409 state conflicts are not audited. Success writes `totp_enabled`/`totp_disabled` with kind `session`. The pending key is bound to the session that started it (another session gets 409) and goes with rotation, logout and expiry. New error ids `web-auth-totp-enrolled`, `-not-enrolled`, `-no-pending`, `-required` (409) in `core.ftl` of all twelve locales (non-English machine-drafted). OpenAPI and `web/src/api/schema.d.ts` regenerated; `docs/API.md` has a "Second factor" section. Gates: fmt, clippy `--workspace --all-features --all-targets -D warnings`, `cargo test --locked --workspace --all-features` (2651 passed), `bun run api:check`, lint suppressions 110. **Console page** (second commit): settings now holds a "second factor" panel (`web/src/routes/TotpPanel.tsx`): status from `GET /auth/totp`; turn on = password, then the key as a QR code (`components/QrCode.tsx`, `lean-qr/nano` 2.7.4, owner approved, drawn as one SVG path, screen colours `SCREEN_BG` on `--screen-blue` in both themes so it is dark-on-light) and as grouped base32 text, focus to the code field, confirm; a 409 drops the key and rereads the status; turn off = password and code; under `totp_required` a note and no form. `AuthProvider` takes on the session confirm and disable answer (new CSRF token). Strings in all twelve `web.ftl`; `page-placeholder-body` removed (unused). The guard, App and password-change tests moved from `/settings` to an unknown route (the only page left that asks the host for nothing). e2e: the stub answers the TOTP routes; a new axe scan with the key on screen. Gates: lint, typecheck, `bun run test` (526 pass), coverage 100% lines (80 files), i18n, api, contrast, build, Playwright 24 passed. SPA `dist` grew 41,470 B raw (1,207,197 to 1,248,667; brotli 211,019 to 218,153 on the wire). The full-ui binary size was **not measured** (no `zig` on the dev machine for `cargo zigbuild`); CI's size job decides. Not run on Linux; no real authenticator scanned the QR code (the unit test checks the finder pattern position only).

## 2026-10-13 - Track F: final size and RSS numbers in the README

Docs only. Commit measured: `9f07124` (main plus the TOTP console work). README "Stripped sizes" table now has both targets and a new "Memory" table.

**Size method.** `cargo zigbuild --locked --release -p detent --target <triple> [features]`, zig 0.16.0 shim at `spikes/bin`, `cargo-zigbuild` 0.23.2, Rust 1.98.1, as the CI size job. Strip is the release profile's `strip = "symbols"`; bytes are those of the file cargo writes. SPA first: `cd web && bun install --frozen-lockfile && bun run build`. **Trap:** a first run gave 8,572,848 B for the aarch64 default build (+49 %). A user-level Cargo config file on the build host has a `[profile.release]` (opt-level 3, thin LTO), and a profile in a Cargo config file beats the workspace `Cargo.toml`, so the pins (`opt-level = "z"`, `lto = "fat"`) were ignored; a `rustc-wrapper` (sccache) was also set. Fix for the run: `CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_OPT_LEVEL=z CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_BUILD_RUSTC_WRAPPER=` (env beats config). Use a clean `CARGO_HOME` for any size number.

| Build (bytes) | aarch64 | x86_64 | baseline (aarch64) | delta |
|---|---|---|---|---|
| CLI `module-hosts,init-systemd` | 2,089,464 | 2,343,080 | none | |
| CLI, all modules (`cli-aarch64-musl` features) | 2,439,096 | not built | 2,425,336 | +13,760 (+0.57 %) |
| default (`full-default-aarch64-musl`) | 5,921,712 | 7,159,776 | 5,751,408 | +170,304 (+2.96 %) |
| default + `ui` (`full-ui-aarch64-musl`) | 7,176,240 | 8,414,944 | 7,069,744 | +106,496 (+1.51 %) |

All compared rows are inside the 3 % gate (default is 2,238 B under the limit of 5,923,950). `resolver-web-aarch64-musl` was not built. `size-baseline.json` is not changed. The default row is close to the gate: the next addition to the default build will trip CI.

**RSS method.** Test host: Ubuntu x86_64, kernel 7.3.0-9-generic, systemd 261.3, 2 CPUs, 3 GB RAM. The x86_64 default + `ui` binary was cross-built here and copied up (no build on the host). `packaging/install.sh --binary <copy>` (root-confined); `/etc/detent/detent.toml` with `[listen] addr = "127.0.0.1:3333"` and `[privilege] mode = "root-confined"`; admin from `detent setup` (random test password on stdin); one `detent token create --write` token. `systemctl restart detent`, 60 s idle, then `VmRSS` and `VmHWM` from `/proc/<pid>/status` for every pid in the unit's cgroup. Load, sequential: 200 `curl -sk -H "Authorization: Bearer ..." https://127.0.0.1:3333/api/v1/modules/hosts` (200 of 200 answered 200), then 20 `POST /api/v1/modules/hosts/plan` with the model from the read (20 of 20 answered 200). Then the same read of the three processes.

| Process (uid) | Idle RSS / HWM (kB) | After load RSS / HWM (kB) |
|---|---|---|
| monitor (0, parent) | 13,544 / 13,544 | 13,628 / 13,628 |
| runner (0, child) | 10,824 / 10,824 | 10,824 / 10,824 |
| worker (999, child) | 34,472 / 34,472 | 35,752 / 35,752 |
| Total | 58,840 | 60,204 |

The acme process did not run (no ACME config). Per-process cost against PLAN §4.1 "Idle RSS" budgets (full default <= 30 MiB): total 57.5 MiB idle, over the 30 MiB figure; the worker alone is 33.7 MiB. The budget is a PLAN target, not a CI gate; report to the owner. The worker holds the TLS stack, the SPA assets, the Argon2 hasher state and the mimalloc secure heap. HWM equalled RSS in every row (no later drop). Not measured: aarch64, capability-user mode, CLI-only or non-`ui` RSS, a longer soak.

Cleanup: `install.sh --uninstall`, binary, `/etc/detent`, `/run/detent`, scratch removed; `/var/lib/detent` holds only `monitor.lock` (root:root 755); user `detent` kept; no detent unit.

## 2026-10-13 - Track F 11/12: worker `fchown` `EPERM` and the capability-user caps warning

Both found in the TM-G2 and capability-user test-host runs. Two signed commits, test first.

**11, worker `fchown`/`flistxattr` `EPERM`** (`805432e`). Trace (test host, Ubuntu x86_64, kernel 7.3; build of `2b3207e` with symbols, x86_64 musl; `packaging/install.sh`, `[listen] addr = "127.0.0.1:3333"`, admin from `detent setup` with a test password from `/dev/urandom`; requests: login, session read, module list, logout, a refused password, a bearer module list and profile). `strace -f -k -Z -e trace=fchown,flistxattr,fgetxattr,fsetxattr` on the worker, root-confined: `fchown(14, 999, 979) = -1 EPERM` and `flistxattr(13, ...) = -1 EPERM`, stack `UserStore::verify_password` (`users.rs`, a password rehash on login) -> `update` -> `write_credential_file` -> `write_atomic` -> `replace_contents` (`atomic.rs` `fchown`, then `copy_xattrs` -> `xattr::list_fd`). Capability-user: the same two calls. The `fchown` is to the owner the temp file already has (the worker replaces only its own files); the write succeeded, `owner_preserved` was false. **Decision:** the `fchown` is not needed, so it is not made: `replace_contents` calls it only when it changes the temp file (another owner or group, or a set-id bit, which `chown` clears). The `flistxattr` `EPERM` stays on purpose (option 3): `WORKER` has no xattr call, `copy_xattrs` counts `EPERM` as "no xattrs" and returns `Ok`, and the worker's files get the label of their directory (the test host has no xattrs on `users.json`; LSMs `landlock,yama,apparmor,...`, no SELinux). No seccomp table changes: the worker still cannot chown or set an xattr. Tests: `enforce_mode_worker_replaces_its_own_file_and_keeps_the_owner` (`linux.rs`, root) failed before with `child exited non-zero or was signalled` (strace of the test: `fchown(5, 0, 0) = -1 EPERM`, then `renameat` ok: `owner_preserved` false); `chown_is_made_only_when_it_changes_the_temp_file` (`atomic.rs`).

**12, capability-user `confinement degraded: caps`** (`6a16047`). The line is logged by the worker (journal `_PID` = the worker pid; `confinement-worker.json` `caps` `unavailable`; doctor `serve-confinement` `worker` `warn`, monitor `ok`). `/proc/<pid>/status`, capability-user (`Uid`, `CapInh`/`CapPrm`/`CapEff`/`CapBnd`/`CapAmb`, `NoNewPrivs`, `Seccomp`): monitor 999, `0xb`/`0xb`/`0xb`/`0xb`/`0xb`, 1, 2; runner 999, `0x2`/`0x2`/`0x2`/`0xb`/`0x2`, 1, 2; worker 999, `0`/`0`/`0`/`0xb`/`0`, 1, 2. Root-confined: monitor 0, `0x1c0`/`0xb`/`0xb`/`0xb`/`0`, 1, 2; runner 0, `0x1c0`/`0x1eb`/`0x1eb`/`0x1eb`/`0xc0`, 1, 2 (unit filter); worker 999, `0x1c0`/`0`/`0`/`0`/`0`, 1, 2, no warning. The acme process did not run (no ACME config). **Cause:** a false alarm for the mode. The check reported any bounding-set leftover of an unprivileged process; in capability-user mode the unit sets the bounding set to `0xb` and no process has `CAP_SETPCAP`, so nothing can shrink it, and with `no_new_privs` and an empty permitted set an `execve` gives no more than the old permitted set. **Fix:** `already_unprivileged` reports `Applied` for a leftover only when `CAP_SETPCAP` is not in the bounding set and `no_new_privs` is applied (passed from `confine`). A bounding set that holds `CAP_SETPCAP` (Track C A4: a root process could have emptied it) or no `no_new_privs` is still reported. The decision reads the real process, not `[privilege] mode`. Test: `a_bounding_set_no_process_can_shrink_is_applied_under_no_new_privs` failed before with `left: Some(Unavailable { reason: "the bounding set still holds CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER and cannot be dropped without CAP_SETPCAP" }) right: Some(Applied)`. SECURITY_HARDENING rows (bounding set; capability-user residual) updated in the same commit.

**Test-host proof** (release build of the fix, x86_64 musl, default features). Root-confined: `strace -f -Z` on the worker over two request rounds shows no `fchown`, only `flistxattr` `EPERM`; `users.json` stays `999:979`; doctor (root) `serve-confinement` monitor and worker `fully applied`; a `hosts` apply and revert (`192.0.2.77`) keeps `/etc/hosts` `root:root 644`, and the monitor makes no failed `fchown`. Capability-user: no `confinement degraded` line; doctor (as `detent`) `serve-confinement` monitor and worker `fully applied`, `unit-capabilities` ok; `confinement-worker.json` `caps` `applied`; capabilities as above; worker: no `fchown`, only `flistxattr` `EPERM`; the `hosts` apply and revert keep `/etc/hosts` `root:root 644` (the monitor's `fchown` with `CAP_CHOWN` still runs). `detent-platform` lib tests (x86_64 musl) as root: 461 passed; as a normal user the same 24 root-only tests fail before and after the change.

Checks (all `--locked`): `cargo fmt --all --check`; clippy `--workspace --all-features --all-targets -D warnings`; `cargo test --workspace --all-features` 2636 passed, 6 ignored; `cargo-zigbuild clippy` x86_64 musl (`detent-platform`, `detent`, all targets, `-D warnings`); `cargo-zigbuild check` aarch64-unknown-linux-gnu (`detent-platform`, all targets); lint suppressions 110. **Not verified:** an aarch64 run, a glibc run, the acme process's caps on a host, an SELinux host (the worker's credential files would take the directory's label).

**Notes, not changed:** the root-confined worker and monitor keep `CapInh` `0x1c0` (`CAP_SETGID`, `CAP_SETUID`, `CAP_SETPCAP`) from the unit; with `no_new_privs` and an empty bounding set (worker) it grants nothing. `detent doctor` run as `detent` in root-confined mode reads the monitor record as `warn` (`Permission denied`): the record is root's `0600`.

Cleanup on the test host: `install.sh --uninstall`, binary, `/etc/detent`, `/run/detent`, the scratch directory and `/tmp/detent-sandbox-*` removed; `/etc/hosts` and `/etc/fstab` byte-identical to the backups (`cmp`); `/var/lib/detent` holds only `monitor.lock` (dir root:root 755); user `detent` kept; no detent unit, unit file or polkit rule; chrony active.

## 2026-10-10 - Track F item 4: stale statements in three documents

Docs only, no code change. The 2026-10-09 pass fixed most of the THREAT_MODEL §7 list; this pass closes the rest and checks each file against the code at HEAD. ADR-012: the body still said service restart is not replayed (H4) and that `recover_pending` has no caller (H1); the monitor replays the service action after every rollback path (`replay_service`) and `recover_pending` rolls back a leftover marker, so the body and the update note now say that. SECURITY_HARDENING: Gaps item 7 names the two tests that tie Landlock degradation to `doctor` and the startup note; the auth audit row names the CLI `local_user` records and `credential_rejected`; the ops audit row names `detent audit verify` and the anchor. ARCHITECTURE: §3.1 states capability-user mode; §9 states the worker `socket`/`sendto` argument filters (TM-G2); §10 names the CLI as a writer of `detent-auth.jsonl`; §11 adds the open `bind`/`listen` and shared-uid risks. The E16 template unit, the PKG-6 fragment rule and the capability-user row were already correct. THREAT_MODEL §7 and BUGFIX Track F item 4 are marked done. Seen and not changed: TM-G17 in THREAT_MODEL §8 still says the polkit rule and doctor check are "not done"; both exist.

## 2026-10-10 - Uninstall stops detent.service before it removes files

`stop_service` in `packaging/install.sh` runs `systemctl disable --now detent.service` before any file is removed. A unit that is not loaded is not an error, so a second uninstall exits 0. `remove_empty_dir` removes the drop-in directory only when it is empty.

**Test host**: this branch (`9dad2a4`), x86_64 musl `cargo zigbuild --locked --release -p detent`, copied with `packaging/` to a scratch directory. Root-confined: install, `[listen] addr = "127.0.0.1:3333"`, `[privilege] mode = "root-confined"`; the service was active. `install.sh --uninstall` exited 0; the service became inactive and not-found; no unit file, drop-in, polkit rule or binary remained. A second uninstall exited 0. Capability-user: the same steps; the service ran as `detent`, and its start logged `confinement degraded` (caps). The uninstall removed the drop-in and the polkit rule; it exited 0 twice. Cleanup: config, `/run/detent`, runtime state and the scratch directory removed; `/var/lib/detent` is `root:root 755` with only `monitor.lock`; user `detent` kept.

## 2026-10-10 - TM-G2: seccomp argument filters on the worker's socket and sendto

Owner answer 2026-10-10 (DECISIONS.md): trace the worker on the test host, then filter. `ec639f3`: the seccomp tables can carry argument rules (`ArgCheck`/`ArgRule`, `arg_rules_for` in `sandbox/seccomp.rs`; `compile` turns each into `seccompiler` `MaskedEq` conditions, 32-bit for an `int` argument, 64-bit for a pointer). Only `WORKER` has rules: `socket` only as `socket(AF_INET or AF_INET6, SOCK_STREAM | flags, 0)` and `sendto` only with a NULL `dest_addr`. `MONITOR` and `ACME` are unchanged. A taken worker can no longer open a UDP, raw, `AF_UNIX`, netlink or packet socket or an SCTP stream, and cannot send to an address without `connect` (UDP, or TCP Fast Open with an address).

**Trace** (test host, Ubuntu x86_64, kernel 7.3; build `6c89bc1`, x86_64 musl `cargo zigbuild --locked --release -p detent --features ui`, SPA built first; `packaging/install.sh` root-confined, `[listen] addr = "127.0.0.1:3333"`, admin from `detent setup` with a test password from `/dev/urandom`, a one-hour write token from `detent token create`; `/etc/hosts` backed up first). Requests: session login, session read, logout, a refused password, a refused bearer token, `GET` of the module list and of each of the eight modules and its backups, a hosts plan, apply (entry `192.0.2.77`) and revert, `GET /api/v1/services/chrony`, `system/update` (404, no check has run), `system/cert`, `system/profile`, `audit`, `commits/pending`, `POST system/cert/renew` (409, no acme), `openapi.json`, the SPA index, `/healthz`. MCP runs in the separate `detent mcp` process, not in the worker. Two traces, `strace -f -e trace=socket,socketpair,sendto,sendmsg,sendmmsg,connect,bind,listen`: attached to the running worker under the unit, and of a whole `detent serve` started by hand (to see the start-up calls). Worker calls, all of them:
- `socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, IPPROTO_IP)`: once, the listener, after `setuid(999)`; then `bind` to 127.0.0.1:3333 and `listen(10, 128)`.
- `socketpair(AF_UNIX, SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0)`: once, `tokio::signal`.
- `sendto(fd, …, MSG_NOSIGNAL, NULL, 0)`: on the privsep channel (engine thread, every request) and on the signal pair (at `SIGTERM`). No address in any call.
- No `sendmsg`, `sendmmsg` or `connect`; no `AF_UNIX` `socket` call. HTTP answers go out through `write`/`writev`.

The monitor (root) only `sendto`s with a NULL address on its channels; the runner's `systemctl` child uses `AF_UNIX` `socket`, `bind`, `connect` and `sendmsg` for the systemd private bus, outside every filter.

**Tests**, written first: `the_worker_opens_only_a_tcp_listener_and_sends_only_on_connected_sockets` and `every_argument_rule_names_a_listed_syscall_with_valid_arguments` (`seccomp.rs`, every platform, read the rule data), and `enforce_mode_worker_opens_only_a_tcp_listener_and_sends_on_connected_sockets` (`linux.rs`, root, CI): under the real worker `confine`, a UDP socket, an unbound `AF_UNIX` datagram socket and a `send_to` with a path answer `EPERM`; a TCP listener on 127.0.0.1, a `send` on a socket pair made before confinement and its `recv` work. Before the fix: `2/2 allowed` (AF_INET/SOCK_DGRAM), the rule list was empty, and on the test host the enforce test failed with `child exited non-zero`. After: the `detent-platform` lib tests (x86_64 musl, cross-built) pass as root on the test host, 458 passed.

**Test-host proof** (final build, same exercises): root-confined, worker `Seccomp: 2`, `NoNewPrivs: 1`; every request answered as in the trace (hosts entry written and removed). `strace -f -Z` on the worker shows no failed `socket` or `sendto`; the failed calls are the known ones (`accept4`/`futex` `EAGAIN`, `mkdir` `EEXIST`, `open`/`stat` `ENOENT`, `shutdown` `ENOTCONN`, `writev` `EPIPE`/`ECONNRESET`, `prctl(PR_SET_NAME)` `EPERM`) plus `fchown` and `flistxattr` `EPERM` (not in `WORKER`; the requests still succeeded; this change does not touch them). Capability-user mode (`install.sh --mode capability-user`, `[privilege] mode = "capability-user"`, `[listen] addr = "[::1]:3333"`): the worker (uid 999, `CapEff` 0, `Seccomp: 2`) holds the `[::1]:3333` listener (`ss -ltnp`), so `socket(AF_INET6, SOCK_STREAM)` passes; the same requests answer the same and no `socket` or `sendto` fails. The refusal itself is shown by the root enforce test above, run on the test host.

Checks (all `--locked`): `cargo fmt --all --check`; clippy `--workspace --all-features --all-targets -D warnings`; `cargo test --workspace --all-features` (2627 passed, 6 ignored); `cargo-zigbuild clippy` x86_64 musl (`detent-platform`, `detent`, all targets, `-D warnings`); `cargo-zigbuild check` aarch64-unknown-linux-gnu (`detent-platform`, all targets; the rules use no syscall number, and `socket` and `sendto` resolve on both arches); lint suppressions 110. **Not verified:** an aarch64 run; a glibc run (CI runs the enforce test with glibc). The test binary and the release binary on the test host were built before two clippy renames of a local binding (no change in behaviour).

**Residual:** `bind` and `listen` take any address, so a taken worker can open another TCP listener (inbound only) and answer on connections it accepts; the unit still has no `IPAddressDeny=`.

Cleanup on the test host: `install.sh --uninstall`, binary, `/etc/detent`, `/run/detent`, the scratch directory and the test's `/tmp/detent-sandbox-*` directories removed; `/etc/hosts` byte-identical to the backup (`cmp`); `/var/lib/detent` holds only `monitor.lock` (root:root 755); user `detent` kept; no detent unit, unit file or polkit rule left; chrony active.

## 2026-10-10 - PKG-6: polkit mount grant requires an fstab generator fragment

A hole in the capability-user polkit rule (`packaging/polkit/50-detent.rules`, Track F threat-model fix 10). The mount block granted the `detent` user `start`/`stop` of any `.mount`/`.automount` unit whose name passed `MOUNT_UNIT` and was not in `PROTECTED_MOUNT_UNITS`. systemd checks `StartTransientUnit` with the same action, verb and unit name, and polkit cannot tell a transient unit from a file-backed one, so the `detent` uid could `systemd-mount`/`systemd-run` a transient mount of a non-protected name and bind or tmpfs its own files over a root config path -> root.

**Reproduced** (`fedora:latest`, systemd 259 as PID 1, polkit, a `detent` system user; a `--privileged` container, not the test host). With the old rule, as `detent`: `systemd-mount -o bind /srv/evil /etc/systemd/system` started `etc-systemd-system.mount` (`Transient=yes`, `FragmentPath=/run/systemd/transient/...`) and put a `detent`-owned `pwn.service` into `/etc/systemd/system`; `systemd-mount -t tmpfs tmpfs /etc/polkit-1/rules.d` started `etc-polkit\x2d1-rules.d.mount` over the rules directory. A protected name (`etc.mount`) was refused.

**Fix.** The mount grant now runs `polkit.spawn(["/usr/bin/test", "-f", "/run/systemd/generator/" + unit])` (as rule 4 does for the update template) and grants only when the fragment exists. Proven in the container: the fstab generator writes a unit's fragment to `/run/systemd/generator/<unit>` (both `<name>.mount` and `<name>.automount`, named with the literal `\x2d` escape on disk); with the fragment present systemd refuses a transient unit of that name ("Unit ... was already loaded or has a fragment file"); without it the transient unit starts. `/run/systemd/generator` is `root:root 0755` and is rebuilt by systemd on each `daemon-reload`, and `/etc/fstab` is root-only, so `detent` cannot forge a fragment for a name of its choosing. The unit name holds no `/` (`MOUNT_UNIT`), so the `test` path cannot traverse; `polkit.spawn` passes an argv with no shell, so a `\` escape stays literal. Both `start` and `stop` require the fragment (a transient mount the user cannot create it cannot stop; a running admin-created transient mount is out of scope). `PROTECTED_MOUNT_UNITS` is kept: a protected name stays refused even if the admin gave it a fragment.

**detent's own fstab flow still works.** The engine does `reload_unit_files` (`daemon-reload`) before `start_mounts`; after the reload the generator has written the fragment, so the by-name `start`/`stop` the runner does is granted. Proven in the container: as `detent`, `systemctl start srv-data.mount` (an `/etc/fstab` entry) mounted it, `stop` unmounted it; the bind-mount attack over `/etc/systemd/system` was then refused ("Access denied ... interactive authentication").

**Rule-behavior proof** (`the_polkit_rule_grants_only_the_start_of_an_update_instance` runs the rule in `node`/`bun` with a fake `polkit`; the harness's "present" field is the result of every `test -f`). New cases: a mount name with a fragment -> YES (start and stop), without -> NOT_HANDLED; `restart` of a mount -> NOT_HANDLED; the escaped name `srv-a\x2db.mount` and `srv-data.automount` with a fragment -> YES; the attacker names `etc-systemd-system.mount`, `etc-polkit\x2d1-rules.d.mount`, `root.mount` with no fragment -> NOT_HANDLED; protected `etc.mount`/`var-lib.mount` with a fragment -> NOT_HANDLED. `the_polkit_rule_protects_the_mount_points_the_runner_protects` now also asserts the `MOUNT_GENERATOR_DIR` constant and the generator `polkit.spawn` line. Red run before the fix (rule's spawn guard removed): `detent|M|srv-data.mount|start|0|no: yes` and `assertion failed: code.contains(... MOUNT_GENERATOR_DIR + unit ...)`. `scripts/capability-user-check.sh` step 7 gains a `pkcheck` refusal of `etc-systemd-system.mount` (no fragment) and a behavioral check that `systemd-mount` of a transient mount as `detent` is refused.

**Checks** (all `--locked`, macOS): `cargo test -p detent --test packaging` 20 passed (`bun` present); `cargo fmt --all --check`; `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`; `cargo test --locked --workspace --all-features`; `shellcheck` and `shfmt -d -i 2 -ci` on the script, clean; lint suppressions 110. **Test host: proven** (below). **Residual:** the `detent` uid may start/stop any fstab-backed non-protected mount, which the operator configured.

**Test host** (Ubuntu x86_64, systemd 261, polkitd 127; capability-user mode, build `fcef80c` cross-built with `cargo zigbuild --locked`, installed with `packaging/install.sh --mode capability-user`, `[mounts] activate_new_entries = true`). `scripts/capability-user-check.sh --mounts` without `-v`: every check passed (exit 0): unit, caps, doctor all ok, hosts apply, chrony restart through the API, `daemon-reload`, the polkit grants and refusals (including `start etc-systemd-system.mount (no fragment)` refused), `systemd-run` and `systemd-mount` as `detent` refused, and the mount activation rounds (rollback, confirm). As `detent`, `systemd-mount --no-ask-password -o bind <detent-owned dir> /etc/systemd/system` and `systemd-mount -t tmpfs tmpfs /etc/polkit-1/rules.d` both failed with "Access denied as the requested operation requires interactive authentication"; `findmnt` showed neither mounted and no `etc-*` mount unit loaded. detent's own flow through the API with a write token: adding a tmpfs entry for a scratch path under `/srv` wrote the fragment `/run/systemd/generator/srv-pkg6\x2dscratch.mount`, and the unit was active and mounted after the apply. As `detent`, `systemctl stop` of that unit was granted with the fragment and refused without it (entry removed, unit still mounted), and `start` was granted again with the fragment. **Findings, no code changed:** (1) with `-v`, `capability-user-check.sh --mounts` fails: `mounts-activation-check.sh --verbose` writes its `log_verbose` line to stdout from `api()`, which the caller saves as JSON, so `jq` fails (`parse error: Invalid numeric literal`, exit 5); the same fault `capability-user-check.sh` had in `api()` is fixed there but not in the mounts script. (2) Removing an entry with an apply does not stop its mount unit (only a rollback stops the units the apply started), and after the removal the fragment is gone, so polkit refuses `detent` a stop of that orphaned mount; an admin must stop it as root. The first is a script fault, the second follows from the rule and the runner and is the stated residual. Cleanup: unmounted, scratch dirs and token removed, `/etc/fstab` byte-identical (`cmp`), `install.sh --uninstall`, binary, `/etc/detent` and `/run/detent` removed; `/var/lib/detent` holds only `monitor.lock`; user `detent` kept; no detent unit or polkit rule left.

## 2026-10-10 - E16: update template unit `detent-update@.service` (both modes)

Owner decision (DECISIONS.md, 2026-10-10): a root-owned template unit replaces the transient `systemd-run` unit, in both privilege modes; capability-user mode gets a polkit grant to start it. Three code commits (`75f4d5c`, `970dcc6`, `39556f2`) and this docs commit.

**Unit** (`packaging/systemd/detent-update@.service`): `Type=oneshot`, `User=root`, `ExecStart=/usr/local/bin/detent update "--tag=%i"`, `CollectMode=inactive-or-failed` (the `--collect` equivalent: a failed instance is unloaded and the same tag can start again), `TimeoutStartSec=15min` (a oneshot unit has no start timeout; a hung update would keep every later install at 409), `After=`/`Wants=network-online.target`, no `[Install]`. Sandbox: `NoNewPrivileges=yes`, `ProtectSystem=strict` with `ReadWritePaths=/usr/local/bin /var/lib/detent` (stage and swap; stamp, `bad.json`, certificate read), `CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH` (the state root is `detent:detent 0700`), `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`, `ProtectKernel*`, `ProtectControlGroups`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `RestrictNamespaces`, `LockPersonality`, `MemoryDenyWriteExecute`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallFilter=@system-service`, `SystemCallArchitectures=native`. The transient unit ran unconfined. `systemd-analyze verify` passes; `security --offline` 2.1 (systemd 259, `fedora:latest`). `install.sh` installs it in both modes (before the polkit rule) and removes it on uninstall (after the rule). `detent.service` is unchanged.

**Escaping.** The tag is the instance name verbatim, no `systemd-escape`: a tag that passes `is_release_tag` holds only `[0-9A-Za-z.-]`, all valid in a unit name. The unit reads it with `%i`. Checked: `systemd-escape v1.2.0-rc.1` gives `v1.2.0\x2drc.1`, and `%I` (`--unescape`) turns `-` into `/` (`v1.2.0/rc.1`). The quotes and `--tag=` keep it one argument with the option name fixed.

**Code** (`970dcc6`). `ServiceManager::start_update(tag)` (the `binary` argument is gone: the unit file fixes the path). `update_unit_name(tag)` builds `detent-update@<tag>.service` only for a release tag and checks it with `validate_unit_name`. `SystemdManager::start_update`: `systemctl list-units --plain --no-legend --state=activating,active,deactivating,reloading -- detent-update@*.service`, then `systemctl list-jobs --plain --no-legend -- detent-update@*.service` (5 s each; any listed instance is `AlreadyRunning`, so 409; a failed listing refuses the start), then `systemctl start --no-block -- detent-update@<tag>.service` (30 s). Why both listings: `systemctl start` of a running instance exits 0 and does nothing, and a job queued by `--no-block` can come before the state change. `--no-block` because a oneshot start job ends only when the updater exits, and the updater restarts this service. The runner serves one request at a time, so no second start comes between the check and the start. Removed: `systemd-run` (`SYSTEMD_RUN_CANDIDATES`), `update_unit_args`, `installed_binary` and the stderr match for "already loaded", with their tests. Monitor, runner and protocol are unchanged (tag checked in both; no new variant). Doc comments, `docs/openapi.json` and `schema.d.ts` (one description) and the MCP tool text no longer say "transient".

**polkit** (`39556f2`). One new block: `/^detent-update@v[0-9A-Za-z.-]{1,63}\.service$/` with verb `start` is `YES`, any other verb `NOT_HANDLED`, and only while `/etc/systemd/system/detent-update@.service` exists (`polkit.spawn(["/usr/bin/test", "-f", …])`, failure is `NOT_HANDLED`). Reason for the file check, found in the container run: polkit sees only the name and verb, also of a transient unit, and without the template file systemd accepted `systemd-run --unit=detent-update@v3.0.1` from `detent` under the grant; with the file it refuses ("was already loaded or has a fragment file"). New test `the_polkit_rule_grants_only_the_start_of_an_update_instance` runs the rule itself in `node` or `bun` with a fake `polkit` (28 cases: start yes, also with a 64-byte tag; template absent, stop, restart, reload, try-restart, reload-or-restart, kill, set-property, bare `detent-update.service`, non-`v`, `\x2d`, space, `/`, empty instance, `.timer`, prefix and suffix look-alikes, 65-byte tag, other users, `manage-unit-files` no; the old grants still yes); it passes when neither runtime exists (CI's Ubuntu image has `node`). A deliberate break of the verb check fails it. `scripts/capability-user-check.sh` step 7: the template is root-owned and not group or other writable; `pkcheck` allows the start of `detent-update@v0.0.0-check.1.service` and refuses its stop and restart and `detent-update@check.service`; `systemd-run` of that instance name as `detent` is refused (shellcheck, `shfmt -i 2 -ci` clean).

**Proven in a container** (`fedora:latest`, systemd 259 as PID 1, polkit, a `detent` system user; not the test host): a stand-in binary got argv `[update] [--tag=v1.2.0-rc.1]`, wrote in `/usr/local/bin` and the `detent`-owned state root, and ran `systemctl restart` of another unit inside the sandbox; both listings named a slow instance right after `start --no-block` (list-jobs: `detent-update@v1.2.0-slow.1.service start running`) and nothing after it ended; a failed instance was collected and the same tag ran again; `systemd-run` of an instance name as root is refused. As `detent` through polkit: start of `detent-update@v2.0.0.service` allowed; stop, restart, reload-or-restart, kill, set-property refused; start of `detent-update.service`, `detent-update@x1.service`, `detent-update@v1\x2d2.service`, `detent-updatex@v1.service`, another unit refused; `systemd-run` of an instance name or another name refused, also with the template file removed. The real aarch64 musl build in the unit: `detent update --tag=v99.0.0` fetched the release list over TLS (answer "not offered for this build", the same as outside the unit; with no network it is a connect error).

**Unproven, for the test host (both modes):** a web install of a real newer release through the template (202, download, swap, restart of `detent.service` from inside the unit's sandbox, `/healthz` with the pinned certificate, digest), and a rollback through it; 409 for a second `POST` while the first runs; in capability-user mode the same install through polkit and `scripts/capability-user-check.sh` (new step 7 checks); that `CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH` is enough on systemd 261 (the container is 259; systemd 261 dropped `CAP_SETUID` from a root unit with `NoNewPrivileges=yes` and seccomp, see Track C A2). **Residual:** in capability-user mode a `detent` process can start an update to any newer signed release that passes the policy, the same as `UpdateApply` with a write token. `doctor` does not check the template file (the polkit rule does).

**Test host** (2026-10-10, partly proven). Build: this branch, x86_64 musl `--features ui`, version 0.1.1, installed with `packaging/install.sh` in root-confined mode, then `--mode capability-user` with `[privilege] mode = "capability-user"` (systemd 261.3, polkitd 127); test write tokens from `detent token create`. **No newer signed release exists** (`GET /repos/jauderho/detent/releases` answers `[]`, no tags), so the earlier method (older build against a published release) was not possible: the download, the swap, the restart from inside the unit, the `/healthz` check after it, the rollback and the digest are **not proven**. Proven in both modes: (1) `POST /api/v1/system/update {"version":"v9.9.9"}` answered 202 `{"version":"v9.9.9"}` in 64 ms (74 ms in capability-user mode, through polkit); `detent-update@v9.9.9.service` ran as root in its sandbox, read the config, reached GitHub over TLS and logged `update failed: release v9.9.9 is not offered for this build`, exit 1; the instance was collected (`list-units` empty) and `detent.service` kept running, `/healthz` 200, binary unchanged. (2) Two concurrent POSTs: one 202, the other 409 `ops-update-running` (76 ms and 90 ms). No sandbox error (no EPERM). (3) Separate probe, not the unit: `systemd-run` with the unit's exact sandbox properties on systemd 261 ran a shell as root that wrote and hard-linked in `/usr/local/bin`, read `/var/lib/detent` and `/etc/detent/detent.toml`, got "Read-only file system" for `/etc`, and `systemctl restart detent.service` exited 0 and the service restarted, healthy. So `CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH`, `ProtectProc=invisible` and `@system-service` do not block that restart on systemd 261. (4) Capability-user mode: `scripts/capability-user-check.sh -v` exit 0, every check passed, including the new step 7 (template root:root 644; `pkcheck` allows the start of `detent-update@v0.0.0-check.1.service` and refuses its stop and restart, `detent-update@check.service`, `detent-update.service`; `systemd-run` of three names refused). As `detent`: `systemctl stop detent-update@v9.9.9.service` and `start detent-update@check.service` answered "Access denied as the requested operation requires interactive authentication"; `start detent-update@v9.9.9.service` was allowed; `systemd-run --unit=detent-update@v9.9.9 /bin/true` was refused by systemd, not by polkit ("was already loaded or has a fragment file"). (5) `systemd-analyze security detent-update@v9.9.9.service` (live): 2.1; `detent.service` in capability-user mode 1.8. Cleanup: uninstalled, binary, `/etc/detent`, `/run/detent` and scratch files removed, `/etc/hosts` byte-identical (`cmp`), no detent unit file or polkit rule left, `/var/lib/detent` holds only `monitor.lock` (root:root), user `detent` kept, `min_age_days` not changed. Still to do on a host with a published newer release: the install itself in both modes.

**Checks** (all `--locked`, macOS): `cargo fmt --all --check`; `cargo clippy --workspace --all-features --all-targets -D warnings` and `-p detent-platform --no-default-features`; `cargo test --workspace --all-features` 2633 passed, 6 ignored; feature sets A, B, default build; `cargo zigbuild -p detent --release` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (only a linker deprecation warning); `bun run api:check` OK; lint suppressions 110. No new user-facing string.

## 2026-10-10 - Port to p256 0.14 and sha2 0.11

The Dependabot bumps `p256` 0.13.2 → 0.14.0 and `sha2` 0.10.9 → 0.11.0 were merged one at a time and reverted (`2a0fc64`, `0bab81e`): `detent-update` did not build. Now bumped together, so the workspace has one `digest` generation (0.11; `digest` 0.10, `generic-array`, `crypto-common` 0.1, `block-buffer` 0.10, `hmac` 0.12 and `rand_core` 0.6 leave the lock). Code changes, all in `detent-update`: `VerifyingKey::to_encoded_point(false)` → the inherent `to_sec1_point(false)` (same uncompressed SEC1 bytes; the checkpoint key hint, the test SPKI and `gen-fixtures`); `format!("{:x}", Sha256::digest(..))` in two `trust.rs` tests → the existing `verify::hex_lower`, now `pub(crate)` (`sha2` 0.11 output has no `LowerHex`). No check changed: `p256` 0.14 keeps `NORMALIZE_S = false`, so high-S signatures still verify. Publish dates (ADR-011): `p256` 0.14.0 2026-07-03, `sha2` 0.11.0 2026-03-25; every crate the lock gains is older than 7 days, except `spki` 0.8.1 (2026-10-05), so the lock pins `spki` 0.8.0 (2026-04-04). `fuzz/Cargo.lock` gets the same update (it still named the path crates `0.1.0`, so `--locked` failed there before). Checks (all `--locked`): fmt; clippy all features and all targets; `cargo test --workspace --all-features` (2623 passed, 6 ignored), with `tests/real_bundle.rs` and every fixture test unchanged; feature sets A, B and default; `cargo deny check`; `cargo check` in `fuzz/`; x86_64 musl zigbuild; lint suppressions 110. `cargo cooldown` was not run locally (not installed); dates checked against crates.io by hand. Note: a `gen-fixtures` rerun changed every fixture (including the rcgen-made `fulcio-root.pem`); the output was discarded, and whether it is deterministic on the old lock was not checked.

## 2026-10-10 - Test-host run: service status, privsep log and audit gaps proven

Build: `e390e3e`, x86_64 musl `cargo zigbuild --release -p detent --features ui` (SPA built first with `bun run build`), copied to the Ubuntu x86_64 test host; installed with `packaging/install.sh` (packaged unit, `RUST_LOG=info`), first `--mode root-confined`, then `--mode capability-user` with `[privilege] mode = "capability-user"`; `[listen] addr = "127.0.0.1:3333"` (TLS, self-signed, `curl -k`); admin from `detent setup`; test password from `/dev/urandom`; write tokens from `detent token create`. `/etc/hosts` was backed up first. No code changed. All six items passed.
1. **Service status (BUGFIX 8): PASS in both modes.** `GET /api/v1/services/chrony` answered 200 `{"unit":"chronyd.service","state":"active","enabled":true,"since":null}` in root-confined mode (it answered 500 `ops-service-failed` before the fix) and the same in capability-user mode (monitor uid 999, `CapEff` `0xb`, `NoNewPrivs 1`). `systemctl show` under `ProtectProc=invisible` in the runner works. Not run: the Linux-only enforce-mode test `enforce_mode_monitor_reads_a_unit_status_through_the_runner` (cross-built only).
2. **TM-G5 privsep log: PASS in both modes.** A hosts apply and its revert (two `POST /api/v1/modules/hosts/apply`, 200) gave exactly two journal lines each, at info: `privsep request request="write_target" target=0 size=245 digest="a56e5558...cc58f" outcome="ok"` and `... size=219 digest="9bd91766...a70e2a0" outcome="ok"` (the second digest is the original file). The `GET` of `services/chrony` and the two `GET`s of the hosts module added no line. The bytes are not logged.
3. **TM-G3 CLI audit: PASS (root-confined).** `detent-auth.jsonl` got one `local_user` record each for `user_created` (`admin` from `setup`, `th-bob`), `token_issued` (`token:<id>`), `password_changed`, `token_revoked` and `totp_enabled` (`th-bob`), result `ok`, no `detail`. `user totp enable` was fed the code on stdin, computed from the printed key with a short python3 script (HMAC-SHA1, 30 s). A search of the log for the passwords and both token values found 0 matches.
4. **TM-G4 coalescing: PASS.** A bad bearer token answered 401. A burst of 20 bad requests in 7 seconds (distinct bad tokens) wrote one `credential_rejected` record (subject `-`, kind `token`, result `denied`, detail `web-auth-unauthenticated`, `client_ip` 127.0.0.1). One more bad request 62 s later wrote the second record, with `"suppressed":19`.
5. **TM-G6 verify: PASS.** `detent audit verify` printed `the audit chain is intact up to record 4; head digest 2feaac4d...bb95`, exit 0; `--json` printed `{"hash":"2feaac4d...bb95","ok":true,"sequence":4}`. A copy of the state root (`--state-root`) verified the same; after one character of record 3 (`ts`) was changed in the copy, verify exited 1: `audit chain is invalid: record 3 hash does not match its contents` (`--json`: `ok:false` with that `error`). The live log stayed intact. The auth log has no chain and was not verified.
6. **Localized console: PASS.** The SPA index answered 200 (HTTP/2, `text/html`) and names `assets/index-*.js`; the zh-CN chunk `assets/web-CFHsmMJw.js` answered 200 `text/javascript` (18537 B identity, 5878 B with `Accept-Encoding: br`) and holds the zh-CN Fluent text. The build has twelve `web-*.js` locale chunks.
Notes: `install.sh --uninstall` does not stop a running `detent.service`: after it, the old root-confined monitor kept running and a later install in the other mode silently ran the old process (first capability-user attempt showed uid 0; discarded, redone after `systemctl stop`). It also leaves an empty `/etc/systemd/system/detent.service.d`, and the first `setup`/run left `/var/lib/detent` owned by `detent` (restored to `root:root 755` by hand). Not verified: the audit CLI records in capability-user mode, the acme process, a reboot.
Cleanup on the test host: `install.sh --uninstall`, binary, `/etc/detent`, `/run/detent`, scratch and state files removed; `/etc/hosts` byte-identical to the backup (`cmp`); `/var/lib/detent` holds only `monitor.lock`; user `detent` kept; no detent unit or unit file left; chrony active.

## 2026-10-10 - Track F: locale infrastructure for twelve locales

Owner decision (2026-10-10): ship exactly `en-US`, `en-GB`, `zh-CN`, `zh-TW`, `es-ES`, `pt-BR`, `ja-JP`, `fr-FR`, `de-DE`, `ru-RU`, `hi-IN` and `bn-BD`, plus the test-only `qps-ploc`; no Arabic, no right-to-left locale; locale text stored compressed, only the active locale expanded. This entry is infrastructure only. The nine new locale directories do not exist yet; translators add them (`docs/TRANSLATING.md`). Five signed commits. (1) `locales/de` and `locales/ja` renamed `de-DE` and `ja-JP` (catalogue tags, web tags, `i18n:check`, codespell skip, tests). (2) `crates/detent-i18n/build.rs` scans `locales/*/` and generates `CATALOGUE`; a directory needs `core.ftl`, `web.ftl` and `cli.ftl` or the build fails naming the path; `qps-*` is left out by rule; `web.ftl` stays behind the `web` feature. The scan rules are in `locale_scan.rs`, which `build.rs` and the unit tests both compile, so a fixture-directory test (temporary `xx-YY`, a partial locale, a bad name, no `en-US`) runs the real code. Negotiation gained an alias table (below). (3) Compression: `build.rs` packs each file as raw DEFLATE with `miniz_oxide` 0.9.1 (published 2026-03-13; `forbid(unsafe_code)`; one dependency, `adler2` 2.0.1, 2025-06-09; no compression crate was in the release graph; `Cargo.lock` adds those two entries only); a `Localizer` inflates the negotiated locale and `en-US` on first use, once per file; a damaged blob gives empty text, never a panic; `build.rs` and `embedded_files_inflate_to_the_files_on_disk` prove each blob round-trips. zstd or lzma gain about 3 percent on files this small and a zstd decoder is far larger, so DEFLATE it is. (4) Web: `en-US` is a static `?raw` import, every other `web.ftl` loads through one dynamic import (Vite makes a chunk per locale; the page downloads only the one in use; a tag with no directory yet loads as English); `AVAILABLE_LOCALES` lists the twelve tags and `qps-ploc` (`web/src/i18n/locales.ts`); `i18n:check` checks every locale directory that exists against `en-US` and fails for a directory outside the shipped list or without `web.ftl`; `build-finish` embeds `latin` and `cyrillic`; `gen-pseudo` no longer rewrites an unchanged file. (5) Docs.

**A bug found on the way.** The status-bar picker and `AppLocalizationProvider` each called `useLocale()` and so held two separate states: a pick persisted to localStorage but the provider re-read it only at the next page load. Both now read the stored value through `useSyncExternalStore`, and a test switches the language under a mounted provider.

**Negotiation** (CLI `--locale`/`LC_ALL`/`LC_MESSAGES`/`LANG`, and the web console). Exact tag; then an alias row when its target ships (`en` is `en-US`; `en-AU`/`en-HK`/`en-IE`/`en-IN`/`en-NZ`/`en-SG`/`en-ZA` are `en-GB`; `zh`/`zh-Hans`/`zh-SG` are `zh-CN`; `zh-Hant`/`zh-HK`/`zh-MO` are `zh-TW`; `pt` is `pt-BR`; `es` is `es-ES`; a script beats a region, so `zh-Hant-CN` is `zh-TW`); then the first locale of the same language (`de`, `de-AT` are `de-DE`; `pt-PT` is `pt-BR`; `es-MX` is `es-ES`; `fr-CA` is `fr-FR`; `en-CA` is `en-US`); then `en-US`. The table is in both `crates/detent-i18n/src/lib.rs` and `web/src/i18n/locales.ts`; a web test fails if they differ. The Rust loader takes the exact pass over the whole requested list before the alias pass, as it did before. The web console keeps every match in priority order as its fallback chain, and a stored bare tag such as `de` now reads as `de-DE`.

**Size** (release builds on the build host, aarch64-apple-darwin, `de-DE` and `ja-JP` plus `en-US`; before is `2fa15b1`). Default features: 7,951,840 B to 7,837,184 B (-114,656 B). CLI-only row: 3,270,720 B to 3,189,168 B (-81,552 B). Default plus `ui`: 8,859,904 B to 8,811,312 B (-48,592 B; the SPA now carries `cyrillic` fonts, about 33 KB, and one chunk per non-English locale). The three locales are 194,271 B as text and 64,204 B packed per file (deflate level 9); the decoder costs an estimated 6 KB to 16 KB (the saving is less than the packed difference by that much). Estimate for twelve locales (about 65 to 100 KB of text each; Hindi and Bengali take 3 bytes per character): roughly 800 KB as text against roughly 270 KB packed, so about 500 KB saved in the default build and about 350 KB in the CLI-only build. Each extra non-English locale adds one SPA chunk (about 22 KB, and a 7 KB `.br` copy, because `build-finish` keeps the identity file beside it). `size-baseline.json` is not re-cut. **Not verified:** the aarch64-musl numbers the CI size job uses (no `zig` on this host, so `cargo zigbuild` could not run; a plain cross build fails without a C cross compiler); the numbers for twelve locales are an estimate, since the nine directories do not exist.

**Checks** (all `--locked`): `cargo fmt --all --check`; `cargo clippy --workspace --all-features --all-targets -D warnings` and for the CLI-only feature set; `cargo test --workspace --all-features` (2,585 passed, 6 ignored); `cargo test -p detent-i18n` with and without `--features web`; feature sets A, B and default build; `cargo deny check` ok; lint suppressions still 110. Web: `bun run lint`, `typecheck`, `test` (516), `i18n:check`, `api:check`, `build`, `coverage:check` (77 files at 100 percent lines). Not run: `bun run e2e`, the CI workflows, and a Linux build.

**Traps.** `cargo` reruns `detent-i18n`'s build script whenever anything under `locales/` changes, so run `bun run i18n:pseudo` only when `en-US/web.ftl` changed (it already skips an identical file). A new directory under another name (not one of the twelve) fails `bun run i18n:check` until the owner adds the tag to `SHIPPED_LOCALES`. `cyrillic` fonts cover Plex Mono only; Archivo has none, so Russian headings use the system sans-serif. Chinese, Japanese, Hindi and Bengali use the system font.

## 2026-10-10 - Service status read through the monitor and the runner

Fixes fault 2 of the capability-user test-host run below: `GET /api/v1/services/<id>` answered 500 `ops-service-failed` in both privilege modes. `Engine::service_status` ran `systemctl show` in the worker, and the worker cannot start a process (its seccomp table has no `pipe2`; no exec by design). The owner decided against a seccomp change, so the read now takes the same road as a service action. **Proto.** `Request::Service` already had `ServiceAction::Status` and `changes_state()` already treats it as a read, so no request changed. One variant is appended at the end of `Response`: `UnitStatus(UnitStatus)` (discriminant 18, after `UpdateStarted`), with the new wire types `UnitStatus { unit, state, enabled, since }` and `UnitState` (a mirror of `service::State`; `since` is `Option<(secs, nanos)>`, and no backend sets it yet). `PROTO_VERSION` stays 2: nothing existing moved. **Path.** `Client::service_status(binding)` sends `Request::Service { binding, action: Status }`. The monitor looks the binding id up in its allow-list (unknown id: `UnknownId`), skips the declared-actions check (a read, and `Status` is never a declared action), and calls the new `ServiceControl::service_status(&ServiceBinding)` hook (default: `Unavailable`). The unit is always the binding's; the socket carries an id only. `RunnerClient` forwards it as the appended `RunnerRequest::ServiceStatus { binding }` / `RunnerResponse::UnitStatus`; the runner looks the id up in its own allow-list again and its `ServiceControlAdapter` runs `SystemdManager::status`, i.e. `systemctl show <unit> --property=LoadState,ActiveState,SubState,UnitFileState,ActiveEnterTimestamp` (argv unchanged). The in-process monitor thread of `detent` CLI/MCP uses the adapter directly. OpenRC, launchd and no-init answer as before (`NullManager`: `Unsupported`, now relayed as `Unavailable` text by `HookError`; the HTTP status stays 500 `ops-service-failed`). **Engine.** `OpsEngine::new` no longer takes a `ServiceManager`: the worker-side spawn path is gone (`services` field, the `for_host` calls in `serve`, `run`, and the test fixtures). `Unavailable` and `Io` answers from the monitor map to `OpsError::Service` as before, so the web id and the CLI text keep their shape; any other refusal is `OpsError::Privsep`. A module the monitor does not know is still `UnknownModule`, a module without a service still `NoService`. **Tests, written first.** `service_status_is_asked_of_the_monitor_and_never_run_in_the_worker` (`detent-ops/tests/engine.rs`) failed on the base: the engine had a local manager that cannot run anything, as the worker cannot, and `fx.run(ServiceStatus)?` returned `Error: Service(Unavailable("no systemctl"))`. Added: monitor tests (reads the allow-listed binding's unit with no declared `Status`; unknown binding id refused; no hook is `Unavailable`; a failed hook is `Io`), runner tests (forwarded by id; an id outside the allow-list refused; a binding the client does not hold refused), a worker `Client` test, adapter and wire-conversion tests, a proto discriminant test, and `tests/service_hooks.rs::a_status_read_runs_the_fixed_argv_in_the_runner` (worker, monitor, runner and the recording process runner: argv is exactly `/usr/bin/systemctl show chronyd.service --property=...`). A Linux-only enforce-mode test, `enforce_mode_monitor_reads_a_unit_status_through_the_runner` (`sandbox/linux.rs`, after the validator test), confines the monitor and expects the runner's own answer; it compiles for x86_64 musl and is not run here. No seccomp, Landlock, capability or unit-file change. Gates (macOS): `cargo fmt --all --check`; clippy `--workspace --all-features --all-targets -D warnings` (also `detent-platform` and `detent-ops` with no default features, and the Linux musl target for `detent`, `detent-ops`, `detent-web`, `detent-platform`); `cargo test --locked --workspace --all-features` 2584 passed, 6 ignored; feature sets A, B, default build; `cargo zigbuild -p detent --all-features --target x86_64-unknown-linux-musl` and `--all-targets` for `detent-platform` and `detent-ops`; lint suppressions 110. **Unproven until a test-host run:** `GET /api/v1/services/<id>` against the real worker, monitor and runner in both modes, the new enforce-mode test, and `systemctl show` under `ProtectProc=invisible` in capability-user mode (the runner reads the unit as `detent`).

## 2026-10-10 - Track F item 3: TM-G3, TM-G4, TM-G5, TM-G6 audit gaps

Four signed commits, test first. **TM-G3** (`b27b7dd`): `setup`, `user add/passwd/rm`, `user totp enable/disable` and `token create/revoke` append a `local_user` record to `audit/detent-auth.jsonl` after the change is made (new `AuthEvent` `user_created`, `user_removed`, `totp_enabled`, `totp_disabled`; `password_changed`, `token_issued`, `token_revoked` now have a CLI producer). The subject is the account name or `token:<id>`; a password, token value or TOTP key is never written (tested). `FileAuthAudit::try_record` returns the write error; the CLI has no log subscriber, so a failure prints the Fluent note `cli-audit-failed` and the command keeps its exit code. A dry run or a refused change writes nothing. **TM-G4** (`f500b6d`): a bearer token or session cookie that does not resolve (unknown, expired, revoked) writes `credential_rejected` (subject `-`, kind `token` or `session`, result `denied`, detail `web-auth-unauthenticated`, client address; no value, no fingerprint) from `Caller` and `PendingCaller`. A request with no credential, or with two, is not recorded. Flood protection is `auth/coalesce.rs`: one record per client address per 60 s (IPv6 keyed by its /64), a table of 256 addresses that evicts the one logged longest ago, the clock passed in; refusals inside the window are counted and the next record carries `suppressed` (written only when not zero). Limit: a client with very many source addresses is logged once per address; the log still rotates at 16 MiB to a single `.1`. **TM-G5** (`1f7d8bb`): `Monitor::dispatch` takes a `RequestSummary` before the match and logs `privsep request` at `info` after it for each request `changes_state()` classes as a change: request name, target, module, binding or commit id, service action, size and SHA-256 of the bytes of a write, `outcome` and the `ProtoError` text on refusal; never the bytes. No new file, so no seccomp, Landlock or unit change. `packaging/systemd/detent.service` already sets `RUST_LOG=info`; the built-in filter is `warn`, so a run without the unit shows nothing. A request refused for want of the state lock is answered before `dispatch` and is not logged. **TM-G6** (`cee27fd`): `detent audit verify` (`AuditArgs` gains an optional subcommand with `args_conflicts_with_subcommands`, so `detent audit --module` still works) calls `FileAudit::verify` in `dispatch`, with no monitor session. Exit 0 prints the sequence and head digest; a broken chain, a missing log or a read error is exit 1 with the first bad record named; `--json` prints `ok`, `sequence`, `hash` or `ok`, `error`. The digest is the anchor to keep elsewhere: `a_cut_off_tail_passes_the_chain_but_not_the_kept_anchor`. It covers the ops audit only; the auth log has no chain. README documents it. THREAT_MODEL (CLI-6, WEB-14, MON-9, AUD-2, TM-G3 to TM-G6) and PENTEST_CHECKLIST (2.2.3, 2.5.5, 7.1.3, 7.2.1, 1.7.2, 7.3.3, gap items 8, 15, 16) updated; 7.1.3 and 7.2.1 are now Pass; 2.2.3, 2.5.5, 1.7.2 and 7.3.3 stay Gap with the remaining half named (a notice channel to the user; a remote sink and a worker-owned file). The Counts table in the checklist was already behind the rows and is not updated here. Gates: fmt, clippy `--workspace --all-features --all-targets -D warnings`, `cargo test --locked --workspace --all-features` (2593 passed, 0 failed), feature sets A, B and default build; lint suppressions stay 110. Not run: web `bun` checks (no web file changed), any Linux test host run.

## 2026-10-10 - Track F: capability-user mode run on the test host (partly proven)

Build: `2fa15b1`, x86_64 musl `cargo zigbuild --release -p detent` (default features), copied to the Ubuntu x86_64 test host (systemd 261.3, polkitd 127, Landlock present); installed with `packaging/install.sh --mode capability-user`; `/etc/detent/detent.toml` with `[listen] addr = "127.0.0.1:3333"`, `[privilege] mode = "capability-user"`, `[mounts] activate_new_entries = true`; admin from `detent setup` (run as `detent`, test password from `/dev/urandom`, never printed); write tokens from `detent token create`. `/etc/fstab` and `/etc/hosts` were backed up first and are byte-identical after (`cmp`). The unit started: `confinement degraded: caps: the bounding set still holds CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FOWNER` is logged for the worker (the known residual).

**`scripts/capability-user-check.sh --mounts` as shipped: FAIL** (exit 1 or 5, depending on `--verbose`). The mode itself works; the failures are listed below with their causes. Results by check:
- PASS unit: `User=detent`, `AmbientCapabilities=cap_chown cap_dac_override cap_fowner`, `NoNewPrivileges=yes`.
- PASS monitor: uid 999, `CapEff` `000000000000000b`.
- PASS children: the runner `CapEff`/`CapPrm`/`CapAmb` all `0000000000000002`; the worker all `0000000000000000`.
- FAIL `doctor row polkit-rule: warn` (cause 1 below). The script then prints `PASS doctor: ok, every privilege row ok` as well: `pass` is unconditional (cosmetic script fault).
- PASS `hosts` apply wrote `/etc/hosts` (`root:root 644`); PASS the second apply removed the test entry.
- Service restart through the API: the script died at `GET /api/v1/services/chrony` -> 500 `ops-service-failed` (cause 2 below). With that one request replaced by the fixed unit `chrony.service` in a scratch copy: PASS restart of `chrony.service` through the API and polkit; PASS `daemon-reload` as `detent`.
- polkit refusals: the shipped script printed `FAIL polkit allows detent to ...` for all six cases (cause 3 below). With the subject fixed in the scratch copy: PASS restart `sshd.service`, stop `chrony.service`, stop `-.mount`, stop `var-lib.mount`, start `detent-update.service`, manage-unit-files; PASS `systemd-run` as `detent` cannot start `detent-update.service` or `capability-user-check-other.service`.
- Mount activation (`mounts-activation-check.sh`, started by the scratch copy): all PASS (unit names equal `systemd-escape` for 8 paths; tmpfs mounted; automount active; `noauto` not listed; rollback restores `/etc/fstab`, stops only the started units, earlier mounts untouched; confirm keeps the mount). In capability-user mode this means polkit grants start/stop of mount units and the monitor writes `/etc/fstab`.
- Direct `pkcheck` against a real `detent` process (uid 999): chrony `restart` yes; `reload-daemon` yes; `srv-data.mount` start yes; sshd `restart`, chrony `stop`, `-.mount` stop, `var-lib.mount` stop, `detent-update.service` start, `manage-unit-files` all `auth_admin` (exit 2, not granted).

**Faults found** (none fixed here; none is a seccomp, Landlock, capability, unit or polkit-rule change):
1. `doctor` `polkit-rule` is `warn` ("cannot read as this user"): on this host `/etc/polkit-1/rules.d` is `0750 root:polkitd`, so `detent` cannot open the installed rule. The check asks for something this layout forbids; the script needs `ok`. Proposed: when the rule cannot be read, `doctor` reports `ok` with a note, or the script accepts that one `warn` and compares the installed rule with the packaged file as root.
2. `GET /api/v1/services/<id>` answers 500 `ops-service-failed` in BOTH modes (also checked root-confined): `Engine::service_status` runs `systemctl show` in the worker; the worker's seccomp table has no `pipe2` (strace: `pipe2(...) = -1 EPERM` right after `stat("/usr/bin/systemctl")`). POST actions work because they go through the monitor and runner. Proposed: route the status read through privsep (a runner request) like the actions. A seccomp change is the owner's call; not made.
3. Script fault: `SUBJECT_PID=$!` after `runuser -u detent -- sleep 120 &` is the `runuser` parent, which stays uid 0, and polkit authorises root for everything. Proposed: `setpriv --reuid=detent --regid=detent --init-groups sleep 120 &` (checked in the scratch copy: all six refusals PASS).
4. Script fault: with `--verbose`, `api()` prints its log line to stdout, which the callers save as JSON; `jq` then fails (`parse error ... line 1, column 23`, exit 5). Proposed: send that line to stderr (checked in the scratch copy).
The script has no test; I did not change it in this commit.

**Capabilities** (`/proc/<pid>/status`, `getpcaps`), capability-user: monitor (pid 14067, uid 999) `CapInh/Prm/Eff/Bnd/Amb` all `000000000000000b`, `NoNewPrivs 1`, `Seccomp 2`, `cap_chown,cap_dac_override,cap_fowner=eip`; runner (child, uid 999) `CapInh/Prm/Eff/Amb` `0000000000000002`, `CapBnd` `000000000000000b`, `cap_dac_override=eip`; worker (child, uid 999) `CapInh/Prm/Eff/Amb` `0000000000000000`, `CapBnd` `000000000000000b`. Root-confined for comparison: monitor uid 0, `CapPrm/Eff/Bnd` `0xb`, `CapAmb` 0; runner uid 0, `CapPrm/Eff/Bnd` `0x1eb`, `CapAmb` `0xc0`; worker uid 999, all `0`. The acme process was not started (`tls.bootstrap` is not `acme`, no DNS provider), so its caps were not read; it uses the same `keep_only` path as the worker (unit-tested, not run on the host).

**`systemd-analyze security`** (systemd 261.3): root-confined **2.6**, capability-user **1.8**, live (`detent.service` loaded) and offline (`--offline=true --root=` on the packaged files) the same. Root-confined is above the 2.5 target as before (unit unchanged; newer `systemd-analyze` scores it higher).

Cleanup on the test host: `install.sh --uninstall`, binary, `/etc/detent`, `/run/detent`, scratch files and the run directory removed; polkit rule, drop-in and unit gone; `/etc/fstab` and `/etc/hosts` byte-identical; `/var/lib/detent` holds only `monitor.lock`; user `detent` kept; chrony active. `systemctl list-units --all` still shows one `detent.service not-found inactive` placeholder (no file, no process) until the next reboot. Two older run directories in the home directory of the test account are not mine and were left. Not verified: the acme process caps, a `capability-user` restart after reboot, and the script's other `FAIL` paths.

## 2026-10-10 - Login rotation kept the old session's subject

Security fix. `login` rotated a presented live session with `SessionStore::rotate`, which kept `old.session.subject`. A browser holding a session of user A that logged in as user B got a session whose subject was A, with `totp_satisfied` computed for B and B's `must_change_password` restriction on it: B's credentials gave A's session, a second factor checked for B was credited to A, and the audit record named the wrong user. `rotate` now takes the verified subject (`&verified.name`). Under the same lock that removes the presented entry, a subject that differs makes it return `None`; login then calls `create` for the verified user, so the new session carries B's own second-factor result, scopes and restriction, and a fresh absolute deadline. The old session of A is gone either way. For the same user nothing changes: the id and CSRF token rotate and `created` is kept. Tests, written first: `logging_in_as_another_user_never_reuses_the_presented_session` (`auth/routes.rs`, failed before the fix with subject `alice` instead of `bob`) and `rotation_for_another_subject_removes_the_session_and_hands_out_nothing` (`auth/session.rs`); `signing_in_again_invalidates_the_session_the_request_arrived_with` still covers the same-user path. This closes trap (3) of the 2026-10-09 password-policy entry. No seccomp, Landlock, capability or unit change. Gates (macOS): `cargo fmt --all --check`; clippy `--workspace --all-features --all-targets -D warnings`; `cargo test --workspace --all-features` 2570 passed; lint suppressions 110. Not run on Linux.

## 2026-10-09 - TM-G8 / TM-G7: password policy and `must_change_password`

**Policy.** `check_password` (`detent-web/src/auth/users.rs`) is the one rule: 12 to 128 characters, counted as Unicode scalar values, no composition rule. `detent setup`, `user add` and `user passwd` use it (`check_policy` in `webadmin.rs`), and so does the new web route. The check runs when a password is set, never when one is verified, so accounts stored with a shorter password keep signing in. Login refuses a submitted password over 128 characters before hashing, with the same generic `web-auth-invalid-credentials` as a wrong password; that refusal skips the Argon2 pass, as the earlier over-limit refusal already did, which is no oracle because no stored password can be that long. **Flag.** `must_change_password` is only set by `UserStore::create(.., true)`; no CLI command sets it yet, so only a hand-edited `users.json` or a later command can use it. A flagged login gets a `Session` with `must_change_password` (also in `SessionView`). `Caller` and so `WriteCaller` refuse that session with 403 `web-auth-password-change-required`; only `PendingCaller` is let through, and only `logout`, `session` and the new `POST /api/v1/auth/password` take it. The route needs `current_password` (checked with the full Argon2 verify, rate-limited with the login keys, audited as `PasswordChangeFailed`) and `new_password` (policy, and different from the current one). On success it sets the password, clears the flag, ends every session of the user, answers a new unrestricted session with a new cookie and CSRF token, and audits `PasswordChanged`. CSRF is the shared guard. The SPA (`RequireAuth`) shows `ChangePasswordPage` in place of all pages for a flagged session. New ids are in `en-US`, `de` and `ja` (the two are machine-drafted). `docs/openapi.json` and `schema.d.ts` are regenerated. **Not done / traps.** (1) `detent-i18n` `catalogue_locales_have_id_parity_with_en_us` fails on the base for nine `cli-totp-*` ids missing from `de` (not from this work). (2) Existing sessions of an account are not restricted when someone sets the flag later; only a new login is. (3) `SessionStore::rotate` keeps the old session's subject when a login arrives with a live cookie of another user; that looks wrong and is not changed here. (4) No breached-password check (ASVS 2.1.7). (5) `detent user passwd` still does not ask for the current password. (6) Not run on Linux or in a real browser; the form is tested only with `bun test`.

## 2026-10-09 - Track F: `[privilege] mode = "capability-user"` in code

Owner answer 2026-10-09 (DECISIONS.md): implement for v1; root-confined stays the default and does not change. One signed commit each. (1) `[privilege] mode` in `detent.toml`: typed `PrivilegeMode` (`root-confined` default, `capability-user`), unknown values and keys refused; `privsep::mode::check_mode` compares it with the real process. (2) `serve` refuses a mismatch before it forks (exit 3, `cli-serve-privilege-mode`): capability-user as root or without `CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER`, root-confined as a non-root process that holds capabilities. The process acts by its real euid and capability sets, so the unit stays the one source of who it is. (3) Found while reading the code: in capability-user mode the worker and the acme process are not root, made no uid change, and kept the unit's three capabilities (the bounding-set drop failed without `CAP_SETPCAP`, so the effective and permitted sets were never cleared). Now a child that is not root and holds capabilities clears its effective, permitted, inheritable and ambient sets (`keep_only`); the runner keeps only `CAP_DAC_OVERRIDE`. Root and unprivileged runs do not change. The bounding set of the worker and acme process keeps the three (no `CAP_SETPCAP`: adding it would push the unit's 1.8 score over the target), so their `serve-confinement` caps step reads as not fully applied. (4) polkit rule: `manage-units` only for the units the modules bind, with only their bindings' verbs (the old list missed `samba.service`, `networking.service`, `kea-dhcp6-server.service` and granted `smbd`/`nmb` and start/stop to all); `start`/`stop` of `.mount`/`.automount` except over `/`, `/etc`, `/usr`, `/boot`, `/var/lib/detent`, `/usr/local/bin` and ancestors; `reload-daemon`. No grant for the transient `detent-update.service`: systemd passes polkit the transient unit's name and verb (`method_start_transient_unit`, `bus_verify_manage_units_async_impl` with verb `start`), not its command or `User=`, so the grant would let the `detent` uid run any command as root; a web or MCP install is refused in this mode (owner question in DECISIONS.md: a root-owned `detent-update@.service` template). Checked in polkitd 126 with `pkcheck` in a local container: 15 of 15 cases as expected. (5) `install.sh`: the rule and drop-in only with `--mode capability-user` (a root-confined install removes them), a warning without a polkit daemon, the `[privilege]` next step; `--help` prints the whole header. (6) `detent doctor` (web builds): `privilege-mode`, and in capability-user mode `service-account`, `state-owner`, `backups-dir`, `polkit-rule`, `polkit-daemon`, `unit-capabilities` (`systemctl show`). New ids in en-US, de and ja (machine-drafted). (7) `scripts/capability-user-check.sh` for the test host. Drop-in: comment only. No seccomp table, Landlock policy or root-confined unit change. Tests: written first for (2), (3), (4), (5) and failing before (quoted in the commits); (3) passed as root in a local privileged aarch64 container (`a_capability_user_child_keeps_only_its_own_capabilities`), but its fork helper then moved to `spawn_acme` (no new `#[allow(unsafe_code)]`) and that final form is not run on Linux: the local Docker daemon stopped answering. Gates (macOS): `cargo fmt --all --check`; clippy `--workspace --all-features --all-targets -D warnings` (host and x86_64 musl); `cargo zigbuild -p detent -p detent-platform --all-features --all-targets --target x86_64-unknown-linux-musl`; `cargo test --workspace --all-features` 2556 passed; feature sets A, B, default build; shellcheck and shfmt clean; lint suppressions 110. `systemd-analyze security --offline` (fedora:latest container, before the comment-only drop-in change): capability-user 1.8; root-confined 2.6 with this `systemd-analyze` (unit unchanged; target 2.5). **Unproven until a test-host run:** the whole mode on a real host (unit start, `/etc` write, polkit restart and mount activation, `systemctl` as `detent` under `ProtectProc=invisible`, validators run as `detent` with `CAP_DAC_OVERRIDE`). **Residual:** the acme table allows `connect`, so a taken acme process can use the rule's grants over D-Bus; polkit cannot see which mount units detent started.

## 2026-10-09 - TM-G1: `detent user totp enable|disable`

Admin TOTP can now be turned on. `enable <name>` makes a secret (`TotpSecret::generate`), prints the `otpauth://totp/detent:<name>?...&algorithm=SHA1&digits=6&period=30` URI and the base32 key on stdout (never on stderr; under `--json` as a first object, then a result object without the key), reads a code from `/dev/tty` with echo off (one line of stdin when there is no terminal; never argv) and calls `UserStore::set_totp` only if the code verifies. The confirming code is then recorded with `note_totp_counter`, so it cannot be replayed at the next sign-in: the operator waits for the next 30 s code. `disable <name>` clears the secret after a `y`/`yes` answer; `--yes` skips the question; `--dryrun` does nothing and generates no secret. An unknown name is a usage error before any secret is made. Both refuse root like the other `user` commands. The key is stored where it already was: base32 in `users.json`, `0600` (asserted in a test); PENTEST 2.8.2 (encrypt at rest) stays open. New Fluent ids are in `locales/en-US/cli.ftl` only. **Not done:** (1) the login failure for a `totp_required` account with no key stays the generic 401: a distinct message after a correct password would tell an attacker that the password is right (`routes.rs` keeps one answer for every credential failure), so the hint is the README and this command instead. (2) Web UI enrolment. (3) No end-to-end HTTP login test of a CLI-enrolled account: the `detent` tests check that the stored secret verifies the next code through `UserStore::verify_password` and `TotpSecret::verify`; the HTTP path is covered by `an_enrolled_account_must_present_a_fresh_code` in `detent-web`. (4) Not run on Linux or on a real terminal: the `/dev/tty` branch (echo off, prompts) is untested; tests take the stdin path.

## 2026-10-09 - Track F: `de` and `ja` translations (machine-drafted)

`locales/de/` and `locales/ja/` hold `cli.ftl` (137 messages), `core.ftl` (256) and `web.ftl` (301), 694 per locale, the same ids and placeables as `en-US`. Every file starts with `# needs-review` (convention written into `docs/TRANSLATING.md`; a native reviewer removes the line per file). Both locales are in `CATALOGUE` (`crates/detent-i18n/src/lib.rs`) and in `AVAILABLE_LOCALES` (`web/src/i18n/index.tsx`), so `--locale`, `LC_ALL`/`LC_MESSAGES`/`LANG` and the web status-bar picker select them; `de-AT` negotiates to `de`. en-US behavior is unchanged. Checks extended: `bun run i18n:check` compares `de`/`ja` web.ftl to `en-US` (ids and placeables); `catalogue_locales_use_the_same_placeables_as_en_us` does the same for all three Rust files. `crates/detent` tests that assumed "only en-US is compiled in" now pass `Some("en-US")` or the shipped tags, so a developer shell with `LANG=de_DE` cannot change them. CI codespell skips `locales/de` and `locales/ja` (English dictionary flags German words). **Size.** `size-baseline.json` is not re-cut. The `web.ftl` files are compiled in only with the `web` feature (`detent-i18n/web`, enabled by `detent`'s `web`): only the web server and its API look those ids up, so the CLI-only build no longer carries them. Host (aarch64-apple-darwin) release builds, before the locales to after: CLI-only 3,188,128 B to 3,254,176 B (+66,048 B); with `web.ftl` always embedded it had been +132,096 B. The CLI row's 3% headroom is 68,152 B, so the margin is about 2 KB on the host; the CI numbers (aarch64-musl) can differ and this row is the one to watch. Default build 7,736,592 B to 7,885,216 B (+148,624 B; headroom 163,664 B). A `locales-extra` feature (de and ja only when set) was not added because the CLI-only row fits; add it if CI shows that row over its limit. Tests run in both states: `cargo test -p detent-i18n` and `cargo test -p detent-i18n --features web`. Not verified: wording by a native speaker, `ja` glyph rendering (the font subsets ship `latin` only, so Japanese uses the system fallback font), and the aarch64-musl numbers.

## 2026-10-09 - Track F: threat model and ASVS checklist written

Docs only; no code changed. `docs/THREAT_MODEL.md` (`0433a79`): STRIDE for 13 components, 98 threats (65 covered, 13 partial, 11 gap, 9 accepted), each with asset, attacker, control and the test that proves it; trust boundaries TB1–TB9; the BUGFIX §5 egress as a future model change. `docs/PENTEST_CHECKLIST.md` (`39502a8`): ASVS 4.0.3 L2, 246 rows: 172 Pass, 32 Gap, 1 Accepted risk, 41 N/A. Every cited test name was checked with `rg 'fn <name>'` and against the file named. New gaps not in BUGFIX before: no TOTP enrolment path (`set_totp` has no production caller); `WORKER` seccomp allows `socket` + `sendto`, so a taken worker can send UDP out without `connect` (inferred from the table, not demonstrated); CLI user and token changes and bad API credentials are not audited; the monitor logs no line per write; no command runs `FileAudit::verify`; `must_change_password` is never enforced; no password length minimum; a tag-push credential plus the security marker skips the update age gate. THREAT_MODEL §7 lists out-of-date statements in SECURITY_HARDENING, ARCHITECTURE and ADR-012 (not fixed here). Next: the owner accepts or schedules each gap; Track F stays open.

## 2026-10-09 - Track F: semver, geiger and mutants jobs in CI

Three jobs, one commit each. `core-semver` (`ci.yml`): `cargo semver-checks check-release -p detent-core --baseline-rev origin/main`, same tool pin (0.50.0) as `ffi-semver`; `detent-core` is `publish = false`, so it needs the git baseline. `unsafe-report` (`ci.yml`): `cargo geiger 0.13.0 --all-features` on the `detent` crate; `continue-on-error`, uploads `geiger-detent` and writes the totals to the step summary. `taiki-e/install-action` has no cargo-geiger manifest, so the job runs `cargo install --locked --features vendored-openssl`; cargo-geiger needs an absolute `--manifest-path`, so the step runs inside `crates/detent`, and it exits 1 whenever it prints scan warnings (104 locally), so the exit code is recorded, not enforced. `mutants.yml`: weekly (Sunday 04:41 UTC) and `workflow_dispatch`; `cargo-mutants 27.1.0`, `--all-features --timeout-multiplier 3`, `detent-core` (239 mutants) in one shard and `detent-update` (616) in three; exit codes 2 and 3 (missed, timeout) pass, others fail; uploads `mutants.out` for 30 days. All three new jobs use harden-runner in audit mode, like every other job in this repository; no workflow here has a measured egress list yet. Local proof (macOS, tools in a temporary root, since removed): semver-checks on `detent-core` passed (196 checks, no update required); geiger printed the tree and totals `258/899` functions in use; mutants on `align.rs` tested 42 mutants (36 caught, 2 missed, 3 unviable, 1 timeout). actionlint is clean on the changed files apart from the old-label and `ubuntu-26.04` noise and existing shellcheck notes. **Unproven until a CI run:** all three jobs on the Linux runner, the geiger build time, and the mutants run time against the 300-minute limit.

## 2026-10-09 - E16: fixes F1 to F3 proven on the test host

Build: commit `11e2716` with the workspace version set to `0.1.0` in a scratch worktree (never committed); x86_64 musl zigbuild `--features ui`; installed with `packaging/install.sh` (root-confined, shipped unit) on the Ubuntu x86_64 test host; `[listen] addr = "127.0.0.1:3333"`, `[update] min_age_days = 1` (owner-approved for test devices); admin from `detent setup`; a one-hour write token from `detent token create`. All items passed. (1) F3: before any check, `GET /api/v1/system/update` answered 404 `web-update-not-checked` in 0.045 s (the old 5 s wait is gone); no `update/` directory existed. (2) F2: `sudo detent update --check` printed `update available: v0.1.1`; `check.json` was `644 root:root`; the GET answered 200 `{"update_available":true,"current":"0.1.0","tag":"v0.1.1",...}` in 0.046 s, `current` is the running version. (3) F1: `v1.0.0;id` answered 400 `ops-update-tag-invalid`; `v0.1.0` and `v0.0.2` answered 409 `ops-update-not-newer`; no `detent-update` unit was loaded and the journal had no entry for it. (4) 202 path: `{"version":"v0.1.1"}` answered 202 in 0.046 s; the unit logged `installed v0.1.1; the binary it replaced is kept at /usr/local/bin/detent.prev`; `detent --version` was `detent 0.1.1`, `/healthz` 200, `NRestarts=0`, the binary SHA-256 `e9de9f26...` equals the v0.1.1 `SHA256SUMS` x86_64 musl line, and the unit was gone after. (5) After the install, `update/` was empty (`check.json` removed). The GET, now served by the v0.1.1 binary, answered 503 `web-update-check-failed` after 5.0 s: v0.1.1 predates F3 and still does a live check that the worker cannot make. This is the old behavior, not a fault of this change. (6) `bad.json` never existed. Cleanup: uninstalled, `detent.prev`, `/etc/detent`, `/run/detent` and the scratch files removed, no `detent` or `detent-update` unit file left (systemd still lists a not-found `detent.service` entry until the next boot), `/var/lib/detent` holds only `monitor.lock`, user `detent` kept. Not verified: the Dashboard text on the confined worker (API only), rollback through the web path, and a released build that contains F1 to F3 (none exists yet).

## 2026-10-09 - E16: three faults from the testhost run fixed

One signed commit each, test first. **F1** (`c5c0216`): `Engine::update_apply` checks the tag before the privsep call with `proto::check_update_tag` (release tag, then strictly newer than the running version; the monitor uses the same helper and still refuses). A bad tag is 400 `ops-update-tag-invalid`, a tag not newer is 409 `ops-update-not-newer` (was 500 `ops-privsep-failed`). **F2** (`175ae39`): `cache::write_atomic` sets `0644` on the temp file (unix), so `check.json` and `bad.json` are readable by the worker; a kept install (`Healthy`, `NotAService`) removes `check.json`. **F3** (`7caaef4`): the GET serves only the stamp (any age); no stamp is 404 `web-update-not-checked` at once. 404 keeps the response schema unchanged and the Dashboard already shows the error id in its amber banner; a 200 with a new field would need a new schema and UI. `current` is the running version (`CARGO_PKG_VERSION`); `update_available` is the stamp's offer, its tag newer than the running version, and not in `bad.json`. Removed as unused in production: `update_report`, `guarded_live_check`, `FAILED_CHECK_BACKOFF`, `update_check_failed`, the id `web-update-check-failed`, `AppState::update_check`, their tests; `SECURITY_HARDENING` row and `API.md` updated. No seccomp, Landlock, capability or unit-file change. macOS checks: fmt, clippy, `cargo test --workspace --all-features`, web lint, typecheck, test (481), i18n:check, api:check, feature sets A, B and default; lint suppressions 110. **Unproven until an testhost run:** the 400/409 answers and the unchanged 202 path on the real host; `check.json` mode `0644` and its removal after a web install under the packaged unit; the 404 and the Dashboard text on the confined worker. Note: without a stamp the Dashboard shows "no update check has run" until `sudo detent update --check` runs (no timer ships in the package; the message says to run it).

## 2026-10-09 - E16 follow-up: the monitor loses the binary-directory write rule and `linkat`

Owner answer 2026-10-08 (DECISIONS.md E16): remove both. `eb1b959`: `Policy::monitor` no longer adds the directory of the running binary to the Landlock write set. `e828996`: `linkat` leaves `MONITOR` and `SYSCALL_NUMBERS`; no table lists it. Both grants served only the monitor's retired binary swap. Checked: no monitor code path links a file (`fs::atomic` and the monitor use `openat`, `renameat`, `unlinkat`; `tempfile::Builder::tempfile_in` creates with `O_EXCL`, and the monitor never calls `persist`); `std::fs::hard_link` and `persist` exist only in `detent-update` (`install::swap`, the cache and stamp writers), which runs in the CLI `detent update` and the worker, not in the monitor; `scripts/` and the unit file name neither. `detent update` runs in the transient unit that `StartUpdate` starts, unconfined, so it does not need the Landlock rule. `protected_paths` in `privsep/mounts.rs` still uses the binary directory to refuse mounts over it: that is not a Landlock grant and stays. New tests: `no_policy_grants_a_write_on_the_binary_directory` (`sandbox/mod.rs`), `no_table_allows_linkat` (`sandbox/seccomp.rs`); `an_empty_allowlist_still_yields_a_policy_rooted_at_the_state_root` no longer expects the binary directory. Both new tests failed before the change (`Monitor allows linkat`; `"…/target/debug/deps" is writable`). Unproven until CI or testhost: the root `enforce_mode_*` tests under the narrower policy.

## 2026-10-08 - E16 proven on testhost: web install through `systemd-run`

Start build: HEAD `6043d54` with the workspace version set to `0.1.0` in a scratch worktree (never committed), x86_64 musl zigbuild `--features ui`, installed with `packaging/install.sh` (root-confined, shipped unit), `[listen] addr = "127.0.0.1:3333"`, `[update] min_age_days = 1` (owner-approved for test devices), a write token from `detent token create`. Proven: (1) the runner starts `detent-update.service` under the packaged unit: `ExecStart=/usr/local/bin/detent update --tag v0.1.1`, `User=` root, no sandbox error. (2) `POST /api/v1/system/update {"version":"v0.1.1"}` → 202 `{"version":"v0.1.1"}` in 54 ms; the unit logged `installed v0.1.1; the binary it replaced is kept at /usr/local/bin/detent.prev` 4 s later; `detent.service` restarted (`NRestarts=0`, active), `/healthz` 200, `detent --version` = `detent 0.1.1`, SHA-256 `e9de9f26…` equal to the release `SHA256SUMS`; the unit is gone after (`--collect`). (3) A second POST 80 ms after the first → 409 `ops-update-running`; with a blocker unit (`systemd-run --unit=detent-update --collect /bin/sleep 60`) the POST → 409 and the blocker keeps its argv. systemd 261 stderr for the duplicate: `Failed to start transient service unit: Unit detent-update.service was already loaded or has a fragment file.` (exit 1). Faults found, not fixed: (4) `GET /api/v1/system/update` answers 503 `web-update-check-failed` on the confined host whenever the worker cannot read `update/check.json`. Cause 1: the live check runs in the worker, and `WORKER` (seccomp) has no `connect`, `poll` or `recvmsg`; strace shows musl's resolver `poll` → `EPERM` (seccomp table change, owner decision). Cause 2: `sudo detent update --check` writes `check.json` `0600 root:root` (`tempfile` default in `cache::write_atomic`; its doc says `0644`-alike), so the worker cannot read it; with the file set to `0644` by hand the GET answered 200. Also: the stamp is not cleared after an install, so the GET still said `current 0.1.0`, `update_available: true` for `v0.1.1` after the install. (5) A bad tag (`v1.0.0;id`, `../x`, `v0.1.1+meta`) and a tag not newer (`v0.1.0`, `v0.0.2`) are refused and start no unit, but the answer is 500 `ops-privsep-failed`, not a 4xx: the monitor answers `ProtoError::Io`, which the engine maps to `ops-privsep-failed`. On stop: `the web server did not stop cleanly: privsep channel failed` (unit result success). testhost after: detent uninstalled, `/etc/detent` and `detent.prev` removed, no `detent-update` unit, `/var/lib/detent` holds only `monitor.lock` (root:root 0755); user `detent` kept.

## 2026-10-08 - E15: flaky coverage merge fixed at its cause

`0f46c0a`. Run 37590569498 attempt 1 failed at `cargo llvm-cov report` with `detent-6056-9836909355392981305_0.profraw: invalid instrumentation profile data (file header is corrupt)`. Cause: a test killed an instrumented child while it wrote its profile. The pid and the hash say which process: pid 6056 is lower than pid 7337 (the `detent_platform` unit-test binary, started 08:00:35), so it ran before the root sandbox step; the hash differs from the `detent` unit-test binary (pid 5446), so it is the spawned `detent` binary, which only `tests/binary.rs` starts. `mcp_stdio_answers_initialize` closed the child's stdin (the thread drops it after one line) and then `child.kill()` on the reply; the child exits on EOF and writes its profile at exit. The `%p` in `LLVM_PROFILE_FILE` is fixed at start, so a forked child writes the parent's file, merged under `fcntl` locks; that is safe unless a writer dies mid-write. Fix: wait for the exit with a 10 s deadline (kill only then) and assert exit 0 (before the fix this assertion failed 40 of 40 on macOS with `unix_wait_status(9)`; after, 40 of 40 pass). Evidence on testhost (x86_64 musl, `-C instrument-coverage --cfg coverage`, zigbuild; no local Linux repro on macOS): the same two CI lines from `llvm-profdata merge` on a profile truncated by SIGKILL; the test's exact steps against the instrumented `detent mcp`: kill after reply left 1 truncated profile in 900 runs (the rest: no file), wait left 300 of 300 good. Checked and not the cause: the 28 root `sandbox::linux::tests` run 100 times, then 300 times under CPU load, wrote one valid profile each time; every confined child leaves with `exit_immediately_unflushed` and writes nothing. Same race, not observed: `crash_during_write_leaves_original_intact` (`fs_atomic.rs`) SIGKILLs an instrumented child at 1 to 20 ms; 300 kills on testhost left no bad file, so it is left as is. No seccomp, Landlock, capability or unit-file change. Checks (macOS): `cargo fmt --all --check`, clippy `--workspace --all-features --all-targets -D warnings`, `cargo test --workspace --all-features` 2522 passed; lint suppressions 110 before and after. **Unproven until a CI run:** that the coverage job no longer fails on a corrupt profile (the failure was one in many runs).

## 2026-10-07 - E16: web and MCP install start the CLI updater in a transient unit

Owner answer 2026-10-07 (DECISIONS.md E16): route (a). `e3a6c49`: `detent update --tag <tag>` installs exactly that release; `detent_update::update::prepare` takes `tag: Option<&str>`, and `select_tag` judges the one release with `policy::select` (offered for this build, not in `bad.json`, past `[update] min_age_days`, newer unless `--allow-downgrade`): `NotOffered`, `Rejected`, `NotNewer` or the policy error; `--tag` conflicts with `--check` and `--force`; no prompt, so no non-interactive flag. `d5703b1`: appended `Request::StartUpdate {tag}`, `Response::UpdateStarted {detail}`, `ProtoError::UpdateRunning` (discriminants 17, 17, 13; `PROTO_VERSION` stays 2). Tag rule `proto::is_release_tag`: `v` + semver, optional pre-release, no build metadata, at most 64 bytes, only `[0-9A-Za-z.-]` (no space, `/`, `..`, leading `-`, shell metacharacters). The monitor checks it and refuses a tag not newer than the running version, then asks the runner (`RunnerRequest::StartUpdate`), which checks the tag again; `ServiceControlAdapter::start_update` takes the binary from its own `current_exe` (a ` (deleted)` suffix removed; must be absolute), never from the socket; `SystemdManager::start_update` runs `/usr/bin/systemd-run --unit=detent-update --collect <binary> update --tag <tag>` (`update_unit_args`, 30 s). `--collect` was added to the owner's argv: without it a failed (for example refused) update keeps `detent-update.service` loaded and blocks every later start. stderr naming `detent-update.service` and "already" maps to `UpdateRunning`; other init systems answer `Unsupported` with a note; a build without `update` answers `Unsupported`. In-process `detent mcp` goes through the same request (its monitor thread uses the adapter directly). `d67aa32`: `UpdateApply` sends `StartUpdate`; `OpOutcome::UpdateStarted`; HTTP 202 `UpdateStartedView {version}`, 409 `ops-update-running`, 500 `ops-unsupported`; OpenAPI and `schema.d.ts` regenerated; Dashboard confirm and banner (`dashboard-update-started`), `useApplyUpdate` doc and the MCP tool description say the update starts in the background, the service restarts if it installs and it rolls back if not healthy. Removed as dead: `OpsEngine::set_state_root`, `is_staged_name`. `6e6f1cb`: the monitor answers `StageBegin`, `StageUpdate`, `ReplaceBinary` with `Unsupported`; the C1-b stage, the verifier call, the swap and their tests are gone (about 1 900 lines); `detent-platform` no longer links `detent-update`. Not changed (hard stop): the monitor's Landlock rule for the binary directory and the `MONITOR` row `linkat` are now unused (comments say so; owner question in DECISIONS.md). No seccomp table, Landlock, capability or unit-file change. If the service restart ends the worker before it answers, the web gets an error while the update goes on in the unit; in practice the runner answers when the unit starts and the download comes first. macOS: workspace tests 2504 passed, 6 ignored; clippy (all features; no default features for detent-platform and detent-ops; x86_64 musl via cargo-zigbuild) clean; feature sets A, B, default build; web lint, typecheck, test (481), i18n:check, api:check clean; coverage (macOS, CI-shaped run) all floors met: detent-ops 100%, detent-platform 96.10%, detent-web 97.82%, detent 95.41%; lint suppressions 110. **Unproven until a Linux/testhost run:** `systemd-run` from the runner under the packaged unit (D1 proved `systemctl start` there), the duplicate-unit stderr text, and a full web install (download, restart, `/healthz`, rollback). Open: capability-user mode needs a polkit rule to start the unit (Phase 12, with the D1 mount rule); `GET /api/v1/system/update` 503 without `update/check.json` (inferred, not seen).

## 2026-10-07 - C1-b: update bytes cross the privsep socket

Owner answer 2026-10-06 (DECISIONS.md): chunked transfer now. `7e53356`: the worker no longer gives the monitor a path. Appended `Request::StageBegin {tag, len, sha256, bundle}`, `Request::StageUpdate {offset, chunk}`, `Response::Staged {received}` (discriminants 15, 16, 16; `PROTO_VERSION` stays 2: appended variants only; `ReplaceBinary` keeps its fields and refuses without a stage). Limits in `proto.rs`: image 64 MiB (`MAX_UPDATE_BYTES`, five times the 12 MiB build budget), chunk 512 KiB, bundle 256 KiB. The monitor keeps one stage, `<staging>/update.stage` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`, `ensure_staging_dir`); chunks in order, no gap or overlap, not past the declared length; any refusal discards the stage; a new begin, `Shutdown` and every end of `serve` discard it; a start with the state lock removes a leftover (without the lock it is left alone). `ReplaceBinary` needs a complete stage with the same tag, length and digest, reads it back with `read_staged_verified`, verifies the bundle from the stage (C1-c), and keeps the downgrade check (C1-e, now also at begin). Removed: `materialize_staged`, `open_staged_input`, `staged_input_path`, `STAGED_DIR`, `read_bounded_file` and their tests. Engine: `UpdateApply` reads the worker's own `<state_root>/update/staged/<tag>` and `<tag>.sigstore.json` and sends them with `Client::stage_update`; a missing bundle is `ops-unsupported`. No seccomp, capability or unit-file change (`openat`, `write`, `fsync`, `unlinkat` are in `MONITOR`). Failed first: `replace_binary_never_reads_the_worker_staged_directory` (the old monitor answered `Replaced`). macOS: workspace tests 2522 passed; clippy (all features, no default features for detent-platform and detent-ops, x86_64 musl zigbuild) clean; lint suppressions 110; coverage lines detent-platform 94.85% (before 94.67%), detent-ops 99.77% (engine.rs and op.rs 100%; the 6 lines in `audit.rs` were uncovered before). **Unproven until a Linux run:** `enforce_mode_monitor_swaps_a_verified_release` and `enforce_mode_monitor_removes_the_stage_of_a_refused_release` (root; the stage under the real Landlock and seccomp). Found, not fixed: nothing in production writes `<state_root>/update/staged`; only tests plant it, so the web and MCP `UpdateApply` can install only what an operator put there.

## 2026-10-07 - D1 mounts proven on testhost; three pre-existing faults fixed

`scripts/mounts-activation-check.sh` passes on testhost (systemd 261) with the packaged unit and `[mounts] activate_new_entries = true`: unit names equal `systemd-escape`; tmpfs entry mounted, `x-systemd.automount` entry gives an active `.automount`, `noauto` not started; rollback restores `/etc/fstab`, stops only the started units, earlier mounts untouched; confirm keeps the mount; NFS to an unreachable server is reported `pending` in 10 s; flag off mounts nothing. The run found three faults that the Track C A2 run (chrony only) could not see: (1) the validator candidate was written in read-only `/etc` (`38c541a`, staging fallback); (2) the atomic writer could not write any `/etc/<file>` target under the unit — `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/exports` (`41e1832`, in-place `O_TRUNC` write with a write-in-progress marker restored at start; no seccomp change); (3) the monitor refused every `x-systemd.*` fstab option, including the automount hint the module recommends (owner decision 2026-10-07: allow `automount`, `idle-timeout`, `mount-timeout`, `device-timeout`, `rw-only`; refuse the rest without case). Also: `MOUNT_WAIT` 30 s equalled the request timeout, so an NFS apply answered 408; now 10 s. Not yet run on a real host: hosts/resolver/nfs applies under the unit (same write path as fstab, now proven), crash recovery of an in-place write. testhost after: detent uninstalled, `/etc/fstab` original, no test units, `/var/lib/detent` holds only `monitor.lock`; user `detent` kept.

## 2026-10-06 - Writes to /etc/<file> under the packaged unit: in-place fallback

Found by the D1 testhost run, pre-existing: `ProtectSystem=strict` with `ReadWritePaths=/etc/fstab` (the file) makes `/etc` read-only, so `write_atomic`'s temp file beside the target gave EROFS and every apply to `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/exports` failed `ops-privsep-failed`. Owner decision: in-place write plus recovery. `fs::atomic`: `WriteRequest::in_place` (`InPlace::{Never, Marker(path), Guarded}`, default `Never`); only on EROFS/EACCES at temp creation, only for an existing regular file with a backup, the monitor's writes write `InPlaceMarker` (`O_EXCL`, fsync; target, backup, previous and new digest), open the target `O_WRONLY|O_TRUNC|O_NOFOLLOW`, check device and inode with `fstat`, write, fsync, remove the marker. `O_TRUNC` instead of `ftruncate` (not in `MONITOR`, owner chose no table change; seccomp has no argument filters). Every monitor write and restore (WriteTarget, Restore, all rollback paths, commit recovery) passes the marker; `recover_pending` first runs `recover_in_place`: new or previous digest → marker removed; anything else → backup restored (`InPlace::Guarded`, so a crash during recovery repeats it); a marker naming no allow-listed file target or a backup outside its backup directory is removed with nothing touched; a failed restore keeps the marker. Tests run unprivileged on macOS (0555 directories); no root `enforce_mode_*` test added. **Unproven until the testhost rerun:** the in-place write and rollback under the real unit (EROFS, Landlock, seccomp with `O_TRUNC`), and recovery after a real crash.

## 2026-10-06 - Track C A5 regression: candidate in a read-only target directory

Found by the D1 testhost run: under the packaged unit every `mounts` apply failed `ops-check-failed`, because the validator candidate is created beside the target (`/etc`), which `ProtectSystem=strict` keeps read-only (`ReadWritePaths=/etc/fstab` names the file); the same for any target file directly in `/etc`. Fix: one monitor helper (`create_module_candidate`) for the write path and `RunCheck`: trusted target directory first, monitor staging when that fails with EROFS or EACCES; an untrusted directory is still refused. The runner looks for the candidate name in the target directory, then in staging (both its own paths, same prefix and trust rules). Tests: `run_check_falls_back_to_staging_when_the_target_directory_is_not_writable`, `run_check_trusts_a_root_owned_target_directory` (now runs the check from staging), `the_runner_finds_a_candidate_in_staging_when_the_target_directory_lacks_it`. Proven only by unit tests (macOS, unprivileged); the testhost rerun of `scripts/mounts-activation-check.sh` is the live proof. Residual: a validator with an AppArmor profile whose target sits directly in `/etc` would meet the A5 denial in staging.

## 2026-10-06 - Track D 1: mount activation after an fstab apply

Owner route (DECISIONS.md): systemd starts the units; no `CAP_SYS_ADMIN`, seccomp, capability or unit-file change (the monitor's Landlock forbids `mount(2)`, and the unit's private mount namespace would hide a mount). `666572d` `ModuleDescriptor::added_mounts` (pure hook). `077b9a7` mounts lists the units of added or spec/fstype-changed entries (no remount on option-only changes; noauto and swap skipped; `x-systemd.automount` gives the `.automount` unit; fstab octal escapes decoded, `systemd-escape --path` naming). `2b02464` `[mounts] activate_new_entries` (default false); `serve` loads `detent.toml` before the allow-list, so the monitor and the runner have it at startup; `serve --dryrun` says when it is on. `3c94f0a` `ServiceManager::{mount_unit_states,start_mount_units,stop_mount_units}`: one `systemctl start -- <units>` bounded by `MOUNT_WAIT` (30 s), then `ActiveState` per unit; names validated first; other init systems Unsupported. `850119d` runner `StartAddedMounts{target}` / `StopStartedMounts` / `ForgetStartedMounts` (`privsep::mounts`): units worked out from the target and its newest backup, protected mount points refused (`/` and ancestors of `/etc`, `/usr`, `/boot`, the state root, the binary dir), only inactive units started, recorded first in `/run/detent/started-mounts.json` (the monitor and the worker cannot write there); stop only while the target has the recorded digest. `8b023bb` monitor answers `Request::Mount` with the appended `Response::Mounted`; every rollback path stops the recorded units before the restore (failure logged, rollback goes on); confirm forgets. `a31754d` `ApplyReport.mounts` (`MountsReport`); a mount failure never fails the apply; OpenAPI and web types regenerated. `ffe75a0` CLI lines (`792c4dc`: literal Fluent ids, which the catalogue test needs), `a137645` `doctor` row, `2c9a385` web banner (`MountResults`). `15c9fc4` `scripts/mounts-activation-check.sh` (testhost; `--dryrun`, `--verbose`, `--escape-only`, `--nfs`, `--expect-off`). Implemented directly, not delegated. **Unproven until the testhost run:** the unit names against real `systemd-escape`; that the runner's `systemctl start`/`stop` work under the packaged unit; the tmpfs, automount and unreachable-NFS behaviour; the rollback stopping only the started units; the `/run/detent` record directory passing the trust check. Open: Phase 12 polkit rule for `.mount`/`.automount` in capability-user mode.

## 2026-10-06 - Track E 8-14 and Track D 1 (daemon-reload)

E8 `9990fc4`: `run_update` driven to the network by a test. E9 `d677510`: the build-signer extension (1.9) is a DER `UTF8String`; the raw compare never matched; decoded now, the 1.8 issuer check too. E10: `rebuild-verify.yml` never compared the rebuild (it hashed only the downloaded asset); now the published asset and the rebuilt binary must equal `SHA256SUMS`, all four targets, no cargo cache, latest release only, pinned attestation; run 37422355130 reproduced all four `v0.1.1` targets. E11 `20c5980`: macOS CI job runs harden-runner (audit). E12 `87112a3`, `334aaaa`: `update --check` names a held release (`held`: `too_young` / `rejected`). E14 `59a5ec6`, `edac057`: hidden `detent verify-bundle`; the publish job gates each updater bundle with the built x86_64 musl binary (checked locally on the real `v0.1.1` binary and bundle; the CI step runs first on the next tag). D1 (daemon-reload half) `f3d5c14`…`bcccd2b` (Opus implementor, reviewed): `ModuleDescriptor::reload_unit_files` (mounts only), `Request::ReloadUnitFiles` → runner → `systemctl daemon-reload` after an apply and after every commit-confirm rollback path; a failed reload fails the apply. No seccomp or capability change. Not yet run on a real systemd host. Owner decisions (DECISIONS.md): H5 fail closed, M5 read scope, C1-b chunked StageUpdate now, D1 mount behind a config flag.

## 2026-10-06 - v0.1.1: first production Rekor v2 release

`v0.1.1` (`01d09fe`, signed tag) released by run 37419947623: 8 builds, the reproducibility gate, SBOM, `actions/attest` (GitHub store, Rekor v1; `gh attestation verify` passes) and, new, the cosign Rekor v2 updater bundles. All four `detent-<triple>.sigstore.json` are `hashedrekord` 0.0.2 entries in `log2025-1` (log id `zxGZFVvd…`) with one RFC 3161 timestamp; the pre-publish gate (`cosign verify-blob-attestation`) passed; `SHA256SUMS` matches every asset. The x86_64 musl bundle is now a fixture: `real_rekor_v2_bundle_verifies` passes through the public `verify` with the embedded production trust root (log2025-1 key, TSA, CT key) and our pinned identity; another tag gives `IdentityMismatch`, another digest `DigestMismatch`. Devices on `v0.1.0` or older cannot verify these bundles (owner decision: reinstall). Also in this release: `detent update` reads `[update] min_age_days`, SCT signatures are verified, Rekor v2 support. E8 (`9990fc4`): `run_update` is driven up to the network by a test.

## 2026-10-05 - Release bundles move to Rekor v2 (cosign)

Owner decision: the updater asset `detent-<triple>.sigstore.json` becomes a Rekor v2 bundle in the next release, at once; devices on `v0.1.0` or older (Rekor v1 only) need a manual reinstall. `6121291`: `.github/sigstore/signing-config-rekor-v2.json`, root-signing `5888f35` `signing_config_rekor_v2.v0.2.json` (sha256 `0f5f3855…`) with the Rekor v1 log removed. `0228efa`: the publish job installs cosign v3.1.3 (`sigstore/cosign-installer` v4.1.2 `6f9f1778…`, published 2026-05-07; cosign v3.1.3 published 2026-08-06), signs each binary with `cosign attest-blob --signing-config … --bundle …`, and a gate step checks every bundle (`hashedrekord` 0.0.2, an RFC 3161 timestamp, one subject, `cosign verify-blob-attestation` for this workflow and tag) before `gh release create`; egress gains `log2025-1.rekor.sigstore.dev` and `tuf-repo-cdn.sigstore.dev` and loses `tuf-rekor-cdn.sigstore.dev` (E13). `892d145`: cosign `--predicate` writes an in-toto Statement/v0.1, which `bundle.rs` refuses, so the job builds a v1 statement with jq (the binary as the one subject, the `actions/attest` SLSA predicate) and passes `--statement`. `actions/attest` stays (GitHub's attestation store, `gh attestation verify`, `rebuild-verify.yml`). Checked: actionlint (only the known `ubuntu-26.04` label warnings), shellcheck on the two new run blocks, yq parse; zizmor is not installed. **Unproven until the next tag:** cosign-installer and cosign under egress `block` (endpoints not listed may be needed); cosign keyless signing with the GitHub OIDC token; that log2025-1 and the TSA accept the entries and cosign writes `hashedrekord` 0.0.2 with a timestamp; that `verify-blob-attestation` passes; and that the updater verifies a production Rekor v2 bundle (only staging material is proven). Follow-up: capture that bundle as a fixture (BUGFIX E7).

## 2026-10-05 - M3 acceptance passed on testhost

`detent update` ignored `[update] min_age_days` and always used 2 days (the web check read it); fixed with `update_policy` (test `update_takes_min_age_days_from_the_config`, failed first with E0425). The owner allowed a 1-day gate on the test device. Start build `v0.0.2` (branch `m3/v0.0.2`: the fix plus the version, never on `main`, release marked pre-release) installed on testhost from the release (digest and attestation checked), packaged unit, `[update] min_age_days = 1`. Rollback: with `v0.1.1-test` briefly not pre-release, `sudo detent update` installed it, `serve` exited 1 in a restart loop, and after 30 s: `rolled back: the restarted service was not healthy within 30s`; `v0.0.2` back, `/healthz` 200, `bad.json` = `["v0.1.1-test"]`; `v0.1.1-test` is pre-release again. Update: `installed v0.1.0; the binary it replaced is kept at /usr/local/bin/detent.prev`, binary SHA-256 equal to the release `SHA256SUMS` (`872cb926…`), service active, `/healthz` ok, `update --check` → no update. The order differs from PLAN (rollback ran from `v0.0.2`, not `v0.1.0`) because the `v0.1.0` CLI has the 2-day gate; the capability is the same. testhost after: unit, binary, `/etc/detent`, test state removed; `/var/lib/detent` holds only `monitor.lock`; user `detent` kept (to be removed later). Open for the owner: immutable releases, rulesets.

## 2026-10-04 - First releases: v0.0.1-rc.2, v0.1.0; M3 started

Released from `main` with signed tags: `v0.0.1-rc.2` (`6f07f0d`) and `v0.1.0` (`8b70304`). Each: 8 builds, the two-build gate (all four targets equal), SBOM, attestations, publish under egress `block`; `SHA256SUMS` matches every asset and `gh attestation verify --signer-workflow …/release.yml --source-ref refs/tags/<tag>` passes for all four binaries. `gh release verify` finds no release attestation until immutable releases are on. Found and fixed on the way: `release.yml` now refuses a tag that differs from the crate version (`d5d8ae4`; a `v0.1.0` tag on a `0.0.1` tree makes a binary that offers itself again); `gh release create` needs `--repo` (no checkout; `v0.0.1-rc` stopped there, `85657f9`, so that tag has no release); the update fixtures were minted for `v0.0.2` and the real monitor refused them as a downgrade once the crate passed it, now `v99.0.0` (`1ab5672`, bugfix-high implementor, reviewed). R1 (`8b70304`): the real `v0.0.1-rc.2` bundle verifies with the embedded trust root (`real_attest_bundle_verifies`; another tag gives `IdentityMismatch`, another digest `DigestMismatch`).

M3: `v0.1.1-test` (branch `m3/broken-v0.1.1-test`, `serve` exits 1, `--self-test` passes) is published and marked pre-release. testhost runs the released `v0.0.1-rc.2` x86_64 musl binary under the packaged unit (`/healthz` ok); `update --check` holds `v0.1.0` for the 2-day age gate. Remaining steps and dates: BUGFIX Track E 5.

## 2026-10-04 - Track E: E1, B3, E3, E4

E4 (`8a99a38`, `d77ddda`): the Dashboard has an install control for an available update (write session only), with a confirm dialog that names the restart; web coverage 100%. E1 (`41096a1`): `release.yml` publishes the `actions/attest` bundle as `detent-<triple>.sigstore.json`; cosign removed. B3 (`26beff9`, `e7bd3ba`, `d5fff99`): real public-good Fulcio intermediate and root and the Rekor key from `trusted_root.json` (root-signing `5888f35`, digest in `TRUST_MANIFEST`; TUF signatures not verified, the TUF CDN target digest matched); the verifier accepts P-384 chain signatures (`real_fulcio_leaf_chains_to_the_embedded_roots`). E3: macOS targets on macOS runners (`22ded64`), two-build SHA-256 gate (`a047ad8`), harden-runner egress `block` on the Linux jobs (`f66ea6f`, macOS legs audit only).

Release dry runs found three faults: harden-runner takes a space-separated `allowed-endpoints` list, and a `|` list allowed none of the entries (`054439a`; my first theory, wildcard order in `f86c7ea`, was wrong); jq read `.bom-ref` as `.bom - ref` (`ad0542b`); the cargo cache kept a mimalloc object with an older commit's `__TIME__`, so the macOS builds differed (`b1f7a05`, no cache in release builds). Dry run 37174273098 at `b1f7a05`: 8 builds, SBOM and the gate green; all four targets reproduce. Open (BUGFIX Track E 1, 5–11): the first tag, SCTs, Rekor v2, `run_update` coverage, the 1.9 extension compare, macOS in `rebuild-verify.yml`.

## 2026-10-03 - Track C A4 and A3

A4 (M1): under the packaged unit the worker (uid 999) had `CapBnd` 0x1eb while its confinement said caps `Applied`. `drop_and_confine` (`spawn.rs`) now empties the bounding set while still root, before `setgroups`/`setgid`/`setuid` (worker and acme keep no capability; a refusal is ignored and reported). `drop_capabilities` reports `Applied` for an already unprivileged process only when the bounding set holds nothing beyond `retained_caps`, else `Unavailable` naming the leftovers (pure `already_unprivileged`). Tests: `an_unprivileged_process_is_applied_only_with_an_empty_bounding_set`, `enforce_mode_worker_drops_the_bounding_set_before_its_uid_change` (root: real `spawn_pair` to `detent`, `CapBnd` 0, `Applied`); failed before with `bounding set not empty: Some(1ffffffffff)`. testhost x86_64 musl as root: these, `capability_bounding_set_shrinks_to_the_policy_set`, `caps_that_do_not_drop_are_fatal_only_when_required`, `spawn_pair_drops_to_the_worker_account_when_root` pass; `enforce_mode_*` 19/19. Implementor: bugfix-high (Sonnet), reviewed.

A3 (negative checks, Sonnet agent in a separate worktree, macOS; M1 by hand): with each fix removed by a minimal edit, its pinning test fails, and passes again after restore: C1-a (`read_staged_verified_refuses_a_hard_linked_image`), C1-c (verify call and embedded-root fallback), H1 (`serve_locked`, `report_recovery`, one-shot recovery, CLI commit-confirm refusal), H2 (arming undo, service-failure discard), H12, M11 (bind table, origin validation), L-PLAT6 (exit-zero half), L-PLAT7, L-BIN16 (both child aborts), M1 (`caps_verdict` → `Ok`: `panicked … Ok(())`). Vacuous: removing the `report_recovery` call in `run_monitor`, or the `discard_commit` in `apply`'s no-backup branch, fails no test (A3-a, A3-b).

## 2026-10-01 - Track C A2-b: `setup`, `user` and `token` refuse root

As root these commands exit 3 (`Exit::Privilege`) before they open the state root or read a password, and print `cli-state-command-as-root` with `sudo -u detent detent <command>` (`run.rs`: `run` reads `is_root()` and calls `run_as`, so tests inject the euid; `--help` still works; `--dryrun` is refused too, because it would predict a refusal). `install.sh`, `packaging/README.md` and `README.md` show `sudo -u detent detent setup`. `binary.rs` tests that mint a token or run `setup` check the refusal when the suite runs as root and then mint through `TokenStore` (new dev-dependency on the workspace crate `detent-web`; `Cargo.lock` unchanged). Test `state_commands_are_refused_as_root_and_touch_nothing`. testhost (x86_64 musl release): `sudo detent setup` and `token list` exit 3 and write nothing; `runuser -u detent -- detent setup` exits 0, `state/` 700 and `users.json` 600, both `detent:detent`. Implementor: Opus subagent, reviewed. Track C A2 is done.

## 2026-10-01 - Track C A2: the shipped unit runs with `NoNewPrivileges=yes`

Transient units on testhost (`systemd-run`, systemd 261.2-1ubuntu2) showed that `NoNewPrivileges=yes` alone keeps `CAP_SETUID`; with any seccomp-based directive added (`SystemCallFilter`, `MemoryDenyWriteExecute`, `RestrictNamespaces`, `RestrictAddressFamilies`, `SystemCallArchitectures`, `PrivateDevices`, `ProtectKernelTunables`) the service gets `CapPrm` 0x16b (no `CAP_SETUID`) and `setresuid(999)` fails; `SecureBits=keep-caps` does not help; `AmbientCapabilities=CAP_SETUID CAP_SETGID` does. The unit now has that line (test `the_unit_keeps_setuid_for_the_worker_drop`). A2 rerun with the shipped unit and no drop-in: all steps pass. Capabilities while serving: monitor uid 0 Prm/Eff/Bnd 0xb (CHOWN, DAC_OVERRIDE, FOWNER), Amb 0; worker uid 999 Prm/Eff 0, Amb 0, Bnd 0x1eb (A4); runner uid 0 0x1eb, Amb 0xc0 (unconfined by design). testhost cleaned as before.

## 2026-09-30 - Track C A2: packaged `serve` end to end on testhost

`packaging/install.sh` (root-confined), `/etc/detent/detent.toml` with `[listen] addr = "127.0.0.1:3333"` (not the 0.0.0.0 default), admin via `runuser -u detent -- detent setup`. With a test-only drop-in `NoNewPrivileges=no` (§4 A2-a) the whole flow passes: HTTPS login 200 and CSRF token; chrony `plan` 200, check ran and passed (A5, AppArmor enforcing); `apply` with `service_action: restart`, `confirm_secs: 20` → 200, file changed, chrony restarted and active, one pending commit; after expiry the monitor logged `commit-confirm expired; rolled back`, the file is byte-identical to the original, chrony active; `systemctl stop` → `Result=success`, exit 0; uninstall. Failures found and fixed, one commit each with a test in `crates/detent/tests/packaging.rs` (new): module `ReadWritePaths` without `-` stopped the unit on Ubuntu (`226/NAMESPACE`, `/etc/chrony.conf`); `/run/detent/staging` was missing after a restart (now in `RuntimeDirectory=`); `PR_CAPBSET_DROP` needs `CAP_SETPCAP` (added; the monitor drops it too); `StateDirectory=` re-chowned the state root to root, locking the worker out (removed; tmpfiles.d owns it); `ConfigurationDirectoryMode` warning (0750). Diagnosability: `serve` now prints each error's sources, and a worker or acme child that cannot start writes its cause before it exits (before: "sandbox refused to start" and "the pair stopped unexpectedly" with no cause). Open for the owner: §4 A2-a (`NoNewPrivileges=yes` strips `CAP_SETUID` on this systemd: `CapPrm` 0x16b vs bounding 0x1eb) and A2-b (`sudo detent setup` makes root-owned state the worker cannot read). testhost after the run: unit, binary, drop-ins, `/etc/detent` removed; `/var/lib/detent` back to root:root 0755 with only `monitor.lock` (as before); chrony config original, chrony active; user `detent` kept (to be removed later).

## 2026-09-30 - Track C A5: validator candidates beside the target (AppArmor)

Owner decision: put the candidate where the distro's AppArmor profiles already let the validator read, and keep every real config where it is. `Allowlist::candidate_dir(module, &HostProfile)` applies the engine's `wiring()` rule (first detected, advertised target, else the first advertised one) and returns that target's parent when it is a file; the monitor (`RunCheck` and the `WriteTarget` re-validation) writes `.detent-candidate-*` there (O_EXCL, 0600, removed on drop); a module whose primary target is not a file keeps `/run/detent/staging`. The runner still receives only a file name: it derives the same directory from its own allow-list, requires the `.detent-candidate-` prefix, and checks the file (regular, no symlink) and the directory. Directory rule (`require_trusted_dir`, `DirOwner`): a real directory, not a symlink, no group/other write bit, owned by the monitor's euid or (target directories only) root, so capability-user mode works; staging keeps euid-only. `spawn_runner` takes the `HostProfile` (`serve.rs` passes the one it gives the monitor). No Landlock or seccomp change (`Policy::monitor` already covers target parents). Tests (written first): monitor placement, staging fallback, group-writable / symlinked / foreign-owner refusals, root-owned acceptance, write-path placement and refusal; runner finds the candidate, refuses other names, symlinks, a group-writable directory; `engine_monitor_and_runner_agree_on_the_candidate_directory` (real engine → monitor → runner, first target undetected). Linux: the confined drive checks now fail unless `$0` is `*/etc/.detent-candidate-*`, so a real runner read the candidate from the new place. Results: macOS `cargo test --workspace --all-features` 2309 passed; testhost x86_64 musl `enforce_mode_*` 18/18, and a real `serve` chrony `plan` with AppArmor enforcing: check `ran: true, passed: true, exit_code: 0`, no candidate left in `/etc/chrony`; aarch64 all features `privsep::` 237/237, `enforce_mode_*` 18/19 (the container has no `systemctl`; with a stub it passes 4/4). Pre-existing, not from this change: 9 `privsep::monitor` update-path tests fail as root on testhost on `main` too (`NotFound`; they read files testhost lacks). Implementor: Opus subagent; it stopped once and reported that a monitor-only change would break the runner (design then approved), and did two follow-ups (root-owned target dirs, runner directory check).

## 2026-09-30 - Track C A1: confined `serve` traced; the monitor filter allows no process creation

testhost (x86_64 musl release build of `9d7d0fb`): `detent serve` under `strace -ff`, self-signed TLS, fresh state root (0700 `detent`), `/run/detent/staging` made as `packaging/tmpfiles.d/detent.conf` does. Through the API with a write token: `POST /modules/chrony/plan` (model = the host's, without `confdir`/`sourcedir`, which the module refuses) → 200; `POST /services/chrony {"action":"restart"}` → 200, `systemctl restart chronyd.service succeeded`. No `SIGSYS`. `chronyd -p -f <candidate>` and both `systemctl` runs were children of the runner, not the monitor. After its filter the monitor made no process-creation call; the union with the 13 x86_64 and 14 aarch64 `enforce_mode_monitor_*` traces (without the old spawn test) needs only `open` and `wait4` from the spawn block. So `MONITOR` loses 23 rows: `clone clone3 execve execveat pipe2 dup3 dup2 kill tgkill nanosleep clock_nanosleep prlimit64 faccessat access readlink readlinkat ppoll poll set_tid_address arch_prctl rseq set_robust_list sched_getaffinity`. `enforce_mode_monitor_can_spawn_a_validator` is replaced by `enforce_mode_monitor_dies_by_sigsys_on_execve` (strace on testhost: `execve("/bin/true") … +++ killed by SIGSYS +++`); it and `enforce_mode_seccomp_kills_the_monitor_on_a_forbidden_syscall` share one fork helper, so the suppression count stays 110; the latter now asserts `SIGSYS` exactly. Unit test `the_monitor_table_has_no_process_creation_calls`. Results: testhost no-`update` build 18/18 `enforce_mode_*`; aarch64 all features 18/19, the one failure is the container's missing `systemctl` (exit 1, as before). Implementor: Opus subagent, reviewed; one rework (it had added an `#[allow(unsafe_code)]`). Found: A5, AppArmor refuses chronyd's read of the candidate (the check ran but failed). testhost: user `detent` added (owner, remove later), chrony restarted 3 times, `/var/lib/detent-a1`, `/run/detent` and `/tmp/detent-a1` removed.

## 2026-09-30 - Owner decisions applied: musl stat forms, aarch64 probe, `mcp` implies `web`

- `MONITOR` allows `stat` and `lstat`, `WORKER` allows `stat` (x86_64 only; `lstat` row 6 read from `<asm/unistd_64.h>` in `debian:bookworm`; aarch64 has neither, so its filter is unchanged). Test `the_monitor_and_worker_tables_carry_the_musl_stat_forms`. testhost (x86_64 musl, Enforce mode): 18 of 18 `enforce_mode_*` pass (before: 11 failed, 10 by `SIGSYS`). Not traced: a real x86_64 musl `serve` (testhost has no Pebble or BIND).
- `scripts/acme-serve-check.sh` tolerates `faccessat` in the acme process (aarch64 form of mimalloc's `access` probe). OrbStack aarch64 musl run: all checks PASS, exit 0.
- `mcp` implies `web` (`crates/detent/Cargo.toml`); the `web` gates in `mcp.rs` and on the two MCP cert tests are gone. Before, an `mcp`-only binary had no `detent token` command and no cert hook.
- The parity test pairs `cert_renew` with REST `renew_cert` (no input on either side); the "MCP-only" exception and the stale `docs/API.md` line are gone.
- Track B is done except the owner's Track G choice. Next: Track C (testhost), then Track E.

## 2026-09-30 - Track B 6 and the `MONITOR` follow-up: syscall traces on aarch64 and x86_64 musl

Report only; no table, code or script changed. Venues: aarch64 = the owner's M2 Mac, OrbStack native aarch64 kernel 7.0.14 (Landlock, seccomp), `--privileged` container (Docker's seccomp profile off); x86_64 = testhost (kernel 7.3), binaries built on the Mac with `cargo zigbuild`, copied to `~/detent-test/943415e/`. A set-difference script compared every call made after the process's own `seccomp(SECCOMP_SET_MODE_FILTER)` (and in its later threads and children) with the role table, using the per-arch `SYSCALL_NUMBERS` column.
- **acme, aarch64 musl** (`scripts/acme-serve-check.sh` unchanged, `--expect-renewal 240 --forced-renew`, Pebble and BIND 9 by the CI digests; the BIND image is amd64 and ran under Rosetta, it is not traced): every serve check passes (issue, hot renewal, forced renew 202 and audit record, four processes, acme has no_new_privs, seccomp and Landlock, clean SIGTERM stop). The only call outside `ACME`: `faccessat(AT_FDCWD, "/sys/devices/system/node/node1", R_OK) = -1 EPERM` (mimalloc's NUMA probe; on x86_64 it is `access`, which the script tolerates). So the script ends `FAIL: the acme process was refused the syscalls above (EPERM)`. `MONITOR` 0 calls outside the table; `WORKER` only the tolerated `fchown`, `flistxattr`, `prctl`.
- **monitor, aarch64 musl** (the 14 `enforce_mode_monitor_*` tests, `--all-features`, under `strace -ff`): 14 confined monitors, 2 threads and 1 spawned child, 0 calls outside `MONITOR`, no `SIGSYS`. 13 pass; `runs_real_validators_through_the_runner` fails because the container has no `systemctl` (the probe check exits 1; not a seccomp refusal). The 5 other `enforce_mode_*` tests pass.
- **monitor, x86_64 musl** (testhost, no `update` feature: the update fixtures are read from the Mac path at build time, so 13 tests): **10 of 13 fail, the monitor killed by `SIGSYS`** on `stat` after `mkdir` gives `EEXIST` (`create_dir_all` on an existing directory). A throw-away build with `SeccompMode::Log` at `linux.rs:244` (not committed; 13 of 13 pass) shows the full set outside `MONITOR`: `stat` (10 monitors) and `lstat` (3). musl issues these legacy forms on x86_64; glibc issues `newfstatat`/`statx`, which the table allows, so CI (gnu) does not see it. The release targets are `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
- **worker, x86_64 musl**: `stat` outside `WORKER` (`EPERM`); `enforce_mode_worker_can_tighten_an_audit_directory` fails in Enforce mode on testhost and passes on aarch64.
- Classification (Jev, `jev-1.13.0`, `choice` questions; only syscall names and context were sent): `stat`/`lstat` in the monitor and `stat` in the worker = legacy form (0.97 to 0.98); acme `faccessat` = tolerated probe (0.83). Checked against the code: the `ACME` table already lists `stat` with the comment "musl on x86_64" (`seccomp.rs`).
- Owner decision asked (`DECISIONS.md`, "Legacy stat forms"). testhost: nothing installed; `~/detent-test/943415e` removed after the run. The directories `7f1df06` and `fe20b73` from earlier sessions are still there.

## 2026-09-30 - Handoff: the cloud session stops; a local session continues

State: `main` = `claude/determined-noether-wo0uh8`, CI green on `2dcf744`. Track A is done. Track B items 1-5 are done; item 6 (aarch64 syscall trace of the acme process) needs an aarch64 host. Next, in `docs/BUGFIX.md` order: Track B 6 and the "Legacy syscalls in `MONITOR`" follow-up (trace the musl release binary and aarch64), the item 3 follow-ups (`mcp` without `web`, stale `API.md` lines), Track C (testhost, owner's setup), then Track E. Traps: `docs/BUGFIX.md` §2.4. Main moves only by fast-forward after CI is green on the branch.

## 2026-09-30 - Track B 3: the MCP tools `cert_status` and `cert_renew` answer

`Operation::CertStatus` and `CertRenew` no longer answer `ops-unsupported` in `detent mcp`. `detent-ops` has a trait `CertFrontEnd` (`status`, `renew`) and `OpsEngine::set_cert_front_end`; `dispatch` calls the hook and answers `OpOutcome::CertStatus(Box<CertReport>)` (the REST `GET /api/v1/system/cert` fields) or `OpOutcome::CertRenewRequested`. With no hook both still answer `Unsupported`, so the web front end (which answers from its own state) is unchanged. `execute` still authorizes and audits first: a denied caller never reaches the hook, `CertRenew` writes `started` then `ok` or `error` with the failure's message id, `CertStatus` writes nothing. One new `OpsError` variant, `Cert { id, reason }`, because no existing variant carries a caller-chosen message id and text; the id is the one `detent cert renew` prints for the same failure (`cli-cert-renew-token-refused`, `-not-acme`, `-server-error`, `-server-error-bare`, `-unreachable`, `cli-cert-missing`, `cli-cert-unreadable`, `cli-config-load-failed`). No new Fluent id. In `detent` (`mcp.rs`, feature `web`): `ServerCert` holds a copy of `Settings` and the MCP bearer in `Zeroizing`, is not `Debug`, and reads `detent.toml` on each call. `status` reads `tls.cert_dir` (`renew::served_pair`, `cert_report_for_der`); `renew` calls `renew::request`. `renew.rs` was split so the CLI and the hook share `prepare` (address and trust anchor from the config), `ask` (request with a given token, exchange) and `outcome`; `detent cert renew` output and exits are unchanged (its 36 tests pass as before). Sandbox check (design step 4): `detent mcp` runs the engine and the monitor thread in its own process, for stdio and `--transport http`; nothing in `crates/detent` except `serve` calls `sandbox::confine`, so no Landlock or seccomp rule applies to it, and it can read `tls.cert_dir` and connect to the `serve` address with its own user's rights. The `0700` `cert_dir` means it must run as the service user or root; no sandbox rule was changed. Without the `web` feature no hook is installed (the `mcp` feature does not name `web` in `Cargo.toml`). The `cert_renew` tool description now says what it does. Tests: `detent-ops/tests/engine.rs` (hook answers, audit records, hook error id, denied caller never reaches the hook; the two no-hook `Unsupported` tests stay); `serve.rs` against the real in-process listener (`mcp_cert_status_reports_the_certificate_the_server_serves`, `mcp_cert_renew_asks_the_server_once_for_a_write_token_and_never_for_a_read_one`, `mcp_cert_renew_tells_the_servers_refusals_apart`, `mcp_cert_tools_name_the_address_they_could_not_use`, `the_token_never_reaches_a_tool_answer_an_error_or_a_log_line`); `renew.rs` (answer and failure mapping); `tests/binary.rs` `mcp_cert_tools_answer_over_stdio_without_leaking_the_token` (a real `detent mcp` child over stdio, TRACE log, token absent from stdout and stderr). Coverage (`cargo llvm-cov -p detent -p detent-ops --all-features`, root, this container, after a clean): `crates/detent/` 94.85 % (was 94.72 % in the entry below), `crates/detent-ops/` 99.76 %; every new line in `engine.rs`, `error.rs`, `report.rs` is covered (the 6 missed ops lines are older). Stale docs found and left: `docs/API.md` says `cert_renew` "is MCP-only (renewal has no REST route)" (there is a route) and says the `mcp` feature implies `web` (it does not in `Cargo.toml`). Track B item 3 is done.

## 2026-09-30 - Size baseline re-cut for `detent cert renew`

CI Size check failed on `2f84c7b`: `full-default-aarch64-musl` measured 5455472 bytes, above the 5430736 maximum (5272560 + 3 %). No new crate; the growth is the command's own code (CLI, TLS 1.3 listener client, messages). The owner approved a re-cut: `size-baseline.json` now holds 5455472 (+182912), tolerance 3 %, still far under the 12 MiB budget. CI stops at the first failed size step, so the next run then measured `resolver-web-aarch64-musl` at 5020144 bytes (+196224, 4.07 %; the command is part of `web`); the run after that measured `full-ui-aarch64-musl` at 6279088 bytes (+186304, 3.06 %). Both entries are re-cut the same way. `cli-aarch64-musl` has no `web` feature and does not change.

## 2026-09-30 - Track B 3: `detent cert renew` asks the running server

`detent cert renew` (`crates/detent/src/renew.rs`, `cli.rs` `CertAction::Renew`, feature `web`) sends `POST /api/v1/system/cert/renew` to the running `serve` with `Authorization: Bearer <token>` (owner decision 2026-09-30). No server code changed: the request gets the web button's `write` scope check, its `cert_renew_requested` auth-log record and the acme process's one-forced-order-per-hour limit. Token: `--token-file` (opened `O_NOFOLLOW`, a regular file owned by the effective uid, no group or other bit, at most 4096 bytes: the `secrets.toml` checks) or `DETENT_TOKEN`; never argv; neither is a usage error (exit 2). The token is one line of visible ASCII (no header injection) and lives in `Zeroizing` buffers; the request is built in one zeroed buffer of its final size. Target: `[listen] addr` (a wildcard bind on loopback) or `--url https://host[:port]` (https only, no path or user). Trust: the certificate the server serves from `tls.cert_dir` is the only anchor (pinned byte for byte, and the name must be one of its SANs; a loopback IP is verified as its first non-wildcard DNS SAN), or with `--url` a `--ca-file` PEM (webpki path and name validation). TLS 1.3 only; nothing turns verification off. Client: `detent_update::listener` (new), which reuses `health.rs`'s pinned verifier (`pinned_client_config`, extracted) over a std socket, reads one answer framed by `Content-Length` (64 KiB cap, 10 s timeouts), and never quotes the request. `detent-update` was already built for `web` through `detent-web`; `detent`'s `web` feature now names it (`dep:detent-update`), no new crate. Answers: 202 → `cli-cert-renew-requested`, exit 0; 401/403 → token refused; 409 → no ACME process; others → the server's `message_id`; connect or TLS failure → names the address; all exit 1. `--json` prints `{outcome, status, message_id, address}`; `--dryrun` sends nothing. Tests: `renew.rs` unit tests (token sources and every refusal, owner, wildcard to loopback, URL and SAN resolution, request bytes, status mapping, output and exits, dry run, closed port); `serve.rs` against a real in-process listener with the production router, TLS and auth state: `cert_renew_is_accepted_for_a_write_token_and_refused_for_a_read_one` (202 and one renewer call, 403 for a read token from a file, 401 for an unknown one, two auth-log records), `cert_renew_reports_a_server_without_acme_and_a_closed_channel` (409, 503 `web-cert-renew-unavailable`), `cert_renew_trusts_only_the_served_certificate_or_the_ca_file` (a wrong CA file and a wrong `cert_dir` fail the handshake); each captures stdout, stderr and the TRACE log and searches them for the tokens with the secret finder, now shared in `tests_support.rs`. `detent-update` `listener.rs`: 8 tests against loopback TLS 1.3 servers. Item 4 (journal warnings) was already done and is marked so. Coverage (`cargo llvm-cov -p detent --all-features`, root, this container): `crates/detent/` 94.58 % at `cd4ec0b`, 94.72 % after; the new lines are about 96 % covered. Still open in item 3: `Operation::CertRenew`/`CertStatus` in the engine for MCP.

## 2026-09-30 - dns-01 multi-value TXT: apex plus wildcard keep both values

An order for `example.com` and `*.example.com` holds two TXT values at `_acme-challenge.example.com` at once (RFC 8555 §8.4), but three providers kept one. `present` now adds its value beside the others and `delete` removes only its own (`providers.rs`, `lib.rs`). `Rfc2136Provider`: `update_message` takes a `Change`; an add is one class-IN record, a remove is one class-NONE record with TTL 0 (RFC 2136 §2.5.4), no class-ANY delete-all; TSIG signing is unchanged. `DeSecProvider`: both calls `GET` the `RRset` first and `PUT` the union (present) or the set minus the value (delete); the `RRset` is `DELETE`d only when it would be empty; a `GET` body without a records array is refused, not read as empty. `HookProvider`: `<fqdn>.txt` holds every value, one per line with no trailing newline (a file with one value is byte-identical to before); `delete` rewrites the file without the value and removes it when none is left. Cloudflare (matches by value) and acme-dns (two values per subdomain) were read and left alone; a Cloudflare test with two values now covers the first. A crash between `present` and `delete` can leave a value; the ACME server accepts any matching value, so this is stated in the docs and not handled. Tests: `rfc2136_holds_two_values_at_one_name` (fake primary that applies UPDATEs with the RFC 2136 class rules), `desec_holds_two_values_at_one_name`, `desec_keeps_values_it_did_not_write`, `cloudflare_holds_two_values_at_one_name`, `two_values_at_one_name_share_one_file`; the first, second, third and fifth failed before the fix. Existing tests that pinned the replace-all behavior (`present_overwrites_a_stale_value`, the RFC 2136 wire tests, the deSEC request-order tests) were changed to the new contract. Not verified: a real deSEC API or a real primary; deSEC `PUT` on an `RRset` that does not exist yet is unchanged from before (assumed to create it).

## 2026-09-30 - Track B 5: `shortlived` by default when the CA offers it

With no `[acme] profile`, an order named no profile, so Let's Encrypt issued its 90-day certificate. `detent_acme::choose_profile(configured, advertised)` (`order.rs`) now picks: the configured name as is (`profile = "classic"` opts out), else `shortlived` when the directory's `meta.profiles` lists it (read through `Account::profiles`), else none. Pebble advertises only `default`, so its orders are unchanged. `new_order_for` holds the lookup; `account_and_order` and `issue` return the requested profile as a new last value, and `AcmeIssuer::issue` (`detent/src/acme.rs`) logs it at `info` after a successful order (`detent-acme` has no `tracing`; a failed order logs no profile). Tests: `choose_profile_*` (2) and, over `FakeAcme` (which now records the decoded JWS payload of each POST), `an_advertised_shortlived_profile_rides_the_new_order`, `a_directory_without_shortlived_gets_no_profile_field`, `a_configured_profile_wins_over_the_advertised_default`. Docs: the `profile` field comment in `config.rs` and the "Short-lived certs" row of `SECURITY_HARDENING.md`. Not tested live: Let's Encrypt itself (staging run not done).


## 2026-09-30 - Wildcard dns-01 name: a wildcard order can issue

`present_challenges` (`order.rs`) named the record after `challenge.identifier().to_string()`. instant-acme's `AuthorizedIdentifier` displays a wildcard authorization (base domain plus `"wildcard": true`, RFC 8555 §7.1.4) as `*.example.com`, so the name was `_acme-challenge.*.example.com` and `DnsRecord::new` refused it (`InvalidFqdn`). The code now takes the bare DNS identifier, so the name is `_acme-challenge.example.com` (RFC 8555 §8.4). New tests (`flow_tests.rs`): `present_challenges_puts_a_wildcard_record_at_the_base_domain`, `present_challenges_publishes_apex_and_wildcard_at_one_name` (two records, two values, one name; cleanup withdraws both); both failed before the fix with `Error: InvalidFqdn("_acme-challenge.*.example.com")`. Not fixed, listed in `BUGFIX.md` Track B 2: `Rfc2136Provider`, `DeSecProvider` and `HookProvider` hold one value per name, so an apex plus wildcard order loses the first value before validation.

## 2026-09-30 - Track B 2 + M18: fixtures drive the ACME order flow

`present_challenges`, `present_attest_challenges`, `wait_ready` and `finalize` (`crates/detent-acme/src/order.rs`) take an `instant_acme::Order`, which only a live ACME server made, so only the ignored Pebble test reached them. Seam: `instant_acme::HttpClient`, the one production already uses for its TLS 1.3 client. The test-only `FakeAcme` (`src/order/flow_tests.rs`) answers each request from a script of RFC 8555 replies in Pebble's wire format; the real instant-acme code restores the account, fetches the directory and nonces and builds a real `Order`. The client signs its requests but checks no server signature, so the script needs no keys. No production code changed; no fallback trait was needed. Tests (14): `present_challenges` (M18) publishes one record per pending identifier with the name and value computed independently from the token and the account thumbprint, skips a valid authorization, picks dns-01 among other types, refuses an authorization without dns-01, and stops at the first failing step (authorization fetch, present, publish, propagation, CA refusal of the challenge) with that step's error, withdrawing every record it presented; `wait_ready` ready, pending then ready, invalid, an order error, the retry limit; `finalize` returns the chain and a fresh key, surfaces a refused finalize and an order that fails while processing; `finish_order` and `present_attest_challenges`. Mutation probes (wrong TXT name, a dropped cleanup, swapped `Issued` halves, an inverted ready check) each fail a test. Coverage on Linux: `detent-acme` 91.11 % → 94.20 % (order.rs 75 % → 86 %); floor 87 → 93 in `coverage-baseline.json`. Left for a live CA: the TLS transport, fresh registration, `issue` after `account_and_order`, the ARI fetch. Found, not fixed: a wildcard order cannot issue (`BUGFIX.md` Track B 2).

## 2026-09-30 - Track B 1: log-capture test, no DNS or ACME secret reaches the log

`detent-acme` logs nothing (it has no `tracing` dependency); `detent` logs the `Display` of what it returns, and `issue_reason` (`crates/detent/src/acme.rs`) turns every provider error into a fixed sentence. So the test has two halves. In `providers.rs`, fixture transports and a fake TSIG primary drive `present`, `delete` and `wait_propagated` of the four providers over 400 to 502 answers, hostile bodies that echo the credential, bad JSON, a failing transport, every RCODE, a wrong-key MAC, junk answers, and constructors that get a bad setting next to a good secret. In `acme.rs`, a real `AcmeDnsProvider` and `Rfc2136Provider` fail against a refused loopback port through the real transports, and the loop's captured TRACE log is searched for the secret (as written, its random tail, base64 in both alphabets, hex, any casing). Also checked: `Debug` of `Secrets`, `KeyPem`, `Held`, `Issued`, `EabCredentials`, `HttpRequest` and the four providers; `secrets.toml` errors; three unusable account files. No leak found, so no source change. Both halves fail when a secret is added to an error or a `Debug` (shown for the acme-dns, Cloudflare, TSIG and `issue_reason` paths). Not covered: Cloudflare and deSEC through the real transport (their hosts are fixed, so it would need the network), and EAB (`AcmeIssuer` passes `eab: None`, so no EAB key is ever logged; the `Debug` of `EabCredentials` is checked). `detent-acme` line coverage 90.3 %.


## 2026-09-30 - Monitor chmod/rename: the confined monitor uses `fchmod`, `renameat` and no `copy_file_range`

`MONITOR` lists `fchmod`, `fchmodat`, `renameat` and `linkat`, but not the x86_64 `chmod` and `rename`, nor `copy_file_range`. `ensure_backup_dir` (`fs/atomic.rs`) called `std::fs::set_permissions` (`chmod`), so the first backup of a target killed a confined monitor; `write_temp_and_swap` (`monitor.rs`) called `std::fs::rename`, so a `ReplaceBinary` that passed verification died at the swap; the `std::fs::copy` fallback of `swap_running_binary` (used when the filesystem refuses a hard link) issues `copy_file_range`. Strace before the fix: `chmod(".../state/backups/trace/0", 0700) = 90`, `rename(".../etc/<digest>.tmp.<pid>", ".../etc/detent-old") = 82` and `copy_file_range(3, NULL, 4, NULL, 1073741824, 0) = 326`, each followed by `+++ killed by SIGSYS +++`. Owner decision 2026-09-30, as for `unlink`: fix it in code, no seccomp or Landlock change. `ensure_backup_dir` opens the directory and calls `fchmod`; `monitor.rs` has `rename` (`rustix::fs::renameat`) and `copy_file` (read, `O_EXCL` create, `fchmod`, write). The `enforce_mode_monitor_*` helper no longer makes the backup directory first; new tests: `enforce_mode_monitor_swaps_a_verified_release` (needs the `update` feature) and `enforce_mode_monitor_copies_the_previous_binary` (`linux.rs`, root), plus the unprivileged `copy_file_*` and `first_backup_makes_a_private_backup_directory`. Re-trace with `strace -f` of every `sandbox::linux::tests` test: no `SIGSYS` except the test that expects one, and no post-`seccomp` syscall outside `MONITOR`. Not traced: musl release binaries, aarch64.

## 2026-09-30 - Monitor unlinkat: the confined monitor removes its files without `unlink`

`MONITOR` lists `unlinkat` and `renameat` but not the x86_64 `unlink`, which `std::fs::remove_file` and `tempfile`'s drop issue. A confined monitor was killed by `SIGSYS` on `RunCheck`, on `WriteTarget` of any module with a check, on `ReplaceBinary` that fails verification, on `ConfirmCommit`/`RollbackCommit`, and on startup recovery of a marker (strace: `unlink("...") = 87`, then `killed by SIGSYS`). Owner decision 2026-09-30: fix it in code, no seccomp or Landlock change. `monitor.rs` has one `unlink` (`rustix::fs::unlinkat`) and one drop guard `RemoveOnDrop` (was `StagedCopy`); `create_candidate` builds the `tempfile` candidates with cleanup disabled, so the guard removes them; every other request-time `remove_file` in the file goes through `unlink`. `fs::atomic` already used `unlinkat`. New tests drive a real confined `Role::Monitor` (`Monitor::serve`, a real runner, a worker client): `enforce_mode_monitor_runs_a_check_and_removes_its_candidate`, `..._writes_a_target_that_has_a_check_and_a_backup`, `..._rotates_backups`, `..._restores_a_backup`, `..._removes_the_staged_copy_of_a_refused_release`, `..._clears_the_commit_marker`, `..._removes_a_recovered_commit_marker` (`linux.rs`, root; all seven fail before the fix with `SIGSYS`). The trace found two more legacy calls the table lacks (`chmod` in `ensure_backup_dir`, `rename` in the binary swap); not fixed, listed in `BUGFIX.md` follow-ups.

## 2026-09-30 - B9 follow-up: the confined monitor does not call `geteuid`

The monitor's owner checks (`ensure_staging_dir`, and the staged-input check in `read_staged_verified`) called `geteuid` while serving a request. `MONITOR` does not list it and kills the process, so a confined monitor died with `SIGSYS` on `RunCheck`/`UpdateApply` (strace: `geteuid()` then `killed by SIGSYS`). No table changed. `process_euid` (`monitor.rs`) reads the uid once; `spawn_pair` calls it before `confine_monitor` and `Monitor::new` calls it for an unconfined monitor. The old test `enforce_mode_monitor_runs_real_validators_through_the_runner` missed this because it drives `RunnerClient` directly: no `Monitor` runs and the test makes the staging directory itself. New tests: `enforce_mode_monitor_checks_its_staging_directory_owner`, `enforce_mode_monitor_built_after_spawn_pair_checks_its_staging_directory`. Found on the way, not fixed: `MONITOR` lacks the x86_64 `unlink`, so a confined monitor is killed when `run_check` drops its candidate file (`BUGFIX.md` follow-ups).

## 2026-09-30 - B11b follow-up: the worker may call `geteuid`

`ensure_private` (both audit writers, before each append) asks for the effective uid. `WORKER` did not list `geteuid`, so the confined worker got `geteuid() = -1 EPERM`; rustix treats the call as infallible and panicked, which killed the request thread in `FileAuthAudit::append` (the acme-serve `--forced-renew` step then failed with `curl: (92)`). The owner approved `geteuid` in `WORKER` only (numbers 107 and 175, read from the container headers). `MONITOR` and `ACME` are unchanged. Tests: `enforce_mode_worker_can_tighten_an_audit_directory` (root) and `the_worker_table_allows_geteuid_on_both_arches`. The live proof is the CI `acme-serve` job; the local script run was skipped by orchestrator decision. `SECURITY_HARDENING.md` seccomp row updated.

## 2026-09-30 - Track A B5 (C1-f): capability-user mode documented; Track A closed

ADR-001 (Consequences) and `SECURITY_HARDENING.md` Gaps item 14 now say that in capability-user mode (`User=detent`) the monitor and the worker share one uid, so the owner checks on staged inputs, the monitor staging directory and the audit directories separate nothing; the barriers left are Landlock, seccomp, the worker's capability drop and Sigstore verification. No code change. With B5, all ten Track A items of `BUGFIX.md` are landed; two review follow-ups are listed there.

## 2026-09-30 - Track A B10 (L-BIN18): the typed password is never a plain `String`

`read_secret_line` (`crates/detent/src/webadmin.rs`) turned the typed bytes into a plain `String` and wrapped it in `Zeroizing` only after `trim_newline` returned, so an early return in between left the plaintext in an unwiped buffer. It now wraps the `String` at once and `trim_newline` trims in place (`&mut String`). No other plain `String` of the password remains in `webadmin.rs` (`rg`).

## 2026-09-30 - Track A B11: login documents 503; an existing audit directory is tightened

(a) `POST /api/v1/auth/login` can answer `503` (`web-auth-busy`, `web-auth-session-limit`) but `docs/openapi.json` did not list it. The annotation, `docs/openapi.json` and `web/src/api/schema.d.ts` now list it; `login_documents_the_503_answer` guards it. (b) `DirBuilder::mode` applies only to a directory it creates, so an older `0755` `<state>/audit` stayed `0755`. New `detent_platform::fs::private_dir::ensure_private` opens the directory `O_DIRECTORY | O_NOFOLLOW`, refuses one owned by another uid, and `fchmod`s the descriptor to `0700`. `FileAudit` (`detent-ops`) and `FileAuthAudit` (`detent-web`) call it after they create the directory. Tests: `an_existing_wide_audit_directory_becomes_private`, `a_symlinked_audit_directory_is_refused`, `an_audit_directory_owned_by_another_user_is_refused` in both writers (the owner test asserts root, as the `privsep` tests do), and the helper's own tests.

Follow-up: the owner-refusal test now lives in `detent-platform` `fs::private_dir` and runs as root and unprivileged. The two writer-level owner tests were removed with owner approval, because they needed root.

## 2026-09-30 - Track A B1 (H17 step 5): the Rekor checkpoint is read as a signed note

`verify_inclusion` (`crates/detent-update/src/verify.rs`) read the checkpoint as `<origin> <size>` on one line with `base64(sha256(root))` on the next, and decoded the whole signature field as DER. A real Rekor checkpoint has origin, size and root on three lines and a signature field of `hint[4] || DER`, so no real checkpoint could verify. The new `verify_checkpoint` parses the signed note (`pkg/util/checkpoint.go` and `signed_note.go` in Rekor): size must equal the proof's `tree_size` (the old code took any larger size), the root line must equal the recomputed root (not its hash), and at least one signature line must carry the hint of the embedded Rekor key and verify over the body with its final newline. The hint is the first four bytes of SHA-256 over the key's SPKI DER, with no key name or type byte; a real staging checkpoint confirms it (`d32f30a3`, also the start of the staging `logID`). Lines with another hint are ignored, a matching line with a bad signature refuses, and any malformed line refuses. `gen-fixtures` mints the real format and was rerun (all synthetic fixtures changed; `bad-checkpoint-sig.json` now flips a DER byte behind a correct hint, so it still fails on the signature). `rekor-staging-proof.json` now holds the real staging checkpoint and log key with their pinned sources. Tests: `a_real_staging_checkpoint_verifies`, `a_real_staging_checkpoint_is_bound_to_its_size_root_and_key`, `a_checkpoint_with_other_content_lines_verifies`, `a_checkpoint_of_another_size_is_refused`, `a_checkpoint_of_another_root_is_refused`, `a_checkpoint_with_a_wrong_signature_is_refused`, `a_checkpoint_with_a_wrong_key_hint_is_refused`, `a_checkpoint_without_a_signature_line_is_refused`, `a_checkpoint_needs_a_matching_line_but_ignores_other_keys`. Not covered: the origin is not pinned (the trust root has no origin string), and the real staging `hashedrekord` body embeds the Fulcio certificate while `verify_hashedrekord_body` reads a bare public key, so a real `hashedrekord` entry still fails body agreement (production uses `dsse`).

## 2026-09-30 - Track A B9 (L-PLAT7): the monitor staging directory is checked before use

The monitor made its staging directory with `create_dir_all` and used it unchecked for `RunCheck` and validator candidates. Only `materialize_staged` (`ReplaceBinary`) had a check, by path. `ensure_staging_dir` (`crates/detent-platform/src/privsep/monitor.rs`) is now the one helper for all three: it creates the last component `0700` if missing (parents as before), opens it with `O_DIRECTORY|O_NOFOLLOW`, and requires a directory owned by the monitor euid with no group or other write bit, from `fstat` on that descriptor. An existing directory that fails is refused with `monitor staging directory is not trusted`; it is never chmodded or chowned. Tests: `run_check_refuses_a_world_writable_staging_directory`, `run_check_refuses_a_symlinked_staging_directory`, `run_check_refuses_a_staging_directory_owned_by_another_user`, `run_check_creates_a_missing_staging_directory_private`. The path is still used by name after the check; the directory is monitor-only under a private systemd runtime directory.


## 2026-09-30 - Track A B2 (H17 step 6): unknown Rekor entry kinds are refused

`verify_body_agreement` (`crates/detent-update/src/verify.rs`) took `intoto` as `dsse` and sent every other kind to the `hashedrekord` body check. It now branches on `decoded.kind`: `hashedrekord` and `dsse` keep their checks, and any other kind (`intoto`, `rekord`, `helm`, ...) gives the new `VerificationError::UnsupportedEntryKind`. An `intoto` v0.0.2 body keeps its signature under `spec.content.envelope`, so the `dsse` layout never applied to it. The `intoto` entry in `public_good_set` only feeds `verify_set` and is unchanged. Tests: `body_agreement_accepts_a_dsse_entry`, `body_agreement_refuses_entry_kinds_it_has_no_schema_for`.

## 2026-09-30 - Track A B4 (C1-b): the bundle open and the leftover copy

`verify_release` (`crates/detent-platform/src/privsep/monitor.rs`) read `<tag>.sigstore.json` by path, so a bundle the worker had planted as a symlink was followed, and a FIFO blocked the monitor. It now opens the bundle with `open_staged_input` (the same `openat` walk, `O_NOFOLLOW`, directory owner check, `O_NONBLOCK`, regular-file check as the binary) and `read_bounded_file` reads it from that descriptor, capped by `MAX_BUNDLE_BYTES`. Any refusal answers `VerificationFailed`, and the reason is logged. The digest-named copy in the monitor staging directory was left behind after a failed verify or swap: `replace_binary` now holds a `StagedCopy` guard that removes it on every path (the swap already removes it on success), and `materialize_staged` removes a copy whose write or sync failed. Tests: `replace_binary_refuses_a_symlinked_bundle`, `replace_binary_refuses_a_fifo_bundle_without_blocking`, `replace_binary_leaves_no_copy_after_a_failed_verification`, `replace_binary_leaves_no_copy_after_a_failed_swap`. Not done: a file-owner check on the bundle (`open_staged_input` checks directory owners only, as for the binary); a test needs `chown`, which unprivileged CI cannot run.


## 2026-09-30 - Track A B6 (H1): a monitor without the state lock changes nothing

`lock_state` (`crates/detent-platform/src/privsep/monitor.rs`) returned a `/dev/null` file as the lock when the state directory or lock file gave `PermissionDenied`. `flock` on it excludes nothing, so two monitors could write the same state root at once. The lock is now the type `StateLock::Held(File) | Unavailable`. A monitor served with `Unavailable` (read-only commands such as `detent host` run by a non-root user) answers reads and refuses every request for which `Request::changes_state` is true with the new `ProtoError::StateLockUnavailable` (appended last, so no discriminant moves): `WriteTarget`, `Restore`, `StartConfirmTimer`, `ConfirmCommit`, `RollbackCommit`, `Service` with any action but `Status`, `Mount`, `ReplaceBinary`. Crash recovery of a leftover marker also needs the held lock. `Monitor::lock_exclusive` returns the new `MonitorError::LockUnavailable` instead; `detent serve` (`run_monitor`) and one-shot commands that change state (`Session::start_writing`, chosen by `changes_state(OpKind)` in `run.rs`, not for `--dryrun`) stop at startup with Fluent id `cli-monitor-lock-unavailable`. Read-only one-shot commands and the MCP session still start without the lock. Tests: `a_monitor_without_the_state_lock_refuses_every_state_change`, `a_monitor_without_the_state_lock_still_answers_reads`, `a_monitor_with_the_state_lock_writes`, `a_denied_state_directory_is_an_unavailable_lock_not_an_error`, `lock_exclusive_refuses_an_unavailable_lock_and_keeps_a_held_one`, `the_classifier_lists_exactly_the_state_changing_requests` (`monitor.rs`); `a_missing_state_lock_stops_writing_commands_at_startup` (`run.rs`). A real `EACCES` cannot be produced as root, so the denial is tested at `unavailable_when_denied` and through `StateLock::Unavailable`.

## 2026-09-30 - Track A B8 (H12): MCP HTTP transport refused when the process holds capabilities

`mcp --transport http` was refused only for euid 0, so a non-root process with `CAP_DAC_OVERRIDE` (ambient or file capabilities) still ran the network parser with root-like power. `http_transport_allowed(euid_is_root, holds_caps)` (`crates/detent/src/mcp.rs`) now also refuses when `detent_platform::sandbox::holds_capabilities()` is true: the effective or permitted set is not empty, or the read failed (fail closed); non-Linux reports `false`. The refusal keeps `cli-mcp-http-needs-privsep` and `Exit::Privilege`; the English text now says "as root or with capabilities". Tests: `http_transport_refused_for_a_non_root_caller_holding_capabilities` (detent), `capability_read_fails_closed_and_reports_any_non_empty_set`, `root_in_the_container_holds_capabilities` (detent-platform).

## 2026-09-30 - Track A B7 (H2): a failed commit-confirm arming restores the write

`OpsEngine::apply` (`crates/detent-ops/src/engine.rs`) wrote the target, then returned at once with `?` when `start_confirm_timer` failed, leaving the new contents on disk with no window and no rollback. It now calls `undo_write`: it lists the module's backups, picks the newest one of that target whose digest equals the write's `prev_digest`, and asks the monitor to `Restore` it (existing messages only; no wire change). The error is the new `OpsError::ArmFailed { arming, restore_error }`, with Fluent ids `ops-arm-failed-restored` and `ops-arm-failed-unrestored` (core.ftl, web.ftl, `web/src/api/messages.ts`). A write with no backup cannot be undone and reports `NoBackup` as the restore error. The `NoBackup` refusal and the service-failure `discard_commit` path are unchanged. Tests (`crates/detent-ops/tests/engine.rs`, a proxy between the engine and the real monitor plants the errors): `a_failed_arming_restores_the_previous_contents`, `a_failed_arming_reports_a_failed_restore_too`. Coverage follow-up: `a_failed_arming_after_a_write_with_no_backup_cannot_restore` covers the `NoBackup` branch of `undo_write` (backups off, so the write makes none; the new contents stay), which CI Coverage needs for the `detent-ops` 100 % floor.


## 2026-09-27 - OFFLOAD T4 follow-up: `detent cert status` exits Failed for a bad certificate

Owner decision: scripts and monitoring need a non-zero exit, not just the printed report, to notice a dying certificate. `cert_status` (`crates/detent/src/cert.rs`) now reads `CertReport::not_after_unix` (`crates/detent-ops/src/report.rs`, filled in by `detent_web::api::system::cert_report_for_der`) and compares it against `time::OffsetDateTime::now_utc()` — the same clock source that function uses to build the report — right after building it: `None` (the DER did not parse) or `now >= not_after` exits `Exit::Failed`; otherwise `Exit::Ok`. The report (text and `--json`) still prints in full either way; only the exit status changed. `a_garbage_pair_renders_unknown_validity` asserted `Exit::Ok` for an unparseable pair — that is exactly the case this decision covers, so its assertions moved to `Exit::Failed`. New test `an_expired_pair_still_prints_but_fails` (dated pair, 2000-01-01..2000-02-01) covers the expired case in both text and JSON. Existing ACME/bootstrap and the 55 %/80 % renewal-window warning tests are unchanged (still `Exit::Ok`, not expired). Gates: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo clippy -p detent --all-targets -- -D warnings`, `cargo clippy -p detent --no-default-features --all-targets -- -D warnings`, `cargo test -p detent --all-features --no-fail-fast` (as root) all clean/passing (264 + 18 tests, 0 failed).

## 2026-09-27 - Phase 6 W1: the worker's audit writers can fdatasync (STAGE4 4.3 item 5, slice W1)

Closes the gap slice S2 left open. Both audit writers the confined worker runs — `FileAuthAudit::append` (`crates/detent-web/src/auth/audit.rs`) and `FileAudit` (`crates/detent-ops/src/audit.rs`) — call `File::sync_data()` (`fdatasync`) after each record; the `WORKER` seccomp table (`crates/detent-platform/src/sandbox/seccomp.rs`) allowed `fsync` but not this data-only form, so a confined worker's every audited write failed the ops engine's intent record (`EPERM`, seen live as `fdatasync(14) = -1 EPERM` after `POST /api/v1/system/cert/renew`). Added `fdatasync` to `WORKER` (numbers 75/83, read from this container's `<asm/unistd_64.h>`/`<asm-generic/unistd.h>`, matching the C4/S2 rows' provenance). New root test `enforce_mode_worker_can_fdatasync_a_state_root_file` (`sandbox/linux.rs`): writes a file under the state root under the enforced `Worker` filter and calls `sync_data()`; failed before the fix (the forked child exited 1: `sync_data()` returned `Err`). `scripts/acme-serve-check.sh` gains `--forced-renew` (requires `--expect-renewal`): after the scheduled renewal, it mints a write-scope token as the worker account (`token create --write`, never printed), sends `POST /api/v1/system/cert/renew`, and checks the `202` answer, the new `cert_renew_requested` auth-log record, the `MIN_FORCED_INTERVAL` "too soon" log line (needs `RUST_LOG=info`; `run.rs` defaults to `warn`), and that the worker's `fdatasync` calls all succeed. `ci.yml`'s `acme-serve` job now passes `--forced-renew`. MONITOR and ACME were traced in the same run (owner decision: report only, do not add): neither ever calls `fdatasync`; neither table changed. Local end-to-end run (native BIND 9.18, Pebble v2.10.1 built from source, image pulls blocked as before, `--expect-renewal 240 --forced-renew`): full PASS, 13/13 checks including the renewal and the new operator-request block. Traps hit and fixed along the way (worth keeping for the next local run): the `<pebble-ca-file>` argument must be Pebble's *static* `test/certs/pebble.minica.pem` (it signs Pebble's own `:14000` HTTPS listener cert) — the per-run root Pebble prints at startup / serves at `/roots/0` only verifies certificates Pebble *issues*, not its own directory endpoint, and using it makes the acme process fail with `client error (Connect)`; any file the `detent` account must read (the CA copy, BIND's config) needs to sit somewhere it can traverse to — a `0700` root-owned directory blocks it even if the file itself is `0644`; and the forced-renew `curl` must pass `--noproxy '*'` (a loopback request to a synthetic `--resolve`d hostname otherwise goes through this environment's HTTP(S) proxy and gets reset) and skip TLS verification (`-k`, like the script's existing `openssl s_client` leaf checks — the check exercises the API and the audit trail, not the chain).

## 2026-09-27 - OFFLOAD T4: `detent cert status` (read-only)

`detent cert status` (web feature, `--json` flag) reads the served pair with `detent_web::serving_pair(&config.tls.cert_dir)`: source is `acme` when a stored ACME pair matches the served fingerprint else `bootstrap`; fingerprint, RFC 3339 `not_after`, lifetime-used percent and warning come from shared `detent_web::api::system::{cert_report_for_der, not_after_rfc3339}` (same fns as `GET /api/v1/system/cert`). Missing store or unreadable dir exits Failed with a localized note; key bytes never print. Tests cover ACME/bootstrap text+JSON, missing dir, unreadable path, bad config, garbage DER unknowns, 55 %/80 % warnings.

## 2026-09-27 - Phase 6 S2: the running server renews a short-lived certificate (STAGE4 4.3 item 5, slice S2)

`scripts/acme-serve-check.sh` gains `--expect-renewal <secs>`: after the first Pebble-issued leaf is served, it records that leaf's SHA-256 fingerprint and `notAfter`, then waits (bounded by the option) for the listener to serve a *different* Pebble-issued leaf for the same SAN with a later `notAfter`, with no restart of `serve`; it fails if the old leaf expires first or time runs out. `ci.yml` job `acme-serve` now configures Pebble with one `default` profile (`validityPeriod` 180 s — an order with no `profile` field otherwise gets a random pick among the configured ones, so a single profile keeps the lifetime deterministic) and calls the script with `--expect-renewal 240`; slice S1's due-time scheduling (2/3 of a 180 s lifetime, ~120 s) is what makes the server renew inside that window. Pebble's `certificateValidityPeriod` (top-level) is dead code in the pinned image (v2.10.1, confirmed by building `ghcr.io/letsencrypt/pebble@sha256:ddf23064…` digest's source, since the digest was never repinned since C4): only `Profiles.<name>.ValidityPeriod` (`ca/ca.go`) is wired in. A real renewal is a *second* install into `cert_dir` (the first C4 run only ever installed once), which exercises `write_atomic`'s replace-an-existing-file path for the first time under this check: it tries `fchown`/`flistxattr`/`fgetxattr`/`fsetxattr` to preserve the old file's owner and xattrs, which a non-root worker cannot do — `EPERM`, already handled by the code (`owner_preserved = false`, `xattr_unsupported`) as "cannot, so skip", not a failure. `TOLERATED_WORKER_EPERM` in the script now names these four, with the same reasoning as `access`/`prctl`. Local end-to-end run (native BIND 9.18, Pebble v2.10.1 built from source, both image pulls blocked as before): full PASS, including the renewal (notAfter moved from a first leaf to a later one, no restart) and the rest of C4's checks (four processes, confinement, SIGTERM, EPERM). The operator-request half of this slice (`POST /api/v1/system/cert/renew` against the running server, expecting the `MIN_FORCED_INTERVAL` "too soon" log line) was tried and dropped: minting and using a write-scope token makes the worker's auth-audit write call `fdatasync` (`File::sync_data`), which the `WORKER` seccomp table does not list — confirmed live (`fdatasync(14) = -1 EPERM`), unlike the tolerated calls above, this one is a genuine gap (no code path treats it as expected). Adding it is a Rust change, out of this shell/CI-only slice's scope; left open. Next: add `fdatasync` to `WORKER` (`crates/detent-platform/src/sandbox/seccomp.rs`) and revisit item 3 (CLI/UI renew). Traps: `RUST_LOG` defaults to `warn` (`run.rs`), so `tracing::info!` lines (e.g. the "too soon" line) never reach `serve.log` unless a caller sets it; a renewal is a second install, which needs `TOLERATED_WORKER_EPERM` above or the job's own EPERM check fails.

## 2026-09-27 - Phase 6 S1: schedule the next check by the due time (STAGE4 4.3 item 5, slice S1)

After a round the loop no longer always sleeps `CHECK_INTERVAL` (1 h): `next_check` (`detent/src/acme.rs`) takes the earlier of `CHECK_INTERVAL` and the time until `detent_acme::due_at` (new, `schedule.rs`) says the served or new certificate is due — the start of the ARI window when one is known, else two thirds of its lifetime — floored at a new `MIN_CHECK_INTERVAL` (1 min, matches `FIRST_RETRY`) so a due certificate whose install keeps failing is not polled without bound. `Outcome::Renewed` and `Outcome::NotDue` now carry the `not_before`/`not_after` (and, for `NotDue`, the ARI window) the loop needs; `Held` gained `not_before` for the same reason. Backoff after a failure is unchanged. Logged at `tracing::debug!` (fires every round). Closes the trap that blocked slice S2's short-lived-CA CI test: a 5-minute certificate is now rechecked near its own due time (about 198 s), not after a full hour.

## 2026-09-27 - OFFLOAD T3: renew-now button on the Certificates page

`useRequestCertRenew` (`web/src/api/system.ts`) posts to `POST /api/v1/system/cert/renew` and invalidates the cert query on `202`. The Certificates page shows a "Renew now" panel gated on write scope (`useWriteGate`, disabled with reason otherwise, disabled while pending): success shows `cert-renew-requested`, errors show the localized server message (`web-cert-renew-not-acme`, `web-cert-renew-unavailable`) via `useApiErrorMessage`. Audit page needs no change: `audit-op-cert-renew` for the `cert_renew` op already exists and is tested. Tests cover read-only gating, 202 + refetch, 409, 503, and pending-disabled.

## 2026-09-27 - OFFLOAD T2: root-proof webadmin write-failure test

`setup_with_force_reports_a_write_failure_as_a_credential_failure` swaps `users.json` for a symlink to a saved copy: `load` reads through the link, `create` reports `UserExists`, and `set_password`'s atomic write refuses the link (`AtomicError::Symlink`, never follows symlinks for any user including root). Keeps name, `Exit::Failed`, and the credential-failure note. Removed the §1.4 known-state sentence in the same commit.

## 2026-09-27 - OFFLOAD T1: CLI-only build clippy errors

T1 reproduce gate passes: `cargo clippy -p detent --all-targets --no-default-features --features module-hosts,init-systemd -- -D warnings` reports no issues. `failed()` test gated on `update`; the two `mut` bindings restructured so `#[cfg(feature = "update")]` selects elements, not statements. Two more tests needed the same gate for this feature set (found by running the gate, not named in the task): `update_operation_maps_without_side_effects` (no `update` subcommand) and `a_cli_apply_on_a_commit_confirm_module_never_leaves_an_unenforced_commit` (no `network` module). Feature tests pass: 105 + 7. Traps: `git stash` in this repo risks 79 unrelated stashes; verified via an isolated worktree instead.

## 2026-09-27 - Phase 6 R2b: rate-limit "renew now" (STAGE4 4.3 item 2)

Closes the first R2 trap below. `MIN_FORCED_INTERVAL` (one hour) gates a forced order: `renew_once` skips a `RenewNow`'s order and falls back to the ordinary due check when one was already ordered inside the interval, logging the last order time and the next allowed one; a due renewal is never gated by this. `run_loop` tracks `last_order` (set on every successful `issue()`, install or not) across rounds. Separately, a `RenewNow` that arrives while the loop is in a backoff wait after a failure no longer cuts that wait short: it is logged and the same full delay is waited out again; only the round after the backoff is forced (and still subject to the interval). A held pair is retried regardless of either rule, since a retry is not a new order.

## 2026-09-27 - Phase 6 R2: "renew now" end to end on the server (STAGE4 4.3 item 2)

`POST /api/v1/system/cert/renew` (write scope, CSRF, `Operation::CertRenew`) sends `RenewNow` through the worker's `AcmeRenewer` and answers `202 {"requested": true}`; `409 web-cert-renew-not-acme` without an acme process, `503 web-cert-renew-unavailable` when the channel is closed. Each answer after authorization writes one `cert_renew_requested` record to the auth log (`detent-auth.jsonl`): the engine cannot write the ops audit for an operation it does not run. `spawn_installs` splits the worker's end once (`acme_link`): the server half goes to the install thread, the renewer into `AppState` (`with_cert_renewer`, trait `detent_web::CertRenewer`). In the acme process, a readable channel during the wait is read (`next_request`): `RenewNow` starts a forced round at once (it renews a certificate that is not due; a held pair is installed first), EOF ends the loop, anything else ends it with a warning. A `RenewNow` recorded during `hello` or an install forces the next round, with no wait. The engine keeps `CertRenew` `Unsupported`, so the MCP tool `cert_renew` still answers `ops-unsupported`. Next: `detent cert renew` and the UI button (item 3). Traps: a second `RenewNow` that arrives during a round's order (not during its install) stays in the socket and starts one more forced round — at once if that round succeeded, or only after its backoff wait if it failed (R2b, above).

## 2026-09-27 - Phase 6 C4: `detent serve` gets and serves a Pebble certificate, confined

`scripts/acme-serve-check.sh` (CI job `acme-serve`: BIND 9 and Pebble by digest, TSIG key made per run) runs `detent serve` as root under `strace -ff` with `tls.bootstrap = "acme"` and the RFC 2136 provider. A local end-to-end run (x86_64 glibc, native BIND 9.18 with the script's config, Pebble v2.10.1) passes: the listener serves a leaf issued by `Pebble Intermediate CA` with `DNS:serve.detent.test`; the acme process runs as `detent` with `NoNewPrivs`, `Seccomp: 2` and Landlock; SIGTERM to the process group of `serve` (as systemd's KillMode=control-group) ends all four processes (the monitor ends by SIGTERM; it has no handler, by owner decision); no EPERM in the acme process or the worker outside the tolerated calls. Fixes the run needed: `start_acme` creates the credentials directory before the fork (Landlock skips a missing path); the RFC 2136 exchange bounds `connect` on a thread, because `TcpStream::connect_timeout` issues `ioctl(FIONBIO)`, which `ACME` refuses; MONITOR gains `mkdir` and `flock` (the monitor was killed by SIGSYS on every x86_64 start), WORKER gains the x86_64 legacy forms `mkdir`, `chmod`, `unlink`, `open` and `epoll_wait`, each proven by the trace. Tolerated EPERM: acme `access("/sys/devices/system/node/node1")` (mimalloc); worker the same and `prctl(PR_SET_NAME)`. Next: the job on a real runner (`workflow_dispatch`), and the aarch64 run. Traps: strace pads `= 0` with spaces; the monitor's children stay zombies after it dies in a container without a reaper.

## 2026-09-26 - Phase 6 C3c: `serve` starts the acme process (ADR-015)

With `tls.bootstrap = "acme"`, preflight checks the `[acme]` settings and that the credentials directory and `tls.cert_dir` are under the state root, and keeps the provider it builds (the secret is read as root before any fork). `run` forks the acme process after the runner and before the pair (`start_acme`, `fork_acme`): the child drops the runner handle and the configuration, the parent drops the provider. The worker answers on a thread once its `CertStore` exists; the monitor drops its end and reaps the process last. The wait between rounds ends when the worker closes the channel (`wait_or_peer`). Next: C4 (CI Pebble job runs `serve`'s acme process under real confinement; `strace -f` proof of the `Acme` table). Traps: the credentials directory must exist and be writable by uid `detent` before start (Landlock skips a missing path); the acme `Hello` times out after 60 s if the worker is slow to bind.

## 2026-09-26 - H17 core: Rekor body leaf and SET verification (STAGE4 4.2 item 1)

The Merkle leaf is now `SHA-256(0x00 ‖ canonicalizedBody)`, and step 6 verifies the Rekor SET (`inclusionPromise`, now required) with the embedded Rekor key over the RFC 8785 JSON `{"body","integratedTime","logID","logIndex"}`. This closes the 2026-09-25 SET gap below: `a_forged_integrated_time_is_refused` now fails with the SET check removed. Real Rekor vectors check both formats: a public-good SET (`rekor-public-good-set.json`, from sigstore-go) and a staging inclusion proof (`rekor-staging-proof.json`, from sigstore-python). The old `bad-set.json` is now `bad-inclusion-path.json`; the new `bad-set.json` carries a SET from another key. All fixtures were re-minted. `a_v03_single_certificate_bundle_passes` covers the `verificationMaterial.certificate` form. `h17-set-partial.patch` is deleted.

Still open in H17: step 1 (`release.yml` ships a cosign messageSignature bundle), step 5 (the checkpoint is not parsed as Rekor's signed note), step 6 (unknown kinds fall through to hashedrekord), step 7 (placeholder trust files, no Fulcio intermediate), step 8 (a captured real release bundle needs a release tag). Rekor v2 entries carry no SET and would be refused.

## 2026-09-26 - STAGE3 PARTIAL items closed

40 commits (`e9d209c`…`8117bda`) close the §11.9 PARTIAL items, the vacuous
tests and the §12 follow-ups: STAGE3 §11.10 has the table and the short
"Still open" list (owner, testhost or Phase 6). Highlights: Rekor SET and
RFC 6962 leaf verified against real Rekor data (H17); chrony, dnsmasq and
network apply are linear (M21); the engine checks web/MCP scopes and audits
denials (M4); a torn audit line no longer blocks mutations (M3); rollback
keeps edits made in the confirm window (M7). Allow count 111. The build
setup (sccache, mold, Cranelift) is per machine: `docs/TOOLS.md`.

## 2026-09-25 - STAGE3 REOPEN items closed; ARCHITECTURE.md

All nine REOPEN items from the §11.9 verification pass are fixed, each test
first: M23 `977f942`, M8 `0a11fb6`, M25 `f044538`, L-OPS17 `7587e2e`
(missing target refused as `ops-target-missing`), L-WEB16 `6c59a65`
(sweeper started on the serve runtime), H9 `dcfdb0d` (first request within
the header timeout), H23 `9737985` (deny-list rebuilt in
`privsep/exec_deny.rs`), H6 `73e7c88` (validators and service commands run
in an unconfined **runner** forked before the monitor confines itself).
`docs/ARCHITECTURE.md` added for security auditors. SECURITY_HARDENING
updated for each change, and its stale "capability drop fails open" claim
corrected (`require_caps` is on for the monitor). Allow count 113.

## 2026-09-25 - H20 fuzz: network interface order is a validation error

Owner decision (2026-09-25): `validate` flags interfaces that are not in name order (`network-interface-order`, Error). `to_model` reads interfaces back sorted by name, so only a sorted model survives apply unchanged (invariant 3). The fuzz edit target skips models with validation errors, so this closes crash `2c880b5d…` (interfaces `[XXXXXXXXX, Pl]`). UI/API consequence: a client must send interfaces in name order, or it gets this error.

Verify: `interfaces_out_of_name_order_are_an_error` failed before the fix (no diagnostic) and passes after. `cargo test -p detent-module-network --all-features` 54 + 22 passed; the crash input exits 0; `fuzz_network_edit`, `fuzz_network_roundtrip` and `fuzz_network_parse` each ran 120 s clean. `bun run i18n:check` OK (272 ids). Workspace `cargo test --all-features --no-fail-fast`: 1911 passed, 1 failed (the known uid-0-only webadmin test).

## 2026-09-25 - H20 fuzz: network round-trip losses fixed

A local run of all 29 fuzz targets for 60 s each at `675aca2` (as CI does) failed only `fuzz_network_edit` and `fuzz_network_roundtrip`. The CI artifact and full log were out of reach from the cloud container. Fixed in `crates/modules/network/src/lib.rs`:
1. **Bridge lost silently.** networkd and NM renderers dropped `bridge`, and `networkd_round_trips` stripped bridges before comparing. Now networkd and NM refuse a bridge, ifupdown refuses a memberless one, and the round-trip check (`round_trips`) keeps bridges. User-visible: a bridge edit on networkd/NM returns `Unsupported` instead of vanishing.
2. **Own model lost on a mixed document.** The no-op shortcuts built the model from directive lines only, but `to_model` reads all lines. `apply` now returns an empty report when `to_model(doc) == model`.
3. **(fuzz round 1)** ifupdown `iface X inet6 dhcp` also set `dhcp_v4`. The family now comes from the third word.
4. **(fuzz round 2)** The positional path had no round-trip check. It now restores the document and refuses with `Unsupported` when the result would not read back as the model.

Open, owner decision (§12): `to_model` returns interfaces sorted by name, so a valid model not in name order fails invariant 3 (fuzz crash `2c880b5d…`, source `"— nnnw"`, interfaces `[XXXXXXXXX, Pl]`). This predates this session.

Verify: regression tests `a_bridge_is_refused_where_the_backend_cannot_hold_it`, `a_mixed_document_applies_its_own_model_as_a_noop`, `an_inet6_dhcp_stanza_enables_only_dhcpv6`, `a_positional_edit_that_would_not_round_trip_is_refused` each failed before its fix. `renderers_round_trip_vlan_bridge_routes_per_backend` now expects `Unsupported` for the lossy cases and exact model equality for NM. `cargo test -p detent-module-network --all-features` 53 + 22 passed; clippy and fmt 0; lib.rs 3005/3005 lines covered. All four crash inputs exit 0; 120 s runs clean for roundtrip (722,508 runs) and parse (1,873,515 runs). Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - H20 crates/modules back to 100%; last new suppression removed

- `bb2f054`: removed the nfs trailing-`\` checks in `render_line` and `validate_client`. Earlier checks there already refuse any `\`, so they could never fire. `validate_export`'s reachable check stays.
- `1a5eb24`: split `apply_networkd_sections` into helpers and removed its four-lint `#[allow]` (added by `2febdc8`, H16). The helpers are `edit_networkd_sections` (returns `Result`, so the three unreachable `Err` arms became `?`), `networkd_scopes`, `pair_by_scope`, `splice_surplus`, `networkd_round_trips` and `commit_lines`. Behaviour is unchanged. Allow count 115 → 114.
- This commit: `render_netplan_without_a_plain_ethernet_writes_no_ethernets_key`. The last uncovered module line was the implicit "no ethernets" path of `render_netplan`. It was a real untested case, not a tool artifact.

Verify: full CI-shaped coverage run (clean, workspace `--skip sandbox::linux::tests`, root sandbox run, merge): core, i18n, ops, modules 100.00%; platform 92.56; web 97.75; detent 95.23 (measured as root); acme 87.10. `PASS: all coverage thresholds met`. `cargo test -p detent-module-network --all-features` 49 + 22 passed.

## 2026-09-25 - H20 core, i18n and ops coverage back to 100%

Tests only. detent-core, detent-i18n and detent-ops reach 100% line coverage. What the tests cover:
- Conformance: the invariant-5 branch where a refused probe leaves text that does not re-parse.
- Audit chain verify errors: invalid JSON, missing chain metadata, a broken link, a non-NotFound IO error.
- Audit record and query edge cases: an empty existing log, a path with no parent, `limit: Some(0)`.
- The engine's `CheckFailed` refusal.
- Network apply arms: the positional editor, headerless networkd directives, unpaired removal, the lossy-reorder refusal, netplan with and without extras.

Two assertions in tests were re-wrapped so their message arguments are not on separate never-run lines; each is the same assertion as before. crates/modules is at 99.89% (11356/11368). The remaining 12 lines: nfs dead continuation checks (§12 follow-up), three unreachable `Err` arms in `apply_networkd_sections`, and one closing brace that llvm-cov attributes oddly.

Verify: tests of the four touched packages 287 passed; fmt 0; clippy (four packages) `-D warnings` 0. Implementor: Sonnet subagent; orchestrator reviewed the diff (all hunks in test modules).

## 2026-09-25 - H20 detent crate coverage back over the floor

`crates/detent/` read 91.09% against its 95% floor. New tests, and no production change, bring it to 95.42% (7440/7797) in the full CI measurement, measured as root. CI measures unprivileged, which trades a few root-only lines for the MCP HTTP serve path; all new tests pass as uid 65534. What the tests cover:
- MCP startup refusals: missing, empty or unreadable token store; corrupt commit marker.
- MCP pending-commit recovery on startup.
- MCP stdio and HTTP end to end, including the bearer gate, busy refusal and SIGTERM.
- The MCP executor's scope and dry-run behaviour.
- One-shot command start failures.
- `update` refusing closed without a trust root.
- Restart health checks.
- The terminal password prompt and echo guard on a real pty. A dev-only `rustix` `pty`/`termios` feature was added; `Cargo.lock` is unchanged.

The orchestrator removed one delivered test, `serve_as_root_without_the_worker_account_refuses_before_forking`. It returned early when not root, so in CI it would pass without asserting anything (D2). Still uncovered: the real serve fork, which confines the process irreversibly; `run_update` after the trust root, which is unreachable while `trust::embedded()` refuses; the service restart step; and stream-write `?` lines.

Verify: `cargo test -p detent --all-features --no-fail-fast` 183 unit passed (1 known uid-0-only failure) + 18 integration passed; as uid 65534 all pass (implementor run). fmt 0; clippy `-p detent --all-targets --all-features -D warnings` 0. Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - H20 detent-web coverage back over the floor

detent-web read about 95.7% on Linux against its 97% floor. 25 new tests, and no production change, bring it to 97.75% (9097/9306) in the full CI measurement. The tests cover: secret redaction in module views, scope refusal plus its audit record, pending-commit, commit, backup and service routes through the full stack, malformed module ids, update-check stamps, user and token store refresh after external edits (deleted file, directory in place of the file), redacted `Debug` for user and token records, TLS pair framing errors, legacy two-file bootstrap and ACME chains, rotation of an unparseable bootstrap cert, and GeneralizedTime / misshapen validity parsing. Still uncovered: failure arms inside tests, the already-ignored timing test in `password.rs`, and the live release-feed check. Noted: `UserStore::refresh_locked` is dead code behind an existing `#[allow(dead_code)]` (§12).

Verify: `cargo test -p detent-web --all-features` 340 lib (2 ignored, both pre-existing) + 9 tls passed; lib as uid 65534: 340 passed. fmt 0; clippy `-p detent-web --all-targets --all-features -D warnings` 0. Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - L-MODA12 module template is instantiated and tested in CI (STAGE3)

The finding's premise is out of date: `_template` has been a workspace member (`detent-module-template`) since the exclude was dropped, so it compiles and tests with the workspace. The README still said it was excluded. What was really broken: the copy recipe kept the package name `detent-module-template`, so every copy failed with "two packages named `detent-module-template`". The recipe now also renames the package and crate names. `scripts/template-check.sh` (`--id`, `--keep`, `--dryrun`, `--verbose`) runs the recipe on a `git archive` copy of HEAD and checks the copy with fmt, clippy `-D warnings` and tests. CI runs it in the Rust job. The template's `render_line` TODO now says to reject every character the upstream parser treats as syntax, not only line breaks.

Verify: the old recipe failed with the duplicate-package error. `scripts/template-check.sh -v` now passes (copy: 28 unit + 16 conformance). shellcheck 0; `shfmt -d -i 2 -ci` 0; `cargo test -p detent-module-template --all-features` passes.

## 2026-09-25 - L-MODB7 network conformance: routes, probes, renderer refusals (STAGE3)

The two no-op `prop_filter`s are gone. The model strategy now generates 0–2 routes with a family-matched `via`. There are 21 new injection probes: route `to`/`via` with `;`, `$( )`, whitespace, `#`, `"`, `[ ]` and `=`, plus address, DNS, gateway, name and VLAN-link probes. Before the fix, `route_to_probe("0.0.0.0/0; reboot")` was accepted by networkd, netplan and ifupdown (`invariant_5_injection_probes_are_rejected` failed). Every other field probe was accepted too. The renderers now refuse bad values themselves: `check_route` checks that `to` is `default`, a CIDR or an IP, and that `via` is an IP (required on ifupdown's shell `up ip route add` line). `check_interface` enforces name, VLAN-link and bridge-member charset, CIDR addresses, per-family gateways and IP DNS servers. The line-break check runs first, so `\n\r\0` still map to `LineBreakInValue`. Render-before-mutate still holds. A file that already holds a refused value and equals the model is a no-op (invariant 2).

Finding: L-MODB8 was marked done, but `render_nm` silently dropped routes. It now returns `Unsupported`, and the NM case of `renderers_round_trip_vlan_bridge_routes_per_backend` asserts that. Follow-ups (§12): `validate` does not flag the new name rule; a leading `-` in a name is allowed; `is_valid_cidr` accepts `+24`; a `vlan_id 0` document may break invariant 2 (unverified).

Verify: `cargo test -p detent-module-network --all-features` 43 unit + 22 conformance passed; clippy `-p detent-module-network --all-targets --all-features -D warnings` 0; fmt 0. Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - M16 verifier negative fixtures and honest SCT/SET claims (STAGE3)

`gen-fixtures` mints `bad-body-sig` and `bad-body-key`. Each is a tlog body that disagrees with the envelope, with the inclusion proof and checkpoint valid over that body, so only body agreement can refuse it. It also mints `wrong-digest` (a validly signed bundle for another file). `bad-sct` is renamed `bad-checkpoint-sig`, which is what it corrupts. The rename landed by mistake in `216d326`; this commit updates its references. Existing fixture bytes are unchanged; the three new fixtures chain to the committed root. PLAN §2.9 and ADR-014 no longer claim SCT signature verification or Rekor SET verification. They now state what is checked: SCT list presence, inclusion proof plus signed checkpoint, body agreement, and statement digest.

Gap (open, H17): a forged `integratedTime` is refused today only because the verifier hashes the whole tlog entry as the Merkle leaf. Real Rekor hashes the body only, and there only the unverified SET binds `integratedTime`. `a_forged_integrated_time_is_refused` pins today's behaviour and names the gap. Also noted: `bad-set.json` corrupts a path hash and has nothing to do with a SET, and ADR-014 step 6 says "certificate hash" where the code compares public keys.

Verify: with `verify_body_agreement` made to return `Ok(())`, both body tests fail (`left: Ok(()) right: Err(SetInvalid)`); restored, they pass. `cargo test -p detent-update --all-features` 64+3+1+18 passed; clippy `-p detent-update --all-targets --all-features` 0; rustfmt check 0. Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - H20 detent-platform coverage back over the floor

The Linux coverage gate failed with detent-platform at 89.74% (floor 92%). 45 new tests, and no production change, lift it to 92.56% (7224/7805) in the CI measurement: a workspace llvm-cov run with `--skip sandbox::linux::tests`, then the root sandbox run, then `coverage-merge.sh`. The tests cover: monitor write refusals (external check reject/fail, missing parser, non-UTF-8, parse/validate errors, target is a directory), new-execution-directive detection for every module, commit-marker state errors, crash recovery (binding gone, non-mutating or no-longer-allowed action, real restore), rollback with a failing service replay (deadline and exit), staged-image checks (missing, symlink, hard link, group-writable dir, wrong length/digest), `materialize_staged` refusals, `replace_binary` refusals, `swap_running_binary` refusals, and three worker response mismatches. The floor is unchanged. Still uncovered: confined-child code in `sandbox/linux.rs` (ratchet note), tracing field lines, and I/O failures that cannot be forced as root.

Verify: `cargo test -p detent-platform --all-features` 299 lib passed plus the integration suites; the lib binary as uid 65534 with `--skip sandbox::linux::tests`: 290 passed. rustfmt check 0; clippy `-p detent-platform --all-targets --all-features -D warnings` 0. Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - M20 aligned entry edits (STAGE3)

The Myers diff moved from `detent-ops` into `detent_core::align` (generic `align<T: PartialEq>`, `Step`, `MAX_EDIT_DISTANCE`, fallback `replace_all`); `detent-ops::diff` now calls it. `Document::plan_entries` / `apply_plan` / `edit_entries` (detent-core `doc.rs`) align the model with the existing entry lines. Unchanged lines stay byte-identical and in place. A changed entry is rewritten in place. A deleted entry loses its line. A new entry goes after the previous kept entry, in the same section. A new section header goes at the end of the previous section. Rendering and the line-break check run before any edit, and the document is normalised once through `rebuild` (M21). hosts, samba, nfs, mounts, resolver and `_template` use it. The resolver's `plan_slot`/`Planned` are gone, and the unbound "misplaced" finding is now `Severity::Error`. Past the edit-distance cap the plan falls back to positional pairing. chrony, dhcp (dnsmasq) and network moved to it later under M21; the networkd section-aware edit builds its own `EntryPlan`.

Verify: `hosts dropping_the_first_entry_rewrites_no_other_line` (before: changed_lines 2), `samba deleting_a_directive_does_not_move_later_directives` (before: changed_lines 3), `resolver an_appended_hardening_entry_lands_in_server` (before: changed_lines 2) failed before the fix and pass after. 21 new core tests for `align` and the helper. Removed: resolver `plan_slot_*` tests (the function is gone; replaced by `apply_aligns_each_flavor_with_its_own_lines` and `a_refused_flavor_leaves_every_flavor_untouched`). `cargo fmt --all --check` 0; clippy on the eight touched packages `--all-features -D warnings` 0; their tests 523 passed, 0 failed. Implementor: Opus subagent; orchestrator reviewed the diff.

## 2026-09-25 - H20 size baseline re-cut

CI Size check failed on `full-default-aarch64-musl`. Measured locally with the CI pins (`cargo-zigbuild` 0.23.2, zig 0.16.0, Rust 1.98.1): full 5,272,560; full+ui 6,092,784; resolver+web 4,757,616; CLI-only 2,104,824 (after the C1-c `update` gate). The oldest commit in this repository, e4713de, already builds to 5,225,520 (full) and 3,015,088 (CLI), so the growth over the 2026-09-10 baselines predates STAGE3 and the squashed history cannot attribute it. Owner approved the re-cut (2026-09-25). Full, ui and CLI rows re-cut; tolerance stays 3%; the PLAN §4.1 budgets are unchanged, and every row is under its budget. resolver+web is within tolerance and was not changed.

## 2026-09-25 - C1-c verifier behind a detent-platform `update` feature (STAGE3)

C1-c made the monitor verify the Sigstore bundle, so `detent-platform` linked `detent-update` → `rustls-webpki` → aws-lc-rs in every build, including the CLI-only build with no self-update. The CLI-only aarch64-musl binary grew to 3,064,368 bytes (baseline 1,712,952; budget 3 MiB). Owner decision (2026-09-25): gate the verifier. `detent-platform` now has an `update` feature (`dep:detent-update`); `detent`'s `update` feature enables it. The monitor's bundle check moved into `verify_release`: with `update` it runs the same check as before; without it, every staged release is refused (`VerificationFailed`, fail closed). The downgrade check and staging code are unchanged. CLI-only binary: 2,104,824 bytes, and aws-lc-rs is no longer in its tree.

Verify: `privsep::monitor::tests::a_build_without_the_update_feature_refuses_a_valid_release` (default features) passes, and fails when the stub returns `Ok(())`. CI runs it in a new step, because `--all-features` links the verifier. `cargo fmt --all --check` 0; workspace clippy `--all-features` 0; clippy `-p detent-platform` (no features) 0; clippy CLI-only feature set 0; `cargo test -p detent-platform --lib` 252 passed; `cargo test --workspace --all-features --no-fail-fast` 1759 passed, 1 failed (uid 0 only, see L-SUP13 entry).

## 2026-09-25 - L-SUP13 inclusion path cap (STAGE3)

`bundle::parse` refuses an inclusion path longer than `MAX_INCLUSION_PATH` (64) before it decodes any hash (`decode_path`). `root_from_path` already refused `index >= size` and a non-empty path at size 1 (`root_from_path_singleton_rejects_extra_nodes`); `root_from_path_refuses_an_index_outside_the_tree` now pins the index case.

Verify: `bundle::tests::refuses_an_inclusion_path_longer_than_the_cap` failed before the fix (65 hashes parsed) and passes after. `cargo fmt --all --check` 0; workspace clippy `--all-features -D warnings` 0; `cargo test --workspace --all-features --no-fail-fast` 1759 passed, 1 failed (`webadmin` `setup_with_force_reports_a_write_failure_as_a_credential_failure`, which fails only as uid 0 in the cloud container and passes as uid 65534). Jev (`jev-1.13.0`) routed this item first (conf 0.59); complex reasoning by the default model.

## 2026-09-24 - H10 MCP half: per-request token verification

Closed the MCP side of H10. `detent-mcp`'s `check_auth` no longer reads
`DETENT_MCP_TOKEN` per call: the bearer the binary resolves once at startup
is an `McpServer` field and arrives as an explicit `check_auth(presented, op)`
argument at all 17 tool sites. The verifier behind it is now
`StoreVerifier { state_root }` (`crates/detent/src/mcp.rs`), which runs
`TokenStore::load(..)?.authenticate(token, now)` on every check — every tool
call, and every HTTP request through the axum bearer gate — so a token
revoked through another store handle (what `detent token revoke` does from a
second process) or past its deadline is refused on the next call, with no
restart. The HTTP gate keeps the constant-time comparison against the
startup token as well, so a read-scoped REST token still cannot borrow the
MCP token's scopes. Identity labels are `token:<id>`;
`ConstantTimeTokenVerifier` no longer slices the presented token
(`mcp-token:<prefix>` leaked eight characters of the secret and panicked on
a non-ASCII boundary) and labels from the SHA-256 handle instead.

Verify: `cargo test -p detent --features mcp mcp::tests` (7 passed);
`cargo test -p detent-mcp --features mcp` (8 passed);
`cargo test -p detent --features mcp --test binary mcp` (2 passed);
`rustfmt --edition 2024 --check` on both touched files = 0;
`cargo clippy -p detent --features mcp --no-deps -- -D warnings` = 0 and
`cargo clippy -p detent-mcp --features mcp --no-deps -- -D warnings` = 0.
Failing-first: `a_revoked_token_is_refused_on_the_next_call` failed against
the pre-fix wiring ("a revoked token was still accepted on the next call"),
`an_expired_token_is_refused_on_the_next_call` ("an expired token was
accepted"), `the_identity_label_is_the_token_id` (left `mcp-token:<8-char
slice of the secret>`, right `token:<id>`).

## 2026-09-24 - H3 journal flag on WriteTarget (STAGE3)

`Request::WriteTarget` now carries `journal: bool`. The engine sets it only for commit-confirm applies (`descriptor.commit_confirm || confirm.is_some()`); the monitor pushes to the rollback journal only when `journal` is true, and when `pending` is `None` clears the journal before pushing so one commit equals one write. `PROTO_VERSION` bumped 1→2. Test `an_unrelated_earlier_write_is_not_rolled_back_by_a_later_commit` applies plain A v1→v2 then commit-confirm B with 1 s window, lets it expire, asserts A still v2 and `rollback_targets==1`.

Verify: test failed before fix (left 2 vs right 1 on `rollback_targets`) and passes after; `cargo test -p detent-platform --all-features` 340 passed 1 ignored; `cargo test -p detent-ops --test engine an_unrelated_earlier_write_is_not_rolled_back_by_a_later_commit` 1 passed; `cargo fmt --all --check` 0; `cargo clippy -p detent-platform -p detent-ops --all-targets -- -D warnings` 0 on touched crates (pre-existing monitor allow-list warnings unchanged).

## 2026-09-24 - C1-e monitor downgrade refusal (STAGE3)

`replace_binary` now parses the staged `tag` as semver (stripping leading `v`, same as `detent-update::policy::version_of`) and refuses unless the version is strictly greater than `env!("CARGO_PKG_VERSION")`. Downgrade stays CLI-only, never over the privsep channel. Test `replace_binary_refuses_an_older_signed_release` plants `older-tag.json` (a valid Sigstore bundle for `v0.0.0`, minted by `gen-fixtures`, older than `0.0.1`) and dispatches tag `v0.0.0`, so only the downgrade check can refuse it.

Verify: `cargo test -p detent-platform replace_binary_refuses_an_older_signed_release` failed before fix (`Replaced` instead of `Error`) and passes after; `cargo test -p detent-platform --all-features` 247+27+22+9 passed; `cargo fmt --all --check` 0; `cargo clippy -p detent-platform --all-targets --all-features -- -D warnings` 0. Standalone check proved `older-tag.json` verifies outside the gate (`OLDER_BUNDLE_VALID`).

## 2026-09-24 - H21 web E2E commit-window repair

Made the E2E API stub model the pending commit state, scoped alert assertions
to the intended panel, and kept the armed commit in provider state when the
TanStack cache update does not trigger a render. The apply flow now verifies
the commit-confirm banner before and after navigation; the failure-state test
scopes its assertion to the privileged-helper panel.

Verify: `bun run typecheck` (0); `bun run lint` (0); `bun test
src/app/__tests__/PendingCommit.test.tsx` (7 passed); `bun run e2e` (22 passed); `bun run test` (443 passed).
## 2026-09-24 - H6 Linux monitor syscall repair

Root trace on testhost named the killer: confined child installed the filter, then died at `open("/dev/null")` (`si_syscall=__NR_open`, Trap oracle). Musl `File::open_c` issues raw `open` (nr 2, x86_64-only), not `openat`. MONITOR gains `dup2`, `arch_prctl`, `access`, `readlink`, `readlinkat`, `ppoll`, `poll`, `open` with both-arch number rows; arch-absent entries skip table construction instead of failing it. Resolving test asserts non-empty per arch plus resolves-on-one-arch.

Verify: `cargo test -p detent-platform --all-features` (339 passed, 1 ignored); `seccomp::tests` (6 passed); fmt=0 clippy=0; aarch64 native check clean (runtime unverified); testhost root `enforce_mode_monitor_can_spawn_a_validator` passes, zero SIGSYS.


## 2026-09-24 - L-SUP18 Pebble pin verification

Resolved and pulled the digest-only Pebble and challtestsrv images. Started
Pebble with the CI `pebble-config.json` shape, including
`domainBlocklist`; the ACME directory responded. Corrected the live-test
documentation to state that missing `PEBBLE_URL` is an error.

Verify: `docker pull ghcr.io/letsencrypt/pebble@sha256:ddf230642b1a584f519f32e347de1b05a6e4c1f6c35c1863b33effeab5f78199` (0);
`docker pull ghcr.io/letsencrypt/pebble-challtestsrv@sha256:12ce21884def456bcf9786542113949e1f19dc7738d2c70e156c2d0c38a1405b` (0).

## 2026-09-24 - H20 CI acceptance repairs

Rejected sandbox tests that self-skipped in unprivileged environments. The
Linux jobs now run the unprivileged workspace suite with those tests excluded,
then run the `detent-platform` sandbox suite as root; coverage has the same
split and merges both profiles. The macOS job installs the `clippy` component,
and the rejected Rust test-policy WIP was reverted.

Verify: `cargo fmt --all --check` (0); `cargo clippy --workspace --all-targets
--all-features -- -D warnings` (0); `cargo test --workspace --all-features`
(1738 passed, 6 ignored, exit 0).

## 2026-09-24 - H18 web coverage repair

Added the `stubFetch()` no-response rejection test. Before the fix,
`bun run coverage:check` failed with `src/test/providers.tsx → 98.48%`; after
the fix, all 73 in-scope files are at 100% lines. `bun test` passes 443 tests.

## 2026-09-24 - STAGE3 §11.3 step 0 testhost provisioning

Provisioned the only permitted Linux host, `testhost`, with the packages and
user-level tools required by STAGE3 §00.5. The host reports kernel `7.3.0-5`,
Landlock present, `fs.protected_hardlinks=1`, 2 CPUs, 3.3 GiB RAM, and 66 GiB
free. No network, firewall, user, sysctl, or kernel settings were changed.

Commands run on `testhost`, in order:

```text
uname -srm
command -v rustup cargo cargo-llvm-cov cargo-fuzz bun
dpkg-query -W build-essential pkg-config clang lld strace samba unbound nfs-kernel-server dnsmasq kea-dhcp4-server chrony
grep landlock /sys/kernel/security/lsm; sysctl fs.protected_hardlinks; nproc; free -h; df -h /
sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential pkg-config clang lld strace samba unbound nfs-kernel-server dnsmasq kea-dhcp4-server chrony
sudo apt-get check
apt-cache policy libbz2-1.0 bzip2 make dpkg-dev clang-21 lld-21
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade libbz2-1.0
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y libbz2-1.0=1.0.8-6build2
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades libbz2-1.0=1.0.8-6build2 build-essential pkg-config clang lld strace samba unbound nfs-kernel-server dnsmasq kea-dhcp4-server chrony
curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.98.1 --component clippy --component rustfmt --component llvm-tools-preview
. "$HOME/.cargo/env" && rustup toolchain install nightly --profile minimal
. "$HOME/.cargo/env" && cargo install cargo-llvm-cov cargo-fuzz
curl -fsSL https://bun.sh/install | bash
version=$(curl -fsSL https://api.github.com/repos/oven-sh/bun/releases/latest | python3 -c "import json,sys; print(json.load(sys.stdin)[\"tag_name\"])" ) && curl -fL "https://github.com/oven-sh/bun/releases/download/${version}/bun-linux-x64.zip" -o /tmp/bun-linux-x64.zip && python3 -c "import zipfile; zipfile.ZipFile(\"/tmp/bun-linux-x64.zip\").extractall(\"/tmp/bun-install\")" && install -d "$HOME/.bun/bin" && install -m755 /tmp/bun-install/bun-linux-x64/bun "$HOME/.bun/bin/bun" && ln -sf "$HOME/.bun/bin/bun" "$HOME/.bun/bin/bunx" && rm -rf /tmp/bun-linux-x64.zip /tmp/bun-install
```

The first apt install exposed a base-library version conflict; the documented
retry with `--allow-downgrades` completed the requested package set. The first
rustup command used an invalid repeated-component form and was corrected. The
Bun installer required `unzip`, so the exact latest release asset was resolved
from the official GitHub API and unpacked with Python's standard library. Bun
verified as `1.4.2`; Rust `1.98.1` and nightly are installed. The cargo tools
also verified: `cargo-llvm-cov 0.9.1` and `cargo-fuzz 0.13.2`.

## 2026-09-23 - STAGE3 acceptance hardening follow-up

Capability-user packaging now transfers `/run/detent` and its staging child to
`detent` before startup, matching the monitor's euid ownership check while the
default root-confined mode remains root-owned. Monitor staging tests now prove
the directory is monitor-owned, rejects group-writable permissions, and keeps
materialized update bytes outside the worker-writable state tree. SCT coverage
now includes a valid non-empty certificate-transparency list as well as the
empty-list rejection.

Verify: `cargo test -p detent-platform --lib` (245 passed); `cargo test -p detent-update --lib` (61 passed); `cargo fmt --all -- --check`; `git diff --check`; `bash packaging/install.sh --dryrun --mode capability-user --binary target/debug/detent`.

## 2026-09-23 - STAGE3 platform, operations, and module hardening close-out

The monitor now writes materialized update images and external-check
candidates under its private `/run/detent/staging` runtime directory instead
of the worker-writable state tree. The systemd unit and tmpfiles configuration
create that directory, while Landlock grants it only to the monitor. Spawn
startup now reaps a worker when monitor confinement or the startup handshake
fails. Update verification accepts the real Sigstore certificate-object and
in-toto payload shape and requires a parsed, non-empty SCT list. ACME fallback
ignores unusable stored pairs and renews bootstrap certificates within seven
days of expiry. Module conformance now runs validation/apply/render/reparse;
network routes and Samba security diagnostics have focused coverage. Audit
queries are bounded and newest-first; no-op applies do not write, arm commits,
or audit; unknown module ids are omitted from audit records; missing targets
remain fail-closed.

Verify: `cargo fmt --all --check`; `cargo clippy -p detent-platform -p detent-ops -p detent-update -p detent-core -p detent-web -p detent-module-network -p detent-module-samba --all-targets --all-features -- -D warnings`; `cargo test --workspace --all-features` (1736 passed, 6 ignored); `bun run api:check`; `bun run i18n:check`; `bun run typecheck`; `cargo build -p detent`. Jev (`jev-1.13.0`) was used only for classification/routing; complex reasoning used the default model.


## 2026-09-23 - STAGE3 H2 commit arming and H21 pending rehydration

Commit-confirm applies now preflight the monitor's pending id, arm only after
the target write, roll back before returning a service-action failure, and
refuse commit-confirm writes without a retained backup. The monitor exposes an
append-only id-only pending query while the web engine keeps the full pending
report; `GET /api/v1/commits/pending` rehydrates and polls the UI. Synthetic
module registries are cloned into the monitor so CLI fixtures use the same
revalidation path as production. Added the two operation error translations.

Verify: `cargo test -p detent-ops` (104 passed); `cargo test -p detent-platform` (335 passed, 1 ignored); `cargo test -p detent-web` (325 passed, 2 ignored); `cargo test -p detent` (161 passed); `cargo test -p detent-mcp --features mcp` (8 passed); `bun run api:check`; `bun run typecheck`; focused web tests (11 passed).

## 2026-09-23 - STAGE3 H1 monitor lifetime and recovery

The monitor now holds an exclusive `monitor.lock` for its lifetime, recovers
leftover pending-commit markers before serving, rolls back and clears pending
commits on every monitor exit, and reports recovery. One-shot CLI applies to
commit-confirm modules fail closed because they cannot enforce the confirmation
window.

Verify: `cargo test -p detent-platform pending_commit_rolls_back` (1 passed); `cargo test -p detent run_monitor_recovers_a_leftover_marker` (1 passed); `cargo test -p detent a_cli_apply_on_a_commit_confirm_module_never_leaves_an_unenforced_commit` (1 passed); `cargo check -p detent --tests --all-features`.

## 2026-09-23 - STAGE3 L-BIN12 FFI error channel

The C ABI now exposes `detent_last_error_code`, eagerly parses FFI documents,
rejects malformed or non-`HostProfile` defaults JSON with typed errors, and
records an error for every NULL return. The generated header and FFI contract
document the additive accessor and compatibility alias.

Verify: `cargo fmt -p detent-ffi`; `cargo test -p detent-ffi --lib --test ffi` (19 passed); `cargo clippy -p detent-ffi --all-targets --all-features -- -D warnings`; `cbindgen --config crates/detent-ffi/cbindgen.toml --crate detent-ffi --output include/detent.h --verify`.

## 2026-09-23 - STAGE3 H22, L-WEB17, L-MODA8, and L-MODA9

CSRF origin checks now derive the expected origin from exactly one request
authority (URI authority or Host header), reject ambiguous sources, and find
session cookies across split Cookie fields. NFS validation warns for default
`sys`, explicit `sys:krb5p`, and world exports; hosts validation rejects IPv6
localhost aliases as non-loopback.

Verify: `cargo fmt --all --check`; `cargo test -p detent-web csrf::tests` (15 passed); `cargo clippy -p detent-web --all-targets --all-features -- -D warnings`; `cargo test -p detent-module-nfs validate_` (11 passed); `cargo test -p detent-module-hosts` (67 passed). Jev (`jev-1.13.0`) routing only: root-boundary slice confidence 0.48, destructive noul 0.39; complex reasoning by the default model.

## 2026-09-23 - STAGE3 H23 step 2: monitor revalidates candidate content

The privileged monitor now parses and validates candidate bytes through the
compiled module registry before the atomic target write, rejects newly added
root-execution directives, and runs external checks before changing the file.
Production monitors receive the detected host profile. Synthetic engine tests
inject their existing test module through the monitor registry; platform
fixtures use the enabled samba module.

Verify: `cargo fmt --all --check`; `cargo clippy -p detent-platform -p detent-ops -p detent --all-targets --all-features -- -D warnings`; `cargo test -p detent-platform --lib` (241 passed); `cargo test -p detent-platform --test privsep_e2e` (22 passed); `cargo test -p detent-platform --test service_hooks` (1 passed); `cargo test -p detent-ops --test engine` (55 passed). Jev (`jev-1.13.0`) routing only: root-boundary slice confidence 0.48, destructive noul 0.39; complex reasoning by the default model.

## 2026-09-23 - Phase 10 close-out: libdetent C ABI and API/MCP readiness

`detent-ffi` (10 entry points, `deny(unwrap/expect/panic/unsafe)` + `unsafe_code`, `DETENT_ABI_VERSION`, `include/detent.h` via `cbindgen.toml`, `examples/ffi-c/main.c`, `publish=false`) and `detent-mcp` (17 tools one per `Operation`, `every_operation_has_a_tool` + `tool_schemas_match_rest_shapes` against `docs/openapi.json`, token auth `DETENT_MCP_TOKEN` fails-closed, stdio + streamable-HTTP `127.0.0.1:3334`, default build excludes `rmcp`) are in tree and tested. CI covers Phase 10: `rust` job (`fmt`, `clippy --all-features`, `cargo test --workspace --all-features`, `cbindgen --verify`, build+run C example), `ffi-soundness` (Miri on `detent-ffi`, nightly), `ffi-semver` (`cargo-semver-checks 0.50.0` vs `origin/main`). `docs/FFI.md` (versioning/SONAME, ownership, thread safety, hostile-input guard, CI section) and `docs/API.md` MCP + parity sections are current. FreeBSD C-example CI remains deferred per PLAN §1.6 tier-3 / Phase 11 parked (recorded in PLAN §9 change log 2026-09-22) — the deliverables line's "Linux and FreeBSD" is satisfied on Linux, FreeBSD gated by Phase 11. PLAN §5 Phase 10 marked `[x]`.

Verify: `cargo test -p detent-ffi -p detent-mcp --features detent-mcp/mcp` 23 passed; `cargo test -p detent-ops` 103 passed; `cargo test -p detent-web` 322 passed; `bun test BackupsPage` 10 passed (stubFetchByUrl with `expected_hash` body `{"expected_hash":CURRENT_HASH}` asserted in success test; pre-batch baseline at `f3309b6` via worktree was also 10 passed on queue stubs); `cbindgen --config crates/detent-ffi/cbindgen.toml --crate detent-ffi --output include/detent.h --verify` EXIT 0 (`WARN` skips only; `include/detent.h` and `/tmp/detent.h` byte-identical 201 lines — prior `/tmp` EXIT 2 was missing-file, not drift); C example `OK: parse + to_model_json + apply_json + validate_json + schema_json + defaults_json`; CI already covers cbindgen/C-example/Miri/semver + workspace smoke (`cargo test --workspace --all-features` enables `detent-mcp/mcp` and hits `smoke_lists_tools_and_executes_list_modules_and_get_module`).
Jev (`jev-1.13.0`, live POST) used only for classification/routing; complex reasoning by default model: `next_slice` `close_phase10` conf 0.24 (p=0.43 over `ci_jobs` 0.32, `mcp_transport_ready` 0.14, `schema_parity` 0.11), destructive `noul` 0.04.

## 2026-09-23 - hosts per-family `localhost` + update lints and CI gate

`hosts::validate_canonical_uniqueness` now keys by `(name, address-family)` so `127.0.0.1 localhost` and `::1 localhost` no longer `DUPLICATE_CANONICAL`; pinned with `validate_accepts_dual_stack_localhost` (`9350771`). `real_transport.rs` trims to crate precedent `#![allow(clippy::expect_used, clippy::unwrap_used)]` and replaces `n as usize` with `usize::try_from`; gates now `cargo fmt --check` clean and `cargo clippy --workspace --all-targets --all-features -D warnings` clean (pipefail-verified).

## 2026-09-23 - M3-M8 audit, concurrency, and conformance hardening

The operations audit file now uses fsynced, sequence-numbered SHA-256 hash
chains with a verifier and tamper/truncation tests. API scope refusals append
`ScopeDenied` auth records, plan rejects invalid models before any root
validator runs, and restore requires the caller's last-read target hash and
answers 409 on drift. Conformance strategies now generate models containing
embedded newlines and exercise injection rejection; the existing hosts
entrypoint and certificate/key/SAN pairing checks remain covered.

## 2026-09-23 - M22-M25 ACME/update hardening

`detent-acme` now redacts `Issued` private keys and provider request headers in `Debug`, requires HTTPS acme-dns endpoints, models deSEC's RRset API (quoted TXT values and 3600-second TTL), and fails the ignored Pebble test when its required environment is absent. ACME documentation and pinned Pebble images reflect the implemented order flow. `detent-update` policy now sorts parsed releases by semver/date before selection, Merkle path verification rejects singleton paths with extra nodes, and install/rollback fsync the parent directory after rename. Scoped unit tests and clippy pass; doctest is blocked by the concurrently owned ACME transport manifest gap.

## 2026-09-23 - STAGE3 advisories: M12 journald scope, fmt baseline, M13 reopen fix

Per advisory review: STAGE3:467 is M12's binding spec (`tracing-subscriber` fmt + env-filter, serve/mcp only, stderr) — shipped as specified, no second sink. `SECURITY_HARDENING:107` "journald after M12" is forward-looking docs, not M12 scope: journald destination lands with M3/audit work where PLAN §4.1 already names `tracing-journald`. `cargo fmt --check` (unpiped): fails on `detent-update/src/fetch.rs` (H18 file) identically on clean baseline and working tree (`diff` of both outputs empty) — pre-existing, untouched by M12/M13 slices. M13 reopened: STAGE3:473-474's rejection branch requires the FFI.md + lib.rs correction ("panic aborts the host process", `catch_unwind` rejected per ADR-010), now landed in working tree; hostile-input test pins observable half, spec's `guard(|| panic!())` untestable under `panic = "abort"`.

## 2026-09-23 - STAGE3 H11 re-run + C example green

`mcp_stdio_answers_initialize` passes (1 passed, 8 filtered); C example per `docs/FFI.md:160` recipe (`cc -I include examples/ffi-c/main.c target/debug/libdetent_ffi.a`) prints `OK: parse + to_model_json + apply_json + validate_json + schema_json + defaults_json`. Jev routing only; complex reasoning by default model. L-BIN still undefined (no advisory text found in docs/spikes/CI) — awaiting owner definition.

## 2026-09-23 - STAGE3 M13 completed: hostile-input no-panic guard across C ABI

`60f5a7f` adds `hostile_inputs_never_panic_and_report_errors` (NULL on every pointer-taking entry, invalid UTF-8, use-after-free render + silent double-free): 13 FFI tests pass, clippy clean, `cbindgen --verify` clean. No `catch_unwind` per ADR-010 (lints+fuzz make panics structurally impossible; test pins observable half). Jev (`jev-1.13.0`, live POST) routing only: `next_slice` lbin (p=0.59, conf 0.39), destructive noul 0.17; complex reasoning by default model.

## 2026-09-23 - STAGE3 M12 companion pin: refused mcp startup traces on stderr

`resolve_identity` refused paths now `tracing::warn!` (`mcp startup refused: token missing|credential store failed|credential failed`); `mcp_refused_startup_writes_nothing_to_stdout` asserts stdout empty AND stderr contains `mcp startup refused` (non-vacuous: fails pre-warn). Jev (`jev-1.13.0`, live POST) routing only: `next_slice` companion_pin (p=0.63, conf 0.45), destructive noul 0.29; complex reasoning by default model. M13 FFI guard next: ADR-010 already rejects `catch_unwind` (lints+fuzz), so the slice is a guard test, not new code.

## 2026-09-23 - STAGE3 M12 completed: stderr tracing subscriber for serve and mcp

`f017c5d` adds `tracing-subscriber 0.3` (`fmt`, `env-filter`; 0.3.23, 194d old, clears ADR-011) to workspace + `detent` deps; `run::init_tracing()` (stderr writer, `RUST_LOG` env filter, warn default, `try_init`) called from `serve::run` and `mcp::run` only. Test `mcp_refused_startup_writes_nothing_to_stdout`: bad token + `RUST_LOG=info` exits 1 with empty stdout.
Verify: clippy `-p detent --all-targets --features mcp` clean; binary suite 9/9 pass incl. new test; `cargo check --locked` clean. Caveats: full `detent --features mcp` has 1 failure (`get_plan_apply_backup_restore_and_audit_round_trip`, 4 vs 2) reproducing on clean HEAD — pre-existing, unrelated; `cargo fmt --check` flags pre-existing `detent-update/src/fetch.rs` drift (H18 file, untouched by this slice).
Jev (`jev-1.13.0`, live POST) used only for classification/routing; complex reasoning by default model: `next_slice` m12_tracing conf 0.99 (p=1.0), destructive noul 0.07; `merge_ready` noul 0.67, `next_slice` merge_m12 conf 0.98.

## 2026-09-23 - docs wave 2: SECURITY_HARDENING :102/:105/:107 + ADR-012 + i18n + modules comment

- 3757c2c `docs: correct SECURITY_HARDENING false claims :102/:105/:107 and ADR-012`: :102 marked planned (engine.rs:402 run_checks only in plan(), H5/H6), :105 does-not-yet-survive monitor restart (recover_pending no caller, H1), :107 best-effort worker-owned fail-open with pins (engine.rs:205-207), ADR-012 files-only rollback (H4) and in-memory timer (H1). lib.rs:8-9 deferred to HostileLocust H7.
- 6394c9a `docs: re-correct SECURITY_HARDENING:107 for H7 intent fail-closed`: row now intent fail-closed (Started aborts via AuditUnavailable at engine.rs:174-179, emit :210 returns Result), outcome/denial best-effort, M3 journald intent. Pin: an_unwritable_audit_sink_refuses_the_mutation.
- 9dfe023 `fix(i18n): sanitize Fluent arg values (L-OPS19)`: strip C0/C1/bidi (L-OPS19), test render_neutralises_control_and_bidi_chars_in_args.
- ace5afb `fix(modules): remove stale impl-missing comment (L-OPS18)`: Cargo.toml false claim about 7 modules having no impl.
- This entry `fix(docs): PROGRESS What exists 14→17 operations`: op.rs has 17 variants (ListModules..UpdateApply); correct count pinned to crate source.
Verify: fmt, clippy -p detent-i18n/-p detent-modules --all-targets --all-features -D warnings; detent-i18n 35 passed, detent-modules 2 default / 9 all-features.


## 2026-09-23 - STAGE3 M11 completed: MCP HTTP enforces origin validation

Advisory correction: `124eac5`+`c3b1c13` had only the loopback bind gate; the STAGE3 M11 second half (`enforce_origin_validation()`) was unbuilt. `e1f07fc` adds `http_config()` (`StreamableHttpServerConfig::default().enforce_origin_validation()`, empty allow-list rejects every present `Origin`, missing `Origin` passes for non-browser clients) and wires it into `serve_http`; default loopback `allowed_hosts` unchanged. Test `http_config_enforces_origin_validation` pins the flag via `Debug`.
Verify: `cargo test -p detent --features mcp` 160 passed; clippy clean; fmt clean.

## 2026-09-23 - STAGE3 Batch1: C1-a, C1-d, H6, H12+M11, H23 docs, M1+M2

C1-a (`8ae7979`): monitor refuses a hardlinked staged binary (fail closed on link count).
Verify: spec test failed pre-fix, passes post-fix.
C1-d (`c2033fc`): swap temp created `O_EXCL` (`create_new`, `0o700`), `sync_all` before rename, fsync of target dir after.
Verify: spec test failed pre-fix, passes post-fix.
H6 (`069c26d` + `45ad0a8`): MONITOR seccomp table gains process-spawn syscalls (`clone`/`clone3`/`execve`/`execveat`/`pipe2`/`dup3`/`kill`/`tgkill`, `nanosleep`/`clock_nanosleep`, `prlimit64`, `faccessat`, `rseq`/`set_robust_list`/`set_tid_address`, `sched_getaffinity`); `enforce_mode_monitor_can_spawn_a_validator` added.
Verify: spec test failed pre-fix, passes post-fix; Linux docker `detent-platform --lib` 242 passed.
H12+M11 (`124eac5` + `c3b1c13`): `mcp --transport http` refused as root (`Exit::Privilege`, `cli-mcp-http-needs-privsep`); non-loopback `--bind` refused (`Exit::Usage`, `cli-mcp-bind-not-loopback`); `run.rs` module doc corrected (one-shot CLI has no network side is false for `mcp`).
Verify: helper/table unit tests pass; clippy clean after `c3b1c13`.
H23 step 1 (`51794f8`, docs only): ADR-001 + SECURITY_HARDENING now state the real guarantee (worker confined to allow-listed files, but content there can execute as root).
Verify: no code change; docs diff reviewed.
M1+M2 (`665ba8e`): `Policy.require_caps` + `SandboxError::CapsRequired` + `caps_verdict` (fatal only when required); `degradation_notes(&Confinement)` reported at startup via `cli-serve-confinement-degraded` and persisted to `<state_root>/state/confinement.json`.
Verify: `a_missing_landlock_is_reported_at_startup` passes; `cargo test -p detent serve` 18 passed; `--features mcp` 159 passed.
Workspace verify: `cargo test --workspace --all-features` 1593 passed, 6 ignored; Linux docker platform 242 passed; `cargo clippy --all-targets` (`detent` + `detent-platform`) clean; `cargo fmt --all --check` clean.
Jev (`jev-1.13.0`, live POST) used only for classification/routing; complex reasoning by default model. Recorded confidences: `next_slice` H12_finish 0.91; H23-vs-M1/M2 H23_docs 0.25 (low; proceeded, docs-only 9 lines); M1-vs-M2 M1_first 0.95; H23 true-guarantee noul 0.91, names-vectors 0.92; destructive checks 0.20-0.26; M2 shape `Vec<String>` 0.99; skip-`tracing::warn!` noul 0.38.
Skips (open, not in this batch): H23 step 2 monitor re-validation + per-module exec deny-list (`write_target_refuses_new_root_exec_directives` unbuilt); H12 option A privsep fork (`spawn_pair` monitor/worker split for MCP HTTP); M2 `tracing::warn!` deliberately deferred (one-liner; `tracing = "0.1.44"` already in workspace deps, `tracing = { workspace = true }` in `crates/detent` adds no new external crate).

## 2026-09-23 - STAGE3 H20 batch: clippy, Linux gate, coverage, fuzz

H20-a (clippy): moved `shutdown_signal`, `transport_name`, `scope_name` above `mod tests` in `crates/detent/src/mcp.rs`; `headers()` fixture returns `Result` with `?`. Also split the `fuzz_provider_response` re-export behind `feature = "fuzzing"` (workspace `--all-features` exposed the ungated import). H20-b: gated `a_duplicate_module_id_warns_instead_of_panicking` to non-Linux, added `linux_confinement_reports_landlock_and_seccomp`. H20-c: restored a dropped `#[test]` on `backend_names_are_stable_for_every_variant`, extracted `warning_for_percent` with boundary tests (None/0/49/50/74/75/100), covered `update_apply` missing-file and bridge-copy-failure arms. H20-d: `cargo +nightly fuzz list/run` in `fuzz.yml`.

Verify: `cargo fmt --all --check` clean; `cargo clippy --workspace --all-targets --all-features -- -D warnings` clean; `cargo test --workspace --all-features` 1583 passed; ops coverage now misses only pre-existing gaps outside H20-c scope. Fuzz workflow triggered (run 35852335199), result pending.

## 2026-09-23 - Phase 6 failure UX: cert status gains expiry_warning

Jev routing attempted but blocked (automode extension timed out both a curl and an eval-fetch to `api.typesafe.ai`); default model chose the slice instead. `CertReport.expiry_warning: Option<ExpiryWarning>` (`half` at 50 % used, `quarter` at 75 %) mirrors `detent-acme`'s `warning_for` thresholds without calling it, so `detent-web` gains no `detent-acme` dependency. Filled in `cert_report` from the existing lifetime percent. Test pins a fresh cert trips no warning; `docs/openapi.json` regenerated (`ExpiryWarning` schema).

Verify: `cargo test -p detent-ops --lib` 45 passed; `cargo test -p detent-web --lib` 301 passed; openapi pin passes; clippy clean; fmt clean.

## 2026-09-23 - Phase 6 cert renewal signal: status gains renewal_due

Jev (`jev-1.13.0`) routed next_slice `renewal_loop` (conf 0.6, p=0.73 over cert_renew_wiring 0.18, attest 0.09; non-destructive noul 0.62), but no background poll exists and poll + fetch/install needs design — so what landed is the unblocked prerequisite, not the loop: `CertReport.renewal_due: Option<bool>` (`None` when validity does not parse), filled by `cert_report` from the existing `tls::renewal_due_at` two-thirds rule. The UI/future poller can now read "renew now" without re-deriving lifetime math. The loop itself (poll + fetch/install) stays open.

Verify: `cargo test -p detent-ops --lib` 45 passed; `cargo test -p detent-web --lib` 301 passed; clippy clean; fmt clean.

## 2026-09-23 - ReplaceBinary trust boundary: staged bytes gated at the monitor

Jev (`jev-1.13.0`) confirmed priv-esc (noul 0.96) and picked `root_ownership_gate` (conf 0.84, p=0.89 over in-monitor-sigstore 0.10, engine-side-verify 0.01); TOCTOU worth fixing (noul 0.87). `monitor.rs` opens the staged file `O_NOFOLLOW` via `rustix::fs::open`, requires ownership by the monitor's own euid (root in production, so a `detent`-planted file refuses; dev/test same-euid swaps keep running and exercising the gate), reads + hashes from the same fd (`take(u32::MAX)` cap), and `swap_running_binary` writes those verified bytes (no path re-read; duplicate `set_permissions` dropped). Until a privileged staged-producer lands, the worker-side `UpdateApply` materialize stays refused when privileged — fail-closed, documented at `update_apply`. Test: symlinked staged file refused, target untouched.

Verify: `cargo test -p detent-platform --lib` 232 passed; `cargo test -p detent-ops --lib` 45 passed; clippy clean; fmt clean.

## 2026-09-22 - Phase 6 acme config: [acme] surface unblocks the loop

Jev (`jev-1.13.0`) routed next_slice `acme_config` (conf 0.98, p=0.99 over renewal_loop 0.01; non-destructive noul 0.23). `config::AcmeConfig` lands all-opt-in (`directory_url`, `contacts`, `domains`, `credentials_path`, `ca_root`, `profile`; empty = self-signed only), wired into `Config` + re-exported; doc comment drops `[acme]` from the not-owned list. Tests: defaults, full-document round-trip, unknown-key refusal (`[acme] directory = ...`). Complex reasoning by default model; Jev used only for slice routing. Note: an edit dropped the `csrf` re-export mid-slice; restored, `detent` 154 pass again.

Verify: `cargo test -p detent-web --lib` 301 passed; `cargo test -p detent` 154 passed; `clippy -p detent-web -p detent --all-targets -D warnings` clean; fmt clean.

## 2026-09-22 - Phase 6 renewal_due: two-thirds predicate for the loop

Jev (`jev-1.13.0`) routed next_slice `renewal_loop` (conf 0.89, p=0.93 over cert_renew_wiring 0.07; non-destructive noul 0.41). No `[acme]` config surface exists yet (config `deny_unknown_fields` refuses it by design), so the loop's network half is unbuildable — built its decision half instead: `tls::renewal_due_at` (same 66 % rule as `detent-acme`'s `should_renew`, ACME-free so web stays dependency-clean; broken lifetime renews, skew waits). Test: `renewal_fires_at_two_thirds_used` (boundary 59/60 of 90, broken, skew, fresh-bootstrap). Complex reasoning by default model; Jev used only for slice routing.

Verify: `cargo test -p detent-web --lib` 301 passed; `clippy -p detent-web --all-targets -D warnings` clean; fmt clean.

## 2026-09-22 - Phase 6 cert install: ACME chain lands on disk and in the live store

`tls::{store_acme, load_acme, install_acme}` persist an ACME-issued pair as `acme.cert.der` (leaf + intermediates, u32-BE length-framed so the chain splits back) + `acme.key.der`, same `0700`/`0600` confinement as bootstrap. `install_acme` stores then `CertStore::replace`s — no restart. `serve` prefers `load_acme` over `load_or_bootstrap`, so a renewal survives restart. Tests: `acme_install_persists_and_reloads_with_the_full_chain`, `acme_store_survives_a_restart_from_disk` (plus existing `acme_pem_*`, 6 acme tests pass).

Verify: `cargo test -p detent-web --lib` 300 passed; `cargo test -p detent` 154 passed; `clippy -p detent-web -p detent --all-targets -D warnings` clean; fmt clean.

## 2026-09-22 - Phase 6 EAB fix: redacted Debug, decode-before-builder

`EabCredentials` drops the derived `Debug` for a hand-written one: kid visible, `key_b64` as `[redacted]` — load-bearing, do not re-derive (crate convention: redacted provider impls, `debug_output_redacts_every_secret` covers Phase 6 secrets-never-logged). Test: `eab_debug_redacts_the_key_but_names_the_kid`. EAB decode moved from `create_fresh` into `load_or_create_account`, before the `Account::builder()` match; the built `ExternalAccountKey` is passed down, restored-account skip unchanged. Test: `account_and_order_refuses_bad_eab_before_it_builds_a_client` (missing creds file + bad base64 → `Config` "not base64", no file created; reaching it under `--all-features` proves the ordering since the builder panics there). Declined: a std-only blocking HTTPS client for providers — forbidden by the ADR-009 single-stack rule and ADR-011 cooldown; the correct path is the existing hyper-rustls `RealTransport` pattern at the caller boundary. Date correction: `5d9cd73` committed the scoping entry dated 2026-09-23; fixed to 2026-09-22 to match the repo timeline.

Verify: `cargo test -p detent-acme --all-features --lib` 61 passed; `clippy -p detent-acme --all-targets --all-features -D warnings` clean; fmt clean. Committed as `9f0ced7`.

## 2026-09-22 - Phase 6 renewal scoping: renewal_check already exists, nothing built

Jev (`jev-1.13.0`) routed next_slice `provider_transport` (conf 0.79, p=0.86 over renewal_driver 0.08, attest 0.06; non-destructive noul 0.2), then sub-slice `renewal_check` (conf 0.79, p=0.86 over cert_renew_wiring 0.11, renewal_loop 0.03). Scoping found both blocked/covered: provider transport needs a new TLS dep under ADR-011 cooldown (Jev `park_transport` conf 1.0, p=1.0; detent-acme is tokio-free, RFC2136 needs hmac too), and renewal_check already exists (`decide_renewal` + `should_renew_in_window` + `warning_for`, all tested; `CertStore::replace` hot reload + cert status endpoint live). No code changed; no verification to run.

Next buildable: renewal_loop (background poll) or cert_renew_wiring (full CertRenew flow) — both need design, not scoping. Attest backend (TPM/swtpm) also open.

## 2026-09-22 - Phase 6 EAB slice: contacts + EAB through account creation

`account_and_order` takes `contacts: &[&str]` and `eab: Option<&EabCredentials>` (`order.rs`); `create_fresh` passes contacts into `NewAccount` and the decoded `ExternalAccountKey` into `builder.create`. `eab_key` decodes standard-then-URL-safe base64, rejecting empty kid/empty key/garbage as `Config` before any network. New: `EabCredentials` type (re-exported); restored accounts skip EAB entirely. Tests: `eab_key_rejects_bad_inputs_before_any_network`, `eab_key_accepts_both_base64_alphabets`; restored `problem_fixture_parses` lost in an edit repair.

Verify: `cargo test --workspace --all-features` exit 0 (all suites ok, incl. acme 59 passed); `clippy -p detent-acme --all-targets --all-features -D warnings` clean; fmt clean.

Next-slice routing was Jev-routed (`jev-1.13.0` next_slice `provider_transport` conf 0.66, p=0.73 over renewal_driver 0.21); EAB built instead as the smaller unblocked seam (contacts/EAB fields exist in `instant-acme`, no new transport dependency). Seam design + verification by default model. Pebble caller updated (`&[]`, `None`); only caller is the live test.

## 2026-09-22 - GateGreen follow-up: credential/no-AKI coverage, clippy green

`parse_credentials` extracted from `load_or_create_account` so the corrupt-JSON test drives the production mapping (not a local copy); `ari_identifier_rejects_a_chain_without_aki` covers the `_ => None` + missing-AKI `Config` arm with a default rcgen cert. Health test `server()` now calls `ensure_provider()` (config build panicked before any probe under unified features). Both `GenericArray::as_slice` deprecations fixed (`verify.rs`, `gen-fixtures.rs`) — generic-array 0.14.9 in lock since before `d80cfc0`, so a toolchain-lint surfacing, not lockfile drift.

Verify: `cargo test --workspace --all-features` exit 0 (61 ok suites); acme 57 passed; update 55 passed; `clippy -p detent-update --all-targets --all-features -D warnings` clean; fmt clean.

Jev (`jev-1.13.0`): push_ready noul 0.68; next_slice `push_and_watch_ci` conf 0.96 (probs push 0.97 / local-checks 0.03 / park 0.0). Complex reasoning by default model; Jev used only for push-readiness/next-step classification.

## 2026-09-22 - GateGreen: offline ARI/write helpers landed, fuzz revert parked

`decide_renewal` extracted from `should_renew_ari` (`order.rs`); `renewal_decision_covers_all_three_arms` covers in-window/fallback/error arms offline (`RenewalInfo` fields pub, `Unsupported`/`Str` construct offline). `write_json_atomically` extracted from `load_or_create_account`; tests cover 0600 mode, stale-temp recovery, unusable-parent failure. `corrupt_credential_json_maps_to_a_credentials_error` covers the deserialize path. `ensure_provider` in `detent-update/src/health.rs` installs the rustls default once, fixing the 4 health tests under `cargo test --workspace --all-features` (CryptoProvider ambiguity when both providers compile in).

Verify: `cargo test --workspace --all-features` green (exit 0); `cargo test -p detent-acme --all-features` 56 passed, 1 ignored; fmt clean; per-package update health 5 passed. Exact CI gate (`cargo llvm-cov --workspace --all-features --lcov` + `coverage-merge.sh --verbose`): acme 90.25% (floor 87, PASS). Gate still red on three unrelated paths: detent-ops 99.64% (min 100), detent-web 96.83% (min 97), detent/ 91.69% (min 95). Global 94.67%.

Not in this diff (pre-existing): `cargo clippy -p detent-update --all-targets --all-features` fails on `verify.rs:282` deprecated `GenericArray::as_slice` (untouched file, `44618d0`).

Parked (needs plain-message user auth; auto-mode gate rejects tool-executed revert): `fuzz/Cargo.lock` drift committed in `d80cfc0` (rustix 1.1.5/1.1.4, smallvec 1.16.1/1.16.0, syn 3.0.6/3.0.4, toml 1.1.6/1.1.5, unicode-ident 1.0.26/1.0.24, plus detent-acme dep refresh). Fix is `git checkout d80cfc0~1 -- fuzz/Cargo.lock` + corrective commit.

## 2026-09-22 - Phase 6 coverage follow-up: AKI happy path, fuzz lockfile

`ari_identifier_reads_aki_and_serial_off_a_chain` builds an AKI-bearing chain in-test (`rcgen`, `use_authority_key_identifier_extension = true`, new dev-dep) and pins serial+AKI survive the bridge. Regenerated `fuzz/Cargo.lock` (routine bumps only, no target changes).

Verify: `cargo test -p detent-acme --all-features` 53 passed, 1 ignored; clippy clean; fmt clean. Coverage honest state: `order.rs` 52.7% lines, crate 85.9% — still under the 87 floor; remainder is the network order flow, reachable only live (Pebble). Commit-risk Jev call blocked by automode classifier timeout; treated as routine test+lockfile commit.

## 2026-09-22 - Phase 6 ARI slice: identifier bridge, helper, live round-trip

`ari_identifier` (`order.rs`) builds the ARI `CertificateIdentifier` from the issued chain's leaf (AKI octet string + DER serial via `x509-parser`; missing AKI is `Config`, not a silent fallback). `should_renew_ari` fetches the suggested window through `Account::renewal_info` (`instant-acme` `time` feature) and answers through `schedule::should_renew_in_window`; `Unsupported` falls back to the plain lifetime rule. `pebble_live` now asserts the window is non-empty from live Pebble and a fresh cert does not renew. Unit test covers garbage/wrong-armour chains.

Slice routing was Jev-routed (`secrets_log_assertion` Choice, conf 0.87, p=0.90 — already covered by `debug_output_redacts_every_secret`; Noul 0.32); ARI was the nearest unverified acceptance item, seam work by default model. Live run against local Pebble (`pebble3`/`challtestsrv2`): 1 passed.

Verify: `cargo test -p detent-acme --all-features` 52 passed, 1 ignored; clippy clean; fmt clean; `pebble_live -- --ignored --nocapture` 1 passed (3.34s).

## 2026-09-22 - Phase 6 fuzz slice: ACME JSON + DNS provider response targets

`detent-acme` `fuzzing` feature exposes `fuzz_acme_json` (`order.rs`: `OrderState`/`AuthorizationState`/`Problem` parses) and `fuzz_provider_response` (`providers.rs`: Cloudflare/deSEC list parsers + RFC 2136 builder). One feature, not per-parser cfgs. Targets `fuzz/fuzz_targets/fuzz_acme_json.rs` + `fuzz_dns_response.rs` with `[[bin]]` entries; `fuzz/Cargo.toml` adds `detent-acme{fuzzing}` alongside `detent-web` (restored after a full-build `unresolved detent_web` failure). Corpora seeded from unit fixtures (order/authz pending, CF list, deSEC rrset); fuzzer-generated corpus churn pruned, 2 seeds per dir.

Slice routing was Jev-routed (Choice + destructive-risk Noul); seam design, gating, and verification by default model.

Verify: `cargo test -p detent-acme` 29 passed, 1 ignored; clippy `--all-targets --all-features` clean; `fmt --check` clean; `cargo +nightly fuzz build --sanitizer=none fuzz_acme_json / fuzz_dns_response` both Finished; `fuzz run fuzz_acme_json -- -max_total_time=60` Done 710768 runs in 61s clean; `fuzz run fuzz_dns_response` Done 722341 runs in 61s clean.

## 2026-09-22 - Local tool installs (this session)

- `rustup toolchain install nightly-aarch64-apple-darwin` + `rustup component add --toolchain nightly-aarch64-apple-darwin miri` (nightly rustc 1.100.0, 2026-09-21) — for local Miri runs on `detent-ffi`.
- `cargo install cargo-semver-checks --version 0.45.0 --locked` (~322 deps, 178 s) — trial for the Phase 10 deliverable; too old for this toolchain (emits rustdoc v60, tool reads ≤v56), replaced by 0.50.0.
- `cargo install cargo-semver-checks --version 0.50.0 --locked` (~196 s) — `check-release -p detent-ffi --baseline-rev HEAD~5` green locally (17.7 s; "0 checks: 0 pass, 254 skip / no semver update required", expected: `publish = false` crate, internal API surface).
- `cbindgen 0.29.4` used for `--verify` against `include/detent.h` (pre-existing install, not added this session).

## 2026-09-22 - Phase 10 FreeBSD slice scoped: deferred to Phase 11

No FreeBSD CI job added. PLAN §1.6 puts FreeBSD in tier 3 (deferred: no CI, no artifacts, no phase work until a later pass) and Phase 11 (BSD tier 2, incl. the `vmactions/freebsd-vm` job) is parked — both outrank the Phase 10 deliverables line wanting the C example on FreeBSD CI. Jev-routed scope Choice (`defer_to_phase11`, confidence 0.85, p=0.93; VM-heavy Noul 0.77). Deferral is CI scope only, not code risk: `detent-ffi`'s transitive deps (`detent-core`, hosts module) are pure-Rust serde/serde_json/schemars with no `cfg(target_os)` gates, so nothing precludes the later pass. Revisit when Phase 11 unparks.

Verify: no code change; `yq eval` on `ci.yml` still clean from the Miri slice.

## 2026-09-22 - Phase 10 per-tool MCP/REST schema parity pin

`tool_schemas_match_rest_shapes` (`crates/detent-mcp/src/mcp.rs`) compares each of the 17 tool input schemas live against the checked-in `docs/openapi.json` (path params plus body/query fields flattened, required included, `$ref`s resolved; `ApiServiceCommand` enum spellings too). Freshness of that document is forced by detent-web's `the_checked_in_document_matches_what_this_build_generates`, so either side drifting fails the test. Exceptions: commit tools rename REST path `id` to MCP `commit_id`; `cert_renew` stays pinned empty as the one MCP-only tool. Sliced first per Jev Choice (`schema_parity` 0.53 vs `ci_jobs` 0.47, Noul drift-risk 0.83); all reasoning on the default model, Jev decided only slice order.

Verify: `cargo test -p detent-mcp --features mcp` 8 passed; clippy clean; fmt clean; default-build `cargo check -p detent-mcp` OK (no `rmcp`).

## 2026-09-22 - Phase 10 MCP transport + smoke pin land

`detent mcp` serves every `Operation` as an MCP tool (`crates/detent/src/mcp.rs`,
behind the `mcp` feature which implies `web`): stdio by default, streamable
HTTP on `127.0.0.1:3334` via `--transport http`/`--bind`, token read once at
startup from `DETENT_MCP_TOKEN` with an axum bearer gate returning 401 before
MCP runs, authz via the web layer's `ScopedAuthz`, missing/unknown token or
unreadable store refuses startup with exit 1. `Session::execute_as` lets tools
run under the token identity. The transport slice was Jev-routed (Choice
`mcp_smoke` over the four remaining acceptance slices, confidence 0.28 with
`mcp_smoke:0.46` top; Noul destructive-risk 0.07) and the startup refusal was
the Jev-flagged step (`// (Jev-routed)` on `resolve_identity`). Live docs read:
llms index, HTTP API, confidence, intent-routing. HTTP verified live against a
built binary (401 with no bearer on `/mcp`); stdio piping is unverified (a
server binary pipe stayed silent, root cause unknown — likely framing, not
asserted). The smoke pin is a unit test, not a wire test:
`smoke_lists_tools_and_executes_list_modules_and_get_module` asserts 17 tools
listed, known-token auth ok / unknown/missing refused, `ListModules`/`GetModule`
execute through to the recorder. Auth decision extracted to `check_auth_with`
so the test passes the token explicitly (no process-env mutation racing
parallel tests). docs/API.md documents the command. Remaining acceptance (not
in this slice): per-tool JSON Schema vs OpenAPI parity, cbindgen verify,
C-example CI, Miri, semver-checks, FreeBSD runner.
Verify: `cargo test -p detent-mcp --features mcp` 7 passed; `cargo test -p detent --features mcp -- --skip tests::cli_message_ids` 155 passed (locale test pre-existing failure); clippy clean on detent-mcp; fmt clean.
---

## 2026-09-21 - Phase 10 survey: FFI+MCP in tree, acceptance gaps inventoried

`detent-ffi` (10 entry points, `deny(unwrap/expect/panic/unsafe)`, 12 Rust
tests + C example `OK`, `cbindgen --verify` CLEAN) and `detent-mcp` (17
tools, one per `Operation`, `every_operation_has_a_tool`, fails-closed
token auth, transport-agnostic, default build excludes `rmcp`) both build
and pass. Remaining for acceptance: CI jobs (`cbindgen --verify`, C
example build/run, `cargo-semver-checks`, Miri, MCP smoke, FreeBSD runner),
per-tool JSON Schema vs OpenAPI parity (only the 17-count invariant is
pinned, in `docs/API.md#openapi--mcp-schema-parity`), and a `detent mcp`
transport command (only a feature flag exists; `check_auth` reads
`DETENT_MCP_TOKEN` from env, no CLI wiring). Hygiene landed with the
survey: stale "not wired" docs fixed (`API.md` update section,
`apply_update`/`render_applied`/`UpdateApplied`/`UpdateApply` comments,
`table()` test comment, integration comment, utoipa 500 text),
`docs/openapi.json` regen'd, new `API.md` MCP + parity sections (the anchor
`mcp.rs` cites now exists), `FFI.md` CI section made honest (workspace
`rust` job covers fmt/clippy/test; verify/semver/Miri/C-example listed as
open). Not touched: `.mcp.json`/`.mcp.json.web`, `.gitignore` (compiled
`examples/ffi-c/main*` still untracked in-tree; add the ignore at commit
time), Landlock-confined ReplaceBinary e2e (still open).
Verify: `cargo test -p detent-ffi -p detent-mcp --features
detent-mcp/mcp` 18 passed; C example rebuilt to `/tmp` (`OK`); `cargo
test -p detent-web api::` 65 passed; `cargo test -p detent-ops` 93 passed;
clippy clean; fmt clean.
---

## 2026-09-21 - detent-ffi C ABI lands (PLAN Phase 10)

C ABI over ops (`crates/detent-ffi/src/lib.rs`, `deny(unwrap/expect/panic/unsafe)`):
entry points return `Result` through field-wise header writes, no casts.
`cbindgen.toml` pins the header contract, `include/detent.h` is checked in,
`examples/ffi-c/main.c` exercises the surface (compiled outputs stay ignored:
`.gitignore` keeps `main`/`main_dyn` out of the tree). `docs/FFI.md` records
the contract and the open CI items (verify, semver, Miri, C-example run).
Verify: `cargo test -p detent-ffi` 12 passed + C example `OK`; clippy clean;
fmt clean.
---

## 2026-09-21 - Monitor ReplaceBinary lands (PLAN §2.9 step 5b)

`monitor.rs` `dispatch` answers `ReplaceBinary` instead of `Unsupported`:
staged-path len + digest checks, then `swap_running_binary` keeping
`<target>.prev` (hard link, copy fallback). Same-filesystem staging:
link-then-copy staged → pid-unique temp in the target's own dir (no second
full write on the fast path; single copy attempt, error kind captured once),
chmod to the target's mode there (temp removed on chmod failure), rename
temp → target — a direct state-root → exe-dir rename fails EXDEV in
production (`/var/lib/detent` vs `/usr/local/bin`); `detent-platform` cannot
reuse `detent-update::install::swap` (update does not depend on platform —
no cycle either way, but the monitor needs the privsep error type, so the
convention is mirrored, not called). Staged file is consumed (removed)
after the copy lands.
Engine `update_apply` bridges tag → digest path atomically (`write_atomic`,
`expected_prev: None` — a leftover digest file from a crashed run is
legitimate to overwrite; the monitor re-hashes before swapping,
`keep_backups: 0`); `is_staged_name` rejects dot-only names (`.`/`..`
pass a char filter but join to the staged dir / its parent). Test override
is a per-`Monitor` field (`set_binary_override`), set per-harness in the
spawn closure — no global, parallel-safe (a global override let concurrent
swap tests steer each other's monitor thread).
Tests: tag bridge (digest path consumed, target holds new bytes, `.prev`
holds original), dot-only refusal (audited) + `is_staged_name` unit test
(`.`/`..`/`...`/traversal rejected, tag + digest accepted), stale-digest
overwrite; monitor swap/mismatch/missing tests converted to `Result` + `?`
(workspace denies `expect`/`panic` even under test). `#[cfg(unix)]` restored
on the mode-assertion block. Sandbox `Policy::monitor` exe-parent block
collapsed to let-chains; comment reworded off the deleted global.
Open M3: staged producer, restart/healthz/rollback (CLI `restart_and_check`
exists; monitor-side re-exec sequence still pending).
Verify: `cargo test -p detent-ops -p detent-platform` 413 passed, 1 ignored;
clippy clean; fmt clean.
---

## 2026-09-21 - Mark the rolled-back release bad (PLAN §2.9 step 5c)

Without this a bad release is re-downloaded and re-rolled-back next run:
annoying, not unsafe. `install_candidate` now calls
`detent_update::update::mark_bad(bad, tag)` on the `Unhealthy` path before
`roll_back`. Store is `<state_root>/update/bad.json` (bare array, deduped +
sorted; missing/corrupt reads empty, never errors). `mark_bad` also deletes
the sibling `check.json` so a cached report advertising that tag does not
survive a full 24 h interval.
`check`/`prepare` take `bad: &[String]` and filter before `policy::select`;
`check_report` (CLI) and `GET /api/v1/system/update` (web) filter the cached
report's tag at read time (`poisoned` → re-fetch, no network avoided) — GET
stays read-scoped, no forced stamp overwrite on the request path.
Tests: `bad_list_round_trips_dedups_and_invalidates_the_stamp`,
`check_skips_a_bad_tag`, web `update_report_skips_a_bad_tag`, CLI
`update_check_refetches_when_the_cached_tag_is_bad` (fresh stamp + bad tag →
re-fetch → Failed), rollback test asserts `read_bad == ["v0.0.2"]`.
Workspace clippy/fmt/tests green except 4 pre-existing `health::tests`
rustls-provider failures under `--all-features` (verified on clean tree via
stash: `detent-update --lib` alone passes 5/5 health tests; the 4 fail only
when the workspace enables both aws-lc-rs and ring providers, untouched by
this slice).
---

## 2026-09-21 - Phase 9 done: write-scoped install POST lands (PLAN §2.9 steps 5b/6)

`POST /api/v1/system/update` exists: route + `write` authz + audit + engine
`Unsupported{what:"update_apply"}` → 500 `ops-unsupported`, like `CertRenew`
today. `Operation::UpdateApply{version}` + `OpKind::UpdateApply` +
`OpOutcome::UpdateApplied{version}` (never produced until the monitor wiring
lands), `UpdateApplyRequest` (`deny_unknown_fields`) + `UpdateAppliedView` +
`render_applied` split, same-path GET+POST (`services.rs` precedent),
`table()` 16→17, OpenAPI + `schema.d.ts` regen'd, stale GET doc fixed
(first paragraph now defers to `apply_update`; redundant interval paragraph
dropped when the regen churn surfaced it). Audit UI trio included:
`audit-op-update-apply` + `auditOpText` case + `OP_CASES` row, so the refusal
records this slice writes render a caption, not an empty op cell.
Tests: scope-mapping (write⇔mutating incl. new variant), engine refusal +
one audit record, `render_applied` match/mismatch, body
`deny_unknown_fields`, live 401/403/500 + `ops-unsupported` id, POST in
contract fuzz. Workspace clippy/fmt/tests green.

---

## 2026-09-20 - NEXT: write-scoped install POST (PLAN §2.9 steps 5b/6)

**Status: designed, not yet implemented.** Written down before starting so it
can be picked up cold. The CLI half (`detent update`, steps 5a–5c: check →
prepare → self-test → swap → restart → healthz → rollback) is fully wired in
`run.rs` (`apply_update` → `install_candidate`); nothing calls it from the
web side — `GET /api/v1/system/update` is read-only and the `system.rs:140`
comment says installing waits for "the privileged swap actually lands".

### The survey (already done, do not redo)

| Need | Where it already is |
|---|---|
| Mutating POST shape | `commits.rs` `confirm` handler (`WriteCaller`, `authorize`, `state.engine.execute`, `render_*` split for synthetic-outcome tests) |
| Route table entry | `system.rs` `table()` (`Route { method, path, mutating }`) + `routes()` |
| Authz scope | `authz.rs`: `Operation::UpdateStatus` → `Scope::Read`; install needs its own `write` operation |
| Ops enum pattern | `op.rs` `Operation::CertRenew`: variant exists with real shape, engine answers `Unsupported` until wiring lands |
| Engine refusal | `engine.rs` `dispatch`: `UpdateStatus` → `Err(Unsupported)` — same shape an install op takes until it can execute |
| Privsep wire | `proto.rs` `Request::ReplaceBinary { len, sha256 }` exists but `monitor.rs` `dispatch` answers `Unsupported` |
| Request checklist | PLAN App. D: TLS → session/Bearer → CSRF triple → 256 KiB typed body → ids vs registry → `Operation` → authz → audit → no-store |
| CLI half to reuse | `run.rs` `apply_update`: prepare → probe → `install_candidate` (swap + restart + healthz + rollback) |

### The design

New `Operation::UpdateApply { version: String }` (like `CertRenew`: real
shape now, engine answers `Unsupported{ what: "update_apply" }` until the
execution path lands). New `POST /api/v1/system/update` (same path as GET,
`mutating: true` in `table()`), `WriteCaller`, `authorize` against the new
op, `state.engine.execute`, audit record on success *and* failure (PLAN §2.5:
every mutating op writes exactly one), `render_*` split so tests need no
network. Request body: `{"version": "<tag>"}` typed + `deny_unknown_fields`,
≤ 256 KiB per App. D. When the execution path later lands, refuse-closed:
no stamp with that tag, or feed unreachable from the worker, → 503/409,
never "no update". In this slice the engine answers `Unsupported`, so the
POST returns 500 `ops-unsupported` with a reason and installs nothing (decision 1 below).

### Two decisions already made, do not relitigate

* **No install from the worker in this slice.** The worker is
privilege-dropped (PLAN §2.4); the swap needs operator privileges (step 5b
runs in the CLI process) and `Request::ReplaceBinary` is still `Unsupported`
in the monitor. The POST therefore lands as: route + authz + audit + engine
`Unsupported` → 500 `ops-unsupported` with a reason, like `CertRenew` today. The later
wiring slice uses the monitor path PLAN's privilege model was built for —
**not** a queue-file-then-CLI-cron: the proto seam already exists
(`proto.rs` calls `ReplaceBinary` the deliberate stub), and the root-confined
monitor's Landlock ruleset already reserves write access to the binary's
directory. Grain: worker does fetch+verify+self-test (network + CPU,
unprivileged, reusing `detent-update`'s check/prepare/probe chain), streams
the verified image over the channel, monitor does swap+restart. Two open
pieces for that slice: (a) restart+healthz+rollback currently lives in
CLI-side `restart_and_check` — the monitor IS the process being replaced, so
it needs its own re-exec/healthz/rollback sequence, not a copy of the CLI's;
(b) the mutating-install audit record is written worker-side by the engine
(PLAN §2.5), since the monitor holds no audit store.
* **Same path, different method.** `GET` stays read-only on the stamp;
`POST` mutates. Axum routes by method on one path (`services.rs` does
`get(status).post(action)`); `table()` carries both entries. The OpenAPI
regen (`docs/openapi.json`) ships with the change, handler-doc delta only.
* **Stale doc rides with the implementation.** `system.rs`'s handler doc
still says "the check fetches the release feed over the network", which the
interval-guard paragraph below it now contradicts — fix both paragraphs in
the implementation commit, not here.

---

## 2026-09-20 - §2.9 step 6: interval-guarded check stamp lands

`detent update --check` writes `<state_root>/update/check.json` (`CachedReport`
+ `checked_at`, atomic, best-effort) and serves a fresh stamp without touching
the network; `--force` bypasses the 24 h guard. `GET /api/v1/system/update`
prefers the stamp and fetches live only when none exists yet — the `ponytail:`
note's per-request poll loop is gone. `AppState` carries `state_root`
(`update_stamp()` helper) so the endpoint never reconstructs paths per request.
`--check` JSON shape is unchanged (global `--json` flag already serializes
`CheckReport`), so (b) needed zero new code.

Deviation note: the worker only *notifies* — no `auto_install` from the
serving path. The swap runs with operator privileges in the CLI (step 5b);
the privilege-dropped worker cannot install, so a set `auto_install` surfaces
via endpoint/UI rather than executing there. PLAN's "opt-in auto_install"
wording predates the 5b privsep shape.

Design choice over a background ticker: the CLI cron is the designated
refresher; the endpoint serves the stamp however old and fetches live only on
cold start (preserving the 503 on unreachable feed). A read-scoped caller can
never force network I/O. No install POST in this slice — worker-side install
has no execution path and deserves its own design + privsep answer.

Pre-existing repairs in this diff: `rcgen` added to `[dev-dependencies]`
(health.rs tests use it un-gated; `cargo test -p detent-update` never compiled
on default features), stale step-5 doc in update.rs head, `CHECK_INTERVAL`
doc ("candidates" copy-paste → 24 h freshness window).

Tests: 153 detent + 68 detent-update + 301 detent-web pass; cache round-trip /
stale / skew / corrupt-miss / force-guard, CLI fresh-stamp short-circuit with
a panicking transport, endpoint via existing integration tests. The stamp
setup pushed the four-shapes test over clippy's 100-line limit, so it now
goes through a `run_check` helper (fresh stamp dir + Streams per call).
Workspace clippy and `cargo fmt --check` clean. `docs/openapi.json`
regenerated (handler doc only).

## 2026-09-20 - Phase 9 done: restart + healthz + rollback lands (PLAN §2.9 step 5c)

`detent update` now restarts, probes, and rolls back. The 2026-09-18 NEXT
entry's design is implemented as written: single `RestartCheck` seam in
`run.rs` (`Healthy`/`NotAService`/`Unhealthy`), `restart_and_check` reads
`detent.toml` for the listen addr and pins `bootstrap.cert.der` via
`wait_healthy` (`detent-update/src/health.rs`, committed `c79e508`), and
`Unhealthy` calls `Installed::rollback()` then restarts again. M3 acceptance
criterion's second half is met: a bad binary no longer installs and stays.

Two fixes on top of the design:
- `update` now implies `web` in `crates/detent/Cargo.toml` — the restart
check reads config and cert through `detent-web`, so an updater without it
could not compile.
- `Unsupported` maps to `NotAService`, not `Unhealthy` — `NullManager` (no
init system) and `LaunchdManager::act` (macOS status-only by design) mean no
service to restart, and rolling back a good binary there would be wrong.

Three hermetic tests in `run.rs` (`run_update_hermetic` + real atomic swap on
a temp target, scripted restart seam): unhealthy→rolled-back with the
previous binary restored and `.prev` consumed, rollback-restart failure
saying the host needs attention, `NotAService` installing without rollback.
Full `cargo test -p detent --features update`: 145 + 7 pass; clippy clean.

**Open:** §2.9 step 6 background check (daily-ish interval; replaces the
uncached-feed cache per the `ponytail:` note), `update --check --json`, the
write-scoped install POST. "Mark the release bad" stays a separate commit.

## 2026-09-18 - NEXT: restart + healthz + rollback (PLAN §2.9 step 5c)

**Status: designed, not yet implemented.** Written down before starting so it
can be picked up cold. `Installed::rollback` exists and is tested but nothing
calls it — a bad binary currently installs and stays. This is the second half
of the M3 acceptance criterion.

### The survey (already done, do not redo)

| Need | Where it already is |
|---|---|
| Restart the service | `detent_platform::service::for_host(init)` → `ServiceManager::act(&UnitNames, ServiceAction::Restart)` |
| Unit name | `packaging/systemd/detent.service` → unit is `detent`. `UnitNames` fields are `&'static [&'static str]`, so a `const DETENT_UNITS: UnitNames` works |
| Health endpoint | `/healthz` in `detent-web/src/server.rs:113` — **unauthenticated**, constant body, so no credential is needed |
| Listen address | `Config::load(path)?.listen.addr` (`detent-web/src/config.rs:214`) |
| Cert to pin | `config.tls.cert_dir` + `detent_web::tls::BOOTSTRAP_CERT_FILE` (`bootstrap.cert.der`) |
| SAN match | `tls::ALWAYS_SANS` = `localhost`, `127.0.0.1`, `::1` — connect to `localhost` and the bootstrap cert validates |
| TLS client | `detent-update` **already** depends on `rustls`, `hyper`, `hyper-util`, `hyper-rustls`, `rustls-pki-types`. No new dependency, no ADR-011 cooldown |

### The design

Put the probe in **`detent-update`** (`src/health.rs`), not in `detent`: the
HTTP/TLS dependencies are already there and `detent` has none of them. Keep it
config-free — the CLI reads `detent.toml` and passes values in:

```rust
pub fn wait_healthy(
    addr: SocketAddr,
    pinned_cert_der: &[u8],
    deadline: Duration,   // 30 s per PLAN §2.9
) -> Result<(), UpdateError>;
```

Build a `rustls::ClientConfig` whose `RootCertStore` holds **only** the cert
read off disk, connect to `https://localhost:<port>/healthz`, and poll every
500 ms until HTTP 200 or the deadline. Pinning to the exact serving cert is
both correct and simpler than trusting a CA set; do **not** disable
verification. Refuse-closed: no cert on disk → no health check → treat as
unhealthy.

### The policy, in `run.rs` after a successful `swap`

1. Restart via `ServiceManager::act(DETENT_UNITS, Restart)`.
2. `wait_healthy(...)` with a 30 s deadline.
3. On healthy → `Exit::Ok`, report the tag and `.prev` path.
4. On unhealthy or a failed restart → `Installed::rollback()`, restart again,
   report `Exit::Failed` naming what happened. If the *rollback* restart also
   fails, say so loudly — the host is then in a state only a human can fix.

**Both the restart and the health probe must be seams**, like the existing
`FeatureProbe` and `BinarySwap` in `run.rs`, so the tests stay hermetic: no
process spawn, no socket. Cover healthy, unhealthy→rolled-back, restart
failure, and rollback-restart failure.

### Two decisions already made, do not relitigate

* **No init unit / no backend is not a rollback.** If `act` answers
  `ServiceError::NoKnownUnit` or `Unavailable`, the binary is fine and simply
  is not running as a service — someone invoked the CLI on a host where detent
  is not installed as one. Report install-succeeded-but-not-restarted and exit
  `Ok`. Rolling back a good binary because the host has no systemd would be
  wrong.
* **"Mark the release bad in state" is a separate commit.** Without it a bad
  release is re-downloaded and re-rolled-back next run: annoying, not unsafe.
  Land the safety loop first.

---

## 2026-09-18 - Phase 9: the atomic swap lands

`detent update` now installs. Five signed commits today, each verified to
build on its own.

| Commit | What |
|---|---|
| `347e364` | self-test feature gate in the update flow (§2.9 step 5, first half) |
| `e86f22c` | theme script injected at build time by a vite plugin |
| `54b3b8e` | `GET /api/v1/system/update` + `Operation::UpdateStatus` + dashboard panel |
| `a58f89c` | **staged binary made executable** — see below |
| `00e35bc` | `install::swap`: atomic rename, `<target>.prev`, rollback |

| Check | State |
|---|---|
| Rust tests | 1519 pass, 0 fail, 6 ignored |
| Clippy `-D warnings` | clean |
| `cargo fmt --all --check` | clean |
| Coverage gate | PASS all thresholds; global 96.79% |
| Web tests / lint / types / i18n | 435 pass; clean; clean; 265 ids resolved |

### The trap that made the whole flow dead

`update::prepare` staged the downloaded binary with `std::fs::write`, which
creates **0644**. Step 5 *spawns* that file for `--self-test`, so the real
flow refused with `EACCES` one step before the swap: no update could ever
have installed, on any host.

Every hermetic test passed anyway. They inject the probe through a
`FeatureProbe` seam and never exec what `prepare` actually wrote, and the
probe-script helper chmods its own fixture — so the gap was invisible from
inside the seam that existed to make the flow testable. `stage_exec.rs` now
drives the real `prepare` against the ADR-014 fixture bundle and asserts the
mode; reverting the chmod makes it report `100644`. Worth remembering: a
seam that lets you test a step can also hide what that step does to the thing
it hands on.

### The swap

`install::swap` copies the candidate to a temp name **in the target's own
directory** (same filesystem), applies the *target's* mode before the rename,
fsyncs, keeps the replaced binary at `<target>.prev`, then renames over the
target. That rename is the only step that changes what the path names, and
`rename(2)` over an existing path is atomic, so a concurrent reader sees the
old binary or the new one — never missing or partial.

`.prev` is a hard link where the filesystem allows one: no second copy of the
binary, and it keeps the original bytes after the rename because the old
inode stays referenced by that name. `fs::copy` is the fallback and carries
the mode bits.

Staging happens before `.prev` exists, so any failure up to that point leaves
the directory untouched (the `NamedTempFile` removes itself on drop). If
keeping `.prev` or the rename fails, the target is still the original and any
`.prev` created is removed. Every failure test asserts both the original
bytes and the exact directory listing. A missing target, a directory and a
symlink all refuse with `BadTarget` rather than being created or followed.

### Phase 9 state

Done: release + rebuild-verify workflows, Sigstore verifier (ADR-014),
`detent update --check`, `--self-test` + feature-coverage gate,
`size-check.sh` in CI, `[update]` config, read-only update-status endpoint +
UI panel, and the atomic swap with rollback.

**Open, in the order they matter:**
1. **Restart via init + `GET /healthz` within 30 s, or roll back** (§2.9 step
   5's last third). `Installed::rollback` exists and is tested; nothing calls
   it yet, so a bad binary currently installs and stays. This is the M3
   acceptance criterion's second half.
2. §2.9 step 6's background check, with the interval below.
3. `detent update --check --json`; the write-scoped install POST for the UI.

### Pinned, not forgotten: the uncached update check

`GET /api/v1/system/update` reaches the release feed on every call, so a
read-scoped caller can make this host poll GitHub in a loop, one blocking
thread per in-flight request. Deliberately **not** cached; the reasoning is a
`ponytail:` comment at the call site.

The right mitigation is a check *period*, not a cache. Nothing about a
release feed needs to be fresher than daily — §2.9 step 6 already calls for a
background check, and a sensible default there (no more than once a day,
arguably once a week for something that ships this rarely) means the endpoint
reads the last background result and makes no network call on the request
path at all. A cache would be a second mechanism solving a problem the
interval removes. Revisit only if the interval turns out not to cover it.
---

## 2026-09-18 - Update status endpoint + theme-script injection

Picked up omp's uncommitted tree. It did **not** pass its gates — `cargo fmt`
was dirty, clippy failed on `detent-update/tests/verify_fixtures.rs`, and
`biome` failed on `web/index.html`. Fixed, then finished the work.

| Check | Command | State |
|---|---|---|
| Rust tests | `cargo test --workspace --all-features` | 1506 pass, 0 fail, 6 ignored |
| Clippy | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| Format | `cargo fmt --all --check` | clean |
| Rust coverage | `cargo llvm-cov` + `scripts/coverage-merge.sh` | PASS all thresholds; ops back to 100%, global 96.80% |
| Web tests | `cd web && bun run test` | 435 pass, 53 files |
| Web lint/types/build | `bun run lint && bun run typecheck && bun run build` | clean; CSP hash OK |
| Web i18n | `bun run i18n:check` | 265 ids, all referenced, all resolved |

**`GET /api/v1/system/update`** (omp's, reviewed and kept): read-only update
status, `spawn_blocking` around the 30 s feed fetch, refuse-closed on an
unreachable feed (503 `web-update-check-failed`, never folded into "no
update"), and a `UpdateReport` mirror of `CheckReport` so `detent-update`
keeps no `utoipa` dependency. Its `update_report` seam is driven by mock
transports and the unit tests are non-vacuous — that part needed no changes.

**Gave it `Operation::UpdateStatus`.** It was authorizing against
`Operation::HostProfile`'s identity — the same borrowed-identity defect fixed
for `/api/v1/system/cert` on 2026-09-17, with a comment deferring it. The
engine still cannot answer an update check (the feed lives in
`detent-update`), so the variant answers `OpsError::Unsupported` there and
exists for the policy decision and the audit label, exactly like `CertStatus`.
Added `audit-op-update-status`, regenerated `docs/openapi.json` and
`schema.d.ts`, and added the engine-dispatch test that the 100% `detent-ops`
gate immediately demanded.

**Theme-script injection, two real defects.** omp moved the inline theme
script out of `index.html` behind a `<!--THEME_INIT_SCRIPT-->` placeholder
injected by a new vite plugin, and deleted
`the_inline_script_in_index_html_is_the_file_byte_for_byte` from `headers.rs`.
The deletion is **correct** — the source page no longer holds the script, and
`scripts/build-finish.ts` already re-hashes the *built* page against the pinned
constant and fails the build, which is the stronger check. But:

* the plugin carried `apply: 'build'`, so in `vite dev` the placeholder
  survived into the page, where `<!--…-->` is a legacy JS line comment: the
  theme silently never initialised and every dev reload flashed unthemed.
  Dropped the `apply` gate; verified in the browser that dev now sets
  `data-theme="dark"` and leaves no placeholder.
* an empty `<script>` holding the placeholder is not parseable JavaScript, so
  `biome` failed on `index.html`. The placeholder is now a bare HTML comment
  and the plugin injects the whole element.

While fixing that, the CSP gate caught my own first attempt: the explanatory
comment I wrote contained a literal script tag, and `build-finish`'s
`inlineScript()` regex matched *that* before the real one. Reworded, and the
comment now warns the next person. The gate did its job.

`verify_fixtures.rs` is DER surgery on self-minted fixtures — raw indexing,
two-byte length arithmetic and `usize as u8` length bytes are the job. One
documented file-level `allow` (matching the file's existing `expect_used`
posture) rather than six scattered ones; `items_after_statements` was fixed
properly by moving the consts, not suppressed.

Added a `web-dev` entry to `.claude/launch.json` so the dev server is
launchable for exactly this kind of check.

---

## 2026-09-18 - Updater (`44618d0`, signed)

ADR-014 (sigstore verifier) flipped to Accepted + indexed. `--self-test` features gated on cfg with pin test; `--self-test` with subcommand rejected as usage error. `run_update_on` seam extracted with hermetic tests; hermetic coverage tests for run/output/doctor added.

| Check | Command | State |
|---|---|---|
| Rust tests | `cargo test --workspace --all-features` | 1488 pass, 0 fail, 6 ignored |
| Clippy | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean (fixed `unused_mut`/unused `notes` in `output.rs` error sweep) |
| Format | `cargo fmt --all --check` | clean |
| Rust coverage | `cargo llvm-cov --workspace --all-features --lcov` + `scripts/coverage-merge.sh --verbose` | PASS: detent 95.20% (5592/5874), core 100%, modules 100% |
| Web tests | `cd web && bun run test` | 430 pass, 53 files |
| Web lint/types | `cd web && bun run lint && bun run typecheck` | clean |

Coverage gap closed test-only: eager (non-short-circuit) write-failure asserts + widened `FailAfter` sweep in `output.rs`, `planned`/`host_profile`/`applied_without_commit`/`dry_run_plan` fixtures in `tests_support.rs`, `run_worker` handshake-failure + dry-run tests in `serve.rs`. New `detent-update` verifier: `bundle`/`fetch`/`policy`/`trust`/`update`/`verify` + fixtures + trust roots (ADR-014). CLI: `--self-test` feature gating + usage rejection, `run_update` seam, `help.txt` + `cli.ftl` updates.

---

## Where things stand — 2026-09-18 (updater `44618d0` + `f344203` on top of `0add9a6`)

**Phase 6 (ACME) done. Phase 7 waves 1–2 done (8/8 modules). Supply-chain allow + cooled web pins + updater (`detent-update` verifier, CLI wiring, 95.20% coverage) landed — 4 signed commits.**

Branch: `main` @ `f344203`. Working tree clean. Everything below verified,
not assumed.
|---|---|---|
| Rust tests | `cargo test --workspace --all-features` | 1488 pass, 0 fail, 6 ignored |
| Clippy | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| Format | `cargo fmt --all --check` | clean |
| Rust coverage | `cargo llvm-cov --workspace --all-features --lcov --output-path /tmp/w.info` + `scripts/coverage-merge.sh --verbose --output /tmp/merged.info /tmp/w.info` | PASS: detent 95.20% (5592/5874), detent-core 100% (1006/1006), modules 100% (9848/9848) |
| Web tests | `cd web && bun run test` | 430 pass, 53 files (`bun test`) |
| Web lint | `cd web && bun run lint` | clean (biome) |
| Web types | `cd web && bun run typecheck` | clean |
| Web i18n | `cd web && bun run i18n:check` | 257 ids, all referenced, all resolved |

Committed: updater (`detent-update` Sigstore verifier per ADR-014: `bundle`/`fetch`/`policy`/`trust`/`update`/`verify` + fixtures + trust roots; CLI `--self-test` gating + usage rejection, `run_update` seam, `help.txt` + `cli.ftl`; test-only coverage to 95.20%) as `44618d0` (signed, `git commit -S -s`), plus `detent-module-dhcp` (dnsmasq + Kea v4/v6) + `detent-module-network`
(systemd-networkd, NetworkManager, ifupdown, netplan) with
`crates/detent-modules` registry wiring (`dhcp()`, `network()`), 26+ Fluent
ids each in `core.ftl`, `upstream.toml` + fixtures + fuzz targets + corpus
for both, `Cargo.lock`/`fuzz/Cargo.lock` updated. Empty
`conformance.proptest-regressions` removed before staging (0-byte artifact).
Committed as `907316e` (signed, `git commit -S -s`). Next: Phase 7 wave 3 or
remaining PLAN §5 work.

The six ignored Rust tests are deliberate: `write_openapi_json` regenerates a
checked-in artefact, `crash_child_worker` is the child half of the
crash-consistency test, the Argon2 equal-cost test is wall-clock timing, two
are `conformance.rs` doc examples, and `pebble_dns01_issuance` needs a live
Pebble + challtestsrv (Phase 6 spike, `docs/spikes/acme-le.md`).

### What exists

**Rust** — 19 crates. `detent-core` (CST, model, schema, diag), `detent-i18n`
(Fluent), `detent-platform` (host detection, privsep monitor/worker, sandbox,
service managers), `detent-ops` (the 17 operations, authz, audit),
`detent-modules` (registry; `hosts`, `resolver`, `chrony`, `mounts`, `nfs`,
`samba`, `dhcp`, `network` implemented), `detent-web` (axum,
rustls TLS 1.3 only, auth, CSRF, API, SPA serving), `detent` (clap CLI), plus
`detent-acme` (`DnsProvider`/`HookProvider` + async `order.rs` on `instant-acme =0.8.5`, aws-lc-rs only, `cargo tree -i ring` empty), `detent-update`, `detent-mcp` skeletons. PEM-to-serve bridge landed (`b51aec8`): `CertifiedKeyPair::from_acme_pem` parses `finalize` output into the DER pair `CertStore::replace` swaps live.

**Web** (`web/`) — Vite + React 19 + Tailwind v4 + Fluent. Done: design tokens
and theme rocker, status bar (with locale selector), hairline layout
primitives, the typed API client generated from `docs/openapi.json`,
`AuthProvider`/`ScopeGate`, router with `RequireAuth`, the login page, and
the **schema-driven form engine** (`src/forms/`) with validation mirroring
the backend. Pseudo-locale (`locales/qps-ploc/web.ftl`) generated at build
time by `bun scripts/gen-pseudo.ts`; language switcher in the status bar,
persisted in localStorage. Responsive: status bar fits 390px (tighter
padding + online-label hidden below 560px).

Routed sections: dashboard, modules, module detail, services, backups, audit
and certificates are real pages, each in its own file under `src/routes/`.

Tests run on **`bun test`**, not vitest — see [`TOOLS.md`](TOOLS.md) for the
preload that gives Bun a DOM, Vite's `?raw` imports and jest-dom's matchers.
Playwright drives the built bundle against a stubbed API (`web/e2e/`), with
axe-core over every section in both themes.

**Not done in `web/`** — settings is still a placeholder in
`src/routes/pages.tsx`, deliberately: it needs user- and token-management
endpoints that do not exist. Certificates ships a full read-only page
(`CertificatesPage.tsx` + shared `src/lib/cert.ts`, via `GET
/api/v1/system/cert`); renewal wiring is still Phase 6. Also missing: e2e
against the real binary rather than a stub.

### Traps worth knowing before you touch anything

- **`bunfig.toml` must sit beside `package.json`** (`web/`), never at the repo
  root — bun reads it from the install cwd only. It carries the ADR-011 7-day
  dependency cooldown; at the root it silently did nothing.
  `scripts/cooldown-check.sh` guards this in CI.
- **`docs/openapi.json` is generated by the test suite, not by hand.** Change a
  handler's `#[utoipa::path]`, then:
  `cargo test -p detent-web --all-features api::openapi -- --ignored write_openapi_json`,
  then `cd web && bun run api:generate`. A test fails if either drifts.
- **utoipa is a dev-dependency.** Nothing about the document is compiled into a
  release build; the handler serves an `include_str!` of the checked-in file.
  Worth ~280 KiB. Do not "simplify" it back to `ApiDoc::openapi()`.
- **The CSP pins the SHA-256 of the inline theme script**, whitespace included.
  `web/scripts/build-finish.ts` fails the build if `index.html` and
  `web/src/theme-init.js` diverge by a byte.
- **Linux-only code never runs on the macOS dev host.** Use the test hosts
  (below) before believing a sandbox change works. A capability test reached CI
  unrun for exactly this reason.
- **`scripts/checkWorkflows.sh` re-triggers failed GitHub workflows.** Pass its
  `DRY_RUN` flag unless you mean to dispatch.
- **The body is `text-transform: lowercase`** (AESTHETIC_CONTRACT §1), which
  would edit host-supplied text on its way to the screen. `.read`, `.readout`,
  `.dtable td` and `.verbatim` opt out. **Put host text inside one of them** —
  a unit name, a path, a digest, a diff. `NetworkManager` shown as
  `networkmanager` is a daemon an operator cannot paste into a shell, and a
  lowercased diff is not the bytes that will be written.
- **`stubFetch` in `src/test/providers.tsx` answers in call order**, which no
  page can rely on — every one of them races `AuthProvider`'s session probe.
  Use `stubFetchByUrl`. Three separate tasks each hit this and each invented
  their own copy before it was shared.
- **`locales/qps-ploc/web.ftl` is generated, not checked in.** Run
  `cd web && bun run i18n:pseudo` (or it runs automatically before
  `bun run test` and `bun run build`). The file is gitignored. If you see
  "Cannot find module" errors from `src/i18n/index.tsx`, the pseudo FTL
  hasn't been generated yet.

### Test hosts

- **testhost2** — Ubuntu 26.04, x86_64, systemd-networkd. Builds are fine here.
- **testhost-arm** — Raspberry Pi OS, aarch64, NetworkManager. **Do not build on it**;
  cross-compile with `cargo zigbuild --target aarch64-unknown-linux-musl` and
  copy the binary over.

`sudo` on both. **testhost-arm has no Landlock at all** — `CONFIG_SECURITY_LANDLOCK` is
not set in `6.18.39+rpt-rpi-v8`, so no boot parameter enables it. detent runs
there and says so; seccomp and the capability drop are the confinement.

### Known gaps (also tracked in `SECURITY_HARDENING.md`)

- `require_caps` does not exist: the capability bounding-set drop **fails
  open**, unlike seccomp which fails closed. Closing it needs the worker's
  confinement order relative to its uid drop checked first.
- The modal does not set `inert`/`aria-hidden` on background content. The
  axe pass is clean, but that is not a refutation: axe has no rule for it, so
  this needs a manual screen-reader check rather than another automated one.
- `scripts/tls-check.sh` is not wired into CI (needs root; now feasible on
  testhost2).
- Phase 2's privileged Docker job and multi-slice LCOV merge are unwired.
- `detent-web` coverage floor is 97 (PASS at 97.04%), not the 100 Phase 4 set for itself.

---
## Log
### 2026-09-18 — Cooled web pins (`0add9a6`)
Bun-only: react/react-dom 19.2.8→19.3.0, @testing-library/react 16.3.2→16.3.3, user-event 14.6.6→14.6.7, @types/react 19.2.18→19.3.0, @types/react-dom 19.2.4→19.3.0, plugin-react 6.1.0→6.1.1, vite 8.2.2→8.3.0 — every publish date ≥7d per ADR-011 (`web/bunfig.toml` minimumReleaseAge 604800). TS held at 6.0.3: 7.0.2 tried and reverted — `openapi-typescript@7.13.0` (latest dist-tag) crashes on TS7 (`ts.factory.createKeywordTypeNode` TypeError in `api-check`); retry when upstream ships TS7 support. Cargo: no cooled patch/minor (`embedded-io` 0.4→0.6 is a transitive 0.x major via postcard, left alone). Gates: cooldown-check OK, deny all-ok, fmt clean, clippy clean, cargo test 1424 pass / 6 ignored, web typecheck/lint/biome clean, bun test 430 pass, i18n 257 ids, build CSP OK, api-check EXIT 0 on installed TS 6.0.3. Committed `web/package.json` + `web/bun.lock` (26 ins/26 del, signed).
### 2026-09-18 — CDLA-Permissive-2.0 allow (`48d3389`)
`deny.toml` allow += `CDLA-Permissive-2.0` for `webpki-root-certs 1.0.9` (Mozilla root-cert data via `rustls-platform-verifier → hyper-rustls → instant-acme → detent-acme`). wasm32-only + upstream dev-dep — Linux/Pi use `rustls-native-certs` OS store, nothing bundled. `cargo deny check` all-ok. Committed signed, 1 file +4.
### 2026-09-18 — Phase 7 wave 2 committed: dhcp, network land (`907316e`)
Two modules implemented via subagents (orchestrator wired registry/shared
files, verified independently): `detent-module-dhcp` (dnsmasq + Kea v4/v6 —
`sync_list_member` shared primitive, trailing-comma re-parse refusal test),
`detent-module-network` (systemd-networkd, NetworkManager, ifupdown, netplan —
double-`i += 1` fix in `build_model_from_lines`, dead-guard deletion net -86
lines, NM route-drop by design). Registry: `dhcp()`, `network()` in
`crates/detent-modules`; 8/8 modules registered. Fixtures + `upstream.toml` +
fuzz targets + corpus for both. Gates: workspace 1424 pass / 0 fail /
6 ignored; clippy/fmt clean; coverage-merge PASS (detent-core 100%
1006/1006, modules 100% 9848/9848); web 430 pass, lint/typecheck/i18n clean.
Committed: 61 files as `907316e` (signed
`git commit -S -s "Add dhcp and network modules"`); empty
`conformance.proptest-regressions` removed before staging (0-byte artifact),
working tree clean.
### 2026-09-18 — Phase 7 wave 1 done: chrony, mounts, nfs, samba land

Four modules landed via subagents (orchestrator wired shared files, verified
independently): chrony 4.9 (GitLab canonical URL — tuxfamily defunct, HTTP 500),
mounts util-linux 2.42.3 (commit_confirm true — bad fstab bricks boot),
nfs nfs-utils 2.9.2 (`steved/nfs-utils.git` — both candidate URLs dead, tag list
scraped), samba 4.24.7 (verbatim upstream smb.conf.default fixture).
Gates: workspace 1284 pass / 0 fail / 6 ignored; clippy/fmt clean;
coverage-merge PASS (detent-core 100% 1006/1006, modules 100% 5335/5335);
web 430 pass, lint/typecheck clean; fuzz bins x12 compile (`fuzz/Cargo.toml`
manifest check). Registry: hosts, resolver, chrony, mounts, nfs, samba;
`dhcp`, `network` still stubs. Next: Phase 7 wave 2 (dhcp, network) per PLAN §5.
Follow-ups on this tree: `core.ftl` samba block moved after resolver
(alphabetized `nfs → resolver → samba`); `CertStatus` engine arm covered by
`cert_status_is_unsupported_in_the_engine_and_writes_no_audit_record`
(read-only ops return before auditing, so zero audit records — the `CertRenew`
test is the mutating contrast). Web 430 pass (one fewer: KickerTag deleted).

### 2026-09-18 — Module handler tails + upstream tag fallback (`f23b867`)

`EngineHandle::stubbed(outcome)` + 5 tests cover `api/modules.rs`
`render_*` tails (211/253/295/350) and malformed-id POST 404s
(244/286/330). `upstream-watch.yml`: `repo_url` tag fallback
(`git ls-remote --tags --refs | sort -V | tail -1`) + open-issue dedup.
Gates: workspace 1070 pass / 0 fail / 6 ignored; clippy/fmt clean.
`scripts/coverage-merge.sh --verbose /tmp/a.lcov`:
`per-path crates/modules/: lines 100.00% (min 100%, 2546/2546 lines)`,
`per-path crates/detent-web/: lines 97.04% (min 97%, 7419/7645 lines)`,
`PASS: all coverage thresholds met`. Floors unchanged (modules 100, web 97).
FAKE_VERSION=0.0 drift path proves YES for hosts+resolver (stubbed
`latest`; `tracked` override works). `ubuntu-26.04` label is repo-standard
 (16 jobs); actionlint's unknown-label warning is its stale builtin list.

### 2026-09-18 — Resolver module lands (Phase 7 wave 1)

`detent-module-resolver` (lossless resolv.conf + resolved.conf + unbound.conf,
registry `resolver()`, 26 Fluent ids, `upstream.toml` systemd 257.6,
7 fixtures, 3 fuzz targets + corpus, `upstream-watch.yml` weekly):
Gates: `cargo test --workspace --all-features` 51 ok / 0 failed;
`cargo test -p detent-module-resolver --all-features` 48 lib + 17 conformance;
`cargo test -p detent-modules` 3 pass;
`cargo clippy --workspace --all-targets --all-features -- -D warnings` clean;
`cargo fmt --all --check` clean;
`cargo llvm-cov --workspace --all-features` +
`scripts/coverage-merge.sh --verbose`: `crates/modules/` 100% (2536/2536) PASS,
`detent-web/` 96.95% (7403/7636) FAIL pre-existing (311 DA: `tls.rs` 279 +
`api/modules.rs:211,244,253,286,295,330,350` handler tails; `git diff HEAD --
crates/detent-web/` empty) — deferred, floor stays 97.
Schema `x-detent` hints on resolv/resolved/unbound render via generic
`web/src/forms` engine (no custom widget). Fake-old `tracked_version=0.0`
proves the watch issue path. VM spike `docs/spikes/m-resolver.md` deferred.


### 2026-09-18 — CertRenew op + half/quarter cert warnings land

`Operation::CertRenew` (`682458c`): engine answers `Unsupported{what:"cert_renew"}`
(`ops-unsupported`, audited `Error`, one record) until ACME config/scheduler lands;
`Scope::Write`, `OpKind::CertRenew`, `docs/openapi.json` + `web/src/api/schema.d.ts`
regenerated together. Web derives amber from `lifetime_used_percent` via
`certWarning` (half at 50 %, quarter at 75 %, mirroring
`detent-acme::schedule::warning_for`) with the 30-day wall-clock floor as fallback;
`dashboard-cert-half|quarter` + `audit-op-cert-renew` Fluent ids; all four banners
(expired > quarter > half > 30-day) locked in `CertificatesPage` tests, `cert_renew`
caption in audit `OP_CASES`. Full renewal flow (order/install/`CertStore::replace`)
stays deferred to the ACME-config phase. Gates: Rust 999 pass, 6 ignored;
clippy/fmt clean; web 431 pass, typecheck/lint/i18n/api/contrast clean; build OK.

### 2026-09-18 — Read-only certificates page lands

`web/src/routes/CertificatesPage.tsx` (`af521f2`): full-page read of the
serving certificate via the same `useCert()` hook the dashboard `CertPanel`
uses — fingerprint verbatim, locale-formatted expiry, percent used, amber
banners inside 30 days or past expiry, `unknown` fallback when DER does not
parse. Shared tone rule extracted to `web/src/lib/cert.ts`
(`certTone`/`certExpired`/`certGridItems`) so dashboard and page cannot
disagree; `AppRoutes` routes `/certificates` to it, `pages.tsx` keeps only
the `SettingsPage` placeholder (blocked: needs user- and token-management
endpoints `docs/API.md` does not describe). Gates: web 428 pass / 53 files;
typecheck/lint/i18n/api-check/contrast clean; build OK (CSP hash OK);
Playwright 22 pass; Rust fmt/clippy clean, `detent-acme` 42 pass / 1
ignored, `ring` absent.

### 2026-09-18 — device-attest-01 attestor seam lands

`crates/detent-acme/src/attest.rs` + `order::present_attest_challenges`
(`18b2835`): `Attestor` trait (sync, object-safe, `attest(key_id,
key_authorization) -> att_obj`) mirroring `DnsProvider`, with a deterministic
`TestAttestor`; the driver walks pending authorizations, takes the
`DeviceAttest01` challenge, and calls `send_device_attestation`. New
`AcmeError::NoDeviceAttestChallenge`. Real TPM 2.0 (`tss-esapi`) stays behind
the `acme-attest` feature — no new deps (ADR-011). Commit `18b2835`. Gates:
`detent-acme` 42 pass, 1 ignored; workspace clippy `-D warnings` clean; fmt
clean; `ring` absent.

### 2026-09-18 — Pure renewal-scheduling predicates land

`crates/detent-acme/src/schedule.rs` (`4d1af85`): stdlib-only
`percent_used`/`warning_for`/`should_renew`/`should_renew_in_window` — i128
math, broken lifetime → 100, skew → 0, renew at ≥66 % before the 75 % warning,
ARI window narrows with a ≥90 % override. No sleep, no `time` dep (ARI fetch
stays with the caller; `instant-acme` `time` feature would need ADR-011).
Commit `4d1af85`. Gates: `detent-acme` 39 pass, 1 ignored; workspace clippy
`-D warnings` clean; fmt clean; `ring` absent.

### 2026-09-18 — DNS providers land (Cloudflare/acme-dns/deSEC + RFC 2136 message)

`crates/detent-acme/src/providers.rs` (`1c829db`): four `DnsProvider` impls,
sync + object-safe, same idempotency contract as `HookProvider`. HTTPS trio
drives APIs through a stubbed transport seam with recorded fixtures (list →
PUT-refresh/POST-create, delete tolerates gone, `wait_propagated` re-lists);
`Debug` redacts every secret (log-capture test). RFC 2136 builds the full
UPDATE wire message (zone SOA + class-ANY delete + TXT add, unit-tested byte
lengths) but refuses to send unsigned — TSIG needs HMAC, a new dep awaiting
ADR-011. No sleeps in lib, no new deps, `ring` absent. Commit `1c829db`.
Gates: `detent-acme` 35 pass, 1 ignored; workspace clippy `-D warnings` clean;
fmt clean.

### 2026-09-18 — Serving certificate status endpoint + dashboard readout

Read-only `GET /api/v1/system/cert` serves `CertReport` (`fingerprint`,
`not_after_unix`, `lifetime_used_percent`) from the live `Arc<CertStore>` —
the same cert handshakes answer from, never stale. Gated by the same policy
as `HostProfile` (`authorize(&caller, &Operation::HostProfile)`); documented
in `docs/openapi.json`, TS regenerated. Dashboard `CertPanel`: fingerprint
(verbatim), locale-formatted expiry, percent used, amber banner inside 30
days or past expiry, `unknown` when DER does not parse. DER dates hand-parsed
in `tls.rs` (`validity_unix`, no new dep). e2e stub answers `/system/cert`.
Commit `588cdda`. Gates: workspace 975 pass, 6 ignored; clippy clean; fmt
clean; web 425 pass, lint/typecheck/i18n/api-check clean.

### 2026-09-18 — Cert store reaches AppState

`AppState` carries `cert_store: Arc<CertStore>`; `bind_web_server` clones the
live handle in so status/renew ops can `replace` without a restart. Tests use
a throwaway `test_cert_store()`. Gates: workspace 974 pass, 6 ignored; clippy
clean; fmt clean; `ring` absent.

### 2026-09-18 — Serve keeps the live cert handle

`bind_web_server` returns `BoundWebServer { server, store }` and
`PreparedWorker` retains the `Arc<CertStore>`: the resolver the listener
answers from now survives startup, so a future renewal task has a live
handle to `replace` on. Gates: workspace 974 pass, 6 ignored; clippy clean;
fmt clean; `ring` absent.

### 2026-09-18 — CA profile threads through orders

`account_and_order` takes `profile: Option<&str>` (`334237b`): `None` for
Pebble (no profiles extension), `Some("shortlived")` for production.
`profile_selection_serializes_onto_the_order` proves the `NewOrder` body.
Workspace: 974 pass, 6 ignored; fmt + clippy clean; `cargo tree -i ring` empty.

### 2026-09-17 — Cert hot reload proved live

`crates/detent-web/tests/tls.rs` keeps the `Arc<CertStore>` the server
answers from (`f588f34`): `a_swapped_certificate_serves_without_a_restart`
handshakes TLS 1.3, calls `CertStore::replace`, and handshakes again with the
renewed cert — Phase 6 Task 5, no restart. `cargo test --workspace
--all-features`: 973 pass, 6 ignored; `cargo build -p detent-web` ok;
`cargo tree -i ring` empty; fmt + clippy clean.

### 2026-09-17 — ACME PEM-to-serve bridge

`CertifiedKeyPair::from_acme_pem` parses `finalize` output (PEM chain + PEM
PKCS#8 key) into the DER pair `CertStore::replace` already swaps live — the
seam Phase 6 renewal needs, proved by `acme_pem_round_trips_through_a_store_swap`
and `acme_pem_rejects_the_wrong_armour_with_a_catalogued_id`. Wrong-armour key
material (SEC1 `EC PRIVATE KEY`) is refused, not converted; new
`web-tls-acme-pem-rejected` catalogue id. `cargo test -p detent-web`: 284 pass,
2 ignored; fmt + clippy clean.

### 2026-09-17 — Pebble dns-01 now gated in CI

`d17b6c8` gates Phase 6 Task 1 in CI: `acme-pebble` job on `ubuntu-26.04` host (Harden Runner audit, `dtolnay/rust-toolchain` via `RUST_TOOLCHAIN`, `rust-cache`, `cargo build` + `clippy` on `detent-acme`), shared bridge `detent-pebble` so `pebble -dnsserver challtestsrv:8053` resolves challtestsrv by name (not `127.0.0.1`; flag gotchas in `docs/spikes/acme-le.md`), publish still via `127.0.0.1:8055/8053` from the runner, health loop + dns preflight (`curl /set-txt` → `dig @127.0.0.1 -p 8053` → `clear-txt`), then `cargo test -p detent-acme -- --ignored --nocapture`. Prior spike `51083b7`/`576a6a1` already verified 970 pass / 6 ignored workspace-wide (incl. `#[ignore]` live test) and `cargo tree -i ring` empty; this commit makes the same issuance replay on every push.

### 2026-09-17 — Pebble dns-01 spike, Phase 6 moving

`order.rs` drives `instant-acme 0.8.5` (aws-lc only, `cargo tree -i ring` empty): `account_and_order` (0600 credential cache, pid-suffixed tmp+rename), `present_challenges` (HookProvider file is the contract, test-side bridge POSTs to challtestsrv, `dig` confirms propagation), caller-owned `wait_ready`/`finalize` retry loops, no sleeps in the lib. `tests/pebble_live.rs` (`#[ignore]`) got a real chain from Pebble (2 PEM blocks, serial `48B71D…`, SAN `le.wtf`); assertions stay std-only (PEM→DER, SEQUENCE tag, domain bytes in leaf DER) rather than a new X.509 dep. Transcript + gotchas (`-dnsserver` flag, no `DNSResolver` config key, scratch-built Pebble) in `docs/spikes/acme-le.md`. ARI deferred to the renewal scheduler, which will have a prior cert to `replaces`. Verified 970 pass / 6 ignored workspace-wide. Commits: `576a6a1` (atomic hook writes), `51083b7` (spike).

### 2026-09-17 — Milestone M2 reached, Phase 6 next
Phase 6 slice 1 landed (`e4fe5f3`): `DnsProvider` trait + `HookProvider` in `detent-acme`, 13 tests, workspace 965 pass. Next: instant-acme order flow against Pebble (needs cooldown-cleared dep review).



### 2026-09-16 — bun test, Playwright, axe, and a dark default

`web/` moved off vitest onto **`bun test`**; `vitest`, `@vitest/coverage-v8`
and `jsdom` are gone. The runner needs a preload for a DOM, Vite's `?raw`
imports and jest-dom's matchers — `web/src/test/preload.ts`, proved
load-bearing by disabling it and watching `document` disappear.

Swapping the DOM shim found two tests that had been passing for the wrong
reason under jsdom:

- **`readTheme` never exercised its OS-preference branch.** jsdom answered
  every `matchMedia` query `false`, so "defaults to dark" was reached by
  accident; happy-dom reports a light preference and the same test failed
  while the code did exactly what it documented. AGENTS.md fixes the default
  as **dark**, so the branch is gone: an OS setting no longer overrides a
  stated guarantee. `src/theme-init.js` and the CSP hash in `headers.rs` were
  updated to match — the inline script paints the first frame and must agree
  with `readTheme`, or the operator sees a flash of the wrong theme.
- **`spyOn(Storage.prototype, …)` intercepts nothing under happy-dom**, whose
  `Storage` is a proxy. Both storage failure tests installed a spy cleanly and
  tested the happy path twice. They now swap the whole `localStorage` accessor,
  with a tripwire case that fails if the swap stops being reached.

Playwright + axe then found four more, none of which a DOM-shim test could
see:

- **A `Readout` outside a `Screen`** on the module page put `--screen-blue`
  text on the chassis — a real contrast failure, caught by axe, invisible to
  `contrast:check` because that scans tokens rather than compositions.
- **Focus was lost when a dialog closed.** The trigger disables itself while
  its request is in flight, so focus had already fallen to `document.body`
  before the dialog opened; `Modal` then "restored" it there. `Modal` no longer
  treats the body as a place focus was, and the module page remembers its own
  trigger.
- The `text-transform` rule from the previous entry now has a browser-level
  test — the only place it can be checked.

### 2026-09-16 — checkpoint hygiene

Scratch scripts and one-off tools belong under `/tmp`, never in the repo —
`scripts/` holds CI-running helpers only. Claude's `scripts/clean.sh` was
dropped from the Phase 5 checkpoint for this reason; its `docs/TOOLS.md`
reference stays missing until the owner fills it in. Harness: keep excluding
it (and any new scratch) from commits.

### 2026-09-16 — Phase 5 route pages

Dashboard, modules, module detail, services, backups and audit are real pages
now, built on the form engine and typed hooks that already existed. Six new
files under `src/routes/`, 333 tests at the time.

Three defects worth remembering, all found in review rather than by a test:

- **Host text was being lowercased on its way to the screen** by the body's
  `text-transform`. Worst instance was the plan dialog's unified diff — the
  operator approves an apply on the strength of those bytes, and they were not
  the bytes. `.verbatim` is the opt-out; see the traps above.
- **The module page's outcome banners never cleared on edit.** "passed every
  check" stayed on screen after the model it described had been changed — the
  one stale state that tells an operator it is safe to stop.
- **The apply dialog's service-action menu showed raw enum values**, though
  `services-action-*` ids existed. Both pages now share `serviceLabels.ts`.

Also: `stubFetchByUrl` moved into `src/test/providers.tsx` after all three
tasks independently worked around the call-order `stubFetch`, and the guard
tests in `routing.test.tsx`/`App.test.tsx` were re-pointed at an inert
placeholder route so they test the guard rather than a page's queries.

`i18n:check` now fails on an id nothing references, which removed twelve dead
messages from the shipped bundle.

### 2026-09-16 — `/api/v1/openapi.json` closed

It was served unauthenticated. That is a map of the whole attack surface —
every path, parameter and body shape — readable by anyone who could reach the
port, and nothing needed it open: the console's typed client is generated from
the checked-in copy at build time, never fetched at runtime. The handler now
takes a `Caller`.

Added `no_api_route_is_reachable_without_a_credential`, a sweep driven off
`api::table()` rather than a hand-written list, so a future handler that
forgets its `Caller` fails here instead of shipping open. Verified
non-vacuous by removing the argument and watching it fail.

`/healthz` stays open: a liveness probe has no credential to present and its
body is a constant that leaks no version.

### 2026-09-17 — Phase 6 adversarial review, fixes and coverage gate

Reviewed `6adfb7e..8b3c5da` (the Phase 6 ACME range) for idiomatic Rust and
test coverage. Four real defects found and fixed.

**1. `CertifiedKeyPair::from_acme_pem` dropped the intermediate chain.**
`CertificateDer::from_pem_slice` takes only the first PEM block, and
`to_certified_key` served `vec![leaf]`. A public CA's intermediate is in no
trust store, so a leaf sent alone fails path building on any client that has
not cached it (RFC 8446 §4.4.2). The pair now carries `intermediates` and
serves leaf-first. Latent — nothing called it yet — but it would have broken
the first real certificate. `acme_pem_keeps_every_certificate_in_the_chain`
pins it; proved non-vacuous by restoring the old one-cert behaviour.

**2. `load_or_create_account` treated every read failure as "no account".**
`if let Ok(json) = read_to_string(..)` meant EACCES/EIO on an existing
credential file fell through to registering a **second** ACME account and
renaming over the first one's credentials — silent identity rotation, old key
destroyed. Extracted `read_credentials`, which propagates everything but
`NotFound`. The read now happens *before* the `Account::builder()` call, so
the failure is reported without a crypto provider having to exist — which is
also why the test runs under `--workspace --all-features`, where both rustls
providers are enabled and `builder()` panics on an ambiguous default.

**3. `/api/v1/system/cert` authorized as `Operation::HostProfile`.** It
borrowed another operation's identity for the policy decision and the audit
label. Added `Operation::CertStatus` / `OpKind::CertStatus` (read scope, no
module, `audit-op-cert-status`). Note the *narrower* finding: an unaudited
success is not a defect — `engine.rs:158` returns before auditing for every
read-only op by design (PLAN §2.5). An audit-on-refusal branch was written and
then removed: `Scopes::allows(Scope::Read)` is unconditionally `true` and
`ScopedAuthz` is the only `Authz` impl, so a read op cannot be denied and the
branch was unreachable.

**4. `zone_of` derived the RFC 2136 zone by stripping the first label.**
`_acme-challenge.a.b.example.com` yielded `b.example.com`, which is not the
SOA-bearing zone unless it happens to be — NOTAUTH from the primary. The zone
is now a required `Rfc2136Provider::new` argument (a challenge name cannot
identify its zone without an SOA lookup), and `zone_for` refuses a record
outside it, including the `notexample.com` suffix trap.

Also restored `assert_eq!(with_module, 8)` in `op.rs`, deleted rather than
updated when `CertRenew` landed — the counter was still being summed and never
checked.

**Coverage.** `crates/detent-acme/` had **no `per_path` entry**, so Phase 6 was
ungated. Now at 87 (measuring 87.85 on macOS; the one-point margin matches the
Linux/macOS spread the note already records for detent-platform). `order.rs`
went 28.70% → 49.44% and `providers.rs` 89.83% → 95.17%. The remaining
`order.rs` gap is `present_challenges`, `present_attest_challenges`,
`wait_ready` and `finalize`, which all need an `instant_acme::Order` that
cannot be built without a live client — only `tests/pebble_live.rs` (`#[ignore]`)
reaches them. `/api/v1/system/cert` had zero Rust tests and now has two.

**PONYTAIL.** Applied the confirmed items (`ui/button.tsx` + the
`class-variance-authority` dep, `ui/tooltip.tsx` inlined into `FieldFrame`,
`KickerTag`, `SCOPE_READ`/`hasScope`, `WriteGate`/`useCanWrite`, `statusOf`,
`NullAuthAudit` and `TestAttestor` behind `#[cfg(test)]`, `Display for
HookProvider`, `HookProvider::state_dir`, `BoundWebServer`, two dead scripts,
two linter.yml flags). Five of its claims were **wrong** and were left alone:
`NoSandbox` has live callers (`doctor.rs:246`); `lib/storage.ts` has two
consumers, not one; the ci.yml shell job is the repo's only bash lint
(super-linter sets no `VALIDATE_BASH_*`); Checkov scans `docs/openapi.json`;
zizmor is not covered by the pins job. See `docs/PONYTAIL.md` for the
per-item verdicts.

### 2026-09-17 — Phase 6 review findings 5-10

The remaining six findings from the same review. 6, 7 and 8 landed with the
first batch (the `with_module` assertion, `TestAttestor` behind `#[cfg(test)]`,
`BoundWebServer` deleted); 5, 9 and 10 are this pass.

**5. `providers.rs` compiled ~1200 lines that cannot reach a server.**
`with_transport` is `#[cfg(test)]`, so every production `CloudflareProvider`,
`AcmeDnsProvider` and `DeSecProvider` carries `send: None` and fails at the
first wire call; `Rfc2136Provider` has no HMAC crate and refuses to send an
unsigned UPDATE. `acme-dns01` is in `default`, so all of it shipped. The four
networked providers now sit behind `detent-acme/dns-providers`, off by
default, reached through a new `detent/acme-dns-providers` feature that is
deliberately *not* in `default`. `HookProvider` is unaffected — it lives in
`lib.rs`, it works, and it is what the Pebble spike used, so `acme-dns01`
still means what it says. Turn the feature on with the transport.

Also split `Rfc2136Provider::update`, which built the UPDATE message, threw it
away with `let _ = message;` and returned `Err` unconditionally — a
`Result<Vec<u8>, _>` that could never be `Ok`, which also made `present`'s
`Ok(())` tail unreachable. Message building and the refusal to send are now
separate functions, so both return types mean what they say, and
`rfc2136_update_returns_the_built_message` pins it. The refusal names the
server, key and algorithm it *would* have signed with (useful when debugging
config) and never the key material; the redaction test covers that.

**9. `finalize` returned `(String, String)`.** Two PEM strings of the same
type, in the opposite order from how they were bound, so
`let (key, chain) = finalize(..)` compiled and wrote the private key to the
certificate's path. Now returns a named `Issued { chain_pem, key_pem }`.

**10. Both atomic writes used `create(true)`.** `OpenOptionsExt::mode` applies
only when a file is *created*, so a leftover `<name>.<pid>.tmp` — a crash plus
PID reuse — was reopened and written through whatever mode it already carried.
Both the ACME account credentials and the hook challenge file now remove a
stale temp first and use `create_new(true)`. Proved with
`a_stale_temp_file_does_not_leak_its_permissions`: against the old code the
challenge lands at 0o666 instead of 0o600.

**A stale floor, caught.** The 88 recorded in the previous section was measured
*before* the async order tests were replaced with the sync `read_credentials`
one, and coverage had actually fallen to 86.34 — the gate would have failed CI.
Restored the lost ground with `account_and_order_refuses_before_it_builds_a_client`,
which works only because `read_credentials` now runs ahead of
`Account::builder()`; under `--all-features` both rustls providers are compiled
in and `builder()` panics on the ambiguous default. Floor corrected to 87.

1283 pass / 6 ignored. Clippy clean at `-D warnings` under both
`--all-features` and default features.

**PONYTAIL's last four, now verified.** One of the four held.

`ProcessError` (`detent-platform/src/service/exec.rs`) **collapsed** from a
single-variant `#[non_exhaustive]` enum to a plain struct. Only one site
constructed it; the other fourteen references were signatures. `thiserror`
**stays** — AGENTS.md mandates it for library errors and callers cross the
`Result<_, ProcessError>` boundary with `?`, so the audit's "no thiserror" half
was wrong. The doc now says why a struct is right: starting the child is the
only failure that happens *before* there is an outcome; a non-zero exit, a
timeout, or capped output are all successful runs with a bad result and live in
`ProcessOutput`. -13 net.

The other three were **rejected**, with the reasoning recorded per-entry in
`docs/PONYTAIL.md`:

* `Scopes` — 85 references over 8 files, and it owns the read/write policy.
  `allows()` is called 10 times over 3 files and `names()` 5 times over 3
  rendering the scope list for the API and the token store. A bare `bool`
  scatters the policy and orphans `names()`. That
  `allows(Scope::Read)` is unconditionally true is exactly why a read-scoped
  operation cannot be denied — that rule wants one home, not ten.
* `ValidationCtx` — a parameter of `ConfigModule::validate`, implemented by
  every module: 60 references over 13 files including 7 modules and
  `_template`. The wrapper is what keeps a field addition from re-touching all
  13, and locale is a stated requirement, so the field is coming.
* `SandboxError` — **the claim is factually wrong.** It carries no
  `#[non_exhaustive]`; that is on `SpawnError`, a different type 11 lines below
  it. `SandboxError` is already 3 lines, and the suggested `String` type alias
  would drop the `Error` impl that `?` needs.

That puts PONYTAIL's whole-repo audit at **8 of its ~20 findings wrong or
overstated** once checked against the code.

### 2026-09-16 — first fully green CI

Codespell (all hits were false positives), Lint Code Base (Checkov OpenAPI
security requirements, zizmor `artipacked` and `excessive-permissions`), the
inverted `cargo tree -i ring` check that failed precisely when `ring` was
correctly absent, and a coverage slip fixed by extracting `privsep_verdict`.

### 2026-09-16 — real-hardware testing

`detent host` and `doctor` verified on testhost2 and testhost-arm. Found that Raspberry Pi
OS ships no Landlock.

### Earlier

See `git log` and PLAN §"State on 2026-09-10" for Phases 0–4.
