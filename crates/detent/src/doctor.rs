//! `detent doctor`: what this host is, what this build can do, and what is
//! misconfigured.
//!
//! Every check reports one of three statuses. Only [`Status::Fail`] changes the
//! exit code, because `doctor` must be safe to run on a healthy box that simply
//! has not been set up yet: a state directory that does not exist is created on
//! first write, and a missing `detent.toml` means "defaults apply", so both are
//! notes rather than faults.
//!
//! # The two probes that touch the system
//!
//! * **privsep** really forks a pair ([`spawn_pair`]) with no worker account and
//!   no sandbox, completes the handshake and shuts it down. Nothing else proves
//!   the process model works on this kernel.
//! * **confinement** is *not* applied here. On Linux, installing a Landlock
//!   ruleset or a seccomp filter is irreversible for the calling process
//!   (`detent_platform::sandbox`), so `doctor` reads what the kernel advertises
//!   (`/sys/kernel/security/lsm`, `/proc/sys/kernel/seccomp/actions_avail`)
//!   instead of confining itself; `serve` applies it and reports the outcome it
//!   actually got. Off Linux, `sandbox::confine` is a documented no-op, so it is
//!   called and its own reporting types are rendered — which say `linux only`.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use detent_core::diag::MessageId;
use detent_ops::report::HostReport;
use detent_platform::privsep::allowlist::{Allowlist, Config};
use detent_platform::privsep::monitor::{ExitReason, Hooks, Monitor, MonitorError};
use detent_platform::privsep::spawn::{NoSandbox, Role, SpawnConfig, abort_child, spawn_pair};
use serde::Serialize;

use crate::output::{Exit, Renderer};
use crate::run::{Settings, Streams};

#[cfg(feature = "web")]
mod privilege;

/// Group/other write bits: a genuine misconfiguration on anything detent owns.
const WRITABLE_BY_OTHERS: u32 = 0o022;
/// Group/other read bits: worth mentioning, not a fault.
const READABLE_BY_OTHERS: u32 = 0o044;

/// How one check came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// As it should be.
    Ok,
    /// Worth knowing, not a fault.
    Warn,
    /// A genuine misconfiguration; `doctor` exits non-zero.
    Fail,
}

impl Status {
    /// The Fluent id of the status word.
    const fn message(self) -> MessageId {
        match self {
            Self::Ok => MessageId::new("cli-status-ok"),
            Self::Warn => MessageId::new("cli-status-warn"),
            Self::Fail => MessageId::new("cli-status-fail"),
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    /// Stable name, and the suffix of its `cli-doctor-…` message id.
    pub name: &'static str,
    /// How it came out.
    pub status: Status,
    /// The identifiers and values the message interpolates.
    pub detail: String,
}

impl Check {
    /// A check with a rendered detail string.
    fn new(name: &'static str, status: Status, detail: impl Into<String>) -> Self {
        Self {
            name,
            status,
            detail: detail.into(),
        }
    }

    /// The Fluent id of this check's sentence.
    fn message(&self) -> MessageId {
        match self.name {
            "modules" => MessageId::new("cli-doctor-modules"),
            "state-root" => MessageId::new("cli-doctor-state-root"),
            "config" => MessageId::new("cli-doctor-config"),
            "privsep" => MessageId::new("cli-doctor-privsep"),
            "landlock" => MessageId::new("cli-doctor-landlock"),
            "seccomp" => MessageId::new("cli-doctor-seccomp"),
            "serve-confinement" => MessageId::new("cli-doctor-serve-confinement"),
            "mounts" => MessageId::new("cli-doctor-mounts"),
            "privilege-mode" => MessageId::new("cli-doctor-privilege-mode"),
            "service-account" => MessageId::new("cli-doctor-service-account"),
            "state-owner" => MessageId::new("cli-doctor-state-owner"),
            "backups-dir" => MessageId::new("cli-doctor-backups-dir"),
            "polkit-rule" => MessageId::new("cli-doctor-polkit-rule"),
            "polkit-daemon" => MessageId::new("cli-doctor-polkit-daemon"),
            "unit-capabilities" => MessageId::new("cli-doctor-unit-capabilities"),
            _ => MessageId::new("cli-doctor-confinement"),
        }
    }
}

/// The whole report, as `--json` serializes it.
#[derive(Debug, Serialize)]
struct Report {
    /// What was detected about this host.
    host: HostReport,
    /// Every check, in the order they ran.
    checks: Vec<Check>,
    /// False when any check failed.
    ok: bool,
}

/// Runs every check and renders the report.
///
/// # Errors
///
/// Whatever the streams report.
pub fn report(
    settings: &Settings,
    renderer: &Renderer<'_>,
    streams: &mut Streams<'_>,
) -> std::io::Result<Exit> {
    let host = detent_platform::host::detect_real();
    let registry = detent_modules::modules();
    let descriptors: Vec<_> = registry.iter().map(|entry| entry.descriptor()).collect();

    // The privsep probe forks; anything already buffered must not be inherited
    // by a child that exits without flushing.
    streams.out.flush()?;
    streams.notes.flush()?;

    let mut checks = vec![
        modules_check(&descriptors),
        directory_check(&settings.state_root),
        config_check(&settings.config_path),
        privsep_check(&settings.state_root),
    ];
    checks.extend(confinement_checks(&descriptors, &settings.state_root));
    checks.extend(serve_confinement_checks(&settings.state_root));
    if descriptors
        .iter()
        .any(|descriptor| descriptor.added_mounts.is_some())
    {
        checks.push(mounts_check(activate_mounts(settings), host.profile.init));
    }
    checks.extend(privilege_checks(settings));
    let ok = !checks.iter().any(|check| check.status == Status::Fail);

    if renderer.json {
        let text = serde_json::to_string_pretty(&Report {
            host: HostReport::from(&host),
            checks,
            ok,
        })
        .map_err(std::io::Error::other)?;
        writeln!(streams.out, "{text}")?;
    } else {
        renderer.host(streams.out, &host.profile)?;
        for check in &checks {
            let status = renderer.messages.get(check.status.message());
            let sentence = renderer
                .messages
                .format(check.message(), &[("detail", &check.detail)]);
            writeln!(streams.out, "{status} {sentence}")?;
        }
    }
    Ok(if ok { Exit::Ok } else { Exit::Failed })
}

/// Which modules this build was compiled with (PLAN §2.2).
fn modules_check(descriptors: &[&'static detent_core::descriptor::ModuleDescriptor]) -> Check {
    let ids: Vec<&str> = descriptors.iter().map(|entry| entry.id).collect();
    if ids.is_empty() {
        return Check::new("modules", Status::Warn, "none");
    }
    Check::new("modules", Status::Ok, ids.join(" "))
}

/// `[mounts] activate_new_entries` from `detent.toml`. An unreadable file
/// counts as off: the `config` check reports the file itself.
fn activate_mounts(settings: &Settings) -> bool {
    #[cfg(feature = "web")]
    {
        settings
            .load_web_config()
            .is_ok_and(|config| config.mounts.activate_new_entries)
    }
    #[cfg(not(feature = "web"))]
    {
        let _ = settings;
        false
    }
}

/// The `[privilege] mode` rows ([`privilege`]). An unreadable file gives
/// none: the `config` check reports the file itself.
fn privilege_checks(settings: &Settings) -> Vec<Check> {
    #[cfg(feature = "web")]
    {
        settings.load_web_config().map_or_else(
            |_| Vec::new(),
            |config| {
                privilege::checks(
                    config.privilege.mode,
                    &privilege::Host::real(&settings.state_root),
                )
            },
        )
    }
    #[cfg(not(feature = "web"))]
    {
        let _ = settings;
        Vec::new()
    }
}

/// Whether an fstab apply mounts its new entries (`[mounts]
/// activate_new_entries`), and whether this init system can: only systemd
/// starts the mount units.
fn mounts_check(activate: bool, init: detent_core::descriptor::InitSystem) -> Check {
    if !activate {
        return Check::new(
            "mounts",
            Status::Ok,
            "off (new fstab entries take effect at the next boot or mount)",
        );
    }
    if init == detent_core::descriptor::InitSystem::Systemd {
        Check::new(
            "mounts",
            Status::Ok,
            "on (systemd starts the mount units of new fstab entries after an apply)",
        )
    } else {
        Check::new(
            "mounts",
            Status::Warn,
            "on, but the init system is not systemd: no mount unit is started",
        )
    }
}

/// The state directory: present, a directory, safely owned, and not writable
/// by anyone else (PLAN §2.10 makes it `0700`).
fn directory_check(path: &Path) -> Check {
    let detail = path.display().to_string();
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Check::new("state-root", Status::Warn, format!("{detail} (absent)"));
    };
    if meta.file_type().is_symlink() {
        return Check::new(
            "state-root",
            Status::Fail,
            format!("{detail} (symbolic link)"),
        );
    }
    if !meta.is_dir() {
        return Check::new(
            "state-root",
            Status::Fail,
            format!("{detail} (not a directory)"),
        );
    }
    owned_mode_check("state-root", &detail, &meta)
}

/// The configuration file: absent is fine, a symlink or foreign owner is not.
fn config_check(path: &Path) -> Check {
    let detail = path.display().to_string();
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return Check::new("config", Status::Warn, format!("{detail} (absent)"));
    };
    if meta.file_type().is_symlink() {
        return Check::new("config", Status::Fail, format!("{detail} (symbolic link)"));
    }
    owned_mode_check("config", &detail, &meta)
}

fn owned_mode_check(name: &'static str, path: &str, meta: &std::fs::Metadata) -> Check {
    let euid = rustix::process::geteuid().as_raw();
    let mode = meta.permissions().mode() & 0o7777;
    let uid = meta.uid();
    let status = if uid != 0 && uid != euid {
        Status::Fail
    } else {
        mode_status(mode)
    };
    Check::new(name, status, format!("{path} (uid {uid}, {mode:04o})"))
}

/// Fail on write access for group or other, warn on read access, otherwise ok.
const fn mode_status(mode: u32) -> Status {
    if mode & WRITABLE_BY_OTHERS != 0 {
        Status::Fail
    } else if mode & READABLE_BY_OTHERS != 0 {
        Status::Warn
    } else {
        Status::Ok
    }
}

/// Turn what the monitor served and what the child exited with into a
/// [`Check`].
///
/// Split out of [`privsep_check`] so the two failure arms are reachable from a
/// test without forking a pair rigged to fail — the same reason
/// `detent_platform::sandbox::seccomp_verdict` is its own function.
fn privsep_verdict(
    served: Result<ExitReason, MonitorError>,
    waited: std::io::Result<Option<i32>>,
    child_pid: i32,
) -> Check {
    match (served, waited) {
        (Ok(ExitReason::Shutdown), Ok(Some(0))) => {
            Check::new("privsep", Status::Ok, format!("pid {child_pid}"))
        }
        (Ok(reason), status) => Check::new(
            "privsep",
            Status::Fail,
            format!("{reason:?} status={status:?}"),
        ),
        (Err(err), _) => Check::new("privsep", Status::Fail, err.to_string()),
    }
}

/// Fork a real pair, shake hands, shut it down.
fn privsep_check(state_root: &Path) -> Check {
    let allow = match Allowlist::from_modules(&[], &Config::with_state_root(state_root)) {
        Ok(allow) => allow,
        Err(err) => return Check::new("privsep", Status::Fail, err.to_string()),
    };
    // No worker account and no sandbox: this probe answers "can this process
    // fork a working pair", not "is the production policy installable".
    let spawned = match spawn_pair(&SpawnConfig::unprivileged(), &NoSandbox) {
        Ok(spawned) => spawned,
        Err(err) => return Check::new("privsep", Status::Fail, err.to_string()),
    };
    match spawned.role {
        Role::Worker(mut client) => {
            // The child never returns: it must not run the parent's exit
            // handlers (`privsep::spawn` documents this contract).
            let ok = client.hello().is_ok() && client.shutdown().is_ok();
            abort_child(i32::from(!ok));
        }
        Role::Monitor(handle) => {
            let mut handle = handle;
            let served = Monitor::new(allow, Hooks::default()).serve(&mut handle.channel);
            let waited = handle.wait();
            privsep_verdict(served, waited, handle.child_pid)
        }
    }
}

/// Largest confinement record `doctor` reads; a real one is well under 1 KiB.
const MAX_CONFINEMENT_RECORD: u64 = 64 * 1024;

/// What each role of the last `serve` start recorded about its own
/// confinement (STAGE3 M2): ok when every step applied, a warning that names
/// each degraded step otherwise, or when nothing was recorded.
fn serve_confinement_checks(state_root: &Path) -> Vec<Check> {
    crate::serve::CONFINEMENT_ROLES
        .iter()
        .map(|role| {
            let (status, detail) = match read_confinement_record(state_root, role) {
                Ok(None) => (Status::Warn, "not recorded".to_owned()),
                Ok(Some(confinement)) => {
                    let notes = crate::serve::degradation_notes(&confinement);
                    if notes.is_empty() {
                        (Status::Ok, "fully applied".to_owned())
                    } else {
                        (Status::Warn, notes.join("; "))
                    }
                }
                Err(err) => (Status::Warn, err.to_string()),
            };
            Check::new("serve-confinement", status, format!("{role}: {detail}"))
        })
        .collect()
}

/// Read `role`'s record. The state root belongs to the worker, so the record
/// is opened `O_NOFOLLOW | O_NONBLOCK`, must be a regular file, and is read
/// up to [`MAX_CONFINEMENT_RECORD`]. `Ok(None)` means no record exists.
fn read_confinement_record(
    state_root: &Path,
    role: &str,
) -> std::io::Result<Option<detent_platform::sandbox::Confinement>> {
    use rustix::fs::{FileType, Mode, OFlags, fstat};
    use std::io::Read as _;

    let path = state_root
        .join(crate::serve::CONFINEMENT_DIR)
        .join(crate::serve::confinement_record_name(role));
    let fd = match rustix::fs::open(
        &path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(std::io::Error::other("record is not a regular file"));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_CONFINEMENT_RECORD)
        .read_to_end(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(std::io::Error::other)
}

/// What the kernel advertises about Landlock and seccomp.
#[cfg(target_os = "linux")]
fn confinement_checks(
    _descriptors: &[&'static detent_core::descriptor::ModuleDescriptor],
    _state_root: &Path,
) -> Vec<Check> {
    vec![
        kernel_feature(
            "landlock",
            "/sys/kernel/security/lsm",
            "landlock",
            "this kernel has no Landlock, so detent serve runs without filesystem confinement",
        ),
        kernel_feature(
            "seccomp",
            "/proc/sys/kernel/seccomp/actions_avail",
            "errno",
            "this kernel cannot refuse a system call, so detent serve does not start",
        ),
    ]
}

/// One kernel-advertised feature, read rather than installed. `missing` says
/// what its absence means for the operator.
#[cfg(target_os = "linux")]
fn kernel_feature(name: &'static str, path: &str, needle: &str, missing: &str) -> Check {
    match std::fs::read_to_string(path) {
        Ok(contents) if contents.contains(needle) => {
            Check::new(name, Status::Ok, contents.trim().to_owned())
        }
        Ok(contents) => Check::new(
            name,
            Status::Warn,
            format!("{missing} ({path}: {})", contents.trim()),
        ),
        Err(err) => Check::new(name, Status::Warn, format!("{path}: {err}")),
    }
}

/// Off Linux there is nothing to advertise: `confine` is the documented no-op,
/// and this reports what it says about itself.
#[cfg(not(target_os = "linux"))]
fn confinement_checks(
    descriptors: &[&'static detent_core::descriptor::ModuleDescriptor],
    state_root: &Path,
) -> Vec<Check> {
    use detent_platform::sandbox::{LandlockOutcome, Policy, confine};

    let Ok(allow) = Allowlist::from_modules(descriptors, &Config::with_state_root(state_root))
    else {
        return vec![Check::new("confinement", Status::Warn, "no allow-list")];
    };
    let policy = Policy::worker(&allow);
    let detail = match confine(detent_platform::sandbox::Role::Worker, &policy) {
        Ok(confinement) => match confinement.landlock {
            LandlockOutcome::Applied { abi, .. } => format!("landlock abi {abi}"),
            LandlockOutcome::Unavailable { reason } | LandlockOutcome::Skipped { reason } => reason,
        },
        Err(err) => err.to_string(),
    };
    vec![Check::new("confinement", Status::Warn, detail)]
}
#[cfg(all(test, not(target_os = "linux")))]
mod confinement_tests {
    use super::Status;
    use super::confinement_checks;
    #[test]
    fn a_duplicate_module_id_warns_instead_of_panicking() -> Result<(), String> {
        let descriptor = crate::tests_support::descriptor(std::path::Path::new("/etc/hosts"));
        let checks = confinement_checks(
            &[descriptor, descriptor],
            std::path::Path::new("/tmp/detent-test"),
        );
        let [check] = checks.as_slice() else {
            return Err(format!("one warning, got {checks:?}"));
        };
        assert_eq!(check.status, Status::Warn);
        assert!(check.detail.contains("allow-list"));
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_confinement_tests {
    use super::confinement_checks;
    #[test]
    fn linux_confinement_reports_landlock_and_seccomp() -> Result<(), String> {
        let checks = confinement_checks(&[], std::path::Path::new("/tmp/detent-test"));
        let [first, second] = checks.as_slice() else {
            return Err(format!("landlock plus seccomp, got {checks:?}"));
        };
        assert_eq!(first.name, "landlock");
        assert_eq!(second.name, "seccomp");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Check, ExitReason, MonitorError, Report, Status, config_check, directory_check,
        mode_status, modules_check, mounts_check, privsep_verdict, report,
        serve_confinement_checks,
    };
    use crate::i18n::Messages;
    use crate::output::{Exit, Renderer};
    use crate::run::{Settings, Streams};
    use detent_platform::sandbox::{Confinement, LandlockOutcome, LandlockStatus, Outcome};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    type R = Result<(), Box<dyn std::error::Error>>;

    fn settings(root: &std::path::Path, config: PathBuf) -> Settings {
        Settings {
            state_root: root.to_path_buf(),
            config_path: config,
        }
    }

    fn run(settings: &Settings, json: bool) -> Result<(Exit, String), Box<dyn std::error::Error>> {
        let messages = Messages::new(Some("en-US"));
        let renderer = Renderer {
            messages: &messages,
            json,
            verbose: false,
        };
        let mut input = std::io::empty();
        let mut out = Vec::new();
        let mut notes = Vec::new();
        let exit = report_io(settings, &renderer, &mut input, &mut out, &mut notes)?;
        Ok((exit, String::from_utf8(out)?))
    }

    /// The `Streams` assembly for [`report`], so the `?` on the report
    /// call itself is reachable: tests feed a failing stream without
    /// forking anything.
    fn report_io(
        settings: &Settings,
        renderer: &Renderer<'_>,
        input: &mut dyn std::io::Read,
        out: &mut dyn std::io::Write,
        notes: &mut dyn std::io::Write,
    ) -> std::io::Result<Exit> {
        report(settings, renderer, &mut Streams { input, out, notes })
    }

    #[test]
    fn doctor_passes_on_a_well_permissioned_host() -> R {
        let dir = tempfile::TempDir::new()?;
        let root = dir.path().join("state");
        std::fs::create_dir(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        let config = dir.path().join("detent.toml");
        std::fs::write(&config, b"[listen]\n")?;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o640))?;

        let (exit, text) = run(&settings(&root, config), false)?;
        assert_eq!(exit, Exit::Ok, "{text}");
        assert!(text.contains("hosts") || text.contains("modules"), "{text}");
        // Every line resolved to a sentence rather than a bare id.
        assert!(!text.contains("cli-doctor"), "{text}");
        Ok(())
    }

    #[test]
    fn doctor_reports_json_with_a_verdict() -> R {
        let dir = tempfile::TempDir::new()?;
        let (_, text) = run(&settings(dir.path(), dir.path().join("nope.toml")), true)?;
        let parsed: serde_json::Value = serde_json::from_str(&text)?;
        assert!(parsed.pointer("/host/profile").is_some(), "{text}");
        assert!(parsed.pointer("/checks/0/name").is_some(), "{text}");
        assert!(
            parsed
                .pointer("/ok")
                .and_then(serde_json::Value::as_bool)
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn a_world_writable_state_directory_is_a_failure() -> R {
        let dir = tempfile::TempDir::new()?;
        let root = dir.path().join("state");
        std::fs::create_dir(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777))?;
        let (exit, text) = run(&settings(&root, dir.path().join("nope.toml")), false)?;
        assert_eq!(exit, Exit::Failed, "{text}");
        Ok(())
    }

    #[test]
    fn a_state_root_that_is_a_file_fails_and_a_missing_one_only_warns() -> R {
        let dir = tempfile::TempDir::new()?;
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x")?;
        assert_eq!(directory_check(&file).status, Status::Fail);
        assert_eq!(
            directory_check(&dir.path().join("absent")).status,
            Status::Warn
        );
        Ok(())
    }

    #[test]
    fn config_permissions_decide_the_status() -> R {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("detent.toml");
        std::fs::write(&path, b"x")?;
        for (mode, expected) in [
            (0o600, Status::Ok),
            (0o644, Status::Warn),
            (0o666, Status::Fail),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?;
            let check = config_check(&path);
            assert_eq!(check.status, expected, "{mode:o}: {check:?}");
            assert!(check.detail.contains(&format!("{mode:04o}")), "{check:?}");
        }
        assert_eq!(
            config_check(&dir.path().join("absent.toml")).status,
            Status::Warn
        );
        Ok(())
    }

    #[test]
    fn doctor_refuses_symlink_targets() -> R {
        let dir = tempfile::TempDir::new()?;
        let target = dir.path().join("target");
        std::fs::write(&target, b"x")?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link)?;

        let config = config_check(&link);
        assert_eq!(config.status, Status::Fail);
        assert!(config.detail.contains("symbolic link"), "{config:?}");

        let state = directory_check(&link);
        assert_eq!(state.status, Status::Fail);
        assert!(state.detail.contains("symbolic link"), "{state:?}");
        Ok(())
    }

    #[test]
    fn mode_status_classifies_every_band() {
        assert_eq!(mode_status(0o700), Status::Ok);
        assert_eq!(mode_status(0o750), Status::Warn);
        assert_eq!(mode_status(0o770), Status::Fail);
        // PLAN §2.2: a build with no modules compiled in warns, not passes.
        let empty = modules_check(&[]);
        assert_eq!(empty.status, Status::Warn);
        assert_eq!(empty.detail, "none");
    }

    #[test]
    fn the_mounts_row_says_whether_and_how_new_entries_are_mounted() {
        use detent_core::descriptor::InitSystem;
        let off = mounts_check(false, InitSystem::Systemd);
        assert_eq!(off.status, Status::Ok);
        assert!(off.detail.starts_with("off"), "{off:?}");
        let on = mounts_check(true, InitSystem::Systemd);
        assert_eq!(on.status, Status::Ok);
        assert!(on.detail.contains("systemd"), "{on:?}");
        let openrc = mounts_check(true, InitSystem::OpenRc);
        assert_eq!(openrc.status, Status::Warn);
        assert!(openrc.detail.contains("not systemd"), "{openrc:?}");
        assert_eq!(on.message().as_str(), "cli-doctor-mounts");
    }

    /// With the mounts module compiled in, the report has the row, and
    /// `[mounts] activate_new_entries` turns it on.
    #[cfg(all(feature = "web", feature = "module-mounts"))]
    #[test]
    fn doctor_reads_the_mounts_setting_from_the_config() -> R {
        let dir = tempfile::TempDir::new()?;
        let config = dir.path().join("detent.toml");
        std::fs::write(&config, b"[mounts]\nactivate_new_entries = true\n")?;
        let (_, text) = run(&settings(dir.path(), config), true)?;
        let parsed: serde_json::Value = serde_json::from_str(&text)?;
        let checks = parsed
            .pointer("/checks")
            .and_then(serde_json::Value::as_array)
            .ok_or("checks")?;
        let row = checks
            .iter()
            .find(|check| {
                check.pointer("/name").and_then(serde_json::Value::as_str) == Some("mounts")
            })
            .ok_or("a mounts row")?;
        let detail = row.pointer("/detail").and_then(serde_json::Value::as_str);
        assert!(
            detail.is_some_and(|detail| detail.starts_with("on")),
            "{row}"
        );
        Ok(())
    }

    /// `[privilege] mode` adds its rows; capability-user on a host without
    /// the packaged polkit rule fails.
    #[cfg(feature = "web")]
    #[test]
    fn doctor_reads_the_privilege_mode_from_the_config() -> R {
        let dir = tempfile::TempDir::new()?;
        let config = dir.path().join("detent.toml");
        let rows = |text: &str| -> Result<Vec<String>, Box<dyn std::error::Error>> {
            let parsed: serde_json::Value = serde_json::from_str(text)?;
            Ok(parsed
                .pointer("/checks")
                .and_then(serde_json::Value::as_array)
                .ok_or("checks")?
                .iter()
                .filter_map(|check| check.pointer("/name")?.as_str().map(str::to_owned))
                .collect())
        };
        std::fs::write(&config, b"[listen]\n")?;
        let (_, text) = run(&settings(dir.path(), config.clone()), true)?;
        let names = rows(&text)?;
        assert!(names.contains(&"privilege-mode".to_owned()), "{text}");
        assert!(!names.contains(&"polkit-rule".to_owned()), "{text}");

        std::fs::write(&config, b"[privilege]\nmode = \"capability-user\"\n")?;
        let (exit, text) = run(&settings(dir.path(), config), true)?;
        let names = rows(&text)?;
        for name in [
            "service-account",
            "polkit-rule",
            "polkit-daemon",
            "unit-capabilities",
        ] {
            assert!(names.contains(&name.to_owned()), "{name}: {text}");
        }
        if !std::path::Path::new(super::privilege::POLKIT_RULE).exists() {
            assert_eq!(exit, Exit::Failed, "{text}");
        }
        Ok(())
    }

    fn full_confinement() -> Confinement {
        Confinement {
            no_new_privs: Outcome::Applied,
            dumpable_cleared: Outcome::Applied,
            caps: Outcome::Applied,
            landlock: LandlockOutcome::Applied {
                abi: 1,
                status: LandlockStatus::FullyEnforced,
            },
            seccomp: Outcome::Applied,
        }
    }

    fn record(root: &std::path::Path, role: &str, confinement: &Confinement) -> R {
        let dir = root.join("state");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join(format!("confinement-{role}.json")),
            serde_json::to_vec(confinement)?,
        )?;
        Ok(())
    }

    fn summary(checks: &[Check]) -> Vec<(Status, String)> {
        checks
            .iter()
            .map(|check| {
                assert_eq!(check.name, "serve-confinement");
                (check.status, check.detail.clone())
            })
            .collect()
    }

    #[test]
    fn doctor_reports_the_confinement_each_role_recorded() -> R {
        let dir = tempfile::TempDir::new()?;
        record(dir.path(), "monitor", &full_confinement())?;
        let degraded = Confinement {
            landlock: LandlockOutcome::Unavailable {
                reason: "old kernel".to_owned(),
            },
            ..full_confinement()
        };
        record(dir.path(), "worker", &degraded)?;
        assert_eq!(
            summary(&serve_confinement_checks(dir.path())),
            vec![
                (Status::Ok, "monitor: fully applied".to_owned()),
                (Status::Warn, "worker: landlock: old kernel".to_owned()),
            ]
        );
        Ok(())
    }

    #[test]
    fn doctor_warns_when_serve_recorded_no_confinement() -> R {
        let dir = tempfile::TempDir::new()?;
        assert_eq!(
            summary(&serve_confinement_checks(dir.path())),
            vec![
                (Status::Warn, "monitor: not recorded".to_owned()),
                (Status::Warn, "worker: not recorded".to_owned()),
            ]
        );
        Ok(())
    }

    #[test]
    fn doctor_does_not_follow_a_symlinked_confinement_record() -> R {
        let dir = tempfile::TempDir::new()?;
        record(dir.path(), "monitor", &full_confinement())?;
        let elsewhere = dir.path().join("elsewhere.json");
        std::fs::write(&elsewhere, serde_json::to_vec(&full_confinement())?)?;
        std::os::unix::fs::symlink(&elsewhere, dir.path().join("state/confinement-worker.json"))?;
        let checks = summary(&serve_confinement_checks(dir.path()));
        assert_eq!(
            checks.first(),
            Some(&(Status::Ok, "monitor: fully applied".to_owned()))
        );
        assert!(
            checks
                .get(1)
                .is_some_and(|(status, detail)| *status == Status::Warn
                    && detail.starts_with("worker: ")
                    && detail != "worker: fully applied"),
            "{checks:?}"
        );
        Ok(())
    }

    #[test]
    fn every_check_name_has_a_message_and_a_status_word() {
        let messages = Messages::new(Some("en-US"));
        for name in [
            "modules",
            "state-root",
            "config",
            "privsep",
            "landlock",
            "seccomp",
            "confinement",
            "serve-confinement",
        ] {
            let check = Check::new(name, Status::Ok, "detail");
            assert!(messages.has(check.message()), "{name} has no message");
        }
        for status in [Status::Ok, Status::Warn, Status::Fail] {
            assert!(messages.has(status.message()));
        }
    }

    #[test]
    fn the_report_serializes_its_checks() -> R {
        let json = serde_json::to_value(Report {
            host: detent_ops::report::HostReport::from(&detent_platform::host::Detected::default()),
            checks: vec![Check::new("modules", Status::Warn, "none")],
            ok: true,
        })?;
        assert_eq!(
            json.pointer("/checks/0/status").and_then(|v| v.as_str()),
            Some("warn")
        );
        Ok(())
    }

    /// The two failure arms of [`privsep_verdict`]: a pair that came up but
    /// stopped for the wrong reason, and one that never served at all. Both
    /// are reachable only by forking a deliberately broken pair, which is why
    /// the verdict is a function.
    #[test]
    fn privsep_verdict_reports_a_wrong_exit_reason_and_a_serve_error() {
        let ok = privsep_verdict(Ok(ExitReason::Shutdown), Ok(Some(0)), 42);
        assert_eq!(ok.status, Status::Ok);
        assert!(ok.detail.contains("42"), "{ok:?}");

        let wrong_reason = privsep_verdict(Ok(ExitReason::PeerClosed), Ok(Some(0)), 42);
        assert_eq!(wrong_reason.status, Status::Fail);
        assert!(
            wrong_reason.detail.contains("PeerClosed"),
            "{wrong_reason:?}"
        );

        let bad_status = privsep_verdict(Ok(ExitReason::Shutdown), Ok(Some(1)), 42);
        assert_eq!(bad_status.status, Status::Fail);

        let never_served = privsep_verdict(Err(MonitorError::CorruptMarker), Ok(Some(0)), 42);
        assert_eq!(never_served.status, Status::Fail);
        assert!(never_served.detail.contains("marker"), "{never_served:?}");
    }

    /// A kernel interface that is readable but does not list the feature is
    /// a warning that says what the absence means and what the kernel lists.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_kernel_feature_the_kernel_does_not_list_is_a_warning() -> R {
        let dir = tempfile::TempDir::new()?;
        let lsm = dir.path().join("lsm");
        std::fs::write(&lsm, "capability,yama\n")?;
        let path = lsm.display().to_string();
        let check = super::kernel_feature("landlock", &path, "landlock", "no confinement");
        assert_eq!(check.name, "landlock");
        assert_eq!(check.status, Status::Warn);
        assert_eq!(
            check.detail,
            format!("no confinement ({path}: capability,yama)")
        );
        Ok(())
    }
}
