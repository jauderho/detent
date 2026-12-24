//! What an [`Operation`](crate::Operation) produces.
//!
//! [`OpOutcome`] mirrors `Operation` one-for-one and is `Serialize`, so the
//! web API, an MCP tool and `detent --json` all emit the same shapes without
//! a per-front-end DTO layer.
//!
//! Only `Serialize` — not `Deserialize`: several payloads come straight from
//! `detent-core` and `detent-platform` (`Diagnostics`, `ModuleDescriptor`,
//! `ServiceStatus`) which are serialize-only by design, and inventing
//! deserializable copies of them here would be a second source of truth.

use detent_core::descriptor::{HostProfile, ModuleDescriptor};
use detent_core::diag::Diagnostics;
use detent_platform::fs::atomic::Sha256Digest;
use detent_platform::host::{Detected, NetworkBackend, ResolverBackend};
use detent_platform::privsep::proto::{BackupInfo, CommitId, MountOutcome, MountState, TargetId};
use detent_platform::service::ServiceStatus;
use serde::Serialize;
use serde_json::Value;

use crate::audit::AuditRecord;
use crate::diff::Hunk;
use crate::op::ServiceCommand;

/// One module, as [`Operation::GetModule`](crate::Operation::GetModule) sees
/// it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ModuleView {
    /// The module's static metadata.
    pub descriptor: &'static ModuleDescriptor,
    /// The JSON Schema of its model, with `x-detent` UI hints.
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub schema: Value,
    /// The model parsed from the file on disk, or `None` when the target
    /// could not be read (e.g. it does not exist yet).
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Object>))]
    pub model: Option<Value>,
    /// Digest of the file the model came from.
    pub current_hash: Option<Sha256Digest>,
    /// Validation findings for that model.
    pub diagnostics: Diagnostics,
    /// JSON Pointers to secret-bearing model fields, from `DynModule::secret_pointers`.
    #[serde(skip)]
    pub secret_pointers: &'static [&'static str],
}

/// A service a change would affect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AffectedService {
    /// The unit name the monitor resolved for this host's init system.
    pub unit: String,
    /// The actions the module declared, most preferred first.
    pub actions: Vec<ServiceCommand>,
}

/// The result of running one of a module's upstream validators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CheckReport {
    /// Absolute path of the validator, for display.
    pub program: String,
    /// Whether the validator actually ran. `false` means the binary is not
    /// installed or the monitor has no check runner wired up — informative,
    /// not a plan failure.
    pub ran: bool,
    /// Whether the declared expectation was met.
    pub passed: bool,
    /// Exit status, when the program was executed.
    pub exit_code: Option<i32>,
    /// A bounded excerpt of its output, or the reason it did not run.
    pub detail: String,
}

/// What [`Operation::Plan`](crate::Operation::Plan) found. Nothing was
/// written.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PlanReport {
    /// The module.
    pub module: String,
    /// The target this plan is about.
    pub path: String,
    /// The change, as unified-diff hunks.
    pub diff: Vec<Hunk>,
    /// The candidate file, rendered in full.
    pub rendered: String,
    /// `diff` as unified-diff text, so a front end and the CLI show the same
    /// bytes without each re-implementing the rendering.
    pub unified_diff: String,
    /// Services a subsequent apply could act on.
    pub affected_services: Vec<AffectedService>,
    /// Results of the module's upstream validators, run against the candidate.
    pub checks: Vec<CheckReport>,
    /// Validation findings for the candidate model.
    pub diagnostics: Diagnostics,
    /// Digest of the file as it is now, to pass back as `expected_hash`.
    pub current_hash: Sha256Digest,
    /// Whether applying would change anything at all.
    pub would_change: bool,
}

/// A commit-confirm window that is now running in the monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PendingCommit {
    /// The id to pass to
    /// [`Operation::ConfirmCommit`](crate::Operation::ConfirmCommit).
    pub commit_id: CommitId,
    /// Seconds until automatic rollback, as the monitor clamped them.
    pub timeout_s: u16,
    /// When the window closes, RFC 3339 UTC, by the device's clock.
    pub deadline: String,
    /// Seconds left when this report was produced, rounded up, so a client
    /// whose clock differs from the device's can count down from its own
    /// receive time instead of from `deadline`.
    pub remaining_s: u16,
    /// How many targets the monitor will roll back if it expires.
    pub rollback_targets: u16,
}

/// What happened to a service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ServiceReport {
    /// The unit the monitor acted on.
    pub unit: String,
    /// The action that was requested.
    pub action: ServiceCommand,
    /// Whether the unit is running afterwards.
    pub active: bool,
    /// A short human-readable detail string.
    pub detail: String,
}

/// What [`Operation::Apply`](crate::Operation::Apply) did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ApplyReport {
    /// The module.
    pub module: String,
    /// The target that was written.
    pub path: String,
    /// Digest of the replaced contents; `None` when the file was created.
    pub prev_hash: Option<Sha256Digest>,
    /// Digest now on disk.
    pub new_hash: Sha256Digest,
    /// Whether the target did not exist before. Always `false`: apply never
    /// creates a target and refuses a missing one.
    pub created: bool,
    /// Whether a backup was retained, and therefore whether commit-confirm
    /// has something to roll back to.
    pub backed_up: bool,
    /// The service action, when one was requested.
    pub service: Option<ServiceReport>,
    /// The armed commit-confirm window, for a module whose descriptor sets
    /// `commit_confirm`.
    pub commit: Option<PendingCommit>,
    /// The external validators run against the written bytes. Apply refuses
    /// unless every one ran and passed. Empty when the module declares none
    /// or the apply changed nothing.
    pub checks: Vec<CheckReport>,
    /// What happened to the mount units of the entries the apply added, for
    /// a module that declares mounts (`mounts`). `None` for every other
    /// module, and when the apply changed nothing.
    pub mounts: Option<MountsReport>,
}

/// What a `mounts` apply did with the entries it added or changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MountsReport {
    /// Whether `[mounts] activate_new_entries` is on. When false nothing
    /// was started: the new table takes effect at the next boot or mount.
    pub activated: bool,
    /// One entry per unit of an added or changed entry.
    pub units: Vec<MountReport>,
    /// Why no unit could be started at all, for example on a host whose
    /// init system is not systemd. The write and the commit-confirm window
    /// stay.
    pub error: Option<String>,
}

/// One mount unit and what the apply did with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MountReport {
    /// The fstab entry's mount point.
    pub mountpoint: String,
    /// The systemd unit.
    pub unit: String,
    /// What happened.
    pub state: MountReportState,
    /// The init system's message for a failure, or empty.
    pub detail: String,
}

/// What happened to one mount unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum MountReportState {
    /// Started, and mounted now.
    Mounted,
    /// Already mounted before the apply; left alone.
    AlreadyMounted,
    /// Started; still pending when the wait ended (a network share). The
    /// job goes on in systemd.
    Pending,
    /// The start failed.
    Failed,
    /// Refused: `/` or an ancestor of `/etc`, `/usr`, `/boot`, the state
    /// root or the binary's directory.
    Protected,
    /// Stopped by a rollback.
    Stopped,
}

impl From<MountState> for MountReportState {
    fn from(state: MountState) -> Self {
        match state {
            MountState::Mounted => Self::Mounted,
            MountState::AlreadyMounted => Self::AlreadyMounted,
            MountState::Pending => Self::Pending,
            MountState::Failed => Self::Failed,
            MountState::Protected => Self::Protected,
            MountState::Stopped => Self::Stopped,
        }
    }
}

impl From<MountOutcome> for MountReport {
    fn from(outcome: MountOutcome) -> Self {
        Self {
            mountpoint: outcome.mountpoint,
            unit: outcome.unit,
            state: outcome.state.into(),
            detail: outcome.detail,
        }
    }
}

/// What was detected about this host.
///
/// A projection rather than [`Detected`] itself: `HostFacts` and its enums are
/// plain Rust types with no `Serialize`, and adding one there would mean
/// editing `detent-platform`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HostReport {
    /// The profile modules see.
    pub profile: HostProfile,
    /// `ID=` from `/etc/os-release`, when the host has one.
    pub distro_id: Option<String>,
    /// `VERSION_ID=` from `/etc/os-release`.
    pub distro_version_id: Option<String>,
    /// The detected network backend.
    pub network_backend: &'static str,
    /// The detected resolver backend.
    pub resolver_backend: &'static str,
    /// Caveats detection surfaced.
    pub notes: Vec<String>,
}

/// What the serving TLS certificate looks like: its fingerprint, when it
/// expires, and how much of its lifetime is left.
///
/// `not_after_unix` is `None` when the DER did not parse — reported as
/// "unknown", never a failure: status must work even when the parse does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CertReport {
    /// Uppercase colon-separated SHA-256 of the DER, as printed at startup.
    pub fingerprint: String,
    /// Validity end, whole seconds since the Unix epoch, when parseable.
    pub not_after_unix: Option<i64>,
    /// Whole percent of `[not_before, not_after]` elapsed at read time, when
    /// both endpoints parse. `None` means "unknown", not zero.
    pub lifetime_used_percent: Option<u8>,
    /// Whether two thirds of the lifetime is used (the renewal threshold).
    /// `None` when the validity window did not parse.
    pub renewal_due: Option<bool>,
    /// PLAN Phase 6 failure UX: `half` at 50 % of lifetime used, `quarter`
    /// at 75 % (25 % remains). `None` when the validity window did not
    /// parse or no threshold is reached yet.
    pub expiry_warning: Option<ExpiryWarning>,
}

/// Certificate expiry warning level (PLAN Phase 6 failure UX): never silent
/// about a dying certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExpiryWarning {
    /// 50 % of the lifetime is used.
    Half,
    /// 75 % used — 25 % remains.
    Quarter,
}

/// Map a lifetime-used percent to its expiry warning: `half` at 50 %,
/// `quarter` at 75 %. Same thresholds as `detent-acme`'s `warning_for`,
/// kept here (not called there) so `detent-web` needs no `detent-acme`
/// dependency for one comparison.
#[must_use]
pub const fn warning_for_percent(used_percent: Option<u8>) -> Option<ExpiryWarning> {
    match used_percent {
        Some(p) if p >= 75 => Some(ExpiryWarning::Quarter),
        Some(p) if p >= 50 => Some(ExpiryWarning::Half),
        _ => None,
    }
}

/// The stable wire name of a network backend.
const fn network_backend_name(backend: NetworkBackend) -> &'static str {
    match backend {
        NetworkBackend::SystemdNetworkd => "systemd_networkd",
        NetworkBackend::NetworkManager => "network_manager",
        NetworkBackend::Ifupdown => "ifupdown",
        NetworkBackend::Netplan => "netplan",
        NetworkBackend::Unknown => "unknown",
    }
}

/// The stable wire name of a resolver backend.
const fn resolver_backend_name(backend: ResolverBackend) -> &'static str {
    match backend {
        ResolverBackend::SystemdResolved => "systemd_resolved",
        ResolverBackend::NetworkManager => "network_manager",
        ResolverBackend::Static => "static",
        ResolverBackend::Unbound => "unbound",
        ResolverBackend::Unknown => "unknown",
    }
}

impl From<&Detected> for HostReport {
    fn from(detected: &Detected) -> Self {
        Self {
            profile: detected.profile.clone(),
            distro_id: detected
                .facts
                .distro
                .as_ref()
                .map(|distro| distro.id.clone()),
            distro_version_id: detected
                .facts
                .distro
                .as_ref()
                .and_then(|distro| distro.version_id.clone()),
            network_backend: network_backend_name(detected.facts.network_backend),
            resolver_backend: resolver_backend_name(detected.facts.resolver_backend),
            notes: detected.facts.notes.clone(),
        }
    }
}

/// The result of one [`Operation`](crate::Operation).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpOutcome {
    /// Answer to `ListModules`.
    Modules(Vec<&'static ModuleDescriptor>),
    /// Answer to `GetModule`.
    Module(Box<ModuleView>),
    /// Answer to `Validate`.
    Validated(Diagnostics),
    /// Answer to `Plan`.
    Planned(Box<PlanReport>),
    /// Answer to `Apply`.
    Applied(Box<ApplyReport>),
    /// Answer to `ConfirmCommit`.
    CommitConfirmed {
        /// The commit that is now final.
        commit_id: CommitId,
    },
    /// Answer to `RollbackCommit`. A sibling of [`OpOutcome::CommitConfirmed`]
    /// rather than a reuse of it: a rollback also reports how many targets
    /// were restored, which a confirmation — nothing was written back — has
    /// no counterpart for.
    RolledBack {
        /// The commit that was rolled back.
        commit_id: CommitId,
        /// How many targets were actually restored.
        restored: u16,
    },
    /// Answer to `ListBackups`.
    Backups(Vec<BackupInfo>),
    /// Answer to `Restore`.
    Restored {
        /// The target that was put back.
        target: TargetId,
        /// Digest now on disk.
        new_hash: Sha256Digest,
        /// The commit-confirm window, when one was opened.
        commit: Option<PendingCommit>,
    },
    /// Answer to `ServiceStatus`.
    Status(ServiceStatus),
    /// Answer to `ServiceAction`.
    Serviced(ServiceReport),
    /// Answer to `HostProfile`.
    Host(Box<HostReport>),
    /// Answer to `AuditQuery`.
    Audit(Vec<AuditRecord>),
    /// Answer to `UpdateApply`: the update unit runs. It says nothing about
    /// the outcome; the running version shows it afterwards.
    UpdateStarted {
        /// The version being installed.
        version: String,
    },
    /// Answer to `CertStatus`, from the front end's certificate hook. The
    /// fields are those of `GET /api/v1/system/cert`.
    CertStatus(Box<CertReport>),
    /// Answer to `CertRenew`: the server accepted the request. It does not
    /// say a certificate was issued; `CertStatus` shows the new one once the
    /// server installs it.
    CertRenewRequested,
}

#[cfg(test)]
mod tests {
    use super::{
        AffectedService, CheckReport, HostReport, OpOutcome, PendingCommit, ServiceReport,
        network_backend_name, resolver_backend_name,
    };
    use crate::op::ServiceCommand;
    use detent_platform::fs::atomic::Sha256Digest;
    use detent_platform::host::{Detected, Distro, NetworkBackend, ResolverBackend};
    use detent_platform::privsep::proto::{CommitId, TargetId};

    type R = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn every_mount_state_maps_to_its_report_state() {
        use super::MountReportState;
        use detent_platform::privsep::proto::MountState;
        for (state, report) in [
            (MountState::Mounted, MountReportState::Mounted),
            (MountState::AlreadyMounted, MountReportState::AlreadyMounted),
            (MountState::Pending, MountReportState::Pending),
            (MountState::Failed, MountReportState::Failed),
            (MountState::Protected, MountReportState::Protected),
            (MountState::Stopped, MountReportState::Stopped),
        ] {
            assert_eq!(MountReportState::from(state), report, "{state:?}");
        }
    }

    #[test]
    fn expiry_warning_trips_at_half_and_quarter_life() {
        assert_eq!(super::warning_for_percent(None), None);
        assert_eq!(super::warning_for_percent(Some(0)), None);
        assert_eq!(super::warning_for_percent(Some(49)), None);
        assert_eq!(
            super::warning_for_percent(Some(50)),
            Some(super::ExpiryWarning::Half)
        );
        assert_eq!(
            super::warning_for_percent(Some(74)),
            Some(super::ExpiryWarning::Half)
        );
        assert_eq!(
            super::warning_for_percent(Some(75)),
            Some(super::ExpiryWarning::Quarter)
        );
        assert_eq!(
            super::warning_for_percent(Some(100)),
            Some(super::ExpiryWarning::Quarter)
        );
    }

    #[test]
    fn backend_names_are_stable_for_every_variant() {
        assert_eq!(
            [
                NetworkBackend::SystemdNetworkd,
                NetworkBackend::NetworkManager,
                NetworkBackend::Ifupdown,
                NetworkBackend::Netplan,
                NetworkBackend::Unknown,
            ]
            .map(network_backend_name),
            [
                "systemd_networkd",
                "network_manager",
                "ifupdown",
                "netplan",
                "unknown"
            ]
        );
        assert_eq!(
            [
                ResolverBackend::SystemdResolved,
                ResolverBackend::NetworkManager,
                ResolverBackend::Static,
                ResolverBackend::Unbound,
                ResolverBackend::Unknown,
            ]
            .map(resolver_backend_name),
            [
                "systemd_resolved",
                "network_manager",
                "static",
                "unbound",
                "unknown"
            ]
        );
    }

    #[test]
    fn a_host_report_projects_the_detected_facts() -> R {
        let mut detected = Detected::default();
        let report = HostReport::from(&detected);
        assert_eq!(report.distro_id, None);
        assert_eq!(report.distro_version_id, None);
        assert_eq!(report.network_backend, "unknown");

        detected.facts.distro = Some(Distro {
            id: "debian".to_owned(),
            id_like: vec![],
            version_id: Some("12".to_owned()),
        });
        detected.facts.network_backend = NetworkBackend::Ifupdown;
        detected.facts.resolver_backend = ResolverBackend::Static;
        detected.facts.notes = vec!["a note".to_owned()];
        let report = HostReport::from(&detected);
        assert_eq!(report.distro_id.as_deref(), Some("debian"));
        assert_eq!(report.distro_version_id.as_deref(), Some("12"));
        assert_eq!(report.network_backend, "ifupdown");
        assert_eq!(report.resolver_backend, "static");
        assert_eq!(report.notes.len(), 1);
        assert_eq!(report.clone(), report);

        let json = serde_json::to_value(&report)?;
        assert_eq!(
            json.pointer("/distro_id").and_then(|v| v.as_str()),
            Some("debian")
        );
        assert!(format!("{report:?}").contains("debian"));
        Ok(())
    }

    #[test]
    fn outcome_payloads_serialize_with_their_variant_name() -> R {
        let outcome = OpOutcome::CommitConfirmed {
            commit_id: CommitId(4),
        };
        let json = serde_json::to_value(&outcome)?;
        assert_eq!(
            json.pointer("/commit_confirmed/commit_id")
                .and_then(serde_json::Value::as_u64),
            Some(4)
        );

        let restored = OpOutcome::Restored {
            target: TargetId(0),
            new_hash: Sha256Digest::of(b"x"),
            commit: None,
        };
        assert!(
            serde_json::to_value(&restored)?
                .pointer("/restored/new_hash")
                .is_some()
        );
        assert!(format!("{outcome:?}").contains("CommitConfirmed"));
        assert!(format!("{:?}", outcome.clone()).contains('4'));

        let rolled_back = OpOutcome::RolledBack {
            commit_id: CommitId(5),
            restored: 2,
        };
        let json = serde_json::to_value(&rolled_back)?;
        assert_eq!(
            json.pointer("/rolled_back/commit_id")
                .and_then(serde_json::Value::as_u64),
            Some(5)
        );
        assert_eq!(
            json.pointer("/rolled_back/restored")
                .and_then(serde_json::Value::as_u64),
            Some(2)
        );
        assert!(format!("{rolled_back:?}").contains("RolledBack"));
        Ok(())
    }

    #[test]
    fn plan_and_apply_side_types_serialize() -> R {
        let affected = AffectedService {
            unit: "chronyd.service".to_owned(),
            actions: vec![ServiceCommand::Restart],
        };
        assert_eq!(
            serde_json::to_value(&affected)?
                .pointer("/actions/0")
                .and_then(|v| v.as_str()),
            Some("restart")
        );
        assert_eq!(affected.clone(), affected);

        let check = CheckReport {
            program: "/usr/sbin/chronyd".to_owned(),
            ran: false,
            passed: false,
            exit_code: None,
            detail: "not installed".to_owned(),
        };
        assert!(serde_json::to_value(&check)?.pointer("/ran").is_some());
        assert_eq!(check.clone(), check);

        let pending = PendingCommit {
            commit_id: CommitId(1),
            timeout_s: 90,
            deadline: "2026-09-04T00:00:00Z".to_owned(),
            remaining_s: 90,
            rollback_targets: 1,
        };
        assert!(
            serde_json::to_value(&pending)?
                .pointer("/deadline")
                .is_some()
        );
        assert_eq!(
            serde_json::to_value(&pending)?.pointer("/remaining_s"),
            Some(&serde_json::json!(90))
        );
        assert_eq!(pending.clone(), pending);

        let service = ServiceReport {
            unit: "chronyd.service".to_owned(),
            action: ServiceCommand::Reload,
            active: true,
            detail: "running".to_owned(),
        };
        assert!(serde_json::to_value(&service)?.pointer("/active").is_some());
        assert_eq!(service.clone(), service);
        assert!(format!("{check:?}").contains("chronyd"));
        Ok(())
    }
}
