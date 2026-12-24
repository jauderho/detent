//! [`OpsEngine`]: the one place an [`Operation`] turns into privileged work.
//!
//! The engine owns four collaborators and nothing else:
//!
//! * a **module registry** (`Vec<Box<dyn DynModule>>`), passed in rather than
//!   fetched from `detent-modules`, so a test can inject a fake module and the
//!   binary can inject exactly the modules its features compiled;
//! * a **privsep [`Client`]**, which is the *only* route to anything under
//!   `/etc` or to service control (ADR-001);
//! * the **detected host** (`HostProfile` + platform facts), used to pick a
//!   module's backend target and to validate against the installed versions;
//! * an **[`AuditSink`]** and an **[`Authz`]** policy.
//!
//! # Service status
//!
//! [`Operation::ServiceStatus`] goes through the monitor like a service
//! action does: the engine runs in the worker, which cannot start a process
//! (its seccomp table has no `pipe2`), so it sends `Request::Service` with
//! `ServiceAction::Status` and the monitor has its runner read the unit.
//! The unit is the allow-listed binding's, never a name the worker sends.
//!
//! [`Operation::RollbackCommit`] is not a deviation: it forwards to the
//! monitor's `Request::RollbackCommit` exactly as [`Operation::ConfirmCommit`]
//! forwards to `Request::ConfirmCommit`. PLAN §2.5 is explicit that the
//! monitor owns rollback, so the engine never reimplements the restore out of
//! the backup listing here — it only relays the request. An unconfirmed
//! commit still rolls back on its own deadline whether or not anything ever
//! calls [`Operation::RollbackCommit`].

use std::path::Path;
use std::time::{Duration, Instant};

use detent_core::descriptor::{ModuleDescriptor, PathSpec, ValidationCtx};
use detent_core::diag::{Diagnostic, MessageId, Severity};
use detent_core::module::{DynModule, ParseError};
use detent_platform::fs::atomic::Sha256Digest;
use detent_platform::host::Detected;
use detent_platform::privsep::proto::{
    BackupId, BindingId, CheckId, CommitId, ExpectedFile, ModuleId, PathKind, PendingService,
    ProtoError, ServiceAction as WireServiceAction, TargetId, UpdateTagRefusal, WriteReceipt,
    check_update_tag,
};
use detent_platform::privsep::worker::{Client, ClientError};
use detent_platform::service::{ServiceError, ServiceStatus};
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::audit::{AuditRecord, AuditResult, AuditSink};
use crate::authz::Authz;
use crate::diff::{DEFAULT_CONTEXT, diff, render_unified};
use crate::error::OpsError;
use crate::identity::Identity;
use crate::op::{DEFAULT_CONFIRM, Operation, ServiceCommand};
use crate::report::{
    AffectedService, ApplyReport, CertReport, CheckReport, HostReport, ModuleView, MountReport,
    MountsReport, OpOutcome, PendingCommit, PlanReport, ServiceReport,
};

/// The certificate answers only a front end can give.
///
/// The serving certificate and the ACME client belong to the process that
/// owns the TLS listener, and `detent-ops` has no TLS types. A front end that
/// can reach them installs this hook with [`OpsEngine::set_cert_front_end`];
/// without one the engine answers [`OpsError::Unsupported`]. The engine
/// authorizes and audits first, so a denied caller never reaches the hook.
pub trait CertFrontEnd: Send {
    /// Read the serving certificate.
    ///
    /// # Errors
    ///
    /// [`OpsError::Cert`] when it cannot be read.
    fn status(&self) -> Result<CertReport, OpsError>;

    /// Ask the server to renew the serving certificate now.
    ///
    /// # Errors
    ///
    /// [`OpsError::Cert`] when the server was not asked or did not accept.
    fn renew(&self) -> Result<(), OpsError>;
}

/// The digests one mutating operation observed, for the audit record.
#[derive(Debug, Clone, Copy, Default)]
struct Hashes {
    prev: Option<Sha256Digest>,
    new: Option<Sha256Digest>,
    commit_id: Option<u32>,
}

/// Everything the monitor advertised about one module, resolved once so the
/// rest of an operation can borrow the client mutably.
#[derive(Debug, Clone)]
struct Wiring {
    target: TargetId,
    path: String,
    checks: Vec<(CheckId, String)>,
    binding: Option<(BindingId, AffectedService)>,
}

/// Executes [`Operation`]s against one host.
pub struct OpsEngine {
    modules: Vec<Box<dyn DynModule>>,
    client: Client,
    host: Detected,
    audit: Box<dyn AuditSink>,
    next_commit: u32,
    /// Last commit-confirm window armed by this engine, used to rehydrate its
    /// full report without inventing fields from the protocol's id-only query.
    /// The `Instant` is when the window was armed, on the monotonic clock, so
    /// the remaining time it reports never depends on the wall clock.
    pending_commit: Option<(PendingCommit, Instant)>,
    /// Answers `CertStatus` and `CertRenew`; see [`CertFrontEnd`].
    cert: Option<Box<dyn CertFrontEnd>>,
}

impl std::fmt::Debug for OpsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpsEngine")
            .field("modules", &self.modules.len())
            .field("host", &self.host.profile.os)
            .finish_non_exhaustive()
    }
}

impl OpsEngine {
    /// Assemble an engine.
    ///
    /// `client` must already have completed its handshake
    /// ([`Client::hello`]); the engine reads the allow-list tables it cached
    /// and never repeats the handshake.
    #[must_use]
    pub fn new(
        modules: Vec<Box<dyn DynModule>>,
        client: Client,
        host: Detected,
        audit: Box<dyn AuditSink>,
    ) -> Self {
        Self {
            modules,
            client,
            host,
            audit,
            next_commit: 1,
            pending_commit: None,
            cert: None,
        }
    }

    /// Let `hook` answer [`Operation::CertStatus`] and [`Operation::CertRenew`].
    pub fn set_cert_front_end(&mut self, hook: Box<dyn CertFrontEnd>) {
        self.cert = Some(hook);
    }

    /// What was detected about this host.
    #[must_use]
    pub const fn host(&self) -> &Detected {
        &self.host
    }

    /// Return the full pending-commit report, after checking the monitor's
    /// authoritative id.
    ///
    /// # Errors
    ///
    /// [`OpsError::Privsep`] when the monitor cannot be reached, or
    /// [`OpsError::CommitPending`] if the monitor is pending a commit this
    /// engine did not arm and therefore has no complete report for.
    pub fn pending_commit(&mut self) -> Result<Option<PendingCommit>, OpsError> {
        let active = self.client.pending_commit().map_err(map_client)?;
        let Some(active) = active else {
            self.pending_commit = None;
            return Ok(None);
        };
        self.pending_commit
            .as_ref()
            .filter(|(pending, _)| pending.commit_id == active)
            .map(|(pending, armed)| PendingCommit {
                remaining_s: remaining_secs(pending.timeout_s, armed.elapsed()),
                ..pending.clone()
            })
            .map(Some)
            .ok_or(OpsError::CommitPending(active))
    }

    /// Ask the monitor to exit. The engine is unusable afterwards.
    ///
    /// # Errors
    ///
    /// [`OpsError::Privsep`] when the monitor cannot be reached.
    pub fn shutdown(&mut self) -> Result<(), OpsError> {
        self.client.shutdown().map_err(OpsError::from)
    }

    /// Run one operation on behalf of `who`, under the caller's policy.
    ///
    /// Authorization happens first, with `authz`: the front end passes the
    /// policy of this caller ([`AllowAll`](crate::AllowAll) for the CLI, the
    /// caller's scopes for the web API and MCP). A refusal writes an audit
    /// record and touches nothing else. Every mutating operation then writes
    /// exactly one further record, whether it succeeded or failed.
    ///
    /// # Errors
    ///
    /// [`OpsError`] — see its variants; [`OpsError::Denied`] when the policy
    /// refused.
    pub fn execute(
        &mut self,
        op: Operation,
        who: &Identity,
        authz: &dyn Authz,
    ) -> Result<OpOutcome, OpsError> {
        let module = op.module().and_then(|id| {
            self.modules
                .iter()
                .find(|module| module.id() == id)
                .map(|module| module.descriptor().id.to_owned())
        });
        let kind = op.kind();
        let mutating = op.is_mutating();
        if let Err(denied) = authz.permit(who, &op) {
            let record =
                AuditRecord::new(who, kind, module, AuditResult::Denied).with_error(denied.id);
            // Best-effort: a denial must not be hidden by an audit write failure.
            let _ = self.emit(&record);
            return Err(OpsError::Denied(denied));
        }
        let no_op = mutating && self.apply_is_noop(&op).unwrap_or(false);
        if mutating && !no_op {
            let started = AuditRecord::new(who, kind, module.clone(), AuditResult::Started);
            if let Err(err) = self.emit(&started) {
                return Err(OpsError::AuditUnavailable(err));
            }
        }

        let mut hashes = Hashes::default();
        let result = self.dispatch(op, &mut hashes);
        if !mutating || no_op {
            // A plan is read-only, but when it ran root validators on the
            // caller's input it leaves a best-effort record of that.
            if let Ok(OpOutcome::Planned(plan)) = &result
                && plan.checks.iter().any(|check| check.ran)
            {
                let record = AuditRecord::new(who, kind, module, AuditResult::Ok)
                    .with_hashes(Some(plan.current_hash), None);
                let _ = self.emit(&record);
            }
            return result;
        }

        let outcome = match &result {
            Ok(_) => AuditResult::Ok,
            Err(_) => AuditResult::Error,
        };
        let mut record =
            AuditRecord::new(who, kind, module, outcome).with_hashes(hashes.prev, hashes.new);
        if let Some(commit_id) = hashes.commit_id {
            record = record.with_commit_id(commit_id);
        }
        if let Err(err) = &result {
            record = record.with_error(err.message_id());
        }
        // Outcome record is best-effort: the intent record already exists, so
        // a failure here must not hide the operation's own result. `emit`
        // logs the error at `error` level; journald (after M12) is the
        // unrewritable copy.
        let _ = self.emit(&record);
        result
    }

    /// Write one audit record to the sink and to `tracing`.
    ///
    /// Returns `Ok` when the record was persisted. On failure the error is
    /// logged at `error` level and returned so the caller can decide whether
    /// to fail the operation (intent record) or merely log (outcome record).
    /// `tracing` is the unrewritable copy that reaches journald/syslog.
    fn emit(&self, record: &AuditRecord) -> Result<(), crate::audit::AuditError> {
        let AuditRecord {
            op,
            who,
            module,
            result,
            error_id,
            ..
        } = record;
        tracing::info!(?op, %who, ?module, ?result, ?error_id, "detent audit");
        if let Err(err) = self.audit.record(record) {
            tracing::error!(error = %err, "the audit record could not be persisted");
            return Err(err);
        }
        Ok(())
    }

    /// Perform one operation, without auditing.
    fn dispatch(&mut self, op: Operation, hashes: &mut Hashes) -> Result<OpOutcome, OpsError> {
        match op {
            Operation::ListModules => Ok(OpOutcome::Modules(
                self.modules.iter().map(|m| m.descriptor()).collect(),
            )),
            Operation::GetModule { id } => self.get_module(&id),
            Operation::Validate { id, model } => {
                let module = find_module(&self.modules, &id)?;
                let ctx = ValidationCtx::new(&self.host.profile);
                Ok(OpOutcome::Validated(module.validate_json(&model, &ctx)?))
            }
            Operation::Plan { id, model } => self
                .plan(&id, &model)
                .map(|plan| OpOutcome::Planned(Box::new(plan))),
            Operation::Apply {
                id,
                model,
                expected_hash,
                service_action,
                confirm,
            } => self
                .apply(&id, &model, expected_hash, service_action, confirm, hashes)
                .map(|report| OpOutcome::Applied(Box::new(report))),
            Operation::ConfirmCommit { commit_id } => {
                hashes.commit_id = Some(commit_id.get());
                let commit = self.client.confirm_commit(commit_id).map_err(map_client)?;
                self.pending_commit = None;
                Ok(OpOutcome::CommitConfirmed { commit_id: commit })
            }
            Operation::RollbackCommit { commit_id } => {
                hashes.commit_id = Some(commit_id.get());
                let (commit, restored) =
                    self.client.rollback_commit(commit_id).map_err(map_client)?;
                self.pending_commit = None;
                Ok(OpOutcome::RolledBack {
                    commit_id: commit,
                    restored,
                })
            }
            Operation::ListBackups { id } => {
                let module = module_id(&self.client, find_module(&self.modules, &id)?)?;
                let backups = self.client.list_backups(module).map_err(map_client)?;
                Ok(OpOutcome::Backups(backups))
            }
            Operation::Restore {
                id,
                backup_id,
                expected,
                commit_confirm,
            } => self.restore(&id, backup_id, expected, commit_confirm, hashes),
            Operation::ServiceStatus { id } => self.service_status(&id),
            Operation::ServiceAction { id, action } => self.service_action(&id, action),
            Operation::HostProfile => Ok(OpOutcome::Host(Box::new(HostReport::from(&self.host)))),
            Operation::AuditQuery(query) => Ok(OpOutcome::Audit(
                self.audit.query(&query).map_err(OpsError::from)?,
            )),
            // The engine holds neither the serving certificate nor the ACME
            // channel (ADR-015). The web front end answers both from its own
            // state and never installs a hook. `detent mcp` installs one that
            // reads the certificate and asks the running server to renew
            // (`CertFrontEnd`). With no hook either operation reaches the
            // engine only if something routes it here by mistake, and then it
            // must fail loudly (`ops-unsupported`).
            Operation::CertStatus => match self.cert.as_deref() {
                Some(hook) => hook
                    .status()
                    .map(|report| OpOutcome::CertStatus(Box::new(report))),
                None => Err(OpsError::Unsupported {
                    what: "cert_status",
                }),
            },
            Operation::UpdateStatus => Err(OpsError::Unsupported {
                what: "update_status",
            }),
            Operation::CertRenew => match self.cert.as_deref() {
                Some(hook) => hook.renew().map(|()| OpOutcome::CertRenewRequested),
                None => Err(OpsError::Unsupported { what: "cert_renew" }),
            },
            // The confined worker can neither download nor swap a binary, so
            // the runner starts the CLI updater in an instance of the update
            // template unit (`StartUpdate`, E16); the answer comes once the
            // start job is queued.
            Operation::UpdateApply { version } => self
                .update_apply(&version)
                .map(|()| OpOutcome::UpdateStarted { version }),
        }
    }

    // -- read-only operations ------------------------------------------------

    fn get_module(&mut self, id: &str) -> Result<OpOutcome, OpsError> {
        let module = find_module(&self.modules, id)?;
        let descriptor = module.descriptor();
        let schema = module.schema_json();
        let secret_pointers = module.secret_pointers();
        let wiring = wiring(&self.client, descriptor, &self.host.profile, None)?;
        let contents = match self.client.read_target(wiring.target) {
            Ok(contents) => Some(contents),
            Err(ClientError::Remote(ProtoError::NotFound)) => None,
            Err(err) => return Err(map_client(err)),
        };

        let (model, current_hash) = match contents {
            Some(contents) => {
                let text = decode(&contents.bytes, &wiring.path)?;
                (
                    Some(module.parse_to_model_json(&text)?),
                    Some(contents.digest),
                )
            }
            None => (None, None),
        };
        let ctx = ValidationCtx::new(&self.host.profile);
        let diagnostics = match model {
            Some(ref model) => module.validate_json(model, &ctx)?,
            // A missing file is said, not left as a silent null model.
            None => std::iter::once(
                Diagnostic::new(Severity::Warning, MessageId::new("ops-target-missing"))
                    .with_arg("path", wiring.path.clone()),
            )
            .collect(),
        };
        Ok(OpOutcome::Module(Box::new(ModuleView {
            descriptor,
            schema,
            model,
            current_hash,
            diagnostics,
            secret_pointers,
        })))
    }

    /// Ask the monitor to start the CLI updater for `version`
    /// (`StartUpdate`, E16): the runner starts `detent update --tag
    /// <version>` in the unit `detent-update@<version>.service`, which downloads,
    /// verifies, self-tests, swaps, restarts, checks `/healthz` and rolls
    /// back. This returns once the unit runs; the result is the running
    /// version afterwards.
    fn update_apply(&mut self, version: &str) -> Result<(), OpsError> {
        // The monitor checks the same rule; checking here answers a bad
        // request with its own id instead of a privsep failure.
        match check_update_tag(version) {
            Ok(()) => {}
            Err(UpdateTagRefusal::NotReleaseTag) => return Err(OpsError::UpdateTagInvalid),
            Err(UpdateTagRefusal::NotNewer) => return Err(OpsError::UpdateNotNewer),
        }
        match self.client.start_update(version) {
            Ok(detail) => {
                tracing::info!(%detail, "update started");
                Ok(())
            }
            Err(ClientError::Remote(ProtoError::UpdateRunning)) => Err(OpsError::UpdateRunning),
            Err(ClientError::Remote(
                ProtoError::Unavailable(note) | ProtoError::Unsupported(note),
            )) => {
                tracing::warn!(%note, "the update cannot be started on this host");
                Err(OpsError::Unsupported {
                    what: "update_apply",
                })
            }
            Err(err) => Err(map_client(err)),
        }
    }

    /// The wiring of an operation on `model`: the target is the file its
    /// section belongs to, when the module says so, else the detected one.
    fn model_wiring(&self, id: &str, model: &Value) -> Result<Wiring, OpsError> {
        let module = find_module(&self.modules, id)?;
        let target = module.model_target_json(model)?;
        wiring(
            &self.client,
            module.descriptor(),
            &self.host.profile,
            target,
        )
    }

    fn plan(&mut self, id: &str, model: &Value) -> Result<PlanReport, OpsError> {
        let descriptor = find_module(&self.modules, id)?.descriptor();
        let wiring = self.model_wiring(id, model)?;
        let contents = self.client.read_target(wiring.target).map_err(map_client)?;
        let current = decode(&contents.bytes, &wiring.path)?;

        let module = find_module(&self.modules, id)?;
        let ctx = ValidationCtx::new(&self.host.profile);
        let diagnostics = module.validate_json(model, &ctx)?;
        if diagnostics.has_errors() {
            return Err(OpsError::Invalid {
                diagnostics: Box::new(diagnostics),
            });
        }
        let rendered = module.apply_json(&current, model)?;

        let hunks = diff(&current, &rendered, DEFAULT_CONTEXT);
        let unified_diff = render_unified(&wiring.path, &wiring.path, &hunks);
        let checks = self.run_checks(&wiring, rendered.as_bytes());

        Ok(PlanReport {
            module: descriptor.id.to_owned(),
            path: wiring.path,
            would_change: current != rendered,
            diff: hunks,
            unified_diff,
            rendered,
            affected_services: wiring.binding.map_or_default(|(_, service)| vec![service]),
            checks,
            diagnostics,
            current_hash: contents.digest,
        })
    }

    /// Run every validator that judges the target. A validator that cannot run
    /// (not installed, no check runner wired up) is reported, not fatal: a
    /// plan preview is more useful than an error.
    fn run_checks(&mut self, wiring: &Wiring, candidate: &[u8]) -> Vec<CheckReport> {
        let mut out = Vec::with_capacity(wiring.checks.len());
        for (id, program) in &wiring.checks {
            let report = match self.client.run_check(*id, candidate.to_vec()) {
                Ok(outcome) => CheckReport {
                    program: program.clone(),
                    ran: true,
                    passed: outcome.passed,
                    exit_code: outcome.exit_code,
                    detail: truncate_detail(&outcome.detail),
                },
                Err(err) => CheckReport {
                    program: program.clone(),
                    ran: false,
                    passed: false,
                    exit_code: None,
                    detail: truncate_detail(&err.to_string()),
                },
            };
            out.push(report);
        }
        out
    }

    fn service_status(&mut self, id: &str) -> Result<OpOutcome, OpsError> {
        let module = find_module(&self.modules, id)?;
        let descriptor = module.descriptor();
        // A module the monitor does not know is not "no service". A module
        // that declares no service has no binding. The service is the one
        // of the detected file, as for a service action.
        module_id(&self.client, module)?;
        let (binding, _) = wiring(&self.client, descriptor, &self.host.profile, None)?
            .binding
            .ok_or_else(|| OpsError::NoService {
                module: descriptor.id.to_owned(),
            })?;
        let status = self
            .client
            .service_status(binding)
            .map_err(map_status_error)?;
        Ok(OpOutcome::Status(ServiceStatus::from(status)))
    }

    fn apply_is_noop(&mut self, op: &Operation) -> Result<bool, OpsError> {
        let Operation::Apply {
            id,
            model,
            expected_hash,
            service_action,
            ..
        } = op
        else {
            return Ok(false);
        };
        let ctx = ValidationCtx::new(&self.host.profile);
        if find_module(&self.modules, id)?
            .validate_json(model, &ctx)?
            .has_errors()
        {
            return Ok(false);
        }
        let wiring = self.model_wiring(id, model)?;
        if service_action.is_some() && wiring.binding.is_none() {
            return Ok(false);
        }
        let contents = self.client.read_target(wiring.target).map_err(map_client)?;
        if expected_hash.is_some_and(|expected| expected != contents.digest) {
            return Ok(false);
        }
        let current = decode(&contents.bytes, &wiring.path)?;
        let rendered = find_module(&self.modules, id)?.apply_json(&current, model)?;
        Ok(current == rendered)
    }

    // -- mutating operations -------------------------------------------------

    fn apply(
        &mut self,
        id: &str,
        model: &Value,
        expected_hash: Option<Sha256Digest>,
        service_action: Option<ServiceCommand>,
        confirm: Option<Duration>,
        hashes: &mut Hashes,
    ) -> Result<ApplyReport, OpsError> {
        let descriptor = find_module(&self.modules, id)?.descriptor();

        // 1. Validate, and refuse outright on any error diagnostic.
        let ctx = ValidationCtx::new(&self.host.profile);
        let diagnostics = find_module(&self.modules, id)?.validate_json(model, &ctx)?;
        if diagnostics.has_errors() {
            return Err(OpsError::Invalid {
                diagnostics: Box::new(diagnostics),
            });
        }

        // 2. Resolve the wiring, and refuse a service action the module has no
        //    binding for *before* writing: a half-applied change (file written,
        //    service never touched) is worse than no change at all.
        let wiring = self.model_wiring(id, model)?;
        if service_action.is_some() && wiring.binding.is_none() {
            return Err(OpsError::NoService {
                module: descriptor.id.to_owned(),
            });
        }
        let reload_module = self.reload_module(descriptor)?;

        // 3. Read the current file and check the caller's expectation.
        let contents = self.client.read_target(wiring.target).map_err(map_client)?;
        hashes.prev = Some(contents.digest);
        if let Some(expected) = expected_hash
            && expected != contents.digest
        {
            return Err(OpsError::HashConflict {
                expected,
                actual: Some(contents.digest),
            });
        }

        // 4. Render, then run every declared external validator against the
        // exact bytes that would be written. Apply fails closed on refusal or
        // validator execution failure; no target or service is touched.
        let current = decode(&contents.bytes, &wiring.path)?;
        let rendered = find_module(&self.modules, id)?.apply_json(&current, model)?;
        if current == rendered {
            return Ok(unchanged_report(
                descriptor.id,
                wiring.path,
                contents.digest,
            ));
        }
        let checks = self.run_checks(&wiring, rendered.as_bytes());

        let commit_required = descriptor.commit_confirm || confirm.is_some();
        if commit_required && let Some(commit) = self.client.pending_commit().map_err(map_client)? {
            return Err(OpsError::CommitPending(commit));
        }
        if let Some(report) = checks.iter().find(|report| !report.ran || !report.passed) {
            return Err(OpsError::CheckFailed {
                program: report.program.clone(),
                detail: report.detail.clone(),
            });
        }
        let receipt = self
            .client
            .write_target(
                wiring.target,
                Some(contents.digest),
                rendered.into_bytes(),
                commit_required,
            )
            .map_err(map_client)?;
        hashes.prev = receipt.prev_digest;
        hashes.new = Some(receipt.new_digest);
        let pending_service = match (service_action, wiring.binding.as_ref()) {
            (Some(action), Some(&(binding, _))) => Some(PendingService {
                binding,
                action: action.to_wire(),
            }),
            _ => None,
        };

        // 5. Arm commit-confirm immediately after the successful write and
        //    before touching the service, including when the monitor made no
        //    backup so the no-backup refusal below can clear the window.
        let commit = if commit_required {
            let commit = self.arm_or_undo(confirm, pending_service, descriptor, &receipt)?;
            hashes.commit_id = Some(commit.commit_id.get());
            self.pending_commit = Some((commit.clone(), Instant::now()));
            Some(commit)
        } else {
            None
        };
        if commit_required && !receipt.backed_up {
            self.discard_commit(commit.as_ref());
            return Err(OpsError::NoBackup);
        }

        // 6. Have the init system re-read its unit files when the module
        //    asks for it (mounts), before any service action.
        self.reload_or_discard(reload_module, commit.as_ref())?;

        // 7. Start the mount units of the entries the apply added (mounts).
        //    A failure is reported, never fatal (D1).
        let mounts = self.start_mounts(descriptor, wiring.target);

        // 8. Act on the service. Step 2 established that a binding exists
        //    whenever an action was asked for.
        let service = match (service_action, wiring.binding.as_ref()) {
            (Some(action), Some(&(binding, ref affected))) => {
                let acted = self.act(binding, &affected.unit, action);
                if acted.is_err() {
                    self.discard_commit(commit.as_ref());
                }
                Some(acted?)
            }
            _ => None,
        };

        Ok(ApplyReport {
            module: descriptor.id.to_owned(),
            path: wiring.path,
            prev_hash: receipt.prev_digest,
            new_hash: receipt.new_digest,
            created: receipt.created,
            backed_up: receipt.backed_up,
            service,
            commit,
            checks,
            mounts,
        })
    }

    /// For a module that declares mounts, ask the monitor to start the mount
    /// units of the entries an apply added to `target`, and report what
    /// happened; `None` for every other module. Every error goes into the
    /// report: the write and the commit-confirm window stay.
    fn start_mounts(
        &mut self,
        descriptor: &ModuleDescriptor,
        target: TargetId,
    ) -> Option<MountsReport> {
        descriptor.added_mounts?;
        Some(match self.client.mount(target) {
            Ok((activated, units)) => MountsReport {
                activated,
                units: units.into_iter().map(MountReport::from).collect(),
                error: None,
            },
            Err(err) => MountsReport {
                activated: true,
                units: Vec::new(),
                error: Some(mount_error_text(err)),
            },
        })
    }

    /// The module id to reload unit files for after a write, or `None` when
    /// the module does not declare `reload_unit_files`. Resolved before the
    /// write, so an unknown module changes nothing.
    fn reload_module(&self, descriptor: &ModuleDescriptor) -> Result<Option<ModuleId>, OpsError> {
        if !descriptor.reload_unit_files {
            return Ok(None);
        }
        module_id(&self.client, find_module(&self.modules, descriptor.id)?).map(Some)
    }

    /// Ask the monitor to reload the init system's unit files after a write
    /// to `module` (`None`: the module does not declare it). A failure is
    /// handled as a failed service action: `commit` is rolled back and the
    /// error returned.
    fn reload_or_discard(
        &mut self,
        module: Option<ModuleId>,
        commit: Option<&PendingCommit>,
    ) -> Result<(), OpsError> {
        let Some(module) = module else {
            return Ok(());
        };
        let reloaded = self.client.reload_unit_files(module).map_err(map_client);
        if reloaded.is_err() {
            self.discard_commit(commit);
        }
        reloaded.map(drop)
    }

    /// Arm commit-confirm for a write already on disk. When arming fails the new
    /// contents sit on disk with no window to undo them, so put the previous
    /// contents back (`written` is the write's receipt) and report both outcomes.
    fn arm_or_undo(
        &mut self,
        confirm: Option<Duration>,
        service: Option<PendingService>,
        descriptor: &ModuleDescriptor,
        written: &WriteReceipt,
    ) -> Result<PendingCommit, OpsError> {
        match self.arm_commit(confirm, service) {
            Ok(commit) => Ok(commit),
            Err(arming) => {
                let restored = self.undo_write(
                    descriptor.id,
                    written.target,
                    written.prev_digest,
                    written.backed_up,
                );
                Err(OpsError::ArmFailed {
                    arming: Box::new(arming),
                    restore_error: restored.err().map(Box::new),
                })
            }
        }
    }

    /// Put back the contents a write just replaced, from the backup that write
    /// made, for a write with no commit-confirm window to undo it. The backup is
    /// the newest one of `target` whose digest is `prev`, so a concurrent older
    /// backup is never picked. A write with no backup cannot be undone.
    fn undo_write(
        &mut self,
        module: &str,
        target: TargetId,
        prev: Option<Sha256Digest>,
        backed_up: bool,
    ) -> Result<(), OpsError> {
        let (true, Some(prev)) = (backed_up, prev) else {
            return Err(OpsError::NoBackup);
        };
        let module = module_id(&self.client, find_module(&self.modules, module)?)?;
        let backup = self
            .client
            .list_backups(module)
            .map_err(map_client)?
            .into_iter()
            .find(|info| info.target == target && info.digest == prev)
            .ok_or(OpsError::NoBackup)?;
        self.client
            .restore(module, backup.id, ExpectedFile::Any, false)
            .map_err(map_client)?;
        Ok(())
    }

    /// Roll back `commit`, if one was armed, and forget it once the monitor
    /// confirms. A failed rollback leaves it pending for the monitor's timer.
    fn discard_commit(&mut self, commit: Option<&PendingCommit>) {
        if let Some(commit) = commit
            && self.client.rollback_commit(commit.commit_id).is_ok()
        {
            self.pending_commit = None;
        }
    }

    /// Start the monitor's commit-confirm timer and describe the window.
    fn arm_commit(
        &mut self,
        confirm: Option<Duration>,
        service: Option<PendingService>,
    ) -> Result<PendingCommit, OpsError> {
        let commit_id = CommitId(self.next_commit);
        self.next_commit = self.next_commit.saturating_add(1);
        let requested =
            u16::try_from(confirm.unwrap_or(DEFAULT_CONFIRM).as_secs()).unwrap_or(u16::MAX);
        let (timeout_s, rollback_targets) = self
            .client
            .start_confirm_timer(commit_id, requested, service)
            .map_err(map_client)?;
        Ok(PendingCommit {
            commit_id,
            timeout_s,
            deadline: deadline_rfc3339(timeout_s),
            remaining_s: timeout_s,
            rollback_targets,
        })
    }

    /// Put a backup back over the target it came from. The contents were live
    /// before, so they are not validated again: a file edited by hand must stay
    /// restorable. For a module that can lock the operator out, the
    /// commit-confirm window is the protection.
    fn restore(
        &mut self,
        id: &str,
        backup_id: BackupId,
        expected: ExpectedFile,
        commit_confirm: bool,
        hashes: &mut Hashes,
    ) -> Result<OpOutcome, OpsError> {
        let module = module_id(&self.client, find_module(&self.modules, id)?)?;
        let descriptor = find_module(&self.modules, id)?.descriptor();
        let reload_module = self.reload_module(descriptor)?;
        let commit_required = commit_confirm && descriptor.commit_confirm;
        if commit_required && let Some(commit) = self.client.pending_commit().map_err(map_client)? {
            return Err(OpsError::CommitPending(commit));
        }
        let receipt = self
            .client
            .restore(module, backup_id, expected, commit_required)
            .map_err(map_client)
            .inspect_err(|err| {
                if let OpsError::HashConflict { actual, .. } = err {
                    hashes.prev = *actual;
                }
            })?;
        hashes.prev = receipt.prev_digest;
        hashes.new = Some(receipt.new_digest);
        // A restored file that did not exist has no backup to go back to.
        let commit = if commit_required && receipt.backed_up {
            let commit = self.arm_or_undo(None, None, descriptor, &receipt)?;
            hashes.commit_id = Some(commit.commit_id.get());
            self.pending_commit = Some((commit.clone(), Instant::now()));
            Some(commit)
        } else {
            None
        };
        self.reload_or_discard(reload_module, commit.as_ref())?;
        Ok(OpOutcome::Restored {
            target: receipt.target,
            new_hash: receipt.new_digest,
            commit,
        })
    }

    fn service_action(&mut self, id: &str, action: ServiceCommand) -> Result<OpOutcome, OpsError> {
        let descriptor = find_module(&self.modules, id)?.descriptor();
        let wiring = wiring(&self.client, descriptor, &self.host.profile, None)?;
        let (binding, affected) = wiring.binding.ok_or_else(|| OpsError::NoService {
            module: descriptor.id.to_owned(),
        })?;
        let unit = affected.unit;
        Ok(OpOutcome::Serviced(self.act(binding, &unit, action)?))
    }

    /// Ask the monitor to act on a service binding.
    fn act(
        &mut self,
        binding: BindingId,
        unit: &str,
        action: ServiceCommand,
    ) -> Result<ServiceReport, OpsError> {
        let outcome = self
            .client
            .service(binding, action.to_wire())
            .map_err(map_client)?;
        Ok(ServiceReport {
            unit: unit.to_owned(),
            action,
            active: outcome.active,
            detail: outcome.detail,
        })
    }
}

/// Look one module up in the injected registry.
fn find_module<'a>(
    modules: &'a [Box<dyn DynModule>],
    id: &str,
) -> Result<&'a dyn DynModule, OpsError> {
    modules
        .iter()
        .find(|module| module.id() == id)
        .map(AsRef::as_ref)
        .ok_or_else(|| OpsError::UnknownModule { id: id.to_owned() })
}

/// The monitor's id for a module, which is also the proof that the monitor
/// knows about it at all.
fn module_id(
    client: &Client,
    module: &dyn DynModule,
) -> Result<detent_platform::privsep::proto::ModuleId, OpsError> {
    client
        .module_id(module.id())
        .ok_or_else(|| OpsError::UnknownModule {
            id: module.id().to_owned(),
        })
}

/// Resolve, in one read-only pass over the handshake tables, everything a
/// module operation needs: which target to read and write, which validators to
/// run (only those that judge that target), and which service binding to act
/// on (the first that reads that target).
///
/// Only a file target can be read and written. The target is `model_target`
/// when the model names one ([`DynModule::model_target_json`]: the file of
/// the backend whose section the model edits), else the first file target the
/// module's own `backend_detect` accepts for this host — that is how a module
/// with several backends (resolver, network) selects the file that actually
/// applies — falling back to the first file target the monitor advertised. A
/// file the module declares at more than one path is taken where it exists
/// ([`ModuleDescriptor::relocated`]).
fn wiring(
    client: &Client,
    descriptor: &'static ModuleDescriptor,
    profile: &detent_core::descriptor::HostProfile,
    model_target: Option<PathSpec>,
) -> Result<Wiring, OpsError> {
    let no_target = || OpsError::NoTarget {
        module: descriptor.id.to_owned(),
    };
    let module = client
        .module_id(descriptor.id)
        .ok_or_else(|| OpsError::UnknownModule {
            id: descriptor.id.to_owned(),
        })?;

    let advertised: Vec<_> = client
        .targets()?
        .iter()
        .filter(|target| target.module == module && target.kind == PathKind::File)
        .collect();
    let find = |path: PathSpec| {
        advertised
            .iter()
            .find(|info| info.path == path.as_str())
            .copied()
    };
    let relocated = |target: &'static detent_core::descriptor::Target| {
        descriptor.relocated(target, profile, |path| Path::new(path).exists())
    };
    let chosen = match model_target {
        Some(path) => descriptor
            .targets
            .iter()
            .find(|target| target.path == path)
            .and_then(|target| find(relocated(target).path))
            .ok_or_else(no_target)?,
        None => descriptor
            .targets
            .iter()
            .filter(|target| (target.backend_detect)(profile))
            .find(|target| find(target.path).is_some())
            .and_then(|target| find(relocated(target).path))
            .or_else(|| advertised.first().copied())
            .ok_or_else(no_target)?,
    };

    let checks = client
        .tables()
        .map_or_default(|ack| ack.checks.as_slice())
        .iter()
        .filter(|check| check.module == module && check.targets.contains(&chosen.id))
        .map(|check| (check.id, check.program.clone()))
        .collect();

    let binding = client
        .bindings()?
        .iter()
        .find(|binding| binding.module == module && binding.targets.contains(&chosen.id))
        .map(|binding| {
            (
                binding.id,
                AffectedService {
                    unit: binding.unit.clone(),
                    actions: binding
                        .actions
                        .iter()
                        .copied()
                        .filter_map(command)
                        .collect(),
                },
            )
        });

    Ok(Wiring {
        target: chosen.id,
        path: chosen.path.clone(),
        checks,
        binding,
    })
}

/// The [`ServiceCommand`] a wire action corresponds to; `None` for `Status`,
/// which is a query, not an action a module declares.
const fn command(action: WireServiceAction) -> Option<ServiceCommand> {
    match action {
        WireServiceAction::Restart => Some(ServiceCommand::Restart),
        WireServiceAction::Reload => Some(ServiceCommand::Reload),
        WireServiceAction::Start => Some(ServiceCommand::Start),
        WireServiceAction::Stop => Some(ServiceCommand::Stop),
        WireServiceAction::Status => None,
    }
}

/// Longest check detail, in bytes, a report carries. The same limit as the
/// monitor's, so validator output reaches a read-scope caller only in part.
const CHECK_DETAIL_LIMIT: usize = 512;

/// `detail` cut to at most [`CHECK_DETAIL_LIMIT`] bytes on a character
/// boundary.
fn truncate_detail(detail: &str) -> String {
    detail
        .get(..detail.floor_char_boundary(CHECK_DETAIL_LIMIT))
        .unwrap_or_default()
        .to_owned()
}

/// The report of an apply whose rendered file equals the current one: nothing
/// was written, backed up, checked or armed.
fn unchanged_report(module: &str, path: String, digest: Sha256Digest) -> ApplyReport {
    ApplyReport {
        module: module.to_owned(),
        path,
        prev_hash: Some(digest),
        new_hash: digest,
        created: false,
        backed_up: false,
        service: None,
        commit: None,
        checks: Vec::new(),
        mounts: None,
    }
}

/// Configuration files are text. Refuse a target that is not valid UTF-8
/// rather than lossily rewriting bytes the admin put there on purpose.
fn decode(bytes: &[u8], path: &str) -> Result<String, OpsError> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_owned()),
        Err(err) => Err(OpsError::Module(
            ParseError::Malformed {
                message: format!("{path} is not valid UTF-8 at byte {}", err.valid_up_to()),
                span: None,
            }
            .into(),
        )),
    }
}

/// Turn a `ProtoError::Conflict` into the typed conflict error, a
/// `ProtoError::NotFound` into [`OpsError::TargetMissing`], and everything
/// else into [`OpsError::Privsep`].
fn map_client(err: ClientError) -> OpsError {
    match err {
        ClientError::Remote(ProtoError::Conflict { expected, actual }) => {
            OpsError::HashConflict { expected, actual }
        }
        ClientError::Remote(ProtoError::NotFound) => OpsError::TargetMissing,
        other => OpsError::Privsep(other),
    }
}

/// A failed status read. The monitor's own message for a hook failure keeps
/// the [`OpsError::Service`] shape the front ends render; any other refusal
/// is [`OpsError::Privsep`].
fn map_status_error(err: ClientError) -> OpsError {
    match err {
        ClientError::Remote(ProtoError::Unavailable(message)) => {
            ServiceError::Unavailable(message).into()
        }
        ClientError::Remote(ProtoError::Io(message)) => ServiceError::Failed(message).into(),
        other => OpsError::Privsep(other),
    }
}

/// `timeout_s` from now, as RFC 3339 UTC.
fn deadline_rfc3339(timeout_s: u16) -> String {
    OffsetDateTime::now_utc()
        .checked_add(time::Duration::seconds(i64::from(timeout_s)))
        .and_then(|at| at.format(&Rfc3339).ok())
        .unwrap_or_default()
}

/// Whole seconds left of a `timeout_s` window after `elapsed`, rounded up so
/// an open window never reads zero.
fn remaining_secs(timeout_s: u16, elapsed: Duration) -> u16 {
    let left = Duration::from_secs(u64::from(timeout_s)).saturating_sub(elapsed);
    let whole = left
        .as_secs()
        .saturating_add(u64::from(left.subsec_nanos() > 0));
    u16::try_from(whole).unwrap_or(timeout_s)
}

/// The text of a failed `Mount` request: the monitor's own message for a
/// hook failure, the full error otherwise.
fn mount_error_text(err: ClientError) -> String {
    match err {
        ClientError::Remote(ProtoError::Unavailable(message) | ProtoError::Io(message)) => message,
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_mount_error_keeps_the_monitor_message_and_names_other_refusals() {
        use super::mount_error_text;
        use detent_platform::privsep::proto::ProtoError;
        use detent_platform::privsep::worker::ClientError;
        assert_eq!(
            mount_error_text(ClientError::Remote(ProtoError::Unavailable(
                "mount units need systemd".to_owned()
            ))),
            "mount units need systemd"
        );
        assert_eq!(
            mount_error_text(ClientError::Remote(ProtoError::Io("busy".to_owned()))),
            "busy"
        );
        let refused = mount_error_text(ClientError::Remote(ProtoError::ActionNotAllowed));
        assert!(
            refused.starts_with("monitor refused the request"),
            "{refused}"
        );
    }

    #[test]
    fn a_status_failure_keeps_the_monitor_message_in_the_service_error() {
        use super::map_status_error;
        use detent_platform::service::ServiceError;
        assert!(matches!(
            map_status_error(ClientError::Remote(ProtoError::Unavailable(
                "systemctl was not found on this host".to_owned()
            ))),
            OpsError::Service(ServiceError::Unavailable(message))
                if message == "systemctl was not found on this host"
        ));
        assert!(matches!(
            map_status_error(ClientError::Remote(ProtoError::Io("timed out".to_owned()))),
            OpsError::Service(ServiceError::Failed(message)) if message == "timed out"
        ));
        assert!(matches!(
            map_status_error(ClientError::Remote(ProtoError::ActionNotAllowed)),
            OpsError::Privsep(_)
        ));
    }

    use super::{Hashes, command, deadline_rfc3339, decode, map_client, remaining_secs};
    use crate::op::ServiceCommand;
    use detent_platform::fs::atomic::Sha256Digest;
    use detent_platform::privsep::proto::{IdKind, ProtoError, ServiceAction as WireServiceAction};
    use detent_platform::privsep::worker::ClientError;
    use std::time::Duration;

    use crate::error::OpsError;

    #[test]
    fn wire_actions_map_to_commands_except_status() {
        assert_eq!(
            command(WireServiceAction::Restart),
            Some(ServiceCommand::Restart)
        );
        assert_eq!(
            command(WireServiceAction::Reload),
            Some(ServiceCommand::Reload)
        );
        assert_eq!(
            command(WireServiceAction::Start),
            Some(ServiceCommand::Start)
        );
        assert_eq!(command(WireServiceAction::Stop), Some(ServiceCommand::Stop));
        assert_eq!(command(WireServiceAction::Status), None);
    }

    #[test]
    fn decoding_refuses_non_utf8_content() {
        assert_eq!(decode(b"ok\n", "/etc/hosts").ok(), Some("ok\n".to_owned()));
        let err = decode(b"\xff\xfe", "/etc/hosts");
        assert!(matches!(err, Err(OpsError::Module(_))));
        assert!(
            err.err()
                .map_or_default(|err| err.to_string())
                .contains("not valid UTF-8")
        );
    }

    #[test]
    fn a_remote_conflict_becomes_the_typed_conflict_error() {
        let expected = Sha256Digest::of(b"a");
        let actual = Sha256Digest::of(b"b");
        let mapped = map_client(ClientError::Remote(ProtoError::Conflict {
            expected,
            actual: Some(actual),
        }));
        assert!(matches!(
            mapped,
            OpsError::HashConflict {
                expected: got_expected,
                actual: Some(got_actual),
            } if got_expected == expected && got_actual == actual
        ));

        let other = map_client(ClientError::Remote(ProtoError::UnknownId {
            kind: IdKind::Target,
            id: 9,
        }));
        assert!(matches!(other, OpsError::Privsep(_)));
        assert!(matches!(
            map_client(ClientError::Remote(ProtoError::NotFound)),
            OpsError::TargetMissing
        ));
        assert!(matches!(
            map_client(ClientError::NotGreeted),
            OpsError::Privsep(_)
        ));
    }

    #[test]
    fn a_deadline_is_rfc3339_utc() {
        let deadline = deadline_rfc3339(90);
        assert!(deadline.ends_with('Z'), "{deadline} is not UTC RFC 3339");
        assert_ne!(deadline_rfc3339(0), "");
    }

    #[test]
    fn remaining_seconds_round_up_and_stop_at_zero() {
        assert_eq!(remaining_secs(90, Duration::ZERO), 90);
        assert_eq!(remaining_secs(90, Duration::from_millis(88_500)), 2);
        assert_eq!(remaining_secs(90, Duration::from_secs(90)), 0);
        assert_eq!(remaining_secs(90, Duration::from_secs(500)), 0);
        assert_eq!(remaining_secs(u16::MAX, Duration::ZERO), u16::MAX);
    }

    #[test]
    fn hashes_default_to_nothing_observed() {
        let hashes = Hashes::default();
        assert_eq!(hashes.prev, None);
        assert_eq!(hashes.new, None);
        assert!(format!("{hashes:?}").contains("Hashes"));
    }
}
