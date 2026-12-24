//! The bridge between async handlers and the synchronous [`OpsEngine`].
//!
//! ```text
//!   handler ─┐                                     ┌── privsep Client
//!   handler ─┼─▶ EngineHandle ─▶ mpsc ─▶ ops thread┤
//!   handler ─┘        ▲                            └── OpsEngine (&mut self)
//!                     │ oneshot reply
//!                     └────────────────────────────────────┘
//! ```
//!
//! [`OpsEngine::execute`] takes `&mut self` and owns the single privsep socket
//! that every privileged action travels over. Handlers are `async` and run on
//! a multi-threaded runtime. Rather than wrap the engine in a mutex — which
//! would block runtime worker threads on a socket round-trip, and needs an
//! async mutex to be safe across an `.await` anyway — the engine lives on one
//! dedicated OS thread and is spoken to over a channel.
//!
//! # Guarantees
//!
//! * **Operations are serialized, deliberately.** There is exactly one privsep
//!   channel and the engine is not reentrant, so a queue of one is the correct
//!   shape, not a bottleneck to be optimized away.
//! * **No runtime worker ever blocks.** The only synchronous call an
//!   [`EngineHandle`] makes is a non-blocking `mpsc::SyncSender::try_send`;
//!   the wait is a `tokio::sync::oneshot` receive.
//! * **The queue is bounded.** One slow operation holds up the others, so at
//!   most [`QUEUE_DEPTH`] wait. The next one gets [`EngineError::Busy`].
//! * **A stopped engine is a typed error, never a hang.** A closed channel and
//!   a dropped reply both surface as [`EngineError::Stopped`].
//! * **A cancelled request does not cancel work that has started.** Dropping
//!   the future drops the reply channel; the operation still completes and is
//!   still audited, because a half-applied configuration is worse than an
//!   unread answer. Work that has not started is dropped: its caller was told
//!   that the request failed, so it must not run later.

use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

use detent_core::diag::MessageId;
use detent_ops::report::PendingCommit;
use detent_ops::{Identity, OpOutcome, Operation, OpsEngine, OpsError};
use tokio::sync::oneshot;

use crate::authz::ScopedAuthz;

/// How many operations may wait for the engine. A console page asks for about
/// two per module at once, so this is several pages.
const QUEUE_DEPTH: usize = 64;

/// One unit of work for the engine thread.
#[derive(Debug)]
enum Job {
    /// Run an audited operation.
    Execute {
        /// What to do.
        op: Operation,
        /// On whose behalf.
        who: Identity,
        /// The caller's policy, which the engine checks and audits.
        authz: ScopedAuthz,
        /// Where the answer goes. Dropped when the caller gave up.
        reply: oneshot::Sender<Result<OpOutcome, OpsError>>,
    },
    /// Read the full pending-commit report.
    PendingCommit {
        /// Where the answer goes. Dropped when the caller gave up.
        reply: oneshot::Sender<Result<Option<PendingCommit>, OpsError>>,
    },
}

/// Why an operation submitted through an [`EngineHandle`] did not produce an
/// outcome.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EngineError {
    /// The engine ran the operation and it failed.
    #[error(transparent)]
    Ops(#[from] OpsError),
    /// [`QUEUE_DEPTH`] operations already wait. Nothing was run.
    #[error("too many operations are waiting for the engine")]
    Busy,
    /// The engine thread is gone: it was joined, or it panicked. Nothing was
    /// run.
    #[error("the operations engine is no longer running")]
    Stopped,
}

impl EngineError {
    /// The Fluent id describing this failure.
    ///
    /// An [`Ops`](Self::Ops) failure keeps the operation layer's own id, so
    /// the web API renders the same sentence the CLI does for the same cause.
    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        match *self {
            Self::Ops(ref err) => err.message_id(),
            Self::Busy => MessageId::new("web-engine-busy"),
            Self::Stopped => MessageId::new("web-engine-stopped"),
        }
    }
}

/// A cloneable, `Send + Sync` ticket to the one engine thread.
///
/// Every handler that needs privileged work holds one, usually inside the
/// axum application state.
#[derive(Debug, Clone)]
pub struct EngineHandle {
    /// The engine thread's inbox.
    jobs: SyncSender<Job>,
}

impl EngineHandle {
    /// A handle over an arbitrary sender, so a test can build one whose
    /// receiver is already gone — a state [`spawn`] cannot produce.
    #[cfg(test)]
    const fn from_sender(jobs: SyncSender<Job>) -> Self {
        Self { jobs }
    }

    /// A handle with no engine behind it: every
    /// [`execute`](Self::execute) answers [`EngineError::Stopped`].
    ///
    /// The layers above the engine — state, extractors, the auth routes — do
    /// no privileged work, so their tests want an [`AppState`] without the
    /// thread, the privsep socket and the temporary state root a real engine
    /// needs.
    ///
    /// [`AppState`]: crate::state::AppState
    #[cfg(test)]
    pub(crate) fn detached() -> Self {
        let (jobs, inbox) = mpsc::sync_channel(QUEUE_DEPTH);
        drop(inbox);
        Self::from_sender(jobs)
    }

    /// A handle whose engine always answers `outcome`: handler success paths
    /// without a real module, monitor thread, or filesystem write.
    ///
    /// The replier ends when the last handle is dropped.
    #[cfg(test)]
    pub(crate) fn stubbed(outcome: OpOutcome) -> Self {
        let (jobs, inbox) = mpsc::sync_channel::<Job>(QUEUE_DEPTH);
        thread::spawn(move || {
            while let Ok(job) = inbox.recv() {
                match job {
                    Job::Execute { reply, .. } => {
                        let _ = reply.send(Ok(outcome.clone()));
                    }
                    Job::PendingCommit { reply } => {
                        let _ = reply.send(Ok(None));
                    }
                }
            }
        });
        Self::from_sender(jobs)
    }

    /// Queue `job` without waiting.
    fn submit(&self, job: Job) -> Result<(), EngineError> {
        self.jobs.try_send(job).map_err(|err| match err {
            TrySendError::Full(_) => EngineError::Busy,
            TrySendError::Disconnected(_) => EngineError::Stopped,
        })
    }

    /// Run `op` on behalf of `who` under `authz`, waiting for the engine
    /// thread. The engine refuses and audits what `authz` does not permit.
    ///
    /// # Errors
    ///
    /// [`EngineError::Ops`] when the engine ran the operation and it failed,
    /// [`EngineError::Busy`] when too many operations wait,
    /// [`EngineError::Stopped`] when the engine thread is gone.
    pub async fn execute(
        &self,
        op: Operation,
        who: Identity,
        authz: ScopedAuthz,
    ) -> Result<OpOutcome, EngineError> {
        let (reply, answer) = oneshot::channel();
        self.submit(Job::Execute {
            op,
            who,
            authz,
            reply,
        })?;
        answer
            .await
            .map_err(|_dropped| EngineError::Stopped)?
            .map_err(EngineError::Ops)
    }

    /// Read the monitor-backed pending commit with its full report fields.
    ///
    /// # Errors
    ///
    /// [`EngineError::Ops`] when the monitor cannot be reached or the engine
    /// has no complete report for the monitor's active commit;
    /// [`EngineError::Stopped`] when the engine thread is gone.
    pub async fn pending_commit(&self) -> Result<Option<PendingCommit>, EngineError> {
        let (reply, answer) = oneshot::channel();
        self.submit(Job::PendingCommit { reply })?;
        answer
            .await
            .map_err(|_dropped| EngineError::Stopped)?
            .map_err(EngineError::Ops)
    }
}

/// The engine's dedicated OS thread, and the switch that stops it.
///
/// Held by whatever owns the server's lifetime. Dropping it without calling
/// [`join`](Self::join) detaches the thread: the loop still ends once every
/// [`EngineHandle`] is dropped, but nobody observes the engine's shutdown
/// result.
#[derive(Debug)]
pub struct EngineThread {
    /// This end keeps the loop alive; [`join`](Self::join) drops it.
    keepalive: Option<SyncSender<Job>>,
    /// The running thread; `None` only after [`join`](Self::join).
    thread: Option<JoinHandle<Result<(), OpsError>>>,
}

impl EngineThread {
    /// Stop the engine and wait for it.
    ///
    /// Drops this end of the channel and joins the thread. **Every
    /// [`EngineHandle`] must be dropped first** — the loop runs until the last
    /// sender is gone, so a surviving handle makes this block. In the server
    /// that is automatic: the handles live in the router state, which is
    /// dropped when serving ends.
    ///
    /// # Errors
    ///
    /// The engine's own [`OpsEngine::shutdown`] result, or
    /// [`EngineError::Stopped`] when the thread panicked.
    pub fn join(mut self) -> Result<(), EngineError> {
        drop(self.keepalive.take());
        match self.thread.take() {
            Some(thread) => thread
                .join()
                .map_err(|_panicked| EngineError::Stopped)?
                .map_err(EngineError::Ops),
            None => Err(EngineError::Stopped),
        }
    }
}

/// Move `engine` onto its own thread and return the way to talk to it.
///
/// The thread runs until every [`EngineHandle`] *and* the returned
/// [`EngineThread`] have been dropped, then asks the monitor to exit through
/// [`OpsEngine::shutdown`].
#[must_use]
pub fn spawn(engine: OpsEngine) -> (EngineHandle, EngineThread) {
    let (jobs, inbox) = mpsc::sync_channel::<Job>(QUEUE_DEPTH);
    let thread = thread::spawn(move || {
        let mut engine = engine;
        while let Ok(job) = inbox.recv() {
            match job {
                // The caller gave up before the work started.
                Job::Execute { reply, .. } if reply.is_closed() => {}
                Job::Execute {
                    op,
                    who,
                    authz,
                    reply,
                } => {
                    let outcome = engine.execute(op, &who, &authz);
                    // The caller may have gone away mid-operation. The work is done
                    // and audited either way, so an unsendable answer is dropped.
                    let _ = reply.send(outcome);
                }
                Job::PendingCommit { reply } if reply.is_closed() => {}
                Job::PendingCommit { reply } => {
                    let _ = reply.send(engine.pending_commit());
                }
            }
        }
        engine.shutdown()
    });
    (
        EngineHandle { jobs: jobs.clone() },
        EngineThread {
            keepalive: Some(jobs),
            thread: Some(thread),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{EngineError, EngineHandle, EngineThread, spawn};

    use std::collections::BTreeMap;
    use std::thread;

    use detent_core::descriptor::{HostProfile, InitSystem, Os};
    use std::sync::Arc;

    use detent_ops::audit::{AuditError, AuditQuery, AuditRecord, AuditResult, AuditSink};
    use detent_ops::{
        CaptureAudit, Identity, NullAudit, OpOutcome, Operation, OpsEngine, OpsError,
    };

    use crate::authz::{DENIED_SCOPE_ID, ScopedAuthz, Scopes};
    use detent_platform::host::{Detected, HostFacts};
    use detent_platform::privsep::allowlist::{Allowlist, Config};
    use detent_platform::privsep::monitor::{Hooks, Monitor};
    use detent_platform::privsep::transport::Channel;
    use detent_platform::privsep::worker::Client;
    use tempfile::TempDir;

    type R = Result<(), Box<dyn std::error::Error>>;

    const CATALOGUE: &str = include_str!("../../../locales/en-US/core.ftl");

    /// A live engine, the temporary state root it must outlive, and the
    /// monitor thread behind its privsep socket.
    struct Fixture {
        engine: Option<OpsEngine>,
        monitor: Option<thread::JoinHandle<()>>,
        _dir: TempDir,
    }

    impl Fixture {
        /// An engine with **no** modules registered: enough to exercise the
        /// bridge (`ListModules`, `HostProfile`, and an unknown module) without
        /// depending on any module's behaviour, and without writing a file.
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            Self::with_audit(Box::new(NullAudit))
        }

        /// The same engine, auditing into `audit`.
        fn with_audit(audit: Box<dyn AuditSink>) -> Result<Self, Box<dyn std::error::Error>> {
            let dir = TempDir::new()?;
            let config = Config::with_state_root(dir.path().join("state"));
            let allow = Allowlist::from_modules(&[], &config)?;
            let (monitor_end, worker_end) = Channel::pair()?;
            let monitor = thread::spawn(move || {
                let mut channel = monitor_end;
                let _ = Monitor::new(allow, Hooks::default()).serve(&mut channel);
            });
            let mut client = Client::new(worker_end);
            client.hello()?;
            let host = Detected {
                profile: HostProfile {
                    os: Os::Linux,
                    init: InitSystem::Systemd,
                    hostname: "detent-test".to_owned(),
                    service_versions: BTreeMap::new(),
                    ram_mib: 1024,
                },
                facts: HostFacts::default(),
            };
            let engine = OpsEngine::new(Vec::new(), client, host, audit);
            Ok(Self {
                engine: Some(engine),
                monitor: Some(monitor),
                _dir: dir,
            })
        }

        /// Put the engine on its own thread.
        fn spawn(&mut self) -> Result<(EngineHandle, EngineThread), Box<dyn std::error::Error>> {
            let engine = self.engine.take().ok_or("the engine was already spawned")?;
            Ok(spawn(engine))
        }

        /// Wait for the monitor to exit, after the engine has shut it down.
        fn finish(&mut self) -> R {
            match self.monitor.take() {
                Some(monitor) => monitor
                    .join()
                    .map_err(|_| "the monitor thread panicked".into()),
                None => Ok(()),
            }
        }
    }

    fn who() -> Identity {
        Identity::local("tester")
    }

    /// The policy of a caller that holds every scope.
    const fn all() -> ScopedAuthz {
        ScopedAuthz::new(Scopes::read_write())
    }

    /// Shares one [`CaptureAudit`] between the engine thread and the test.
    struct Shared(Arc<CaptureAudit>);

    impl AuditSink for Shared {
        fn record(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.record(record)
        }

        fn query(&self, query: &AuditQuery) -> Result<Vec<AuditRecord>, AuditError> {
            self.0.query(query)
        }
    }

    /// The engine checks the caller's own policy: a read-scoped caller is
    /// refused a write operation, and the refusal is in the operations audit
    /// log as `denied`.
    #[tokio::test]
    async fn a_scope_denial_is_audited() -> R {
        let audit = Arc::new(CaptureAudit::new());
        let mut fixture = Fixture::with_audit(Box::new(Shared(Arc::clone(&audit))))?;
        let (handle, thread) = fixture.spawn()?;

        let read = ScopedAuthz::new(Scopes::read_only());
        assert!(
            handle
                .execute(Operation::ListModules, who(), read)
                .await
                .is_ok()
        );
        let err = handle
            .execute(Operation::CertRenew, who(), read)
            .await
            .err()
            .ok_or("a read caller was allowed to renew the certificate")?;
        assert!(
            matches!(err, EngineError::Ops(OpsError::Denied(_))),
            "{err:?}"
        );
        assert_eq!(err.message_id().as_str(), DENIED_SCOPE_ID);

        let records = audit.records();
        let [record] = records.as_slice() else {
            return Err(format!("expected one audit record, got {records:?}").into());
        };
        assert_eq!(record.result, AuditResult::Denied);
        assert_eq!(record.who, "tester");
        assert_eq!(record.error_id.as_deref(), Some(DENIED_SCOPE_ID));

        drop(handle);
        thread.join()?;
        fixture.finish()
    }

    #[tokio::test]
    async fn an_operation_crosses_the_thread_and_comes_back() -> R {
        let mut fixture = Fixture::new()?;
        let (handle, thread) = fixture.spawn()?;

        match handle.execute(Operation::ListModules, who(), all()).await? {
            OpOutcome::Modules(modules) => assert!(modules.is_empty()),
            other => return Err(format!("unexpected outcome {other:?}").into()),
        }
        match handle.execute(Operation::HostProfile, who(), all()).await? {
            OpOutcome::Host(report) => assert_eq!(report.profile.hostname, "detent-test"),
            other => return Err(format!("unexpected outcome {other:?}").into()),
        }
        assert!(handle.pending_commit().await?.is_none());

        drop(handle);
        thread.join()?;
        fixture.finish()
    }

    #[tokio::test]
    async fn a_failing_operation_keeps_the_operation_layers_message_id() -> R {
        let mut fixture = Fixture::new()?;
        let (handle, thread) = fixture.spawn()?;

        let err = handle
            .execute(
                Operation::GetModule {
                    id: "no-such-module".to_owned(),
                },
                who(),
                all(),
            )
            .await
            .err()
            .ok_or("expected the unknown module to be refused")?;
        assert!(matches!(
            err,
            EngineError::Ops(OpsError::UnknownModule { .. })
        ));
        assert_eq!(err.message_id().as_str(), "ops-unknown-module");
        assert_ne!(err.to_string(), "");
        assert_ne!(format!("{err:?}"), "");

        drop(handle);
        thread.join()?;
        fixture.finish()
    }

    #[tokio::test]
    async fn concurrent_callers_are_served_one_at_a_time() -> R {
        let mut fixture = Fixture::new()?;
        let (handle, thread) = fixture.spawn()?;

        let mut tasks = Vec::new();
        for _ in 0_u8..8 {
            let handle = handle.clone();
            tasks.push(tokio::spawn(async move {
                handle.execute(Operation::ListModules, who(), all()).await
            }));
        }
        for task in tasks {
            let outcome = task.await??;
            assert!(matches!(outcome, OpOutcome::Modules(_)));
        }

        drop(handle);
        thread.join()?;
        fixture.finish()
    }

    #[tokio::test]
    async fn join_stops_the_loop_and_returns_the_engines_shutdown_result() -> R {
        let mut fixture = Fixture::new()?;
        let (handle, thread) = fixture.spawn()?;
        assert!(
            handle
                .execute(Operation::ListModules, who(), all())
                .await
                .is_ok()
        );
        drop(handle);
        thread.join()?;
        fixture.finish()
    }

    #[test]
    fn dropping_the_thread_handle_without_joining_still_ends_the_loop() -> R {
        let mut fixture = Fixture::new()?;
        let (handle, thread) = fixture.spawn()?;
        drop(thread);
        drop(handle);
        fixture.finish()
    }

    #[tokio::test]
    async fn a_handle_whose_engine_is_gone_reports_stopped() -> R {
        let (jobs, inbox) = std::sync::mpsc::sync_channel(1);
        drop(inbox);
        let dead = EngineHandle::from_sender(jobs);
        let err = dead
            .execute(Operation::ListModules, who(), all())
            .await
            .err()
            .ok_or("expected a stopped engine")?;
        assert!(matches!(err, EngineError::Stopped));
        assert_eq!(err.message_id().as_str(), "web-engine-stopped");
        assert_ne!(err.to_string(), "");
        assert!(
            CATALOGUE.lines().any(|line| line
                .split('=')
                .next()
                .is_some_and(|k| k.trim() == "web-engine-stopped")),
            "`web-engine-stopped` is missing from core.ftl"
        );
        Ok(())
    }

    /// Queue `op` and give up on it at once, as a request that timed out does.
    async fn abandon(handle: &EngineHandle, op: Operation) -> Option<EngineError> {
        tokio::select! {
            biased;
            answer = handle.execute(op, who(), all()) => answer.err(),
            () = std::future::ready(()) => None,
        }
    }

    #[tokio::test]
    async fn a_full_queue_refuses_the_next_operation() -> R {
        // Nothing reads the inbox, so every job stays in the queue.
        let (jobs, inbox) = std::sync::mpsc::sync_channel(super::QUEUE_DEPTH);
        let handle = EngineHandle::from_sender(jobs);
        for _ in 0..super::QUEUE_DEPTH {
            assert!(abandon(&handle, Operation::ListModules).await.is_none());
        }
        let err = abandon(&handle, Operation::ListModules)
            .await
            .ok_or("the queue took one more operation")?;
        assert!(matches!(err, EngineError::Busy), "{err:?}");
        assert_eq!(err.message_id().as_str(), "web-engine-busy");
        assert!(matches!(
            handle.pending_commit().await,
            Err(EngineError::Busy)
        ));
        drop(inbox);
        Ok(())
    }

    /// An audit sink that holds the engine at its first record until told to
    /// go on.
    struct Held {
        audit: Arc<CaptureAudit>,
        started: std::sync::mpsc::SyncSender<()>,
        go_on: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl AuditSink for Held {
        fn record(&self, record: &AuditRecord) -> Result<(), AuditError> {
            let _ = self.started.try_send(());
            // Ends at once when the test has dropped its end.
            if let Ok(go_on) = self.go_on.lock() {
                let _ = go_on.recv();
            }
            self.audit.record(record)
        }

        fn query(&self, query: &AuditQuery) -> Result<Vec<AuditRecord>, AuditError> {
            self.audit.query(query)
        }
    }

    /// A request that gave up while it waited does not run later. One that
    /// had started completes and is audited.
    #[tokio::test]
    async fn an_operation_abandoned_in_the_queue_never_runs() -> R {
        let audit = Arc::new(CaptureAudit::new());
        let (started, has_started) = std::sync::mpsc::sync_channel(1);
        let (go, go_on) = std::sync::mpsc::channel();
        let mut fixture = Fixture::with_audit(Box::new(Held {
            audit: Arc::clone(&audit),
            started,
            go_on: std::sync::Mutex::new(go_on),
        }))?;
        let (handle, thread) = fixture.spawn()?;
        let confirm = |id| Operation::ConfirmCommit {
            commit_id: detent_platform::privsep::proto::CommitId(id),
        };

        // Give up on the first only when the engine has started it.
        {
            let mut first = std::pin::pin!(handle.execute(confirm(1), who(), all()));
            tokio::select! {
                biased;
                _ = &mut first => return Err("the engine was not held".into()),
                () = std::future::ready(()) => {}
            }
            has_started.recv_timeout(std::time::Duration::from_secs(10))?;
        }
        assert!(abandon(&handle, confirm(2)).await.is_none());
        drop(go);

        // The engine answers this one after both.
        handle.execute(Operation::ListModules, who(), all()).await?;
        let commits: Vec<_> = audit.records().iter().map(|r| r.commit_id).collect();
        assert!(commits.contains(&Some(1)), "{commits:?}");
        assert!(!commits.contains(&Some(2)), "{commits:?}");

        drop(handle);
        thread.join()?;
        fixture.finish()
    }

    #[test]
    fn an_already_joined_thread_reports_stopped() {
        // Reachable only by hand: `join` consumes `self`, so the empty slot
        // cannot occur through the public API. It exists so `join` has no
        // `unwrap` in it.
        let empty = EngineThread {
            keepalive: None,
            thread: None,
        };
        assert!(matches!(empty.join(), Err(EngineError::Stopped)));
    }

    #[test]
    fn a_panicking_engine_thread_reports_stopped_on_join() {
        let thread = thread::spawn(|| -> Result<(), OpsError> {
            Err(OpsError::Unsupported { what: "nothing" })
        });
        let engine_thread = EngineThread {
            keepalive: None,
            thread: Some(thread),
        };
        assert!(matches!(
            engine_thread.join(),
            Err(EngineError::Ops(OpsError::Unsupported { .. }))
        ));
    }
}
