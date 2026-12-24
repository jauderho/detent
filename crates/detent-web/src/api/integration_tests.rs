//! End-to-end tests of `crate::router` for every `/api/v1` endpoint.
//!
//! Each test drives the *assembled* stack — `crate::router` wrapped in
//! [`crate::server::harden`], exactly what [`crate::server::Server::bind`]
//! serves — with `tower::ServiceExt::oneshot`, never a bare handler function.
//!
//! # Why every module-scoped endpoint answers 404, not 200, for "success"
//!
//! The engine behind these tests is real (a genuine [`OpsEngine`] over a real
//! privsep monitor thread, exactly like [`crate::engine`]'s own tests) but
//! registers **no modules**, for the same reason [`crate::engine`]'s fixture
//! does not: every compiled-in module (`hosts`, …) targets a real, absolute,
//! `'static` system path (`/etc/hosts`) that a test must not write to, and
//! `ModuleDescriptor::targets` cannot be pointed at a temp directory at
//! runtime. So for `GetModule`/`Validate`/`Plan`/`Apply`/`ListBackups`/
//! `Restore`/`ServiceStatus`/`ServiceAction`, "authenticated and correctly
//! scoped" is demonstrated by reaching the engine and getting its
//! deterministic `ops-unknown-module` 404 — proof that auth, CSRF, scope and
//! routing all did their job — rather than a 200 a real module would need to
//! produce. `ListModules`, `HostProfile`, `AuditQuery` and `openapi.json`
//! need no module, so those get genuine 200 assertions. `ConfirmCommit` and
//! `RollbackCommit` get the same treatment with a commit id that was never
//! armed, which the monitor also reports as an unknown id (409).

use std::collections::BTreeMap;
use std::thread;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use detent_core::descriptor::{HostProfile, InitSystem, ModuleDescriptor, Os, Upstream};
use detent_core::diag::{Diagnostics, MessageId};
use detent_ops::report::{ApplyReport, ModuleView, PlanReport};
use detent_ops::{NullAudit, OpOutcome, OpsEngine};
use detent_platform::fs::atomic::Sha256Digest;
use detent_platform::host::{Detected, HostFacts};
use detent_platform::privsep::allowlist::{Allowlist, Config as AllowlistConfig};
use detent_platform::privsep::monitor::{HookError, Hooks, Monitor, ServiceControl};
use detent_platform::privsep::transport::Channel;
use detent_platform::privsep::worker::Client;
use detent_platform::service;
use tempfile::TempDir;
use tower::ServiceExt as _;

use crate::auth::audit::AuthEvent;
use crate::authz::Scope;
use crate::engine::{EngineHandle, EngineThread, spawn as spawn_engine};
use crate::server::harden;
use crate::state::{AppState, TestState, test_state};
use detent_ops::audit::AuditResult;

type R = Result<(), Box<dyn std::error::Error>>;

/// A [`TestState`] whose engine is real rather than
/// [`crate::engine::EngineHandle::detached`], plus what keeps the privsep
/// monitor alive.
struct Live {
    state: TestState,
    monitor: Option<thread::JoinHandle<()>>,
    engine: Option<EngineThread>,
    _dir: TempDir,
}

impl Live {
    /// A live stack with no modules registered — see the module doc for why.
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Self::with_services(None)
    }

    /// As [`Live::new`], with `services` as the monitor's service hook
    /// instead of none.
    fn with_services(
        services: Option<&'static (dyn ServiceControl + Sync)>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut fixture = test_state()?;
        let dir = TempDir::new()?;
        let allow_config = AllowlistConfig::with_state_root(dir.path().join("state"));
        let allow = Allowlist::from_modules(&[], &allow_config)?;
        let (monitor_end, worker_end) = Channel::pair()?;
        let monitor = thread::spawn(move || {
            let mut channel = monitor_end;
            let hooks = services.map_or_else(Hooks::default, |services| Hooks {
                services,
                ..Hooks::default()
            });
            let _ = Monitor::new(allow, hooks).serve(&mut channel);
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
        let ops_engine = OpsEngine::new(Vec::new(), client, host, Box::new(NullAudit));
        let (handle, engine) = spawn_engine(ops_engine);
        fixture.state.engine = handle;
        Ok(Self {
            state: fixture,
            monitor: Some(monitor),
            engine: Some(engine),
            _dir: dir,
        })
    }

    /// The state to build requests against.
    fn state(&self) -> &AppState {
        &self.state.state
    }

    /// Stop the engine thread and wait for the monitor. Best-effort: a test
    /// failure should not be masked by a shutdown failure.
    fn shutdown(mut self) {
        // `EngineThread::join` waits until every `EngineHandle` is dropped —
        // including the one living inside `self.state`'s `AppState` — so
        // that has to go first, or the join below waits forever.
        drop(self.state);
        if let Some(engine) = self.engine.take() {
            let _ = engine.join();
        }
        if let Some(monitor) = self.monitor.take() {
            let _ = monitor.join();
        }
    }
}

/// The assembled stack a real deployment serves, minus TLS and the listener.
fn app(state: &AppState) -> axum::Router {
    harden(crate::router(state.clone()), Duration::from_secs(30))
}

/// A bearer-token `Authorization` header value.
fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// `GET path` with an optional bearer token.
async fn get(
    state: &AppState,
    path: &str,
    token: Option<&str>,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    let mut builder = Request::builder().method(Method::GET).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, bearer(token));
    }
    Ok(app(state).oneshot(builder.body(Body::empty())?).await?)
}

/// `POST path` with a JSON body and an optional bearer token. A bearer
/// credential is exempt from the CSRF checks (PLAN §2.7), so these requests
/// need no `Sec-Fetch-Site`/`Origin`/`X-Detent-CSRF` triple.
async fn post(
    state: &AppState,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, bearer(token));
    }
    Ok(app(state)
        .oneshot(builder.body(Body::from(body.to_owned()))?)
        .await?)
}

/// The JSON body of a response.
async fn json(
    response: axum::response::Response,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// `code`/`message_id` of an error response.
async fn error_body(
    response: axum::response::Response,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    let body = json(response).await?;
    Ok((
        body.pointer("/code")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned(),
        body.pointer("/message_id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_owned(),
    ))
}

// ---------------------------------------------------------------------------
// GET /api/v1/modules
// ---------------------------------------------------------------------------

#[tokio::test]
async fn list_modules() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/modules", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let ok = get(live.state(), "/api/v1/modules", Some(&read)).await?;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(json(ok).await?, serde_json::json!([]));

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/modules/{id}
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_module() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/modules/hosts", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    for path in ["/api/v1/modules/hosts", "/api/v1/modules/..%2f..%2fetc"] {
        let response = get(live.state(), path, Some(&read)).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        let (code, id) = error_body(response).await?;
        assert_eq!(code, "not_found");
        assert_eq!(id, "ops-unknown-module");
    }

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /api/v1/modules/{id}/validate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn validate_module() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = post(live.state(), "/api/v1/modules/hosts/validate", None, "{}").await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let unknown = post(
        live.state(),
        "/api/v1/modules/hosts/validate",
        Some(&read),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    for bad in ["not json", r#"{"model":{},"extra":1}"#, "{}"] {
        let response = post(
            live.state(),
            "/api/v1/modules/hosts/validate",
            Some(&read),
            bad,
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
        assert!(!response.status().is_server_error());
    }

    live.shutdown();
    Ok(())
}

/// RUSTSEC-2026-0650: `serde_json` parsed a nested `RawValue` marker with no
/// depth limit, so a body well under the size limit overflowed the stack and
/// aborted the process. A regression aborts this test binary.
#[tokio::test]
async fn a_nested_raw_value_body_is_refused_without_a_crash() -> R {
    const LAYERS: usize = 130;

    let mut model = "1".to_owned();
    for _ in 0..LAYERS {
        // Unicode escapes keep the growth per layer linear.
        let text = format!("{}{model}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        model = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    let body = format!(r#"{{"model":{model}}}"#);
    assert!(body.len() < crate::server::MAX_BODY_BYTES);

    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;
    let response = post(
        live.state(),
        "/api/v1/modules/hosts/validate",
        Some(&read),
        &body,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /api/v1/modules/{id}/plan
// ---------------------------------------------------------------------------

#[tokio::test]
async fn plan_module() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = post(live.state(), "/api/v1/modules/hosts/plan", None, "{}").await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let unknown = post(
        live.state(),
        "/api/v1/modules/hosts/plan",
        Some(&read),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /api/v1/modules/{id}/apply
// ---------------------------------------------------------------------------

#[tokio::test]
async fn apply_module() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;

    let unauthenticated = post(live.state(), "/api/v1/modules/hosts/apply", None, "{}").await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope = post(
        live.state(),
        "/api/v1/modules/hosts/apply",
        Some(&read),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);
    assert_eq!(error_body(wrong_scope).await?.1, "web-denied-scope");

    let unknown = post(
        live.state(),
        "/api/v1/modules/hosts/apply",
        Some(&write),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let bad_hash = post(
        live.state(),
        "/api/v1/modules/hosts/apply",
        Some(&write),
        r#"{"model":{},"expected_hash":"not-hex"}"#,
    )
    .await?;
    assert_eq!(bad_hash.status(), StatusCode::BAD_REQUEST);

    let unknown_field = post(
        live.state(),
        "/api/v1/modules/hosts/apply",
        Some(&write),
        r#"{"model":{},"nope":1}"#,
    )
    .await?;
    assert_eq!(unknown_field.status(), StatusCode::BAD_REQUEST);
    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// Module handler tails (PLAN §6.2: no LCOV_EXCL; tails get tests, not
// exclusions). The `Live` engine registers no modules, so its module-scoped
// answers are always 404 — that covers the unknown-id arms below. The
// `render_*` success tails need an engine that answers success, which is
// what `EngineHandle::stubbed` is for.
// ---------------------------------------------------------------------------

/// A malformed id answers 404 on every module POST route, not just GET.
#[tokio::test]
async fn malformed_module_id_is_404_on_every_post_route() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;

    // `apply` takes a `WriteCaller`: a read token is refused (403) before
    // the id is ever looked at, so it drives the write token.
    for (path, token) in [
        ("/api/v1/modules/..%2f..%2fetc/validate", &read),
        ("/api/v1/modules/..%2f..%2fetc/plan", &read),
        ("/api/v1/modules/..%2f..%2fetc/apply", &write),
    ] {
        let response = post(live.state(), path, Some(token), r#"{"model":{}}"#).await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        let (code, id) = error_body(response).await?;
        assert_eq!(code, "not_found");
        assert_eq!(id, "ops-unknown-module");
    }

    live.shutdown();
    Ok(())
}

/// A state whose engine answers every operation with `outcome`.
fn stub_state(outcome: OpOutcome) -> Result<TestState, Box<dyn std::error::Error>> {
    let mut fixture = test_state()?;
    fixture.state.engine = EngineHandle::stubbed(outcome);
    Ok(fixture)
}

/// A minimal descriptor for stubbed success outcomes; never a real module.
static STUB_DESCRIPTOR: ModuleDescriptor = ModuleDescriptor {
    id: "stub",
    display_name_id: MessageId::new("web-request-malformed"),
    targets: &[],
    upstream: Upstream {
        project: "stub",
        repo_url: "https://example.invalid",
        tracked_version: "0",
        release_feed: None,
        docs: &[],
    },
    services: &[],
    checks: &[],
    commit_confirm: false,
    reload_unit_files: false,
    added_mounts: None,
    security_notes: &[],
};

#[tokio::test]
async fn get_module_renders_the_engine_answer() -> R {
    let view = ModuleView {
        descriptor: &STUB_DESCRIPTOR,
        schema: serde_json::json!({}),
        model: None,
        current_hash: None,
        diagnostics: Diagnostics::default(),
        secret_pointers: &[],
    };
    let fixture = stub_state(OpOutcome::Module(Box::new(view)))?;
    let (read, _write) = tokens(&fixture.state)?;

    let response = get(&fixture.state, "/api/v1/modules/stub", Some(&read)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn validate_module_renders_the_engine_answer() -> R {
    let fixture = stub_state(OpOutcome::Validated(Diagnostics::default()))?;
    let (read, _write) = tokens(&fixture.state)?;

    let response = post(
        &fixture.state,
        "/api/v1/modules/stub/validate",
        Some(&read),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn plan_module_renders_the_engine_answer() -> R {
    let report = PlanReport {
        module: "stub".to_owned(),
        path: "/tmp/stub".to_owned(),
        diff: Vec::new(),
        rendered: String::new(),
        unified_diff: String::new(),
        affected_services: Vec::new(),
        checks: Vec::new(),
        diagnostics: Diagnostics::default(),
        current_hash: Sha256Digest::of(b"x"),
        would_change: false,
    };
    let fixture = stub_state(OpOutcome::Planned(Box::new(report)))?;
    let (read, _write) = tokens(&fixture.state)?;

    let response = post(
        &fixture.state,
        "/api/v1/modules/stub/plan",
        Some(&read),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn apply_module_renders_the_engine_answer() -> R {
    let report = ApplyReport {
        module: "stub".to_owned(),
        path: "/tmp/stub".to_owned(),
        prev_hash: None,
        new_hash: Sha256Digest::of(b"x"),
        created: true,
        backed_up: false,
        service: None,
        commit: None,
        checks: Vec::new(),
        mounts: None,
    };
    let fixture = stub_state(OpOutcome::Applied(Box::new(report)))?;
    let (_read, write) = tokens(&fixture.state)?;

    let response = post(
        &fixture.state,
        "/api/v1/modules/stub/apply",
        Some(&write),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /api/v1/commits/{id}/confirm and .../rollback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn confirm_commit() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;

    let unauthenticated = post(live.state(), "/api/v1/commits/1/confirm", None, "").await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope = post(live.state(), "/api/v1/commits/1/confirm", Some(&read), "").await?;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);

    // Never armed: the monitor reports it as an unknown id, a state conflict.
    let unarmed = post(live.state(), "/api/v1/commits/1/confirm", Some(&write), "").await?;
    assert_eq!(unarmed.status(), StatusCode::CONFLICT);

    let malformed_id = post(
        live.state(),
        "/api/v1/commits/not-a-number/confirm",
        Some(&write),
        "",
    )
    .await?;
    assert_eq!(malformed_id.status(), StatusCode::BAD_REQUEST);

    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn rollback_commit() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;

    let unauthenticated = post(live.state(), "/api/v1/commits/1/rollback", None, "").await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope = post(live.state(), "/api/v1/commits/1/rollback", Some(&read), "").await?;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);

    let unarmed = post(live.state(), "/api/v1/commits/1/rollback", Some(&write), "").await?;
    assert_eq!(unarmed.status(), StatusCode::CONFLICT);

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/commits/pending
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_commit_needs_a_credential_and_reports_no_window() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/commits/pending", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    // Nothing was applied, so no commit-confirm window is open: `null`,
    // not 404 — "no window" is an answer, not a missing resource.
    let none = get(live.state(), "/api/v1/commits/pending", Some(&read)).await?;
    assert_eq!(none.status(), StatusCode::OK);
    assert_eq!(json(none).await?, serde_json::Value::Null);
    live.shutdown();

    // The stubbed engine answers the pending query the same way.
    let fixture = stub_state(OpOutcome::Modules(Vec::new()))?;
    let (read, _write) = tokens(&fixture.state)?;
    let stubbed = get(&fixture.state, "/api/v1/commits/pending", Some(&read)).await?;
    assert_eq!(stubbed.status(), StatusCode::OK);
    assert_eq!(json(stubbed).await?, serde_json::Value::Null);
    Ok(())
}

#[tokio::test]
async fn commit_settlement_renders_the_engine_answer() -> R {
    use detent_platform::privsep::proto::CommitId;

    let fixture = stub_state(OpOutcome::CommitConfirmed {
        commit_id: CommitId(3),
    })?;
    let (_read, write) = tokens(&fixture.state)?;
    let confirmed = post(
        &fixture.state,
        "/api/v1/commits/3/confirm",
        Some(&write),
        "",
    )
    .await?;
    assert_eq!(confirmed.status(), StatusCode::OK);
    assert_eq!(json(confirmed).await?, serde_json::json!({"commit_id": 3}));

    let fixture = stub_state(OpOutcome::RolledBack {
        commit_id: CommitId(4),
        restored: 2,
    })?;
    let (_read, write) = tokens(&fixture.state)?;
    let rolled_back = post(
        &fixture.state,
        "/api/v1/commits/4/rollback",
        Some(&write),
        "",
    )
    .await?;
    assert_eq!(rolled_back.status(), StatusCode::OK);
    assert_eq!(
        json(rolled_back).await?,
        serde_json::json!({"commit_id": 4, "restored": 2})
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/modules/{id}/backups and POST .../restore
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_routes_render_the_engine_answer() -> R {
    use detent_platform::privsep::proto::{BackupId, BackupInfo, TargetId};

    let backup = BackupInfo {
        id: BackupId(0),
        target: TargetId(0),
        name: "stub.20260101".to_owned(),
        created_unix_s: 0,
        digest: Sha256Digest::of(b"x"),
        len: 1,
        current_hash: None,
    };
    let fixture = stub_state(OpOutcome::Backups(vec![backup]))?;
    let (read, _write) = tokens(&fixture.state)?;
    let listed = get(&fixture.state, "/api/v1/modules/stub/backups", Some(&read)).await?;
    assert_eq!(listed.status(), StatusCode::OK);
    let body = json(listed).await?;
    let entries = body.as_array().ok_or("a backup listing is an array")?;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries
            .first()
            .and_then(|entry| entry.get("name"))
            .and_then(serde_json::Value::as_str),
        Some("stub.20260101")
    );

    let digest = Sha256Digest::of(b"restored");
    let fixture = stub_state(OpOutcome::Restored {
        target: TargetId(1),
        new_hash: digest,
        commit: None,
    })?;
    let (_read, write) = tokens(&fixture.state)?;
    let restored = post(
        &fixture.state,
        "/api/v1/modules/stub/backups/0/restore",
        Some(&write),
        &format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64)),
    )
    .await?;
    assert_eq!(restored.status(), StatusCode::OK);
    assert_eq!(
        json(restored).await?,
        serde_json::json!({"target": 1, "new_hash": digest.to_string(), "commit": null})
    );
    Ok(())
}

/// The id check runs before the engine: even an engine that would answer
/// success never sees a malformed id on the backup and service routes.
#[tokio::test]
async fn malformed_module_id_is_404_on_backup_and_service_routes() -> R {
    let fixture = stub_state(OpOutcome::Backups(Vec::new()))?;
    let (read, write) = tokens(&fixture.state)?;
    let restore_body = format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64));

    let responses = [
        (
            "GET backups",
            get(
                &fixture.state,
                "/api/v1/modules/..%2f..%2fetc/backups",
                Some(&read),
            )
            .await?,
        ),
        (
            "POST restore",
            post(
                &fixture.state,
                "/api/v1/modules/..%2f..%2fetc/backups/0/restore",
                Some(&write),
                &restore_body,
            )
            .await?,
        ),
        (
            "GET service",
            get(
                &fixture.state,
                "/api/v1/services/..%2f..%2fetc",
                Some(&read),
            )
            .await?,
        ),
        (
            "POST service",
            post(
                &fixture.state,
                "/api/v1/services/..%2f..%2fetc",
                Some(&write),
                r#"{"action":"restart"}"#,
            )
            .await?,
        ),
    ];
    for (what, response) in responses {
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{what}");
        let (code, id) = error_body(response).await?;
        assert_eq!(code, "not_found", "{what}");
        assert_eq!(id, "ops-unknown-module", "{what}");
    }
    Ok(())
}

#[tokio::test]
async fn list_backups() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/modules/hosts/backups", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let unknown = get(live.state(), "/api/v1/modules/hosts/backups", Some(&read)).await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn restore_backup() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;

    let unauthenticated = post(
        live.state(),
        "/api/v1/modules/hosts/backups/0/restore",
        None,
        &format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64)),
    )
    .await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope = post(
        live.state(),
        "/api/v1/modules/hosts/backups/0/restore",
        Some(&read),
        &format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64)),
    )
    .await?;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);

    let unknown = post(
        live.state(),
        "/api/v1/modules/hosts/backups/0/restore",
        Some(&write),
        &format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64)),
    )
    .await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert!(
        live.state
            .audit
            .events()
            .contains(&crate::auth::audit::AuthEvent::ScopeDenied)
    );

    let malformed_id = post(
        live.state(),
        "/api/v1/modules/hosts/backups/not-a-number/restore",
        Some(&write),
        &format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64)),
    )
    .await?;
    assert_eq!(malformed_id.status(), StatusCode::BAD_REQUEST);

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET/POST /api/v1/services/{id}
// ---------------------------------------------------------------------------

#[tokio::test]
async fn service_status() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/services/hosts", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let unknown = get(live.state(), "/api/v1/services/hosts", Some(&read)).await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn service_routes_render_the_engine_answer() -> R {
    use detent_ops::op::ServiceCommand;
    use detent_ops::report::ServiceReport;
    use detent_platform::service::{ServiceStatus, State};

    let fixture = stub_state(OpOutcome::Status(ServiceStatus {
        unit: "stub.service".to_owned(),
        state: State::Active,
        enabled: Some(true),
        since: None,
    }))?;
    let (read, _write) = tokens(&fixture.state)?;
    let status = get(&fixture.state, "/api/v1/services/stub", Some(&read)).await?;
    assert_eq!(status.status(), StatusCode::OK);
    let body = json(status).await?;
    assert_eq!(
        body.get("unit").and_then(serde_json::Value::as_str),
        Some("stub.service")
    );

    let fixture = stub_state(OpOutcome::Serviced(ServiceReport {
        unit: "stub.service".to_owned(),
        action: ServiceCommand::Restart,
        active: true,
        detail: "running".to_owned(),
    }))?;
    let (_read, write) = tokens(&fixture.state)?;
    let serviced = post(
        &fixture.state,
        "/api/v1/services/stub",
        Some(&write),
        r#"{"action":"restart"}"#,
    )
    .await?;
    assert_eq!(serviced.status(), StatusCode::OK);
    let body = json(serviced).await?;
    assert_eq!(
        body.get("unit").and_then(serde_json::Value::as_str),
        Some("stub.service")
    );
    assert_eq!(
        body.get("active").and_then(serde_json::Value::as_bool),
        Some(true)
    );
    Ok(())
}

#[tokio::test]
async fn service_action() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;

    let unauthenticated = post(
        live.state(),
        "/api/v1/services/hosts",
        None,
        r#"{"action":"restart"}"#,
    )
    .await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope = post(
        live.state(),
        "/api/v1/services/hosts",
        Some(&read),
        r#"{"action":"restart"}"#,
    )
    .await?;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);

    let unknown = post(
        live.state(),
        "/api/v1/services/hosts",
        Some(&write),
        r#"{"action":"restart"}"#,
    )
    .await?;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

    let bad_action = post(
        live.state(),
        "/api/v1/services/hosts",
        Some(&write),
        r#"{"action":"nope"}"#,
    )
    .await?;
    assert_eq!(bad_action.status(), StatusCode::BAD_REQUEST);

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/system/profile
// ---------------------------------------------------------------------------

#[tokio::test]
async fn system_profile() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/system/profile", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let ok = get(live.state(), "/api/v1/system/profile", Some(&read)).await?;
    assert_eq!(ok.status(), StatusCode::OK);
    let body = json(ok).await?;
    assert_eq!(
        body.pointer("/profile/hostname").and_then(|v| v.as_str()),
        Some("detent-test")
    );

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/audit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn audit_query() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/audit", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let ok = get(live.state(), "/api/v1/audit?limit=10", Some(&read)).await?;
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(json(ok).await?, serde_json::json!([]));

    let unknown_param = get(live.state(), "/api/v1/audit?nope=1", Some(&read)).await?;
    assert_eq!(unknown_param.status(), StatusCode::BAD_REQUEST);

    let oversized_limit = get(live.state(), "/api/v1/audit?limit=100000000", Some(&read)).await?;
    assert_eq!(oversized_limit.status(), StatusCode::BAD_REQUEST);

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/openapi.json and GET /healthz
// ---------------------------------------------------------------------------

#[tokio::test]
async fn openapi_document_needs_a_credential() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/openapi.json", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let response = get(live.state(), "/api/v1/openapi.json", Some(&read)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await?;
    assert!(body.get("openapi").is_some());
    assert!(
        body.pointer("/paths/~1api~1v1~1modules").is_some(),
        "the modules path is missing"
    );

    // The handler serves an `include_str!` constant rather than building the
    // document, so this is the assertion that the bytes on the wire are the
    // document this build describes — not merely well-formed JSON that
    // happens to have the right shape.
    let generated: serde_json::Value = {
        use utoipa::OpenApi as _;
        serde_json::to_value(super::openapi::ApiDoc::openapi())?
    };
    assert_eq!(
        body, generated,
        "the served document is not the one this build generates"
    );

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /api/v1/system/update
// ---------------------------------------------------------------------------

#[tokio::test]
async fn system_update_needs_a_credential() -> R {
    let live = Live::new()?;
    let unauthenticated = get(live.state(), "/api/v1/system/update", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    live.shutdown();
    Ok(())
}

/// The confined worker has no network (ADR-015): with no stamp the answer is
/// at once a 404 that says the check has not run, never a live check.
#[tokio::test]
async fn system_update_without_a_stamp_says_the_check_has_not_run() -> R {
    let fixture = test_state()?;
    let state = &fixture.state;
    let (read, _write) = tokens(state)?;
    assert!(!state.update_stamp().exists());

    let started = std::time::Instant::now();
    let response = get(state, "/api/v1/system/update", Some(&read)).await?;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(error_body(response).await?.1, "web-update-not-checked");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "the answer must not wait for a network attempt"
    );
    Ok(())
}

/// The stamp serves the offered release; `current` is the running version
/// (the stamp's own `current` may be from before an install), and a stamp
/// older than a day is still served.
#[tokio::test]
async fn system_update_serves_the_stamp_with_the_running_version() -> R {
    let fixture = test_state()?;
    let state = &fixture.state;
    let (read, _write) = tokens(state)?;
    detent_update::update::mark_bad(&state.bad_stamp(), "v0.0.1");
    let cached = detent_update::update::CheckReport {
        update_available: true,
        current: "0.0.0-from-the-stamp".to_owned(),
        tag: Some("v9.9.9".to_owned()),
        published: Some("2026-01-01T00:00:00Z".to_owned()),
        security: true,
        held: None,
    };
    let two_days_ago = time::OffsetDateTime::now_utc() - time::Duration::days(2);
    let written =
        detent_update::update::write_cached(&state.update_stamp(), &cached, two_days_ago, true)?;
    assert!(written.is_some(), "a forced stamp write must happen");

    let response = get(state, "/api/v1/system/update", Some(&read)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json(response).await?,
        serde_json::json!({
            "update_available": true,
            "current": env!("CARGO_PKG_VERSION"),
            "tag": "v9.9.9",
            "published": "2026-01-01T00:00:00Z",
            "security": true,
        })
    );
    Ok(())
}

/// After an install the stamp may still name the installed release: it is no
/// longer an update.
#[tokio::test]
async fn system_update_does_not_offer_the_running_release() -> R {
    let fixture = test_state()?;
    let state = &fixture.state;
    let (read, _write) = tokens(state)?;
    let cached = detent_update::update::CheckReport {
        update_available: true,
        current: "0.0.1".to_owned(),
        tag: Some(format!("v{}", env!("CARGO_PKG_VERSION"))),
        published: Some("2026-01-01T00:00:00Z".to_owned()),
        security: false,
        held: None,
    };
    detent_update::update::write_cached(
        &state.update_stamp(),
        &cached,
        time::OffsetDateTime::now_utc(),
        true,
    )?;

    let response = get(state, "/api/v1/system/update", Some(&read)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await?;
    assert_eq!(
        body.get("update_available"),
        Some(&serde_json::json!(false))
    );
    assert_eq!(
        body.get("current"),
        Some(&serde_json::json!(env!("CARGO_PKG_VERSION")))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /api/v1/system/update
// ---------------------------------------------------------------------------

#[tokio::test]
async fn system_apply_needs_write_and_reports_the_stub() -> R {
    let live = Live::new()?;
    let (read, write) = tokens(live.state())?;
    let body = r#"{"version":"v9.9.9"}"#;

    let unauthenticated = post(live.state(), "/api/v1/system/update", None, body).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let wrong_scope = post(live.state(), "/api/v1/system/update", Some(&read), body).await?;
    assert_eq!(wrong_scope.status(), StatusCode::FORBIDDEN);
    assert_eq!(error_body(wrong_scope).await?.1, "web-denied-scope");

    // Without a service hook (no runner, no systemd) the engine answers
    // `UpdateApply` as `Unsupported`: 500 with the `ops-unsupported` id,
    // never a silent no-op.
    let stub = post(live.state(), "/api/v1/system/update", Some(&write), body).await?;
    assert_eq!(stub.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error_body(stub).await?.1, "ops-unsupported");

    live.shutdown();
    Ok(())
}

/// The runner's answer to a `StartUpdate`: `v98.0.0` is already running,
/// every other tag starts.
struct UpdateUnits;

impl ServiceControl for UpdateUnits {
    fn service(
        &self,
        _binding: &detent_core::descriptor::ServiceBinding,
        _action: detent_core::descriptor::ServiceAction,
    ) -> Result<detent_platform::privsep::proto::ServiceOutcome, HookError> {
        Err(HookError::Failed("not used".to_owned()))
    }

    fn start_update(&self, tag: &str) -> Result<service::UpdateStart, HookError> {
        Ok(if tag == "v98.0.0" {
            service::UpdateStart::AlreadyRunning
        } else {
            service::UpdateStart::Started(format!("started {tag}"))
        })
    }
}

#[tokio::test]
async fn system_apply_starts_the_update_or_reports_one_running() -> R {
    static UNITS: UpdateUnits = UpdateUnits;
    assert!(
        UNITS
            .service(
                &detent_core::descriptor::ServiceBinding {
                    units: detent_core::descriptor::UnitNames {
                        systemd: &[],
                        openrc: &[],
                        bsdrc: &[],
                    },
                    actions: &[],
                    applies_to: &[],
                    reload: &[],
                },
                detent_core::descriptor::ServiceAction::Restart,
            )
            .is_err()
    );
    let live = Live::with_services(Some(&UNITS))?;
    let (_read, write) = tokens(live.state())?;

    let started = post(
        live.state(),
        "/api/v1/system/update",
        Some(&write),
        r#"{"version":"v99.0.0"}"#,
    )
    .await?;
    assert_eq!(started.status(), StatusCode::ACCEPTED);
    let bytes = axum::body::to_bytes(started.into_body(), usize::MAX).await?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes)?,
        serde_json::json!({ "version": "v99.0.0" })
    );

    let running = post(
        live.state(),
        "/api/v1/system/update",
        Some(&write),
        r#"{"version":"v98.0.0"}"#,
    )
    .await?;
    assert_eq!(running.status(), StatusCode::CONFLICT);
    assert_eq!(error_body(running).await?.1, "ops-update-running");

    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn system_apply_refuses_a_bad_or_not_newer_tag_with_a_4xx() -> R {
    static UNITS: UpdateUnits = UpdateUnits;
    let live = Live::with_services(Some(&UNITS))?;
    let (_read, write) = tokens(live.state())?;
    let running = format!(r#"{{"version":"v{}"}}"#, env!("CARGO_PKG_VERSION"));

    for (body, status, id) in [
        (
            r#"{"version":"v1.0.0;id"}"#,
            StatusCode::BAD_REQUEST,
            "ops-update-tag-invalid",
        ),
        (
            r#"{"version":"../x"}"#,
            StatusCode::BAD_REQUEST,
            "ops-update-tag-invalid",
        ),
        (
            r#"{"version":"v99.0.0+meta"}"#,
            StatusCode::BAD_REQUEST,
            "ops-update-tag-invalid",
        ),
        (
            running.as_str(),
            StatusCode::CONFLICT,
            "ops-update-not-newer",
        ),
        (
            r#"{"version":"v0.0.1"}"#,
            StatusCode::CONFLICT,
            "ops-update-not-newer",
        ),
    ] {
        let refused = post(live.state(), "/api/v1/system/update", Some(&write), body).await?;
        assert_eq!(refused.status(), status, "{body}");
        assert_eq!(error_body(refused).await?.1, id, "{body}");
    }

    live.shutdown();
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /api/v1/system/cert/renew
// ---------------------------------------------------------------------------

/// A renewer that counts its calls and fails when told to.
#[derive(Debug, Default)]
struct FakeRenewer {
    calls: std::sync::atomic::AtomicUsize,
    fail: bool,
}

impl FakeRenewer {
    fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl crate::state::CertRenewer for FakeRenewer {
    fn renew_now(&self) -> Result<(), String> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail {
            Err("acme channel failed".to_owned())
        } else {
            Ok(())
        }
    }
}

const RENEW: &str = "/api/v1/system/cert/renew";

/// The one audit record of a renewal request, with its result and detail.
fn renew_record(
    fixture: &TestState,
) -> Result<(AuditResult, Option<String>), Box<dyn std::error::Error>> {
    let records = fixture.audit.records();
    let [record] = records.as_slice() else {
        return Err(format!("expected one audit record, got {records:?}").into());
    };
    assert_eq!(record.event, AuthEvent::CertRenewRequested);
    assert!(record.subject.starts_with("token:"), "{record:?}");
    Ok((record.result, record.detail.clone()))
}

#[tokio::test]
async fn cert_renew_asks_the_renewer_once_and_answers_202() -> R {
    let fixture = test_state()?;
    let renewer = std::sync::Arc::new(FakeRenewer::default());
    let state = fixture
        .state
        .clone()
        .with_cert_renewer(std::sync::Arc::clone(&renewer) as _);
    let (_read, write) = tokens(&state)?;

    let response = post(&state, RENEW, Some(&write), "").await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(
        json(response).await?,
        serde_json::json!({ "requested": true })
    );
    assert_eq!(renewer.calls(), 1);
    assert_eq!(renew_record(&fixture)?, (AuditResult::Ok, None));
    Ok(())
}

#[tokio::test]
async fn cert_renew_without_a_renewer_is_409_not_acme() -> R {
    let fixture = test_state()?;
    let (_read, write) = tokens(&fixture.state)?;

    let response = post(&fixture.state, RENEW, Some(&write), "").await?;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let (code, id) = error_body(response).await?;
    assert_eq!(code, "conflict");
    assert_eq!(id, "web-cert-renew-not-acme");
    assert_eq!(
        renew_record(&fixture)?,
        (
            AuditResult::Error,
            Some("web-cert-renew-not-acme".to_owned())
        )
    );
    Ok(())
}

#[tokio::test]
async fn cert_renew_answers_503_when_the_renewer_fails() -> R {
    let fixture = test_state()?;
    let renewer = std::sync::Arc::new(FakeRenewer {
        fail: true,
        ..FakeRenewer::default()
    });
    let state = fixture
        .state
        .clone()
        .with_cert_renewer(std::sync::Arc::clone(&renewer) as _);
    let (_read, write) = tokens(&state)?;

    let response = post(&state, RENEW, Some(&write), "").await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (code, id) = error_body(response).await?;
    assert_eq!(code, "unavailable");
    assert_eq!(id, "web-cert-renew-unavailable");
    assert_eq!(renewer.calls(), 1);
    assert_eq!(
        renew_record(&fixture)?,
        (
            AuditResult::Error,
            Some("web-cert-renew-unavailable".to_owned())
        )
    );
    Ok(())
}

#[tokio::test]
async fn cert_renew_refuses_and_audits_a_read_caller() -> R {
    let fixture = test_state()?;
    let renewer = std::sync::Arc::new(FakeRenewer::default());
    let state = fixture
        .state
        .clone()
        .with_cert_renewer(std::sync::Arc::clone(&renewer) as _);
    let (read, _write) = tokens(&state)?;

    let unauthenticated = post(&state, RENEW, None, "").await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let response = post(&state, RENEW, Some(&read), "").await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(error_body(response).await?.1, "web-denied-scope");
    assert_eq!(renewer.calls(), 0);
    let records = fixture.audit.records();
    let [record] = records.as_slice() else {
        return Err(format!("expected one audit record, got {records:?}").into());
    };
    assert_eq!(record.event, AuthEvent::ScopeDenied);
    assert_eq!(record.result, AuditResult::Denied);
    assert_eq!(record.detail.as_deref(), Some("web-denied-scope"));
    Ok(())
}

/// TM-G7: a session restricted to a password change reaches no API route, in
/// the real router, on a read and on a write.
#[tokio::test]
async fn a_session_that_must_change_its_password_reaches_no_api_route() -> R {
    let fixture = test_state()?;
    let (id, session) = fixture.state.auth.sessions.create(
        "alice",
        crate::authz::Scopes::read_write(),
        false,
        std::time::Instant::now(),
    )?;
    fixture
        .state
        .auth
        .sessions
        .restrict(id.expose())
        .ok_or("no session to restrict")?;
    let cookie = format!("{}={}", crate::auth::COOKIE_NAME, id.expose());
    for (method, path) in [(Method::GET, "/api/v1/modules"), (Method::POST, RENEW)] {
        let response = app(&fixture.state)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, "box.example:3333")
                    .header(header::COOKIE, &cookie)
                    .header(crate::csrf::SEC_FETCH_SITE, crate::csrf::SAME_ORIGIN)
                    .header(header::ORIGIN, "https://box.example:3333")
                    .header(crate::csrf::CSRF_HEADER, session.csrf_token.expose())
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            error_body(response).await?.1,
            "web-auth-password-change-required"
        );
    }
    Ok(())
}

/// A cookie session must send the CSRF token, as for every other `POST`.
#[tokio::test]
async fn cert_renew_refuses_a_session_without_the_csrf_token() -> R {
    let fixture = test_state()?;
    let renewer = std::sync::Arc::new(FakeRenewer::default());
    let state = fixture
        .state
        .clone()
        .with_cert_renewer(std::sync::Arc::clone(&renewer) as _);
    let (id, session) = state.auth.sessions.create(
        "alice",
        crate::authz::Scopes::read_write(),
        false,
        std::time::Instant::now(),
    )?;
    let request = |token: Option<&str>| {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(RENEW)
            .header(header::HOST, "box.example:3333")
            .header(
                header::COOKIE,
                format!("{}={}", crate::auth::COOKIE_NAME, id.expose()),
            )
            .header(crate::csrf::SEC_FETCH_SITE, crate::csrf::SAME_ORIGIN)
            .header(header::ORIGIN, "https://box.example:3333");
        if let Some(token) = token {
            builder = builder.header(crate::csrf::CSRF_HEADER, token);
        }
        builder.body(Body::empty())
    };

    // The renewal needs a step-up too (ASVS 3.7.1); this test is about CSRF.
    assert!(
        state
            .auth
            .sessions
            .step_up(id.expose(), std::time::Instant::now())
    );
    let refused = app(&state).oneshot(request(None)?).await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(renewer.calls(), 0);

    let accepted = app(&state)
        .oneshot(request(Some(session.csrf_token.expose()))?)
        .await?;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    assert_eq!(renewer.calls(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Step-up re-authentication (ASVS 3.7.1, 4.3.3)
// ---------------------------------------------------------------------------

/// The four routes whose operation needs a step-up, each with a body it
/// accepts.
fn step_up_routes() -> [(&'static str, String); 4] {
    [
        ("/api/v1/modules/hosts/apply", r#"{"model":{}}"#.to_owned()),
        (
            "/api/v1/modules/hosts/backups/0/restore",
            format!(r#"{{"expected_hash":"{}"}}"#, "0".repeat(64)),
        ),
        (
            "/api/v1/system/update",
            r#"{"version":"v9.9.9"}"#.to_owned(),
        ),
        (RENEW, String::new()),
    ]
}

/// `POST path` from a browser session, with every CSRF proof.
async fn session_post(
    state: &AppState,
    id: &str,
    csrf: &str,
    path: &str,
    body: &str,
) -> Result<axum::response::Response, Box<dyn std::error::Error>> {
    Ok(app(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::HOST, "box.example:3333")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, format!("{}={id}", crate::auth::COOKIE_NAME))
                .header(crate::csrf::SEC_FETCH_SITE, crate::csrf::SAME_ORIGIN)
                .header(header::ORIGIN, "https://box.example:3333")
                .header(crate::csrf::CSRF_HEADER, csrf)
                .body(Body::from(body.to_owned()))?,
        )
        .await?)
}

/// What each of the four answers once the gate lets it through: the live
/// engine has no module and no update runner, and the renewer is a fake.
const PAST_THE_GATE: [(StatusCode, &str); 4] = [
    (StatusCode::NOT_FOUND, "ops-unknown-module"),
    (StatusCode::NOT_FOUND, "ops-unknown-module"),
    (StatusCode::INTERNAL_SERVER_ERROR, "ops-unsupported"),
    (StatusCode::ACCEPTED, ""),
];

#[tokio::test]
async fn a_session_without_a_step_up_is_refused_the_four_operations_before_any_work() -> R {
    let live = Live::new()?;
    let renewer = std::sync::Arc::new(FakeRenewer::default());
    let state = live
        .state()
        .clone()
        .with_cert_renewer(std::sync::Arc::clone(&renewer) as _);
    let (id, session) = state.auth.sessions.create(
        "alice",
        crate::authz::Scopes::read_write(),
        false,
        std::time::Instant::now(),
    )?;
    let csrf = session.csrf_token.expose();

    for (path, body) in step_up_routes() {
        let response = session_post(&state, id.expose(), csrf, path, &body).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        assert_eq!(
            error_body(response).await?,
            (
                "forbidden".to_owned(),
                "web-auth-step-up-required".to_owned()
            ),
            "{path}"
        );
    }
    // Nothing reached the engine or the acme client, and nothing was
    // recorded as a renewal request.
    assert_eq!(renewer.calls(), 0);
    assert!(
        !live
            .state
            .audit
            .events()
            .contains(&AuthEvent::CertRenewRequested)
    );

    // After a step-up, each one reaches the work behind the gate.
    assert!(
        state
            .auth
            .sessions
            .step_up(id.expose(), std::time::Instant::now())
    );
    for ((path, body), (status, message)) in step_up_routes().into_iter().zip(PAST_THE_GATE) {
        let response = session_post(&state, id.expose(), csrf, path, &body).await?;
        assert_eq!(response.status(), status, "{path}");
        if !message.is_empty() {
            assert_eq!(error_body(response).await?.1, message, "{path}");
        }
    }
    assert_eq!(renewer.calls(), 1);

    drop(state);
    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn a_bearer_token_needs_no_step_up_for_the_four_operations() -> R {
    let live = Live::new()?;
    let renewer = std::sync::Arc::new(FakeRenewer::default());
    let state = live
        .state()
        .clone()
        .with_cert_renewer(std::sync::Arc::clone(&renewer) as _);
    let (_read, write) = tokens(&state)?;
    for ((path, body), (status, message)) in step_up_routes().into_iter().zip(PAST_THE_GATE) {
        let response = post(&state, path, Some(&write), &body).await?;
        assert_eq!(response.status(), status, "{path}");
        if !message.is_empty() {
            assert_eq!(error_body(response).await?.1, message, "{path}");
        }
    }
    assert_eq!(renewer.calls(), 1);
    drop(state);
    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn cert_status_describes_the_certificate_the_listener_serves() -> R {
    let live = Live::new()?;
    let (read, _write) = tokens(live.state())?;

    let unauthenticated = get(live.state(), "/api/v1/system/cert", None).await?;
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let response = get(live.state(), "/api/v1/system/cert", Some(&read)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = json(response).await?;

    // The answer must describe the certificate the store actually holds, not
    // a re-derived one: compare against the live resolver.
    let served = live.state().cert_store.current();
    let der = served.cert.first().map_or_default(|c| c.to_vec());
    assert_eq!(
        body.get("fingerprint").and_then(serde_json::Value::as_str),
        Some(crate::tls::fingerprint(&der).as_str())
    );

    // A bootstrap certificate is 90 days long and backdated one hour, so it
    // expires in the future and has spent almost none of its life.
    let not_after = body
        .get("not_after_unix")
        .and_then(serde_json::Value::as_i64)
        .ok_or("not_after_unix must parse from a bootstrap certificate")?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    assert!(not_after > now, "{not_after} should be in the future");
    let used = body
        .get("lifetime_used_percent")
        .and_then(serde_json::Value::as_u64)
        .ok_or("lifetime_used_percent must be known for a parseable certificate")?;
    assert!(
        used <= 1,
        "a fresh certificate has spent ~0% of its life, got {used}"
    );
    assert_eq!(
        body.get("renewal_due").and_then(serde_json::Value::as_bool),
        Some(false),
        "a fresh certificate is nowhere near the two-thirds renewal threshold"
    );
    assert!(
        body.get("expiry_warning")
            .is_none_or(serde_json::Value::is_null),
        "a fresh certificate trips no expiry warning, got {:?}",
        body.get("expiry_warning")
    );

    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn cert_status_reports_unknown_rather_than_failing_on_unparseable_der() -> R {
    // `validity_unix` is deliberately total: a certificate whose DER it cannot
    // walk is reported as "unknown", never as a 500. The store cannot hold
    // garbage, so the report function is driven directly.
    let live = Live::new()?;
    let report = super::system::cert_report(live.state());
    assert!(report.not_after_unix.is_some());

    let blank = crate::tls::fingerprint(&[]);
    assert_ne!(report.fingerprint, blank, "the real certificate was hashed");
    assert_eq!(crate::tls::validity_unix(b"not a certificate"), None);

    live.shutdown();
    Ok(())
}

/// Every route under `/api/v1` other than `/auth/*` refuses a request that
/// carries no credential.
///
/// The per-endpoint tests above each assert this for the one path they drive,
/// but they can only cover a route somebody remembered to write a test for.
/// This one is driven off [`crate::api::table`] — the same table the routers
/// are built from — so a new endpoint whose handler forgets to take a `Caller`
/// fails here instead of shipping open. `/api/v1/openapi.json` was exactly
/// that: it described the whole surface and needed nothing to read it.
///
/// `/healthz` is deliberately excluded: it is not in this table, and a
/// liveness probe has no credential to present.
#[tokio::test]
async fn no_api_route_is_reachable_without_a_credential() -> R {
    let live = Live::new()?;

    for route in crate::api::table() {
        // A path parameter's value is irrelevant — authentication is refused
        // before the engine ever sees the id.
        let path = route
            .path
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "x"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");

        assert!(
            matches!(route.method, Method::GET | Method::POST),
            "{} {path}: this sweep can only drive GET and POST",
            route.method
        );
        let response = if route.method == Method::GET {
            get(live.state(), &path, None).await?
        } else {
            post(live.state(), &path, None, "{}").await?
        };
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{} {path} answered without a credential",
            route.method
        );
    }

    live.shutdown();
    Ok(())
}

#[tokio::test]
async fn healthz_is_reachable_through_the_assembled_router() -> R {
    let live = Live::new()?;
    let response = get(live.state(), "/healthz", None).await?;
    assert_eq!(response.status(), StatusCode::OK);
    live.shutdown();
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::redundant_closure_for_method_calls)]
#[tokio::test]
async fn a_read_token_never_sees_a_rendered_file() -> R {
    use detent_ops::diff::{DiffLine, Hunk};
    let report = PlanReport {
        module: "stub".to_owned(),
        path: "/tmp/stub".to_owned(),
        diff: vec![Hunk {
            old_start: 1,
            old_lines: 1,
            new_start: 1,
            new_lines: 1,
            lines: vec![DiffLine::Insert("hunter2\n".to_owned())],
        }],
        rendered: "hunter2\n".to_owned(),
        unified_diff: "@@ -1,1 +1,1 @@\n+hunter2\n".to_owned(),
        affected_services: Vec::new(),
        checks: Vec::new(),
        diagnostics: Diagnostics::default(),
        current_hash: Sha256Digest::of(b"x"),
        would_change: true,
    };
    let fixture = stub_state(OpOutcome::Planned(Box::new(report)))?;
    let (read, write) = tokens(&fixture.state)?;
    let read_resp = post(
        &fixture.state,
        "/api/v1/modules/stub/plan",
        Some(&read),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(read_resp.status(), StatusCode::OK);
    let read_body = json(read_resp).await?;
    let read_rendered = read_body
        .get("rendered")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let read_unified = read_body
        .get("unified_diff")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let read_diff = read_body.get("diff").and_then(|v| v.as_array());
    assert!(
        !read_rendered.contains("hunter2"),
        "read rendered leaked secret: {read_rendered:?}"
    );
    assert!(
        !read_unified.contains("hunter2"),
        "read unified_diff leaked secret: {read_unified:?}"
    );
    if let Some(arr) = read_diff {
        assert!(arr.is_empty(), "read diff not blank: {arr:?}");
    }
    assert!(read_rendered.is_empty(), "read rendered not blank");
    assert!(read_unified.is_empty(), "read unified_diff not blank");
    // GetModule model redaction: the stub model contains the secret string.
    let gview = ModuleView {
        descriptor: &STUB_DESCRIPTOR,
        schema: serde_json::json!({}),
        model: Some(serde_json::json!({"options": "password=hunter2,guest"})),
        current_hash: None,
        diagnostics: Diagnostics::default(),
        secret_pointers: &["/options"],
    };
    let gfix = stub_state(OpOutcome::Module(Box::new(gview)))?;
    // Reuse the read/write tokens from the first fixture's stores? Need fresh ones for this state.
    let (read2, write2) = tokens(&gfix.state)?;
    let read_get = get(&gfix.state, "/api/v1/modules/stub", Some(&read2)).await?;
    assert_eq!(read_get.status(), StatusCode::OK);
    let read_get_body = json(read_get).await?;
    let read_model_str = read_get_body.get("model").map_or_default(|v| v.to_string());
    assert!(
        !read_model_str.contains("hunter2"),
        "read GetModule leaked secret: {read_model_str}"
    );

    let write_resp = post(
        &fixture.state,
        "/api/v1/modules/stub/plan",
        Some(&write),
        r#"{"model":{}}"#,
    )
    .await?;
    assert_eq!(write_resp.status(), StatusCode::OK);
    let write_body = json(write_resp).await?;
    let write_rendered = write_body
        .get("rendered")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        write_rendered.contains("hunter2"),
        "write rendered should contain secret"
    );
    let write_get = get(&gfix.state, "/api/v1/modules/stub", Some(&write2)).await?;
    assert_eq!(write_get.status(), StatusCode::OK);
    let write_get_body = json(write_get).await?;
    let write_model_str = write_get_body
        .get("model")
        .map_or_default(|v| v.to_string());
    assert!(
        write_model_str.contains("hunter2"),
        "write GetModule should contain secret"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared setup
// ---------------------------------------------------------------------------

/// A read-only and a read-write API token for `state`.
fn tokens(state: &AppState) -> Result<(String, String), Box<dyn std::error::Error>> {
    let (read, _view) = state.auth.tokens.issue("read-caller", Scope::Read, None)?;
    let (write, _view) = state
        .auth
        .tokens
        .issue("write-caller", Scope::Write, None)?;
    Ok((read.expose().to_owned(), write.expose().to_owned()))
}

// ---------------------------------------------------------------------------
// Contract fuzz (PLAN Phase 4 task 4): arbitrary/malformed bodies against
// every endpoint that takes one must never answer 5xx.
// ---------------------------------------------------------------------------

mod contract_fuzz {
    use super::{Live, app, tokens};
    use axum::body::Body;
    use axum::http::{Method, Request, header};
    use proptest::prelude::*;
    use proptest::sample::select;
    use proptest::test_runner::{TestCaseError, TestRunner};
    use tower::ServiceExt as _;

    /// Every route this crate registers with a JSON body, and the scope a
    /// caller needs to reach the handler at all. `ConfirmCommit`,
    /// `RollbackCommit` and `Restore` take no body — the id in the path is
    /// the whole request — so they are not here.
    const BODIED_ROUTES: &[(&str, &str)] = &[
        ("/api/v1/modules/hosts/validate", "read"),
        ("/api/v1/modules/hosts/plan", "read"),
        ("/api/v1/modules/hosts/apply", "write"),
        ("/api/v1/services/hosts", "write"),
        ("/api/v1/system/update", "write"),
    ];

    /// A mix of pure noise (exercises `JsonRejection`'s syntax-error path),
    /// scalars and arrays where an object is expected, and objects shaped
    /// close to a real body but carrying a field none of them declare
    /// (exercises `deny_unknown_fields`).
    fn arbitrary_body() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..512)
                .prop_map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
            any::<String>().prop_map(|extra| {
                serde_json::json!({ "model": {}, "extra_field": extra }).to_string()
            }),
            any::<i64>().prop_map(|n| n.to_string()),
            any::<bool>().prop_map(|b| b.to_string()),
            Just(String::new()),
            Just("null".to_owned()),
            Just("[]".to_owned()),
            Just("{".to_owned()),
            Just(r#"{"model": null}"#.to_owned()),
            Just(r#"{"model": "not an object"}"#.to_owned()),
            Just(r#"{"action": "not-a-real-action"}"#.to_owned()),
            Just(r#"{"model": {}, "expected_hash": "not-hex"}"#.to_owned()),
        ]
    }

    #[test]
    fn no_bodied_endpoint_ever_answers_5xx() -> Result<(), Box<dyn std::error::Error>> {
        let live = Live::new()?;
        let (read, write) = tokens(live.state())?;
        let runtime = tokio::runtime::Runtime::new()?;

        let strategy = (select(BODIED_ROUTES), arbitrary_body());
        // This runner is built by hand rather than through the `proptest!`
        // macro (which wants its own `#[test]` fn) so the live fixture above
        // can be built once and shared across every case. There is no source
        // file for the macro to persist regressions against, so persistence
        // is off rather than warning about it on every run.
        let mut runner = TestRunner::new(proptest::test_runner::Config {
            failure_persistence: None,
            ..proptest::test_runner::Config::default()
        });
        let outcome = runner.run(&strategy, |((path, scope), body)| {
            let token = if scope == "write" { &write } else { &read };
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(body.clone()))
                .map_err(|error| TestCaseError::fail(error.to_string()))?;
            // The router's error type is `Infallible`.
            let Ok(response) = runtime.block_on(app(live.state()).oneshot(request));
            prop_assert!(
                !response.status().is_server_error(),
                "{path} answered {} to {body:?}",
                response.status()
            );
            Ok(())
        });

        live.shutdown();
        outcome.map_err(|error| format!("{error}").into())
    }

    /// A body nested far past anything a real model reaches must answer 4xx
    /// rather than exhausting the stack while `serde_json` parses it.
    ///
    /// `MAX_JSON_DEPTH` guards an *already-parsed* `Value`, so on its own it
    /// says nothing about the parse itself. What makes the parse safe is that
    /// `serde_json` enforces its own 128-deep recursion limit unless
    /// `Deserializer::disable_recursion_limit` is called, and nothing in this
    /// workspace calls it. That is a property of a dependency's default rather
    /// than of code in this repo, so it is asserted here instead of assumed:
    /// if a future `serde_json` changes the default, or somebody enables the
    /// `unbounded_depth` feature, this test fails instead of the server
    /// crashing.
    #[test]
    fn a_pathologically_nested_body_is_refused_without_crashing()
    -> Result<(), Box<dyn std::error::Error>> {
        let live = Live::new()?;
        let (read, _write) = tokens(live.state())?;
        let runtime = tokio::runtime::Runtime::new()?;

        // Small on the wire — 20 KiB, far under the 256 KiB body limit — and
        // 10 000 levels deep. Depth, not size, is the attack.
        let depth = 10_000;
        let body = format!("{{\"model\":{}{}}}", "[".repeat(depth), "]".repeat(depth));

        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/modules/hosts/validate")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {read}"))
            .body(Body::from(body))?;
        let response = runtime.block_on(app(live.state()).oneshot(request))?;

        let status = response.status();
        live.shutdown();
        assert!(
            status.is_client_error(),
            "a {depth}-deep body answered {status}"
        );
        Ok(())
    }
}
