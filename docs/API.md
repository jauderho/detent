# detent API

`detent-web` serves one JSON API under `/api/v1`, over TLS 1.3 only. The
machine-readable reference is [`openapi.json`](openapi.json), generated from
the handler source by `utoipa` and checked in so it can never drift silently —
`cargo test -p detent-web api::openapi` fails, and names the regeneration
command, the moment the code and the document disagree. This page is the
prose a human needs before opening that file; it does not restate every
endpoint.

## Authentication

Two credential kinds are accepted, and a request may carry at most one of
them — presenting both is refused rather than resolved, so neither can
silently upgrade the other's authority:

- **A session cookie** (`__Host-detent_session`), issued by
  `POST /api/v1/auth/login` with a user name and password (and a TOTP code,
  once an account has one enrolled). The cookie is `Secure`, `HttpOnly`,
  `SameSite=Strict`, and carries no `Domain`, so script cannot read it and no
  sibling host can plant one. Sessions live in memory only: a restart is a
  logout for everybody. Idle sessions time out after 15 minutes, every
  session after 8 hours regardless of activity, and signing in again
  invalidates whatever session the request arrived with.
- **A bearer token** (`Authorization: Bearer <token>`), issued by root on
  the host (`detent token create`) or by a session (see "API tokens") with a
  scope and an optional expiry. A token
  establishes no session — there is nothing for `/api/v1/auth/session` to
  describe and nothing for `/api/v1/auth/logout` to end. Each token has a
  request budget: `auth.token_burst` requests at once (default 60), then
  `auth.token_rate_per_minute` (default 120). A request over the budget
  answers `429` with `message_id: "web-auth-rate-limited"` and `Retry-After`
  in seconds, before the handler runs. The first refusal writes one
  `token_rate_limited` record to the auth log; the next one is written only
  after the budget has refilled. Session callers have no such budget.

`GET /api/v1/auth/session` returns the signed-in caller's scopes, remaining
time, and the CSRF token described below. Every route under `/api/v1` needs a
credential; `POST /api/v1/auth/login` and `/healthz` are the only endpoints
that do not.

### Second factor (TOTP)

A signed-in user turns its own second factor on and off with four routes.
They take a session cookie only (a bearer token gets `401`), and a session
that must change its password gets `403`.

- `GET /api/v1/auth/totp` answers `{ enrolled, required }`; `required` is
  `auth.totp_required`.
- `POST /api/v1/auth/totp/enrol` with `{ current_password }` makes a new key
  and answers its `otpauth://` URI and base32 key, once. The key is kept in
  the session, not on disk, for 10 minutes. An account that has a key gets
  `409 web-auth-totp-enrolled`.
- `POST /api/v1/auth/totp/confirm` with `{ code }` stores the pending key
  only if the code is valid. The code is then used up, as at sign-in. A
  session with no live pending key gets `409 web-auth-totp-no-pending`.
- `POST /api/v1/auth/totp/disable` with `{ current_password, code }` clears
  the key; the code is used up. A host with `auth.totp_required` refuses
  with `409 web-auth-totp-required` (the account could not sign in again;
  `detent user totp disable` still works).

Confirm and disable end every session of the account and answer a new
session (new cookie, new CSRF token) like `POST /api/v1/auth/password`;
after confirm, `totp_satisfied` is `true`. A wrong password or code is
`401 web-auth-invalid-credentials` and counts against the login rate
limiter. Both write `totp_enabled` or `totp_disabled` to the auth log, kind
`session`.

## Notices after sign-in

`GET /api/v1/auth/notices` answers what changed on the signed-in account
since its previous sign-in: `{ since, failed_sign_ins, changes }`. It reads
the auth log; there is no other store. `changes` lists, newest first and at
most 10, each password change, second-factor change and API token issue or
revoke, with `at`, `change`, `source` (`cli` or `session`) and `client_ip`
(`null` for a change made on the command line). Password and second-factor
records are the caller's own. A token has no owner, so token records show
to every account. `failed_sign_ins` counts refused sign-ins for the account.
The window starts at the sign-in before the newest one; a first sign-in has
no window (`since` is `null`, the rest is empty). It takes a session cookie
only (a bearer token gets `401`), and a session that must change its
password gets `403`.

## Active sessions

A signed-in user lists and ends its own sessions (ASVS 3.3.4). The routes
take a session cookie only (a bearer token gets `401`), and a session that
must change its password gets `403`. Only sessions of the same user are
listed or ended.

- `GET /api/v1/auth/sessions` answers the live sessions, newest first. Each
  has `handle`, `created_unix_s`, `last_seen_unix_s`, `expires_in_secs`,
  `totp_satisfied` and `current` (`true` for the session the request came
  with). The `handle` is random and made apart from the session id, and it
  changes when the session id changes. No id, id digest or CSRF token is in
  the answer.
- `POST /api/v1/auth/sessions/{handle}/revoke` ends that session and
  answers `204`. When it is the current session, the cookie is cleared, as
  for `POST /api/v1/auth/logout`. An unknown handle, an ended session and a
  handle of another user all answer `404 web-auth-session-unknown`.
- `POST /api/v1/auth/sessions/revoke-others` ends every other session of
  the user, keeps the current one, and answers `{ ended }`.

Both POST routes need the CSRF token. Each ended session writes one
`session_revoked` record to the auth log, kind `session`.

## API tokens

A signed-in user lists, mints and revokes the host's API tokens (ASVS
1.2.4). Tokens belong to the host, not to an account; every account is an
administrator. The routes take a session cookie only: a bearer token gets
`401`, so a token can never mint or revoke a token. A session that must
change its password gets `403`.

- `GET /api/v1/auth/tokens` answers every token: `id`, `label`, `scopes`
  (`["read"]` or `["read", "write"]`), `created` (RFC 3339) and
  `expires_at` (Unix seconds, or `null`). The value and its digest are never
  in the answer.
- `POST /api/v1/auth/tokens` takes `{ label, scope, expires_in_secs? }`.
  `scope` is `read` or `write`. `label` is 1 to 64 printable ASCII
  characters (`400 web-auth-token-label-invalid` otherwise).
  `expires_in_secs` is at least 1 and the expiry must fit in Unix seconds
  (`400 web-auth-token-expiry-invalid`); without it the token does not
  expire. The answer is `201` with the token's list entry and `token`, the
  value. This is the only time the value is sent; the host keeps only its
  SHA-256. A host that already holds 64 tokens answers
  `409 web-auth-token-limit`.
- `POST /api/v1/auth/tokens/{id}/revoke` revokes the token and answers
  `204`. The token stops working at once. An unknown id answers
  `404 web-auth-token-unknown`.

Both POST routes need the CSRF token, the `write` scope (`403
web-denied-scope`; no session mints a scope wider than its own) and a
step-up less than 5 minutes old (`403 web-auth-step-up-required`, see
"Step-up"). When `auth.totp_required` is set, a session that signed in
without a code may not mint a token: `403 web-auth-token-totp-required`.
Sign in again with a code. Each change writes `token_issued` or
`token_revoked` to the auth log: subject `token:<id>`, kind `session`,
`actor` the user, and the client address. A token minted or revoked with
`detent token` on the host is in the list at once, and a console change
keeps a change the command line made meanwhile.

## Step-up

A session must enter its password again before it may apply a module,
restore a backup, start an update or renew the certificate (ASVS 3.7.1,
4.3.3). The step-up holds for 5 minutes. Bearer tokens do not need one.

- `POST /api/v1/auth/reauth` takes `{ password, totp_code? }`. The password
  is the one of the session's user. When the account has a second factor, a
  fresh code is needed too; a code that was already used is refused. The
  answer is `200 { step_up_expires_in_secs: 300 }`. A wrong password or code
  is `401 web-auth-invalid-credentials` and counts in the login rate limiter,
  with the same lockout and `429`. The route needs the CSRF token; a bearer
  token gets `401`, and a session that must change its password gets `403`.
- Without a step-up in the last 5 minutes, the four operations answer
  `403 web-auth-step-up-required` (`code` is `forbidden`) before any work is
  done. Send `POST /api/v1/auth/reauth`, then send the request again.
- `GET /api/v1/auth/session` has `step_up_expires_in_secs`: the seconds the
  step-up still holds, or `null` when there is none.

A sign-in starts without a step-up, also when it replaces an older session
of the same browser. A password change and a second-factor change end every
session of the user, so the step-up ends with them. The auth log gets
`step_up_succeeded` or `step_up_failed` (a reused code is `totp_replayed`,
a lockout `locked_out`), kind `session`.

## Scopes

Every credential holds `read`, or `read` and `write` together — there is no
scope that grants `write` without `read`. `read` covers every endpoint that
does not change the host: listing and reading modules, planning, validating,
reading backups and service status, the audit log, the host profile, the
update status. A `read` caller sees blank `rendered`/`unified_diff`/`diff` in `plan` and redacted secrets in `GetModule` (values at JSON Pointers declared by `ConfigModule::secret_pointers` plus a heuristic fallback for undeclared `password=` substrings and `password`/`psk`/`secret` keys).
`write` is required for anything that does: applying a module, confirming or
rolling back a commit, restoring a backup, and acting on a service. A request
that reaches a `write` endpoint without the scope is refused with `403` and
`message_id: "web-denied-scope"` before anything is read or written.
Every scope denial is also recorded as an auth audit event with result
`denied`. The engine checks the caller's scopes again on every operation it
runs for the web API or MCP; a refusal there, and every MCP refusal, is a
`denied` record in the operations audit log. The operations
audit log is fsynced and hash-chained; `FileAudit::verify` checks sequence and
link hashes, and its terminal sequence/hash must be retained as an external
anchor to detect truncation of the log's tail. A `plan` that ran a module's
external validators writes one `plan` audit record; a `plan` whose model has
error diagnostics runs no validator. Validator detail in a plan or apply
report is cut to 512 bytes.

## CSRF

A cookie carries ambient authority a bearer token does not, so every
non-`GET` request authenticated by cookie must additionally satisfy all
three of PLAN §2.7's checks: `Sec-Fetch-Site: same-origin`, an `Origin` header
matching the configured host, and an `X-Detent-CSRF` header equal to the
token `GET /api/v1/auth/session` returned. Any one missing or wrong is a
`403` with `message_id: "web-auth-csrf-rejected"`. A bearer-authenticated
request skips all three checks — it has no cookie to abuse in the first
place. `GET` never mutates, so it is never subject to these checks.

## Error shape

Every failure, from every endpoint, is exactly:

```json
{ "code": "not_found", "message_id": "ops-unknown-module" }
```

`code` is a small, stable, machine-readable class derived from the HTTP
status (`bad_request`, `unauthorized`, `forbidden`, `not_found`, `conflict`,
`unprocessable`, `rate_limited`, `unavailable`, `internal`, …). `message_id`
is a Fluent id a front end resolves to a localized sentence; it is never a
raw Rust error string, a stack trace, or anything that reveals the
implementation. A `429` additionally carries a `Retry-After` header. So does a
`503` `web-engine-busy`: too many operations are waiting, and this one did not
run. A `422`
from a rejected `apply` additionally carries a `diagnostics` array — the same
validation findings `POST .../validate` would have reported — so a client can
show exactly what was wrong with the candidate model without a second round
trip.

An unknown or malformed module/service id and one that is simply not
compiled into this build are indistinguishable: both answer `404` with
`message_id: "ops-unknown-module"`. That is deliberate — it means a
path-traversal attempt or an oversized id gets the same boring answer a
typo would, never a 500, and never a hint about what *would* have been a
valid id.

## Restoring a backup

`POST /api/v1/modules/{id}/backups/{backup_id}/restore` requires a JSON body
`{"expected_hash":"<64 lowercase hex>"}`. Each entry of
`GET /api/v1/modules/{id}/backups` carries `current_hash`, the digest of its
file now, or `null` when there is no readable file. Send that value back. A file
that changed since then answers `409 Conflict` and is not restored, preventing
an older request from overwriting a newer apply. `null` restores a deleted file,
and answers `409` when the file exists.

`backup_id` is the entry's `id`. It names the same backup after other backups
come and go. It is not an index.

For a module that uses commit-confirm, a restore opens a window as an `apply`
does, and the response's `commit` field describes it. A deleted file has no
earlier contents to go back to, so restoring one opens no window. The restored
contents are not validated again.

## The commit-confirm flow

A module whose descriptor requests it (anything that can lock an
administrator out — network configuration is the canonical example) does not
finalize an `apply` immediately. Instead:

1. `POST /api/v1/modules/{id}/apply` writes the change and arms a
   commit-confirm window. The response's `commit` field carries the
   `commit_id` to confirm or roll back, the deadline, and how many targets a
   timeout would restore.
2. Before the deadline, the caller either:
   - `POST /api/v1/commits/{id}/confirm` — the change stays, or
   - `POST /api/v1/commits/{id}/rollback` — every write since the commit was
     armed is undone immediately, rather than waiting for the deadline.
3. If neither happens before the deadline, the privileged monitor rolls the
   commit back on its own — a client that vanishes mid-change (the network
   configuration it just broke is the worst case) cannot leave the host
   half-configured forever.

Confirming or rolling back an id that was already settled, or that never
existed, answers `409` rather than `404`: the id is not malformed or
unregistered, the commit it named has simply already been decided one way or
the other.

## Update status

`GET /api/v1/system/update` reports what the update policy says about this
build, read-only. It makes no network request: the confined worker has no
network (ADR-015). It serves the stamp `<state_root>/update/check.json`,
which `detent update --check` (run as root, for example from a timer) writes. The
answer is `update_available`, `current`, `tag`, `published` and `security`
(the `UpdateReport` schema the console's dashboard shows). `current` is the
running version, not the one in the stamp, and `update_available` stays
`true` only while the stamp's tag is newer than the running version and not
in the bad-release list, so a stamp older than an install does not offer the
installed release. A release held by the policy (too young, rolled back) is
`update_available: false`, never an error. With no stamp the answer is `404`
with `message_id: "web-update-not-checked"`: the check has not run on this
host yet (run `detent update --check` as root, or schedule it).

`POST /api/v1/system/update` starts installing the named release in the background. It takes a `write`-scoped, CSRF-checked `{"version": ...}` body (`UpdateApplyRequest`, `deny_unknown_fields`), authorizes against `Operation::UpdateApply` (`detent-web/src/authz.rs`), executes through the operations engine, and writes one audit record on success *and* on refusal (PLAN §2.5). The engine sends `Request::StartUpdate { tag }` (`crates/detent-platform/src/privsep/proto.rs`); the monitor refuses a tag that is not a newer `v`-semver release tag and asks the runner, which runs `systemd-run --unit=detent-update --collect <installed detent> update --tag <tag>`. That transient unit, outside `detent.service`, runs the CLI updater: download, Sigstore verification, self-test, swap (the previous binary stays at `<binary>.prev`), service restart, `/healthz`, and rollback when the restarted service is not healthy. The answer is `202` with `{"version": ...}` (`UpdateStartedView`) as soon as the unit runs; it says nothing about the outcome, which the running version shows afterwards (the unit's log is in the journal: `journalctl -u detent-update`). `409` (`ops-update-running`) while the unit is there; `500` (`ops-unsupported`) on a host without systemd. `GET /api/v1/system/update` installs nothing, ever.

## Certificate renewal

`POST /api/v1/system/cert/renew` asks the ACME client to renew the served
certificate now, also when it is not due. It takes no body, needs `write`
scope (CSRF-checked for a cookie session), and authorizes against
`Operation::CertRenew`. The operations engine does not answer that operation;
the web front end sends `RenewNow` to the acme process (ADR-015) and answers
`202` with `{"requested": true}`. `202` means that the request was sent, not
that a certificate was issued: `GET /api/v1/system/cert` shows the new
certificate once the worker installs it. Without an acme process
(`tls.bootstrap` is not `acme`) the answer is `409`
`web-cert-renew-not-acme`; when the request does not reach the acme process
(it stopped), `503` `web-cert-renew-unavailable`. Each answer after
authorization writes one `cert_renew_requested` record to the auth log
(`detent-auth.jsonl`); a refusal for scope writes `scope_denied`. The MCP tool
`cert_renew` reaches the same endpoint through `detent mcp` (see "MCP
surface").

`detent cert renew` sends this same request with a bearer token (from
`--token-file` or `DETENT_TOKEN`; mint one with `detent token create <name>
--write`). It trusts only the certificate the server serves, read from
`tls.cert_dir`, or with `--url` a `--ca-file`; verification cannot be turned
off. It gets the same scope check, audit record and one-forced-order-per-hour
limit as the console's button.

## Design notes

- `GET /api/v1/openapi.json` **needs a credential**, like everything else under
  `/api/v1`. It is a map of the whole surface — every path, parameter and body
  shape — and nothing needs it before sign-in: the console's typed client is
  generated from the checked-in copy at build time, never fetched at runtime.
  `/healthz` is the only route in the document that stays open, because a
  liveness probe has no credential to present and its body is a constant.
- Every response body names a schema, so a typed client can be generated from
  `openapi.json`. The types come from `detent-core`, `detent-ops` and
  `detent-platform`, which PLAN §2.1 keeps front-end agnostic: each of those
  crates carries an **optional, off-by-default `openapi` feature** that adds
  `utoipa::ToSchema` to the types that reach a response body.
- **Nothing about the document is compiled into a release build.** That feature
  — and `utoipa` itself — are `detent-web` **dev-dependencies**, and every
  `#[utoipa::path]` and `ToSchema` derive is `#[cfg_attr(test, ...)]`. The
  document is generated by the test suite; at run time
  `GET /api/v1/openapi.json` serves an `include_str!` of the checked-in file.
  This is sound because a test already fails if that file and the document this
  build would generate differ by a byte, so the constant cannot go stale. It is
  worth about 280 KiB of binary: utoipa's runtime schema builders are never
  compiled, rather than compiled and then stripped, and `utoipa` does not appear
  in the release dependency graph at all.
- The one exception is `GET /api/v1/openapi.json`, described as a plain
  object: it returns this document, and naming its schema would mean carrying
  a copy of the OpenAPI meta-schema.

## MCP surface

The optional `mcp` feature ships an `rmcp` server (`crates/detent-mcp`)
that exposes every `Operation` variant as one tool (`list_modules`,
`get_module`, `validate`, `plan`, `apply`, `confirm_commit`,
`rollback_commit`, `list_backups`, `restore`, `service_status`,
`service_action`, `host_profile`, `audit_query`, `update_status`,
`cert_status`, `cert_renew`, `update_apply`). Tool inputs mirror the REST
request shapes above (`model`, `expected_hash` as 64 lowercase hex,
`service_action`, `confirm_secs`, `commit_id`, `backup_id`, `audit_query`,
`version`), so the JSON Schema an MCP client sees is the same JSON Schema
a REST client sees; `Operation` is the shared truth and nothing here
redeclares it. Auth is API-token only (`DETENT_MCP_TOKEN`), checked on
every tool call alongside the same policy the REST layer enforces; a
server built without a verifier fails closed. The server is
transport-agnostic (stdio or streamable HTTP); the default build excludes
it entirely (no `rmcp` in the graph).

`detent mcp` (behind the `mcp` feature, which implies `web` for the shared
`TokenStore`/`ScopedAuthz`) serves it. The token is read once at startup
from `DETENT_MCP_TOKEN` — minted via `detent token create`, resolved
against the same `tokens.json` the REST API reads, so revocation and
expiry apply — and rotation is a process restart. The default transport is
stdio (local clients spawn the binary); `--transport http` binds
streamable HTTP on `127.0.0.1:3334` unless `--bind` overrides, with an
axum bearer gate returning 401 before MCP runs. A missing or unknown
token, or an unreadable store, refuses startup with exit 1 before
anything listens. `--dryrun` reports the resolved shape and starts
nothing.

`cert_status` and `cert_renew` are answered by a hook that `detent mcp`
installs in its engine (`CertFrontEnd`, `detent-ops`); the engine
authorizes and audits first, so a caller without `write` scope never reaches
it (`cert_renew` writes `started` and then `ok` or `error` with the failure's
message id; `cert_status` writes nothing). `cert_status` reads the
certificate from `tls.cert_dir` in `detent.toml`, like `detent cert status`,
and answers the fields of `GET /api/v1/system/cert` under a `cert_status` key.
`cert_renew` sends `POST /api/v1/system/cert/renew` to the running `serve`
over TLS 1.3, pinned to the served certificate, with the MCP bearer token as
`Authorization: Bearer`; the server checks the `write` scope again and keeps
its one-forced-order-per-hour limit. It answers `cert_renew_requested` for
`202`, and a tool error that names the address for a refusal or an
unreachable server. The message id tells the cases apart
(`cli-cert-renew-token-refused`, `cli-cert-renew-not-acme`,
`cli-cert-renew-server-error`, `cli-cert-renew-unreachable`,
`cli-cert-missing`, `cli-cert-unreadable`, `cli-config-load-failed`). The
token stays in zeroizing memory and appears in no answer, error or log line.
`detent mcp` must run as a user that can read `tls.cert_dir` (the `detent`
service user, or root for stdio). Without the `web` feature no hook is
installed and both tools answer `ops-unsupported`.

## OpenAPI <-> MCP schema parity

Three tests pin the two surfaces together so neither drifts silently:
`the_merged_table_registers_every_endpoint_and_no_get_mutates`
(`crates/detent-web/src/api/mod.rs`) asserts the REST route table holds
all 18 routes, `every_operation_has_a_tool`
(`crates/detent-mcp/src/mcp.rs`) asserts the MCP router holds all 17
tools, one per `Operation` variant, and `tool_schemas_match_rest_shapes`
(same file) compares each tool's input schema live against the checked-in
`docs/openapi.json` — path params plus body/query fields flattened,
required included, `$ref`s resolved — plus the `ApiServiceCommand` enum
spellings. Freshness of that document is forced by detent-web's
`the_checked_in_document_matches_what_this_build_generates`, so a
REST-side addition, rename, or optionality flip regenerates the document
and fails the parity test with no table to keep fresh. A new `Operation`
must add both a route and a tool or one of the three fails. One pinned
exception: the commit tools rename REST's path `id` to MCP's
`commit_id`. `cert_renew` pairs with `POST /api/v1/system/cert/renew`
(`renew_cert`); both take no input.
