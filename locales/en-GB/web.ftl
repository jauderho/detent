# needs-review: machine-drafted en-GB translation; not yet checked by a native speaker.
## detent web admin UI — en-GB
## Source of truth for every user-facing string in web/src. IDs referenced via
## <Localized id="…"> or l10n.getString("…"). Keep alphabetised by section.

## Status bar
status-brand = detent
status-online = system online
status-clock-label = utc
status-mode-label = mode
theme-toggle-aria = toggle light and dark mode
theme-toggle-title = toggle light / dark
status-skip-link = skip to content
status-locale-aria = interface language

## catfu component layer
## Chrome the shared components render themselves. Content strings (field
## captions, table headers, banner copy) are supplied by the calling page.
component-countdown-remaining = time remaining
component-field-info = more information
component-modal-close = close
component-switch-off = off
component-switch-on = on
component-table-empty = no records
component-table-region = data table

## API failures
## docs/API.md: every failure is `{ code, message_id }`, and `message_id` is a
## Fluent id. src/api/messages.ts resolves it here; an id this build does not
## know falls back to `api-error-unknown`, so an id is never rendered raw.
##
## The first three are the console's own — a failure that never reached a
## server has no `message_id` to resolve. The rest mirror the ids the server
## sends, argument-free: locales/en-US/core.ftl interpolates `{$path}`,
## `{$reason}` and friends, and the API deliberately sends none of them.
api-error-network = the console could not reach this host.
api-error-malformed = this host sent an answer the console could not read.
api-error-unknown = this host reported a failure the console has no description for.
core-edit-index-out-of-range = internal error: an edit addressed a line outside the file.
core-edit-line-break = a value may not contain a line break or a null byte.
core-edit-unsupported = this edit cannot be expressed in the file's format.
core-model-shape = the supplied configuration does not have the expected shape.
core-model-unrepresentable = this file contains something the editor cannot represent.
core-parse-malformed = this file does not match the format its module expects.
ops-audit-failed = the audit log could not be read.
ops-audit-unavailable = the audit log could not be written, so the operation was refused.
ops-denied = you are not permitted to do that.
ops-hash-conflict = the file changed on disk since it was read; re-read it and try again.
ops-check-failed = the external validator refused the candidate.
ops-invalid-model = that configuration is not valid.
ops-no-service = this module controls no service on this host, so it cannot be restarted.
ops-no-target = this module manages no file on this host.
ops-privsep-failed = the privileged helper refused or could not complete the request.
ops-service-failed = the service action did not complete.
ops-unknown-module = there is no module by that name in this build.
ops-unsupported = that is not supported in this build.
ops-commit-pending = another commit-confirm window is already pending.
ops-update-running = an update is already running; wait for it to finish, then check the running version.
ops-update-tag-invalid = that is not a release version; it must look like v1.2.3.
ops-update-not-newer = that release is not newer than the running version; nothing was started.
ops-no-backup = commit-confirm requires a retained backup; nothing was changed.
ops-arm-failed-restored = commit-confirm could not be armed, so the change was undone; the previous contents are back.
ops-arm-failed-unrestored = commit-confirm could not be armed and the change could NOT be undone; the new contents are still on disk. Restore the previous backup now.
ops-target-missing = the managed file does not exist; create it (install its package or create it by hand), then try again.
web-api-unexpected-outcome = the operation completed but its result could not be rendered.
web-auth-ambiguous-credentials = send either a session cookie or a bearer token, not both.
web-auth-argon2-params = the configured argon2 parameters are not usable.
web-auth-busy = too many sign-ins are in progress; wait a moment and try again.
web-auth-csrf-rejected = this request did not pass its cross-site checks; reload the page and try again.
web-auth-entropy-unavailable = the system random number generator failed, so no credential could be issued.
web-auth-hash-failed = the password could not be hashed.
web-auth-invalid-credentials = the user name, password or code was not correct.
web-auth-password-change-required = change your password before doing anything else.
web-auth-step-up-required = enter your password again to do this.
web-auth-password-too-long = a password may have at most 128 characters.
web-auth-password-too-short = a password must have at least 12 characters.
web-auth-password-unchanged = the new password must differ from the current one.
web-auth-rate-limited = too many attempts; wait a moment and try again.
web-auth-session-limit = too many sessions are open; wait for one to expire and sign in again.
web-auth-store-malformed = a credential file on this host is not valid.
web-auth-store-unreadable = a credential file on this host could not be read.
web-auth-store-unwritable = a credential file on this host could not be prepared for writing.
web-auth-store-write-failed = a credential file on this host could not be written.
web-auth-token-limit = this host already holds the maximum number of api tokens.
web-auth-token-label-invalid = a token label is 1 to 64 printable characters, with no line break.
web-auth-token-expiry-invalid = a token expiry is a whole number of seconds, at least 1.
web-auth-token-totp-required = this host requires a second factor. sign in with your code before you create an api token.
web-auth-token-unknown = that api token does not exist, is revoked, or has expired.
web-auth-session-unknown = that session does not exist or has already ended.
web-auth-totp-secret-invalid = that authenticator secret is not valid base32.
web-auth-totp-enrolled = this account already has a second factor. turn it off before you add a new one.
web-auth-totp-not-enrolled = this account has no second factor to turn off.
web-auth-totp-no-pending = no new authenticator is waiting for a code. start again.
web-auth-totp-required = this host requires a second factor, so it cannot be turned off here.
web-auth-unauthenticated = sign in to do that.
web-auth-user-exists = a user by that name already exists.
web-auth-user-name-invalid = that user name is not usable; use 1 to 32 of `a-z`, `0-9`, `.`, `_` or `-`, starting with a letter or a digit.
web-auth-user-unknown = there is no user by that name.
web-cert-renew-not-acme = renewal needs `tls.bootstrap = "acme"` in detent.toml.
web-cert-renew-unavailable = the acme client did not get the renewal request; try again later.
web-denied-scope = this credential does not carry the scope that action needs.
web-engine-busy = too many operations are waiting; retry in a moment.
web-engine-stopped = the operations engine is no longer running; retry once the service is back.
web-update-not-checked = no update check has run on this host yet; run `detent update --check` as root.
web-request-malformed = the request body is not the shape this endpoint expects.
web-request-too-deep = the request body is nested too deeply.

## Sign in
login-title = sign in
login-panel-label = session
login-username-label = user name
login-password-label = password
password-reveal = show password
login-totp-label = authenticator code
login-totp-description = six digits from the authenticator enrolled for this account.
login-totp-reveal = use an authenticator code
login-submit = sign in
login-submitting = signing in
login-retry-after = too many attempts; wait {$seconds} seconds and try again.

## Change password
password-change-title = change your password
password-change-panel-label = password
password-change-intro = this account must set a new password before it can do anything else.
password-change-current-label = current password
password-change-new-label = new password
password-change-new-description = 12 to 128 characters; any characters are allowed.
password-change-confirm-label = confirm new password
password-change-mismatch = the two new passwords are not the same.
password-change-submit = change password
password-change-submitting = changing password

## Sign-in notices
notices-heading = changes since your last sign-in on {$time}:
notices-failed = refused sign-in attempts since then: {$count}
notices-password-changed = password changed
notices-totp-enabled = second factor turned on
notices-totp-disabled = second factor turned off
notices-token-issued = api token issued
notices-token-revoked = api token revoked
notices-source-cli = command line
notices-source-session = console
notices-item = {$change}, {$time} ({$source})
notices-dismiss = dismiss

## Session and scope
auth-checking = checking this session
auth-sign-out = sign out
scope-gate-read-only = this session carries read access only; it cannot change anything on this host.
scope-gate-signed-out = sign in to change anything on this host.

## Navigation
nav-label = sections
nav-dashboard = dashboard
nav-modules = modules
nav-services = services
nav-backups = backups
nav-audit = audit
nav-certificates = certificates
nav-settings = settings

## Routed pages
page-dashboard-title = dashboard
page-modules-title = modules
page-module-detail-title = module {$module}
page-services-title = services
page-backups-title = backups
page-audit-title = audit log
page-certificates-title = certificates
page-settings-title = settings
page-not-found-title = no such page
page-not-found-body = that address does not name anything in this console.
page-not-found-home = go to the dashboard

## Settings: the second factor (TOTP)
totp-panel-label = second factor
totp-loading = reading the second factor status.
totp-status-off = the second factor is off. sign-in asks for the password only.
totp-status-on = the second factor is on. each sign-in asks for a code from your authenticator.
totp-required-note = this host requires a second factor, so it cannot be turned off here.
totp-password-label = current password
totp-code-label = authenticator code
totp-code-description = six digits from your authenticator.
totp-enable-form-label = turn on the second factor
totp-enable-submit = turn on
totp-enable-submitting = checking password
totp-scan-intro = scan this code with your authenticator application, or type the key in by hand. then enter the code it shows.
totp-qr-label = qr code with the new authenticator key
totp-key-label = key
totp-expiry-note = this key waits {$minutes} minutes for a code, and is shown only once.
totp-confirm-form-label = confirm the new key
totp-confirm-submit = confirm
totp-confirm-submitting = confirming
totp-cancel = cancel
totp-disable-form-label = turn off the second factor
totp-disable-submit = turn off
totp-disable-submitting = turning off
totp-enabled-notice = the second factor is on. sign in with a code next time.
totp-disabled-notice = the second factor is off.

## Settings: active sessions
sessions-panel-label = active sessions
sessions-intro = every browser signed in to this account. end any you do not recognise.
sessions-loading = reading the active sessions.
sessions-caption = sessions of this account
sessions-col-created = signed in
sessions-col-last-seen = last active
sessions-col-expires = expires in
sessions-col-totp = second factor
sessions-col-actions = actions
sessions-expires-minutes = {$minutes} min
sessions-totp-yes = yes
sessions-totp-no = no
sessions-current = this session
sessions-end = end
sessions-end-label = end the session signed in on {$time}
sessions-end-others = end all other sessions
sessions-confirm-one-title = end this session?
sessions-confirm-one-body = the browser signed in on {$time} is signed out at once.
sessions-confirm-others-title = end all other sessions?
sessions-confirm-others-body = every other browser signed in to this account is signed out at once. this session stays.
sessions-confirm-cancel = cancel
sessions-ended-one = the session is ended.
sessions-ended-others = other sessions ended: {$count}

## Settings: API tokens
tokens-panel-label = api tokens
tokens-intro = a token lets a script use the api without a session. it holds read, or read and write.
tokens-loading = reading the api tokens.
tokens-caption = api tokens on this host
tokens-empty = no api tokens yet.
tokens-col-label = label
tokens-col-scope = scope
tokens-col-created = created
tokens-col-expires = expires
tokens-col-actions = actions
tokens-scope-read = read
tokens-scope-write = read and write
tokens-expires-never = never
tokens-expired = expired
tokens-revoke = revoke
tokens-revoke-label = revoke the token {$label}
tokens-create-form-label = create an api token
tokens-label-label = label
tokens-label-description = 1 to 64 printable characters.
tokens-scope-label = scope
tokens-expiry-label = expires after (days)
tokens-expiry-description = leave empty for a token that does not expire.
tokens-create-submit = create token
tokens-create-submitting = creating
tokens-secret-region = new api token
tokens-secret-label = token {$label}
tokens-secret-note = shown once. copy it now: the host keeps only a hash and cannot show it again.
tokens-secret-copy = copy
tokens-secret-copied = copied.
tokens-secret-done = done
tokens-revoked-notice = the token is revoked.
tokens-confirm-title = revoke this token?
tokens-confirm-body = the token {$label} stops working at once.
tokens-confirm-cancel = cancel

## Step-up: the password again before a change to the host
step-up-title = enter your password again
step-up-intro = this change needs your password again. it is not asked again for five minutes.
step-up-form-label = confirm your password
step-up-submit = confirm
step-up-submitting = checking
step-up-cancel = cancel

## Pending commit
pending-commit-message = a configuration change is waiting to be confirmed; it rolls back on its own when this window closes.
pending-commit-countdown-label = time left to confirm
pending-commit-confirm = confirm change
pending-commit-confirming = confirming…

## Shared page states
## Every section is a query away from its data, so loading, failure and "this
## host has none of these" are shared rather than re-worded per page.
state-loading = loading
state-unknown = unknown
value-no = no
value-yes = yes

## Dashboard
dashboard-host-panel = host
dashboard-host-hostname = host name
dashboard-host-os = operating system
dashboard-host-init = init system
dashboard-host-distro = distribution
dashboard-host-ram = memory
dashboard-host-network-backend = network backend
dashboard-host-resolver-backend = resolver backend
dashboard-host-notes = detection notes
dashboard-cert-panel = certificate
dashboard-cert-fingerprint = fingerprint
dashboard-cert-expires = expires
dashboard-cert-lifetime-used = lifetime used
dashboard-cert-expired = expired; replace this certificate.
dashboard-cert-expiring-soon = expires within 30 days; plan renewal.
dashboard-cert-half = half the certificate lifetime is used; renewal is scheduled.
dashboard-cert-quarter = three quarters of the certificate lifetime is used; renew soon.
cert-renew-panel = renewal
cert-renew-now = renew now
cert-renew-requested = renewal requested. The new certificate is installed when the CA issues it.
dashboard-modules-panel = modules
dashboard-modules-count = {$count ->
    [one] one module is compiled into this build.
   *[other] {$count} modules are compiled into this build.
}
dashboard-audit-panel = recent activity
dashboard-view-all = view all
dashboard-update-panel = update
dashboard-update-current = running version
dashboard-update-published = published
dashboard-update-up-to-date = no newer release is offered for this build.
dashboard-update-available = release {$tag} is available for this build.
dashboard-update-security = this release is flagged as a security update; it bypasses the age gate.
dashboard-update-install = install {$tag}
dashboard-update-confirm-title = install this update?
dashboard-update-confirm-body = this starts installing {$tag} in the background. if it installs, the detent service restarts and the page may disconnect and reconnect; if the restarted service is not healthy, the update rolls back.
dashboard-update-confirm-action = install
dashboard-update-confirm-cancel = cancel
dashboard-update-started = the update to {$version} started in the background. the service restarts if it installs and rolls back if it is not healthy; the running version shows the result.

## Modules
modules-panel-label = installed modules
modules-col-module = module
modules-col-targets = files
modules-col-services = services
modules-col-commit-confirm = commit-confirm
modules-commit-confirm-required = required
modules-commit-confirm-not-required = not required
modules-empty = this build has no modules compiled into it.
modules-none = none

## One module
module-about-panel = module
module-configuration-panel = configuration
module-upstream-label = tracks upstream
module-targets-label = files
module-services-label = services
module-current-hash-label = digest on disk
module-security-notes-label = security notes
module-model-missing = this module's file does not exist on this host yet. the form below starts from the module's own defaults, and applying it creates the file.
module-action-validate = validate
module-action-plan = plan
module-action-apply = apply
module-action-discard = discard edits
module-busy = working
module-validate-clean = this configuration passed every check this host runs.
module-plan-title = planned change
module-plan-no-change = this configuration matches what is already on disk; there is nothing to apply.
module-plan-diff-label = diff
module-plan-checks-label = upstream checks
module-plan-check-passed = passed
module-plan-check-failed = failed
module-plan-check-exit = exit {$code}
module-plan-services-label = services this would affect
module-plan-apply = apply this change
module-apply-title = apply this change?
module-apply-body = this writes {$path} on this host. the current contents are backed up first.
module-apply-commit-confirm = this module can lock an administrator out, so the change arms a commit-confirm window: it rolls back on its own unless you confirm it before the deadline.
module-apply-service-label = afterwards
module-apply-service-none = leave the service alone
module-apply-cancel = cancel
module-applied = the change was written to {$path}.
module-applied-created = {$path} did not exist and was created.
module-mounts-off = new fstab entries were not mounted ([mounts] activate_new_entries is off); they take effect at the next boot or mount.
module-mounts-error = no mount unit was started: {$reason}
module-mounts-none = there is no new fstab entry to mount.
module-mounts-units = mount units of the new fstab entries:
module-mount-state-mounted = mounted
module-mount-state-already-mounted = already mounted
module-mount-state-pending = still mounting
module-mount-state-failed = failed
module-mount-state-protected = refused: protected path
module-mount-state-stopped = unmounted
module-cancel = cancel

## Services
services-panel-label = services
services-col-module = module
services-col-unit = unit
services-col-state = state
services-col-enabled = at boot
services-col-since = since
services-col-actions = actions
services-state-active = active
services-state-inactive = inactive
services-state-failed = failed
services-state-activating = starting
services-state-deactivating = stopping
services-state-unknown = unknown
services-action-restart = restart
services-action-reload = reload
services-action-start = start
services-action-stop = stop
services-acted = {$unit}: {$detail}
services-empty = no module in this build controls a service on this host.
services-confirm-title = {$action} {$unit}?
services-confirm-body = this acts on the running service immediately.
services-confirm-cancel = cancel

## Backups
backups-col-name = backup
backups-col-created = taken
backups-col-size = size
backups-col-digest = digest
backups-col-actions = actions
backups-action-restore = restore
backups-confirm-title = restore this backup?
backups-confirm-body = this replaces {$target} with the retained copy. the current contents are backed up first.
backups-confirm-cancel = cancel
backups-restored = the backup was restored.
backups-empty = nothing has been backed up for this module yet.
backups-module-panel = {$module} backups

## Audit log
audit-panel-label = audit log
audit-col-when = when
audit-col-who = caller
audit-col-how = credential
audit-col-op = operation
audit-col-module = module
audit-col-result = result
audit-filter-module-label = module
audit-filter-who-label = caller
audit-filter-limit-label = rows
audit-filter-apply = filter
audit-filter-clear = clear
audit-empty = nothing has been recorded on this host yet.
audit-result-ok = ok
audit-result-denied = denied
audit-result-error = failed
audit-identity-local-user = local user
audit-identity-session = session
audit-identity-token = api token
audit-op-list-modules = list modules
audit-op-get-module = read module
audit-op-validate = validate
audit-op-plan = plan
audit-op-apply = apply
audit-op-confirm-commit = confirm commit
audit-op-rollback-commit = roll back commit
audit-op-list-backups = list backups
audit-op-restore = restore backup
audit-op-service-status = read service status
audit-op-service-action = act on service
audit-op-host-profile = read host profile
audit-op-audit-query = read audit log
audit-op-cert-status = read certificate status
audit-op-update-status = read update status
audit-op-cert-renew = renew certificate
audit-op-update-apply = install update
## Schema-driven module forms
## Chrome the form engine (web/src/forms) renders around a module's schema.
## Field captions come from the schema's own property names, and a field's
## tooltip and recommendation are Fluent ids in the *module's* locale file, not
## here — a missing one degrades to no tooltip and is never rendered raw.
forms-advanced-toggle = advanced
forms-badge-security-high = high security impact
forms-badge-deprecated = deprecated in {$version}
forms-diagnostic-at-field = {$field}: {$message}
forms-diagnostic-unknown = this host reported a check result this build has no description for ({$id}).
forms-item-add-caption = add
forms-item-move-down-caption = down
forms-item-move-up-caption = up
forms-item-remove-caption = remove
forms-list-empty = nothing here yet.
forms-option-none = none
forms-row-add = add a row to {$field}
forms-row-label = row {$index}
forms-row-move-down = down: {$field} row {$index}
forms-row-move-up = up: {$field} row {$index}
forms-row-remove = remove {$field} row {$index}
forms-tag-add = add an item to {$field}
forms-tag-item = {$field} item {$index}
forms-tag-move-down = down: {$field} item {$index}
forms-tag-move-up = up: {$field} item {$index}
forms-tag-remove = remove {$field} item {$index}
forms-unsupported-note = this build cannot edit this value. it is shown as stored and is left unchanged.
forms-version-unsupported = needs {$service} {$since}, installed {$installed}

## Form validation
## Mirrors the schema constraints for immediate feedback. The server is the
## authority: a clean pass here is not a promise that apply will succeed.
forms-error-enum = choose one of the listed values.
forms-error-format-ip = this is not a valid ip address.
forms-error-integer = use a whole number.
forms-error-max-length = use at most {$max} characters.
forms-error-maximum = use {$max} or less.
forms-error-min-length = use at least {$min} characters.
forms-error-minimum = use {$min} or more.
forms-error-pattern = this value does not match the form this field accepts.
forms-error-required = this field is required.
forms-error-type = this value is not the kind of value this field holds.
