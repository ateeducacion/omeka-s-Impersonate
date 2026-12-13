# Impersonate for Omeka S

[![codecov](https://codecov.io/gh/ateeducacion/omeka-s-Impersonate/branch/main/graph/badge.svg)](https://codecov.io/gh/ateeducacion/omeka-s-Impersonate)

<a href="https://ateeducacion.github.io/omeka-s-playground/?blueprint=https%3A%2F%2Fraw.githubusercontent.com%2Fateeducacion%2Fomeka-s-Impersonate%2Frefs%2Fheads%2Fmain%2Fblueprint.json">
  <img src="https://raw.githubusercontent.com/ateeducacion/omeka-s-Impersonate/refs/heads/main/.github/assets/playground-preview-button.svg" alt="Try Impersonate in your browser" width="224">
</a><br>
<small><a href="https://ateeducacion.github.io/omeka-s-playground/?blueprint=https%3A%2F%2Fraw.githubusercontent.com%2Fateeducacion%2Fomeka-s-Impersonate%2Frefs%2Fheads%2Fmain%2Fblueprint.json">Try in your browser</a></small>

![Screenshot of the Impersonate module](https://raw.githubusercontent.com/ateeducacion/omeka-s-Impersonate/refs/heads/main/.github/assets/screenshot.png)

Impersonate lets trusted staff sign in as another user to reproduce issues or provide support, then return to their own account safely.

## Requirements

- Omeka S 4.x
- PHP 8.3+

> Omeka S checks `omeka_version_constraint` when it discovers a module, but it does
> not check the module's PHP requirement when installing from a ZIP. Upgrade PHP
> before installing or activating this module.

## What it does

- Adds an “Impersonate this user” action to the row actions on Admin → Users.
  It is rendered by the server only for users you may impersonate, and submits
  a POST form protected by a CSRF token.
- Shows a sticky banner at the very top with a POST “Return to admin” control on every page while impersonating.
- Blocks self‑impersonation, unknown roles, inactive users, and switching to equal or higher roles.
- Supports roles added by other modules (such as IsolatedSites' Site Editor):
  only a Global Administrator can impersonate them.
- Rotates the session ID when impersonation starts and ends, and re-checks the
  impersonation on every request.
- Settings: choose the minimum role that can impersonate (default: Global Administrator) and optionally trust reverse proxies.

## Security model

- **POST + CSRF only.** Every identity change goes through `ImpersonationController` with
  `POST` and a distinct CSRF token for starting and ending. The former
  `?login_as=<id>` GET shortcut was removed; other HTTP methods receive `405`
  with `Allow: POST`.
- **Fail-closed roles.** Only Omeka's own roles (researcher to global_admin, and
  super) can start an impersonation. A role another module registers in Omeka's
  ACL (IsolatedSites' `site_editor`, for example) cannot be ranked against them,
  because inheriting from `editor` does not bound what it may do: only
  `global_admin` and `super` can impersonate it. Global administrators are not
  guaranteed every permission, since Omeka and other modules can deny them
  specific operations. Allowing them to impersonate such roles is a policy
  choice, not a guarantee that the impersonation never widens what the
  administrator can do. A role that is neither Omeka's nor registered in the
  ACL (unknown, removed or misspelled) can never be impersonated. A missing, empty, non-string or unknown configured minimum role
  falls back to `global_admin`. Who may impersonate is decided only by role
  rank against the configured minimum; ACL grants do not widen it (Omeka grants
  `site_admin` a blanket allow), and roles below the minimum are explicitly
  denied the start action. Deactivated users cannot be impersonated.
- **Revalidated on every request.** Before Omeka's controller ACL check, each
  session-authenticated request (admin, public site and `api-local`) re-checks
  that both accounts still exist and are active, the original role is one of
  Omeka's and the impersonated role is Omeka's or still registered in the ACL
  (deactivating the module that adds a role ends impersonations of it), the
  original account still meets the configured minimum role and still strictly
  outranks the impersonated one (only `global_admin` and `super` outrank a role
  added by another module), the signed-in user is still the impersonated
  user recorded in the session, and the session is still the one the
  impersonation was started in. If any of these fails, or the check itself
  cannot run (for example a database error), the impersonation is terminated:
  its state is cleared, the user is signed out and the session ID rotates; admin
  requests are redirected to the login page, public requests continue as a
  visitor. The original administrator is never restored on this path. If even
  the cleanup fails, the session is destroyed and the request ends with a `500`
  instead of reaching any controller.
- **Session binding.** When an impersonation starts, the module stores a
  SHA-256 fingerprint of the newly rotated session ID next to its state. The
  state is only trusted in a session with that ID: state written before this
  binding existed (sessions from older versions), state copied into another
  session, and state kept across a session ID rotated by anything else (a
  login, another authentication module) is terminated as above, never used to
  restore the administrator. The fingerprint lives only in the session data; it
  and the session ID are never logged.
- **Server-side record of the active impersonation.** Omeka's database session
  handler has no locking, and its write is an upsert: a request still running
  on a session that another request has just rotated or invalidated writes its
  stale copy back and recreates the old session. To keep such a copy from
  being used to return to the administrator, the fingerprint is also stored in
  the original administrator's user settings (`impersonate_active_session`, in
  Omeka's existing `user_setting` table; no migration). Every request requires
  that record, and it is a single-use grant: returning to the administrator
  first deletes it with one conditional SQL statement (matching the
  administrator, the setting and the stored fingerprint), and only the request
  whose statement deleted it goes on. Terminating, a new login and Omeka's
  logout (before Omeka destroys the session) revoke it the same way, and only
  from the session it belongs to. The record is read from the database on
  every check, never from Omeka's per-request settings cache. Omeka's user
  forms and API neither show nor accept it.
  As a consequence, **each administrator account has one active impersonation
  at a time**: starting another one, for example in a second browser, replaces
  the record atomically and ends the previous one on its next request; a late
  revocation from the previous one cannot remove the newer record.
- **Deactivating or uninstalling the module ends every impersonation.** All
  `impersonate_active_session` records (and no other setting) are deleted when
  the module is deactivated or uninstalled, so reactivating it never revives an
  earlier impersonation: those sessions are terminated on their next request.
- **Key-authenticated API requests are independent.** Requests to `/api` with
  `key_identity`/`key_credential` use a separate, non-persistent identity: they
  are neither affected by nor able to start, end or revalidate a browser
  impersonation. Session-authenticated `api-local` requests are revalidated like
  any page.
- **Authoritative restoration.** The original administrator is looked up by user
  id in the database, never restored from a role string stored in the session,
  and only after the same checks pass.
- **Fail-closed transitions.** Laminas' `regenerateId()` does not report
  failures (and Omeka's database save handler makes `session_regenerate_id()`
  fail for a session that has no stored row yet), so the module compares the
  session ID before and after. Start aborts without changes if the ID did not
  change. End writes the administrator only into a rotated session. If writing
  the identity or the session state fails, the user is signed out, and if even
  that fails the whole session is destroyed.
- **Strict session state.** Stored user IDs must be positive native integers,
  and the original and impersonated IDs must differ. Malformed, incomplete or
  mismatched state is never repaired: it is cleared and the user signed out.
- **Nested sessions are rejected.** A rejected attempt leaves the authenticated
  identity and both original/impersonated session records untouched.
- **Audit logging.** Events are sent to Omeka's PSR-3 logger (`Omeka\PsrLogger`).
  Omeka's file log writes only the message, so each message is the event name
  followed by its payload as JSON, for example:

  ```
  2026-12-12T23:33:31+00:00 NOTICE (5): impersonation.start {"event":"impersonation.start","timestamp":"…","operation":"start","outcome":"success","original_admin_id":1,"target_user_id":3,"original_role":"global_admin","current_role":"global_admin","target_role":"editor","ip":"192.0.2.10"}
  ```

  **Persistence depends on Omeka's logging configuration**: Omeka discards log
  messages unless `logger.log` is enabled in `config/local.config.php` (they then
  go to `logs/application.log` by default), and its priority filter decides what
  is kept. Successful starts and ends are logged at `NOTICE`, which Omeka's
  default priority keeps; rejections at `WARN`, restoration failures at `ERR`. Events: `impersonation.start`, `.end`, `.start_denied`
  (including requests Omeka's ACL rejects before the controller runs),
  `.start_failed`, `.nested_attempt`, `.end_denied`, `.restore_failed`,
  `.terminated` (with `"operation":"logout"` when the user logs out while
  impersonating) and `.csrf_rejected`. Only allow-listed fields are written:
  tokens, session IDs, passwords, cookies, authorization headers and request
  payloads never are, and neither are exception messages. Security cleanup
  always runs before the audit write, and the audit context is collected
  best-effort from data already in memory, so neither a failing logger nor a
  failing lookup can stop a sign-out or an identity change.
- **Client IP trust.** `REMOTE_ADDR` is always the default. `X-Forwarded-For` is
  only read when the direct peer matches the configured trusted proxy list. The
  whole header must be a list of valid IP addresses, otherwise it is ignored; it
  is then read right to left and the first address that is not a trusted proxy
  is the client.

## Authentication flows

### Omeka's built-in authentication (supported)

- **Login form:** Omeka rotates the session ID and triggers `user.login`, which
  clears any impersonation state.
- **Logout** destroys the session, and with it the impersonation state.
- **Session expiry** discards the state together with the session.
- **Account deactivation** of either account ends the impersonation on the next
  request; a later sign-in as the same account starts an independent session
  with no way back to the administrator.

### Third-party authentication modules (SSO, LDAP, CAS…)

These are not tested and their compatibility cannot be guaranteed. What the
module does regardless of the provider:

- State is terminated as soon as a request arrives with no identity, with a
  different identity, or under a different session ID (see *Session binding*).
  A provider that rotates the session ID when it signs someone in, as it
  should, is therefore safe even if it does not trigger `user.login`.
- A provider can also discard the state explicitly when it signs someone in:

  ```php
  $services->get(\Impersonate\Service\ImpersonationService::class)
      ->discardImpersonationState();
  ```

A provider that **neither rotates the session ID nor triggers `user.login` nor
calls `discardImpersonationState()`**, and signs the impersonated account itself
in again within the same session, cannot be distinguished from the
impersonation and is not supported: that session could still return to the
administrator. The module does not try to detect arbitrary providers.

## Install

1. Copy to `omeka-s/modules/Impersonate` (directory name must be `Impersonate`).
2. In Omeka S, go to Modules → Impersonate → Install.

## Settings

- **Minimum role that can impersonate:** users with this role or higher can impersonate lower roles.
- **Trusted reverse proxies:** comma-separated IPv4/IPv6 addresses or CIDR ranges.
  Leave empty (the default) unless the site runs behind a reverse proxy you
  control. Forwarded headers are ignored from untrusted peers. Prefixes must be
  plain decimal numbers (1–32 for IPv4, 1–128 for IPv6); anything else, and `/0`
  (which would trust every peer), is dropped when the setting is saved. IPv4
  and IPv6 never match each other, including IPv4-mapped IPv6 addresses.

## Usage

- From Admin → Users, use the “Impersonate this user” action (person icon) in a
  user's row. It posts securely with a CSRF token and is not shown while you are
  already impersonating someone.
- A banner appears at the very top on every page; click “Return to admin” to
  revert. The return form also works when the impersonated role has no access to
  the admin interface.
- `/impersonate/start` and `/impersonate/end` are POST-only admin-flagged
  endpoints, so they keep Omeka's admin authentication and layout.

## Upgrading from 1.x

- The `?login_as=<id>` shortcut and the `/admin/impersonate/*` routes were
  removed. Use the secure controls on Admin → Users, or POST to
  `/impersonate/start` and `/impersonate/end` with the matching CSRF token.
- The return control is now a POST form and is available on every page while
  impersonating, including public pages.
- Existing `impersonate_min_role` settings with an unknown value are treated as
  `global_admin`.
- The `impersonate` ACL resource and its `manage_impersonation` privilege were
  removed: granting it no longer has any effect. Configure the minimum role instead.
- The “switch to” link injected next to user names was replaced by a
  server-rendered row action.
- Trusted proxy entries with a malformed prefix or `/0` are dropped the next
  time the settings are saved, and ignored until then.
- An impersonation now ends, signing the user out, as soon as the accounts or
  the minimum role change so that it would no longer be allowed.
- Impersonations that were active before upgrading have no session binding or
  server-side record, so they end on their next request; the administrator
  signs in again.
- An administrator can only have one active impersonation at a time.
- Deactivating or uninstalling the module ends every active impersonation.
- Logging out while impersonating no longer leaves a way back to the
  administrator in a copy of the session.

## Known limitation: concurrent requests and Omeka's session handler

Omeka S 4.2.1's `Omeka\Session\SaveHandler\Db` neither locks sessions nor
avoids recreating deleted ones. When one request rotates or invalidates a
session (login, logout, the start or end of an impersonation) while another
request on the same session is still running, the slower request writes its
copy back under the old session ID. Reproduced in the integration environment:
after Omeka's own logout, or after an impersonation starts, the old session ID
is signed in as the administrator again. Only someone who holds the old
session cookie can use it.

The module protects what it owns: an impersonation session revived this way
(after a return, a termination or a logout) is terminated, because its
server-side record is gone, and can never return to the administrator. Two
returns sent at the same time on one session restore the administrator at most
once. When a session simply expires, its record stays until that
administrator starts another impersonation or the module is deactivated; it is
useless without the session. Session revival in general needs a fix in Omeka: for example
updating only rows that still exist for sessions that were read from storage,
or locking the row (`SELECT … FOR UPDATE` or `GET_LOCK()`) from read to write.

## Playground demo data

The bundled [`blueprint.json`](./blueprint.json) is prepared for browser-based testing in [Omeka S Playground](https://ateeducacion.github.io/omeka-s-playground/):

- It logs in as `admin@example.com` / `password`.
- It opens directly on `/admin/user`, where the impersonation controls are visible.
- It creates additional users for the role ladder used by the module: `siteadmin`, `editor`, `author`, `reviewer`, and `researcher`.
- It adds a small public collection with sample items reused from the playground assets, plus three more sample items with an image each, so the impersonated session has content to browse. Existing items (matched by title) are not created again.

## Permissions & compatibility

- The start route is allowed for the configured minimum role and above and
  denied to the roles below it; the end route is allowed for any role so an
  impersonated user can always return.
- Omeka S 4.x and PHP 8.3, 8.4 and 8.5.
- A request that Omeka's ACL denies, such as a start attempt below the minimum
  role, receives Omeka's generic error page with HTTP `500`, as every controller
  permission denial does in Omeka S 4.2 (an editor opening `/admin/module` gets
  the same). The module does not change Omeka's behaviour; it audits the denied
  start as `impersonation.start_denied` with reason `acl_denied`.

## Local Development with Docker

This repository includes a **Makefile** and a `docker-compose.yml` for quick local development using [erseco/alpine-omeka-s](https://github.com/erseco/alpine-omeka-s).

### Quick start

```bash
make up
```

Then open [http://localhost:8080](http://localhost:8080).

The stack stores the data in a SQLite file in the `omekas_data` volume, so there is no database service (SQLite support is experimental and for development only). `blueprint.json` is the same file as the Omeka S Playground: on the first start it installs Omeka S from its `install` block (title, locale, timezone, administrator), and on every start it applies the rest (users, this module, the demo site, sample items). To start again from scratch, run `make clean`.

### Preconfigured users

The blueprint creates several users with different roles (the administrator comes from `install.admin`):

| Email                                                   | Role         | Password        |
| ------------------------------------------------------- | ------------ | --------------- |
| [admin@example.com](mailto:admin@example.com)           | global_admin | password        |
| [siteadmin@example.com](mailto:siteadmin@example.com)   | site_admin   | 1234            |
| [editor@example.com](mailto:editor@example.com)         | editor       | 1234            |
| [author@example.com](mailto:author@example.com)         | author       | 1234            |
| [reviewer@example.com](mailto:reviewer@example.com)     | reviewer     | 1234            |
| [researcher@example.com](mailto:researcher@example.com) | researcher   | 1234            |

The **Impersonate module** is automatically enabled, so you can start testing right away.

### Useful Make commands

* `make up` – Start Docker containers in interactive mode
* `make upd` – Start in detached mode (background)
* `make down` – Stop and remove containers
* `make shell` – Open a shell inside the Omeka S container
* `make lint` – Run PHP_CodeSniffer
* `make fix` – Auto-fix coding style issues
* `make package VERSION=1.2.3` – Build a `.zip` release of the module
* `make test` – Run PHPUnit tests
* `make test-integration` – Run the integration tests in a disposable stack
* `make test-e2e` – Run the browser tests in a disposable stack
* `make mutation` – Run Infection mutation testing

Run `make help` for a full list.

## Integration and browser tests

Both run against a **disposable** Omeka S 4.2.1 / PHP 8.4 stack defined by
`test/Integration/docker-compose.yml` (layered on `docker-compose.yml` but on
MariaDB, images pinned by digest). It runs under its own compose project, so it never touches
the development stack. It gets the blueprint users, the demo site, this module
and Omeka logging (a read-only, test-only `local.config.php`; no existing
configuration is overwritten), and is removed with its volumes after every run,
whether the tests pass or fail. Readiness is a health check, not a fixed wait.

From a clean checkout (Docker required):

```bash
composer install
make test-integration                       # PHPUnit, test/Integration
npm ci && npx playwright install chromium   # first time only
make test-e2e                               # Playwright, test/e2e
```

`INTEGRATION_PORT` (default `8081`, bound to `127.0.0.1`) changes the port the
browser tests use. They assert the module's Spanish strings, the locale of the
disposable environment; `E2E_LOCALE=en` expects the English ones instead. `make integration-up` and `make integration-down` start and
remove the stack by hand for debugging; on failure the targets print redacted
container and application logs.

The integration tests boot Omeka, use its database, session save handler and
logger, and drive its web server over HTTP with separate sessions. They refuse
to run unless Omeka's configuration carries the marker of the disposable
environment, and they only change the blueprint fixture users and this
module's settings, putting them back after each test. Sessions they create are
deleted.

## Mutation testing

`make mutation` downloads a pinned, checksum-verified Infection phar into
`build/` (ignored by git) and runs it on `Module.php` and `src/` with the unit
suite (`infection.json5`). It needs PCOV or Xdebug. Reports are written to
`build/infection/`. There is no minimum score yet. In CI it is an optional job
that runs only when the workflow is started manually.

## Coverage

Run `make test-coverage` with PCOV or Xdebug enabled to measure `Module.php` and all
PHP files under `src/`. The target writes `coverage.xml` and fails below 90% line
coverage. CI uploads the report to Codecov using OIDC; project and patch coverage
targets are both 90%.
