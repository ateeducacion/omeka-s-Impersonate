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
- Rotates the session ID when impersonation starts and ends, and re-checks the
  impersonation on every request.
- Settings: choose the minimum role that can impersonate (default: Global Administrator) and optionally trust reverse proxies.

## Security model

- **POST + CSRF only.** Every identity change goes through `ImpersonationController` with
  `POST` and a distinct CSRF token for starting and ending. The former
  `?login_as=<id>` GET shortcut was removed; other HTTP methods receive `405`
  with `Allow: POST`.
- **Fail-closed roles.** Roles not known to the module cannot start or be
  impersonated. A missing, empty, non-string or unknown configured minimum role
  falls back to `global_admin`. Who may impersonate is decided only by role
  rank against the configured minimum; ACL grants do not widen it (Omeka grants
  `site_admin` a blanket allow), and roles below the minimum are explicitly
  denied the start action. Deactivated users cannot be impersonated.
- **Revalidated on every request.** Before Omeka's controller ACL check, each
  session-authenticated request (admin, public site and `api-local`) re-checks
  that both accounts still exist and are active, both roles are known, the
  original account still meets the configured minimum role and still strictly
  outranks the impersonated one, and the signed-in user is still the
  impersonated user recorded in the session. If any of these fails, the
  impersonation is terminated: its state is cleared, the user is signed out and
  the session ID rotates; admin requests are redirected to the login page,
  public requests continue as a visitor. The original administrator is never
  restored on this path. Key-authenticated API requests (`/api` with
  `key_identity`/`key_credential`) use a separate, non-persistent identity and
  are not affected.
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

  Enable `logger.log` in `config/local.config.php` to persist them (by default
  in `logs/application.log`). Successful starts and ends are logged at `NOTICE`,
  which Omeka's default priority keeps; rejections at `WARN`, restoration
  failures at `ERR`. Events: `impersonation.start`, `.end`, `.start_denied`
  (including requests Omeka's ACL rejects before the controller runs),
  `.start_failed`, `.nested_attempt`, `.end_denied`, `.restore_failed`,
  `.terminated` and `.csrf_rejected`. Only allow-listed fields are written:
  tokens, session IDs, passwords, cookies, authorization headers and request
  payloads never are. A logger that fails to build or write never blocks an
  identity change.
- **Client IP trust.** `REMOTE_ADDR` is always the default. `X-Forwarded-For` is
  only read when the direct peer matches the configured trusted proxy list. The
  whole header must be a list of valid IP addresses, otherwise it is ignored; it
  is then read right to left and the first address that is not a trusted proxy
  is the client.

## Authentication flows

- **Omeka's login form** clears any impersonation state (`user.login`).
- **Logout** destroys the session, and with it the impersonation state.
- **Session expiry** discards the state together with the session.
- **Account deactivation** of either account ends the impersonation on the next
  request; a later sign-in as the same account starts an independent session
  with no way back to the administrator.
- **Other authentication modules (SSO, LDAP, CAS…)** are not guaranteed to be
  compatible. Leftover state is discarded as soon as a request arrives without
  an identity or with a different one, but a module that writes a new identity
  into the session without triggering Omeka's `user.login` event should call
  `Impersonate\Service\ImpersonationService::discardImpersonationState()` when it
  signs someone in.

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

## Playground demo data

The bundled [`blueprint.json`](./blueprint.json) is prepared for browser-based testing in [Omeka S Playground](https://ateeducacion.github.io/omeka-s-playground/):

- It logs in as `admin@example.com` / `password`.
- It opens directly on `/admin/user`, where the impersonation links are visible.
- It creates additional users for the role ladder used by the module: `siteadmin`, `editor`, `author`, `reviewer`, and `researcher`.
- It adds a small public collection with sample items reused from the playground assets so the impersonated session has content to browse.

## Permissions & compatibility

- The start route is allowed for the configured minimum role and above and
  denied to the roles below it; the end route is allowed for any role so an
  impersonated user can always return.
- Omeka S 4.x and PHP 8.3, 8.4 and 8.5.

## Local Development with Docker

This repository includes a **Makefile** and a `docker-compose.yml` for quick local development using [erseco/alpine-omeka-s](https://github.com/erseco/alpine-omeka-s).

### Quick start

```bash
make up
```

Then open [http://localhost:8080](http://localhost:8080).

### Preconfigured users

The environment automatically creates several users with different roles:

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
* `make test-integration` – Run the integration tests inside the running stack

Run `make help` for a full list.

## Integration tests

`test/Integration` runs against a real Omeka S installation with this module
enabled: it boots Omeka, uses its database, session save handler and logger, and
drives its web server over HTTP with separate sessions. It changes accounts and
settings during the tests and restores them afterwards, so use a disposable
installation such as the docker-compose stack. Enable Omeka's log first:

```bash
make upd
docker compose exec omekas sh -c \
  'printf "<?php return [\"logger\" => [\"log\" => true]];\n" > config/local.config.php'
make test-integration
```

`OMEKA_ROOT` (default `/var/www/html`) and `OMEKA_URL` (default
`http://localhost:8080`, as seen from inside the container) can be overridden.

## Coverage

Run `make test-coverage` with PCOV or Xdebug enabled to measure `Module.php` and all
PHP files under `src/`. The target writes `coverage.xml` and fails below 90% line
coverage. CI uploads the report to Codecov using OIDC; project and patch coverage
targets are both 90%.
