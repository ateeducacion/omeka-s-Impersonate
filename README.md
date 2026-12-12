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

- Adds a quick “switch to” control next to usernames on Admin → Users (and an “Impersonate” action in row actions). Both submit a POST form protected by a CSRF token.
- Shows a sticky banner at the very top with a POST “Return to admin” control on every page while impersonating.
- Blocks self‑impersonation, unknown roles, and switching to equal or higher roles.
- Regenerates the session ID when impersonation starts and ends.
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
- **Authoritative restoration.** The original administrator is looked up by user
  id in the database, never restored from a role string stored in the session.
  If the original account was deleted or deactivated, the impersonation session
  is discarded and the user must sign in again. Ending only works while the
  signed-in user is the impersonated user recorded in the session; leftover
  state from another identity is discarded instead, and every login clears it.
- **Nested sessions are rejected.** A rejected attempt leaves the authenticated
  identity and both original/impersonated session records untouched.
- **Audit logging.** Structured events are sent to Omeka's PSR-3 logger
  (`Omeka\PsrLogger`) and end up in Omeka's application log (by default
  `logs/application.log`; enable `logger.log` in Omeka's configuration to persist
  them). Events include start, end, authorization failures, nested attempts,
  restoration failures and rejected CSRF requests. Tokens, session IDs,
  passwords, cookies, authorization headers and request payloads are never
  logged.
- **Client IP trust.** `REMOTE_ADDR` is always the default. `X-Forwarded-For` is
  only read when the direct peer matches the configured trusted proxy list.

## Install

1. Copy to `omeka-s/modules/Impersonate` (directory name must be `Impersonate`).
2. In Omeka S, go to Modules → Impersonate → Install.

## Settings

- **Minimum role that can impersonate:** users with this role or higher can impersonate lower roles.
- **Trusted reverse proxies:** comma-separated IPv4/IPv6 addresses or CIDR ranges.
  Leave empty (the default) unless the site runs behind a reverse proxy you
  control. Forwarded headers are ignored from untrusted peers.

## Usage

- From Admin → Users, click “· switch to” next to a user or use the
  “Impersonate” action. Both post securely with a CSRF token.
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

Run `make help` for a full list.

## Coverage

Run `make test-coverage` with PCOV or Xdebug enabled to measure `Module.php` and all
PHP files under `src/`. The target writes `coverage.xml` and fails below 90% line
coverage. CI uploads the report to Codecov using OIDC; project and patch coverage
targets are both 90%.
