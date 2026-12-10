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
- PHP 8.2+

> Omeka S checks `omeka_version_constraint` when it discovers a module, but it does
> not check the module's PHP requirement when installing from a ZIP. Upgrade PHP
> before installing or activating this module.

## What it does

- Adds a quick “switch to” link next to usernames on Admin → Users (and an icon in row actions).
- Supports a GET shortcut on any admin URL: append `?login_as=<userId>`.
- Shows a sticky banner at the very top with a “Return to admin” link.
- Blocks self‑impersonation and only allows switching to strictly lower roles.
- Settings: choose the minimum role that can impersonate (default: Global Administrator).

## Install

1. Copy to `omeka-s/modules/Impersonate` (directory name must be `Impersonate`).
2. In Omeka S, go to Modules → Impersonate → Install.

## Settings

- Minimum role that can impersonate: users with this role or higher can impersonate lower roles.

## Usage

- From Admin → Users, click “· switch to” next to a user (non‑admin roles only).
- Or use `/admin/anything?login_as=<id>` to switch directly.
- A banner appears at the very top; click “Return to admin” to revert.

## Playground demo data

The bundled [`blueprint.json`](./blueprint.json) is prepared for browser-based testing in [Omeka S Playground](https://ateeducacion.github.io/omeka-s-playground/):

- It logs in as `admin@example.com` / `password`.
- It opens directly on `/admin/user`, where the impersonation links are visible.
- It creates additional users for the role ladder used by the module: `siteadmin`, `editor`, `author`, `reviewer`, and `researcher`.
- It adds a small public collection with sample items reused from the playground assets so the impersonated session has content to browse.

## Permissions & compatibility

- Registers resource `impersonate` with privilege `manage_impersonation`.
- Default allowed role: `global_admin` (configurable via Settings above).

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
