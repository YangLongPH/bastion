# Bastion

Bastion is an independent, self-hosted infrastructure access gateway licensed under the **GNU AGPL-3.0**, based on [Teleport](https://github.com/gravitational/teleport) (`v18.11.14`).

> **Disclaimer:** Bastion is an independent fork and is **not** affiliated with, endorsed by, or supported by Gravitational, Inc.

## Additions Over Upstream OSS

- **OIDC Connector (`lib/auth/oidcoss`):** Generic OIDC authentication connector for OSS builds (web UI + `tsh` login via `/webapi/oidc/*`, `claims_to_roles` mapping, and login rules).
- **Access Requests UI & Web API (`lib/web/access_requests_oss.go`):** Per-host access requests, role search/review workflows, and approval UI in OSS builds.
- **Password & xrdp Desktop Access (`lib/srv/desktop/xrdp.go`, `rdp_password.go`):**
  - Linux `xrdp` sessions registered as non-AD desktops using HMAC-SHA256 one-time passwords (`rdp=xrdp`).
  - Static password RDP logon with NLA (`rdp=password`).
  - Per-desktop session recording opt-out (`record=off`).
- **Web UI Enhancements:** Label filter menus persisted in URL query parameters and active session badges on resource cards/rows.
- **Clean-Room Windows Smart-Card Local Auth (`windows-auth/`):** Open-source Rust implementation of a Windows LSA Authentication Package, COM Credential Provider, Credential Provider Filter, and setup CLI (`winscardauth.dll` + `winscardauth-setup.exe`) for passwordless smart-card RDP logon to local (non-AD) Windows accounts.

## Quick Start

- Single-host Docker deployment (`ghcr.io/yanglongph/bastion`): see [docs/fork/setup.md](docs/fork/setup.md).
- Windows smart-card local authentication package: see [windows-auth/README.md](windows-auth/README.md).

## Building from Source

```bash
# Build Linux binaries (teleport, tctl, tsh) with embedded Web UI and RDP client
make -C build.assets build-binaries

# Build the runtime container image
docker build -f build.assets/fork/Dockerfile -t ghcr.io/yanglongph/bastion:dev build/
```

See [windows-auth/README.md](windows-auth/README.md) for cross-compiling `winscardauth.dll` and `winscardauth-setup.exe`.

## Licensing

- **Core server, CLI, and Web UI:** [GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE).
- **`/api` Go module:** [Apache License 2.0](./api/LICENSE).
- **`/windows-auth` workspace:** Dual-licensed under `Apache-2.0 OR MIT` ([windows-auth/Cargo.toml](./windows-auth/Cargo.toml)).

Bastion does **not** use or impose Gravitational's `LICENSE-community` terms on its binaries or container images.

> **Note on upstream download links:** Upstream agent enrollment wizards and Teleport Connect download dialogs in the Web UI may reference `https://cdn.teleport.dev`, which hosts binaries distributed by Gravitational under `LICENSE-community`. For a purely AGPL-3.0 deployment, build and distribute binaries directly from this repository (and use `windows-auth/` for non-AD Windows hosts).
