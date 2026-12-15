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

## Images

`ghcr.io/yanglongph/bastion:<upstream version>-<fork revision>`

| Image tag | Upstream base | Source tag |
|---|---|---|
| `18.11.14-2` | 18.11.14 | [`v18.11.14-bastion.1`](https://github.com/YangLongPH/bastion/tree/v18.11.14-bastion.1) |

Tags are never overwritten. There is no `latest` tag.

## Quick Start

Run Bastion on a single Linux host with Docker: one container running the auth, proxy, and Windows desktop services with SQLite storage.

### 1. Choose or build the image

Set the image once and reuse it in every command below:

```bash
export BASTION_IMAGE=ghcr.io/yanglongph/bastion:18.11.14-2
```

To build your own image from this repository instead:

```bash
make -C build.assets build-binaries          # Linux binaries with Web UI and RDP, written to build/
docker build -f build.assets/fork/Dockerfile -t "$BASTION_IMAGE" build/
docker push "$BASTION_IMAGE"                 # set BASTION_IMAGE to your registry first
```

`build-binaries` runs in Docker and needs about 15 GB of free disk.

### 2. Configuration

```bash
sudo mkdir -p /opt/bastion/config /opt/bastion/data
sudo cp tls.pem tls.key /opt/bastion/config/   # certificate (with chain) and key for your domain
```

Create `/opt/bastion/config/teleport.yaml`. Replace `bastion.example.com` with your domain:

```yaml
version: v3
teleport:
  nodename: bastion
  data_dir: /var/lib/teleport
  storage: {type: sqlite}
auth_service:
  enabled: true
  listen_addr: 127.0.0.1:3025
  cluster_name: bastion.example.com   # cannot be changed later
  proxy_listener_mode: separate
proxy_service:
  enabled: true
  web_listen_addr: 0.0.0.0:443
  public_addr: bastion.example.com:443
  listen_addr: 0.0.0.0:3023
  https_keypairs:
    - {key_file: /etc/teleport/tls.key, cert_file: /etc/teleport/tls.pem}
ssh_service: {enabled: false}
windows_desktop_service:
  enabled: true
  listen_addr: 127.0.0.1:3028
  public_addr: [127.0.0.1:3028]
  static_hosts:
    - name: desktop-1
      addr: 192.0.2.10:3389
      labels: {os: windows}
```

`/opt/bastion/data` holds the cluster CA and all state. Back it up.

### 3. Run

```bash
docker run -d --name bastion --restart always --network host \
  -v /opt/bastion/config:/etc/teleport:ro \
  -v /opt/bastion/data:/var/lib/teleport \
  "$BASTION_IMAGE"
```

After editing `teleport.yaml`, run `docker restart bastion`.

### 4. First user

```bash
docker exec bastion tctl users add admin --roles=editor,access,auditor --logins=root
```

Open the printed link to set a password and a second factor, then log in at `https://bastion.example.com`.

### 5. Windows desktops

For certificate-based smart-card logon on non-AD Windows hosts, export the cluster Windows CA and install Bastion's clean-room open-source Windows authentication package (`winscardauth.dll` + `winscardauth-setup.exe`):

```bash
docker exec bastion tctl auth export --type=windows > cluster-ca.cer
```

See [windows-auth/README.md](windows-auth/README.md) for cross-compilation and installation instructions (`winscardauth-setup.exe install --cert cluster-ca.cer --reboot`).

For hosts using password fallback (`rdp=password`) or Linux `xrdp` hosts (`rdp=xrdp`), no Windows authentication package is required.

### Upgrading the image

```bash
docker pull <new image>
docker rm -f bastion
# run step 3 again with BASTION_IMAGE set to the new image
```

Back up `/opt/bastion/data` before upgrading.

## Licensing

- **Core server, CLI, and Web UI:** [GNU Affero General Public License v3.0 (AGPL-3.0)](./LICENSE).
- **`/api` Go module:** [Apache License 2.0](./api/LICENSE).
- **`/windows-auth` workspace:** Dual-licensed under `Apache-2.0 OR MIT` ([windows-auth/Cargo.toml](./windows-auth/Cargo.toml)).

Bastion does **not** use or impose Gravitational's `LICENSE-community` terms on its binaries or container images.

> **Note on upstream download links:** Upstream agent enrollment scripts and Teleport Connect download dialogs embedded in the Web UI default to `https://cdn.teleport.dev`, which serves Gravitational's binaries distributed under `LICENSE-community`. For a purely AGPL-3.0 deployment, build and distribute binaries directly from this repository (and use `windows-auth/` for non-AD Windows hosts).
