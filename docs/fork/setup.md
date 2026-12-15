# Bastion setup

Bastion is an AGPL-3.0 fork of Teleport, packaged as a container image.
Run it on one Linux host with Docker: one container with the auth, proxy and Windows desktop services, SQLite storage.

## Images

`ghcr.io/yanglongph/bastion:<upstream version>-<fork revision>`

| Image tag | Upstream base | Source tag |
|---|---|---|
| `18.11.14-2` | 18.11.14 | [`v18.11.14-bastion.1`](https://github.com/YangLongPH/bastion/tree/v18.11.14-bastion.1) |

Tags are never overwritten. There is no `latest` tag.

## 1. Choose the image

Set the image once and reuse it in every command below:

```bash
export BASTION_IMAGE=ghcr.io/yanglongph/bastion:18.11.14-2
```

To use your own image instead, build it from this repository:

```bash
make -C build.assets build-binaries          # Linux binaries with web UI and RDP, written to build/
docker build -f build.assets/fork/Dockerfile -t "$BASTION_IMAGE" build/
docker push "$BASTION_IMAGE"                 # set BASTION_IMAGE to your registry first
```

`build-binaries` runs in Docker and needs about 15 GB of free disk.

## 2. Configuration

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

## 3. Run

```bash
docker run -d --name bastion --restart always --network host \
  -v /opt/bastion/config:/etc/teleport:ro \
  -v /opt/bastion/data:/var/lib/teleport \
  "$BASTION_IMAGE"
```

After editing `teleport.yaml`, run `docker restart bastion`.

## 4. First user

```bash
docker exec bastion tctl users add admin --roles=editor,access,auditor --logins=root
```

Open the printed link to set a password and a second factor, then log in at `https://bastion.example.com`.

## 5. Windows desktops

For certificate-based smart-card logon on non-AD Windows hosts, export the cluster Windows CA and install Bastion's clean-room open-source Windows authentication package (`winscardauth.dll` + `winscardauth-setup.exe`):

```bash
docker exec bastion tctl auth export --type=windows > cluster-ca.cer
```

See [windows-auth/README.md](../../windows-auth/README.md) for build and installation instructions (`winscardauth-setup.exe install --cert cluster-ca.cer --reboot`).

For hosts using password fallback (`rdp=password`) or Linux `xrdp` hosts (`rdp=xrdp`), no Windows authentication package is required.

## Licensing & CDN Note

Bastion server/CLI binaries and container images are licensed under **AGPL-3.0**, and `windows-auth/` is licensed under **Apache-2.0 OR MIT**.
Upstream agent enrollment scripts and Teleport Connect download links embedded in the UI default to `https://cdn.teleport.dev`, which serves Gravitational's `LICENSE-community` binaries. For a purely AGPL-3.0 deployment, deploy binaries compiled from this repository instead.

## Change the image

```bash
docker pull <new image>
docker rm -f bastion
# run step 3 again with BASTION_IMAGE set to the new image
```

Back up `/opt/bastion/data` before upgrading.
