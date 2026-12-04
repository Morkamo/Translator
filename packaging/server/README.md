# Translator server

Linux x86_64, systemd, Python 3, curl, tar and sha256sum are required.
Create your Xray/3x-ui VLESS inbound on `127.0.0.1:10001` first. Translator
provides the transport; it does not install or configure Xray.

Public installers are also included in packages/v0.3.0 in the repository. Upload install.sh, SHA256SUMS and the server archive together. Local installation:

```bash
sudo bash install.sh --archive translator-server-v0.3.0-linux-amd64.tar.gz \
  --checksums SHA256SUMS --host VPS_IPV4
```

After publishing your own GitHub release, use its installer with:

```bash
sudo bash install.sh --repo OWNER/REPO --version v0.3.0 --host VPS_IPV4
```

For a private repository, fetch the script with an authenticated request and
give the installer a short-lived read-only token through `GITHUB_TOKEN`:

```bash
read -rsp 'GitHub token: ' GITHUB_TOKEN; echo; export GITHUB_TOKEN
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" \
  https://raw.githubusercontent.com/OWNER/REPO/main/packaging/server/install.sh -o install.sh
sudo --preserve-env=GITHUB_TOKEN bash install.sh --repo OWNER/REPO --version v0.3.0 --host VPS_IPV4
unset GITHUB_TOKEN
```

`OWNER/REPO` and `VPS_IPV4` are placeholders. No repository has been published
by this package. The installer verifies the release SHA256SUMS before use.

Copy `/etc/translator/client-bundle.zip` privately to Windows. It contains a
client private key and the shared transport key: never commit it, put it in a
public download, or attach it to a release. The CA and certificates last one
year. Reprovision and pair again before expiration. This version uses one
server pairing set; per-client revocation and automatic renewal are not provided.

The INCY/Xray UUID is separate from the transport credentials. Export the
VLESS profile from your panel and change its address to `localhost:10080`
for the Windows client. Do not send the local inbound to a public IP.

Configuration: `/etc/translator/server.json`; log: `/var/log/translator/server.log`.
The log has two backups, 2 MiB per file, 6 MiB total during continuous operation.
Per-packet/application logs are not duplicated into the system journal.

Use `systemctl status translator`, `systemctl restart translator`, and
`systemctl stop translator`. Allow the configured UDP port in your provider
and host firewalls. The installer does not disable a firewall or replace routes.

An existing listener on the port prevents a fresh installation. The existing
experimental `translator-vpn` service is intentionally not stopped or migrated.
Back it up and schedule a manual migration before installing on that VPS.
An update preserves `/etc/translator/server.json` and keys and keeps the
previous binary as `translator.previous`.

Run the installer with `--verify-only` to check a package without installing.

For first-time setup, migration, wrong-IP certificate recovery, re-pairing, port conflicts and rollback, see the repository root README.md. Never disable certificate verification. Changing --host on an existing installation does not renew certificates or change the saved configuration.
