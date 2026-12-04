#!/usr/bin/env bash
set -euo pipefail
repo= version=v0.3.0 host= archive= checksums= target=127.0.0.1:10001 port=8444 verify=0
while (($#)); do
  case "$1" in
    --repo) repo=$2; shift 2;; --version) version=$2; shift 2;;
    --host) host=$2; shift 2;; --port) port=$2; shift 2;;
    --target) target=$2; shift 2;; --archive) archive=$2; shift 2;;
    --checksums) checksums=$2; shift 2;; --verify-only) verify=1; shift;;
    *) echo "Unknown option: $1" >&2; exit 1;;
  esac
done
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'Linux x86_64 is required.' >&2; exit 1; }
[[ $port =~ ^[0-9]+$ && $port -ge 1024 && $port -le 65535 ]] || { echo 'Invalid UDP port.' >&2; exit 1; }
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Invalid version.' >&2; exit 1; }
for tool in python3 tar sha256sum; do command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }; done
stage=$(mktemp -d /tmp/translator-install.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
asset=translator-server-${version}-linux-amd64.tar.gz
if [[ -z $archive ]]; then
  [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo 'Use --repo OWNER/REPO or --archive FILE.' >&2; exit 1; }
  command -v curl >/dev/null || { echo 'Missing tool: curl' >&2; exit 1; }
  headers=()
  [[ -z ${GITHUB_TOKEN:-} ]] || headers+=(-H "Authorization: Bearer $GITHUB_TOKEN")
  curl -fsSL "${headers[@]}" -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$repo/releases/tags/$version" -o "$stage/release.json"
  download() {
    local url
    url=$(python3 - "$stage/release.json" "$1" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]));a=[x['url'] for x in r.get('assets',[]) if x['name']==sys.argv[2]]
if len(a)!=1: raise SystemExit('Release asset not found.')
print(a[0])
PY
)
    curl -fsSL "${headers[@]}" -H 'Accept: application/octet-stream' "$url" -o "$2"
  }
  download "$asset" "$stage/$asset"
  download SHA256SUMS "$stage/SHA256SUMS"
  archive=$stage/$asset; checksums=$stage/SHA256SUMS
else
  archive=$(realpath "$archive")
  [[ -n $checksums ]] || checksums=$(dirname "$archive")/SHA256SUMS
fi
unset GITHUB_TOKEN
expected=$(python3 - "$checksums" "$(basename "$archive")" <<'PY'
import re,sys
rows=[x.split() for x in open(sys.argv[1])]
values=[r[0] for r in rows if len(r)==2 and r[1].lstrip('*')==sys.argv[2]]
if len(values)!=1 or not re.fullmatch('[a-fA-F0-9]{64}',values[0]): raise SystemExit('Checksum not found.')
print(values[0].lower())
PY
)
actual=$(sha256sum "$archive" | cut -d' ' -f1)
[[ $actual == "$expected" ]] || { echo 'Checksum mismatch.' >&2; exit 1; }
while IFS= read -r name; do
  case "$name" in .|./|./translator|translator|./install.sh|install.sh|./README.md|README.md) ;; *) echo 'Unexpected archive entry.' >&2; exit 1;; esac
done < <(tar -tzf "$archive")
tar -xzf "$archive" -C "$stage"
chmod 755 "$stage/translator"
"$stage/translator" version
if ((verify)); then echo 'Package verified. No installation changes made.'; exit 0; fi
[[ $EUID -eq 0 ]] || { echo 'Run the installer as root.' >&2; exit 1; }
[[ -n $host || -f /etc/translator/server.json ]] || { echo 'Use --host VPS_IPV4.' >&2; exit 1; }
if ! systemctl is-active --quiet translator; then
  if ss -H -lun "sport = :$port" | grep -q .; then echo 'UDP port is in use. Existing service was not changed.' >&2; exit 1; fi
fi
id translator >/dev/null 2>&1 || useradd --system --home-dir /var/lib/translator --shell /usr/sbin/nologin translator
install -d -m 755 /usr/local/lib/translator
if [[ -f /usr/local/lib/translator/translator ]]; then cp -p /usr/local/lib/translator/translator /usr/local/lib/translator/translator.previous; fi
install -m 755 "$stage/translator" /usr/local/lib/translator/translator.new
mv /usr/local/lib/translator/translator.new /usr/local/lib/translator/translator
ln -sfn /usr/local/lib/translator/translator /usr/local/bin/translator
if [[ ! -f /etc/translator/server.json ]]; then
  translator provision --host "$host" --port "$port" --target "$target" --dir /etc/translator
fi
chown root:translator /etc/translator /etc/translator/pki /etc/translator/server.json
chmod 750 /etc/translator /etc/translator/pki; chmod 640 /etc/translator/server.json
chown -R translator:translator /etc/translator/pki/server
install -d -o translator -g translator -m 750 /var/log/translator
cat >/etc/systemd/system/translator.service <<'UNIT'
[Unit]
Description=Translator transport
After=network-online.target
Wants=network-online.target
[Service]
User=translator
Group=translator
ExecStart=/usr/local/lib/translator/translator server -config /etc/translator/server.json
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/log/translator
StandardOutput=null
StandardError=null
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable translator >/dev/null
systemctl restart translator
sleep 1
systemctl is-active --quiet translator || { echo 'Service start failed. Inspect /var/log/translator/server.log.' >&2; exit 1; }
echo 'Installed. Service: translator'
echo 'Private pairing file: /etc/translator/client-bundle.zip'
echo 'Configuration: /etc/translator/server.json'
echo "Allow UDP $port in the provider firewall. Keep the TCP target on loopback."
