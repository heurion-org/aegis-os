#!/usr/bin/env bash
# Turnkey Production Deployment Script for an Aegis Cloud PaaS Node (Ubuntu 22.04 / 24.04 LTS)
# Usage on any fresh Linux VPS (Hetzner / AWS / GCP / DigitalOcean):
#   sudo DOMAIN="cloud.yourdomain.com" POLAR_WEBHOOK_SECRET="whsec_..." bash scripts/deploy_cloud_node.sh
set -euo pipefail

DOMAIN="${DOMAIN:-}"
POLAR_WEBHOOK_SECRET="${POLAR_WEBHOOK_SECRET:-}"
PORT="${PORT:-17080}"
LISTEN="${LISTEN:-127.0.0.1:${PORT}}"
BTRFS_SIZE_GB="${BTRFS_SIZE_GB:-40}"
DATA_ROOT="/mnt/btrfs/aegis-cloud"

echo "==> [1/6] Installing Linux sandbox & CoW dependencies (bubblewrap, btrfs-progs, git, curl)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq bubblewrap btrfs-progs git curl ca-certificates build-essential pkg-config libssl-dev

echo "==> [2/6] Provisioning Btrfs FICLONE Copy-on-Write volume at /mnt/btrfs (${BTRFS_SIZE_GB}G)..."
mkdir -p /mnt/btrfs
if ! mountpoint -q /mnt/btrfs; then
  BTRFS_IMG="/var/lib/aegis-btrfs.img"
  if [[ ! -f "${BTRFS_IMG}" ]]; then
    fallocate -l "${BTRFS_SIZE_GB}G" "${BTRFS_IMG}"
    mkfs.btrfs -f "${BTRFS_IMG}"
  fi
  mount -o loop,compress=zstd "${BTRFS_IMG}" /mnt/btrfs
  if ! grep -q "${BTRFS_IMG}" /etc/fstab; then
    echo "${BTRFS_IMG} /mnt/btrfs btrfs loop,compress=zstd,defaults 0 0" >> /etc/fstab
  fi
fi
mkdir -p "${DATA_ROOT}/default_workspace"

echo "==> [3/6] Installing Aegis OS binary (/usr/local/bin/aegis-os)..."
if [[ ! -f "./target/release/aegis-os" ]]; then
  if ! command -v cargo >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source "$HOME/.cargo/env"
  fi
  cargo build --release -p aos-cli
fi
install -m 0755 ./target/release/aegis-os /usr/local/bin/aegis-os.new
mv -f /usr/local/bin/aegis-os.new /usr/local/bin/aegis-os
ln -sf /usr/local/bin/aegis-os /usr/local/bin/aos

echo "==> [4/6] Configuring systemd service (aegis-cloud.service on port ${PORT})..."
if ! id -u aegis >/dev/null 2>&1; then
  useradd --system --home-dir "${DATA_ROOT}" --shell /usr/sbin/nologin aegis
fi
chown -R aegis:aegis "${DATA_ROOT}"
# Secrets live in a root-only EnvironmentFile, not in the world-readable unit. AOS_ADMIN_SECRET is the
# operator token (approvals, plan changes, cross-org views); keep it out of agents' reach.
install -d -m 0755 /etc/aegis-cloud
if [[ ! -f /etc/aegis-cloud/env ]]; then
  ( umask 077; cat > /etc/aegis-cloud/env <<EOF
AOS_BILLING_WEBHOOK_SECRET=${POLAR_WEBHOOK_SECRET}
AOS_CHECKOUT_URL_PRO=https://buy.polar.sh/polar_cl_jCPpzbp4eOAyRbkDP4YzNIFVnYLddbvJZI5Fc27zL0x
AOS_ADMIN_SECRET=$(openssl rand -hex 32)
EOF
  )
fi
chmod 0600 /etc/aegis-cloud/env
# Defaults to loopback (${LISTEN}) because Caddy proxies locally on 127.0.0.1:${PORT}.
# Override LISTEN="0.0.0.0:${PORT}" only if a containerized/remote reverse proxy requires it, and
# restrict ${PORT} via firewall (e.g. `ufw allow from 172.16.0.0/12 to any port ${PORT}`).
cat > /etc/systemd/system/aegis-cloud.service <<EOF
[Unit]
Description=Aegis OS Multi-Tenant Cloud Sandbox PaaS Daemon
After=network.target

[Service]
Type=simple
User=aegis
Group=aegis
WorkingDirectory=${DATA_ROOT}
EnvironmentFile=/etc/aegis-cloud/env
ExecStart=/usr/local/bin/aegis-os --runtime-dir ${DATA_ROOT} --workspace ${DATA_ROOT}/default_workspace daemon --listen ${LISTEN}
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now aegis-cloud.service

if [[ -n "${DOMAIN}" ]]; then
  echo "==> [5/6] Installing Caddy and enabling automatic HTTPS for https://${DOMAIN}..."
  apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg --yes
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list >/dev/null
  apt-get update -qq && apt-get install -y -qq caddy
  cat > /etc/caddy/Caddyfile <<EOF
${DOMAIN} {
    reverse_proxy 127.0.0.1:${PORT}
}
EOF
  systemctl reload caddy || systemctl restart caddy
else
  echo "==> [5/6] (Optional) Set DOMAIN=cloud.yourdomain.com to auto-configure Caddy HTTPS."
fi

echo "==> [6/6] Verifying Aegis Cloud Node health..."
sleep 1
curl -sS "http://127.0.0.1:${PORT}/health"
echo ""
echo "=================================================================="
echo "Aegis Cloud PaaS Node is LIVE!"
if [[ -n "${DOMAIN}" ]]; then
  echo "  Public Endpoint : https://${DOMAIN}"
  echo "  Polar Webhook   : https://${DOMAIN}/v1/billing/webhook"
  echo "  Web Console     : https://${DOMAIN}/dashboard"
else
  echo "  Local Endpoint  : http://127.0.0.1:${PORT}"
fi
echo "  Operator token  : AOS_ADMIN_SECRET in /etc/aegis-cloud/env (root-only)"
echo "  CI deploys      : run scripts/deploy/bootstrap_server.sh once to enable signed upgrades"
echo "=================================================================="
