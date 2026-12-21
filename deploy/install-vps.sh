#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# WG-Panel — Script Instalasi VPS Linux (Ubuntu / Debian)
# Jalankan sebagai root: sudo bash deploy/install-vps.sh ./bin/wg-panel-linux-amd64
# ==============================================================================

BIN_SRC="${1:-./bin/wg-panel-linux-amd64}"
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary tidak ditemukan: $BIN_SRC"
  echo "Build terlebih dahulu dengan ./build.ps1 atau go build."
  exit 1
fi

echo "[1/5] Membuat system user wgpanel & direktori..."
id -u wgpanel >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin wgpanel
mkdir -p /var/lib/wg-panel /etc/wg-panel
chown -R wgpanel:wgpanel /var/lib/wg-panel
chmod 700 /var/lib/wg-panel

echo "[2/5] Memasang binary ke /usr/local/bin/wg-panel..."
install -m 0755 "$BIN_SRC" /usr/local/bin/wg-panel

if [[ ! -f /etc/wg-panel/wg-panel.env ]]; then
  echo "[3/5] Membuat konfigurasi /etc/wg-panel/wg-panel.env..."
  RANDOM_SECRET_PATH="/p-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  RANDOM_SERVER_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat >/etc/wg-panel/wg-panel.env <<EOF
WGP_LISTEN_ADDR=:8443
WGP_DATA_DIR=/var/lib/wg-panel
WGP_BLOCK_LOCALHOST=true
WGP_TRUST_PROXY=false
WGP_API_ONLY=false
WGP_SECRET_PATH=${RANDOM_SECRET_PATH}
WGP_RELAY_BIND_IP=0.0.0.0
WGP_RELAY_PORT_MIN=40000
WGP_RELAY_PORT_MAX=49999
WGP_SERVER_KEY=${RANDOM_SERVER_KEY}
EOF
  chown root:wgpanel /etc/wg-panel/wg-panel.env
  chmod 640 /etc/wg-panel/wg-panel.env
  echo "    Secret Path otomatis dibuat: ${RANDOM_SECRET_PATH}"
  echo "    Catat path ini — request di luar path tersebut akan mendapat 404."
else
  echo "[3/5] /etc/wg-panel/wg-panel.env sudah ada, tidak ditimpa."
fi

echo "[4/5] Memasang systemd service..."
install -m 0644 deploy/wg-panel.service /etc/systemd/system/wg-panel.service
systemctl daemon-reload
systemctl enable --now wg-panel

echo "[5/5] Mengonfigurasi UFW (jika terpasang)..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow 8443/tcp comment "WG-Panel HTTPS" || true
  ufw allow 40000:49999/udp comment "WG-Panel Blind UDP Relay" || true
fi

echo ""
echo "Selesai! Cek log untuk melihat TLS SHA-256 Fingerprint:"
echo "  journalctl -u wg-panel -n 30 --no-pager"
