#!/bin/sh
# M saeed Network — تسطيب على لينكس (Debian/Ubuntu) كخدمة بتشتغل لوحدها
# المبرمج محمد سعيد 01123840671
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
if ! command -v node >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
fi
cd "$DIR" && npm install --omit=dev
cat > /etc/systemd/system/msaeed-network.service <<UNIT
[Unit]
Description=M saeed Network
After=network-online.target
[Service]
WorkingDirectory=$DIR
ExecStart=$(command -v node) $DIR/server.js
Restart=always
Environment=PORT=8080
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now msaeed-network
echo "خلاص! افتح http://IP-السيرفر:8080 — أول دخول admin / admin"
