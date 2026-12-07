#!/usr/bin/env bash
# Installs the AntiRat sandbox worker on the VPS host (next to Pelican/Wings). Run as root:
#     sudo bash sandbox/install-host.sh
# What it does (each step is skipped if already done):
#   1. installs gVisor (runsc) and registers it with Docker - Docker is only RELOADED, your Pelican servers keep running
#   2. adds a firewall rule so sandbox networks can never reach the host (persisted with a small systemd unit)
#   3. creates the system user "antirat-sandbox" (member of the docker group), copies the code to /opt/antirat
#   4. builds the two sandbox images (needs internet during the build)
#   5. creates /etc/antirat-sandbox.env with a random secret and starts the systemd service
set -euo pipefail

if [[ $EUID -ne 0 ]]; then echo "Please run as root (sudo)."; exit 1; fi
SRC="$(cd "$(dirname "$0")/.." && pwd)"     # .../discord-bot
DEST=/opt/antirat/discord-bot
ENV_FILE=/etc/antirat-sandbox.env
command -v docker >/dev/null || { echo "Docker is required (Pelican/Wings already installs it)."; exit 1; }

echo "==> 1/5 gVisor"
if ! command -v runsc >/dev/null; then
  # Official binary release with SHA-512 check - does not depend on apt (a broken third-party repo can't stop it).
  ARCH=$(uname -m)
  URL="https://storage.googleapis.com/gvisor/releases/release/latest/${ARCH}"
  TMPD=$(mktemp -d)
  ( cd "$TMPD"
    for f in runsc runsc.sha512 containerd-shim-runsc-v1 containerd-shim-runsc-v1.sha512; do
      curl -fsSLO "$URL/$f"
    done
    sha512sum -c runsc.sha512 -c containerd-shim-runsc-v1.sha512
    install -m 755 runsc containerd-shim-runsc-v1 /usr/local/bin/ )
  rm -rf "$TMPD"
fi
command -v runsc >/dev/null || { echo "gVisor (runsc) could not be installed"; exit 1; }
if ! docker info --format '{{json .Runtimes}}' | grep -q runsc; then
  runsc install            # adds the runtime to /etc/docker/daemon.json
  systemctl reload docker  # reload, not restart: running game servers are not touched
  sleep 2
fi
docker info --format '{{json .Runtimes}}' | grep -q runsc && echo "    runsc registered" || { echo "runsc not registered"; exit 1; }

echo "==> 2/5 Firewall: sandbox bridges (arsb*) may not talk to the host or anything else"
cat > /usr/local/sbin/antirat-sandbox-firewall <<'EOF'
#!/bin/sh
for ipt in iptables ip6tables; do
  command -v $ipt >/dev/null || continue
  $ipt -C INPUT -i arsb+ -j DROP 2>/dev/null || $ipt -I INPUT -i arsb+ -j DROP
  $ipt -L DOCKER-USER >/dev/null 2>&1 && { $ipt -C DOCKER-USER -i arsb+ ! -o arsb+ -j DROP 2>/dev/null || $ipt -I DOCKER-USER -i arsb+ ! -o arsb+ -j DROP; }
done
exit 0
EOF
chmod 755 /usr/local/sbin/antirat-sandbox-firewall
cat > /etc/systemd/system/antirat-sandbox-firewall.service <<'EOF'
[Unit]
Description=AntiRat sandbox firewall rules
After=docker.service
Wants=docker.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/antirat-sandbox-firewall
RemainAfterExit=true
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now antirat-sandbox-firewall.service >/dev/null

echo "==> 3/5 User and code"
id antirat-sandbox >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin antirat-sandbox
usermod -aG docker antirat-sandbox
mkdir -p /opt/antirat
if [[ "$SRC" != "$DEST" ]]; then
  rm -rf "$DEST"; mkdir -p "$DEST"
  cp -r "$SRC/sandbox" "$DEST/"
fi
python3 -c "import ensurepip" 2>/dev/null || apt-get install -y -qq python3-venv >/dev/null 2>&1 || true
[[ -x /opt/antirat/venv/bin/python ]] || python3 -m venv /opt/antirat/venv
/opt/antirat/venv/bin/pip install -q "cryptography>=43"
chown -R root:root /opt/antirat && chmod -R go-w /opt/antirat

echo "==> 4/5 Images (takes a few minutes)"
bash "$DEST/sandbox/build.sh"

echo "==> 5/5 Service"
GATEWAY=$(ip -4 addr show pelican0 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -n1)
NETWORK=$(ip -4 route show dev pelican0 2>/dev/null | awk '/proto kernel/{print $1}' | head -n1)
GATEWAY=${GATEWAY:-172.18.0.1}; NETWORK=${NETWORK:-172.18.0.0/16}
if [[ ! -f $ENV_FILE ]]; then
  SECRET=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
  sed -e "s|^SANDBOX_SECRET=.*|SANDBOX_SECRET=$SECRET|" -e "s|^SANDBOX_BIND=.*|SANDBOX_BIND=$GATEWAY|" \
      -e "s|^SANDBOX_ALLOW=.*|SANDBOX_ALLOW=$NETWORK,127.0.0.1/32|" "$DEST/sandbox/antirat-sandbox.env.example" > $ENV_FILE
  chmod 600 $ENV_FILE
fi
# keep existing settings, add options introduced by newer versions
while IFS= read -r line; do
  key="${line%%=*}"
  [[ "$line" =~ ^[A-Z_]+= ]] && ! grep -q "^$key=" $ENV_FILE && echo "$line" >> $ENV_FILE
done < "$DEST/sandbox/antirat-sandbox.env.example"
# gVisor on KVM: much less overhead per system call. Only if the server offers /dev/kvm (nested virtualisation)
# and a test container really starts with it - otherwise the default platform stays.
if [[ -e /dev/kvm && "$(grep -E '^SANDBOX_KVM=' $ENV_FILE | cut -d= -f2)" != "off" ]]; then
  if ! docker info --format '{{json .Runtimes}}' | grep -q runsc-kvm; then
    runsc install --runtime runsc-kvm -- --platform=kvm && systemctl reload docker && sleep 2
  fi
  if docker run --rm --runtime runsc-kvm --network none --entrypoint python3 antirat-sandbox-sinkhole:latest \
       -c "print('kvm-ok')" 2>/dev/null | grep -q kvm-ok; then
    sed -i 's/^SANDBOX_RUNTIME=runsc$/SANDBOX_RUNTIME=runsc-kvm/' $ENV_FILE
    echo "    gVisor runs on KVM (faster)"
  else
    sed -i 's/^SANDBOX_RUNTIME=runsc-kvm$/SANDBOX_RUNTIME=runsc/' $ENV_FILE
    echo "    KVM is not usable here - default gVisor platform"
  fi
else
  echo "    no KVM on this server - default gVisor platform"
fi
cp "$DEST/sandbox/antirat-sandbox.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable antirat-sandbox.service
systemctl restart antirat-sandbox.service
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow from "$NETWORK" to "$GATEWAY" port "$(grep -E '^SANDBOX_PORT=' $ENV_FILE | cut -d= -f2)" proto tcp >/dev/null
fi

echo "==> Timers: nightly test suite, daily backup + egress self-test, weekly Minecraft version check"
cat > /etc/systemd/system/antirat-sandbox-testsuite.service <<EOF
[Unit]
Description=AntiRat sandbox test suite (harmless test mods, checks every verdict)
After=antirat-sandbox.service
Requires=antirat-sandbox.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 $DEST/sandbox/testsuite.py --seconds 60
TimeoutStartSec=6h
Nice=10
EOF
cat > /etc/systemd/system/antirat-sandbox-testsuite.timer <<'EOF'
[Unit]
Description=Nightly AntiRat sandbox test suite
[Timer]
OnCalendar=*-*-* 03:17
RandomizedDelaySec=20min
Persistent=true
[Install]
WantedBy=timers.target
EOF
for step in daily weekly; do
  if [[ $step == daily ]]; then WHAT="backup egress aot"; WHEN="*-*-* 02:41"; else WHAT="mc-check"; WHEN="Sun *-*-* 05:23"; fi
  cat > /etc/systemd/system/antirat-sandbox-$step.service <<EOF
[Unit]
Description=AntiRat sandbox maintenance ($WHAT)
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
User=antirat-sandbox
Group=docker
WorkingDirectory=$DEST
EnvironmentFile=$ENV_FILE
ExecStart=/opt/antirat/venv/bin/python -m sandbox.maintenance $WHAT
TimeoutStartSec=5h
StateDirectory=antirat-sandbox
StateDirectoryMode=0700
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
EOF
  cat > /etc/systemd/system/antirat-sandbox-$step.timer <<EOF
[Unit]
Description=AntiRat sandbox maintenance ($step)
[Timer]
OnCalendar=$WHEN
RandomizedDelaySec=15min
Persistent=true
[Install]
WantedBy=timers.target
EOF
done
systemctl daemon-reload
systemctl enable --now antirat-sandbox-testsuite.timer antirat-sandbox-daily.timer antirat-sandbox-weekly.timer >/dev/null
sleep 2
systemctl --no-pager --lines=5 status antirat-sandbox.service || true

PORT=$(grep -E '^SANDBOX_PORT=' $ENV_FILE | cut -d= -f2)
echo
echo "Done. Put these lines into the bot's .env in the Pelican panel (File Manager):"
echo "    SANDBOX_ENABLED=true"
echo "    SANDBOX_URL=http://$(grep -E '^SANDBOX_BIND=' $ENV_FILE | cut -d= -f2):$PORT"
echo "    SANDBOX_SECRET=<the value of SANDBOX_SECRET in $ENV_FILE>   (sudo grep SECRET $ENV_FILE)"
echo "Then restart the bot. Logs: journalctl -u antirat-sandbox -f"
