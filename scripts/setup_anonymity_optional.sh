#!/usr/bin/env bash
set -euo pipefail
TARGET_USER="${1:-$SUDO_USER}"
ARCH_DEB="$(dpkg --print-architecture)"
echo "=== [A/6] Installing Tor, Proxychains4, Firewall, MAC Cloak & Forensic-Hygiene Tools (${ARCH_DEB}) ==="
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq \
  tor torsocks proxychains4 obfs4proxy \
  ufw fail2ban wireguard-tools \
  macchanger ethtool network-manager \
  mat2 bleachbit secure-delete \
  curl ca-certificates gnupg extrepo flatpak || true

echo "=== [B/6] Installing Hardened Anti-Fingerprinting Browsers (Mullvad Browser / LibreWolf / Tor Browser) ==="
# 1. Mullvad Browser (Official Tor-Project Anti-Fingerprinting Engine — supports BOTH amd64 AND arm64!)
if ! command -v mullvad-browser >/dev/null 2>&1; then
  curl -fsSLo /usr/share/keyrings/mullvad-keyring.asc https://repository.mullvad.net/deb/mullvad-keyring.asc || true
  if [ -s /usr/share/keyrings/mullvad-keyring.asc ]; then
    echo "deb [signed-by=/usr/share/keyrings/mullvad-keyring.asc arch=${ARCH_DEB}] https://repository.mullvad.net/deb/stable stable main" \
      > /etc/apt/sources.list.d/mullvad.list
    apt-get update -qq && apt-get install -y -qq mullvad-browser || true
  fi
fi

# 2. LibreWolf (Zero-Telemetry Hardened Firefox — supports BOTH amd64 AND arm64 via extrepo!)
if ! command -v librewolf >/dev/null 2>&1; then
  extrepo enable librewolf >/dev/null 2>&1 || true
  apt-get update -qq && apt-get install -y -qq librewolf || true
fi

# 3. Official Tor Browser Launcher (on amd64; on arm64 Mullvad/LibreWolf tunnel over Tor 127.0.0.1:9050)
if [ "${ARCH_DEB}" = "amd64" ]; then
  apt-get install -y -qq torbrowser-launcher || true
fi

echo "=== [C/6] Configuring Tor Onion Daemon (:9050 SOCKS5h + :9051 ControlPort + :9053 DNSPort) ==="
mkdir -p /etc/tor/torrc.d
if ! grep -q "^include /etc/tor/torrc.d/" /etc/tor/torrc 2>/dev/null; then
  echo "%include /etc/tor/torrc.d/*.conf" >> /etc/tor/torrc || true
fi

cat > /etc/tor/torrc.d/99-ai-sec-anonymity.conf << 'EOF'
SocksPort 127.0.0.1:9050 IsolateDestAddr IsolateDestPort
ControlPort 127.0.0.1:9051
CookieAuthentication 1
CookieAuthFileGroupReadable 1
DNSPort 127.0.0.1:9053
AutomapHostsOnResolve 1
AvoidDiskWrites 1
SafeLogging 1
EOF

# Add operator to debian-tor group so ControlPort cookie IP rotation works without sudo prompts
if getent group debian-tor >/dev/null 2>&1 && [ -n "${TARGET_USER}" ]; then
  usermod -aG debian-tor "${TARGET_USER}" || true
fi

# Allow passwordless `sudo systemctl reload tor` for 1-click UI Tor Exit-IP rotation
if [ -n "${TARGET_USER}" ]; then
  echo "${TARGET_USER} ALL=(root) NOPASSWD: /usr/bin/systemctl reload tor, /usr/bin/systemctl restart tor" \
    > /etc/sudoers.d/90-ai-sec-tor-rotate
  chmod 0440 /etc/sudoers.d/90-ai-sec-tor-rotate
fi

# Configure system /etc/proxychains4.conf for dynamic_chain + proxy_dns over Tor :9050
cat > /etc/proxychains4.conf << 'EOF'
dynamic_chain
proxy_dns
remote_dns_subnet 224
tcp_read_time_out 15000
tcp_connect_time_out 8000
localnet 127.0.0.0/255.0.0.0
localnet 10.0.0.0/255.0.0.0
localnet 172.16.0.0/255.240.0.0
localnet 192.168.0.0/255.255.0.0

[ProxyList]
socks5 127.0.0.1 9050
EOF

systemctl enable --now tor || service tor restart || true
systemctl reload-or-restart tor || true

echo "=== [D/6] Cloaking Wi-Fi MAC Address, Suppressing DHCP Hostname & Enabling Encrypted DNS ==="
mkdir -p /etc/NetworkManager/conf.d
cat > /etc/NetworkManager/conf.d/90-wifi-privacy-cloak.conf << 'EOF'
[device-mac-randomization]
wifi.scan-rand-mac-address=yes

[connection-mac-randomization]
ethernet.cloned-mac-address=random
wifi.cloned-mac-address=random
ipv6.ip6-privacy=2
EOF

# Suppress hostname broadcasting on active NetworkManager profiles (keeps current session alive)
if command -v nmcli >/dev/null 2>&1; then
  nmcli -t -f UUID,TYPE connection show --active | while IFS=: read -r cuuid ctype; do
    if echo "${ctype}" | grep -Eq "wireless|802-11|ethernet"; then
      nmcli connection modify "${cuuid}" \
        ipv4.dhcp-send-hostname no \
        ipv6.dhcp-send-hostname no \
        ipv6.ip6-privacy 2 >/dev/null 2>&1 || true
    fi
  done
  systemctl reload NetworkManager >/dev/null 2>&1 || true
fi

# Encrypted DNS-over-TLS (Quad9 Privacy DNS 9.9.9.9 + Cloudflare 1.1.1.1 — hides DNS from local Wi-Fi ISP/router)
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/90-encrypted-dns.conf << 'EOF'
[Resolve]
DNS=9.9.9.9#dns.quad9.net 1.1.1.1#cloudflare-dns.com
FallbackDNS=149.112.112.112#dns.quad9.net
DNSOverTLS=opportunistic
DNSSEC=allow-downgrade
EOF
systemctl restart systemd-resolved >/dev/null 2>&1 || true

echo "=== [E/6] Applying Cyberattack Kernel Shield (sysctl) & UFW Firewall ==="
cat > /etc/sysctl.d/99-ai-sec-cyber-hardening.conf << 'EOF'
# SYN flood & spoofing protection
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
# Block ICMP redirects & MITM route injection on Wi-Fi
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
# Stealth mode against Wi-Fi/LAN ping sweeps & timestamp fingerprinting
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.tcp_timestamps = 0
# Kernel pointer, dmesg & core-dump anti-forensic / exploit hardening
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
fs.suid_dumpable = 0
EOF
sysctl --system >/dev/null 2>&1 || true

# Disable apport crash dumps & core dumps (prevents RAM secrets leaking to disk)
mkdir -p /etc/security/limits.d
echo "* hard core 0" > /etc/security/limits.d/99-nocoredump.conf
systemctl disable --now apport.service >/dev/null 2>&1 || true

# UFW Default-Deny Incoming (preserves SSH on LAN if user connects via SSH, blocks unsolicited external attacks)
if command -v ufw >/dev/null 2>&1; then
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw allow in on lo >/dev/null 2>&1 || true
  ufw allow from 192.168.0.0/16 to any port 22 proto tcp >/dev/null 2>&1 || true
  ufw allow from 10.0.0.0/8 to any port 22 proto tcp >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true
fi

systemctl enable --now fail2ban >/dev/null 2>&1 || true

echo "=== [F/6] Installing proxychains4 & torsocks Inside Parrot & Kali Containers ==="
for CNAME in aisec-parrot-node aisec-kali-node; do
  if docker inspect "${CNAME}" >/dev/null 2>&1; then
    docker start "${CNAME}" >/dev/null 2>&1 || true
    docker exec -u 0 "${CNAME}" bash -lc "
      export DEBIAN_FRONTEND=noninteractive
      apt-get -o Acquire::http::Timeout=15 update -qq &&
      apt-get -o Acquire::http::Timeout=15 install -y -qq --no-install-recommends proxychains4 torsocks curl ca-certificates || true
      printf 'dynamic_chain\nproxy_dns\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\nlocalnet 127.0.0.0/255.0.0.0\n[ProxyList]\nsocks5 127.0.0.1 9050\n' > /etc/proxychains4.conf
    " || true
  fi
done
echo "✅ SYSTEM-LEVEL ANONYMITY, WI-FI CLOAK & KERNEL SHIELD COMPLETE!"
