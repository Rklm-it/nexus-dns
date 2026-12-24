#!/usr/bin/env bash
# Dedicated clean resolver on a fresh Ubuntu 24.04 VPS.
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
domain=${1:?Usage: bash install-clean.sh dns2.example.com}
[[ $domain =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$ ]] || exit 2
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ ! -e /etc/nexus-dns/nexus-dns.env ]] || { echo "Existing Smart DNS: use a separate VPS"; exit 1; }
[[ ! -e /etc/unbound/nexus-clean.conf ]] || { echo "Already installed; use maintenance procedure"; exit 1; }
[[ -z "$(ss -Hltn '( sport = :80 or sport = :443 or sport = :853 or sport = :5353 )')" ]] || { echo "Required ports occupied"; exit 1; }
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
apt-get update
apt-get install -y unbound dns-root-data certbot dnsutils curl nftables python3
# Keep the distribution resolver disabled; use a dedicated configuration.
install -m 644 "$repo/deploy/clean-unbound.conf" /etc/unbound/nexus-clean.conf
# Debian/Ubuntu package normally initializes the trust anchor.
test -s /var/lib/unbound/root.key || { echo "Missing DNSSEC trust anchor"; exit 1; }
unbound-checkconf /etc/unbound/nexus-clean.conf
# Unbound serves encrypted listeners directly. HTTP/2 support is required.
certbot certonly --standalone --preferred-challenges http --non-interactive --agree-tos --register-unsafely-without-email -d "$domain"
install -d -m 750 -o root -g unbound /etc/unbound/nexus-tls
install -m 640 -o root -g unbound "/etc/letsencrypt/live/$domain/privkey.pem" /etc/unbound/nexus-tls/key.pem
install -m 644 "/etc/letsencrypt/live/$domain/fullchain.pem" /etc/unbound/nexus-tls/cert.pem
cat >> /etc/unbound/nexus-clean.conf <<'EOF'
    interface: 0.0.0.0@853
    interface: 0.0.0.0@443
    tls-port: 853
    https-port: 443
    http-endpoint: "/dns-query"
    tls-service-key: "/etc/unbound/nexus-tls/key.pem"
    tls-service-pem: "/etc/unbound/nexus-tls/cert.pem"
    access-control: 0.0.0.0/0 allow
    ip-ratelimit: 300
    http-max-streams: 64
    incoming-num-tcp: 128
EOF
# Only encrypted public interfaces are bound; ordinary DNS remains loopback.
unbound-checkconf /etc/unbound/nexus-clean.conf
mkdir -p /etc/systemd/system/unbound.service.d
cat > /etc/systemd/system/unbound.service.d/nexus-clean.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/sbin/unbound -d -c /etc/unbound/nexus-clean.conf
EOF
# Block public plaintext DNS, including UDP on encrypted listener ports.
cat > /etc/unbound/nexus-clean-firewall.nft <<'EOF'
table inet nexus_clean {
    chain input {
        type filter hook input priority -10; policy accept;
        iifname != "lo" udp dport { 53, 443, 853, 5353 } drop
        iifname != "lo" tcp dport { 53, 5353 } drop
    }
}
EOF
cat > /etc/systemd/system/nexus-clean-firewall.service <<'EOF'
[Unit]
Before=unbound.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/unbound/nexus-clean-firewall.nft
[Install]
WantedBy=multi-user.target
EOF
cat >> /etc/systemd/system/unbound.service.d/nexus-clean.conf <<'EOF'
[Unit]
Requires=nexus-clean-firewall.service
After=nexus-clean-firewall.service
EOF
install -d /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/nexus-clean <<'EOF'
#!/bin/bash
set -eu
[[ "$RENEWED_LINEAGE" = "/etc/letsencrypt/live/DOMAIN_PLACEHOLDER" ]] || exit 0
install -m 640 -o root -g unbound "$RENEWED_LINEAGE/privkey.pem" /etc/unbound/nexus-tls/key.pem
install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /etc/unbound/nexus-tls/cert.pem
unbound-checkconf /etc/unbound/nexus-clean.conf
systemctl restart unbound
EOF
sed -i "s/DOMAIN_PLACEHOLDER/$domain/" /etc/letsencrypt/renewal-hooks/deploy/nexus-clean
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/nexus-clean
systemctl daemon-reload
systemctl enable --now nexus-clean-firewall.service
systemctl enable --now certbot.timer
systemctl enable unbound
systemctl restart unbound
dig @127.0.0.1 -p 5353 cloudflare.com A +dnssec +time=3 +tries=1 | grep -q 'status: NOERROR'
dig @127.0.0.1 -p 5353 dnssec-failed.org A +time=3 +tries=1 | grep -q 'status: SERVFAIL'
# Verify HTTPS certificate and DNS wire response with a known query.
curl --fail --silent --show-error --max-time 10 --resolve "$domain:443:127.0.0.1" \
  -H 'accept: application/dns-message' "https://$domain/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" -o /dev/null
install -m 755 "$repo/deploy/clean-probe.py" /usr/local/bin/nexus-clean-probe
/usr/local/bin/nexus-clean-probe "$domain" 127.0.0.1
cat > /etc/systemd/system/nexus-clean-health.service <<EOF
[Unit]
After=unbound.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/nexus-clean-probe $domain 127.0.0.1
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
EOF
cat > /etc/systemd/system/nexus-clean-health.timer <<'EOF'
[Unit]
Description=Clean DNS health check
[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now nexus-clean-health.timer
echo "Clean DNS ready: https://$domain/dns-query ; tls://$domain"
