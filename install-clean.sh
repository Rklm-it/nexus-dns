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
apt-get install -y unbound dns-root-data certbot nginx dnsutils curl
# Keep the distribution resolver disabled; use a dedicated configuration.
systemctl stop unbound
install -m 644 "$repo/deploy/clean-unbound.conf" /etc/unbound/nexus-clean.conf
# Debian/Ubuntu package normally initializes the trust anchor.
test -s /var/lib/unbound/root.key || { echo "Missing DNSSEC trust anchor"; exit 1; }
unbound-checkconf /etc/unbound/nexus-clean.conf
# Public TLS frontend is a second Unbound instance, with the same recursive
# backend over loopback. TLS and HTTP/2 support must be present in the package.
certbot certonly --standalone --preferred-challenges http --non-interactive --agree-tos --register-unsafely-without-email -d "$domain" --pre-hook 'systemctl stop nginx' --post-hook 'systemctl start nginx'
# Stop the unused web server on this dedicated machine.
systemctl disable --now nginx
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
systemctl daemon-reload
systemctl enable --now unbound
dig @127.0.0.1 -p 5353 cloudflare.com A +dnssec +time=3 +tries=1 | grep -q 'status: NOERROR'
dig @127.0.0.1 -p 5353 dnssec-failed.org A +time=3 +tries=1 | grep -q 'status: SERVFAIL'
# Verify HTTPS certificate and DNS wire response with a known query.
curl --fail --silent --show-error --max-time 10 --resolve "$domain:443:127.0.0.1" \
  -H 'accept: application/dns-message' "https://$domain/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" -o /dev/null
echo "Clean DNS ready: https://$domain/dns-query ; tls://$domain"
