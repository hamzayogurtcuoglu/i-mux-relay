#!/bin/sh
# Installs (or updates) the i-mux relay on a Linux server, as a systemd
# service, and prints its link for i-mux. One line:
#
#   curl -fsSL https://raw.githubusercontent.com/hamzayogurtcuoglu/i-mux-relay/main/install.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/hamzayogurtcuoglu/i-mux-relay/main/install.sh | sudo sh -s -- relay.example.com
#
# With no domain the relay uses this server's public address as
# a-b-c-d.sslip.io. Run it again to update; the secret stays.
set -eu

REPO="hamzayogurtcuoglu/i-mux-relay"
BIN=/usr/local/bin/imux-relay
DATA=/var/lib/imux-relay
UNIT=/etc/systemd/system/imux-relay.service
DOMAIN="${1:-}"

say() { printf '%s\n' "$*"; }
die() { printf 'imux-relay: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "this script is for a Linux server; elsewhere, take the binary from https://github.com/$REPO/releases"
[ "$(id -u)" = 0 ] || die "run it as root: curl -fsSL ... | sudo sh"
command -v systemctl >/dev/null 2>&1 || die "systemd is needed (or run the Docker image: see the README)"
command -v curl >/dev/null 2>&1 || die "curl is needed"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is needed"
if [ -n "$DOMAIN" ]; then
	case "$DOMAIN" in
	*[!a-zA-Z0-9.-]* | -* | .*) die "not a domain name: $DOMAIN" ;;
	esac
fi
case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "no release for $(uname -m)" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# IMUX_RELAY_BASE: another place with the release's files (a mirror, or a
# test); by default the newest GitHub release.
base="${IMUX_RELAY_BASE:-https://github.com/$REPO/releases/latest/download}"
tarball="imux-relay_linux_$ARCH.tar.gz"
say "Downloading the newest imux-relay ($ARCH)…"
curl -fsSL "$base/$tarball" -o "$tmp/$tarball" || die "cannot download $base/$tarball"
curl -fsSL "$base/checksums.txt" -o "$tmp/checksums.txt" || die "cannot download the checksums"
(cd "$tmp" && grep " $tarball\$" checksums.txt | sha256sum -c - >/dev/null) || die "the download does not match its checksum"
tar -xzf "$tmp/$tarball" -C "$tmp" imux-relay
install -m 0755 "$tmp/imux-relay" "$BIN"

if ! id imux-relay >/dev/null 2>&1; then
	nologin=$(command -v nologin || echo /bin/false)
	useradd --system --no-create-home --home-dir "$DATA" --shell "$nologin" imux-relay
fi

exec_start="$BIN --data $DATA"
if [ -n "$DOMAIN" ]; then
	exec_start="$exec_start --domain $DOMAIN"
elif [ -f "$UNIT" ]; then
	# An update keeps the domain the service was given.
	old=$(sed -n 's/^ExecStart=.* --domain \([^ ]*\).*/\1/p' "$UNIT")
	[ -n "$old" ] && exec_start="$exec_start --domain $old"
fi

cat >"$UNIT" <<EOF
[Unit]
Description=i-mux relay
After=network-online.target
Wants=network-online.target

[Service]
User=imux-relay
StateDirectory=imux-relay
StateDirectoryMode=0700
ExecStart=$exec_start
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable imux-relay >/dev/null 2>&1
systemctl restart imux-relay

# The relay makes its secret and records its domain on its first start.
n=0
while [ ! -s "$DATA/secret" ] || [ ! -s "$DATA/domain" ]; do
	n=$((n + 1))
	if [ "$n" -gt 30 ] || ! systemctl is-active --quiet imux-relay; then
		log=$(journalctl -u imux-relay -n 20 --no-pager 2>/dev/null || true)
		printf '%s\n' "$log" >&2
		systemctl stop imux-relay >/dev/null 2>&1 || true
		if printf '%s' "$log" | grep -q "no public IPv4"; then
			die "this server has no public address of its own (it is behind NAT): give it a domain that points at it, as in
  curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo sh -s -- relay.example.com"
		fi
		die "the relay did not start (above: its log)"
	fi
	sleep 1
done
domain=$(cat "$DATA/domain")

# The first HTTPS request gets the certificate from Let's Encrypt.
say "Getting the HTTPS certificate for $domain…"
if curl -fsS --max-time 90 "https://$domain/healthz" >/dev/null 2>&1; then
	say "✓ The relay answers at https://$domain"
else
	say "! https://$domain does not answer yet. Ports 80 and 443 must be open to the internet"
	say "  (a firewall: ufw allow 80,443/tcp), and $domain must point at this server."
fi

secret=$(cat "$DATA/secret")
say ""
say "Your relay's link: paste it in i-mux, Phone → Connect a relay…"
say ""
say "  https://$domain#$secret"
say ""
say "Later: imux-relay secret --data $DATA prints it again; this script updates the relay."
