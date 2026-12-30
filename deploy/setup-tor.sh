#!/usr/bin/env bash
# Publishes the local Aegis server as a Tor onion service.
# The service listens on http://<address>.onion (port 80) and forwards to
# 127.0.0.1:8443. Tor hides the client IP from the server and the server IP from
# the client. Run after deploy/install.sh.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "run as root: sudo bash deploy/setup-tor.sh" >&2
    exit 1
fi

if ! command -v tor >/dev/null 2>&1; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y tor
fi

if ! grep -q '^HiddenServiceDir /var/lib/tor/aegis/$' /etc/tor/torrc 2>/dev/null; then
    cat >> /etc/tor/torrc <<'EOF'

# Aegis relay server
HiddenServiceDir /var/lib/tor/aegis/
HiddenServicePort 80 127.0.0.1:8443
EOF
fi

systemctl enable tor
systemctl restart tor

for _ in $(seq 1 30); do
    if [ -s /var/lib/tor/aegis/hostname ]; then
        echo
        echo "Onion address: http://$(cat /var/lib/tor/aegis/hostname)"
        echo "Add it in the client: Settings -> Server -> custom address."
        exit 0
    fi
    sleep 1
done

echo "Tor is starting; read the address later: sudo cat /var/lib/tor/aegis/hostname" >&2
exit 1
