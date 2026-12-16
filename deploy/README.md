# Hosting an Aegis relay server

The relay stores encrypted queues and blobs. It never sees message text, and with the onion
service it does not see client IP addresses. This directory is a deploy kit: Docker, systemd,
Tor, and an optional Caddy TLS proxy.

The server listens on `127.0.0.1:8443` by default. Publish it through Tor (recommended) or a TLS
reverse proxy.

## 1. Get a host

Any always-on Linux host with a public IP works: a VPS, a home server, or Oracle Cloud Always
Free (Ampere A1, Ubuntu 22.04/24.04). The server needs no inbound ports when it runs as a Tor
onion service. Once it runs there, your own PC can be off.

## 2. Install

On the server:

```sh
git clone https://github.com/Topxir/aegis.git
cd aegis
sudo AEGIS_SERVER_KEY='...' bash deploy/install.sh
```

`AEGIS_SERVER_KEY` is the launch key. On the Windows machine that already runs the server, create
`deploy/.env` with:

```powershell
powershell -ExecutionPolicy Bypass -File deploy/export-key.ps1
```

Then copy `deploy/.env` to the server (for example `scp deploy/.env root@host:/root/aegis/deploy/.env`)
and run `sudo bash deploy/install.sh` without the variable. The file is git-ignored and readable
only by its owner.

The installer pulls the public image `ghcr.io/topxir/aegis-server:0.3.2` and starts it with
`restart: unless-stopped`. If the pull fails it builds from source. State lives in the Docker
volume `aegis-data` and survives reboots.

## 3. Publish

Tor, recommended — hides client IPs from the server and the host IP from clients:

```sh
sudo bash deploy/setup-tor.sh
```

It prints `http://<address>.onion`. In the client open Settings → Server, enter that address, and
keep Tor enabled. The first connection pins the server key; compare it with
`deploy/server-key` if you migrate an existing account.

Clearnet — TLS terminates at Caddy (or Cloudflare), which then sees client IPs:

```sh
sudo apt install caddy
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo nano /etc/caddy/Caddyfile   # replace example.org
sudo systemctl reload caddy
```

Change the compose port to `0.0.0.0:8443:8443` only if the proxy runs in another container or
host. Keep it on loopback when Caddy/Tor run on the same machine.

## 4. Without Docker (systemd)

```sh
sudo useradd --system --home /var/lib/aegis --shell /usr/sbin/nologin aegis
sudo install -d -o aegis -g aegis /var/lib/aegis
sudo install -m 755 target/release/aegis-serverd /usr/local/bin/aegis-serverd
sudo install -d -m 700 /etc/aegis
sudo sh -c 'printf "AEGIS_SERVER_KEY=%s\nAEGIS_OWNER_ED_PK=%s\n" "KEY" "9b714d3e9f6b7d248a15c7302d3b1ff391ca416c98ccc935bb4349f00eec5884" > /etc/aegis/server.env'
sudo chmod 600 /etc/aegis/server.env
sudo cp deploy/aegis-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-server
```

Build the binary with `cd crates/aegis-server && cargo build --release --locked`. The service
restarts on failure and starts at boot.

## 5. Updates and backups

- The server data directory is `aegis-data` (Docker) or `/var/lib/aegis` (systemd). Back it up
  while the server is stopped; it contains the server transport key, directory and queues.
- To offer client updates, copy `builds/update/` into `<data-dir>/update`. The manifest is signed
  with the owner update key; clients verify it before installing.
- `docker compose -f deploy/docker-compose.yml pull && docker compose ... up -d` after a new
  image is published.

## Notes

- The launch key is a gate, not the transport key. Losing it means the server cannot start;
  leaking it lets someone else run a server with the same build, not read your messages.
- The server has no telemetry and writes no request log. Docker logging is disabled in the
  compose file; systemd keeps journald output only.
- Keep Tor on in the client. With Tor off, the TLS terminator sees the client IP.
