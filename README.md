# GoTunnel

[فارسی (README.fa.md)](README.fa.md)

GoTunnel is a single-binary, ECH-enabled reverse TCP tunnel written in Go. An **Exit** node behind NAT or firewalls dials out to a public **Edge** node over TLS 1.3 with static out-of-band Encrypted Client Hello (ECH) and uTLS browser mimicry, enabling high-throughput single-port and port-range TCP forwarding with two-stage decoy indistinguishability.

## Quick Install (Linux)

Install the latest release (`linux/amd64` or `linux/arm64`) to `/usr/local/bin/gotunnel`:

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | bash
```

Install and automatically apply recommended Linux TCP tuning (BBR + FQ + 16 MiB socket buffers):

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | bash -s -- --tune
```

Install a specific version or into a custom directory (no `sudo` required):

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | VERSION=v0.1.0 INSTALL_DIR=$HOME/.local/bin bash
```

### Offline Installation (Local Archive)

If the target server cannot reach GitHub Releases directly, copy the release archive (`gotunnel_<version>_linux_<arch>.tar.gz`, and optionally `checksums.txt` in the same directory) onto the server and install offline:

```bash
bash install.sh --file /path/to/gotunnel_v0.1.0_linux_amd64.tar.gz
```

You can also pass the path via `LOCAL_FILE`:

```bash
LOCAL_FILE=/path/to/gotunnel_v0.1.0_linux_amd64.tar.gz INSTALL_DIR=$HOME/.local/bin bash install.sh
```

If a sibling `checksums.txt` exists in the same directory as the archive, `install.sh` automatically verifies the SHA-256 checksum before installing; otherwise it extracts and installs directly.

## Architecture & Key Features

- **Single Binary (`gotunnel`)**: Runs as `edge`, `exit`, or auto-detected `run`, plus `init`, `token`, `status`, and `version`.
- **Static Out-of-Band ECH + uTLS**: Zero DNS dependency for ECH; supports `utls` (`chrome`, `firefox`, `safari`, or a process-consistent `randomized` profile) and Go `stdlib` TLS 1.3.
- **1-RTT EKM-HMAC Mutual Auth**: Binds authentication directly to the TLS 1.3 handshake via RFC 5705 `ExportKeyingMaterial`, protected by a 64-shard bounded replay nonce cache.
- **Two-Stage Decoy Routing**:
  - **Stage 1 (L4)**: Non-TLS or non-ECH probes splice directly at the TCP layer to a real TLS decoy (`decoy.tls_addr`).
  - **Stage 2 (Silent HTTP Fallback)**: GREASE/invalid ECH, mismatched inner SNI, or failed HMAC silently replay to `decoy.http_upstream` with zero error leaks.
- **Multiplexed Pool & Zero-Alloc Relay**: Uses `smux` v2 (8 MiB receive window, 1 MiB per-stream window, 32 KiB max frame size) over a supervised, staggered-dial multi-connection pool with 32 KiB `sync.Pool` bidirectional relay buffers, clean TCP half-close propagation with idle timeout, and a 6-byte binary stream header.
- **First-Class Port Ranges & PROXY Protocol v2**: Single ports, contiguous 1:1 ranges, shifted ranges, many-to-one fan-in, `exclude_ports`, Exit-side `target_overrides`, and optional PROXY protocol v2 headers.
- **Anti-DPI & Self-Healing Resilience**: Two-stage per-session liveness (`Suspect`/`Dead`), randomized control heartbeats with random padding, graceful background connection rotation, event-driven zero-polling `GraceQueue` on Edge, per-slot Exponential Backoff + Full Jitter with 5s Healthy Reset on Exit, anti-abuse connection caps (`limits`), graceful `Drain` on `SIGTERM`/`SIGINT`, and local Unix socket observability (`gotunnel status`).
- **Alternate Link Modes for Restricted Networks**: Keep the default reverse TLS+ECH path, or switch `link.transport: icmp` (ChaCha20-Poly1305 + reliable stream + inner TLS) when TCP is blocked. `link.transport: https` carries the same inner TLS session inside ordinary HTTPS so Exit can connect directly or through a CDN. `link.topology: direct` makes Edge dial a listening Exit when inbound connections to Edge cannot land. Use `gotunnel probe --host <server>` or `gotunnel probe --url https://cdn.example.com` for a one-shot check, or `gotunnel probe edge|exit --peer <other>` for a two-sided light and heavy test of TCP, TLS, HTTPS, and ICMP. UDP underlays are intentionally omitted.

## Restricted-Network Modes

Default deployments stay on **reverse + TLS**: Exit dials Edge over TCP/443-style ports with ECH and uTLS. That remains the first choice.

When a path is filtered, test each server, then change one YAML knob at a time:

```bash
# One-shot reachability check (the remote side does not need a probe listener)
gotunnel probe --host edge.example.com --port 2087

# Normal HTTPS or CDN URL
gotunnel probe --url https://cdn.example.com
gotunnel probe https://cdn.example.com/health

# Two-sided probe like iperf: start both roles, then each side tests the other.
# Stop the tunnel first if it already owns the same port. ICMP tests need root.
# Edge:
gotunnel probe edge --port 2087 --peer 203.0.113.10
# Exit:
gotunnel probe exit --port 2087 --peer 198.51.100.20

# Two-sided HTTPS through a CDN. The CDN must forward /probe/* to the peer probe port.
gotunnel probe edge --port 2087 --peer 203.0.113.10 --https-url https://cdn.example.com
```

```yaml
# Encrypted ICMP fallback (needs root or CAP_NET_RAW on both sides)
link:
  topology: reverse
  transport: icmp
```

```yaml
# HTTPS underlay: works when Exit dials Edge directly or through a CDN.
# Keep the default reverse+tls path unless you need HTTPS/CDN.
link:
  topology: reverse
  transport: https
  http_path: "/api/v1/session"
# Exit server.addr can be the Edge host or the CDN hostname:
#   addr: "cdn.example.com:443"
```

```yaml
# Direct topology: Exit listens, Edge dials out to Exit
# Edge:
link:
  topology: direct
  transport: tls
  peer_addr: "exit.example.com:2087"
```

Initialize matching nodes with the same flags:

```bash
sudo gotunnel init edge --tunnel-port 2087 --transport icmp
sudo gotunnel init edge --tunnel-port 443 --transport https
sudo gotunnel init edge --tunnel-port 2087 --topology direct --peer-addr exit.example.com:2087
```

ICMP carries an encrypted reliable stream, then the existing TLS 1.3 + ECH + EKM-HMAC session. Throughput is lower than TCP, so keep ICMP as a fallback. HTTPS uses a normal TLS handshake plus split HTTP streams (GET downlink, sequenced POST uplink) so the same mode works directly and through a CDN that buffers request bodies. Direct mode is useful when the public listener must sit on Exit and Edge can only dial out.

## Quickstart

### 1. Initialize Edge

Generates ECH keys, a self-signed inner TLS certificate (`inner.crt` / `inner.key`), `/etc/gotunnel/edge.yaml`, and a `GTK1.` Join Token. All flags (`--public-host`, `--outer-sni`, `--decoy-tls`, `--out`, and `--forward`) are optional with smart defaults—a single minimal command works out of the box:

```bash
# Minimal setup: auto-detects public IP, uses www.cloudflare.com decoy/SNI,
# writes /etc/gotunnel/edge.yaml, and adds default forward 0.0.0.0:443 -> 127.0.0.1:443
sudo gotunnel init edge --tunnel-port 2087
```

Or customize your host, decoy, and forward rules explicitly:

```bash
sudo gotunnel init edge \
  --public-host edge.example.com \
  --tunnel-port 2087 \
  --decoy-tls www.cloudflare.com:443 \
  --outer-sni www.cloudflare.com \
  --inner-sni tunnel.internal \
  --forward 'ssh=0.0.0.0:2222->127.0.0.1:22' \
  --forward-range 'apps=0.0.0.0:20000-20099->127.0.0.1:20000-20099' \
  --out /etc/gotunnel/edge.yaml
```

> **Shell Quoting Note:** Always wrap `--forward` and `--forward-range` values containing `->` in single quotes (`'...'`). In `bash` and `zsh`, an unquoted `>` is interpreted as shell output redirection, which silently truncates the argument and creates an empty file in your current directory.

Inspect a generated Join Token (the shared secret is masked automatically):

```bash
gotunnel token decode 'GTK1.<payload>'
```

### 2. Initialize Exit from the Join Token

```bash
gotunnel init exit \
  --token 'GTK1.<payload>' \
  --pool-size 12 \
  --fingerprint chrome \
  --tls-engine utls \
  --out /etc/gotunnel/exit.yaml
```

`gotunnel init exit` automatically writes `tls.insecure_skip_verify: true` so Exit connects cleanly to Edge's self-signed inner certificate without manual editing.

### 3. Run Edge & Exit

```bash
# On Edge
gotunnel edge -c /etc/gotunnel/edge.yaml

# On Exit
gotunnel exit -c /etc/gotunnel/exit.yaml
```

### 4. Live Tunnel Monitoring & In-Tunnel Ping

```bash
# Live auto-refreshing terminal dashboard (auto-selects when 1 instance is running)
gotunnel status --watch
gotunnel status edge-2087 --watch --interval 1s

# Include per-session health table and active range ports
gotunnel status edge-2087 --verbose

# Machine-readable JSON (or NDJSON stream with --watch --json)
gotunnel status edge-2087 --json
gotunnel status edge-2087 --watch --json

# End-to-end data-path latency probe through the encrypted tunnel
gotunnel ping edge-2087 -n 5 -i 1s

# Probe every non-draining live session in the pool
gotunnel ping edge-2087 --all-sessions

# Verify upstream target TCP reachability via Exit
gotunnel ping edge-2087 --targets
```

### 5. Linux Kernel TCP Tuning (`gotunnel tune`)

GoTunnel never mutates kernel settings automatically on daemon startup. To enable BBR congestion control, FQ pacing, 16 MiB socket buffers, MTU probing, and disable slow-start after idle on Linux (recommended on both Edge and Exit):

```bash
# Apply reversible sysctl tuning (/etc/sysctl.d/99-gotunnel.conf)
sudo gotunnel tune

# Read-only check of current TCP sysctl settings and ulimit -n
gotunnel tune --check

# Revert by removing GoTunnel's sysctl/module drop-ins and reloading sysctl --system
sudo gotunnel tune --revert
```

## Parameter Reference

> **Production Pool Tuning:**
> - **Recommended `pool.size`:** Use `12` for standard workloads; increase to **`24`** for high-concurrency servers or high-latency/lossy WAN links (sweet spot; diminishing returns above 24–32). Avoid `1` in production.
> - **Size `edge.pool.max_connections` for Rotation:** Always set `max_connections` to at least **2×–3× `exit.pool.size`** (e.g., `max_connections: 64` when `pool.size: 24`) so make-before-break draining sessions carrying long-lived streams do not block new replacement sessions.

### Edge Parameters (`edge.yaml` & `init edge`)

| CLI Flag | YAML Key | Description |
| :--- | :--- | :--- |
| `--public-host` | `listen.public_host` | *(Optional)* Public IP address or domain name of the Edge server embedded in the `GTK1.` Join Token. If omitted, GoTunnel auto-detects the server's public IPv4 address (local interfaces first, then short-timeout HTTPS fallback). |
| `--tunnel-port` | `listen.tunnel_addr` | *(Optional)* Public TCP port Edge listens on for Exit tunnel connections (default `443`, listening on `[::]:<port>`). Use a port like `2087` if you keep the default port-`443` forward rule. |
| `--outer-sni` | `tls.outer_sni` | *(Optional)* Cleartext SNI visible on the wire in the ECH outer ClientHello (default `www.cloudflare.com`). |
| `--inner-sni` | `tls.inner_sni` | *(Optional)* Encrypted SNI inside the ECH inner ClientHello (default `tunnel.internal`). Hidden from passive observers and matched against Edge's inner TLS certificate. |
| `--decoy-tls` | `decoy.tls_addr` | *(Optional)* **Stage 1 (L4) anti-probing decoy** (`host:port`). Defaults to `<outer-sni>:443` (`www.cloudflare.com:443`). Non-TLS or non-ECH probes are spliced raw at TCP layer directly to this upstream TLS server; no local web server is required. |
| `--decoy-http` | `decoy.http_upstream` | *(Optional)* **Stage 2 (L7) anti-probing decoy** (`http://host:port`). Connections that fail ECH decryption, send a wrong inner SNI, or fail EKM-HMAC auth are silently replayed to this HTTP upstream instead of closing with an error. |
| `--forward` | `forwards[]` | *(Optional)* Repeatable single-port forward rule: `'name=listen_ip:port->target_host:port'`. If neither `--forward` nor `--forward-range` is passed, GoTunnel adds a default rule `default-443` (`0.0.0.0:443 -> 127.0.0.1:443`). |
| `--forward-range` | `forwards[]` | *(Optional)* Repeatable port-range forward rule: `'name=listen_ip:start-end->target_host:start-end'`, `'name=listen_ip:start-end->target_host'` (1:1), or `'name=listen_ip:start-end->target_host:port'` (fan-in). |
| `--out` / `-o` | *(file path)* | *(Optional)* Output YAML path. Defaults to `/etc/gotunnel/edge.yaml` for `init edge` and `/etc/gotunnel/exit.yaml` for `init exit` (parent directories are created automatically). |

### Forward Rule Options (`forwards[]`)

```yaml
forwards:
  # 1. Single port
  - name: "ssh"
    listen: "0.0.0.0:2222"
    target: "127.0.0.1:22"

  # 2. Contiguous 1:1 port range with excluded ports
  - name: "app-range-100"
    listen_ip: "0.0.0.0"
    listen_range: "20000-20099"
    target_host: "127.0.0.1"
    target_range: "20000-20099"
    exclude_ports: [20013, 20042]

  # 3. Shifted range with PROXY protocol v2 (passes real client IP to backend)
  - name: "shifted-services"
    listen_ip: "0.0.0.0"
    listen_range: "30000-30049"
    target_host: "127.0.0.1"
    target_range: "10000-10049"
    proxy_protocol: true

  # 4. Many-to-one fan-in (all ports in listen_range forward to one backend port)
  - name: "ingress-fan-in"
    listen_ip: "0.0.0.0"
    listen_range: "40000-40019"
    target_host: "127.0.0.1"
    target_range: "8080"
```

- **`exclude_ports`**: Skips specific ports inside a `listen_range` without splitting the rule.
- **`proxy_protocol: true`**: Prepends a binary **PROXY protocol v2** header containing the original client IP and port before relaying application bytes (your backend service must have PROXY protocol v2 enabled).

### Exit Parameters (`exit.yaml` & `init exit`)

| CLI Flag | YAML Key | Description |
| :--- | :--- | :--- |
| `--pool-size` | `pool.size` | Number of persistent multiplexed tunnel connections kept open to Edge (default **`12`**; Edge defaults to `pool.max_connections: 24` for 2× rotation headroom; slot 0 dials immediately and remaining slots stagger by 100–500 ms). Recommended ranges: **`4–6`** for light/personal traffic, **`8–12`** for medium or busy multi-user servers, **`12–16`** for heavy throughput or high-latency links. |
| `--mux` | `pool.mux` | Stream multiplexer engine: **`smux`** (smux v2; 8 MiB receive window, 1 MiB stream window, 32 KiB max frame size). |
| *(config)* | `pool.rotation_min_age` / `rotation_max_age` | Graceful background connection rotation window (defaults `20m`–`60m`; set both to `0s` to disable). Dials a fresh replacement first and drains the old session without interrupting active streams. |
| `--tls-engine` | `tls.engine` | **`utls`** (default; mimics real browser TLS fingerprints) or **`stdlib`** (Go standard library TLS 1.3; simpler fallback if a specific uTLS fingerprint ever has compatibility issues). |
| `--fingerprint` | `tls.fingerprint` | Browser ClientHello fingerprint used when `tls.engine: utls`: `chrome` (default), `firefox`, `safari`, or `randomized` (selects one browser profile at startup and keeps it consistent for the process lifetime). |
| *(auto-set)* | `tls.insecure_skip_verify` | Defaults to `true` in `gotunnel init exit` because `gotunnel init edge` generates a self-signed certificate for `inner_sni`. **Why this is safe:** peer authenticity is still cryptographically enforced by static out-of-band ECH keys and 1-RTT RFC 5705 EKM-bound HMAC-SHA256 mutual authentication using the shared secret—an attacker without the secret cannot complete a session. Set to `false` only if you install a CA-trusted certificate for `inner_sni`. |

### Resilience & Anti-Abuse Limits (`resilience` & `limits`)

| YAML Key | Default | Description |
| :--- | :--- | :--- |
| `resilience.suspect_after` | `8s` | Stops assigning new streams to a quiet session while keeping existing streams alive (recovers immediately on any inbound traffic). |
| `resilience.dead_after` | `25s` | Closes and evicts a session with no inbound activity for this duration. |
| `resilience.heartbeat_min_interval` / `max_interval` | `2s` / `5s` | Randomized control-channel heartbeat interval (each ping/pong includes random padding bytes). |
| `resilience.grace_period` | `10s` *(Edge)* | How long Edge holds newly arrived inbound client connections in `GraceQueue` while waiting for Exit to reconnect before dropping them. |
| `resilience.grace_queue_size` | `256` *(Edge)* | Maximum number of pending inbound client connections queued during a temporary disconnect. |
| `resilience.tcp_user_timeout` | `30s` | Linux `TCP_USER_TIMEOUT` for detecting dead/blackholed TCP sockets without false drops on lossy links. |
| `resilience.tcp_keepalive_idle` / `interval` / `count` | `15s` / `5s` / `3` | OS-level TCP keepalive probes to prevent NAT/firewall idle timeouts. |
| `resilience.smux_keepalive_interval` / `timeout` | `10s` / `30s` | Multiplexer-layer keepalive pings and dead-session timeout (always aligned at or above `dead_after + 5s`). |
| `auth.max_clock_skew` | `120s` *(Edge)* | Allowed clock drift between Edge and Exit for EKM-HMAC handshake timestamps. |
| `limits.max_unauth_conns` | `64` *(Edge)* | Maximum concurrent unauthenticated / decoy-probing connections on Edge's tunnel port. |
| `limits.max_conns_per_port` | `2048` *(Edge)* | Maximum concurrent inbound client connections per forwarded listen port. |
| `limits.max_conns_per_ip` | `128` *(Edge)* | Maximum concurrent inbound client connections per source IP (`0` disables the per-IP cap). |

See `configs/edge.example.yaml` and `configs/exit.example.yaml` for complete annotated configuration files.

## Logging

GoTunnel uses structured logging (`log/slog`) with optional automatic log rotation via `lumberjack`.

### Configuration Options (`logging`)

| Key | Values / Default | Description |
| :--- | :--- | :--- |
| `level` | `debug`, `info` *(default)*, `warn`, `error` | Minimum log severity. Use `info` for normal operation and `debug` to trace individual stream/dial events. |
| `format` | `json` *(default)*, `text` | `json` for log collectors (`journald`, Loki, ELK) or `text` for clean human-readable terminal output. |
| `file` | `""` *(stderr)* | Optional file path (for example, `/var/log/gotunnel/edge.log`). When set, GoTunnel rotates logs automatically. |
| `max_size_mb` | `50` | Maximum size in MB before rotating the log file. |
| `max_backups` | `5` | Maximum number of old rotated log files to keep. |
| `max_age_days` | `14` | Maximum retention period in days for rotated files. |
| `compress` | `false` *(or `true`)* | Gzip-compress rotated backup files. |

### Switching Between `text` and `json` Logs

Human-readable console output (`text`):

```yaml
logging:
  level: "info"
  format: "text"
```

Structured JSON with automatic file rotation (`json`):

```yaml
logging:
  level: "info"
  format: "json"
  file: "/var/log/gotunnel/edge.log"
  max_size_mb: 50
  max_backups: 5
  max_age_days: 14
  compress: true
```

### What Healthy `INFO` Logs Look Like

When Edge starts, it prints a single startup summary, one line per forward rule (even for 100-port ranges), and then transitions to `tunnel UP` as soon as Exit connects:

```text
INFO GoTunnel Edge started version=v0.1.1 commit=de2bdb7 mode=edge tunnel_addr=[::]:443 mux=smux outer_sni=www.cloudflare.com inner_sni=tunnel.internal grace_period=10s grace_queue_size=256 admin_socket=/run/gotunnel/edge.sock
INFO listening forward rule: ssh (0.0.0.0:2222 -> 127.0.0.1:22)
INFO listening forward rule: apps (0.0.0.0:20000-20099 -> 127.0.0.1:20000-20099, 100 ports)
INFO waiting for Exit node to connect tunnel_addr=[::]:443
INFO tunnel UP: Exit connected session_id=sess-1 healthy_sessions=1 remote_addr=203.0.113.10:51234 role=control
INFO synced forward rules to Exit rule_count=2 total_ports=101
```

On Exit, a healthy startup and pool bring-up looks like:

```text
INFO GoTunnel Exit started version=v0.1.1 commit=de2bdb7 mode=exit server_addr=edge.example.com:443 pool_size=8 tls_engine=utls fingerprint=chrome mux=smux admin_socket=/run/gotunnel/exit.sock
INFO connecting to Edge server_addr=edge.example.com:443 pool_target=8
INFO tunnel UP: connected to Edge server_addr=edge.example.com:443 healthy=1/8
INFO tunnel pool ready healthy=8/8 mux=smux tls_engine=utls
INFO synced forward rules from Edge rule_count=2 total_ports=101
```

If Exit disconnects or Edge is temporarily unreachable, both sides emit clear `WARN` state transitions (`tunnel degraded` / `tunnel DOWN`) and rate-limited 15-second summaries instead of flooding your terminal with per-connection errors.

## Service Management (`gotunnel svc`)

Manage single or multiple Edge and Exit `systemd` instances directly from the CLI (`gotunnel service` / short alias `gotunnel svc`). Each instance gets collision-free paths (`/etc/gotunnel/<name>.yaml`, `/run/gotunnel/<name>.sock`, `/var/log/gotunnel/<name>.log`, and `/etc/gotunnel/<name>-inner.{crt,key}`), `Type=notify` readiness signaling, port-conflict checks, and exit code `78` crash-loop protection.

```bash
# One-shot init + install + start (auto-named edge-2087 and edge-2088)
sudo gotunnel init edge --tunnel-port 2087 --forward 'p8443=0.0.0.0:8443->127.0.0.1:8443' --install
sudo gotunnel init edge --tunnel-port 2088 --forward 'p9443=0.0.0.0:9443->127.0.0.1:9443' --install

# Or initialize an Exit instance (auto-named exit-<edge-host>-<port>, or custom --name)
sudo gotunnel init exit --token 'GTK1.<payload>' --name exit-eu --install

# Install an existing config file as a systemd service
sudo gotunnel svc install -c /etc/gotunnel/edge-2087.yaml

# Day-to-day management (short aliases: ls, st, l, rs, rm)
gotunnel svc ls                   # list all installed units (running & stopped)
gotunnel svc st edge-2087         # systemd state + live admin socket summary
gotunnel status edge-2087         # smart status lookup (auto-selects if 1 live socket)
gotunnel svc logs edge-2087 -f    # stream journalctl logs (-n 100 default)
sudo gotunnel svc rs edge-2087    # restart one instance (or `svc rs all` / `svc stop all`)
sudo gotunnel svc rm edge-2087 --purge  # stop, disable, remove unit + unshared files
```

## Building from Source & Cutting a GitHub Release

```bash
make lint        # gofmt + go vet
make test        # go test -race -count=1 ./...
make build       # static CGO_ENABLED=0 binary with embedded version metadata
make cross-build # linux/amd64 and linux/arm64 static binaries in dist/
```

To trigger an automated Linux release (`linux/amd64` + `linux/arm64`) via `.github/workflows/release.yml`:

```bash
git push origin main
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```
