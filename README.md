# GoTunnel

GoTunnel is a single-binary, ECH-enabled reverse TCP tunnel written in Go. An **Exit** node behind NAT/firewalls dials out to a public **Edge** node over TLS 1.3 with static out-of-band Encrypted Client Hello (ECH) and uTLS browser mimicry, enabling high-throughput single-port and port-range TCP forwarding with two-stage decoy indistinguishability.

## Quick Install (Linux)

Install the latest release (`linux/amd64` or `linux/arm64`) to `/usr/local/bin/gotunnel`:

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | bash
```

Install a specific version or into a custom directory (no `sudo` required):

```bash
curl -fsSL https://raw.githubusercontent.com/sahmadiut/gotunnel/main/install.sh | VERSION=v0.1.0 INSTALL_DIR=$HOME/.local/bin bash
```

## Architecture & Key Features

- **Single Binary (`gotunnel`)**: Runs as `edge`, `exit`, or auto-detected `run`, plus `init`, `token`, `status`, and `version`.
- **Static Out-of-Band ECH + uTLS**: Zero DNS dependency for ECH; supports `utls` (`chrome`, `firefox`, `safari`, `randomized`) and Go `stdlib` TLS 1.3.
- **1-RTT EKM-HMAC Mutual Auth**: Binds authentication directly to the TLS 1.3 handshake via RFC 5705 `ExportKeyingMaterial`, protected by a 64-shard bounded replay nonce cache.
- **Two-Stage Decoy Routing**:
  - **Stage 1 (L4)**: Non-TLS or non-ECH probes splice directly at TCP layer to a real TLS decoy (`decoy.tls_addr`).
  - **Stage 2 (Silent HTTP Fallback)**: GREASE/invalid ECH, mismatched inner SNI, or failed HMAC silently replay to `decoy.http_upstream` with zero error leaks.
- **Multiplexed Pool & Zero-Alloc Relay**: Supports `smux` v2 (default) and `h2` over a supervised multi-connection pool with 32 KiB `sync.Pool` bidirectional relay buffers and a 6-byte binary stream header.
- **First-Class Port Ranges & PROXY Protocol v2**: Single ports, contiguous 1:1 ranges, shifted ranges, fan-in, `exclude_ports`, Exit-side `target_overrides`, and optional PROXY protocol v2 headers.
- **Self-Healing Resilience**: Event-driven zero-polling `GraceQueue` on Edge, per-slot Exponential Backoff + Full Jitter with 5s Healthy Reset on Exit, automatic control channel failover, graceful `Drain` on `SIGTERM`/`SIGINT`, and local Unix socket observability (`gotunnel status`).

## Quickstart

### 1. Initialize Edge (generates ECH keys, inner cert, `edge.yaml`, and Join Token)

```bash
gotunnel init edge \
  --public-host edge.example.com \
  --tunnel-port 443 \
  --decoy-tls 127.0.0.1:8443 \
  --decoy-http http://127.0.0.1:8080 \
  --outer-sni cdn.example.com \
  --inner-sni tunnel.internal \
  --forward ssh=0.0.0.0:2222->127.0.0.1:22 \
  --forward-range apps=0.0.0.0:20000-20099->127.0.0.1:20000-20099 \
  --out /etc/gotunnel/edge.yaml
```

Inspect a generated Join Token (secret is masked automatically):

```bash
gotunnel token decode GTK1.<payload>
```

### 2. Initialize Exit from the Join Token

```bash
gotunnel init exit \
  --token GTK1.<payload> \
  --pool-size 8 \
  --fingerprint chrome \
  --tls-engine utls \
  --mux smux \
  --out /etc/gotunnel/exit.yaml
```

### 3. Run Edge & Exit

```bash
# On Edge
gotunnel edge -c /etc/gotunnel/edge.yaml

# On Exit
gotunnel exit -c /etc/gotunnel/exit.yaml
```

### 4. Inspect Runtime Status

```bash
# Compact summary (pool health, control RTT, decoy/auth, GraceQueue, per-rule totals)
gotunnel status -s /run/gotunnel/edge.sock

# Include per-port breakdown for active range ports
gotunnel status -s /run/gotunnel/edge.sock --verbose

# Machine-readable JSON
gotunnel status -s /run/gotunnel/edge.sock --json
```

## Port-Range Configuration Examples

```yaml
forwards:
  # Single port
  - name: "ssh"
    listen: "0.0.0.0:2222"
    target: "127.0.0.1:22"

  # Contiguous 1:1 100-port range with excluded port
  - name: "app-range-100"
    listen_ip: "0.0.0.0"
    listen_range: "20000-20099"
    target_host: "127.0.0.1"
    target_range: "20000-20099"
    exclude_ports: [20013]

  # Shifted range with PROXY protocol v2
  - name: "shifted-services"
    listen_ip: "0.0.0.0"
    listen_range: "30000-30049"
    target_host: "127.0.0.1"
    target_range: "10000-10049"
    proxy_protocol: true
```

See `configs/edge.example.yaml` and `configs/exit.example.yaml` for full configuration references.

## Systemd Deployment

```bash
sudo install -m 0755 gotunnel /usr/local/bin/gotunnel
sudo mkdir -p /etc/gotunnel /var/log/gotunnel

# On Edge
sudo cp deploy/gotunnel-edge.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gotunnel-edge

# On Exit
sudo cp deploy/gotunnel-exit.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gotunnel-exit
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
