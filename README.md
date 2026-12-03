# Quantum-Safe Check

Check whether a TLS endpoint protects its key exchange with a post-quantum algorithm (ML-KEM), and get concrete steps to fix it when it does not.

It ships as one small Node.js project with no dependencies, usable three ways:

- **Web app**: a single search box. Enter a URL, get a verdict, the evidence, and remediation steps.
- **CLI**: pass one or more hosts, get a pass or fail exit code. Built for CI pipelines.
- **Docker image**: runs either of the above.

![Home page](docs/screenshots/home.png)

## Why this matters

Traffic encrypted with classical key exchange (X25519, P-256, RSA) can be recorded today and decrypted later by anyone who builds a large enough quantum computer. Hybrid key exchange such as `X25519MLKEM768` closes that gap now. Most current browsers already offer it, so the remaining work is on the server side.

## What it checks

For each target the tool opens real TLS handshakes from wherever it runs:

1. A baseline handshake to record the TLS version, cipher suite and certificate.
2. One TLS 1.3 handshake per ML-KEM group, offering only that group: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM768`, `MLKEM1024`. A group counts as supported only if that handshake completes.
3. Whether the server picks a post-quantum group when offered a mixed list.

| Verdict | Meaning | CLI label | Exit code |
|---|---|---|---|
| `quantum-safe` | Accepts an ML-KEM group and prefers it | `PASS` | 0 |
| `pq-not-preferred` | Accepts ML-KEM but picks a classical group from a mixed offer | `WARN` | 0 (1 with `--strict`) |
| `not-quantum-safe` | Refuses every ML-KEM group, or has no TLS 1.3 | `FAIL` | 1 |
| `inconclusive` | Probes timed out or were reset instead of refused | `UNKNOWN` | 2 |
| `unreachable` | DNS or connection failure | `ERROR` | 2 |

The certificate's signature algorithm is reported too. Public certificate authorities do not issue post-quantum (ML-DSA) certificates for the web yet, so a classical certificate does not fail the check.

## Screenshots

A server with hybrid key exchange:

![Quantum-safe result](docs/screenshots/quantum-safe.png)

A server without it, with the fix guidance:

![Not quantum-safe result](docs/screenshots/not-quantum-safe.png)

## Quick start

### Docker

```bash
docker run --rm -p 8787:8787 ghcr.io/darshan-yadav/quantum-safe-check:latest
```

Open `http://localhost:8787`. Append `?q=example.com` to link straight to a result.

To build the image yourself:

```bash
docker build -t quantum-safe-check .
```

### Node.js

Requires Node.js linked against OpenSSL 3.5 or newer (`node -p process.versions.openssl`). The tool exits with a clear message if ML-KEM is missing.

```bash
git clone https://github.com/darshan-yadav/quantum-safe-check.git
cd quantum-safe-check
node cli.js serve
```

## CLI

```bash
node cli.js www.cloudflare.com github.com internal.example.com:8443
```

```text
PASS    www.cloudflare.com  TLSv1.3, accepts X25519MLKEM768
FAIL    github.com          TLSv1.3, refuses ML-KEM, uses X25519
```

The same through Docker, with no Node.js install:

```bash
docker run --rm ghcr.io/darshan-yadav/quantum-safe-check:latest www.cloudflare.com github.com
```

| Option | Effect |
|---|---|
| `--json` | Print full results as a JSON array |
| `--strict` | Also fail when ML-KEM is supported but not preferred |
| `--timeout <ms>` | Per-handshake timeout, default 8000 |
| `--quiet` | Print failures only |

Targets can be hostnames, `host:port`, or full URLs. The CLI can reach private addresses, so it works for internal services.

## Use in CI

The exit code makes the check a gate: `0` passes, `1` means a target is not quantum-safe, `2` means a target could not be assessed.

### GitHub Actions

```yaml
name: quantum-safe
on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Check TLS endpoints for post-quantum key exchange
        run: >
          docker run --rm -e GITHUB_ACTIONS
          ghcr.io/darshan-yadav/quantum-safe-check:latest
          --strict www.example.com api.example.com
```

Passing `GITHUB_ACTIONS` through makes failures show up as annotations on the run.

### GitLab CI

```yaml
quantum-safe:
  image:
    name: ghcr.io/darshan-yadav/quantum-safe-check:latest
    entrypoint: [""]
  script:
    - node /app/cli.js --strict www.example.com api.example.com
```

### Any other runner

```bash
docker run --rm ghcr.io/darshan-yadav/quantum-safe-check:latest --json www.example.com > pq-report.json
```

The runner must be able to reach the targets on their TLS port. To test an endpoint before it is public, run the job on a runner inside that network.

## Deploy the web app

The container listens on port 8787 over plain HTTP and is stateless, so it runs on any container host. Put it behind your usual TLS-terminating reverse proxy or load balancer.

### Docker Compose

```yaml
services:
  quantum-safe-check:
    image: ghcr.io/darshan-yadav/quantum-safe-check:latest
    restart: unless-stopped
    ports:
      - "8787:8787"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
```

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8787` | Listen port |
| `HOST` | `127.0.0.1` (`0.0.0.0` in the image) | Bind address |
| `ALLOW_PRIVATE` | off unless bound to loopback | Set to `1` to allow targets that resolve to private or reserved addresses |
| `MAX_CONCURRENT` | `10` | Checks running at once before the API answers 429 |

### Before exposing it to the internet

The app makes outbound TLS connections to hosts that visitors choose. The defaults account for that, and you should know what they are:

- Targets that resolve to private, loopback, link-local or reserved addresses are refused, and each check is pinned to the address that was vetted. Leave `ALLOW_PRIVATE` unset on a public deployment.
- IP literals are not accepted as targets, only DNS names.
- The API rejects cross-site browser requests and caps concurrent checks. Add per-client rate limiting at your proxy.
- The container runs as a non-root user and needs no writable filesystem.

For an internal deployment that should scan internal servers, set `ALLOW_PRIVATE=1` and restrict who can reach the app.

### HTTP API

```bash
curl "http://localhost:8787/api/check?host=example.com&port=443"
```

Returns the same JSON object the CLI prints with `--json`. `GET /api/health` is the liveness endpoint.

## Fixing a failing server

The web app shows steps matched to the result. In short:

1. **Find where TLS terminates.** If a CDN, WAF or load balancer sits in front, that is the device to change.
2. **Enable TLS 1.3** if it is off. ML-KEM groups are defined only for TLS 1.3.
3. **Use a TLS library with ML-KEM**: OpenSSL 3.5 or newer, Go 1.24 or newer, JDK 27 or newer ([JEP 527](https://openjdk.org/jeps/527)), or a current BoringSSL.
4. **List `X25519MLKEM768` first**, keeping classical groups after it for older clients.
5. **Test through middleboxes.** The hybrid ClientHello is larger and usually spans two packets.
6. **Run the check again.**

nginx built against OpenSSL 3.5 or newer ([nginx on PQC support](https://blog.nginx.org/blog/pqc-nginx)):

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Apache httpd with mod_ssl on OpenSSL 3.5 or newer:

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

HAProxy, in the `global` section:

```haproxy
ssl-default-bind-options ssl-min-ver TLSv1.2
ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1
```

Directive names can differ between versions. Confirm against the manual for the version you run.

## Limitations

- The result describes the endpoint as seen from where the tool runs. A TLS-inspecting proxy on the path will be measured instead of the real server.
- It covers the connection to the edge. If a CDN terminates TLS, the hop from the CDN to your origin is not tested. Point the tool at the origin directly to test that.
- Only one resolved address is tested per run. Fleets with mixed configurations can give different answers on different runs.
- Key exchange is what gets a pass or fail. Certificate signatures are reported, not graded.
- Only TLS over TCP is probed. QUIC (HTTP/3) is not tested separately.

## Project layout

```text
cli.js              command line entry point (check and serve)
server.js           web server and JSON API
lib/check.js        the TLS probe, shared by both
public/index.html   the web page
Dockerfile          container image
```

## License

MIT. See [LICENSE](LICENSE).
