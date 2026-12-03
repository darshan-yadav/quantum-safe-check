# Contributing

Issues and pull requests are welcome.

## Development

The project has no dependencies. You need Node.js linked against OpenSSL 3.5 or newer:

```bash
node -p process.versions.openssl
node --test
node cli.js www.cloudflare.com github.com
node cli.js serve
```

To test the container:

```bash
docker build -t quantum-safe-check .
docker run --rm quantum-safe-check www.cloudflare.com
```

## Guidelines

- Keep it dependency-free. The probe, server and CLI use only the Node.js standard library.
- The probe logic lives in `lib/check.js` and is shared by the CLI and the server. Put behaviour changes there.
- Add or update a test in `test/` for parsing and address-filtering changes. Tests must not depend on third-party hosts.
- If a change affects verdicts, say in the pull request which real hosts you checked and what they returned.
- Remediation text must be accurate. Link a primary source (vendor documentation, a specification) for any new configuration advice.
- Update the README when flags, configuration or behaviour change.

## Security issues

See [SECURITY.md](SECURITY.md). Do not report vulnerabilities in public issues.
