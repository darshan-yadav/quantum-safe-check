# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: go to the [Security tab](https://github.com/darshan-yadav/quantum-safe-check/security/advisories/new) of this repository and choose "Report a vulnerability". Include what you found, how to reproduce it, and the version or commit you tested.

You can expect an acknowledgement within 7 days. Fixes are released as a new version, and the advisory is published once a fix is available.

## Supported versions

Only the latest release and the `latest` image tag receive security fixes.

## Scope

Areas of particular interest:

- Ways to make a hosted instance connect to private, loopback or reserved addresses despite the default block (server-side request forgery).
- Ways for another website to drive the API from a visitor's browser.
- Anything that produces a false "quantum-safe" verdict.

The tool makes outbound TLS connections to hosts supplied by its users. That is its purpose and is not a vulnerability in itself.

## Verifying the image

Published images carry a build provenance attestation:

```bash
gh attestation verify oci://ghcr.io/darshan-yadav/quantum-safe-check:latest --owner darshan-yadav
```
