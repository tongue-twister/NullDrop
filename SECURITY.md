# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.3.x` | Yes |
| `< 2.3` | No — please upgrade to the latest `2.3.x` release |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report vulnerabilities privately via
[GitHub Private Vulnerability Reporting](https://github.com/tongue-twister/NullDrop/security/advisories/new).

Include as much of the following as you can:

- Affected component (`crates/crypto`, `crates/relay`, `crates/cli`,
  `crates/license`, `web/`, or CI/packaging) and version (`nulldrop --version`).
- A clear reproduction scenario or proof of concept.
- Your assessment of the impact relative to the threat model.

We aim to acknowledge reports within 72 hours and coordinate a fix and
disclosure timeline with the reporter.

## Threat Model & Scope

NullDrop's security guarantees and explicit non-goals are defined normatively in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md):

- **In scope:** Breaking confidentiality/integrity of the STREAM AEAD wire
  format (`docs/FORMAT.md`), leaking the URL `#fragment` DEK or plaintext to the
  relay or browser storage, bypassing one-time claim deletion, bypassing Tor
  `socks5h://` fail-closed mode, forging or replaying Ed25519 licenses, or
  bypassing `/admin/*` authentication and CSRF controls.
- **Explicitly out of scope (known limitations):**
  - Traffic-timing correlation by a global passive observer (**A3**). Tor raises
    the cost of correlation; it does not eliminate it.
  - Physical media recovery (SSD wear-leveling or copy-on-write filesystem
    remnants) after relay file unlink.
  - Compromised sender or receiver endpoints (malware/keyloggers on the user's
    device).

## Verifying Official Releases

Every official release binary is published with:

1. **SHA-256 checksums** (`SHA256SUMS.txt`):
   ```sh
   sha256sum -c --ignore-missing SHA256SUMS.txt
   ```
2. **GitHub SLSA Build Provenance** (recommended):
   ```sh
   gh attestation verify nulldrop-<version>-<platform> \
     --repo tongue-twister/NullDrop
   ```
3. **Keyless Sigstore Cosign bundle** (`<binary>.sigstore.json`):
   ```sh
   cosign verify-blob \
     --bundle nulldrop-<version>-<platform>.sigstore.json \
     --certificate-identity-regexp 'https://github\.com/tongue-twister/NullDrop/.*' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     nulldrop-<version>-<platform>
   ```
