# Security Policy

## Supported Versions

Cryptal is pre-1.0 software. Security fixes are applied to the **latest commit on `main`**
and to the **latest published release** only. Older releases are not backported.

| Version | Supported |
|---------|-----------|
| `main` (latest) | Yes |
| Latest release | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately via **GitHub Security Advisories**:

> <https://github.com/wazag/cryptal/security/advisories/new>

Include as much detail as you can:

- A description of the vulnerability and its impact.
- Steps to reproduce or a proof-of-concept (attacker model, prerequisites, expected vs. actual outcome).
- The affected component(s) — daemon, client library, Python SDK, or crypto layer.
- Any suggested mitigations you have in mind.

### Response Timeline

| Event | Target |
|-------|--------|
| Acknowledgement | Within **72 hours** of receipt |
| Triage / initial assessment | Within **7 days** |
| Fix or remediation plan | Within **30 days** for critical/high; reasonable effort for lower |
| Public disclosure | Coordinated with reporter after fix is available |

We will credit reporters in the changelog unless they prefer anonymity.

## Scope

### In Scope

The following areas are considered security-sensitive and reports are welcomed:

- **Cryptographic layer** — AES-256-GCM key derivation, nonce reuse, root-key
  handling, or any secret that can be recovered by a non-root local user.
- **Token authentication** — bearer-token generation, validation, or revocation
  on the TCP transport.
- **TCP/TLS transport** — downgrade attacks, certificate handling, or unauthenticated
  access to any TCP endpoint.
- **Daemon trust model** — the Unix-domain-socket (UDS) interface is intentionally
  trusted (same-user, same-host); the TCP interface requires a valid bearer token.
  Any bypass of the TCP auth gate is in scope.
- **Privilege escalation** — any path by which a non-privileged user can read or
  write secrets belonging to another user.
- **Dependency vulnerabilities** — critical CVEs in transitive dependencies that
  affect the confidentiality or integrity of stored secrets.

### Out of Scope

The following are not considered vulnerabilities in cryptal's threat model:

- Attacks that require root or local-administrator access and the ability to read
  the daemon's data directory. **Root-key compromise = full data compromise, by
  design.** Cryptal is a local tool; it does not defend against a fully compromised
  host.
- Denial-of-service by exhausting local resources (disk, memory, CPU) on a
  machine the attacker already controls.
- Social-engineering attacks against the maintainer.
- Vulnerabilities in development-only tools (e.g. `ruff`, `cargo-audit`) that
  do not affect the shipped binary.

## Trust Model

Cryptal is a **local, infrastructure-free** secrets manager. Its security properties
are:

- **Confidentiality at rest** — secrets are encrypted with AES-256-GCM using a
  root key stored in the user's data directory. An attacker with read access to
  the data directory but without the root key cannot recover plaintext secrets.
- **UDS transport** — the Unix-domain socket accepts connections from the same
  OS user without additional authentication. This is intentional: the socket
  is owned by the user and protected by filesystem permissions.
- **TCP transport** — when the daemon listens on TCP (optional, for remote or
  cross-process access), every request must carry a valid bearer token. No token
  = no access.
- **Root key** — losing or leaking the root key means all stored secrets are
  compromised. There is no key-escrow mechanism. This is a local tool; it
  explicitly does not defend against a root-compromised machine.

## Disclosure Policy

We follow a **coordinated disclosure** process. We ask reporters to give us a
reasonable time to produce a fix before publishing details publicly. We aim to
be transparent about vulnerabilities once patches are available.
