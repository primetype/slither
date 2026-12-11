# Security Policy

This file says how to report a vulnerability in `slither`. What the
protocol guarantees, against whom, and where it stops is in
[docs/security.md](docs/security.md).

## Audit status

**slither has not been independently audited.** The design borrows
deliberately from audited and widely deployed protocols (WireGuard's
handshake shape and timers, QUIC's frames and recovery), but this
implementation has received no third-party security review, and the
borrowed pedigree does not transfer. Weigh that when deciding what to
protect with it. The cryptography itself comes from
[`hiss`](https://github.com/primetype/hiss), which has its own security
policy.

## Reporting a vulnerability

**Please report security issues privately. Do not open a public issue or
pull request for a suspected vulnerability.**

Use GitHub's private vulnerability reporting:

**<https://github.com/primetype/slither/security/advisories/new>**

(Repository -> **Security** tab -> **Report a vulnerability**.)

Please include enough detail to reproduce: the affected packet, frame or
handshake path, the suite in use, a proof of concept or failing test if
you have one, and the version or commit.

## Supported versions

Only the latest published release receives security fixes.
