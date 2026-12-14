# slither documentation

Index for a person or an AI agent arriving cold. Every file is standalone.

<a id="idx-1"></a>

## IDX-1 · What slither is

slither is a Rust crate: an encrypted, authenticated peer-to-peer transport
over UDP in which peers are public keys (no certificates). It carries
reliable messages, ordered streams and unreliable datagrams, behind a
classical Noise IK handshake (P-256, P-384, P-521, X25519, X448) or a
post-quantum pqIK handshake over ML-KEM-768 or ML-KEM-1024. The
specification also defines a first-contact profile (pqXXpsk1), in which
two peers that share only a one-time secret meet and learn each other's
static key. The wire is specified in [spec/](spec/00-overview.md) well
enough to write a second implementation that connects to this one.

<a id="idx-2"></a>

## IDX-2 · Reading paths

**Use it.** [quickstart.md](quickstart.md), then
[integrating.md](integrating.md), then the API on
[docs.rs](https://docs.rs/slither). To pair peers that know no key of
each other yet: [first-contact.md](first-contact.md).

**Understand the design.** [how-it-works.md](how-it-works.md), then
[security.md](security.md). Diagrams are in this directory and
[img/](img/).

**Implement it.** [spec/00-overview.md](spec/00-overview.md),
then 01 to 13 in order (the handshake is 04 or 05, with 06 for the shared
rules; [16-first-contact](spec/16-first-contact.md) for a first-contact
endpoint), with [14-constants](spec/14-constants.md) open for values and
[15-test-vectors](spec/15-test-vectors.md) to check your bytes.

**Audit it.** [security.md](security.md), [06](spec/06-admission.md),
[03](spec/03-noise.md), [16](spec/16-first-contact.md) for a
first-contact endpoint, then [SECURITY.md](../SECURITY.md).

<a id="idx-3"></a>

## IDX-3 · Files and questions

| File | Answers | Reader |
|---|---|---|
| [../README.md](../README.md) | What slither is, install, limits | deciding |
| [../CHANGELOG.md](../CHANGELOG.md) | What changed per release | upgrading |
| [../SECURITY.md](../SECURITY.md) | Reporting, supported versions, audit status | reporter |
| [quickstart.md](quickstart.md) | Install to first message, classical and ML-KEM (QS) | new user |
| [integrating.md](integrating.md) | What to decide and do before production (INT) | integrator |
| [first-contact.md](first-contact.md) | Pairing two peers through a one-time secret: code, outcomes, duties, limits (FXG) | user |
| [how-it-works.md](how-it-works.md) | The design, high to low level (HOW) | reviewer |
| [security.md](security.md) | Guarantees, threat model, DoS, limits (SEC) | auditor |
| [performance.md](performance.md) | What is measured, how, results (PERF) | sizing |
| [spec/00-overview.md](spec/00-overview.md) | Scope, notation, terms, suites, map (OV) | all |
| [spec/01-packets.md](spec/01-packets.md) | Packet layouts, exact lengths (PKT) | implementer |
| [spec/02-mac1.md](spec/02-mac1.md) | The keyed-hash gate (MAC) | implementer |
| [spec/03-noise.md](spec/03-noise.md) | Protocol names, DH/KEM, tokens (NZ) | implementer |
| [spec/04-handshake-dh.md](spec/04-handshake-dh.md) | Classical handshake, timers (HD) | implementer |
| [spec/05-handshake-kem.md](spec/05-handshake-kem.md) | Post-quantum handshake, fragments (HK) | implementer |
| [spec/06-admission.md](spec/06-admission.md) | Cost order, rate limit, guard, tie-break (AD) | implementer, auditor |
| [spec/07-session.md](spec/07-session.md) | Keys, counter, replay, keepalive, roaming (SE) | implementer |
| [spec/08-frames.md](spec/08-frames.md) | Frame table and layouts (FR) | implementer |
| [spec/09-streams.md](spec/09-streams.md) | Stream IDs, lifecycle, messages (ST) | implementer |
| [spec/10-flow-control.md](spec/10-flow-control.md) | Limits and windows (FC) | implementer |
| [spec/11-datagrams.md](spec/11-datagrams.md) | Unreliable datagrams (DG) | implementer |
| [spec/12-recovery.md](spec/12-recovery.md) | ACK, loss, PTO, congestion (RC) | implementer |
| [spec/13-close.md](spec/13-close.md) | Closing, error codes, endings (CL) | implementer |
| [spec/14-constants.md](spec/14-constants.md) | Every constant, value and class (CN) | all |
| [spec/15-test-vectors.md](spec/15-test-vectors.md) | Hex vectors (TV) | implementer, tester |
| [spec/16-first-contact.md](spec/16-first-contact.md) | First contact through a shared secret, pqXXpsk1 (FX) | implementer, auditor |

Which section for which question:

- Why must `accept()` loop? [INT-2](integrating.md#int-2). Why a panic at build? [INT-1](integrating.md#int-1).
- Which suite? [INT-3](integrating.md#int-3). Keys? [INT-4](integrating.md#int-4). Idle death in 25 s? [INT-5](integrating.md#int-5).
- Reconnecting, `AlreadyConnected`? [INT-7](integrating.md#int-7). Peers behind NATs? [INT-8](integrating.md#int-8).
- Errors, log targets? [INT-9](integrating.md#int-9). Tests without a network? [INT-10](integrating.md#int-10).
- Simultaneous dials? [AD-6](spec/06-admission.md#ad-6), [HD-4](spec/04-handshake-dh.md#hd-4), [HK-6](spec/05-handshake-kem.md#hk-6).
- Flood protection? [SEC-4](security.md#sec-4). Out of scope? [OV-8](spec/00-overview.md#ov-8).
- Two peers with no key of each other, only a shared secret? [FXG-1](first-contact.md#fxg-1).

<a id="idx-4"></a>

## IDX-4 · Normative and informative

Only [spec/](spec/00-overview.md) is normative; it uses MUST, SHOULD and MAY
as RFC 2119 and RFC 8174 do, and marks informative paragraphs "Informative:".
The other files explain and never use requirement keywords; where they
differ from the specification, the specification is right for the wire.
[CN](spec/14-constants.md) classes each constant as wire, required,
recommended or local.

<a id="idx-5"></a>

## IDX-5 · Identifier scheme and how to cite

Every section has an identifier (prefix and number: PKT-5, INT-2), written
in its heading and carried by an explicit lower-case anchor line, so links
survive a retitling. Numbers are never reused; a retired section is marked
"Removed." Prefixes: IDX, QS, INT, FXG, HOW, SEC, PERF (guides); OV, PKT,
MAC, NZ, HD, HK, AD, SE, FR, ST, FC, DG, RC, CL, CN, TV, FX (specification).
Cite as a link whose text is the identifier,
`[PKT-5](spec/01-packets.md#pkt-5)`, never by line or heading text. From
rustdoc use the full URL
`https://github.com/primetype/slither/blob/main/docs/spec/01-packets.md#pkt-5`.

<a id="idx-6"></a>

## IDX-6 · Notes for automated readers

- Wire: the specification. Rust API: rustdoc on
  [docs.rs](https://docs.rs/slither). Anything else: the code at the
  release tag you use.
- Guide code compiles against the release; the specification has no Rust.
