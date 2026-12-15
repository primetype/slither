# First contact

How to pair two peers that know no key of each other, with slither's
first-contact profile: what it is for, the code for both sides, the
outcomes and what to do with each, the rules your application must keep,
and the limits. For developers and AI agents adding a pairing flow. The
wire is [spec/16-first-contact.md](spec/16-first-contact.md) (FX); the API
reference is
[`slither::first_contact`](https://docs.rs/slither/latest/slither/first_contact/)
on docs.rs.

<a id="fxg-1"></a>

## FXG-1 · What it is and when to use it

An ordinary dial needs the peer's static key in advance. First contact is
for the moment before that: two peers that share a fresh one-time secret,
and know nothing else of each other, meet once and each learn the other's
static key ([FX-1](spec/16-first-contact.md#fx-1)). From then on they use
their ordinary KEM endpoints, dialling the key they learned.

- **Roles.** The **responder** draws the secret, opens a window and
  listens. The **initiator** learned the secret and dials the responder's
  address ([FX-1](spec/16-first-contact.md#fx-1)(2)).
- **Out of band.** The secret, the responder's address and a context
  travel from the responder to the initiator on a channel your application
  provides. slither does not define that channel.
- **Post-quantum only.** The handshake is pqXXpsk1 over ML-KEM-768 or
  ML-KEM-1024, four messages, no classical curve
  ([FX-3](spec/16-first-contact.md#fx-3)). Each side's static key is its
  ordinary ML-KEM key ([FX-10](spec/16-first-contact.md#fx-10)(1)).
- **One use.** A first-contact endpoint serves one window or one dial and
  yields at most one connection, an ordinary KEM-family connection
  ([FX-1](spec/16-first-contact.md#fx-1)(5),
  [FX-9](spec/16-first-contact.md#fx-9)(6)).
- **Not a replacement for an ordinary dial.** It takes four messages
  instead of two, it needs a fresh secret per pairing, and the key it
  delivers is the intended peer's only once your application has checked
  it ([FXG-7](#fxg-7)). Use it once per pair of peers, then dial.

<a id="fxg-2"></a>

## FXG-2 · What you need

**The feature.** First contact is behind the `first-contact` feature, off
by default. Add it to the slither line of [QS-1](quickstart.md#qs-1):

```toml
slither = { version = "0.5.0", features = ["first-contact"] }
hiss = "0.5.4"        # the suite macros expand to ::hiss paths
```

**A suite.** slither declares no first-contact suite. Declare one with
`first_contact_channel!`, one per module, beside your ordinary KEM suite.
You choose the cipher (`AesGcm`, `ChaChaPoly`) and the hash (`Sha256`,
`Sha384`, `Sha512`, `Blake2s`, `Blake2b`); the parameter set must be your
identity's, and the builder does not compile otherwise. Both peers declare
the same first-contact suite: a different cipher or hash fails message 1 at
the responder ([FX-2](spec/16-first-contact.md#fx-2)(5)).

```rust
mod pq {
    slither::kem_channel! {
        pub Pq<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx {
    slither::first_contact_channel! {
        pub Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
```

**An identity, shared.** Use the identity of your ordinary KEM endpoint,
made once with `SoftwareKemIdentity::<pq::Pq>::generate(rng())`, which
returns a `Result` ([QS-8](quickstart.md#qs-8)), or your own `Identity`.
An `Rc` of an identity is an identity: wrap yours in an `Rc` and give a
clone to each builder. Both endpoints then use one static key, and nothing
copies the private key. A first-contact endpoint takes a wire of its own:
give it its own socket. The address the initiator dials is that socket's.
The identity's suite may also be a `kem_channel_psk!` suite on the same
parameter set: a `SoftwareKemIdentity` of one serves either role.

**Three things carried out of band**, responder to initiator:

| What | Size | Purpose |
|---|---|---|
| the secret | 32 B | shows each side that the other holds it ([FX-9](spec/16-first-contact.md#fx-9)(1)); keys mac1 ([FX-6](spec/16-first-contact.md#fx-6)) |
| the responder's address | a socket address | where the initiator dials |
| the context | 1 to 255 B | binds the handshake to what was carried |

The context is opaque to slither, never sent, and must be byte-identical on
both sides. In practice it is everything you carry except the secret
([FX-2](spec/16-first-contact.md#fx-2)(2)): the address, a key hash
([FXG-5](#fxg-5)), a label for your application. It is hashed into the
handshake ([FX-2](spec/16-first-contact.md#fx-2)(4)), so two sides that
were handed different data fail at message 1 instead of pairing. It must
not contain the secret.

**The runtime.** As for any slither endpoint: a current-thread runtime and
a `LocalSet` ([INT-1](integrating.md#int-1)); `slither::prelude::block_on`
builds both. `listen` and `dial` panic outside a `LocalSet`. Your
identity's key operations run on the thread that runs that `LocalSet`
([FXG-7](#fxg-7) item 6).

The examples below share these definitions (with the two suites above):

```rust
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use hiss::noise::Hash as _;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::first_contact::{DialError, FirstContact, ListenError};
use slither::identity::SoftwareKemIdentity;
use slither::prelude::*;

type MyIdentity = SoftwareKemIdentity<pq::Pq>;

fn rng() -> ChaCha20Rng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS entropy");
    ChaCha20Rng::from_seed(seed)
}

/// What travels out of band, from the responder to the initiator.
struct Ticket {
    secret: [u8; 32],
    address: SocketAddr,
    key_hash: [u8; 32],
}

/// 32 bytes of BLAKE2b-512 over a static key's encoding.
fn key_hash(encoding: &[u8]) -> [u8; 32] {
    let digest = Blake2b::hash(encoding);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

impl Ticket {
    /// Everything carried except the secret, byte for byte on both sides.
    fn context(&self) -> Vec<u8> {
        let mut context = b"example pairing v1 ".to_vec();
        context.extend_from_slice(self.address.to_string().as_bytes());
        context.extend_from_slice(&self.key_hash);
        context
    }
}
```

**Generic code.** Code generic over the suite, the identity or the wire
bounds the suite on `SessionKeys`, the identity on
`FirstContactIdentity<Suite>` and the wire on `Wire`. Every identity whose
static key is of the suite's parameter set meets that bound, and so does
an `Rc` of one, with no further bound. The key check receives
`&F::RemoteStatic`; a closure written in the call infers it, and one
stored in a variable before the call annotates its parameter. A key check
written in generic code that reads the claimed key's encoding adds
`SessionKeys<RemoteStatic: AsRef<[u8]>>` on the suite. A generic function
that returns the dial names it `slither::first_contact::Dialling<F>`.

```rust
use slither::first_contact::{FirstContactIdentity, Listening, SetupError};
use slither::packet::SessionKeys;

/// Open a two-minute window on any suite, identity and wire.
fn open_window<F, J, W>(
    identity: &Rc<J>,
    wire: W,
    secret: Psk,
    context: &[u8],
) -> Result<Listening<F>, SetupError>
where
    F: SessionKeys + 'static,
    J: FirstContactIdentity<F> + 'static,
    W: Wire + 'static,
{
    FirstContact::<F, Rc<J>, W>::builder()
        .identity(Rc::clone(identity))
        .wire(wire)
        .secret(secret)
        .context(context)
        .listen(Duration::from_secs(120))
}
```

<a id="fxg-3"></a>

## FXG-3 · The responder

The responder draws the secret, opens the window with
`listen(open_for)` and hands the ticket to its out-of-band channel.
`open_for` is at most 120 s ([FX-11](spec/16-first-contact.md#fx-11)(3)).

```rust
async fn respond(
    identity: Rc<MyIdentity>,
    socket: tokio::net::UdpSocket,
    carry: impl FnOnce(Ticket),
) -> Result<(), Box<dyn std::error::Error>> {
    let secret = Psk::generate(rng());
    let ticket = Ticket {
        secret: *secret.as_bytes(),
        // The address the initiator dials: a routable one. A socket bound
        // to a wildcard (0.0.0.0 or ::) reports the wildcard; carry the
        // host's real address instead.
        address: socket.local_addr()?,
        key_hash: key_hash(identity.public_static().as_ref()),
    };
    let listening = FirstContact::<fx::Fx, _, _>::builder()
        .identity(Rc::clone(&identity))
        .wire(socket)
        .secret(secret)
        .context(&ticket.context())
        .listen(Duration::from_secs(120))?;
    carry(ticket); // your out-of-band channel
    match listening.await {
        Ok(connection) => {
            // Proven, not yet known to be the intended peer: compare first.
            let id = connection.session_id().to_string();
            println!("responder: compare {} with the initiator", &id[..16]);
            let _initiator_key = connection.remote_static(); // store once compared
        }
        Err(ListenError::Expired) => println!("no initiator came: new secret, new window"),
        Err(ListenError::Unconfirmed) => println!("our key reached a holder of the secret that never confirmed"),
        Err(other) => println!("{other}"),
    }
    Ok(())
}
```

- `listen` checks the setup first and returns a `SetupError` without
  sending anything ([FXG-6](#fxg-6)).
- `secret` takes a `Psk` or a `Box<Psk>`. The builder keeps the secret in
  one box, which the endpoint takes over; a `Psk` given by value is moved
  into a new box there, so a caller that keeps its secret boxed hands it
  over without a copy on the stack. Dropping the builder erases it.
- The `Listening` future resolves to the `Connection` once an initiator
  holding the secret has completed the handshake and confirmed it
  ([FX-7](spec/16-first-contact.md#fx-7)(8)), or to a `ListenError`
  ([FXG-6](#fxg-6)). At that point the initiator's key is **proven** (the
  peer holds its private key), not yet known to be the intended peer's
  ([FXG-7](#fxg-7)).
- No message 1 is answered in the last 4 000 ms of the window
  ([FX-11](spec/16-first-contact.md#fx-11)): the initiator must start
  well before the window ends.
- `close()` ends the window at once, silently
  ([FX-7](spec/16-first-contact.md#fx-7)(11)); dropping the `Listening`
  does the same. A connection made but not yet collected is closed with it.
- Each opened message 1 takes a token from the message-1 rate limit of the
  `Config` you pass ([FX-7](spec/16-first-contact.md#fx-7)(2)(4)).
- A failure of your own identity, key store or random generator is logged
  ([FXG-9](#fxg-9)); on the responder the log is its only report.

<a id="fxg-4"></a>

## FXG-4 · The initiator

The initiator builds the same context from the ticket and dials the
responder's address. Prefer `dial_checked` ([FXG-5](#fxg-5)) whenever a
hash of the responder's key can travel with the secret;
`dial(to, within)` is the same call without the check, and accepts
whatever key the responder claims. `within` is at most 120 s
([FX-11](spec/16-first-contact.md#fx-11)(3)).

```rust
async fn initiate(identity: Rc<MyIdentity>, ticket: Ticket) -> Result<(), Box<dyn std::error::Error>> {
    let expected = ticket.key_hash;
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let dialling = FirstContact::<fx::Fx, _, _>::builder()
        .identity(Rc::clone(&identity))
        .wire(socket)
        .secret(Psk::from_bytes(ticket.secret))
        .context(&ticket.context())
        .dial_checked(ticket.address, Duration::from_secs(60), move |claimed| {
            // Prompt, no person involved. If the secret is kept across a
            // restart, mark it used here, durably, before returning true.
            key_hash(claimed.as_ref()) == expected
        })?;
    match dialling.await {
        Ok(connection) => {
            // The key check passed: this is the responder's key.
            let _responder_key = connection.remote_static();
            // Shown for the responder's side, which still has to compare.
            let id = connection.session_id().to_string();
            println!("initiator: compare {} with the responder", &id[..16]);
        }
        Err(DialError::Refused) => println!("someone else holds the secret, or the hash is wrong"),
        Err(error) if error.secret_spent() => println!("{error}: never use this secret again"),
        Err(error) => println!("{error}: the same secret may be dialled again"),
    }
    Ok(())
}
```

- The `Dialling` future resolves to the `Connection` once message 4 has
  proven the responder's key and the session is confirmed
  ([FX-8](spec/16-first-contact.md#fx-8)(13)), or to a `DialError`
  ([FXG-6](#fxg-6)).
- `cancel()` ends the dial at once, silently, and returns the outcome the
  cancel produced: "no answer" before message 3, "no proof" after it,
  "unconfirmed" after message 4
  ([FX-8](spec/16-first-contact.md#fx-8)(15)). Read it: it says whether
  the secret is spent.

  ```rust
  let outcome = dialling.cancel();
  if outcome.secret_spent() {
      // Message 3 may have been sent: the secret is spent.
  }
  ```

- Dropping the `Dialling` also cancels, but reports nothing: treat a
  dropped dial as having spent its secret unless you know it had not sent
  message 3 ([FX-9](spec/16-first-contact.md#fx-9)(8)).
- A dial again, after "no answer" or "refused", is a new `FirstContact`
  builder with a new wire; never two dials with one secret at once.

To try both roles in one process with the two functions above: bind the
responder's socket to `127.0.0.1:0`, run `respond` with
`tokio::task::spawn_local` inside `block_on`, and hand the ticket to
`initiate` through a `tokio::sync::oneshot` channel.
`examples/first_contact.rs` does the same with its two futures and
`tokio::join!` ([FXG-10](#fxg-10)).

<a id="fxg-5"></a>

## FXG-5 · Checking the responder's key

Without a check, the initiator accepts whatever static key the responder
claims, and only an out-of-band comparison of the session identifiers shows
whether it reached the intended responder ([FXG-7](#fxg-7)). With a key
check, it refuses a wrong key before it sends message 3, and message 4
then proves that the responder holds the key that passed
([FX-9](spec/16-first-contact.md#fx-9)(1)).

- **What the responder carries.** With the secret, at least 16 bytes
  (128 bits) of a cryptographic hash, such as SHA-256 or BLAKE2b, of its
  static key's encoding, `identity.public_static().as_ref()`. A shorter
  value does not count: the responder's key may be known long before the
  window, and a party with time can search key pairs offline for one that
  matches a short comparison
  ([FX-8](spec/16-first-contact.md#fx-8)(6)). The example carries 32
  bytes of BLAKE2b-512, through `hiss::noise::Hash`; any such hash works if
  both sides use the same one.
- **How the check gets the encoding.** `dial_checked` calls your closure
  with the claimed key; `claimed.as_ref()` is its encoding. Hash it the
  same way and compare.
- **When it runs.** On the driver task, when message 2 is read, before
  message 3 is written. `true` lets the dial continue; `false` ends it with
  `DialError::Refused` and nothing more is sent. It is called once per
  message 2 read: usually once, but a local failure while writing message 3
  starts a fresh attempt, whose claimed key is checked again
  ([FX-8](spec/16-first-contact.md#fx-8)(16)). A panic in the closure ends
  the dial as a cancel would, with `local` set.
- **Decide from the claimed key alone.** Since it can run more than once
  in one dial, the check never reads a mark it may have written: it
  compares the key, and if it marks the secret (below), it writes the mark
  when it is about to return `true`, where writing it again is harmless.
  Whether the secret is already used is asked before the dial starts
  ([FXG-7](#fxg-7)).
- **It must not wait on a person.** Message 3 has to reach the responder
  within 4 000 ms of the responder's latest send of message 2, and before
  the window's deadline, or it is dropped there and the dial ends "no
  proof" ([FX-8](spec/16-first-contact.md#fx-8)(6)). The transit of
  message 2 and of message 3 comes out of those 4 000 ms; the check has
  what is left. A comparison a person makes belongs after the connection,
  on the session identifier.
- **Where to mark the secret.** The check is the last point before
  message 3: an application that keeps the secret across a restart marks
  it used, durably, inside the closure before returning `true`
  ([FX-9](spec/16-first-contact.md#fx-9)(8)). That mark is there for a
  crash between the check and the outcome; it is not the outcome. `true`
  does not mean message 3 was sent: the dial's deadline may have passed by
  the time the check answers, or writing message 3 may fail locally with
  no later attempt reaching it, and the dial then ends without a message 3
  ("no answer", or "refused" if the check refuses a later attempt's key)
  ([FX-8](spec/16-first-contact.md#fx-8)(11), (16)). Once the dial reports
  an outcome, the outcome decides ([FXG-7](#fxg-7) item 3).
- **What it captures.** The closure is dropped, with everything it
  captured, once message 3 has been sent or the dial has ended, before the
  `Dialling` resolves; after `cancel()` or a dropped `Dialling`, when the
  endpoint's task stops. It does not live as long as the connection. Still
  capture only what the comparison needs: the expected hash, not the
  secret.
- **A refusal carries no reason.** `DialError::Refused` is your own
  check's answer. To know why it refused, record the reason from inside
  the check, through a shared cell:

  ```rust
  // `builder`: FirstContact::<fx::Fx, _, _>::builder() with the identity,
  // wire, secret and context set, as in FXG-4.
  let reason = Rc::new(std::cell::Cell::new(None));
  let report = Rc::clone(&reason);
  let dialling = builder.dial_checked(ticket.address, Duration::from_secs(60), move |claimed| {
      let accept = key_hash(claimed.as_ref()) == expected;
      if !accept {
          report.set(Some("the claimed key's hash is not the one carried"));
      }
      accept
  })?;
  if let Err(DialError::Refused) = dialling.await {
      println!("refused: {}", reason.take().unwrap_or("no reason recorded"));
  }
  ```
- **What it buys.** A check that passed makes the responder's key the
  intended peer's on the initiator, without a session-identifier
  comparison ([FX-9](spec/16-first-contact.md#fx-9)(7)). It does not
  protect the responder ([FXG-7](#fxg-7)).

<a id="fxg-6"></a>

## FXG-6 · Outcomes and what to do next

The responder's window ends "connected" (`Ok`), or with a `ListenError`
([FX-7](spec/16-first-contact.md#fx-7)(14)). The responder's secret serves
that one window whatever the outcome; a second window needs a new secret
([FX-9](spec/16-first-contact.md#fx-9)(8)).

| `ListenError` | Meaning | What to do next |
|---|---|---|
| `Expired` | The window ended with nothing spent: its deadline passed, or the endpoint's task stopped (its `LocalSet` dropped) before message 4. A window whose only initiator refused its key also ends this way. | Open a new window with a new secret and carry it again. |
| `Unconfirmed` | Message 4 was sent and no confirmation came within 4 000 ms, or the task stopped then. Your static key reached a holder of the secret that did not confirm. | Report it apart from `Expired`. Open a new window with a new secret. |

`ListenError::window_spent()` tells the two apart: `true` for
`Unconfirmed` (a holder of the secret completed message 3 and was sent
message 4), `false` for `Expired`. A wildcard arm can ask it, as
`secret_spent()` serves the `DialError` arms below. Whatever it answers,
the responder's secret is never given to another window.

The initiator's dial ends "established" (`Ok`), or with a `DialError`
([FX-8](spec/16-first-contact.md#fx-8)(12)). `secret_spent()` answers
the "Secret spent" column.

| `DialError` | Meaning | `local: true` means | Secret spent | What to do next |
|---|---|---|---|---|
| `NoAnswer { local }` | No message 3 was sent: the dial's deadline passed, a failure used up its last attempt (a message 2 that did not open, or a local failure), or a cancel came first. This holds even after a key check that answered `true`. A dial that gets no message 2 at all (a different secret, context or suite, or no responder) resends until `within` ends. | The failure that used up the last attempt was your own identity, key store or random generator (logged, [FXG-9](#fxg-9)), or the endpoint's task stopped before message 3 (its `LocalSet` dropped, or the key check panicked). | no | Dial again with the same secret, from a new builder, while the responder's window may still be open; fix a local failure first. |
| `Refused` | Your key check refused the claimed key. Someone other than the responder holds the secret, or the value compared is wrong ([FX-13](spec/16-first-contact.md#fx-13)(3)). | (no flag) | no | Check the carried hash. Another dial is allowed, but someone else may hold the secret: a new window, a new secret and a better channel are the safer course. |
| `NoProof { local }` | Message 3 was sent and the responder was not proven: no valid message 4 within 2 000 ms, or a cancel after message 3. | Your identity or key store failed after message 3, or the task stopped then. | yes | Never use this secret again. The responder must open a new window with a new secret. |
| `Unconfirmed { local }` | Message 4 was read and the session was not confirmed within 6 000 ms, or a cancel came then. Also any cancel after establishment: a connection not yet collected is closed, a collected one is left open. | The task stopped abnormally (the only local cause in this version). | yes | Never use this secret again. The responder may have ended "connected": its connection then dies by liveness ([FX-7](spec/16-first-contact.md#fx-7)(14)). |

A key check that answered `true` does not mean message 3 was sent. When
the dial then ends "no answer", the deadline had passed by the time the
check answered, or writing message 3 failed locally and no later attempt
reached it ([FX-8](spec/16-first-contact.md#fx-8)(11), (16)): the secret
is not spent. `secret_spent()` is the outcome, and it decides over a mark
your application made in the check ([FXG-7](#fxg-7) item 3).

All three enums are `#[non_exhaustive]`: keep a wildcard arm. So are the
`DialError` variants that carry `local`: match them with `..` after the
field, since a later version may add one. One arm per outcome:

```rust
fn next_step(error: DialError) -> &'static str {
    match error {
        DialError::NoAnswer { local: true, .. } => "fix the local failure, then dial again with the same secret",
        DialError::NoAnswer { local: false, .. } => "dial again with the same secret, while the window may be open",
        DialError::Refused => "check the carried hash; a new window and a new secret are safer",
        DialError::NoProof { .. } | DialError::Unconfirmed { .. } => "secret spent: ask for a new window",
        other if other.secret_spent() => "secret spent: ask for a new window",
        _ => "the secret may be dialled again",
    }
}
```

`listen`, `dial` and `dial_checked` check the setup before anything is
spawned or sent, in this order, and return a `SetupError`. The builder is
consumed: its wire and identity are dropped (a socket is closed) and the
secret given to it is erased.

| `SetupError` | Refused when | Bound from |
|---|---|---|
| `MissingIdentity` | no `identity` was given | the builder |
| `MissingWire` | no `wire` was given | the builder |
| `MissingSecret` | no `secret` was given | the builder |
| `EmptyContext` | the context is missing or empty (at least 1 byte) | [FX-2](spec/16-first-contact.md#fx-2)(3) |
| `ContextTooLong` | the context is longer than 255 bytes | [FX-2](spec/16-first-contact.md#fx-2)(3) |
| `ContextContainsSecret` | the context contains the secret's 32 bytes as a contiguous run | [FX-2](spec/16-first-contact.md#fx-2)(3) |
| `WindowTooLong` | `open_for` or `within` exceeds 120 s (120 s itself is accepted) | [FX-11](spec/16-first-contact.md#fx-11)(3) |
| `DeadTimeoutTooShort` | dial only: the `Config`'s dead timeout is below 6 000 ms (the default, 25 000 ms, passes) | slither's own: the connection must outlive the 6 000 ms wait of [FX-8](spec/16-first-contact.md#fx-8)(13) |

A zero `open_for` or `within` is accepted and ends the window or the dial
at once.

<a id="fxg-7"></a>

## FXG-7 · Your duties

The profile is secure only if your application keeps these rules
([FX-9](spec/16-first-contact.md#fx-9)(8), (9),
[FX-13](spec/16-first-contact.md#fx-13)(7)). slither cannot check them
for you.

1. **Draw the secret from a cryptographically secure generator**: 32
   bytes, as `Psk::generate` over a generator seeded from the operating
   system. Never derive it from a password, a passphrase or anything
   guessable: anyone who records message 1 can test a guess offline
   ([FX-2](spec/16-first-contact.md#fx-2)(1),
   [FX-13](spec/16-first-contact.md#fx-13)(4)).
2. **Use a secret once.** Give it to one responder window, never a second
   one, a window reopened after a restart included. Never run two dials
   with it at the same time. Never dial with it once a dial may have sent
   message 3, whatever was reported (`secret_spent()`, a dropped
   `Dialling`, a crash) ([FX-9](spec/16-first-contact.md#fx-9)(8)). The
   figures of [FXG-11](#fxg-11) rest on it: one message 3 per secret and
   one message 4 per window give an attacker one target and one bounded
   budget ([FX-13](spec/16-first-contact.md#fx-13)(3)).
   slither cannot see two dials with one secret: each dial is an endpoint
   of its own. Keep the set of secrets with a dial in flight as well as
   the set of spent ones, and start no dial whose secret is in either. A
   scanner that reads one code twice, and dials for each read, is the
   ordinary way to break this rule.
3. **Mark the secret used, durably, before message 3** when you keep it
   across a restart, so that a crash cannot lead to a second use. With
   `dial_checked`, mark it inside the check before returning `true`. With
   `dial`, mark it when the dial starts. The mark is a precaution against
   a crash; once the dial reports an outcome, the outcome decides: clear
   the mark when `secret_spent()` is `false` ("no answer" or "refused": no
   message 3 was sent, whatever the check answered), keep it otherwise,
   and keep it when the dial ended with no outcome reported (a crash, a
   dropped `Dialling`) ([FX-9](spec/16-first-contact.md#fx-9)(8)).
4. **Compare the session identifier out of band** before treating the
   peer's key as the intended peer's: `Connection::session_id()` must match
   on both sides ([FX-9](spec/16-first-contact.md#fx-9)(9)). A holder of
   the secret can stand between the two peers and complete one handshake
   with each; only this comparison, or the key check, shows it
   ([FXG-11](#fxg-11)). The identifier is 32, 48 or 64 bytes, by hash
   ([FX-3](spec/16-first-contact.md#fx-3)(5)), and prints as hex; both
   sides show the same leading digits, the same number of them. Choose
   how many bits to compare with the figures of [FXG-11](#fxg-11) in mind:
   without a key check, against an attacker with 1 000 cores (about 2^27
   tries within the initiator's 2 000 ms wait), 64 bits (16 hex digits)
   leave about one chance in 10^11 and 20 bits give no protection
   ([FX-13](spec/16-first-contact.md#fx-13)(3)).
   - The **initiator** may skip it when `dial_checked` compared at least
     128 bits of a hash of the responder's key
     ([FX-9](spec/16-first-contact.md#fx-9)(7)).
   - The **responder** may skip it only when it learns, out of band, that
     the intended initiator reached a connection after such a key check.
     A key check does not protect the responder: to it, any holder of the
     secret that completes the handshake looks like the intended initiator
     ([FX-9](spec/16-first-contact.md#fx-9)(9)).
5. **Keep the key check prompt.** It must not wait on a person: message 3
   has to reach the responder in time
   ([FX-8](spec/16-first-contact.md#fx-8)(6)).
6. **Use no static key whose use waits on a person**, such as a key that
   asks its owner to approve each operation. Its operations fall inside the
   peer's timers ([FX-10](spec/16-first-contact.md#fx-10)(2)). They run on
   the endpoint's task, on the thread that runs its `LocalSet`: opening the
   key, and each encapsulation and decapsulation, is a synchronous call
   there, and the endpoint receives nothing and fires no timer until it
   returns. A key store whose operations block, blocks that thread: run
   the `LocalSet` on a thread that may block, not on one that must stay
   responsive.
7. **Check keys exchanged inside the session** against the peer's proven
   static key, `Connection::remote_static()`
   ([FX-13](spec/16-first-contact.md#fx-13)(7)).

Items 2 and 3 for a dial with a key check, with a stand-in for your
store:

```rust
use std::cell::RefCell;
use std::collections::HashSet;

/// Your record of secrets, by a hash of each (never the secret itself).
/// `spent` must survive a restart: keep it in durable storage. `in_flight`
/// need not: no dial outlives the process.
#[derive(Default)]
struct Ledger {
    spent: RefCell<HashSet<[u8; 32]>>,
    in_flight: RefCell<HashSet<[u8; 32]>>,
}

async fn initiate_once(
    identity: Rc<MyIdentity>,
    ticket: Ticket,
    ledger: Rc<Ledger>,
) -> Result<(), Box<dyn std::error::Error>> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let id = key_hash(&ticket.secret);
    // Asked before the dial starts, never inside the check.
    if ledger.spent.borrow().contains(&id) || !ledger.in_flight.borrow_mut().insert(id) {
        return Err("this secret is spent, or a dial with it is running".into());
    }
    let expected = ticket.key_hash;
    let marks = Rc::clone(&ledger);
    let started = FirstContact::<fx::Fx, _, _>::builder()
        .identity(identity)
        .wire(socket)
        .secret(Psk::from_bytes(ticket.secret))
        .context(&ticket.context())
        .dial_checked(ticket.address, Duration::from_secs(60), move |claimed| {
            // Decided from the claimed key alone: the mark is written, never read.
            let accept = key_hash(claimed.as_ref()) == expected;
            if accept {
                marks.spent.borrow_mut().insert(id); // durably; writing it twice is harmless
            }
            accept
        });
    let outcome = match started {
        Ok(dialling) => dialling.await,
        Err(setup) => {
            ledger.in_flight.borrow_mut().remove(&id);
            return Err(setup.into());
        }
    };
    // The outcome decides: "no answer" or "refused" sent no message 3,
    // whatever the check answered.
    if matches!(&outcome, Err(error) if !error.secret_spent()) {
        ledger.spent.borrow_mut().remove(&id);
    }
    ledger.in_flight.borrow_mut().remove(&id);
    let _connection = outcome?; // compare the session identifier, store the key
    Ok(())
}
```

<a id="fxg-8"></a>

## FXG-8 · Timers, limits and sizes

Fixed in slither, not configurable, except the length of the window or of
the dial, which you choose up to 120 s
([FX-11](spec/16-first-contact.md#fx-11)):

| What | Value | Where |
|---|---|---|
| Window (`open_for`) or dial (`within`) | at most 120 s | both |
| No message 1 answered | in the last 4 000 ms of the window | responder |
| Message 1 resends | at 250, 750, 1 750 and 3 750 ms after the first send, then every 2 s | initiator |
| Fresh attempt | after 4 000 ms without message 2; at most 3 per dial, so 4 message 1s per dial | initiator |
| Attempts answered | 8 distinct message 1s per window, never refunded | responder |
| Resends of one message 2 | at most 8 (9 sends), each for a copy of its message 1 | responder |
| Attempt half-open | 4 000 ms after its latest message 2, at most 36 s | responder |
| Message 3 resends | at 250, 750 and 1 750 ms after the first send | initiator |
| Wait for message 4 | 2 000 ms after the first message 3, never restarted | initiator |
| Wait for the confirmation | 4 000 ms after message 4 | responder |
| Wait for establishment | 6 000 ms after message 4 is read | initiator |
| Partial message discarded | 2 s after its first fragment | both |

What this means for a pairing flow:

- The initiator must start dialling more than 4 s before the window ends.
- A dial that gets no message 2 (a different secret, context or suite, or
  a responder that is gone) lasts its full `within`: choose `within` with
  that in mind.
- A dial resolves at most about 8 s after it sent message 3 (2 000 ms for
  message 4, then 6 000 ms for establishment), so at most `within` + 8 s.
  A window resolves at most about 4 s after its deadline.
- Two full dials (4 message 1s each) fit in one window's 8 answered
  attempts.

**In tests.** These timers cannot be shortened, in a test either. Run the
test on tokio's paused clock (`#[tokio::test(start_paused = true)]`, with
tokio's `test-util`, `rt` and `macros` features) over the in-memory network of
`slither::testutil` (slither's `test-util` feature): `Network::wire_with`
returns a wire to give the builder, and every timer resolves in virtual
time, so a 120 s window that nobody dials ends `Expired` after a few
milliseconds of wall time. The endpoint still runs inside a `LocalSet`.
`Listening::close()` ends a window at once.

Sizes, from [FX-3](spec/16-first-contact.md#fx-3)(4) and
[FX-5](spec/16-first-contact.md#fx-5)(1), (4). Every datagram is at most
1 200 B; the cipher and the hash change no length.

| | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|
| Message 1 | 1 200 B, 2 datagrams, 1 246 B sent | 1 584 B, 2 datagrams, 1 630 B sent |
| Message 2 | 2 304 B, 2 datagrams, 2 358 B sent | 3 168 B, 3 datagrams, 3 249 B sent |
| Message 3 | 2 320 B, 2 datagrams, 2 374 B sent | 3 184 B, 3 datagrams, 3 265 B sent |
| Message 4 | 1 120 B, 1 datagram, 1 147 B sent | 1 600 B, 2 datagrams, 1 654 B sent |
| Initiator sends, one handshake | 3 620 B | 4 895 B |
| Responder sends, one handshake | 3 505 B | 4 903 B |
| Datagrams, one handshake | 7 | 10 |

Resends add to these. The session identifier is 32 bytes under SHA-256 or
BLAKE2s, 48 under SHA-384 and 64 under SHA-512 or BLAKE2b
([FX-3](spec/16-first-contact.md#fx-3)(5)).

<a id="fxg-9"></a>

## FXG-9 · What is logged

The first-contact handshake emits `tracing` events on two of slither's
targets ([INT-9](integrating.md#int-9)), all at `WARN`:

| Target | Event | Side | When |
|---|---|---|---|
| `slither::policy` | `event = "first_contact_msg1_rejected"`, fields `src`, `error` | responder | a message 1 passed mac1 and failed to open: a context or suite mismatch, or a holder of the secret. At most once per window ([FX-7](spec/16-first-contact.md#fx-7)(13)). |
| `slither::io` | `event = "first_contact_local_failure"`, fields `step`, `error` | both | your own identity, key store or random generator failed at `step` ([FX-7](spec/16-first-contact.md#fx-7)(15), [FX-8](spec/16-first-contact.md#fx-8)(16)) |
| `slither::io` | `verb = "send_to"` or `"recv_from"`, field `error` (and `to` for `send_to`) | both | the wire failed to send or receive, as on an ordinary endpoint |

Not logged, on purpose: a datagram whose mac1 fails (the log cannot be
flooded by anyone without the secret,
[FX-13](spec/16-first-contact.md#fx-13)(8)); any further rejected message
1 in the same window; the secret. Once the connection exists it logs as
any connection does.

A repeated `first_contact_msg1_rejected` across pairings usually means the
two sides build the context differently, or declared different suites.

<a id="fxg-10"></a>

## FXG-10 · After first contact

Each side now holds the other's proven static key,
`Connection::remote_static()`. Once it is known to be the intended peer's
([FXG-7](#fxg-7) item 4: the session identifiers compared; on the
initiator, a passed key check; on the responder, word out of band that the
intended initiator connected after a key check), store it: it is the peer.

The first-contact connection is an ordinary connection: send, receive and
close it as in [QS-6](quickstart.md#qs-6) and [QS-7](quickstart.md#qs-7).
Dropping its last handle closes it, so once one side drops it, a call still
pending on the other side, such as `acked()` or a receive, can end with a
"closed by the peer" error, code `NO_ERROR` (0). That is not a failed
pairing. Take what you need (`remote_static()`, `session_id()`) before you
drop it.

A last message before the close needs `acked()` between the two.
`send_message` resolves once the message has entered send state, not on
delivery; `close()` resolves once its CLOSE is sealed, and does not wait
for data not yet delivered. Without `acked()`, a send then close loses the
message whenever the path loses it, and the peer sees the close instead:

```rust
connection.send_message(b"paired").await?;
connection.acked().await?; // the peer's transport has it
connection.close(slither::constants::NO_ERROR, b"done").await;
```

From then on the peers meet on their ordinary KEM endpoints, which use the
same identity. The side that dials passes the stored key to `connect`:

```rust
async fn meet_again(
    endpoint: &Endpoint<Rc<MyIdentity>>,
    first_contact: &Connection<fx::Fx>,
    address: SocketAddr,
) -> Result<Connection<pq::Pq>, Box<dyn std::error::Error>> {
    let key = first_contact.remote_static(); // the proven key, stored
    Ok(endpoint.connect(address, key)?.await?)
}
```

The answering side compares `CheckedClaim::claimed_static()` with the key
it stored before it answers ([QS-8](quickstart.md#qs-8)). Each side's
ordinary address is the application's business, as for any endpoint
([INT-8](integrating.md#int-8)).

`examples/first_contact.rs` runs both roles on localhost in one
`LocalSet`, with a key check on the dial, then the ordinary dial to the
learned key and one echoed message. In a checkout:

```sh
cargo run --example first_contact --features first-contact
```

<a id="fxg-11"></a>

## FXG-11 · What it does not give you

- **No published proof.** pqXXpsk1 is not a pattern of the "Post Quantum
  Noise" paper and has no published security proof; its identity hiding is
  not analysed ([FX-3](spec/16-first-contact.md#fx-3)(7),
  [FX-13](spec/16-first-contact.md#fx-13)(9)).
- **No protection from a holder of the secret.** Whoever holds the secret
  can complete a handshake itself and spend the window, or use up its 8
  attempts. It can also stand between the two peers, as responder to the
  initiator and initiator to the responder, and bring each to a
  connection with itself ([FX-13](spec/16-first-contact.md#fx-13)(3)).
  - A key check at message 2 prevents this on the initiator's side; it
    needs at least 128 bits, since a party that knows the responder's key
    beforehand can search offline for a key pair that matches less.
  - Without a key check, only the session-identifier comparison detects
    it. The attacker can then try candidate message 4s for a match on the
    compared bits, within the initiator's 2 000 ms wait: of the order of
    10^5 tries per processor core. With 1 000 cores, about 10^8 (2^27)
    tries: a 20-bit comparison (six decimal digits) gives no protection, a
    40-bit comparison leaves about one chance in 10 000, a 64-bit
    comparison about one in 10^11. These are orders of magnitude, not
    measurements.
  - The responder is protected only by the comparison, or by learning
    out of band that the intended initiator reached a connection after a
    key check.
- **No protection from a fast observer.** A party without the secret that
  sees each message 1 and has a faster path to the responder can use up
  every attempt's answers with copies. The dial ends "no answer", and the
  secret is not spent ([FX-13](spec/16-first-contact.md#fx-13)(1)).
- **An answer larger than its request.** Message 2 is about twice message
  1: 2 358 B against 1 246 B on ML-KEM-768, 3 249 B against 1 630 B on
  ML-KEM-1024. Toward a spoofed source, one window sends at most 72
  message 2s (8 attempts, 9 sends each): 233 928 B on ML-KEM-1024. Replays
  of one dial's 4 message 1s reach 36 message 2s (116 964 B). Message 4 is
  smaller than message 3, so answers to copies of message 3 reflect, they
  do not amplify ([FX-13](spec/16-first-contact.md#fx-13)(2)).
- **No password protocol.** A recorded message 1 lets anyone test a guess
  of the secret offline, against its mac1 and its AEAD tag. 32 random
  bytes make that infeasible; a short or chosen secret breaks the profile
  ([FX-13](spec/16-first-contact.md#fx-13)(4)).
- **No hiding of the responder from a holder of the secret.** The
  responder's static key reaches anyone holding the secret who sends
  message 1 ([FX-13](spec/16-first-contact.md#fx-13)(6)).
- **No word of a refusal.** The responder cannot learn that an
  initiator's key check refused its key: every refusal is silent
  ([FX-8](spec/16-first-contact.md#fx-8)(6), (14)).

The full list, including what the profile does give (forward secrecy, both
keys encrypted in transit): [FX-13](spec/16-first-contact.md#fx-13).
