//! `ObservedWire` — a `Wire` that knows what happened to each datagram.
//!
//! # Why this exists at all
//!
//! The obvious way to animate packets is `Network::tap()`. It does not
//! work, and the reason is in `FlakyWire::send_to`'s own documented step
//! order:
//!
//! > 4. Record in the tap.
//! > 5. Decide how many copies to deliver: 0 (lost), 1, or 2 (duplicated).
//! > 6. Draw a delay per copy and queue it.
//!
//! The tap fires *before* the fate is decided and the delay is drawn, and
//! `Tap`'s own documentation says so: *"Loss and duplication are applied
//! after the tap."* So a tapped datagram is indistinguishable between
//! delivered, lost and duplicated, and carries no arrival time. A demo
//! animating dots from the tap would have to **invent** which ones die,
//! which is the one thing this page must not do.
//!
//! Re-deriving `FlakyWire`'s draws in the demo was rejected: the draw
//! order is documented but the seeding is private, so the mirror would be
//! coupled to internals and would desynchronise silently.
//!
//! # What this does instead
//!
//! slither lets the application supply the `Wire`, so that an application
//! needing its own socket options, a tunnel, or a **simulator** installs
//! one without forking the crate. This is that consumer.
//!
//! `ObservedWire` wraps a `FlakyWire` that is left on
//! [`FlakyPolicy::perfect`] and applies loss, duplication, delay,
//! blackholing and a simulated NAT itself. Because the demo makes each
//! decision, it knows the outcome exactly — departure instant, arrival
//! instant, and fate, per copy — and the animation reports rather than
//! guesses.
//!
//! The `Network` keeps doing everything else: address registration,
//! routing, per-endpoint inboxes, the `sleep_until` in `recv_from` that
//! makes virtual time work, and wakeups. Nothing slither does changes: the
//! driver sees a `Wire` that sometimes loses datagrams, which is exactly
//! what it saw before.
//!
//! # The delay is scheduled, never awaited
//!
//! A `send_to` that awaited its own propagation delay would hold the
//! driver's send path for the duration and distort every timer measured
//! against it. Delayed copies are `spawn_local`'d instead, so `send_to`
//! returns in the same turn it was called in and the copy lands on the
//! peer's inbox at the drawn instant. Every fate (loss, NAT, routing) is
//! decided at send time; a delayed copy is not re-checked when it lands.
//!
//! [`FlakyPolicy::perfect`]: slither::testutil::FlakyPolicy::perfect

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use slither::prelude::*;
use slither::testutil::FlakyWire;
use tokio::time::Instant;

use crate::log::Log;

/// The faults this wire applies, all owned by the demo.
#[derive(Clone, Copy, Default)]
pub struct Faults {
    /// Probability in `[0, 1]` that a datagram is destroyed outright.
    pub loss: f64,
    /// Probability in `[0, 1]` that a surviving datagram is delivered
    /// twice.
    pub duplicate: f64,
    /// Fixed propagation delay applied to every copy.
    pub base_delay: Duration,
    /// Extra uniform `[0, jitter)` per copy. Non-zero jitter is what
    /// reorders a stream.
    pub jitter: Duration,
}

/// What both wires of one run know about the topology.
///
/// `testutil::Network` keeps its registrations private, so a send to an
/// address nobody holds any more (the peer moved) would be dropped
/// silently and reported here as delivered. The demo therefore keeps its
/// own record of which addresses are live, updated on every
/// [`ObservedWire::rebind`], and reports such a send as `unrouted`.
///
/// It also holds the simulated NAT of the crossed-dial scenario: an
/// address placed behind one drops every datagram arriving from an
/// address it has not itself sent to. That is the filtering a NAT applies
/// to unsolicited inbound traffic, and it is why the first message 1 of a
/// hole punch is expected to die.
#[derive(Clone, Default)]
pub struct Fabric(Rc<FabricState>);

#[derive(Default)]
struct FabricState {
    live: RefCell<BTreeSet<SocketAddr>>,
    behind_nat: RefCell<BTreeSet<SocketAddr>>,
    /// `(inside, outside)`: the NAT in front of `inside` has seen it send
    /// to `outside`, so traffic from `outside` is let in.
    opened: RefCell<BTreeSet<(SocketAddr, SocketAddr)>>,
}

impl Fabric {
    /// Put `addr` behind a simulated NAT.
    pub fn put_behind_nat(&self, addr: SocketAddr) {
        self.0.behind_nat.borrow_mut().insert(addr);
    }

    fn register(&self, addr: SocketAddr) {
        self.0.live.borrow_mut().insert(addr);
    }

    fn moved(&self, from: SocketAddr, to: SocketAddr) {
        let mut live = self.0.live.borrow_mut();
        live.remove(&from);
        live.insert(to);
    }

    /// Record `src`'s outbound datagram, then say what becomes of it.
    fn route(&self, src: SocketAddr, dst: SocketAddr) -> Option<&'static str> {
        if self.0.behind_nat.borrow().contains(&src) {
            self.0.opened.borrow_mut().insert((src, dst));
        }
        if !self.0.live.borrow().contains(&dst) {
            return Some("unrouted");
        }
        if self.0.behind_nat.borrow().contains(&dst)
            && !self.0.opened.borrow().contains(&(dst, src))
        {
            return Some("filtered");
        }
        None
    }
}

struct Shared {
    inner: Rc<FlakyWire>,
    side: &'static str,
    log: Log,
    fabric: Fabric,
    faults: Cell<Faults>,
    /// A demo-side blackhole. `Network::partition` would do the same job,
    /// but its state is not readable from outside `testutil`, so a
    /// partitioned send would be reported as delivered. Owning the flag
    /// keeps every event honest.
    blackholed: Cell<bool>,
    /// Set while this side's dial is in flight on an ML-KEM suite and no
    /// Data packet has arrived yet: see [`ObservedWire::set_confirming`].
    confirming: Cell<bool>,
    rng: RefCell<SplitMix64>,
}

/// A `Wire` that reports what it did. Cheap to clone; clones share the
/// fault settings, the draw stream and the ordinal counter — so a handle
/// kept by the scenario steers the one the endpoint owns.
#[derive(Clone)]
pub struct ObservedWire(Rc<Shared>);

impl ObservedWire {
    /// Wrap `inner` — which the caller must leave on
    /// [`FlakyPolicy::perfect`], since every fault is applied here.
    ///
    /// [`FlakyPolicy::perfect`]: slither::testutil::FlakyPolicy::perfect
    pub fn new(
        inner: FlakyWire,
        side: &'static str,
        log: Log,
        fabric: Fabric,
        faults: Faults,
        seed: u64,
    ) -> Self {
        fabric.register(inner.local_addr());
        ObservedWire(Rc::new(Shared {
            inner: Rc::new(inner),
            side,
            log,
            fabric,
            faults: Cell::new(faults),
            blackholed: Cell::new(false),
            confirming: Cell::new(false),
            rng: RefCell::new(SplitMix64::new(seed)),
        }))
    }

    /// Swallow everything this wire sends, without an error — the demo's
    /// partition. A blackhole is not a send failure, and slither's driver
    /// tells the two apart: a send error is reported to it, a blackhole is
    /// silence.
    pub fn set_blackholed(&self, on: bool) {
        self.0.blackholed.set(on);
    }

    /// The address this wire currently sends from.
    pub fn local_addr(&self) -> SocketAddr {
        self.0.inner.local_addr()
    }

    /// Move this wire to `to`: an interface change, or a NAT giving the
    /// endpoint a new public address. Datagrams already queued for the old
    /// address are dropped by the fabric, as they would be in life.
    pub fn rebind(&self, to: SocketAddr) {
        let from = self.0.inner.local_addr();
        self.0.inner.rebind(to);
        self.0.fabric.moved(from, to);
    }

    /// Label this side's outgoing Data packets as handshake confirmations
    /// until the first Data packet arrives.
    ///
    /// On the ML-KEM suites a dialler that has read message 2 sends one
    /// Data packet holding a PING, and until its dial is established it
    /// sends nothing else under the new keys but repeats of that packet
    /// (docs/spec/05-handshake-kem.md, HK-4). The dial is established by
    /// the first Data packet from the peer. So, for a side that is
    /// dialling, every Data packet sent before one has been received is a
    /// confirmation: the label is that rule applied, not a guess at an
    /// encrypted payload. The scenario switches it on at `connect()` and
    /// off when the dial resolves; the first received Data packet also
    /// switches it off.
    pub fn set_confirming(&self, on: bool) {
        self.0.confirming.set(on);
    }
}

impl Wire for ObservedWire {
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let s = &*self.0;
        let id = s.log.next_pkt();
        let (kind, frag) = classify(buf);
        let kind = if kind == "data" && s.confirming.get() {
            "confirm"
        } else {
            kind
        };
        let len = buf.len();
        let src = s.inner.local_addr();
        s.log.count(|c| c.sent += 1);

        let describe = |copy, fate, delay| Tx {
            id,
            copy,
            src,
            dst: addr,
            len,
            kind,
            frag,
            fate,
            delay,
        };

        if s.blackholed.get() {
            s.log.count(|c| c.blackholed += 1);
            s.emit(describe(0, "blackholed", None));
            // `Ok`, deliberately: a blackhole is a fact about the path, and
            // a send failure is an `io::Error`; the driver treats them
            // differently.
            return Ok(len);
        }

        let faults = s.faults.get();
        // Two draws per send, in a fixed order, so a seed reproduces a run
        // exactly — the same discipline `FlakyWire` documents for its own
        // stream. The duplication draw is taken even when the loss draw
        // has already decided the outcome, so the stream position does not
        // depend on the branch.
        let lost = s.rng.borrow_mut().unit() < faults.loss;
        let duplicated = s.rng.borrow_mut().unit() < faults.duplicate;

        // The topology decides before the dice: a datagram with nowhere to
        // go, or one the receiver's NAT turns away, is not "lost in
        // flight". The NAT also records this send as opening a mapping,
        // which is why this runs even for a datagram the dice then kill.
        if let Some(fate) = s.fabric.route(src, addr) {
            s.log.count(|c| c.dropped += 1);
            s.emit(describe(0, fate, None));
            return Ok(len);
        }

        if lost {
            s.log.count(|c| c.lost += 1);
            s.emit(describe(0, "lost", None));
            return Ok(len);
        }

        let copies = if duplicated { 2 } else { 1 };
        if duplicated {
            s.log.count(|c| c.duplicated += 1);
        }
        let now = Instant::now();
        for copy in 0..copies {
            let delay = s.rng.borrow_mut().delay(faults.base_delay, faults.jitter);
            let at = now + delay;
            s.log.count(|c| c.delivered += 1);
            s.emit(describe(copy, "delivered", Some(delay)));

            if delay.is_zero() {
                // The inner wire is `perfect()`, so this queues the
                // datagram for `now` and returns without awaiting.
                s.inner.send_to(buf, addr).await?;
            } else {
                let inner = Rc::clone(&s.inner);
                let bytes = buf.to_vec();
                tokio::task::spawn_local(async move {
                    tokio::time::sleep_until(at).await;
                    // The peer may already be gone; a demo does not care.
                    let _ = inner.send_to(&bytes, addr).await;
                });
            }
        }
        Ok(len)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let got = self.0.inner.recv_from(buf).await?;
        if buf.first() == Some(&slither::constants::PKT_DATA) {
            self.0.confirming.set(false);
        }
        Ok(got)
    }
}

/// One datagram, as the timeline describes it.
///
/// A struct rather than a long positional parameter list: the `&str`s next
/// to each other (`kind` and `fate`) were the real hazard, because
/// swapping them is not a type error.
struct Tx<'a> {
    id: u64,
    copy: u32,
    src: SocketAddr,
    dst: SocketAddr,
    len: usize,
    kind: &'a str,
    /// The fragment index, for a handshake fragment.
    frag: Option<u8>,
    fate: &'a str,
    /// `Some` only when the copy will actually arrive.
    delay: Option<Duration>,
}

impl Shared {
    /// Write one `tx` event.
    fn emit(&self, tx: Tx<'_>) {
        let Tx {
            id,
            copy,
            src,
            dst,
            len,
            kind,
            frag,
            fate,
            delay,
        } = tx;
        let from = self.side;
        let to = if self.side == "a" { "b" } else { "a" };
        let arrive = match delay {
            Some(d) => format!(r#","arrive_us":{}"#, self.log.now_us() + d.as_micros()),
            None => String::new(),
        };
        let frag = match frag {
            Some(i) => format!(r#","frag":{i}"#),
            None => String::new(),
        };
        self.log.emit(
            "tx",
            &format!(
                r#""pkt":{id},"copy":{copy},"from":"{from}","to":"{to}","src":"{src}","dst":"{dst}","len":{len},"type":"{kind}"{frag},"fate":"{fate}"{arrive}"#
            ),
        );
    }
}

/// Name the datagram from its type byte (the packet type is byte 0 of
/// every slither datagram, docs/spec/01-packets.md).
///
/// Lengths are cross-checked rather than assumed: a classical handshake
/// packet whose length is not `INIT_PACKET_LEN` / `RESP_PACKET_LEN` (the
/// P-256 suite's) is reported as `malformed` instead of being labelled with
/// a type it cannot have, and a fragment must be longer than its header
/// and mac1 and fit one datagram. For a fragment the one further byte read
/// is its `frag_index`, the last byte of the header. The demo never parses
/// further — it is not a parser, and `testutil` deliberately is not one
/// either.
fn classify(buf: &[u8]) -> (&'static str, Option<u8>) {
    use slither::constants::{
        INIT_FRAG_HEADER_LEN, INIT_PACKET_LEN, MAC1_LEN, MAX_DATAGRAM, PKT_DATA,
        PKT_HANDSHAKE_INIT, PKT_HANDSHAKE_RESP, PKT_INIT_FRAG, PKT_RESP_FRAG, RESP_FRAG_HEADER_LEN,
        RESP_PACKET_LEN,
    };
    let fragment = |header: usize| {
        if buf.len() > header + MAC1_LEN && buf.len() <= MAX_DATAGRAM {
            Some(buf[header - 1])
        } else {
            None
        }
    };
    match buf.first() {
        Some(&PKT_HANDSHAKE_INIT) if buf.len() == INIT_PACKET_LEN => ("init", None),
        Some(&PKT_HANDSHAKE_RESP) if buf.len() == RESP_PACKET_LEN => ("resp", None),
        Some(&PKT_INIT_FRAG) => match fragment(INIT_FRAG_HEADER_LEN) {
            Some(i) => ("init_frag", Some(i)),
            None => ("malformed", None),
        },
        Some(&PKT_RESP_FRAG) => match fragment(RESP_FRAG_HEADER_LEN) {
            Some(i) => ("resp_frag", Some(i)),
            None => ("malformed", None),
        },
        Some(&PKT_DATA) => ("data", None),
        Some(_) => ("malformed", None),
        None => ("empty", None),
    }
}

/// SplitMix64 — the demo's fault draws.
///
/// Deliberately not `rand_chacha`, which slither uses: the demo's draws
/// are the demo's, and a second RNG crate in the graph would be a
/// dependency (and wasm bytes) bought for fifteen lines of arithmetic.
/// This is Steele/Lea/Flood's mixer, the standard `SplittableRandom`
/// finaliser, and it is used here for jitter and coin flips — never for
/// anything cryptographic.
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        SplitMix64(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A uniform draw in `[0, 1)` from 53 bits — the standard
    /// construction, and the same one `FlakyWire::draw_unit` uses.
    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// `base + uniform[0, jitter)`, drawn even when `jitter` is zero so
    /// the stream advances by the same amount either way.
    fn delay(&mut self, base: Duration, jitter: Duration) -> Duration {
        let raw = self.next_u64();
        let jitter_ns = jitter.as_nanos() as u64;
        if jitter_ns == 0 {
            base
        } else {
            base + Duration::from_nanos(raw % jitter_ns)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Fabric, SplitMix64, classify};
    use slither::constants::{
        INIT_FRAG_HEADER_LEN, INIT_PACKET_LEN, MAC1_LEN, MAX_DATAGRAM, PKT_HANDSHAKE_INIT,
        PKT_INIT_FRAG, PKT_RESP_FRAG, RESP_FRAG_HEADER_LEN, RESP_PACKET_LEN,
    };
    use std::net::SocketAddr;
    use std::time::Duration;

    #[test]
    fn a_handshake_byte_with_the_wrong_length_is_not_labelled_a_handshake() {
        let mut init = vec![0u8; INIT_PACKET_LEN];
        init[0] = PKT_HANDSHAKE_INIT;
        assert_eq!(classify(&init).0, "init");
        // One byte short: the type byte alone must not be enough to earn
        // the label.
        init.pop();
        assert_eq!(classify(&init).0, "malformed");
        assert_ne!(INIT_PACKET_LEN, RESP_PACKET_LEN);
        assert_eq!(classify(&[]).0, "empty");
    }

    #[test]
    fn a_fragment_reports_its_index_and_a_runt_or_giant_does_not() {
        let mut frag = vec![0u8; 1190];
        frag[0] = PKT_INIT_FRAG;
        frag[INIT_FRAG_HEADER_LEN - 1] = 2;
        assert_eq!(classify(&frag), ("init_frag", Some(2)));
        // Header and mac1 with no chunk is not a fragment.
        frag.truncate(INIT_FRAG_HEADER_LEN + MAC1_LEN);
        assert_eq!(classify(&frag).0, "malformed");
        // Neither is one that would not fit a datagram.
        let mut big = vec![0u8; MAX_DATAGRAM + 1];
        big[0] = PKT_RESP_FRAG;
        assert_eq!(classify(&big).0, "malformed");
        // The index is read from the header's last byte, which sits four
        // bytes later on a RESP_FRAG: reading the INIT_FRAG offset there
        // is the bug this separates.
        let mut resp = vec![0u8; 1131];
        resp[0] = PKT_RESP_FRAG;
        resp[INIT_FRAG_HEADER_LEN - 1] = 9;
        resp[RESP_FRAG_HEADER_LEN - 1] = 1;
        assert_eq!(classify(&resp), ("resp_frag", Some(1)));
    }

    #[test]
    fn the_nat_drops_unsolicited_inbound_until_its_side_has_sent() {
        let a: SocketAddr = "10.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:2".parse().unwrap();
        let fabric = Fabric::default();
        fabric.register(a);
        fabric.register(b);
        fabric.put_behind_nat(b);
        // a → b before b has sent anything: turned away.
        assert_eq!(fabric.route(a, b), Some("filtered"));
        // b → a opens b's mapping towards a…
        assert_eq!(fabric.route(b, a), None);
        // …so a → b now passes.
        assert_eq!(fabric.route(a, b), None);
        // After b moves, its old address routes nowhere.
        let c: SocketAddr = "10.0.0.3:2".parse().unwrap();
        fabric.moved(b, c);
        assert_eq!(fabric.route(a, b), Some("unrouted"));
    }

    #[test]
    fn the_unit_draw_spans_the_range_and_stays_inside_it() {
        let mut rng = SplitMix64::new(0xC0FFEE);
        let (mut lo, mut hi) = (1.0f64, 0.0f64);
        for _ in 0..10_000 {
            let u = rng.unit();
            assert!((0.0..1.0).contains(&u), "unit() left [0,1): {u}");
            lo = lo.min(u);
            hi = hi.max(u);
        }
        // A degenerate generator returning a constant satisfies the bound
        // above for free, so assert from the side that separates them.
        assert!(lo < 0.01, "never drew low: {lo}");
        assert!(hi > 0.99, "never drew high: {hi}");
    }

    #[test]
    fn jitter_actually_varies_and_zero_jitter_does_not() {
        let mut rng = SplitMix64::new(7);
        let base = Duration::from_millis(10);
        let with: Vec<_> = (0..64)
            .map(|_| rng.delay(base, Duration::from_millis(5)))
            .collect();
        assert!(
            with.iter().any(|d| *d != with[0]),
            "every jittered delay was identical — jitter is not applied"
        );
        assert!(
            with.iter()
                .all(|d| *d >= base && *d < base + Duration::from_millis(5))
        );
        let flat: Vec<_> = (0..8).map(|_| rng.delay(base, Duration::ZERO)).collect();
        assert!(flat.iter().all(|d| *d == base));
    }
}
