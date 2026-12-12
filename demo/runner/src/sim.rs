//! Two endpoints on one in-memory network, with every stage narrated.
//!
//! # Why not `testutil::Pair`
//!
//! `Pair` is the right fixture for a test and the wrong one for this demo,
//! for two reasons.
//!
//! 1. It builds its endpoints over `SharedWire(Rc<FlakyWire>)`, and the
//!    demo needs [`crate::wire::ObservedWire`] instead — see that module
//!    for why the tap cannot answer "did this packet arrive".
//! 2. `Pair::establish()` climbs the staged accept ladder *inside* itself.
//!    The ladder is exactly what the demo exists to show, so it has to be
//!    climbed where each rung can be logged.
//!
//! # The responder is an accept loop, as an application's is
//!
//! [`Acceptor`] takes every `Intro` the endpoint offers and climbs each one's
//! ladder in its own task, which is how slither asks an application to
//! accept (docs/integrating.md, INT-2). Two things depend on it under
//! loss and duplication, and neither is obvious:
//!
//! * message 2 is never retransmitted, so a lost message 2 is repaired by
//!   the dialler's next attempt arriving as a fresh `Intro`, which only a
//!   loop can take;
//! * on the ML-KEM suites an answered `Intro` waits for the dialler's
//!   confirmation, up to 4 s. A duplicated message 1 can be answered twice
//!   and only one answer is ever confirmed, so the waits must run side by
//!   side: a serial ladder would sit on the wrong one.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;

use slither::identity::PublicKeyOf;
use slither::prelude::*;
use slither::testutil::Network;
use tokio::task::JoinHandle;

use crate::family::{Family, Ops};
use crate::log::{Log, jstr};
use crate::wire::{Fabric, Faults, ObservedWire};

/// A connection of family `F`.
pub type Conn<F> = Connection<<F as Identity>::Suite>;

/// One endpoint and the handles the demo needs on it.
pub struct Side<F: Family> {
    pub endpoint: Endpoint<F>,
    pub wire: ObservedWire,
    pub public_static: PublicKeyOf<F>,
    pub addr: SocketAddr,
}

/// Writes `stage` events, each stamped with both sides' operation counts.
///
/// Separate from [`Sim`] because a ladder runs in its own task and must
/// own what it logs with.
#[derive(Clone)]
pub struct Stager {
    log: Log,
    ops_a: Ops,
    ops_b: Ops,
}

impl Stager {
    /// Both sides' running operation counts, as an event field.
    pub fn ops_body(&self) -> String {
        format!(
            r#""ops":{{"a":{},"b":{}}}"#,
            self.ops_a.get(),
            self.ops_b.get()
        )
    }

    pub fn stage(&self, side: &str, stage: &str, extra: &str) {
        let sep = if extra.is_empty() { "" } else { "," };
        self.log.emit(
            "stage",
            &format!(
                r#""side":"{side}","stage":"{stage}",{}{sep}{extra}"#,
                self.ops_body()
            ),
        );
    }

    /// The ladder's first rung, with what an `Intro` tells the application
    /// before anything is spent.
    pub fn intro<F: Family>(&self, side: &str, intro: &Intro<F>) {
        self.stage(
            side,
            "intro",
            &format!(
                r#""source":{},"sender_index":{}"#,
                jstr(&intro.source().to_string()),
                intro.sender_index()
            ),
        );
    }
}

/// The whole fixture.
pub struct Sim<F: Family> {
    /// Kept alive because every `FlakyWire` holds an `Rc` into it and the
    /// registrations are what routing reads.
    pub _net: Network,
    pub fabric: Fabric,
    pub log: Log,
    pub st: Stager,
    pub a: Side<F>,
    pub b: Side<F>,
}

impl<F: Family> Sim<F> {
    /// Two endpoints at `10.0.0.1:4001` (`a`) and `10.0.0.2:4002` (`b`),
    /// everything derived from `seed`.
    ///
    /// # Panics
    ///
    /// Outside a `tokio::task::LocalSet` — the shell is a `!Send` actor
    /// spawned with `spawn_local`.
    pub fn new(seed: u64, faults: Faults, log: Log) -> Sim<F> {
        let net = Network::seeded(seed);
        let fabric = Fabric::default();
        let a_addr: SocketAddr = "10.0.0.1:4001".parse().expect("literal addr");
        let b_addr: SocketAddr = "10.0.0.2:4002".parse().expect("literal addr");
        let (a, ops_a) = Side::build(&net, &fabric, a_addr, "a", seed, 0xA1, faults, &log);
        let (b, ops_b) = Side::build(&net, &fabric, b_addr, "b", seed, 0xB2, faults, &log);
        log.emit(
            "topology",
            &format!(
                r#""a":{},"b":{}"#,
                jstr(&a_addr.to_string()),
                jstr(&b_addr.to_string())
            ),
        );
        let st = Stager {
            log: log.clone(),
            ops_a,
            ops_b,
        };
        Sim {
            _net: net,
            fabric,
            log,
            st,
            a,
            b,
        }
    }

    pub fn stage(&self, side: &str, stage: &str, extra: &str) {
        self.st.stage(side, stage, extra);
    }

    /// `a` dials `b`; `b` runs its accept loop. Every rung is logged.
    ///
    /// The pair returned is the one connection both sides share: the
    /// dial's, and the accepted connection with the same session. Until
    /// the dial resolves, `b` keeps accepting, because a lost message 2 is
    /// repaired by the dialler's next attempt arriving as a new `Intro`.
    pub async fn establish(&self) -> Result<(Conn<F>, Conn<F>), String> {
        self.stage("a", "dial", "");
        self.a.wire.set_confirming(F::CONFIRMS);
        let dial = self
            .a
            .endpoint
            .connect(self.b.addr, self.b.public_static.clone())
            .map_err(|e| format!("connect: {e}"))?;
        tokio::pin!(dial);
        let mut acceptor = Acceptor::new(&self.st, &self.b.endpoint, "b");
        let mut dialled: Option<Conn<F>> = None;
        let mut accepted: Vec<Conn<F>> = Vec::new();
        loop {
            tokio::select! {
                r = &mut dial, if dialled.is_none() => {
                    self.a.wire.set_confirming(false);
                    dialled = Some(r.map_err(|e| format!("dial: {e}"))?);
                }
                c = acceptor.next() => accepted.push(c?),
            }
            if let Some(a) = &dialled
                && let Some(i) = accepted
                    .iter()
                    .position(|b| b.session_id() == a.session_id())
            {
                let b = accepted.swap_remove(i);
                self.stage("a", "established", "");
                return Ok((dialled.take().expect("checked above"), b));
            }
        }
    }

    /// Both sides dial each other at the same instant, each also running
    /// its accept loop. Returns each side's connection with the route it
    /// arrived by (`dial` or `accept`), once the two sides hold one
    /// session between them.
    pub async fn crossed(
        &self,
    ) -> Result<((Conn<F>, &'static str), (Conn<F>, &'static str)), String> {
        self.stage("a", "dial", "");
        self.stage("b", "dial", "");
        self.a.wire.set_confirming(F::CONFIRMS);
        self.b.wire.set_confirming(F::CONFIRMS);
        // No `.await` between the two calls: both dials exist before
        // either message 1 has left, which is what "at the same instant"
        // means to the two endpoints.
        let da = self
            .a
            .endpoint
            .connect(self.b.addr, self.b.public_static.clone())
            .map_err(|e| format!("a's connect: {e}"))?;
        let db = self
            .b
            .endpoint
            .connect(self.a.addr, self.a.public_static.clone())
            .map_err(|e| format!("b's connect: {e}"))?;
        tokio::pin!(da, db);
        let (mut da_done, mut db_done) = (false, false);
        let mut acc_a = Acceptor::new(&self.st, &self.a.endpoint, "a");
        let mut acc_b = Acceptor::new(&self.st, &self.b.endpoint, "b");
        let mut on_a: Vec<(Conn<F>, &'static str)> = Vec::new();
        let mut on_b: Vec<(Conn<F>, &'static str)> = Vec::new();
        loop {
            tokio::select! {
                r = &mut da, if !da_done => {
                    da_done = true;
                    self.a.wire.set_confirming(false);
                    match r {
                        Ok(c) => on_a.push((c, "dial")),
                        Err(e) => self.dial_refused("a", &e.to_string()),
                    }
                }
                r = &mut db, if !db_done => {
                    db_done = true;
                    self.b.wire.set_confirming(false);
                    match r {
                        Ok(c) => on_b.push((c, "dial")),
                        Err(e) => self.dial_refused("b", &e.to_string()),
                    }
                }
                c = acc_a.next() => on_a.push((c?, "accept")),
                c = acc_b.next() => on_b.push((c?, "accept")),
            }
            // Both dials over and no shared session: nobody will send a
            // message 1 again, so nothing more can arrive. Say so now
            // rather than at the scenario's ceiling.
            if da_done && db_done && on_a.is_empty() && on_b.is_empty() {
                return Err("both dials gave up without a connection".into());
            }
            for i in 0..on_a.len() {
                if let Some(j) = on_b
                    .iter()
                    .position(|(b, _)| b.session_id() == on_a[i].0.session_id())
                {
                    let a = on_a.swap_remove(i);
                    let b = on_b.swap_remove(j);
                    self.stage("a", "established", &format!(r#""route":"{}""#, a.1));
                    self.stage("b", "established", &format!(r#""route":"{}""#, b.1));
                    return Ok((a, b));
                }
            }
        }
    }

    fn dial_refused(&self, side: &str, error: &str) {
        self.stage(side, "dial_refused", &format!(r#""error":{}"#, jstr(error)));
    }
}

/// An application's accept loop: every `Intro` gets its own task climbing
/// the family's ladder, and [`Acceptor::next`] yields each connection a
/// ladder produces. A ladder that fails is logged and the loop carries on,
/// as a server's would. Accepting continues only while `next` is being
/// awaited, which in every scenario here is until the handshake is done.
struct Acceptor<'a, F: Family> {
    st: &'a Stager,
    ep: &'a Endpoint<F>,
    side: &'static str,
    ladders: Vec<JoinHandle<Result<Conn<F>, String>>>,
}

impl<'a, F: Family> Acceptor<'a, F> {
    fn new(st: &'a Stager, ep: &'a Endpoint<F>, side: &'static str) -> Self {
        Acceptor {
            st,
            ep,
            side,
            ladders: Vec::new(),
        }
    }

    /// The next connection any ladder produces. Cancel-safe: everything it
    /// has started lives in `self`, so a `select!` may drop it and call it
    /// again.
    async fn next(&mut self) -> Result<Conn<F>, String> {
        loop {
            let ladders = &mut self.ladders;
            let finished = std::future::poll_fn(|cx| {
                for i in 0..ladders.len() {
                    if let Poll::Ready(r) = Pin::new(&mut ladders[i]).poll(cx) {
                        ladders.swap_remove(i);
                        return Poll::Ready(r);
                    }
                }
                Poll::Pending
            });
            let intro = tokio::select! {
                biased;
                r = finished => match r {
                    Ok(Ok(conn)) => return Ok(conn),
                    Ok(Err(e)) => {
                        self.st.stage(self.side, "refused", &format!(r#""error":{}"#, jstr(&e)));
                        continue;
                    }
                    Err(e) => return Err(format!("a ladder task failed: {e}")),
                },
                intro = self.ep.accept() => intro.ok_or("the endpoint closed")?,
            };
            let st = self.st.clone();
            let side = self.side;
            self.ladders.push(tokio::task::spawn_local(async move {
                F::ladder(&st, side, intro).await
            }));
        }
    }
}

impl<F: Family> Side<F> {
    #[allow(clippy::too_many_arguments)]
    fn build(
        net: &Network,
        fabric: &Fabric,
        addr: SocketAddr,
        name: &'static str,
        seed: u64,
        salt: u8,
        faults: Faults,
        log: &Log,
    ) -> (Side<F>, Ops) {
        let (identity, ops) = F::make(derive_seed(seed, salt));
        let public_static = identity.public_static().clone();
        let wire = ObservedWire::new(
            net.endpoint(addr),
            name,
            log.clone(),
            fabric.clone(),
            faults,
            seed ^ ((salt as u64) << 32),
        );
        let endpoint = Endpoint::builder()
            .identity(identity)
            .wire(wire.clone())
            .config(Config::new())
            // An explicit seed is what makes a run reproducible. The demo
            // has no other entropy source it would want.
            .rng_seed(derive_seed(seed, salt ^ 0xFF))
            .build();
        (
            Side {
                endpoint,
                wire,
                public_static,
                addr,
            },
            ops,
        )
    }
}

/// Spread a `u64` seed and a salt over 32 bytes.
fn derive_seed(seed: u64, salt: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let word = seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add((salt as u64) << 8 | i as u64);
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Read until the peer's FIN, i.e. until `read` reports `Ok(None)`.
///
/// The `Ok(Some(0))` / `Ok(None)` distinction is the whole convention
/// here: `None` is "finished", and treating a zero-length read as the end
/// instead is what hangs a reader forever on a stream that is not done.
pub async fn read_to_fin<S: slither::packet::SessionKeys>(
    recv: &mut RecvStream<S>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match recv
            .read(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?
        {
            Some(n) => out.extend_from_slice(&buf[..n]),
            None => return Ok(out),
        }
    }
}

/// The virtual-time ceiling every scenario runs under.
///
/// Not a safety belt against slow hardware — virtual time has no relation
/// to wall time — but against a scenario that parks with no timer to
/// advance to. `timeout` supplies a pending timer, which is exactly what
/// the auto-advancing paused clock needs to make progress and report the
/// hang instead of freezing a Worker. It is above the ML-KEM dial's own
/// give-up (about 129 s), so a dial that is never answered ends on its
/// own error first.
pub const SCENARIO_CEILING: Duration = Duration::from_secs(300);
