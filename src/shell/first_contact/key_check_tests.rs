//! The driver's key check once it can no longer be called: a claimed key
//! that reaches the driver after message 3 was sent, or after the dial
//! ended, is refused without running the application's check
//! (`docs/spec/16-first-contact.md` FX-8(6), FX-8(16)).
//!
//! The two cores never ask for a check in either state, so these drive the
//! driver over a scripted core instead: the guard is otherwise unreachable.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Instant;

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

use super::{FxCore, KeyCheckSlot, Outcome, spawn};
use crate::core::first_contact::{End, EndReport, FxOutput, InitiatorEnd};
use crate::identity::{Identity, SoftwareKemIdentity};
use crate::packet::SessionKeys;
use crate::testutil::{FlakyPolicy, Network};

mod pq768 {
    crate::packet::kem_suite::kem_channel! {
        pub(crate) Suite<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}
mod fx768 {
    crate::first_contact_channel! {
        pub(crate) Fx<hiss::noise::MlKem768, hiss::noise::ChaChaPoly, hiss::noise::Blake2s>;
    }
}

type Fx = fx768::Fx;

/// A core that plays a fixed list of outputs and records every verdict the
/// driver gives it.
struct Scripted {
    outputs: VecDeque<FxOutput<Fx>>,
    spent: bool,
    ended: bool,
    verdicts: Rc<RefCell<Vec<bool>>>,
}

impl FxCore<Fx> for Scripted {
    fn handle_datagram(&mut self, _now: Instant, _src: SocketAddr, _dgram: &[u8]) {}
    fn handle_timeout(&mut self, _now: Instant) {}
    fn key_checked(&mut self, _now: Instant, accept: bool) {
        self.verdicts.borrow_mut().push(accept);
    }
    fn connection_established(&mut self, _now: Instant) {}
    fn stop(&mut self, _now: Instant) {
        self.ended = true;
    }
    fn poll_output(&mut self) -> FxOutput<Fx> {
        let output = self.outputs.pop_front().unwrap_or(FxOutput::Timeout(None));
        if matches!(output, FxOutput::Ended(_)) {
            self.ended = true;
        }
        output
    }
    fn next_deadline(&self) -> Option<Instant> {
        None
    }
    fn is_ended(&self) -> bool {
        self.ended
    }
    fn spent(&self) -> bool {
        self.spent
    }
}

fn claimed() -> <Fx as SessionKeys>::RemoteStatic {
    let id = SoftwareKemIdentity::<pq768::Suite>::generate(ChaCha20Rng::from_seed([7; 32]))
        .expect("ML-KEM key generation");
    id.public_static().clone()
}

fn report(end: InitiatorEnd) -> EndReport {
    EndReport {
        end: End::Initiator(end),
        local: false,
        cancelled: false,
    }
}

/// Run a dial's driver over `core` with an armed check, until it has
/// published its outcome. Returns the number of times the check ran and
/// whether what it captured is still held.
async fn drive(core: Scripted) -> (u32, bool) {
    let net = Network::seeded(0xC4EC);
    let wire = net.wire_with(
        SocketAddr::from(([10, 0, 0, 1], 4001)),
        FlakyPolicy::perfect(),
    );
    let calls = Rc::new(Cell::new(0u32));
    let captured = Rc::new(());
    let check = {
        let (calls, captured) = (Rc::clone(&calls), Rc::clone(&captured));
        move |_: &<Fx as SessionKeys>::RemoteStatic| {
            let _held = &captured;
            calls.set(calls.get() + 1);
            true
        }
    };
    let (shared, _wake) =
        spawn::<Fx, _>(Box::new(core), wire, KeyCheckSlot::Armed(Box::new(check)));
    for _ in 0..64 {
        if !matches!(shared.borrow().outcome, Outcome::Waiting) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        !matches!(shared.borrow().outcome, Outcome::Waiting),
        "the driver published an outcome"
    );
    (calls.get(), Rc::strong_count(&captured) > 1)
}

// A claimed key after message 3 was sent: the check is gone, and the key is
// refused. Broken: a retired check that falls back to a plain dial's
// acceptance (the verdict is `true`), or a check still called after
// message 3 (it runs once).
#[tokio::test(start_paused = true)]
async fn a_claimed_key_after_message_3_is_refused_without_the_check() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let verdicts = Rc::new(RefCell::new(Vec::new()));
            let core = Scripted {
                outputs: VecDeque::from([
                    FxOutput::CheckKey { claimed: claimed() },
                    FxOutput::Ended(report(InitiatorEnd::NoProof)),
                ]),
                spent: true,
                ended: false,
                verdicts: Rc::clone(&verdicts),
            };
            let (calls, held) = drive(core).await;
            assert_eq!(calls, 0, "the check did not run after message 3");
            assert!(!held, "the check is dropped");
            assert_eq!(*verdicts.borrow(), [false], "the key is refused");
        })
        .await;
}

// A claimed key after the dial ended: the same. Broken as above.
#[tokio::test(start_paused = true)]
async fn a_claimed_key_after_the_end_is_refused_without_the_check() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let verdicts = Rc::new(RefCell::new(Vec::new()));
            let core = Scripted {
                outputs: VecDeque::from([
                    FxOutput::CheckKey { claimed: claimed() },
                    FxOutput::Ended(report(InitiatorEnd::NoAnswer)),
                ]),
                spent: false,
                ended: true,
                verdicts: Rc::clone(&verdicts),
            };
            let (calls, held) = drive(core).await;
            assert_eq!(calls, 0, "the check did not run after the end");
            assert!(!held, "the check is dropped");
            assert_eq!(*verdicts.borrow(), [false], "the key is refused");
        })
        .await;
}

// The control: before message 3 and before the end, the armed check runs
// and its verdict reaches the core. Without it, the two tests above would
// pass on a driver that never calls the check at all.
#[tokio::test(start_paused = true)]
async fn a_claimed_key_before_message_3_runs_the_check() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let verdicts = Rc::new(RefCell::new(Vec::new()));
            let core = Scripted {
                outputs: VecDeque::from([
                    FxOutput::CheckKey { claimed: claimed() },
                    FxOutput::Ended(report(InitiatorEnd::NoAnswer)),
                ]),
                spent: false,
                ended: false,
                verdicts: Rc::clone(&verdicts),
            };
            let (calls, held) = drive(core).await;
            assert_eq!(calls, 1, "the check ran");
            assert!(!held, "the check is dropped once the dial is over");
            assert_eq!(*verdicts.borrow(), [true], "its verdict reached the core");
        })
        .await;
}
