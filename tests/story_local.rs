//! Ruling 293's surviving handle through the public API, on the classical
//! reference suite: after our own identity provider fails at
//! `Intro::read_identity`, the public verb's error hands the `Intro` back
//! while the entry is still parked, a retry through it completes the
//! ladder, and dropping it (directly, through `into_error`, or inside a
//! boxed error) is §6.2's silent reject.
//!
//! Written from the slice's contract, blind to the implementation, against
//! public items only. Each test names, in its doc, the broken build it
//! exists to turn red.
//!
//! Two endpoints over `testutil::Network` on tokio's paused clock: A at
//! 10.0.0.1:4000 dials B at 10.0.0.2:4000, whose identity's `open()` fails
//! while a test-local counter is above zero. Nothing sleeps; every instant
//! is `t0` plus a literal. Presence is observed only through `accept()`:
//! while B's entry is parked, A's retransmit replaces it in place and does
//! not surface; once the entry is rejected, the retransmit surfaces as a
//! new `Intro`.

use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use tokio::time::{Instant, timeout};

use slither::error::IntroError;
use slither::identity::{Identity, PrivateKeyOf, PublicKeyOf};
use slither::packet::ReferenceSuite;
use slither::shell::{Connecting, Endpoint, ReadIdentityError};
use slither::testutil::{CountingIdentity, Network, TestEndpoint, TestIdentity, local, settle};

/// IntroError::Local's Display.
const LOCAL_TEXT: &str = "our own identity provider failed to open";

/// A's first retransmit, from `t0`: RETRANSMIT_BASE (5 s) plus a jitter
/// of at most 333 ms.
const RETX_EARLIEST: Duration = Duration::from_millis(5_000);
const RETX_LATEST: Duration = Duration::from_millis(5_333);

fn addr(n: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)), 4000)
}

/// An error of the test-local provider.
#[derive(Debug)]
struct OpenFault;

impl fmt::Display for OpenFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected identity-open fault")
    }
}

impl std::error::Error for OpenFault {}

/// B's identity, written against the public trait: `open()` fails while
/// `fail` is above zero.
struct Faulty {
    inner: CountingIdentity<ReferenceSuite>,
    fail: Rc<Cell<u32>>,
}

impl Identity for Faulty {
    type Suite = ReferenceSuite;
    type Provider = <TestIdentity as Identity>::Provider;
    type Error = OpenFault;

    fn public_static(&self) -> &PublicKeyOf<Self> {
        self.inner.public_static()
    }

    fn open(&self) -> Result<(Self::Provider, PrivateKeyOf<Self>), Self::Error> {
        let n = self.fail.get();
        if n > 0 {
            self.fail.set(n - 1);
            return Err(OpenFault);
        }
        Ok(self
            .inner
            .open()
            .expect("the seeded software identity opens"))
    }
}

type Pk = PublicKeyOf<TestIdentity>;

struct Rig {
    a: TestEndpoint,
    b: Endpoint<Faulty>,
    fail: Rc<Cell<u32>>,
    a_static: Pk,
    dialling: Connecting<TestIdentity>,
    t0: Instant,
    _net: Network,
}

/// A (seeded [7; 32], rng [8; 32]) dialling B (Faulty over [5; 32], rng
/// [6; 32]); B's first `Intro`, surfaced at `t0`.
async fn rig() -> (Rig, slither::shell::Intro<Faulty>) {
    let t0 = Instant::now();
    let net = Network::new();
    let fail = Rc::new(Cell::new(0));
    let inner = CountingIdentity::<ReferenceSuite>::seeded([5; 32]);
    let b_static: Pk = *inner.public_static();
    let b = Endpoint::<Faulty>::builder()
        .identity(Faulty {
            inner,
            fail: Rc::clone(&fail),
        })
        .wire(net.endpoint(addr(2)))
        .rng_seed([6; 32])
        .build();
    let a_id = TestIdentity::seeded([7; 32]);
    let a_static: Pk = *a_id.public_static();
    let a = TestEndpoint::builder()
        .identity(a_id)
        .wire(net.endpoint(addr(1)))
        .rng_seed([8; 32])
        .build();
    let dialling = a.connect(addr(2), b_static).expect("A dials B");
    let intro = timeout(Duration::from_millis(10), b.accept())
        .await
        .expect("A's message 1 surfaces at once")
        .expect("accept() yields None only on a closed endpoint");
    assert_eq!(t0.elapsed(), Duration::ZERO, "the Intro surfaces at t0");
    assert_eq!(intro.source(), addr(1), "the Intro's source");
    let rig = Rig {
        a,
        b,
        fail,
        a_static,
        dialling,
        t0,
        _net: net,
    };
    (rig, intro)
}

impl Rig {
    /// A's retransmit surfaces at B as a new `Intro` inside
    /// [t0 + 5.000 s, t0 + 5.333 s]: the slot was freed.
    async fn retransmit_surfaces(&self, what: &str) {
        let intro = timeout(Duration::from_secs(10), self.b.accept())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "{what}: A's retransmit never surfaced within 10 s: the entry \
                     stayed parked and the retransmit replaced it in place"
                )
            })
            .expect("accept() yields None only on a closed endpoint");
        let at = self.t0.elapsed();
        assert!(
            (RETX_EARLIEST..=RETX_LATEST).contains(&at),
            "{what}: A's retransmit surfaced at t0 + {at:?}, outside \
             [t0 + 5.000 s, t0 + 5.333 s]"
        );
        drop(intro);
    }
}

/// L1. The public `read_identity()` hands the `Intro` back after a
/// provider fault, and a retry through it completes the ladder.
///
/// Broken: a public verb that drops the `Intro` (`into_retry()` is
/// `None`); a held layer without the re-export (does not compile: the
/// path `slither::shell::ReadIdentityError` is the pin).
#[tokio::test(start_paused = true)]
async fn public_read_identity_hands_the_intro_back_after_a_provider_fault() {
    local(async {
        let (rig, intro) = rig().await;
        rig.fail.set(1);
        let r: Result<_, ReadIdentityError<Faulty>> = intro.read_identity().await;
        let e = match r {
            Ok(_) => panic!("L1: the read must fail on a provider fault"),
            Err(e) => e,
        };
        assert_eq!(e.error(), &IntroError::Local, "L1: the error");
        assert!(e.can_retry(), "L1: the entry is still parked");
        let h = e.into_retry().expect("L1: the Intro comes back");
        settle().await;
        let claimed = match h.read_identity().await {
            Ok(c) => c,
            Err(e) => panic!("L1: the retry must succeed; it answered {e:?}"),
        };
        assert_eq!(
            claimed.claimed_static(),
            &rig.a_static,
            "L1: the claim is A's static"
        );
        let proven = claimed.authenticate().await.expect("L1: authenticate");
        let conn_b = proven.accept().await.expect("L1: accept");
        let conn_a = rig.dialling.await.expect("L1: the dial resolves");
        assert!(conn_a.is_established(), "L1: A's connection");
        assert!(conn_b.is_established(), "L1: B's connection");
        drop(rig.a);
    })
    .await;
}

/// L2. `.map_err(ReadIdentityError::into_error)` gives the old result,
/// and the `Intro` it drops is the silent reject.
///
/// Broken: `into_error` forgets the `Intro`; the returned `Intro` still
/// marked consumed (either way the entry stays parked and A's retransmit
/// never surfaces).
#[tokio::test(start_paused = true)]
async fn public_into_error_gives_the_old_result_and_rejects() {
    local(async {
        let (rig, intro) = rig().await;
        rig.fail.set(1);
        match intro
            .read_identity()
            .await
            .map_err(ReadIdentityError::into_error)
        {
            Err(IntroError::Local) => {}
            Err(other) => panic!("L2: the old result is Local; it answered {other:?}"),
            Ok(_) => panic!("L2: the read must fail on a provider fault"),
        }
        settle().await;
        rig.retransmit_surfaces("L2").await;
    })
    .await;
}

/// L3. The public error converts with `?` into `Box<dyn std::error::Error>`,
/// displays as `IntroError::Local`, and dropping the box drops the
/// `Intro` inside it: the silent reject.
///
/// Broken: a Display that does not delegate; a type that is not
/// `std::error::Error + 'static` (does not compile); the returned `Intro`
/// still marked consumed (nothing surfaces).
#[tokio::test(start_paused = true)]
async fn public_error_is_a_std_error_for_the_question_mark() {
    async fn q(i: slither::shell::Intro<Faulty>) -> Result<(), Box<dyn std::error::Error>> {
        let _c = i.read_identity().await?;
        Ok(())
    }

    local(async {
        let (rig, intro) = rig().await;
        rig.fail.set(1);
        let b = match q(intro).await {
            Ok(()) => panic!("L3: the read through `?` must fail"),
            Err(b) => b,
        };
        assert_eq!(
            b.to_string(),
            IntroError::Local.to_string(),
            "L3: the boxed error displays as Local"
        );
        assert_eq!(b.to_string(), LOCAL_TEXT, "L3: the text");
        drop(b);
        settle().await;
        rig.retransmit_surfaces("L3").await;
    })
    .await;
}
