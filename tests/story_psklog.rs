//! A PSK rotated on the initiator's side and not yet on the responder's:
//! the connection fails, and the **responder** logs it, once, through the
//! public API, on tokio's paused clock.
//!
//! The maintainer's instruction, as ruling 314 records it: a PSK rotated on
//! the initiator's side and not yet on the responder's makes the connection
//! fail, and the responder logs it at `tracing` error or warning level. The
//! line's shape pinned here is the build's working call, provisional, not
//! his decision: `target: "slither::policy"`, `event = "psk_tag_failure"`,
//! `WARN`, `route = "staged"` for the application's `authenticate_with`,
//! `src` the message 1's source address, `claimed` the first 8 bytes of the
//! claimed static in hex then `..(N bytes)`.
//!
//! One capture sees both ends: `Capture::install` is a thread-local scoped
//! dispatcher, and both endpoints' drivers run on this `LocalSet`'s thread.
//! The `src` field is what attributes the line to the dialler; the dialler
//! itself never emits it, which the exact count pins.

mod pairing {
    use slither::prelude::{Blake2b, ChaChaPoly, P256};

    slither::channel_psk! {
        /// The reference triple over `IKpsk1`.
        pub PairingSuite<P256, ChaChaPoly, Blake2b>;
    }
}

use std::net::SocketAddr;
use std::time::Duration;

use hiss::psk::Psk;
use slither::config::Config;
use slither::error::AuthError;
use slither::identity::{Identity, PublicKeyOf};
use slither::shell::Endpoint;
use slither::testutil::{Capture, CapturedEvent, CountingIdentity, Network, local, settle};

use pairing::PairingSuite;

type Id = CountingIdentity<PairingSuite>;

/// Virtual-time budget for something that must resolve.
const PATIENCE: Duration = Duration::from_secs(5);

/// The PSK the dialler holds: rotated already.
const ROTATED: [u8; 32] = [7; 32];
/// The PSK the responder still holds for that static.
const STALE: [u8; 32] = [9; 32];

struct Node {
    ep: Endpoint<Id>,
    pk: PublicKeyOf<Id>,
    addr: SocketAddr,
}

impl Node {
    /// Must be called inside a `LocalSet` (§16.3: `spawn_local`).
    fn spawn(net: &Network, seed: u8, addr: SocketAddr) -> Node {
        let id: Id = CountingIdentity::seeded([seed; 32]);
        let pk = *Identity::public_static(&id);
        let ep = Endpoint::builder()
            .identity(id)
            .wire(net.wire(addr))
            .config(Config::new())
            .rng_seed([seed ^ 0xFF; 32])
            .build();
        Node { ep, pk, addr }
    }
}

fn addr(host: u8, port: u16) -> SocketAddr {
    format!("10.0.{host}.1:{port}").parse().expect("literal")
}

/// Every `psk_tag_failure` event, on any target and at any level.
fn psk_lines(capture: &Capture) -> Vec<CapturedEvent> {
    capture
        .events()
        .into_iter()
        .filter(|e| e.field("event") == Some("psk_tag_failure"))
        .collect()
}

fn prefix(key: &[u8]) -> String {
    let mut s: String = key.iter().take(8).map(|b| format!("{b:02x}")).collect();
    s.push_str(&format!("..({} bytes)", key.len()));
    s
}

/// The dialler connects under the rotated PSK; the responder reads the
/// claim and authenticates under the PSK it still holds. `HandshakeFailed`,
/// and exactly one WARN line in the run, attributed to the dialler's
/// address, carrying a prefix of its static and no PSK byte.
///
/// Catches: no line through the shell; a line at another level or target;
/// a line emitted twice, or by the dialler too; a line already at the
/// intro read; a PSK or the whole static in any captured event.
#[tokio::test(start_paused = true)]
async fn a_rotated_psk_fails_and_the_responder_logs_it_once() {
    local(async {
        let capture = Capture::install();
        let net = Network::new();
        let dialler = Node::spawn(&net, 0x11, addr(1, 7001));
        let responder = Node::spawn(&net, 0x22, addr(2, 7002));

        let _dial = dialler
            .ep
            .connect_with(responder.addr, responder.pk, Psk::from_bytes(ROTATED))
            .expect("the dial is minted");

        let intro = tokio::time::timeout(PATIENCE, responder.ep.accept())
            .await
            .expect("an initiation arrived")
            .expect("the accept queue is open");
        assert_eq!(intro.source(), dialler.addr);
        let claimed = intro.read_identity().await.expect("read_identity");
        assert_eq!(
            claimed.claimed_static().as_ref(),
            dialler.pk.as_ref(),
            "the claim is the dialler's static"
        );
        assert!(
            psk_lines(&capture).is_empty(),
            "nothing is logged before authenticate"
        );

        let outcome = claimed.authenticate_with(Psk::from_bytes(STALE)).await;
        assert!(
            matches!(outcome, Err(AuthError::HandshakeFailed)),
            "a PSK that differs fails the connection"
        );
        settle().await;

        let lines = psk_lines(&capture);
        assert_eq!(lines.len(), 1, "exactly one line, got {lines:#?}");
        let line = &lines[0];
        assert_eq!(line.target, "slither::policy");
        assert_eq!(line.level, "WARN");
        assert_eq!(line.field("route"), Some("staged"));
        assert_eq!(
            line.field("src"),
            Some(dialler.addr.to_string().as_str()),
            "the line names the dialler's address"
        );
        assert_eq!(
            line.field("claimed"),
            Some(prefix(dialler.pk.as_ref()).as_str()),
            "a prefix of the claimed static"
        );

        let hex = |k: [u8; 32]| -> String { k.iter().map(|b| format!("{b:02x}")).collect() };
        let full_static: String = dialler
            .pk
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        for e in capture.events() {
            for (name, value) in &e.fields {
                for secret in [hex(ROTATED), hex(STALE)] {
                    assert!(
                        !value.contains(&secret[..16]),
                        "field `{name}` of {e:?} carries PSK bytes"
                    );
                }
                assert!(
                    !value.contains(&full_static),
                    "field `{name}` of {e:?} carries the whole static"
                );
            }
        }
    })
    .await;
}
