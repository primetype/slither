//! The scenarios. One invocation runs exactly one of these, on one
//! handshake family.
//!
//! Each is a plain application: it dials, exchanges data on a stream and
//! closes. Nothing here reaches past slither's public API, which is the
//! point — the page is showing what a consumer sees, not a rigged harness.
//! The network around it is the demo's simulator (`wire.rs`).

use std::net::SocketAddr;
use std::time::Duration;

use slither::testutil::TestIdentity;

use crate::family::{Family, KemIdentity, key_prefix, smaller};
use crate::log::{Log, jstr};
use crate::sim::{Conn, SCENARIO_CEILING, Sim, read_to_fin};
use crate::wire::Faults;

/// Everything argv can set.
pub struct Params {
    pub scenario: String,
    pub family: String,
    pub seed: u64,
    pub loss: f64,
    pub duplicate: f64,
    pub base_delay: Duration,
    pub jitter: Duration,
    pub message: String,
}

/// The scenario names, for the argument parser.
pub const SCENARIOS: &[&str] = &[
    "clean",
    "lossy",
    "duplicate",
    "partition",
    "crossed",
    "roaming",
];

/// The family names, for the argument parser.
pub const FAMILIES: &[&str] = &["classical", "mlkem768"];

/// Run `params.scenario` on `params.family`.
pub async fn run(params: &Params, log: &Log) -> Result<(), String> {
    match params.family.as_str() {
        "classical" => run_on::<TestIdentity>(params, log).await,
        "mlkem768" => run_on::<KemIdentity>(params, log).await,
        other => Err(format!("no such family: {other}")),
    }
}

async fn run_on<F: Family>(params: &Params, log: &Log) -> Result<(), String> {
    let faults = Faults {
        loss: params.loss,
        duplicate: params.duplicate,
        base_delay: params.base_delay,
        jitter: params.jitter,
    };
    let sim = Sim::<F>::new(params.seed, faults, log.clone());
    let body = async {
        match params.scenario.as_str() {
            "clean" => clean(&sim, params).await,
            "lossy" => lossy(&sim, params).await,
            "duplicate" => duplicate(&sim, params).await,
            "partition" => partition(&sim, params).await,
            "crossed" => crossed(&sim, params).await,
            "roaming" => roaming(&sim, params).await,
            other => Err(format!("no such scenario: {other}")),
        }
    };
    match tokio::time::timeout(SCENARIO_CEILING, body).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "the scenario made no progress within {} s of virtual time",
            SCENARIO_CEILING.as_secs()
        )),
    }
}

/// **Clean run.** Handshake, one message each way on one bidirectional
/// stream, clean close. The responder's ladder and its cost are the story;
/// nothing is lost.
async fn clean<F: Family>(sim: &Sim<F>, params: &Params) -> Result<(), String> {
    let (a, b) = sim.establish().await?;
    note(
        &sim.log,
        if F::CONFIRMS {
            "the handshake is done: B's connection began at A's confirmation"
        } else {
            "the handshake is done: the operation counts above are final"
        },
    );
    exchange(sim, &a, &b, &params.message).await?;
    close(sim, &a, &b).await
}

/// **Lossy handshake.** The same application over a lossy wire. What the
/// timeline shows is the dialler's retransmission: a whole new message 1,
/// with a fresh ephemeral, on the family's schedule.
async fn lossy<F: Family>(sim: &Sim<F>, params: &Params) -> Result<(), String> {
    let (a, b) = sim.establish().await?;
    note(
        &sim.log,
        if F::CONFIRMS {
            "the handshake completed; each gap above is the dialler's next attempt \
             (1, 2, 4 … s apart) or a resent confirmation (250 ms, then 500 ms …)"
        } else {
            "the handshake completed; each gap of about 5 s above is the dialler \
             starting a new attempt with a fresh ephemeral"
        },
    );
    exchange(sim, &a, &b, &params.message).await?;
    close(sim, &a, &b).await
}

/// **Duplication.** Every datagram may arrive twice. The session takes no
/// notice: the second copy fails the replay window and is discarded, which
/// slither reports on the `slither::replay` trace target — the `trace`
/// events on the timeline are that rejection, not the demo's commentary.
async fn duplicate<F: Family>(sim: &Sim<F>, params: &Params) -> Result<(), String> {
    let (a, b) = sim.establish().await?;
    note(
        &sim.log,
        "duplicates from here on are rejected by the replay window; watch the \
         slither::replay traces and note that no session state moves",
    );
    // Several exchanges, because one duplicate is an anecdote.
    for i in 0..3 {
        exchange(sim, &a, &b, &format!("{} #{i}", params.message)).await?;
    }
    close(sim, &a, &b).await
}

/// **Partition.** Established, exchanging, then the path goes away.
/// Nothing is signalled, because there is nobody to signal: the connection
/// dies on the receive-driven liveness bound (25 s), in silence.
///
/// `a` keeps sending into the void deliberately. Liveness is receive-driven
/// and the death clock is armed by a send that expects an answer, so an
/// endpoint that goes quiet at the same moment the path does is not the
/// interesting case — it is the one where nothing is owed.
async fn partition<F: Family>(sim: &Sim<F>, params: &Params) -> Result<(), String> {
    let (a, b) = sim.establish().await?;
    exchange(sim, &a, &b, &params.message).await?;

    sim.a.wire.set_blackholed(true);
    sim.b.wire.set_blackholed(true);
    sim.log.emit(
        "fault",
        r#""what":"partition","detail":"both paths blackholed; sends still succeed""#,
    );

    // Arm the clock: something must be owed for the liveness bound to be
    // the thing that fires.
    let mut send = a.open_uni().await.map_err(|e| format!("open_uni: {e}"))?;
    let _ = send.write(b"into the void").await;
    note(
        &sim.log,
        "a is still sending; every datagram is accepted by the socket and \
         reaches nobody",
    );

    let started = sim.log.now_us();
    let cause = a.closed().await;
    let elapsed = sim.log.now_us() - started;
    sim.log.emit(
        "lost",
        &format!(
            r#""side":"a","cause":{},"silent_us":{elapsed}"#,
            jstr(&format!("{cause}"))
        ),
    );
    // `b` is in exactly the same position, from the other side.
    let cause_b = b.closed().await;
    sim.log.emit(
        "lost",
        &format!(r#""side":"b","cause":{}"#, jstr(&format!("{cause_b}"))),
    );
    Ok(())
}

/// **Crossed dial.** Both peers are behind a simulated NAT and dial each
/// other at the same instant, as two peers do once a third party has told
/// each the other's address and key (docs/how-it-works.md, HOW-6). Each
/// also runs its accept loop, as slither requires of a hole punch. The
/// first message 1 into a NAT that has not yet sent anything out is
/// turned away; after that both mappings are open, the handshakes cross,
/// and the tie-break on the two static keys leaves one connection, which
/// both applications get.
async fn crossed<F: Family>(sim: &Sim<F>, params: &Params) -> Result<(), String> {
    sim.fabric.put_behind_nat(sim.a.addr);
    sim.fabric.put_behind_nat(sim.b.addr);
    let small = smaller::<F>(&sim.a.public_static, &sim.b.public_static);
    sim.log.emit(
        "fault",
        r#""what":"nat","detail":"A and B each behind a NAT that drops what it has not asked for""#,
    );
    sim.log.emit(
        "keys",
        &format!(
            r#""a":{},"b":{},"smaller":"{small}""#,
            key_prefix::<F>(&sim.a.public_static),
            key_prefix::<F>(&sim.b.public_static),
        ),
    );

    let ((a, route_a), (b, route_b)) = sim.crossed().await?;
    let same = a.session_id() == b.session_id();

    // Which handshake the connection was built from: a stream opened by the
    // connection's initiator carries the initiator's parity, a property of
    // the stream id that both ends read the same way. The first exchange
    // is opened by `a`, so its stream says whether `a` is the initiator.
    let a_is_initiator = exchange(sim, &a, &b, &params.message).await?;
    let initiator = if a_is_initiator { "a" } else { "b" };
    sim.log.emit(
        "roles",
        &format!(
            r#""connections":{{"a":1,"b":1}},"same_session":{same},"initiator":"{initiator}","smaller":"{small}","route_a":"{route_a}","route_b":"{route_b}""#
        ),
    );
    if !same {
        return Err("the two sides hold different sessions".into());
    }
    note(
        &sim.log,
        &format!(
            "the connection is {}'s handshake; {}'s static key is the smaller",
            initiator.to_uppercase(),
            small.to_uppercase()
        ),
    );
    close(sim, &a, &b).await
}

/// **Roaming.** An established connection whose peer moves: `b`'s address
/// changes mid-conversation (a new network, or its NAT handing out a new
/// port). `b` speaks first from the new address, because a connection
/// follows its peer on the peer's authenticated traffic and nothing else;
/// `a`'s side re-homes and validates the new path, and the conversation
/// carries on.
async fn roaming<F: Family>(sim: &Sim<F>, params: &Params) -> Result<(), String> {
    let (a, b) = sim.establish().await?;
    exchange(sim, &a, &b, &params.message).await?;

    // A moment of quiet first, longer than any flight time the sliders
    // allow: the wire decides a datagram's fate when it is sent, so a copy
    // still in flight to the old address when B moved would be drawn as
    // delivered although the fabric would drop it.
    tokio::time::sleep(params.base_delay + params.jitter + Duration::from_millis(100)).await;

    let from = sim.b.wire.local_addr();
    let to: SocketAddr = "10.0.0.3:4002".parse().expect("literal addr");
    let before = a.remote_address();
    sim.b.wire.rebind(to);
    sim.log.emit(
        "moved",
        &format!(
            r#""side":"b","from":{},"to":{}"#,
            jstr(&from.to_string()),
            jstr(&to.to_string())
        ),
    );
    sim.log.emit(
        "fault",
        &format!(
            r#""what":"move","detail":{}"#,
            jstr(&format!("B's address changes: {from} → {to}"))
        ),
    );

    // The mover speaks first, from its new address.
    exchange(sim, &b, &a, &format!("{} (moved)", params.message)).await?;
    let after = a.remote_address();
    sim.log.emit(
        "peer_addr",
        &format!(
            r#""side":"a","before":{},"after":{}"#,
            jstr(&before.to_string()),
            jstr(&after.to_string())
        ),
    );
    if after != to {
        return Err(format!("a still sends to {after}, not to {to}"));
    }
    // And the conversation carries on, in the original direction.
    exchange(sim, &a, &b, &format!("{} again", params.message)).await?;
    close(sim, &a, &b).await
}

/// One message each way on one bidirectional stream: `x` opens and
/// writes, `y` reads and replies. Logged under each connection's own side
/// name. Returns whether the stream's id has the connection initiator's
/// parity, that is whether `x` is the connection's initiator.
async fn exchange<F: Family>(
    sim: &Sim<F>,
    x: &Conn<F>,
    y: &Conn<F>,
    message: &str,
) -> Result<bool, String> {
    let (xs, ys) = names(sim, x);
    let reply = format!("ack: {message}");
    let opener = async {
        let (mut send, mut recv) = x
            .open_bi()
            .await
            .map_err(|e| format!("open_bi: {e}"))?
            .split();
        let initiator_parity = send
            .id()
            .ok_or("a freshly opened stream has no id")?
            .initiated_by_connection_initiator();
        write_all(&mut send, message.as_bytes()).await?;
        send.finish().await.map_err(|e| format!("finish: {e}"))?;
        app(&sim.log, xs, "sent", message);
        let got = read_to_fin(&mut recv).await?;
        app(&sim.log, xs, "received", &String::from_utf8_lossy(&got));
        Ok::<bool, String>(initiator_parity)
    };
    let answerer = async {
        let (mut send, mut recv) = y
            .accept_bi()
            .await
            .map_err(|e| format!("accept_bi: {e}"))?
            .split();
        let got = read_to_fin(&mut recv).await?;
        app(&sim.log, ys, "received", &String::from_utf8_lossy(&got));
        write_all(&mut send, reply.as_bytes()).await?;
        send.finish().await.map_err(|e| format!("finish: {e}"))?;
        app(&sim.log, ys, "sent", &reply);
        Ok::<(), String>(())
    };
    let (l, r) = tokio::join!(opener, answerer);
    r?;
    l
}

/// Which side `x` is: `a`'s connection points at `b`'s static key.
fn names<F: Family>(sim: &Sim<F>, x: &Conn<F>) -> (&'static str, &'static str) {
    if F::key_bytes(&x.remote_static()) == F::key_bytes(&sim.b.public_static) {
        ("a", "b")
    } else {
        ("b", "a")
    }
}

fn app(log: &Log, side: &str, op: &str, text: &str) {
    log.emit(
        "app",
        &format!(
            r#""side":"{side}","op":"{op}","bytes":{},"text":{}"#,
            text.len(),
            jstr(text)
        ),
    );
}

/// `write` accepts what flow-control credit admits and may accept less
/// than the whole buffer, so the loop is the contract, not a convenience.
async fn write_all<S: slither::packet::SessionKeys>(
    send: &mut slither::prelude::SendStream<S>,
    mut buf: &[u8],
) -> Result<(), String> {
    while !buf.is_empty() {
        let n = send.write(buf).await.map_err(|e| format!("write: {e}"))?;
        buf = &buf[n..];
    }
    Ok(())
}

/// `a` closes; `b` observes it as `PeerClosed`.
async fn close<F: Family>(sim: &Sim<F>, a: &Conn<F>, b: &Conn<F>) -> Result<(), String> {
    a.close(0, b"demo over").await;
    sim.log.emit(
        "app",
        r#""side":"a","op":"close","code":0,"reason":"demo over""#,
    );
    let cause = b.closed().await;
    sim.log.emit(
        "lost",
        &format!(r#""side":"b","cause":{}"#, jstr(&format!("{cause}"))),
    );
    Ok(())
}

fn note(log: &Log, text: &str) {
    log.emit("note", &format!(r#""text":{}"#, jstr(text)));
}
