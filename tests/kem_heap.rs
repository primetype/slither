//! The heap held per parked KEM mid-state (ruling 296: *"each handshake
//! receives a shared, reference-counted handle to the one ML-KEM static
//! private key instead of its own copy"*), measured from public items
//! through a counting global allocator.
//!
//! A responder is parked where ruling 296 says the static is held: between
//! the read of message 1 and the writing of message 2, here the
//! `Msg1Intro` state `HandshakeSteps::read_msg1_intro` returns (the state
//! the staged ladder parks behind `Claimed`). Each mid-state is built the
//! way the endpoint builds one: `Identity::open()` on the
//! `SoftwareKemIdentity`, then `HandshakeSteps::responder` and
//! `read_msg1_intro`.
//!
//! The instrument is hiss's (its `tests/shared_kem_heap.rs`): allocations
//! of exactly one private key's secret block, the 64-byte seed plus the
//! expanded decapsulation key (FIPS 203: 2400 B on ML-KEM-768, 3168 B on
//! ML-KEM-1024), are counted apart. Parking N mid-states over the shared
//! static allocates none. The positive control parks N mid-states over a
//! `duplicate` of a key per state, which is what a copying identity does,
//! and allocates exactly N: the instrument sees a copy when there is one.
//! The live heap per parked state is measured for both and printed, for
//! SPEC §17.5's staged mid-state row (ruling 296: *"the per-state heap for
//! ML-KEM-768 is not measured"*).
//!
//! Its own test binary, with a single `#[test]`, so that nothing else
//! allocates on the measured thread while a window is open.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::thread::LocalKey;

use hiss::provider::SharedKemStatic;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use slither::constants::PROLOGUE;
use slither::identity::{Identity, SoftwareKemIdentity, SoftwareKemProvider};
use slither::packet::HandshakeSteps;

// ═══════════════════════════════════════════════════════════════════════
// The probe
// ═══════════════════════════════════════════════════════════════════════

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    /// Bytes allocated minus bytes freed on this thread.
    static LIVE: Cell<isize> = const { Cell::new(0) };
    /// The block size counted apart; `usize::MAX` for none.
    static TARGET: Cell<usize> = const { Cell::new(usize::MAX) };
    static TARGET_ALLOCS: Cell<usize> = const { Cell::new(0) };
}

fn bump(c: &'static LocalKey<Cell<usize>>) {
    let _ = c.try_with(|c| c.set(c.get() + 1));
}

fn add_live(delta: isize) {
    let _ = LIVE.try_with(|c| c.set(c.get() + delta));
}

struct Probe;

// SAFETY: every allocation and free goes to `System` unchanged, with the
// caller's pointer and layout, so `Probe` upholds `GlobalAlloc`'s contract
// as `System` does. Beside that it only updates thread-local `Cell`s with
// `const` initialisers, which allocates nothing and cannot unwind; the
// default `realloc` is built on these two.
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump(&ALLOCS);
        add_live(layout.size() as isize);
        if TARGET.try_with(Cell::get) == Ok(layout.size()) {
            bump(&TARGET_ALLOCS);
        }
        // SAFETY: our caller upholds `alloc`'s contract for `layout`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        add_live(-(layout.size() as isize));
        // SAFETY: our caller upholds `dealloc`'s contract; `System` made
        // the block.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Probe = Probe;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Window {
    allocs: usize,
    target_allocs: usize,
    live: isize,
}

fn snapshot() -> Window {
    Window {
        allocs: ALLOCS.with(Cell::get),
        target_allocs: TARGET_ALLOCS.with(Cell::get),
        live: LIVE.with(Cell::get),
    }
}

/// What `f` allocated on this thread, and its result.
fn during<T>(f: impl FnOnce() -> T) -> (Window, T) {
    let before = snapshot();
    let out = f();
    let after = snapshot();
    (
        Window {
            allocs: after.allocs - before.allocs,
            target_allocs: after.target_allocs - before.target_allocs,
            live: after.live - before.live,
        },
        out,
    )
}

// ═══════════════════════════════════════════════════════════════════════
// The suites and the measurement
// ═══════════════════════════════════════════════════════════════════════

mod s768 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem768, AesGcm, Sha512>; }
}
mod s1024 {
    use slither::prelude::*;
    slither::kem_channel! { pub S<hiss::noise::MlKem1024, AesGcm, Sha512>; }
}

/// Mid-states parked per measurement.
const N: usize = 8;

/// One parameter set's figures.
#[derive(Debug)]
struct Report {
    set: &'static str,
    block: usize,
    shared: Window,
    copied: Window,
}

macro_rules! measure {
    ($name:literal, $suite:ty, $private:ty, $dk_len:literal) => {{
        type S = $suite;
        type Id = SoftwareKemIdentity<S>;
        // FIPS 203: the 64-byte seed and the expanded decapsulation key.
        const BLOCK: usize = 64 + $dk_len;

        let answerer = Id::generate(ChaCha20Rng::from_seed([0x0b; 32])).expect("keygen");
        let dialler = Id::generate(ChaCha20Rng::from_seed([0x0a; 32])).expect("keygen");
        let message_1 =
            |to: &<<S as slither::packet::Channel>::Curve as hiss::curve::Curve>::PublicKey| {
                let (provider, key) = dialler.open().expect("open");
                let state = <S as HandshakeSteps<SoftwareKemProvider>>::initiator(
                    provider,
                    PROLOGUE,
                    to.clone(),
                );
                let (msg1, _sent) = <S as HandshakeSteps<SoftwareKemProvider>>::write_msg1(
                    state,
                    key,
                    &(),
                    &[0; 12],
                )
                .expect("message 1");
                msg1
            };
        let park = |key, msg1: &[u8]| {
            let (provider, _own) = answerer.open().expect("open");
            let responder =
                <S as HandshakeSteps<SoftwareKemProvider>>::responder(provider, PROLOGUE, key)
                    .expect("responder");
            <S as HandshakeSteps<SoftwareKemProvider>>::read_msg1_intro(responder, msg1)
                .expect("read_msg1_intro")
        };

        // The identity's own static, shared.
        let msg1 = message_1(answerer.public_static());
        let warm = park(answerer.open().expect("open").1, &msg1);
        drop(warm);
        let mut parked = Vec::with_capacity(N);
        set_target(BLOCK);
        let (shared, ()) = during(|| {
            for _ in 0..N {
                let (_, key) = answerer.open().expect("open");
                parked.push(park(key, &msg1));
            }
        });
        clear_target();
        drop(parked);

        // The positive control: a copy of a key per mid-state.
        let control = <$private>::from_seed(&[0x0c; 64]).expect("control key");
        let msg1 = message_1(control.public_key());
        let mut parked = Vec::with_capacity(N);
        set_target(BLOCK);
        let (copied, ()) = during(|| {
            for _ in 0..N {
                let key = SharedKemStatic::new(control.duplicate()).handle();
                parked.push(park(key, &msg1));
            }
        });
        clear_target();
        drop(parked);

        Report {
            set: $name,
            block: BLOCK,
            shared,
            copied,
        }
    }};
}

fn set_target(size: usize) {
    TARGET.with(|t| t.set(size));
}

fn clear_target() {
    TARGET.with(|t| t.set(usize::MAX));
}

/// Parking `N` KEM mid-states over the software identity's static
/// allocates no secret-key block; parking `N` over a copy each allocates
/// exactly `N`, and holds more live heap per state.
///
/// Broken: an identity whose `open()` hands each handshake its own copy of
/// the static (`duplicate()` in place of `handle()`): its shared window
/// then shows `N` secret-key blocks, as the control does.
#[test]
fn parked_kem_states_share_one_static() {
    let reports = [
        measure!(
            "ML-KEM-768",
            s768::S,
            hiss::curve::mlkem::MlKem768PrivateKey,
            2400
        ),
        measure!(
            "ML-KEM-1024",
            s1024::S,
            hiss::curve::mlkem::MlKem1024PrivateKey,
            3168
        ),
    ];
    for r in &reports {
        let per_shared = r.shared.live / N as isize;
        let per_copied = r.copied.live / N as isize;
        println!(
            "{}: secret block {} B; per parked state: shared {} B live ({} allocations), \
             copied {} B live ({} allocations)",
            r.set,
            r.block,
            per_shared,
            r.shared.allocs / N,
            per_copied,
            r.copied.allocs / N,
        );
        assert_eq!(
            r.shared.target_allocs, 0,
            "{}: a parked mid-state allocated a secret-key block: {r:?}",
            r.set
        );
        assert_eq!(
            r.copied.target_allocs, N,
            "{}: the control's copies are not seen: {r:?}",
            r.set
        );
        assert!(
            per_copied - per_shared >= r.block as isize,
            "{}: the copy's extra heap per state is under one secret block: {r:?}",
            r.set
        );
    }
}
