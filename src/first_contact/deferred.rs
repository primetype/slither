//! A provider whose key handle arrives after the handshake state is built.
//!
//! A first-contact responder reads message 1 before it opens its identity:
//! a copy of a failed message 1 costs at most one key validation and one
//! AEAD open (FX-7(2), FX-13(1)), and a failure of the responder's own
//! static key or its store is a local failure at the step that uses the key
//! (FX-7(15)). hiss's responder takes its provider when the state is built,
//! before message 1 is read, and makes no provider call while reading it
//! (FX-3(6): the responder makes no KEM operation to read a message 1). So
//! the state is built over an empty [`DeferredProvider`], message 1 is read
//! with the cell still empty, and the identity's provider fills the cell
//! just before message 2 is written.
//!
//! Not public API. It is `pub`, hidden, because the step bound of a
//! first-contact suite over an identity's provider,
//! `FirstContactSteps<DeferredProvider<_>>`, names it; the endpoint's
//! public bound is [`FirstContactIdentity`](super::FirstContactIdentity),
//! which names neither.

use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use hiss::curve::KemCurve;
use hiss::provider::{CryptoKeyProvider, KemProvider};

/// A KEM provider in a shared cell that starts empty and is filled once.
///
/// While the cell is empty every provider method answers
/// [`DeferredError::NotOpened`] and reaches nothing; once it is filled each
/// method forwards to the provider inside, with its error wrapped in
/// [`DeferredError::Provider`]. Cloning shares the cell: a clone kept
/// outside the handshake state fills the provider the state holds.
///
/// Each method borrows the cell for the length of its call only. `!Send`
/// and `!Sync`, like the one-thread driver that holds it.
#[doc(hidden)]
pub struct DeferredProvider<Q> {
    cell: Rc<RefCell<Option<Q>>>,
}

impl<Q> Clone for DeferredProvider<Q> {
    /// Another handle on the **same** cell.
    fn clone(&self) -> Self {
        Self {
            cell: Rc::clone(&self.cell),
        }
    }
}

impl<Q> fmt::Debug for DeferredProvider<Q> {
    /// Says whether the cell is filled, and nothing of the provider.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let filled = self.cell.try_borrow().map(|c| c.is_some()).ok();
        f.debug_struct("DeferredProvider")
            .field("filled", &filled)
            .finish()
    }
}

impl<Q> DeferredProvider<Q> {
    /// A provider whose cell is empty: every call answers
    /// [`DeferredError::NotOpened`] until [`fill`](Self::fill).
    pub(crate) fn empty() -> Self {
        Self {
            cell: Rc::new(RefCell::new(None)),
        }
    }

    /// Store `q` in the shared cell, for every clone of this provider.
    ///
    /// Filled once per handshake: a second fill is a bug of the caller,
    /// caught by a debug assertion; in a release build it replaces the
    /// provider.
    pub(crate) fn fill(&self, q: Q) {
        let previous = self.cell.borrow_mut().replace(q);
        debug_assert!(previous.is_none(), "a deferred provider is filled once");
    }
}

/// The error of a [`DeferredProvider`]: the cell was empty, or the provider
/// inside failed. hiss boxes it into `HandshakeError::Crypto`.
#[doc(hidden)]
#[derive(Debug)]
pub enum DeferredError<E> {
    /// The cell was empty: the identity had not been opened yet.
    NotOpened,
    /// The provider inside failed with its own error.
    Provider(E),
}

impl<E: fmt::Display> fmt::Display for DeferredError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeferredError::NotOpened => {
                f.write_str("the key provider was used before it was opened")
            }
            DeferredError::Provider(e) => write!(f, "provider: {e}"),
        }
    }
}

impl<E: ::core::error::Error + 'static> ::core::error::Error for DeferredError<E> {
    fn source(&self) -> Option<&(dyn ::core::error::Error + 'static)> {
        match self {
            DeferredError::NotOpened => None,
            DeferredError::Provider(e) => Some(e),
        }
    }
}

impl<C: KemCurve, Q: KemProvider<C>> CryptoKeyProvider<C> for DeferredProvider<Q> {
    type Error = DeferredError<Q::Error>;
    type PrivateKey = Q::PrivateKey;

    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
        match self.cell.borrow().as_ref() {
            Some(q) => q.public_key(key).map_err(DeferredError::Provider),
            None => Err(DeferredError::NotOpened),
        }
    }

    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        match self.cell.borrow_mut().as_mut() {
            Some(q) => q.generate_static_key().map_err(DeferredError::Provider),
            None => Err(DeferredError::NotOpened),
        }
    }

    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
        match self.cell.borrow_mut().as_mut() {
            Some(q) => q.generate_ephemeral_key().map_err(DeferredError::Provider),
            None => Err(DeferredError::NotOpened),
        }
    }
}

impl<C: KemCurve, Q: KemProvider<C>> KemProvider<C> for DeferredProvider<Q> {
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
        match self.cell.borrow_mut().as_mut() {
            Some(q) => q.encapsulate(peer).map_err(DeferredError::Provider),
            None => Err(DeferredError::NotOpened),
        }
    }

    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error> {
        match self.cell.borrow().as_ref() {
            Some(q) => q
                .decapsulate(key, ciphertext)
                .map_err(DeferredError::Provider),
            None => Err(DeferredError::NotOpened),
        }
    }
}
