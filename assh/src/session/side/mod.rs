//! Session's [`Side`]s, either [`Client`] or [`Server`].

use ssh_packet::trans::KexInit;

use crate::{Result, core::algorithm::kex};

#[doc(no_inline)]
pub use ssh_packet::arch::id::Id;

pub mod client;
use client::Client;

pub mod server;
use server::Server;

mod private {
    pub trait Sealed {}

    impl Sealed for super::Client {}
    impl Sealed for super::Server {}
}

/// A side of the SSH protocol, either [`Client`] or [`Server`].
pub trait Side: private::Sealed + std::fmt::Debug + Send + Sync + Unpin + 'static {
    /// Get the [`Id`] for this session.
    fn id(&self) -> &Id;

    /// Generate a [`KexInit`] message from the config.
    fn kexinit(&self) -> KexInit<'static>;

    /// Key-exchange state for this [`Side`].
    type Kex: kex::Exchange + std::fmt::Debug;

    /// Init a key-exchange state from the config.
    fn kex(
        &self,
        kexinit: KexInit<'static>,
        peerkexinit: KexInit<'static>,
        peer_id: Id,
    ) -> Result<Self::Kex>;
}
