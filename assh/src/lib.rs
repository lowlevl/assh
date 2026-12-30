#![doc = concat!(
    "[![crates.io](https://img.shields.io/crates/v/", env!("CARGO_PKG_NAME"), ")](https://crates.io/crates/", env!("CARGO_PKG_NAME"), ")",
    " ",
    "[![docs.rs](https://img.shields.io/docsrs/", env!("CARGO_PKG_NAME"), ")](https://docs.rs/", env!("CARGO_PKG_NAME"), ")",
    " ",
    "![license](https://img.shields.io/crates/l/", env!("CARGO_PKG_NAME"), ")"
)]
#![doc = ""]
#![doc = env!("CARGO_PKG_DESCRIPTION")]
//!
//! #### Supported algorithms
//!
//! _See the [`algorithm`] module for more informations._

#![cfg_attr(docsrs, feature(doc_cfg))]
#![warn(
    missing_docs,
    clippy::unwrap_used,
    clippy::panic,
    clippy::unimplemented,
    clippy::todo,
    clippy::undocumented_unsafe_blocks
)]
#![forbid(unsafe_code)]

// TODO: (debug) review logging strategy and improve spans and logs.
// TODO: (chore) apply #[warn(clippy::pedantic)] to the project(s).

pub mod error;
pub use error::{Error, Result};

mod core;

mod session;
pub use session::{Pipe, Session, service, side};

pub mod algorithm {
    //! Supported algorithms for **compression**, **encryption**, **integrity**, **key-exchange** & **server key**.

    pub use crate::core::algorithm::{
        cipher::Cipher, compress::Compress, hmac::Hmac, kex::Kex, key::Key,
    };
}
