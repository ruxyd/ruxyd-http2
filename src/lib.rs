//! A bounded, single-owner HTTP/2 server protocol engine (RFC 9113).
//!
//! No socket, TLS, executor, locks or application framework is required;
//! `bytes` is the only dependency. The host owns transport I/O and
//! per-request work. Explicit drain notifications preserve output bounds
//! across transport staging.
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod altsvc;
pub mod connection;
pub mod error;
pub mod flow;
pub mod frame;
pub mod hpack;
pub mod huffman;
pub mod limits;
mod output;
pub mod request;
pub mod settings;
pub mod streams;
pub mod wire;

pub use connection::{
    Admitted, BodyAction, Connection, DataSent, DataStop, Host, ReceiveStop, Received, SendResult,
};
pub use error::{ApiError, ConnectionError, ErrorCode};
pub use hpack::{Field, FieldSection, Fields};
pub use limits::{Budget, Config, ConfigError};
pub use output::{BatchId, OutputBatch};
pub use request::{EncodedFields, Head};
pub use streams::{BodyError, Closed, ClosedReason, ReadyReason, StreamRef, WorkLease};
pub use wire::Wire;

/// Complete client connection preface, including the bytes used by a driver
/// to select H2. The core is the sole validator of this sequence.
pub const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
