//! KERI and ACDC event structures and builders.
//!
//! Key event builders return a [`KeyEvent`]: the wire bytes plus the identifier and SAID the next
//! event needs.

pub mod config;
mod error;
pub mod exchange;
pub mod inception;
pub mod interaction;
mod key_event;
pub mod key_state;
pub mod kind;
pub mod query;
pub mod receipt;
pub mod reply;
pub mod rotation;
pub mod timestamp;
pub mod witness;

pub use config::ConfigurationTrait;
pub use error::EventError;
pub use key_event::{
    KeyEvent, ThresholdEncoding, check_distinct, check_next_threshold, check_signing_threshold, check_witness_threshold,
};
pub(crate) use key_event::{replace, traits_value};
pub use timestamp::{Timestamp, TimestampError};
