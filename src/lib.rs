//! KERI protocol messages: events, SAIDs, prefixes, thresholds and CESR attachments.

#![forbid(unsafe_code)]

pub mod attachment;
pub mod event;
pub mod prefix;
pub mod registry;
pub mod said;
pub mod serialization;
pub mod stream;
pub mod threshold;
