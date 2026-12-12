//! Reply messages.
//!
//! A reply carries signed routed data (endpoint roles, location schemes), not a log entry: no
//! prefix or sequence number. Ports `reply` from `src/keri/core/eventing.ts` and reads it back as
//! keripy's `Revery.processReply` does. See [`route`] for routes and [`acceptance`] for
//! replacement rules.

pub mod acceptance;
pub mod route;

use keri_cesr::crypto::digest::DigestAlgorithm;

use crate::event::error::{EventError, bounded_label};
use crate::event::inception::ANCHORS_LABEL;
use crate::event::kind::EventKind;
use crate::event::timestamp::Timestamp;
use crate::said::{DEFAULT_SAID_LABEL, Said, SaidVerification};
use crate::serialization::{KIND_LABEL, SAID_LABEL, Sad, SadValue, SerializedEvent, VERSION_LABEL};

/// Field label carrying the message timestamp.
pub const TIMESTAMP_LABEL: &str = "dt";
/// Field label carrying the message route.
pub const ROUTE_LABEL: &str = "r";

/// The field labels of a reply, in protocol order.
pub const FIELD_LABELS: [&str; 6] = [
    VERSION_LABEL,
    KIND_LABEL,
    SAID_LABEL,
    TIMESTAMP_LABEL,
    ROUTE_LABEL,
    ANCHORS_LABEL,
];

/// Largest route accepted, in bytes; bounds untrusted input.
pub const MAX_ROUTE_BYTES: usize = 1024;

/// A finished, serialized reply message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplyMessage {
    serialized: SerializedEvent,
    said: Said,
    timestamp: Timestamp,
}

impl ReplyMessage {
    /// Reads the reply a parsed message carries, verifying its SAID.
    ///
    /// Fields must be exactly [`FIELD_LABELS`] (keripy's `SerderKERI`) and `d` must verify (as
    /// keripy's `Revery.processReply` checks).
    ///
    /// # Errors
    ///
    /// [`EventError::UnexpectedKind`]; [`EventError::UnexpectedFieldLayout`];
    /// [`EventError::UnexpectedFieldShape`]; [`EventError::Timestamp`] for a bad `dt`;
    /// [`EventError::RouteTooLong`]; layered [`EventError::Said`] if `d` is malformed or wrong.
    pub fn from_serialized(serialized: SerializedEvent) -> Result<Self, EventError> {
        let kind = serialized.sad().get_text(KIND_LABEL).unwrap_or_default();
        if kind != EventKind::Reply.as_str() {
            return Err(EventError::UnexpectedKind {
                expected: EventKind::Reply,
                found: bounded_label(kind),
            });
        }
        let labels: Vec<&str> = serialized.sad().entries().map(|(label, _)| label).collect();
        if labels != FIELD_LABELS {
            return Err(EventError::UnexpectedFieldLayout {
                expected: "v, t, d, dt, r, a",
                found: bounded_label(&labels.join(", ")),
            });
        }
        let route = serialized
            .sad()
            .get_text(ROUTE_LABEL)
            .ok_or(EventError::UnexpectedFieldShape { label: ROUTE_LABEL })?;
        if route.len() > MAX_ROUTE_BYTES {
            return Err(EventError::RouteTooLong { length: route.len() });
        }
        if serialized.sad().get(ANCHORS_LABEL).and_then(SadValue::as_map).is_none() {
            return Err(EventError::UnexpectedFieldShape { label: ANCHORS_LABEL });
        }
        let timestamp = serialized
            .sad()
            .get_text(TIMESTAMP_LABEL)
            .ok_or(EventError::UnexpectedFieldShape { label: TIMESTAMP_LABEL })
            .and_then(|text| Timestamp::parse(text).map_err(EventError::timestamp))?;
        let said = serialized
            .said()
            .ok_or(EventError::UnexpectedFieldShape { label: SAID_LABEL })
            .and_then(|text| Said::from_qb64(text).map_err(EventError::said))?;
        said.verify(serialized.sad(), DEFAULT_SAID_LABEL, SaidVerification::strict())
            .map_err(EventError::said)?;
        Ok(Self {
            serialized,
            said,
            timestamp,
        })
    }

    /// Returns when the reply was made.
    #[must_use]
    pub const fn timestamp(&self) -> &Timestamp {
        &self.timestamp
    }

    /// Borrows the attributes the reply asserts, its `a` block.
    #[must_use]
    pub fn attributes(&self) -> &Sad {
        static EMPTY: Sad = Sad::new();
        self.sad()
            .get(ANCHORS_LABEL)
            .and_then(SadValue::as_map)
            .unwrap_or(&EMPTY)
    }

    /// Returns the exact serialized message bytes.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        self.serialized.raw()
    }

    /// Borrows the ordered message fields.
    #[must_use]
    pub const fn sad(&self) -> &Sad {
        self.serialized.sad()
    }

    /// Borrows the serialized message, for version-string and parsing access.
    #[must_use]
    pub const fn serialized(&self) -> &SerializedEvent {
        &self.serialized
    }

    /// Returns the message's SAID, checkable with [`Said::verify`](crate::said::Said::verify).
    #[must_use]
    pub const fn said(&self) -> Said {
        self.said
    }

    /// Returns the route this reply is addressed to.
    #[must_use]
    pub fn route(&self) -> Option<&str> {
        self.sad().get_text(ROUTE_LABEL)
    }
}

/// Builds a reply (`rpy`) message.
///
/// ```
/// use keri_protocol::event::reply::ReplyBuilder;
/// use keri_protocol::event::timestamp::Timestamp;
/// use keri_protocol::serialization::{Sad, SadValue};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut attributes = Sad::new();
/// attributes.insert("cid", SadValue::text("ELUvZ8aJEHAQE-0nsevyYTP98rBbGJUrTj5an-pCmwrK"))?;
/// attributes.insert("role", SadValue::text("agent"))?;
///
/// let reply = ReplyBuilder::new("/end/role/add", "2021-06-27T21:26:21.233257+00:00".parse::<Timestamp>()?)
///     .attributes(attributes)
///     .build()?;
///
/// assert_eq!(reply.route(), Some("/end/role/add"));
/// assert_eq!(reply.said().qb64()?, "EGSzZ1QwvZwrb8-JaV6hOUp5DBqYOgYNWqiWHwVO2dyr");
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ReplyBuilder {
    route: String,
    timestamp: Timestamp,
    attributes: Sad,
}

impl ReplyBuilder {
    /// Starts a reply addressed to `route`, stamped at `timestamp`.
    #[must_use]
    pub fn new(route: impl Into<String>, timestamp: Timestamp) -> Self {
        Self {
            route: route.into(),
            timestamp,
            attributes: Sad::new(),
        }
    }

    /// Sets the attributes this reply asserts; empty by default.
    #[must_use]
    pub fn attributes(mut self, attributes: Sad) -> Self {
        self.attributes = attributes;
        self
    }

    /// Validates the route and serializes the message.
    ///
    /// # Errors
    ///
    /// [`EventError::RouteTooLong`] above [`MAX_ROUTE_BYTES`]; layered [`EventError::Said`],
    /// [`EventError::Sad`] or [`EventError::Serialization`] for unencodable attributes.
    pub fn build(self) -> Result<ReplyMessage, EventError> {
        if self.route.len() > MAX_ROUTE_BYTES {
            return Err(EventError::RouteTooLong {
                length: self.route.len(),
            });
        }

        let mut fields = Sad::new();
        let mut insert = |label: &str, value: SadValue| -> Result<(), EventError> {
            fields.insert(label.to_owned(), value).map_err(EventError::sad)
        };
        insert(VERSION_LABEL, SadValue::text("KERI10JSON000000_"))?;
        insert(KIND_LABEL, SadValue::text(EventKind::Reply.as_str()))?;
        insert(SAID_LABEL, SadValue::text(""))?;
        insert(TIMESTAMP_LABEL, SadValue::text(self.timestamp.as_str()))?;
        insert(ROUTE_LABEL, SadValue::Text(self.route))?;
        insert(ANCHORS_LABEL, SadValue::Map(self.attributes))?;

        let computation =
            Said::compute(&fields, DigestAlgorithm::Blake3_256, DEFAULT_SAID_LABEL).map_err(EventError::said)?;
        let (said, completed) = computation.into_parts();
        let serialized = SerializedEvent::from_sad(completed).map_err(EventError::serialization)?;
        Ok(ReplyMessage {
            serialized,
            said,
            timestamp: self.timestamp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::said::SaidVerification;
    use std::error::Error;

    const STAMP: &str = "2021-06-27T21:26:21.233257+00:00";

    fn stamp() -> Result<Timestamp, Box<dyn Error>> {
        Ok(Timestamp::parse(STAMP)?)
    }

    fn end_role_attributes() -> Result<Sad, Box<dyn Error>> {
        let mut attributes = Sad::new();
        attributes.insert("cid", SadValue::text("ELUvZ8aJEHAQE-0nsevyYTP98rBbGJUrTj5an-pCmwrK"))?;
        attributes.insert("role", SadValue::text("agent"))?;
        Ok(attributes)
    }

    #[test]
    fn field_order_is_the_protocol_order() -> Result<(), Box<dyn Error>> {
        let reply = ReplyBuilder::new("/end/role/add", stamp()?)
            .attributes(end_role_attributes()?)
            .build()?;
        let labels: Vec<&str> = reply.sad().entries().map(|(label, _)| label).collect();
        assert_eq!(labels, ["v", "t", "d", "dt", "r", "a"]);
        assert!(!reply.sad().contains("i"));
        assert!(!reply.sad().contains("s"));
        assert_eq!(reply.sad().get_text("t"), Some("rpy"));
        Ok(())
    }

    #[test]
    fn the_pinned_reference_routes_are_exact() -> Result<(), Box<dyn Error>> {
        // From the reference's `test/app/aiding.test.ts`.
        let end_role = ReplyBuilder::new("/end/role/add", stamp()?)
            .attributes(end_role_attributes()?)
            .build()?;
        assert_eq!(
            core::str::from_utf8(end_role.raw())?,
            concat!(
                r#"{"v":"KERI10JSON0000dc_","t":"rpy","d":"EGSzZ1QwvZwrb8-JaV6hOUp5DBqYOgYNWqiWHwVO2dyr","#,
                r#""dt":"2021-06-27T21:26:21.233257+00:00","r":"/end/role/add","#,
                r#""a":{"cid":"ELUvZ8aJEHAQE-0nsevyYTP98rBbGJUrTj5an-pCmwrK","role":"agent"}}"#
            )
        );

        let mut location = Sad::new();
        location.insert("eid", SadValue::text("EHgwVwQT15OJvilVvW57HE4w0-GPs_Stj2OFoAHZSysY"))?;
        location.insert("url", SadValue::text("https://test.com"))?;
        location.insert("scheme", SadValue::text("https"))?;
        let loc_scheme = ReplyBuilder::new("/loc/scheme", stamp()?)
            .attributes(location)
            .build()?;
        assert_eq!(
            loc_scheme.said().qb64()?,
            "ENcFhO8u3Ahignxbuz5RQM0PH008LhKplWSVWueQdJz6"
        );
        Ok(())
    }

    #[test]
    fn an_empty_route_and_no_attributes_are_accepted() -> Result<(), Box<dyn Error>> {
        // The reference defaults both.
        let reply = ReplyBuilder::new("", stamp()?).build()?;
        assert_eq!(
            core::str::from_utf8(reply.raw())?,
            concat!(
                r#"{"v":"KERI10JSON00008c_","t":"rpy","d":"EOgYi0AO-lgeSXZJV9i5MDjlyOQoYEjC1D7avtVA5x7Q","#,
                r#""dt":"2021-06-27T21:26:21.233257+00:00","r":"","a":{}}"#
            )
        );
        assert_eq!(reply.route(), Some(""));
        Ok(())
    }

    #[test]
    fn a_route_is_bounded() -> Result<(), Box<dyn Error>> {
        let longest = "/".repeat(MAX_ROUTE_BYTES);
        ReplyBuilder::new(longest, stamp()?).build()?;

        let overlong = "/".repeat(MAX_ROUTE_BYTES + 1);
        assert!(matches!(
            ReplyBuilder::new(overlong, stamp()?).build(),
            Err(EventError::RouteTooLong { length }) if length == MAX_ROUTE_BYTES + 1
        ));
        Ok(())
    }

    #[test]
    fn a_non_ascii_route_is_measured_in_bytes() -> Result<(), Box<dyn Error>> {
        let reply = ReplyBuilder::new("/ünïcode", stamp()?).build()?;
        assert_eq!(reply.route(), Some("/ünïcode"));
        // The version string counts bytes, not characters.
        assert_eq!(reply.serialized().size(), reply.raw().len());
        assert_eq!(reply.sad().get_text("v"), Some("KERI10JSON000096_"));
        Ok(())
    }

    #[test]
    fn nested_attributes_are_preserved() -> Result<(), Box<dyn Error>> {
        let mut inner = Sad::new();
        inner.insert("b", SadValue::Array(vec![SadValue::Integer(1), SadValue::text("z")]))?;
        let mut attributes = Sad::new();
        attributes.insert("a", SadValue::Map(inner.clone()))?;

        let reply = ReplyBuilder::new("/x", stamp()?).attributes(attributes).build()?;
        assert_eq!(
            reply
                .sad()
                .get("a")
                .and_then(SadValue::as_map)
                .and_then(|map| map.get("a")),
            Some(&SadValue::Map(inner))
        );
        assert_eq!(reply.said().qb64()?, "EH9YxYvcFyTWH_oAOqizyXH8rue8Z5PIJIFDrSzlh2Dz");
        Ok(())
    }

    #[test]
    fn the_finished_message_is_self_consistent() -> Result<(), Box<dyn Error>> {
        let reply = ReplyBuilder::new("/end/role/add", stamp()?)
            .attributes(end_role_attributes()?)
            .build()?;
        assert_eq!(reply.serialized().size(), reply.raw().len());
        assert_eq!(SerializedEvent::parse(reply.raw())?.sad(), reply.sad());
        reply
            .said()
            .verify(reply.sad(), DEFAULT_SAID_LABEL, SaidVerification::strict())?;
        assert_eq!(reply.sad().get_text("dt"), Some(STAMP));
        Ok(())
    }

    #[test]
    fn the_timestamp_is_committed_to() -> Result<(), Box<dyn Error>> {
        let first = ReplyBuilder::new("/x", stamp()?).build()?;
        let second = ReplyBuilder::new("/x", Timestamp::parse("2021-06-27T21:26:21.233258+00:00")?).build()?;
        assert_ne!(first.said(), second.said());
        assert_eq!(first.raw().len(), second.raw().len());
        Ok(())
    }
}
